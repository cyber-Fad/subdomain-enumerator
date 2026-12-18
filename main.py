import argparse
import re
import secrets
import socket
import sys
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

import dns.exception
import dns.resolver
import requests

from database import (
    initialise_database,
    save_scan,
    save_dns_observations,
    compare_scans,
    compare_dns_observations,
    get_ip_changes,
    group_infrastructure_changes,
    get_latest_dns_snapshot,
)

from provider_detection import (
    identify_cname_providers,
    run_cdncheck,
)
from takeover_detection import detect_takeover_candidates
from cloudflare_dns import (
    CloudflareAPIError,
    fetch_zone_records,
    filter_records_for_domain,
    get_cloudflare_credentials,
    find_zone_id_by_name,
)


# PROJECT PATHS
BASE_DIR = Path(__file__).resolve().parent
WORDLIST_PATH = BASE_DIR / "wordlist.txt"
RESULTS_PATH = BASE_DIR / "results.txt"


# DNS RECORD COLLECTION
def get_dns_records(hostname):
    record_types = ["A", "AAAA", "CNAME", "MX", "NS", "TXT"]

    dns_records = {}
    query_status = {}

    for record_type in record_types:
        try:
            answers = dns.resolver.resolve(
                hostname,
                record_type,
                lifetime=5
            )

            dns_records[record_type] = [
                str(answer) for answer in answers
            ]
            query_status[record_type] = ("success", None)

        except (
            dns.resolver.NoAnswer,
            dns.resolver.NXDOMAIN
        ):
            dns_records[record_type] = []
            query_status[record_type] = ("no_answer", None)

        except dns.exception.DNSException as error:
            dns_records[record_type] = []
            query_status[record_type] = ("error", str(error))

    return dns_records, query_status


def get_cname_records(hostname):
    """Collect CNAME evidence for a candidate that lacks IPv4 resolution."""
    try:
        answers = dns.resolver.resolve(
            hostname,
            "CNAME",
            lifetime=5
        )
        return (
            [str(answer) for answer in answers],
            ("success", None),
        )

    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return [], ("no_answer", None)

    except dns.exception.DNSException as error:
        return [], ("error", str(error))


# PASSIVE SUBDOMAIN DISCOVERY
def get_passive_subdomains(domain):
    url = "https://crt.sh/"
    passive_subdomains = set()

    print("\n[*] Searching Certificate Transparency logs...\n")

    try:
        response = requests.get(
            url,
            params={"q": f"%.{domain}", "output": "json"},
            timeout=20
        )
        response.raise_for_status()
        certificates = response.json()

        for certificate in certificates:
            names = certificate.get("name_value", "").splitlines()

            for name in names:
                name = name.strip().lower()

                if name.startswith("*."):
                    name = name[2:]

                if name.endswith("." + domain):
                    passive_subdomains.add(name)

        print(
            f"[+] Passive discovery found "
            f"{len(passive_subdomains)} unique names."
        )

    except requests.RequestException as error:
        print(f"[-] CT lookup failed: {error}")

    except ValueError:
        print("[-] Could not parse CT response.")

    return passive_subdomains


# CHECK FOR WILDCARD DNS
def check_wildcard_dns(domain):
    wildcard_ips = set()
    wildcard_ip_counts = {}
    wildcard_responses = 0
    probe_count = 5

    print("\n[*] Checking for wildcard DNS...\n")

    for _ in range(probe_count):
        random_label = secrets.token_hex(6)
        random_subdomain = f"{random_label}.{domain}"

        try:
            ip = socket.gethostbyname(random_subdomain)
            wildcard_ips.add(ip)
            wildcard_ip_counts[ip] = wildcard_ip_counts.get(ip, 0) + 1
            wildcard_responses += 1

            print(
                f"[!] Random hostname resolved: "
                f"{random_subdomain} -> {ip}"
            )

        except socket.gaierror:
            print(
                f"[-] Random hostname did not resolve: "
                f"{random_subdomain}"
            )

    consistent_ips = [
        ip for ip, count in wildcard_ip_counts.items()
        if count >= 2
    ]

    wildcard_detected = (
        wildcard_responses >= 3
        and len(consistent_ips) > 0
    )

    if wildcard_detected:
        print("\n[!] Possible wildcard DNS detected.")
        print(f"[!] Repeated IP addresses: {consistent_ips}")

    elif wildcard_responses >= 3:
        print("\n[!] Multiple random hostnames resolved.")
        print("[!] No consistent IP pattern was found.")

    else:
        print("\n[+] Insufficient evidence of wildcard DNS.")

    return wildcard_ips, wildcard_detected


# NORMALISE AND VALIDATE TARGET
def normalise_domain(user_input):
    user_input = user_input.strip()

    if not user_input:
        raise ValueError("A target domain is required.")

    if "://" not in user_input:
        user_input = "http://" + user_input

    parsed = urlparse(user_input)
    domain = parsed.hostname

    if domain:
        domain = domain.lower()

        if domain.startswith("www."):
            domain = domain[4:]

    domain_pattern = (
        r"^(?=.{1,253}$)"
        r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}"
        r"[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
    )

    if not domain or not re.fullmatch(domain_pattern, domain):
        raise ValueError("Invalid domain format.")

    return domain


# RUN A COMPLETE RECONNAISSANCE SCAN
def run_scan(domain):
    if not WORDLIST_PATH.is_file():
        print("[-] Error: wordlist.txt was not found.")
        return 1

    print(f"\n[+] Target domain: {domain}")

    # Collect root-domain DNS records.
    print("\n[*] Collecting DNS records...\n")
    dns_records, dns_query_status = get_dns_records(domain)

    for record_type, records in dns_records.items():
        status, error_message = dns_query_status[record_type]
        print(f"[{record_type}]")

        if status == "success":
            for record in records:
                print(f"    {record}")
        elif status == "no_answer":
            print("    No records returned.")
        else:
            print(f"    Query failed: {error_message}")

    # Passive discovery and wildcard assessment.
    passive_subdomains = get_passive_subdomains(domain)
    wildcard_ips, wildcard_detected = check_wildcard_dns(domain)

    # Combine passive and wordlist candidates, preserving their sources.
    candidate_sources = {}

    for subdomain in passive_subdomains:
        candidate_sources.setdefault(subdomain, set()).add("CT")

    with open(WORDLIST_PATH, "r", encoding="utf-8") as file:
        for line in file:
            label = line.strip()

            if not label or label.startswith("#"):
                continue

            if not re.fullmatch(r"[a-zA-Z0-9-]+", label):
                print(f"[-] Skipping invalid wordlist entry: {label}")
                continue

            subdomain = f"{label}.{domain}"
            candidate_sources.setdefault(subdomain, set()).add("Wordlist")

    print(
        f"\n[*] Total unique candidates: "
        f"{len(candidate_sources)}"
    )

    # Resolve candidates and check HTTP/HTTPS.
    found_subdomains = []
    unresolved_cname_observations = []
    print("\n[*] Starting subdomain verification...\n")

    for subdomain in sorted(candidate_sources):
        try:
            ip = socket.gethostbyname(subdomain)

            possible_wildcard = (
                wildcard_detected and ip in wildcard_ips
            )

            result = {
                "subdomain": subdomain,
                "ip": ip,
                "http": "No response",
                "https": "No response",
                "source": ", ".join(
                    sorted(candidate_sources[subdomain])
                ),
                "wildcard": possible_wildcard
            }
            found_subdomains.append(result)

            if possible_wildcard:
                print(
                    f"[?] Possible wildcard response: "
                    f"{subdomain} -> {ip}"
                )
            else:
                print(f"[+] Resolved: {subdomain} -> {ip}")

            for protocol in ["http", "https"]:
                url = f"{protocol}://{subdomain}"

                try:
                    response = requests.get(
                        url,
                        timeout=3,
                        allow_redirects=True
                    )
                    status = response.status_code

                    if protocol == "http":
                        result["http"] = status
                    else:
                        result["https"] = status

                    print(f"    [WEB] {url} -> Status: {status}")

                except requests.RequestException:
                    print(f"    [WEB] {url} -> No response")

        except socket.gaierror:
            cname_records, cname_status = get_cname_records(subdomain)

            if cname_records:
                unresolved_cname_observations.append({
                    "hostname": subdomain,
                    "records": cname_records,
                    "status": cname_status,
                })
                print(
                    f"[-] No IPv4 resolution, but CNAME evidence was "
                    f"preserved: {subdomain}"
                )
            else:
                print(f"[-] Not resolved: {subdomain}")

    # Save scan and DNS observations.
    scan_time = datetime.now().astimezone()
    scan_time_text = scan_time.strftime("%Y-%m-%d %H:%M:%S %Z")

    print("\n[*] Saving scan history and DNS observations...\n")

    scan_id = save_scan(
        domain,
        scan_time_text,
        found_subdomains
    )

    save_dns_observations(
        scan_id,
        domain,
        dns_records,
        dns_query_status
    )

    for result in found_subdomains:
        hostname = result["subdomain"]
        print(f"[*] Collecting DNS records for {hostname}")

        hostname_dns_records, hostname_query_status = (
            get_dns_records(hostname)
        )

        save_dns_observations(
            scan_id,
            hostname,
            hostname_dns_records,
            hostname_query_status
        )

    # Preserve CNAME observations even when a candidate has no IPv4 address.
    for observation in unresolved_cname_observations:
        save_dns_observations(
            scan_id,
            observation["hostname"],
            {"CNAME": observation["records"]},
            {"CNAME": observation["status"]},
        )

    # Write the human-readable report.
    with open(RESULTS_PATH, "w", encoding="utf-8") as output:
        output.write(f"Scan Date: {scan_time_text}\n")
        output.write("=" * 70 + "\n")

        output.write("\nDNS RECORDS\n")
        output.write("-" * 70 + "\n")

        for record_type, records in dns_records.items():
            status, error_message = dns_query_status[record_type]
            output.write(f"\n{record_type} Records:\n")

            if status == "success":
                if records:
                    for record in records:
                        output.write(f"  {record}\n")
                else:
                    output.write("  Query succeeded; no values returned.\n")
            elif status == "no_answer":
                output.write("  No records returned.\n")
            else:
                output.write(f"  Query failed: {error_message}\n")

        output.write("\nPASSIVE DISCOVERIES (CT LOGS)\n")
        output.write("-" * 70 + "\n")

        if passive_subdomains:
            for subdomain in sorted(passive_subdomains):
                output.write(f"{subdomain}\n")
        else:
            output.write("No passive discoveries returned.\n")

        output.write("\nVERIFIED SUBDOMAINS\n")
        output.write("-" * 70 + "\n")
        output.write(
            "SUBDOMAIN | IP ADDRESS | HTTP | HTTPS | SOURCE | WILDCARD\n"
        )
        output.write("-" * 70 + "\n")

        for result in found_subdomains:
            output.write(
                f"{result['subdomain']} | "
                f"{result['ip']} | "
                f"{result['http']} | "
                f"{result['https']} | "
                f"{result['source']} | "
                f"{result['wildcard']}\n"
            )

    print(f"\n[+] Results saved to {RESULTS_PATH}")
    print(f"[+] Database scan ID: {scan_id}")
    print(f"[+] Resolved subdomains: {len(found_subdomains)}")
    print("[+] Scan completed.")

    return 0



def run_provider_analysis(domain):
    snapshot = get_latest_dns_snapshot(domain)

    if snapshot is None:
        print("[-] No stored scan exists for this domain.")
        return 0

    if not snapshot["hostnames"]:
        print("[-] The latest scan contains no stored DNS observations.")
        return 0

    cname_hints = {}
    for hostname, targets in snapshot["cname_records"].items():
        hints = identify_cname_providers(targets)
        if hints:
            cname_hints[hostname] = hints

    external = run_cdncheck(snapshot["hostnames"])

    print("\n========== CDN / CLOUD / WAF ANALYSIS ==========")
    print(f"Domain: {domain}")
    print(f"Scan: #{snapshot['scan_id']} ({snapshot['scan_time']})")

    if not external["available"]:
        print(
            "\n[?] cdncheck is not installed. Showing CNAME-based "
            "provider hints only."
        )
    elif external["errors"]:
        print("\n[?] cdncheck reported one or more errors:")
        for error in external["errors"]:
            print(f"    {error}")

    external_matches = external["detections"]
    hostnames = sorted(set(cname_hints) | set(external_matches))

    if not hostnames:
        print("\n[=] No provider matches or CNAME hints were identified.")

    for hostname in hostnames:
        print(f"\nHostname: {hostname}")

        for hint in cname_hints.get(hostname, []):
            print(
                f"    [CNAME hint] {hint['provider']} "
                f"({hint['category']}) via {hint['matched_target']}"
            )

        for match in external_matches.get(hostname, []):
            print(
                f"    [cdncheck] {match['provider']} "
                f"({match['category']})"
            )

    print(
        "\n[!] Provider identification is contextual evidence. "
        "A CDN/cloud match does not establish the origin IP, "
        "resource ownership, or a security vulnerability."
    )
    print("\n================================================")
    return 0


def load_cloudflare_records(domain):
    """Retrieve read-only records, discovering the zone from the domain."""
    api_token, configured_zone_id = get_cloudflare_credentials()

    # An explicit zone ID is an optional override. By default, discover the
    # exact zone name through Cloudflare's read-only List Zones endpoint.
    zone_id = configured_zone_id or find_zone_id_by_name(
        domain,
        api_token,
    )
    zone_records = fetch_zone_records(api_token, zone_id)
    return filter_records_for_domain(zone_records, domain)


def run_cloudflare_dns_analysis(domain):
    try:
        records = load_cloudflare_records(domain)
    except CloudflareAPIError as error:
        print(f"[-] Cloudflare DNS inventory unavailable: {error}")
        return 1

    print("\n========== CLOUDFLARE DNS INVENTORY ==========")
    print(f"Domain: {domain}")
    print("Source: Cloudflare DNS Records API (read-only)")

    if not records:
        print(
            "\n[=] No records for this domain were returned. "
            "Check that CLOUDFLARE_ZONE_ID identifies the correct zone."
        )
        print("\n==============================================")
        return 0

    for record in sorted(
        records,
        key=lambda item: (
            item["name"].lower(),
            item["type"],
            str(item.get("content") or ""),
        ),
    ):
        content = record.get("content")
        print(f"\nHostname: {record['name']}")
        print(f"    Type: {record['type']}")
        print(f"    Content: {content if content is not None else '(not supplied)'}")

        if record.get("proxied") is not None:
            print(f"    Cloudflare proxy: {'enabled' if record['proxied'] else 'disabled'}")

        ttl = record.get("ttl")
        if ttl is not None:
            print(f"    TTL: {'Automatic' if ttl == 1 else ttl}")

    print(f"\n[+] Records retrieved: {len(records)}")
    print("\n==============================================")
    return 0


def run_takeover_analysis(domain, use_cloudflare=False):
    proxied_by_hostname = {}

    if use_cloudflare:
        try:
            records = load_cloudflare_records(domain)
        except CloudflareAPIError as error:
            print(f"[-] Cloudflare DNS inventory unavailable: {error}")
            return 1

        observations = [
            {
                "hostname": record["name"],
                "cname_target": record["content"],
            }
            for record in records
            if (
                record["type"] == "CNAME"
                and isinstance(record.get("content"), str)
                and record["content"].strip()
            )
        ]
        proxied_by_hostname = {
            record["name"]: record.get("proxied")
            for record in records
            if record["type"] == "CNAME"
        }
        source_description = "Cloudflare zone DNS inventory (live API)"
        scan_description = "Live Cloudflare zone inventory"
    else:
        snapshot = get_latest_dns_snapshot(domain)

        if snapshot is None:
            print("[-] No stored scan exists for this domain.")
            return 0

        observations = snapshot["cname_observations"]
        source_description = "Public DNS observations from stored scan"
        scan_description = (
            f"Scan: #{snapshot['scan_id']} ({snapshot['scan_time']})"
        )

    if not observations:
        print(
            "[=] No CNAME observations are available from "
            + ("the Cloudflare zone inventory." if use_cloudflare else "the latest scan.")
        )
        return 0

    findings = detect_takeover_candidates(observations)

    print("\n========== SUBDOMAIN TAKEOVER CANDIDATES ==========")
    print(f"Domain: {domain}")
    print(f"Source: {source_description}")
    print(scan_description)

    if not findings:
        print("\n[=] No configured takeover fingerprints matched.")
    else:
        for finding in findings:
            hostname = finding["hostname"]
            print(f"\n[!] Potential takeover: {hostname}")
            print(f"    CNAME target: {finding['cname_target']}")
            print(f"    Service: {finding['service']}")
            print(f"    Evidence: {finding['evidence']}")

            if use_cloudflare:
                proxy_state = proxied_by_hostname.get(hostname)
                if proxy_state is True:
                    print("    Cloudflare proxy: enabled")
                elif proxy_state is False:
                    print("    Cloudflare proxy: disabled")

            print(
                "    Classification: potential takeover; "
                "manual validation required."
            )

    print(
        "\n[!] A fingerprint match is not proof of exploitability. "
        "Do not attempt to claim or modify third-party resources. "
        "Validate within the authorised assessment scope."
    )
    print("\n===================================================")
    return 0


# CLI COMMAND HANDLERS
def run_compare(domain):
    compare_scans(domain)
    return 0


def run_dns_diff(domain):
    compare_dns_observations(domain)
    return 0


def run_ip_changes(domain):
    changes = get_ip_changes(domain)

    if not changes:
        print("\n[=] No confirmed individual IP changes found.")
        return 0

    print("\n========== INDIVIDUAL IP CHANGES ==========")

    for change in changes:
        print(f"\nHostname: {change['hostname']}")
        print(
            f"Scans: #{change['previous_scan_id']} -> "
            f"#{change['current_scan_id']}"
        )

        for ip_address in change["removed_ips"]:
            print(f"    [-] Previous IP: {ip_address}")

        for ip_address in change["added_ips"]:
            print(f"    [+] Current IP:  {ip_address}")

    print("\n===========================================")
    return 0


def run_infrastructure_analysis(domain):
    changes = get_ip_changes(domain)

    previous_ips = sorted({
        ip_address
        for change in changes
        for ip_address in change["removed_ips"]
    })
    provider_context = run_cdncheck(previous_ips) if previous_ips else {
        "available": False,
        "detections": {},
        "errors": [],
    }

    events = group_infrastructure_changes(changes)

    for event in events:
        event["previous_ip_provider_matches"] = (
            provider_context["detections"].get(event["previous_ip"], [])
        )

    if not events:
        print(
            "\n[=] No correlated infrastructure change patterns "
            "were identified."
        )
        return 0

    print("\n========== INFRASTRUCTURE CHANGE ANALYSIS ==========")

    for event_number, event in enumerate(events, start=1):
        print(f"\nEvent {event_number}: {event['event_type']}")
        print(f"Previous shared IP: {event['previous_ip']}")

        if event["previous_ip_provider_matches"]:
            providers = ", ".join(
                f"{item['provider']} ({item['category']})"
                for item in event["previous_ip_provider_matches"]
            )
            print(f"Previous IP provider context: {providers}")
            print(
                "[?] Shared-IP correlation is less specific because "
                "the previous address is associated with shared provider "
                "infrastructure."
            )
        elif not provider_context["available"]:
            print(
                "[?] CDN/cloud provider context unavailable "
                "(install cdncheck for enrichment)."
            )

        print(f"Current IPs: {', '.join(event['current_ips'])}")
        print(f"Affected hostnames: {event['affected_host_count']}")
        print(
            f"Scan pair: #{event['previous_scan_id']} -> "
            f"#{event['current_scan_id']}"
        )

        for item in event["hostname_changes"]:
            print(
                f"    {item['hostname']} -> "
                f"{', '.join(item['current_ips'])}"
            )

    print(
        "\n[!] These are correlated observations, not proof of "
        "a coordinated migration or common ownership."
    )
    print("\n====================================================")
    return 0


def build_argument_parser():
    parser = argparse.ArgumentParser(
        description=(
            "Subdomain reconnaissance and infrastructure change "
            "analysis tool."
        )
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True
    )

    scan_parser = subparsers.add_parser(
        "scan",
        help="Run a new reconnaissance scan."
    )
    scan_parser.add_argument(
        "domain",
        help="Target domain, for example example.com"
    )

    compare_parser = subparsers.add_parser(
        "compare",
        help="Compare the two most recent scans."
    )
    compare_parser.add_argument("domain")

    dns_parser = subparsers.add_parser(
        "dns-diff",
        help="Compare DNS observations between the two latest scans."
    )
    dns_parser.add_argument("domain")

    ip_parser = subparsers.add_parser(
        "ip-changes",
        help="Extract individual A-record IP changes."
    )
    ip_parser.add_argument("domain")

    infrastructure_parser = subparsers.add_parser(
        "infrastructure",
        help="Identify possible correlated infrastructure changes."
    )
    infrastructure_parser.add_argument("domain")

    provider_parser = subparsers.add_parser(
        "providers",
        help="Identify CDN, cloud, and WAF provider context."
    )
    provider_parser.add_argument("domain")

    cloudflare_parser = subparsers.add_parser(
        "cloudflare-dns",
        help="List DNS records from a read-only Cloudflare zone inventory."
    )
    cloudflare_parser.add_argument("domain")

    takeover_parser = subparsers.add_parser(
        "takeover-check",
        help="Check CNAME observations for takeover indicators."
    )
    takeover_parser.add_argument("domain")
    takeover_parser.add_argument(
        "--cloudflare",
        action="store_true",
        help="Use live Cloudflare zone DNS records instead of public DNS observations."
    )

    return parser


def main():
    parser = build_argument_parser()
    args = parser.parse_args()

    try:
        domain = normalise_domain(args.domain)
    except ValueError as error:
        parser.error(str(error))

    initialise_database()

    if args.command == "scan":
        return run_scan(domain)

    if args.command == "compare":
        return run_compare(domain)

    if args.command == "dns-diff":
        return run_dns_diff(domain)

    if args.command == "ip-changes":
        return run_ip_changes(domain)

    if args.command == "infrastructure":
        return run_infrastructure_analysis(domain)

    if args.command == "providers":
        return run_provider_analysis(domain)

    if args.command == "cloudflare-dns":
        return run_cloudflare_dns_analysis(domain)

    if args.command == "takeover-check":
        return run_takeover_analysis(
            domain,
            use_cloudflare=args.cloudflare,
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
