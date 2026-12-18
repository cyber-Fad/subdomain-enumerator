import sqlite3
from pathlib import Path


# DATABASE LOCATION
BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = BASE_DIR / "scan_history.db"


# DNS QUERY OUTCOMES THAT ARE SAFE TO COMPARE
COMPARABLE_DNS_STATUSES = {"success", "no_answer"}


# CREATE DATABASE TABLES
def initialise_database():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.execute("PRAGMA foreign_keys = ON")
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            scan_id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL,
            scan_time TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS subdomains (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            subdomain TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            source TEXT,
            http_status TEXT,
            https_status TEXT,
            FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS dns_observations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            hostname TEXT NOT NULL,
            record_type TEXT NOT NULL,
            record_value TEXT NOT NULL,
            FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS dns_query_status (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            hostname TEXT NOT NULL,
            record_type TEXT NOT NULL,
            status TEXT NOT NULL,
            error_message TEXT,
            FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
        )
    """)

    connection.commit()
    connection.close()
    print("[+] Database initialised successfully.")


# SAVE A SCAN AND ITS SUBDOMAINS
def save_scan(domain, scan_time, found_subdomains):
    connection = sqlite3.connect(DATABASE_PATH)
    connection.execute("PRAGMA foreign_keys = ON")
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO scans (domain, scan_time)
        VALUES (?, ?)
    """, (domain, scan_time))

    scan_id = cursor.lastrowid

    for result in found_subdomains:
        cursor.execute("""
            INSERT INTO subdomains (
                scan_id, subdomain, ip_address,
                source, http_status, https_status
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            scan_id,
            result["subdomain"],
            result["ip"],
            result["source"],
            str(result["http"]),
            str(result["https"])
        ))

    connection.commit()
    connection.close()
    print(f"[+] Scan #{scan_id} saved to database.")
    return scan_id


# SAVE DNS OBSERVATIONS AND QUERY STATUS
def save_dns_observations(
    scan_id,
    hostname,
    dns_records,
    query_status=None
):
    connection = sqlite3.connect(DATABASE_PATH)
    connection.execute("PRAGMA foreign_keys = ON")
    cursor = connection.cursor()

    for record_type, records in dns_records.items():
        for record_value in records:
            cursor.execute("""
                INSERT INTO dns_observations (
                    scan_id, hostname, record_type, record_value
                )
                VALUES (?, ?, ?, ?)
            """, (
                scan_id,
                hostname,
                record_type,
                record_value
            ))

        if query_status is None:
            status, error_message = "unknown", None
        else:
            status, error_message = query_status.get(
                record_type,
                ("unknown", "No query status was supplied.")
            )

        cursor.execute("""
            INSERT INTO dns_query_status (
                scan_id, hostname, record_type,
                status, error_message
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            scan_id,
            hostname,
            record_type,
            status,
            error_message
        ))

    connection.commit()
    connection.close()
    print(
        f"[+] DNS observations and query status saved for {hostname}."
    )


# GET THE TWO MOST RECENT SCANS FOR A DOMAIN
def _get_latest_scan_pair(cursor, domain):
    cursor.execute("""
        SELECT scan_id, scan_time
        FROM scans
        WHERE domain = ?
        ORDER BY scan_id DESC
        LIMIT 2
    """, (domain,))

    scans = cursor.fetchall()

    if len(scans) < 2:
        return None

    return scans[1], scans[0]


# LOAD DNS QUERY STATUSES FOR ONE SCAN
def _load_dns_statuses(cursor, scan_id):
    cursor.execute("""
        SELECT hostname, record_type, status, error_message
        FROM dns_query_status
        WHERE scan_id = ?
    """, (scan_id,))

    statuses = {}

    for hostname, record_type, status, error_message in cursor.fetchall():
        statuses[(hostname, record_type)] = (status, error_message)

    return statuses


# LOAD DNS VALUES FOR ONE SCAN, GROUPED BY HOSTNAME AND RECORD TYPE
def _load_dns_values(cursor, scan_id):
    cursor.execute("""
        SELECT hostname, record_type, record_value
        FROM dns_observations
        WHERE scan_id = ?
    """, (scan_id,))

    records = {}

    for hostname, record_type, record_value in cursor.fetchall():
        records.setdefault((hostname, record_type), set()).add(record_value)

    return records


def _scan_metadata(scan_pair):
    (previous_scan_id, previous_time), (
        current_scan_id, current_time
    ) = scan_pair

    return {
        "previous_scan_id": previous_scan_id,
        "current_scan_id": current_scan_id,
        "previous_scan_time": previous_time,
        "current_scan_time": current_time,
    }


# COMPARE THE TWO MOST RECENT SCANS
def compare_scans(domain):
    connection = sqlite3.connect(DATABASE_PATH)
    cursor = connection.cursor()

    try:
        scan_pair = _get_latest_scan_pair(cursor, domain)

        if scan_pair is None:
            print("[-] Not enough scan history to compare.")
            return None

        metadata = _scan_metadata(scan_pair)
        previous_scan_id = metadata["previous_scan_id"]
        current_scan_id = metadata["current_scan_id"]

        cursor.execute("""
            SELECT DISTINCT subdomain
            FROM subdomains
            WHERE scan_id = ?
        """, (previous_scan_id,))
        previous_hosts = {row[0] for row in cursor.fetchall()}

        cursor.execute("""
            SELECT DISTINCT subdomain
            FROM subdomains
            WHERE scan_id = ?
        """, (current_scan_id,))
        current_hosts = {row[0] for row in cursor.fetchall()}

        previous_statuses = _load_dns_statuses(cursor, previous_scan_id)
        current_statuses = _load_dns_statuses(cursor, current_scan_id)
        previous_dns = _load_dns_values(cursor, previous_scan_id)
        current_dns = _load_dns_values(cursor, current_scan_id)

    finally:
        connection.close()

    new_subdomains = []
    for hostname in sorted(current_hosts - previous_hosts):
        new_subdomains.append({
            "hostname": hostname,
            "current_ips": sorted(
                current_dns.get((hostname, "A"), set())
            )
        })

    missing_subdomains = sorted(previous_hosts - current_hosts)
    ip_changes = []

    all_keys = set(previous_dns) | set(current_dns)

    for hostname, record_type in sorted(all_keys):
        if record_type != "A":
            continue

        if hostname not in previous_hosts or hostname not in current_hosts:
            continue

        key = (hostname, record_type)
        old_status = previous_statuses.get(
            key, ("unknown", None)
        )[0]
        new_status = current_statuses.get(
            key, ("unknown", None)
        )[0]

        if (
            old_status not in COMPARABLE_DNS_STATUSES
            or new_status not in COMPARABLE_DNS_STATUSES
        ):
            continue

        old_ips = previous_dns.get(key, set())
        new_ips = current_dns.get(key, set())
        added_ips = sorted(new_ips - old_ips)
        removed_ips = sorted(old_ips - new_ips)

        if added_ips or removed_ips:
            ip_changes.append({
                "hostname": hostname,
                "removed_ips": removed_ips,
                "added_ips": added_ips,
            })

    result = {
        "domain": domain,
        **metadata,
        "new_subdomains": new_subdomains,
        "missing_subdomains": missing_subdomains,
        "ip_changes": ip_changes,
    }

    print("\n========== SCAN COMPARISON ==========")
    print(f"Domain: {domain}")
    print(
        f"Previous scan: #{metadata['previous_scan_id']} "
        f"({metadata['previous_scan_time']})"
    )
    print(
        f"Current scan:  #{metadata['current_scan_id']} "
        f"({metadata['current_scan_time']})"
    )

    changes_found = False

    for item in new_subdomains:
        changes_found = True
        print(f"\n[+] New subdomain discovered: {item['hostname']}")
        for ip_address in item["current_ips"]:
            print(f"    Current IP: {ip_address}")

    for hostname in missing_subdomains:
        changes_found = True
        print(f"\n[-] Subdomain no longer observed: {hostname}")

    for change in ip_changes:
        changes_found = True
        print(f"\n[!] A RECORD CHANGES: {change['hostname']}")

        for ip_address in change["removed_ips"]:
            print(f"    [-] No longer observed: {ip_address}")

        for ip_address in change["added_ips"]:
            print(f"    [+] Newly observed:     {ip_address}")

    if not changes_found:
        print("\n[=] No confirmed changes detected.")

    print(
        "\n[!] DNS changes are only compared where both scans have "
        "a successful or valid no-answer query status."
    )
    print("\n=====================================")

    return result


# EXTRACT MULTI-IP-AWARE CHANGES
def get_ip_changes(domain):
    connection = sqlite3.connect(DATABASE_PATH)
    cursor = connection.cursor()

    try:
        scan_pair = _get_latest_scan_pair(cursor, domain)

        if scan_pair is None:
            print("[-] Not enough scan history to extract changes.")
            return []

        metadata = _scan_metadata(scan_pair)
        previous_scan_id = metadata["previous_scan_id"]
        current_scan_id = metadata["current_scan_id"]

        previous_statuses = _load_dns_statuses(cursor, previous_scan_id)
        current_statuses = _load_dns_statuses(cursor, current_scan_id)
        previous_dns = _load_dns_values(cursor, previous_scan_id)
        current_dns = _load_dns_values(cursor, current_scan_id)

    finally:
        connection.close()

    changes = []

    all_hostnames = {
        hostname
        for hostname, record_type in (
            set(previous_statuses) | set(current_statuses)
        )
        if record_type == "A"
    }

    for hostname in sorted(all_hostnames):
        key = (hostname, "A")
        old_status = previous_statuses.get(
            key, ("unknown", None)
        )[0]
        new_status = current_statuses.get(
            key, ("unknown", None)
        )[0]

        if (
            old_status not in COMPARABLE_DNS_STATUSES
            or new_status not in COMPARABLE_DNS_STATUSES
        ):
            continue

        old_ips = previous_dns.get(key, set())
        new_ips = current_dns.get(key, set())
        removed_ips = sorted(old_ips - new_ips)
        added_ips = sorted(new_ips - old_ips)

        if removed_ips or added_ips:
            changes.append({
                "hostname": hostname,
                "removed_ips": removed_ips,
                "added_ips": added_ips,
                **metadata,
            })

    return changes


# GROUP RELATED INFRASTRUCTURE CHANGES
def group_infrastructure_changes(changes):
    grouped_by_transition = {}

    for change in changes:
        # Only complete old-to-new transitions can support this correlation.
        if not change.get("removed_ips") or not change.get("added_ips"):
            continue

        required_fields = (
            "previous_scan_id",
            "current_scan_id",
            "hostname",
        )
        if any(field not in change for field in required_fields):
            continue

        previous_scan_id = change["previous_scan_id"]
        current_scan_id = change["current_scan_id"]

        if previous_scan_id == current_scan_id:
            continue

        hostname = change["hostname"]

        for previous_ip in change["removed_ips"]:
            group_key = (
                previous_scan_id,
                current_scan_id,
                previous_ip,
            )

            grouped_by_transition.setdefault(group_key, {})
            grouped_by_transition[group_key].setdefault(hostname, set())
            grouped_by_transition[group_key][hostname].update(
                change["added_ips"]
            )

    events = []

    for group_key, hostname_changes in grouped_by_transition.items():
        previous_scan_id, current_scan_id, previous_ip = group_key
        hostnames = sorted(hostname_changes)

        if len(hostnames) < 2:
            continue

        all_current_ips = sorted({
            ip_address
            for ip_addresses in hostname_changes.values()
            for ip_address in ip_addresses
        })

        event_type = (
            "same_ip_transition"
            if len(all_current_ips) == 1
            else "shared_source_ip"
        )

        first_change = next(
            change for change in changes
            if change.get("previous_scan_id") == previous_scan_id
            and change.get("current_scan_id") == current_scan_id
            and change.get("hostname") == hostnames[0]
            and previous_ip in change.get("removed_ips", [])
        )

        events.append({
            "event_type": event_type,
            "previous_ip": previous_ip,
            "current_ips": all_current_ips,
            "hostnames": hostnames,
            "hostname_changes": [
                {
                    "hostname": hostname,
                    "current_ips": sorted(hostname_changes[hostname]),
                }
                for hostname in hostnames
            ],
            "affected_host_count": len(hostnames),
            "previous_scan_id": previous_scan_id,
            "current_scan_id": current_scan_id,
            "previous_scan_time": first_change["previous_scan_time"],
            "current_scan_time": first_change["current_scan_time"],
        })

    return events


# COMPARE ALL DNS OBSERVATIONS BETWEEN TWO SCANS
def compare_dns_observations(domain):
    connection = sqlite3.connect(DATABASE_PATH)
    cursor = connection.cursor()

    try:
        scan_pair = _get_latest_scan_pair(cursor, domain)

        if scan_pair is None:
            print("[-] Not enough scan history to compare DNS records.")
            return None

        metadata = _scan_metadata(scan_pair)
        previous_scan_id = metadata["previous_scan_id"]
        current_scan_id = metadata["current_scan_id"]

        previous_statuses = _load_dns_statuses(cursor, previous_scan_id)
        current_statuses = _load_dns_statuses(cursor, current_scan_id)
        previous_records = _load_dns_values(cursor, previous_scan_id)
        current_records = _load_dns_values(cursor, current_scan_id)

    finally:
        connection.close()

    added_records = []
    removed_records = []
    skipped_queries = []

    # Compare only hostname/type pairs queried in both scans.
    common_keys = set(previous_statuses) & set(current_statuses)

    for key in sorted(common_keys):
        old_status = previous_statuses[key][0]
        new_status = current_statuses[key][0]

        if (
            old_status not in COMPARABLE_DNS_STATUSES
            or new_status not in COMPARABLE_DNS_STATUSES
        ):
            skipped_queries.append({
                "hostname": key[0],
                "record_type": key[1],
                "previous_status": old_status,
                "current_status": new_status,
            })
            continue

        old_values = previous_records.get(key, set())
        new_values = current_records.get(key, set())

        for value in sorted(new_values - old_values):
            added_records.append({
                "hostname": key[0],
                "record_type": key[1],
                "value": value,
            })

        for value in sorted(old_values - new_values):
            removed_records.append({
                "hostname": key[0],
                "record_type": key[1],
                "value": value,
            })

    result = {
        "domain": domain,
        **metadata,
        "added_records": added_records,
        "removed_records": removed_records,
        "skipped_queries": skipped_queries,
    }

    print("\n========== DNS CHANGE ANALYSIS ==========")
    print(f"Domain: {domain}")
    print(
        f"Previous scan: #{metadata['previous_scan_id']} "
        f"({metadata['previous_scan_time']})"
    )
    print(
        f"Current scan:  #{metadata['current_scan_id']} "
        f"({metadata['current_scan_time']})"
    )

    if not added_records and not removed_records:
        print("\n[=] No confirmed DNS observation changes detected.")

    if added_records:
        print("\n[+] NEW DNS OBSERVATIONS")
        for item in added_records:
            print(f"\n    Hostname: {item['hostname']}")
            print(f"    Type:     {item['record_type']}")
            print(f"    Value:    {item['value']}")

    if removed_records:
        print("\n[-] DNS OBSERVATIONS NO LONGER PRESENT")
        for item in removed_records:
            print(f"\n    Hostname: {item['hostname']}")
            print(f"    Type:     {item['record_type']}")
            print(f"    Value:    {item['value']}")

    if skipped_queries:
        print(
            f"\n[?] Skipped {len(skipped_queries)} hostname/record-type "
            "comparisons because at least one query was unsuccessful "
            "or its status is unknown."
        )

    print("\n=========================================")
    return result



# LOAD THE LATEST STORED DNS SNAPSHOT FOR PROVIDER AND TAKEOVER ANALYSIS
def get_latest_dns_snapshot(domain):
    """Return DNS observations from the latest scan for one domain.

    CNAME observations are retained even when the hostname has no IPv4
    address, allowing later analysis of unresolved aliases.
    """
    connection = sqlite3.connect(DATABASE_PATH)
    cursor = connection.cursor()

    try:
        cursor.execute("""
            SELECT scan_id, scan_time
            FROM scans
            WHERE domain = ?
            ORDER BY scan_id DESC
            LIMIT 1
        """, (domain,))
        scan = cursor.fetchone()

        if scan is None:
            return None

        scan_id, scan_time = scan

        cursor.execute("""
            SELECT hostname, record_type, record_value
            FROM dns_observations
            WHERE scan_id = ?
              AND record_type IN ('A', 'AAAA', 'CNAME')
            ORDER BY hostname, record_type, record_value
        """, (scan_id,))

        records = {}
        for hostname, record_type, record_value in cursor.fetchall():
            records.setdefault(hostname, {}).setdefault(
                record_type, set()
            ).add(record_value)

    finally:
        connection.close()

    cname_records = {
        hostname: sorted(values.get("CNAME", set()))
        for hostname, values in records.items()
        if values.get("CNAME")
    }

    cname_observations = [
        {
            "hostname": hostname,
            "cname_target": target,
        }
        for hostname, targets in sorted(cname_records.items())
        for target in targets
    ]

    ip_addresses = {
        hostname: {
            record_type: sorted(values.get(record_type, set()))
            for record_type in ("A", "AAAA")
        }
        for hostname, values in records.items()
    }

    return {
        "domain": domain,
        "scan_id": scan_id,
        "scan_time": scan_time,
        "hostnames": sorted(records),
        "cname_records": cname_records,
        "cname_observations": cname_observations,
        "ip_addresses": ip_addresses,
    }


if __name__ == "__main__":
    initialise_database()
