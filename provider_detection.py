"""Optional CDN/cloud/WAF enrichment and conservative CNAME provider hints."""

import json
import shutil
import subprocess


# CNAME hints are indicative only. They do not establish ownership or prove
# that an IP address belongs exclusively to the named provider.
CNAME_PROVIDER_HINTS = (
    ("cloudfront.net", "Amazon CloudFront", "cdn"),
    ("fastly.net", "Fastly", "cdn"),
    ("fastlylb.net", "Fastly", "cdn"),
    ("edgesuite.net", "Akamai", "cdn"),
    ("akamaiedge.net", "Akamai", "cdn"),
    ("azureedge.net", "Azure CDN", "cdn"),
    ("azurefd.net", "Azure Front Door", "cdn"),
    ("trafficmanager.net", "Azure Traffic Manager", "cloud"),
    ("azurewebsites.net", "Azure App Service", "cloud"),
    ("cloudapp.azure.com", "Microsoft Azure", "cloud"),
    ("elasticbeanstalk.com", "AWS Elastic Beanstalk", "cloud"),
    ("s3.amazonaws.com", "Amazon S3", "cloud"),
    ("elb.amazonaws.com", "AWS Elastic Load Balancing", "cloud"),
    ("github.io", "GitHub Pages", "hosting"),
    ("herokuapp.com", "Heroku", "hosting"),
    ("trydiscourse.com", "Discourse", "hosting"),
    ("cdn.cloudflare.net", "Cloudflare", "cdn"),
)


def _normalise_name(value):
    return str(value).strip().lower().rstrip(".")


def _matches_suffix(hostname, suffix):
    hostname = _normalise_name(hostname)
    suffix = _normalise_name(suffix)
    return bool(hostname and suffix) and (
        hostname == suffix or hostname.endswith("." + suffix)
    )


def identify_cname_providers(cname_targets):
    """Return conservative provider hints based on observed CNAME targets."""
    hints = {}

    for target in cname_targets:
        normalised_target = _normalise_name(target)
        for suffix, provider, category in CNAME_PROVIDER_HINTS:
            if _matches_suffix(normalised_target, suffix):
                key = (provider, category)
                hints[key] = {
                    "provider": provider,
                    "category": category,
                    "source": "CNAME suffix",
                    "confidence": "hint",
                    "matched_target": normalised_target,
                }

    return [hints[key] for key in sorted(hints)]


def parse_cdncheck_output(output):
    """Parse cdncheck JSONL output into detections keyed by input value."""
    detections = {}

    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue

        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            # Ignore non-JSON diagnostic lines; cdncheck may write status
            # messages alongside result output depending on its version.
            continue

        input_value = item.get("input")
        if not isinstance(input_value, str) or not input_value.strip():
            continue

        matches = []
        for flag, name_field, category in (
            ("cdn", "cdn_name", "cdn"),
            ("cloud", "cloud_name", "cloud"),
            ("waf", "waf_name", "waf"),
        ):
            provider = item.get(name_field)
            if item.get(flag) and isinstance(provider, str) and provider:
                matches.append({
                    "provider": provider,
                    "category": category,
                    "source": "cdncheck",
                    "confidence": "provider database match",
                    "ip": item.get("ip"),
                })

        if matches:
            detections[_normalise_name(input_value)] = matches

    return detections


def run_cdncheck(targets, executable=None, timeout=45, chunk_size=40):
    """Run optional ProjectDiscovery cdncheck against IPs or hostnames.

    The function never raises when cdncheck is missing or a subprocess fails;
    callers can still use the CNAME-only hints.
    """
    binary = executable or shutil.which("cdncheck")
    if not binary:
        return {
            "available": False,
            "detections": {},
            "errors": ["cdncheck executable was not found."],
        }

    unique_targets = sorted({
        str(target).strip()
        for target in targets
        if isinstance(target, str) and target.strip()
    })

    detections = {}
    errors = []

    for offset in range(0, len(unique_targets), max(1, chunk_size)):
        chunk = unique_targets[offset:offset + max(1, chunk_size)]
        command = [
            binary,
            "-i", ",".join(chunk),
            "-j",
            "-silent",
            "-duc",
        ]

        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            errors.append(str(error))
            continue

        detections.update(parse_cdncheck_output(completed.stdout))

        if completed.returncode != 0:
            message = completed.stderr.strip() or (
                f"cdncheck exited with status {completed.returncode}."
            )
            errors.append(message)

    return {
        "available": True,
        "detections": detections,
        "errors": errors,
    }
