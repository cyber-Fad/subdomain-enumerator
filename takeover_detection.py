"""Conservative subdomain-takeover candidate checks.

This module implements a deliberately small, curated subset of provider
fingerprints. A result is a candidate for manual validation, not proof of
takeover or permission to claim the third-party resource.
"""

# Selected provider fingerprints are adapted from EdOverflow/can-i-take-over-xyz.
# Source: https://github.com/EdOverflow/can-i-take-over-xyz
# License: CC BY 4.0 - https://creativecommons.org/licenses/by/4.0/

import dns.exception
import dns.resolver
import requests


# Curated from provider fingerprints maintained by EdOverflow's
# can-i-take-over-xyz project. Only entries with useful CNAME fingerprints and
# a documented dangling-resource signal are included here.
TAKEOVER_FINGERPRINTS = (
    {
        "service": "AWS/Elastic Beanstalk",
        "cname_suffixes": ("elasticbeanstalk.com",),
        "mode": "nxdomain",
    },
    {
        "service": "Discourse",
        "cname_suffixes": ("trydiscourse.com",),
        "mode": "nxdomain",
    },
    {
        "service": "Microsoft Azure",
        "cname_suffixes": (
            "azurewebsites.net",
            "cloudapp.azure.com",
            "cloudapp.net",
            "azure-api.net",
        ),
        "mode": "nxdomain",
    },
    {
        "service": "AWS/S3",
        "cname_suffixes": ("s3.amazonaws.com",),
        "mode": "body",
        "body_markers": ("The specified bucket does not exist",),
    },
)


def _normalise_name(value):
    return str(value).strip().lower().rstrip(".")


def _matches_suffix(target, suffix):
    target = _normalise_name(target)
    suffix = _normalise_name(suffix)
    return bool(target and suffix) and (
        target == suffix or target.endswith("." + suffix)
    )


def resolve_cname_target(target, lifetime=5):
    """Return resolves, nxdomain, no_answer, or error for a CNAME target."""
    saw_no_answer = False

    for record_type in ("A", "AAAA"):
        try:
            dns.resolver.resolve(target, record_type, lifetime=lifetime)
            return "resolves"
        except dns.resolver.NXDOMAIN:
            return "nxdomain"
        except dns.resolver.NoAnswer:
            saw_no_answer = True
        except dns.exception.DNSException:
            return "error"

    return "no_answer" if saw_no_answer else "error"


def fetch_hostname_response(hostname, timeout=5):
    """Return (HTTP status, response body), keeping TLS verification enabled."""
    for scheme in ("https", "http"):
        try:
            response = requests.get(
                f"{scheme}://{hostname}",
                timeout=timeout,
                allow_redirects=True,
            )
            return response.status_code, response.text or ""
        except requests.RequestException:
            continue

    return None, ""


def detect_takeover_candidates(
    cname_observations,
    resolve_target=None,
    fetch_hostname=None,
):
    """Identify provider-specific dangling-resource indicators.

    cname_observations is an iterable of dictionaries containing hostname
    and cname_target. Callbacks are injectable to keep tests deterministic.
    """
    resolve = resolve_target or resolve_cname_target
    fetch = fetch_hostname or fetch_hostname_response

    findings = []
    seen = set()

    for observation in cname_observations:
        hostname = observation.get("hostname", "")
        target = observation.get("cname_target", "")
        if not hostname or not target:
            continue

        for fingerprint in TAKEOVER_FINGERPRINTS:
            if not any(
                _matches_suffix(target, suffix)
                for suffix in fingerprint["cname_suffixes"]
            ):
                continue

            identity = (
                _normalise_name(hostname),
                _normalise_name(target),
                fingerprint["service"],
            )
            if identity in seen:
                continue
            seen.add(identity)

            evidence = None

            if fingerprint["mode"] == "nxdomain":
                state = resolve(target)
                if state == "nxdomain":
                    evidence = (
                        "The CNAME target returned NXDOMAIN. "
                        "Provider-specific ownership conditions still require "
                        "manual validation."
                    )

            elif fingerprint["mode"] == "body":
                status_code, body = fetch(hostname)
                body_lower = body.lower()
                if any(
                    marker.lower() in body_lower
                    for marker in fingerprint["body_markers"]
                ):
                    evidence = (
                        f"The HTTP response matched a known "
                        f"{fingerprint['service']} missing-resource "
                        f"fingerprint (status: {status_code})."
                    )

            if evidence:
                findings.append({
                    "hostname": hostname,
                    "cname_target": target,
                    "service": fingerprint["service"],
                    "classification": "potential_takeover",
                    "evidence": evidence,
                })

    return findings
