"""Read-only Cloudflare DNS inventory retrieval.

This module only calls Cloudflare GET endpoints. It never creates, updates,
or deletes zones or DNS records.
"""

import os

import requests


API_BASE_URL = "https://api.cloudflare.com/client/v4"
DEFAULT_TIMEOUT = 15
DEFAULT_PAGE_SIZE = 100
ZONE_PAGE_SIZE = 50
MAX_PAGES = 1000


class CloudflareAPIError(Exception):
    """Raised when Cloudflare credentials or API responses are invalid."""


def get_cloudflare_credentials(environ=None):
    """Read the API token and optional explicit zone ID from the environment.

    CLOUDFLARE_ZONE_ID is optional. When absent, the application discovers the
    exact zone by domain using the read-only List Zones endpoint.
    """
    environment = os.environ if environ is None else environ

    api_token = environment.get("CLOUDFLARE_API_TOKEN", "").strip()
    zone_id = environment.get("CLOUDFLARE_ZONE_ID", "").strip() or None

    if not api_token:
        raise CloudflareAPIError(
            "Missing environment variable: CLOUDFLARE_API_TOKEN"
        )

    return api_token, zone_id


def _request_json(http, endpoint, headers, params, timeout):
    try:
        response = http.get(
            endpoint,
            headers=headers,
            params=params,
            timeout=timeout,
        )
        response.raise_for_status()
        payload = response.json()
    except requests.RequestException as error:
        raise CloudflareAPIError(
            f"Cloudflare API request failed: {error}"
        ) from error
    except ValueError as error:
        raise CloudflareAPIError(
            "Cloudflare API returned invalid JSON."
        ) from error

    if not isinstance(payload, dict):
        raise CloudflareAPIError(
            "Cloudflare API returned an unexpected response."
        )

    if payload.get("success") is not True:
        api_errors = payload.get("errors") or []
        messages = [
            item.get("message", "Unknown API error")
            for item in api_errors
            if isinstance(item, dict)
        ]
        detail = "; ".join(messages) if messages else (
            "No error details were supplied."
        )
        raise CloudflareAPIError(
            f"Cloudflare API rejected the request: {detail}"
        )

    return payload


def find_zone_id_by_name(
    domain,
    api_token,
    session=None,
    timeout=DEFAULT_TIMEOUT,
):
    """Find the exact Cloudflare zone matching domain.

    Uses GET /zones?name=<domain>. The token needs Zone Zone Read access for
    the zones it can discover. DNS record retrieval separately requires
    DNS Read.
    """
    normalised_domain = str(domain).strip().lower().rstrip(".")
    if not normalised_domain:
        raise ValueError("A domain is required.")

    if not api_token or not str(api_token).strip():
        raise CloudflareAPIError("A Cloudflare API token is required.")

    http = session or requests
    endpoint = f"{API_BASE_URL}/zones"
    headers = {
        "Authorization": f"Bearer {api_token}",
        "Accept": "application/json",
    }

    matching_zones = []
    page = 1

    while page <= MAX_PAGES:
        payload = _request_json(
            http,
            endpoint,
            headers,
            {
                "name": normalised_domain,
                "page": page,
                "per_page": ZONE_PAGE_SIZE,
            },
            timeout,
        )

        page_zones = payload.get("result")
        if not isinstance(page_zones, list):
            raise CloudflareAPIError(
                "Cloudflare zone lookup did not return a zone list."
            )

        for zone in page_zones:
            if not isinstance(zone, dict):
                continue

            zone_name = str(zone.get("name", "")).strip().lower().rstrip(".")
            zone_id = zone.get("id")

            if zone_name == normalised_domain and zone_id:
                matching_zones.append({
                    "id": str(zone_id),
                    "name": zone_name,
                })

        result_info = payload.get("result_info") or {}
        total_pages = result_info.get("total_pages")

        if isinstance(total_pages, int):
            if page >= total_pages:
                break
        elif len(page_zones) < ZONE_PAGE_SIZE:
            break

        page += 1
    else:
        raise CloudflareAPIError(
            f"Zone lookup pagination safety limit reached ({MAX_PAGES} pages)."
        )

    unique_zones = {zone["id"]: zone for zone in matching_zones}

    if not unique_zones:
        raise CloudflareAPIError(
            f"No Cloudflare zone named '{normalised_domain}' is visible "
            "to this API token. Confirm the domain is in an account covered "
            "by the token and that Zone Zone Read is granted."
        )

    if len(unique_zones) > 1:
        zone_ids = ", ".join(sorted(unique_zones))
        raise CloudflareAPIError(
            f"More than one accessible Cloudflare zone matched "
            f"'{normalised_domain}' ({zone_ids}). Set CLOUDFLARE_ZONE_ID "
            "explicitly to select the intended zone."
        )

    return next(iter(unique_zones.values()))["id"]


def fetch_zone_records(
    api_token,
    zone_id,
    session=None,
    timeout=DEFAULT_TIMEOUT,
    per_page=DEFAULT_PAGE_SIZE,
):
    """Fetch every DNS record from one Cloudflare zone using DNS Read."""
    if not api_token or not str(api_token).strip():
        raise CloudflareAPIError("A Cloudflare API token is required.")

    if not zone_id or not str(zone_id).strip():
        raise CloudflareAPIError("A Cloudflare zone ID is required.")

    if not isinstance(per_page, int) or per_page < 1:
        raise ValueError("per_page must be a positive integer.")

    http = session or requests
    endpoint = f"{API_BASE_URL}/zones/{zone_id}/dns_records"
    headers = {
        "Authorization": f"Bearer {api_token}",
        "Accept": "application/json",
    }

    records = []
    page = 1

    while page <= MAX_PAGES:
        payload = _request_json(
            http,
            endpoint,
            headers,
            {"page": page, "per_page": per_page},
            timeout,
        )

        page_records = payload.get("result")
        if not isinstance(page_records, list):
            raise CloudflareAPIError(
                "Cloudflare API response did not contain a record list."
            )

        for record in page_records:
            if not isinstance(record, dict):
                continue

            name = record.get("name")
            record_type = record.get("type")

            if not isinstance(name, str) or not isinstance(record_type, str):
                continue

            records.append({
                "id": record.get("id"),
                "name": name,
                "type": record_type.upper(),
                "content": record.get("content"),
                "proxied": record.get("proxied"),
                "ttl": record.get("ttl"),
            })

        result_info = payload.get("result_info") or {}
        total_pages = result_info.get("total_pages")

        if isinstance(total_pages, int):
            if page >= total_pages:
                break
        elif len(page_records) < per_page:
            break

        page += 1
    else:
        raise CloudflareAPIError(
            f"DNS record pagination safety limit reached ({MAX_PAGES} pages)."
        )

    return records


def filter_records_for_domain(records, domain):
    """Keep only records at the apex or beneath the requested domain."""
    normalised_domain = str(domain).strip().lower().rstrip(".")
    if not normalised_domain:
        raise ValueError("A domain is required.")

    scoped_records = []

    for record in records:
        name = str(record.get("name", "")).strip().lower().rstrip(".")
        comparable_name = name[2:] if name.startswith("*.") else name

        if (
            comparable_name == normalised_domain
            or comparable_name.endswith("." + normalised_domain)
        ):
            scoped_records.append(record)

    return scoped_records
