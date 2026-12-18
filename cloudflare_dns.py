"""Read-only Cloudflare DNS inventory retrieval.

Only the Cloudflare DNS Records read endpoint is used. This module never
creates, updates, or deletes DNS records.
"""

import os

import requests


API_BASE_URL = "https://api.cloudflare.com/client/v4"
DEFAULT_TIMEOUT = 15
DEFAULT_PAGE_SIZE = 100
MAX_PAGES = 1000


class CloudflareAPIError(Exception):
    """Raised when Cloudflare credentials or API responses are invalid."""


def get_cloudflare_credentials(environ=None):
    """Read Cloudflare credentials from environment variables."""
    environment = os.environ if environ is None else environ

    api_token = environment.get("CLOUDFLARE_API_TOKEN", "").strip()
    zone_id = environment.get("CLOUDFLARE_ZONE_ID", "").strip()

    missing = []
    if not api_token:
        missing.append("CLOUDFLARE_API_TOKEN")
    if not zone_id:
        missing.append("CLOUDFLARE_ZONE_ID")

    if missing:
        raise CloudflareAPIError(
            "Missing environment variable(s): "
            + ", ".join(missing)
        )

    return api_token, zone_id


def fetch_zone_records(
    api_token,
    zone_id,
    session=None,
    timeout=DEFAULT_TIMEOUT,
    per_page=DEFAULT_PAGE_SIZE,
):
    """Fetch every DNS record from one Cloudflare zone.

    Pagination uses the documented page/per_page parameters. Only selected
    record fields are returned; credentials and unrelated API metadata are
    never included in the result.
    """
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
        try:
            response = http.get(
                endpoint,
                headers=headers,
                params={"page": page, "per_page": per_page},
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
            f"Pagination safety limit reached ({MAX_PAGES} pages)."
        )

    return records


def filter_records_for_domain(records, domain):
    """Keep records whose names are the zone apex or within the target zone.

    Wildcard names such as *.example.com are retained for example.com.
    Records outside the requested domain are excluded as a safety measure.
    """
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
