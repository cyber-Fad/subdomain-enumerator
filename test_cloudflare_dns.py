from cloudflare_dns import (
    CloudflareAPIError,
    fetch_zone_records,
    filter_records_for_domain,
    find_zone_id_by_name,
    get_cloudflare_credentials,
)


class FakeResponse:
    def __init__(self, payload, status_error=None):
        self.payload = payload
        self.status_error = status_error

    def raise_for_status(self):
        if self.status_error:
            raise self.status_error

    def json(self):
        return self.payload


class FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def get(self, url, headers, params, timeout):
        self.calls.append({
            "url": url,
            "headers": headers,
            "params": params,
            "timeout": timeout,
        })
        return self.responses.pop(0)


def test_fetch_single_page_and_select_fields():
    session = FakeSession([
        FakeResponse({
            "success": True,
            "result": [{
                "id": "record-1",
                "name": "orphan.example.com",
                "type": "CNAME",
                "content": "legacy.elasticbeanstalk.com",
                "proxied": False,
                "ttl": 1,
                "comment": "not needed by this tool",
            }],
            "result_info": {"page": 1, "total_pages": 1},
        })
    ])

    records = fetch_zone_records(
        "test-token",
        "test-zone",
        session=session,
    )

    assert records == [{
        "id": "record-1",
        "name": "orphan.example.com",
        "type": "CNAME",
        "content": "legacy.elasticbeanstalk.com",
        "proxied": False,
        "ttl": 1,
    }]
    assert session.calls[0]["headers"]["Authorization"] == (
        "Bearer test-token"
    )
    assert session.calls[0]["params"] == {"page": 1, "per_page": 100}


def test_fetch_multiple_pages():
    session = FakeSession([
        FakeResponse({
            "success": True,
            "result": [
                {
                    "name": "one.example.com",
                    "type": "A",
                    "content": "192.0.2.1",
                },
                {
                    "name": "two.example.com",
                    "type": "A",
                    "content": "192.0.2.2",
                },
            ],
            "result_info": {"page": 1, "total_pages": 2},
        }),
        FakeResponse({
            "success": True,
            "result": [{
                "name": "three.example.com",
                "type": "CNAME",
                "content": "target.example.net",
            }],
            "result_info": {"page": 2, "total_pages": 2},
        }),
    ])

    records = fetch_zone_records(
        "test-token",
        "test-zone",
        session=session,
        per_page=2,
    )

    assert len(records) == 3
    assert len(session.calls) == 2
    assert session.calls[1]["params"] == {"page": 2, "per_page": 2}


def test_find_zone_id_by_exact_domain_name():
    session = FakeSession([
        FakeResponse({
            "success": True,
            "result": [
                {
                    "id": "a" * 32,
                    "name": "example.com",
                    "status": "active",
                },
                {
                    "id": "b" * 32,
                    "name": "example.com.attacker.test",
                    "status": "active",
                },
            ],
            "result_info": {"page": 1, "total_pages": 1},
        })
    ])

    zone_id = find_zone_id_by_name(
        "EXAMPLE.COM.",
        "test-token",
        session=session,
    )

    assert zone_id == "a" * 32
    assert session.calls[0]["url"].endswith("/zones")
    assert session.calls[0]["params"] == {
        "name": "example.com",
        "page": 1,
        "per_page": 50,
    }
    assert session.calls[0]["headers"]["Authorization"] == (
        "Bearer test-token"
    )


def test_zone_lookup_reports_no_matching_zone():
    session = FakeSession([
        FakeResponse({
            "success": True,
            "result": [],
            "result_info": {"page": 1, "total_pages": 1},
        })
    ])

    try:
        find_zone_id_by_name(
            "not-in-account.example",
            "test-token",
            session=session,
        )
    except CloudflareAPIError as error:
        assert "No Cloudflare zone named" in str(error)
    else:
        raise AssertionError("Expected missing-zone error.")


def test_zone_lookup_reports_ambiguous_matching_zones():
    session = FakeSession([
        FakeResponse({
            "success": True,
            "result": [
                {"id": "a" * 32, "name": "example.com"},
                {"id": "b" * 32, "name": "example.com"},
            ],
            "result_info": {"page": 1, "total_pages": 1},
        })
    ])

    try:
        find_zone_id_by_name(
            "example.com",
            "test-token",
            session=session,
        )
    except CloudflareAPIError as error:
        assert "More than one accessible Cloudflare zone" in str(error)
        assert "CLOUDFLARE_ZONE_ID" in str(error)
    else:
        raise AssertionError("Expected ambiguous-zone error.")


def test_failed_cloudflare_response_raises_clear_error():
    session = FakeSession([
        FakeResponse({
            "success": False,
            "errors": [{"message": "Authentication error"}],
            "result": None,
        })
    ])

    try:
        fetch_zone_records(
            "test-token",
            "test-zone",
            session=session,
        )
    except CloudflareAPIError as error:
        assert "Authentication error" in str(error)
    else:
        raise AssertionError("Expected CloudflareAPIError.")


def test_credentials_require_only_token_unless_zone_override_is_set():
    try:
        get_cloudflare_credentials(environ={})
    except CloudflareAPIError as error:
        assert "CLOUDFLARE_API_TOKEN" in str(error)
        assert "CLOUDFLARE_ZONE_ID" not in str(error)
    else:
        raise AssertionError("Expected missing-token error.")

    assert get_cloudflare_credentials(environ={
        "CLOUDFLARE_API_TOKEN": "token",
    }) == ("token", None)

    assert get_cloudflare_credentials(environ={
        "CLOUDFLARE_API_TOKEN": "token",
        "CLOUDFLARE_ZONE_ID": "manual-zone-id",
    }) == ("token", "manual-zone-id")


def test_filter_keeps_only_records_in_requested_zone():
    records = [
        {"name": "example.com", "type": "A"},
        {"name": "www.example.com", "type": "A"},
        {"name": "*.example.com", "type": "CNAME"},
        {"name": "notexample.com", "type": "A"},
        {"name": "example.org", "type": "A"},
    ]

    filtered = filter_records_for_domain(records, "example.com")

    assert [record["name"] for record in filtered] == [
        "example.com",
        "www.example.com",
        "*.example.com",
    ]


if __name__ == "__main__":
    test_fetch_single_page_and_select_fields()
    test_fetch_multiple_pages()
    test_find_zone_id_by_exact_domain_name()
    test_zone_lookup_reports_no_matching_zone()
    test_zone_lookup_reports_ambiguous_matching_zones()
    test_failed_cloudflare_response_raises_clear_error()
    test_credentials_require_only_token_unless_zone_override_is_set()
    test_filter_keeps_only_records_in_requested_zone()
    print("ALL CLOUDFLARE DNS TESTS PASSED.")
