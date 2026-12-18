from cloudflare_dns import (
    CloudflareAPIError,
    fetch_zone_records,
    filter_records_for_domain,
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


def test_credentials_require_both_values():
    try:
        get_cloudflare_credentials(environ={})
    except CloudflareAPIError as error:
        assert "CLOUDFLARE_API_TOKEN" in str(error)
        assert "CLOUDFLARE_ZONE_ID" in str(error)
    else:
        raise AssertionError("Expected missing-credentials error.")

    assert get_cloudflare_credentials(environ={
        "CLOUDFLARE_API_TOKEN": "token",
        "CLOUDFLARE_ZONE_ID": "zone",
    }) == ("token", "zone")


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
    test_failed_cloudflare_response_raises_clear_error()
    test_credentials_require_both_values()
    test_filter_keeps_only_records_in_requested_zone()
    print("ALL CLOUDFLARE DNS TESTS PASSED.")
