from provider_detection import (
    identify_cname_providers,
    parse_cdncheck_output,
)


def test_cname_provider_suffix_matching():
    hints = identify_cname_providers([
        "edge.example.cloudfront.net.",
        "notcloudfront.net",
    ])

    assert len(hints) == 1
    assert hints[0]["provider"] == "Amazon CloudFront"
    assert hints[0]["category"] == "cdn"
    assert hints[0]["confidence"] == "hint"


def test_unknown_cname_has_no_provider_hint():
    assert identify_cname_providers(["alias.unknown-provider.test"]) == []


def test_parse_cdncheck_jsonl():
    output = (
        '{"input":"203.0.113.10","ip":"203.0.113.10",'
        '"cdn":true,"cdn_name":"cloudflare"}\n'
        '{"input":"198.51.100.20","ip":"198.51.100.20",'
        '"cloud":true,"cloud_name":"aws"}\n'
    )

    detections = parse_cdncheck_output(output)

    assert detections["203.0.113.10"][0]["provider"] == "cloudflare"
    assert detections["203.0.113.10"][0]["category"] == "cdn"
    assert detections["198.51.100.20"][0]["provider"] == "aws"
    assert detections["198.51.100.20"][0]["category"] == "cloud"


def test_parse_ignores_unmatched_and_non_json_lines():
    output = (
        "cdncheck informational message\n"
        '{"input":"203.0.113.15","ip":"203.0.113.15"}\n'
    )
    assert parse_cdncheck_output(output) == {}


if __name__ == "__main__":
    test_cname_provider_suffix_matching()
    test_unknown_cname_has_no_provider_hint()
    test_parse_cdncheck_jsonl()
    test_parse_ignores_unmatched_and_non_json_lines()
    print("ALL PROVIDER DETECTION TESTS PASSED.")
