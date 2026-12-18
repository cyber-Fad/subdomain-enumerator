from takeover_detection import detect_takeover_candidates


def test_nxdomain_cname_candidate():
    observations = [{
        "hostname": "orphan.example.test",
        "cname_target": "legacy.elasticbeanstalk.com.",
    }]

    findings = detect_takeover_candidates(
        observations,
        resolve_target=lambda target: "nxdomain",
    )

    assert len(findings) == 1
    assert findings[0]["service"] == "AWS/Elastic Beanstalk"
    assert findings[0]["classification"] == "potential_takeover"


def test_resolving_cname_target_is_not_flagged():
    observations = [{
        "hostname": "active.example.test",
        "cname_target": "active.elasticbeanstalk.com",
    }]

    findings = detect_takeover_candidates(
        observations,
        resolve_target=lambda target: "resolves",
    )

    assert findings == []


def test_s3_missing_bucket_fingerprint():
    observations = [{
        "hostname": "assets.example.test",
        "cname_target": "bucket.s3.amazonaws.com.",
    }]

    findings = detect_takeover_candidates(
        observations,
        fetch_hostname=lambda hostname: (
            404,
            "The specified bucket does not exist",
        ),
    )

    assert len(findings) == 1
    assert findings[0]["service"] == "AWS/S3"


def test_cname_suffix_match_uses_label_boundary():
    observations = [{
        "hostname": "fake.example.test",
        "cname_target": "notelasticbeanstalk.com",
    }]

    findings = detect_takeover_candidates(
        observations,
        resolve_target=lambda target: "nxdomain",
    )

    assert findings == []


def test_duplicate_observations_are_deduplicated():
    observation = {
        "hostname": "orphan.example.test",
        "cname_target": "legacy.elasticbeanstalk.com",
    }

    findings = detect_takeover_candidates(
        [observation, observation],
        resolve_target=lambda target: "nxdomain",
    )

    assert len(findings) == 1


if __name__ == "__main__":
    test_nxdomain_cname_candidate()
    test_resolving_cname_target_is_not_flagged()
    test_s3_missing_bucket_fingerprint()
    test_cname_suffix_match_uses_label_boundary()
    test_duplicate_observations_are_deduplicated()
    print("ALL TAKEOVER DETECTION TESTS PASSED.")
