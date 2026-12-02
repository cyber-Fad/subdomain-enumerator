
import sqlite3

from database import (
    initialise_database,
    save_scan,
    save_dns_observations,
    get_ip_changes,
    group_infrastructure_changes,
    DATABASE_PATH,
)


TEST_DOMAIN = "infrastructure-analysis-test.example"


def clear_test_data():

    connection = sqlite3.connect(DATABASE_PATH)

    try:
        cursor = connection.cursor()

        cursor.execute(
            "SELECT scan_id FROM scans WHERE domain = ?",
            (TEST_DOMAIN,)
        )

        scan_ids = [row[0] for row in cursor.fetchall()]

        for scan_id in scan_ids:

            cursor.execute(
                "DELETE FROM dns_query_status WHERE scan_id = ?",
                (scan_id,)
            )

            cursor.execute(
                "DELETE FROM dns_observations WHERE scan_id = ?",
                (scan_id,)
            )

            cursor.execute(
                "DELETE FROM subdomains WHERE scan_id = ?",
                (scan_id,)
            )

        cursor.execute(
            "DELETE FROM scans WHERE domain = ?",
            (TEST_DOMAIN,)
        )

        connection.commit()

    finally:
        connection.close()


def create_scan(scan_time, hosts):

    results = []

    for hostname, details in hosts.items():

        ip_value = ", ".join(details["ips"]) or "No IP"

        results.append({
            "subdomain": hostname,
            "ip": ip_value,
            "source": "synthetic-test",
            "http": "Not tested",
            "https": "Not tested",
        })

    scan_id = save_scan(TEST_DOMAIN, scan_time, results)

    for hostname, details in hosts.items():

        save_dns_observations(
            scan_id,
            hostname,
            {"A": details["ips"]},
            {"A": details["status"]}
        )

    return scan_id


def prepare_two_scans(previous_hosts, current_hosts):

    clear_test_data()

    create_scan(
        "2026-12-01 10:00:00",
        previous_hosts
    )

    create_scan(
        "2026-12-01 11:00:00",
        current_hosts
    )


def test_individual_ip_change():

    print("\nTEST 1: Extract an individual IP change")

    hostname = "www.infrastructure-analysis-test.example"

    prepare_two_scans(
        {
            hostname: {
                "ips": ["192.0.2.10"],
                "status": ("success", None)
            }
        },
        {
            hostname: {
                "ips": ["192.0.2.20"],
                "status": ("success", None)
            }
        }
    )

    changes = get_ip_changes(TEST_DOMAIN)

    assert len(changes) == 1
    assert changes[0]["hostname"] == hostname
    assert changes[0]["removed_ips"] == ["192.0.2.10"]
    assert changes[0]["added_ips"] == ["192.0.2.20"]

    print("[+] PASS: Individual IP change extracted.")


def test_multiple_ips():

    print("\nTEST 2: Extract multiple IP changes")

    hostname = "www.infrastructure-analysis-test.example"

    prepare_two_scans(
        {
            hostname: {
                "ips": ["192.0.2.10", "192.0.2.20"],
                "status": ("success", None)
            }
        },
        {
            hostname: {
                "ips": ["192.0.2.20", "192.0.2.30"],
                "status": ("success", None)
            }
        }
    )

    changes = get_ip_changes(TEST_DOMAIN)

    assert len(changes) == 1
    assert changes[0]["removed_ips"] == ["192.0.2.10"]
    assert changes[0]["added_ips"] == ["192.0.2.30"]

    print("[+] PASS: Multiple IP changes extracted correctly.")


def test_dns_error():

    print("\nTEST 3: Ignore unsuccessful DNS queries")

    hostname = "www.infrastructure-analysis-test.example"

    prepare_two_scans(
        {
            hostname: {
                "ips": ["192.0.2.10"],
                "status": ("success", None)
            }
        },
        {
            hostname: {
                "ips": [],
                "status": ("error", "Synthetic DNS failure")
            }
        }
    )

    changes = get_ip_changes(TEST_DOMAIN)

    assert changes == []

    print("[+] PASS: DNS error did not produce an IP change.")


def test_same_ip_transition():

    print("\nTEST 4: Group hostnames moving to the same new IP")

    www = "www.infrastructure-analysis-test.example"
    api = "api.infrastructure-analysis-test.example"

    prepare_two_scans(
        {
            www: {
                "ips": ["192.0.2.10"],
                "status": ("success", None)
            },
            api: {
                "ips": ["192.0.2.10"],
                "status": ("success", None)
            }
        },
        {
            www: {
                "ips": ["192.0.2.20"],
                "status": ("success", None)
            },
            api: {
                "ips": ["192.0.2.20"],
                "status": ("success", None)
            }
        }
    )

    changes = get_ip_changes(TEST_DOMAIN)
    events = group_infrastructure_changes(changes)

    assert len(events) == 1
    assert events[0]["event_type"] == "same_ip_transition"
    assert events[0]["previous_ip"] == "192.0.2.10"
    assert events[0]["current_ips"] == ["192.0.2.20"]
    assert events[0]["affected_host_count"] == 2

    print("[+] PASS: Same-IP transition grouped correctly.")


def test_shared_source_ip():

    print("\nTEST 5: Group hostnames moving to different new IPs")

    www = "www.infrastructure-analysis-test.example"
    api = "api.infrastructure-analysis-test.example"

    prepare_two_scans(
        {
            www: {
                "ips": ["192.0.2.10"],
                "status": ("success", None)
            },
            api: {
                "ips": ["192.0.2.10"],
                "status": ("success", None)
            }
        },
        {
            www: {
                "ips": ["192.0.2.20"],
                "status": ("success", None)
            },
            api: {
                "ips": ["192.0.2.30"],
                "status": ("success", None)
            }
        }
    )

    changes = get_ip_changes(TEST_DOMAIN)
    events = group_infrastructure_changes(changes)

    assert len(events) == 1
    assert events[0]["event_type"] == "shared_source_ip"
    assert events[0]["previous_ip"] == "192.0.2.10"
    assert events[0]["current_ips"] == [
        "192.0.2.20",
        "192.0.2.30"
    ]

    print("[+] PASS: Shared-source-IP event grouped correctly.")


def test_single_hostname():

    print("\nTEST 6: Do not group a single hostname")

    hostname = "www.infrastructure-analysis-test.example"

    prepare_two_scans(
        {
            hostname: {
                "ips": ["192.0.2.10"],
                "status": ("success", None)
            }
        },
        {
            hostname: {
                "ips": ["192.0.2.20"],
                "status": ("success", None)
            }
        }
    )

    changes = get_ip_changes(TEST_DOMAIN)
    events = group_infrastructure_changes(changes)

    assert len(changes) == 1
    assert events == []

    print("[+] PASS: Single-host change was not grouped.")


def test_incomplete_transition():

    print("\nTEST 7: Ignore incomplete transitions")

    changes = [
        {
            "hostname": "www.infrastructure-analysis-test.example",
            "removed_ips": ["192.0.2.10"],
            "added_ips": [],
            "previous_scan_id": 1,
            "current_scan_id": 2,
            "previous_scan_time": "2026-12-01 10:00:00",
            "current_scan_time": "2026-12-01 11:00:00"
        },
        {
            "hostname": "api.infrastructure-analysis-test.example",
            "removed_ips": [],
            "added_ips": ["192.0.2.20"],
            "previous_scan_id": 1,
            "current_scan_id": 2,
            "previous_scan_time": "2026-12-01 10:00:00",
            "current_scan_time": "2026-12-01 11:00:00"
        }
    ]

    events = group_infrastructure_changes(changes)

    assert events == []

    print("[+] PASS: Incomplete transitions were ignored.")


def run_tests():

    initialise_database()
    clear_test_data()

    try:
        test_individual_ip_change()
        test_multiple_ips()
        test_dns_error()
        test_same_ip_transition()
        test_shared_source_ip()
        test_single_hostname()
        test_incomplete_transition()

        print("\nALL INFRASTRUCTURE ANALYSIS TESTS PASSED.")

    finally:
        clear_test_data()


if __name__ == "__main__":
    run_tests()
