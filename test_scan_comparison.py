
import io
import sqlite3
from contextlib import redirect_stdout

from database import (
    initialise_database,
    save_scan,
    save_dns_observations,
    compare_scans,
    DATABASE_PATH,
)


TEST_DOMAIN = "scan-comparison-test.example"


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

        # save_scan() expects the IP address to be a string.
        # The DNS observation table separately stores all IP addresses.
        ip_value = ", ".join(details["ips"])

        if not ip_value:
            ip_value = "No IP"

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


def run_comparison():

    output = io.StringIO()

    with redirect_stdout(output):
        compare_scans(TEST_DOMAIN)

    return output.getvalue()


def test_new_subdomain():

    print("\nTEST 1: Detect a newly discovered subdomain")

    clear_test_data()

    create_scan(
        "2026-12-01 10:00:00",
        {
            "www.scan-comparison-test.example": {
                "ips": ["192.0.2.10"],
                "status": ("success", None)
            }
        }
    )

    create_scan(
        "2026-12-01 11:00:00",
        {
            "www.scan-comparison-test.example": {
                "ips": ["192.0.2.10"],
                "status": ("success", None)
            },
            "api.scan-comparison-test.example": {
                "ips": ["192.0.2.20"],
                "status": ("success", None)
            }
        }
    )

    report = run_comparison()

    assert (
        "New subdomain discovered: "
        "api.scan-comparison-test.example"
    ) in report

    assert "192.0.2.20" in report

    print("[+] PASS: New subdomain detected.")


def test_missing_subdomain():

    print("\nTEST 2: Detect a subdomain no longer observed")

    clear_test_data()

    create_scan(
        "2026-12-01 10:00:00",
        {
            "mail.scan-comparison-test.example": {
                "ips": ["192.0.2.30"],
                "status": ("success", None)
            },
            "www.scan-comparison-test.example": {
                "ips": ["192.0.2.10"],
                "status": ("success", None)
            }
        }
    )

    create_scan(
        "2026-12-01 11:00:00",
        {
            "www.scan-comparison-test.example": {
                "ips": ["192.0.2.10"],
                "status": ("success", None)
            }
        }
    )

    report = run_comparison()

    assert (
        "Subdomain no longer observed: "
        "mail.scan-comparison-test.example"
    ) in report

    print("[+] PASS: Missing subdomain detected.")


def test_ip_change():

    print("\nTEST 3: Detect an IP address change")

    clear_test_data()

    hostname = "www.scan-comparison-test.example"

    create_scan(
        "2026-12-01 10:00:00",
        {
            hostname: {
                "ips": ["192.0.2.10"],
                "status": ("success", None)
            }
        }
    )

    create_scan(
        "2026-12-01 11:00:00",
        {
            hostname: {
                "ips": ["192.0.2.20"],
                "status": ("success", None)
            }
        }
    )

    report = run_comparison()

    assert f"A RECORD CHANGES: {hostname}" in report
    assert "No longer observed: 192.0.2.10" in report
    assert "Newly observed:     192.0.2.20" in report

    print("[+] PASS: IP address change detected.")


def test_multiple_ips():

    print("\nTEST 4: Detect multiple IP address changes")

    clear_test_data()

    hostname = "www.scan-comparison-test.example"

    create_scan(
        "2026-12-01 10:00:00",
        {
            hostname: {
                "ips": ["192.0.2.10", "192.0.2.20"],
                "status": ("success", None)
            }
        }
    )

    create_scan(
        "2026-12-01 11:00:00",
        {
            hostname: {
                "ips": ["192.0.2.20", "192.0.2.30"],
                "status": ("success", None)
            }
        }
    )

    report = run_comparison()

    assert "No longer observed: 192.0.2.10" in report
    assert "Newly observed:     192.0.2.30" in report

    # 192.0.2.20 remained present, so it must not be reported
    # as either removed or newly added.
    assert "No longer observed: 192.0.2.20" not in report
    assert "Newly observed:     192.0.2.20" not in report

    print("[+] PASS: Multiple IP changes detected correctly.")


def test_dns_query_error():

    print("\nTEST 5: Avoid false IP changes after a DNS error")

    clear_test_data()

    hostname = "www.scan-comparison-test.example"

    create_scan(
        "2026-12-01 10:00:00",
        {
            hostname: {
                "ips": ["192.0.2.10"],
                "status": ("success", None)
            }
        }
    )

    create_scan(
        "2026-12-01 11:00:00",
        {
            hostname: {
                "ips": [],
                "status": ("error", "Synthetic DNS failure")
            }
        }
    )

    report = run_comparison()

    assert "A RECORD CHANGES" not in report
    assert "No longer observed: 192.0.2.10" not in report

    print("[+] PASS: DNS error did not create a false IP change.")


def test_no_changes():

    print("\nTEST 6: Handle unchanged scans")

    clear_test_data()

    hostname = "www.scan-comparison-test.example"

    create_scan(
        "2026-12-01 10:00:00",
        {
            hostname: {
                "ips": ["192.0.2.10"],
                "status": ("success", None)
            }
        }
    )

    create_scan(
        "2026-12-01 11:00:00",
        {
            hostname: {
                "ips": ["192.0.2.10"],
                "status": ("success", None)
            }
        }
    )

    report = run_comparison()

    assert "No confirmed changes detected." in report

    print("[+] PASS: Unchanged scans correctly handled.")


def run_tests():

    initialise_database()
    clear_test_data()

    try:
        test_new_subdomain()
        test_missing_subdomain()
        test_ip_change()
        test_multiple_ips()
        test_dns_query_error()
        test_no_changes()

        print("\nALL SCAN COMPARISON TESTS PASSED.")

    finally:
        clear_test_data()


if __name__ == "__main__":
    run_tests()
