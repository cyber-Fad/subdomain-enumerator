
import io
from contextlib import redirect_stdout

from database import (
    initialise_database,
    save_scan,
    save_dns_observations,
    compare_dns_observations,
    DATABASE_PATH,
)

import sqlite3


TEST_DOMAIN = "dns-observation-test.example"
HOSTNAME = "www.dns-observation-test.example"


def clear_test_data():

    connection = sqlite3.connect(DATABASE_PATH)
    cursor = connection.cursor()

    cursor.execute("""
        SELECT scan_id FROM scans
        WHERE domain = ?
    """, (TEST_DOMAIN,))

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
    connection.close()


def create_scan(scan_time, records, statuses):

    scan_id = save_scan(TEST_DOMAIN, scan_time, [])

    save_dns_observations(
        scan_id,
        HOSTNAME,
        records,
        statuses
    )

    return scan_id


def run_comparison():

    output = io.StringIO()

    with redirect_stdout(output):
        compare_dns_observations(TEST_DOMAIN)

    return output.getvalue()


def test_added_record():

    print("\nTEST 1: Detect an added DNS record")

    create_scan(
        "2026-12-01 10:00:00",
        {"A": ["192.0.2.10"]},
        {"A": ("success", None)}
    )

    create_scan(
        "2026-12-01 11:00:00",
        {"A": ["192.0.2.10", "192.0.2.20"]},
        {"A": ("success", None)}
    )

    report = run_comparison()

    assert "192.0.2.20" in report
    assert "NEW DNS OBSERVATIONS" in report

    print("[+] PASS: Added record detected.")


def test_removed_record():

    print("\nTEST 2: Detect a removed DNS record")

    clear_test_data()

    create_scan(
        "2026-12-01 10:00:00",
        {"A": ["192.0.2.10", "192.0.2.20"]},
        {"A": ("success", None)}
    )

    create_scan(
        "2026-12-01 11:00:00",
        {"A": ["192.0.2.10"]},
        {"A": ("success", None)}
    )

    report = run_comparison()

    assert "192.0.2.20" in report
    assert "DNS OBSERVATIONS NO LONGER PRESENT" in report

    print("[+] PASS: Removed record detected.")


def test_unchanged_record():

    print("\nTEST 3: Ignore unchanged DNS records")

    clear_test_data()

    create_scan(
        "2026-12-01 10:00:00",
        {"A": ["192.0.2.10"]},
        {"A": ("success", None)}
    )

    create_scan(
        "2026-12-01 11:00:00",
        {"A": ["192.0.2.10"]},
        {"A": ("success", None)}
    )

    report = run_comparison()

    assert "No confirmed DNS observation changes detected." in report

    print("[+] PASS: Unchanged record correctly ignored.")


def test_query_error():

    print("\nTEST 4: Do not mistake a query error for record removal")

    clear_test_data()

    create_scan(
        "2026-12-01 10:00:00",
        {"A": ["192.0.2.10"]},
        {"A": ("success", None)}
    )

    create_scan(
        "2026-12-01 11:00:00",
        {"A": []},
        {"A": ("error", "Synthetic DNS query failure")}
    )

    report = run_comparison()

    assert "192.0.2.10" not in report
    assert "Skipped 1 hostname/record-type comparisons" in report

    print("[+] PASS: Query error correctly skipped.")


def test_no_answer():

    print("\nTEST 5: Treat a valid no-answer as an empty result")

    clear_test_data()

    create_scan(
        "2026-12-01 10:00:00",
        {"MX": ["mail.example.test"]},
        {"MX": ("success", None)}
    )

    create_scan(
        "2026-12-01 11:00:00",
        {"MX": []},
        {"MX": ("no_answer", None)}
    )

    report = run_comparison()

    assert "mail.example.test" in report
    assert "DNS OBSERVATIONS NO LONGER PRESENT" in report

    print("[+] PASS: Valid no-answer correctly detected.")


def run_tests():

    initialise_database()
    clear_test_data()

    try:
        test_added_record()
        test_removed_record()
        test_unchanged_record()
        test_query_error()
        test_no_answer()

        print("\nALL DNS OBSERVATION TESTS PASSED.")

    finally:
        clear_test_data()


if __name__ == "__main__":
    run_tests()
