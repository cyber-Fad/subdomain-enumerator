
from datetime import datetime
import sqlite3

from database import (
    DATABASE_PATH,
    initialise_database,
    save_scan,
    save_dns_observations,
    get_ip_changes
)


TEST_DOMAIN = "dns-status-test.example"
HOSTNAME = "www.dns-status-test.example"


def create_test_scan(record_values, status, error_message=None):

    scan_time = datetime.now().isoformat()

    scan_id = save_scan(TEST_DOMAIN, scan_time, [])

    dns_records = {
        "A": record_values
    }

    query_status = {
        "A": (status, error_message)
    }

    save_dns_observations(
        scan_id,
        HOSTNAME,
        dns_records,
        query_status
    )

    return scan_id


def clear_previous_test_data():

    connection = sqlite3.connect(DATABASE_PATH)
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
            "DELETE FROM scans WHERE scan_id = ?",
            (scan_id,)
        )

    connection.commit()
    connection.close()


def run_test(name, old_values, old_status, new_values, new_status):

    print(f"\n========== {name} ==========")

    clear_previous_test_data()

    create_test_scan(old_values, old_status)
    create_test_scan(new_values, new_status)

    changes = get_ip_changes(TEST_DOMAIN)

    print("Detected changes:", changes)

    return changes


def main():

    initialise_database()
    clear_previous_test_data()

    # TEST 1:
    # A successful query previously returned an IP.
    # The next successful query returns no IP.
    # This should be detected as a removal.

    changes = run_test(
        "TEST 1: CONFIRMED IP REMOVAL",
        ["192.0.2.10"],
        "success",
        [],
        "success"
    )

    assert len(changes) == 1
    assert changes[0]["removed_ips"] == ["192.0.2.10"]
    assert changes[0]["added_ips"] == []

    print("[PASS] Confirmed IP removal detected.")

    # TEST 2:
    # Previous query returned an IP.
    # New query succeeds but has no answer.
    # This is a valid DNS response and should be comparable.

    changes = run_test(
        "TEST 2: VALID NO-ANSWER RESPONSE",
        ["192.0.2.10"],
        "success",
        [],
        "no_answer"
    )

    assert len(changes) == 1
    assert changes[0]["removed_ips"] == ["192.0.2.10"]

    print("[PASS] Valid no-answer response compared correctly.")

    # TEST 3:
    # Previous query returned an IP.
    # New query fails.
    # We must NOT report a confirmed IP removal.

    changes = run_test(
        "TEST 3: DNS QUERY ERROR",
        ["192.0.2.10"],
        "success",
        [],
        "error"
    )

    assert changes == []

    print("[PASS] DNS error did not produce a false removal.")

    # TEST 4:
    # Both scans have the same IP.
    # No change should be reported.

    changes = run_test(
        "TEST 4: NO CHANGE",
        ["192.0.2.10"],
        "success",
        ["192.0.2.10"],
        "success"
    )

    assert changes == []

    print("[PASS] Unchanged IP correctly ignored.")

    clear_previous_test_data()

    print("\n====================================")
    print("ALL DNS QUERY STATUS TESTS PASSED.")
    print("====================================")


if __name__ == "__main__":
    main()
