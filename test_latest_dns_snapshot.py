import sqlite3
from datetime import datetime

from database import (
    DATABASE_PATH,
    get_latest_dns_snapshot,
    initialise_database,
    save_dns_observations,
    save_scan,
)


TEST_DOMAIN = "dns-snapshot-test.example"
UNRESOLVED_HOST = "orphan.dns-snapshot-test.example"


def clear_test_data():
    connection = sqlite3.connect(DATABASE_PATH)
    try:
        cursor = connection.cursor()
        cursor.execute(
            "SELECT scan_id FROM scans WHERE domain = ?",
            (TEST_DOMAIN,),
        )
        scan_ids = [row[0] for row in cursor.fetchall()]

        for scan_id in scan_ids:
            cursor.execute(
                "DELETE FROM dns_query_status WHERE scan_id = ?",
                (scan_id,),
            )
            cursor.execute(
                "DELETE FROM dns_observations WHERE scan_id = ?",
                (scan_id,),
            )
            cursor.execute(
                "DELETE FROM subdomains WHERE scan_id = ?",
                (scan_id,),
            )

        cursor.execute(
            "DELETE FROM scans WHERE domain = ?",
            (TEST_DOMAIN,),
        )
        connection.commit()
    finally:
        connection.close()


def test_unresolved_hostname_cname_is_available_for_analysis():
    initialise_database()
    clear_test_data()

    try:
        # Empty scan results simulate a hostname that did not resolve to IPv4
        # and therefore was not inserted into the resolved-subdomains table.
        first_scan = save_scan(
            TEST_DOMAIN,
            datetime.now().isoformat(),
            [],
        )
        save_dns_observations(
            first_scan,
            UNRESOLVED_HOST,
            {"CNAME": ["legacy.elasticbeanstalk.com."]},
            {"CNAME": ("success", None)},
        )

        snapshot = get_latest_dns_snapshot(TEST_DOMAIN)

        assert snapshot is not None
        assert snapshot["ip_addresses"][UNRESOLVED_HOST]["A"] == []
        assert snapshot["ip_addresses"][UNRESOLVED_HOST]["AAAA"] == []
        assert snapshot["cname_records"][UNRESOLVED_HOST] == [
            "legacy.elasticbeanstalk.com."
        ]
        assert {
            "hostname": UNRESOLVED_HOST,
            "cname_target": "legacy.elasticbeanstalk.com.",
        } in snapshot["cname_observations"]

        print("[+] PASS: Unresolved hostname CNAME retained for analysis.")
    finally:
        clear_test_data()


if __name__ == "__main__":
    test_unresolved_hostname_cname_is_available_for_analysis()
    print("ALL DNS SNAPSHOT TESTS PASSED.")
