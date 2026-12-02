
import sqlite3

from database import (
    DATABASE_PATH,
    get_ip_changes,
    group_infrastructure_changes
)


DOMAIN = "shared-source-test.example"

PREVIOUS_IP = "192.0.2.10"

HOST_DESTINATIONS = {
    "www.shared-source-test.example": "198.51.100.10",
    "portal.shared-source-test.example": "198.51.100.20",
    "api.shared-source-test.example": "198.51.100.30"
}

connection = sqlite3.connect(DATABASE_PATH)
connection.execute("PRAGMA foreign_keys = ON")
cursor = connection.cursor()

try:
    cursor.execute("""
        INSERT INTO scans (domain, scan_time)
        VALUES (?, ?)
    """, (DOMAIN, "2026-12-02 10:00:00"))

    previous_scan_id = cursor.lastrowid

    cursor.execute("""
        INSERT INTO scans (domain, scan_time)
        VALUES (?, ?)
    """, (DOMAIN, "2026-12-02 11:00:00"))

    current_scan_id = cursor.lastrowid

    for hostname, new_ip in HOST_DESTINATIONS.items():

        for scan_id, ip_address in [
            (previous_scan_id, PREVIOUS_IP),
            (current_scan_id, new_ip)
        ]:

            cursor.execute("""
                INSERT INTO dns_observations (
                    scan_id, hostname, record_type, record_value
                )
                VALUES (?, ?, ?, ?)
            """, (scan_id, hostname, "A", ip_address))

            cursor.execute("""
                INSERT INTO dns_query_status (
                    scan_id, hostname, record_type,
                    status, error_message
                )
                VALUES (?, ?, ?, ?, ?)
            """, (scan_id, hostname, "A", "success", None))

    connection.commit()

finally:
    connection.close()


print("[+] Synthetic shared-source test data created.")
print(f"[+] Previous scan: #{previous_scan_id}")
print(f"[+] Current scan:  #{current_scan_id}")


try:
    changes = get_ip_changes(DOMAIN)

    print("\n========== INDIVIDUAL IP CHANGES ==========")

    assert len(changes) == 3

    for change in changes:
        print(f"\nHostname: {change['hostname']}")
        print(f"    Removed: {change['removed_ips']}")
        print(f"    Added:   {change['added_ips']}")

    events = group_infrastructure_changes(changes)

    print("\n========== POSSIBLE INFRASTRUCTURE EVENTS ==========")

    assert len(events) == 1

    event = events[0]

    assert event["event_type"] == "shared_source_ip"
    assert event["previous_ip"] == PREVIOUS_IP
    assert len(event["hostnames"]) == 3

    print(f"\nEvent type: {event['event_type']}")
    print(f"Previous IP: {event['previous_ip']}")
    print(f"Affected hostnames: {event['hostnames']}")
    print(f"New IPs: {event['current_ips']}")

    print("\n[+] All shared-source IP assertions passed.")

finally:
    connection = sqlite3.connect(DATABASE_PATH)

    try:
        cursor = connection.cursor()

        cursor.execute("""
            DELETE FROM dns_observations
            WHERE scan_id IN (?, ?)
        """, (previous_scan_id, current_scan_id))

        cursor.execute("""
            DELETE FROM dns_query_status
            WHERE scan_id IN (?, ?)
        """, (previous_scan_id, current_scan_id))

        cursor.execute("""
            DELETE FROM scans
            WHERE scan_id IN (?, ?)
        """, (previous_scan_id, current_scan_id))

        connection.commit()

    finally:
        connection.close()

    print("[+] Synthetic test data cleaned up.")
