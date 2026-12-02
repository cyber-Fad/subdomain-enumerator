
import sqlite3

from datetime import datetime

from database import (
    DATABASE_PATH,
    get_ip_changes,
    group_infrastructure_changes
)


DOMAIN = "example.test"

HOSTNAMES = [
    "www.example.test",
    "portal.example.test"
]

PREVIOUS_IPS = [
    "192.0.2.10",
    "192.0.2.20"
]

CURRENT_IPS = [
    "198.51.100.10",
    "198.51.100.20"
]


connection = sqlite3.connect(DATABASE_PATH)
connection.execute("PRAGMA foreign_keys = ON")
cursor = connection.cursor()


try:
    # CREATE TWO SYNTHETIC SCANS
    cursor.execute("""
        INSERT INTO scans (domain, scan_time)
        VALUES (?, ?)
    """, (DOMAIN, "2026-12-02 06:00:00"))

    previous_scan_id = cursor.lastrowid

    cursor.execute("""
        INSERT INTO scans (domain, scan_time)
        VALUES (?, ?)
    """, (DOMAIN, "2026-12-02 07:00:00"))

    current_scan_id = cursor.lastrowid

    # INSERT DNS OBSERVATIONS AND SUCCESSFUL QUERY STATUSES
    for hostname in HOSTNAMES:

        for ip_address in PREVIOUS_IPS:
            cursor.execute("""
                INSERT INTO dns_observations (
                    scan_id, hostname, record_type, record_value
                )
                VALUES (?, ?, ?, ?)
            """, (
                previous_scan_id,
                hostname,
                "A",
                ip_address
            ))

        for ip_address in CURRENT_IPS:
            cursor.execute("""
                INSERT INTO dns_observations (
                    scan_id, hostname, record_type, record_value
                )
                VALUES (?, ?, ?, ?)
            """, (
                current_scan_id,
                hostname,
                "A",
                ip_address
            ))

        for scan_id in (previous_scan_id, current_scan_id):
            cursor.execute("""
                INSERT INTO dns_query_status (
                    scan_id, hostname, record_type,
                    status, error_message
                )
                VALUES (?, ?, ?, ?, ?)
            """, (
                scan_id,
                hostname,
                "A",
                "success",
                None
            ))

    connection.commit()

finally:
    connection.close()


print("[+] Multi-IP synthetic test data created.")
print(f"[+] Previous scan: #{previous_scan_id}")
print(f"[+] Current scan:  #{current_scan_id}")


# EXTRACT THE IP CHANGES
changes = get_ip_changes(DOMAIN)

print("\n========== MULTI-IP CHANGE EXTRACTION ==========")

for change in changes:

    print(f"\nHostname: {change['hostname']}")

    print("    Removed IPs:")
    for ip_address in change["removed_ips"]:
        print(f"        - {ip_address}")

    print("    Added IPs:")
    for ip_address in change["added_ips"]:
        print(f"        - {ip_address}")


# GROUP RELATED CHANGES
events = group_infrastructure_changes(changes)

print("\n========== CORRELATED INFRASTRUCTURE EVENTS ==========")

for number, event in enumerate(events, start=1):

    print(f"\nPossible event #{number}")
    print(f"    Type: {event['event_type']}")
    print(f"    Shared previous IP: {event['previous_ip']}")

    print("    Affected hostnames:")

    for hostname in event["hostnames"]:
        print(f"        - {hostname}")

    print("    Newly observed IPs:")

    for ip_address in event["current_ips"]:
        print(f"        - {ip_address}")


# BASIC VALIDATION
assert len(changes) == 2, "Expected one change record per hostname."

for change in changes:
    assert len(change["removed_ips"]) == 2
    assert len(change["added_ips"]) == 2

assert len(events) == 2, "Expected one shared-source event per removed IP."

print("\n[+] All multi-IP assertions passed.")


# CLEAN UP ONLY THIS TEST'S SYNTHETIC DATA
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
