
import sqlite3

from database import DATABASE_PATH, compare_scans


DOMAIN = "ip-change-test.example"
HOSTNAME = "www.ip-change-test.example"

PREVIOUS_IPS = ["192.0.2.10", "192.0.2.20"]
CURRENT_IPS = ["192.0.2.20", "198.51.100.10"]

connection = sqlite3.connect(DATABASE_PATH)
connection.execute("PRAGMA foreign_keys = ON")
cursor = connection.cursor()

try:
    cursor.execute("""
        INSERT INTO scans (domain, scan_time)
        VALUES (?, ?)
    """, (DOMAIN, "2026-12-02 08:00:00"))

    previous_scan_id = cursor.lastrowid

    cursor.execute("""
        INSERT INTO scans (domain, scan_time)
        VALUES (?, ?)
    """, (DOMAIN, "2026-12-02 09:00:00"))

    current_scan_id = cursor.lastrowid

    for scan_id, ip_addresses in [
        (previous_scan_id, PREVIOUS_IPS),
        (current_scan_id, CURRENT_IPS)
    ]:

        for ip_address in ip_addresses:
            cursor.execute("""
                INSERT INTO dns_observations (
                    scan_id, hostname, record_type, record_value
                )
                VALUES (?, ?, ?, ?)
            """, (scan_id, HOSTNAME, "A", ip_address))

        cursor.execute("""
            INSERT INTO dns_query_status (
                scan_id, hostname, record_type, status, error_message
            )
            VALUES (?, ?, ?, ?, ?)
        """, (scan_id, HOSTNAME, "A", "success", None))

        cursor.execute("""
            INSERT INTO subdomains (
                scan_id, subdomain, ip_address,
                source, http_status, https_status
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            scan_id, HOSTNAME, ip_addresses[0],
            "synthetic_test", "N/A", "N/A"
        ))

    connection.commit()

finally:
    connection.close()

print("[+] Synthetic test data created.")
print(f"[+] Previous scan: #{previous_scan_id}")
print(f"[+] Current scan:  #{current_scan_id}")

try:
    print("\n[*] Running IP comparison...\n")

    result = compare_scans(DOMAIN)

    assert len(result["ip_changes"]) == 1
    change = result["ip_changes"][0]

    assert change["removed_ips"] == ["192.0.2.10"]
    assert change["added_ips"] == ["198.51.100.10"]

    print("\n[+] IP change assertions passed.")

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
            DELETE FROM subdomains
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
