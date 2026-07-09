#!/usr/bin/env python3
"""
Automated Log Analysis Tool
Author: Suhaimi Bin Samsudin
Date : 2016-07-02
Description: Scans authentication logs for suspicious activity (e.g., brute-force attacks)
             and triggers a simulated security alert.
"""

import json
import re
from collections import Counter

# Configuration thresholds
FAILED_LOGIN_THRESHOLD = 3

# Regex patterns for parsing and detection
LOG_PATTERN = r'(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}).*?\[.*?\] "(?P<method>\w+) (?P<url>\S+) .*?" (?P<status>\d{3})'
SQLI_PATTERN = r"(UNION\s+SELECT|SELECT\s+.*\s+FROM|'--|OR\s+\d+=\d+)"
SSH_FAILED_PATTERN = r"Failed password for .* from (\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"


def analyze_logs(log_file_path):
    failed_logins = Counter()
    sqli_attempts = []
    total_lines = 0

    try:
        with open(log_file_path, "r") as file:
            for line in file:
                total_lines += 1
                match = re.match(LOG_PATTERN, line)
                if not match:
                    continue

                data = match.groupdict()
                ip = data["ip"]
                url = data["url"]
                status = data["status"]

                # 1. Detect Brute Force (Track failed logins via 401 Unauthorized status)
                if status == "401":
                    failed_logins[ip] += 1

                # 2. Detect SQL Injection in the URL string
                if re.search(SQLI_PATTERN, url, re.IGNORECASE):
                    sqli_attempts.append({"ip": ip, "target_url": url})

                # 3. Detect failed login attempts #### code needs further debugging
                # if re.search(SSH_FAILED_PATTERN, line):
                #    ip_address = match.group(1)
                #    failed_attempts[ip_address] += 1


    except FileNotFoundError:
        print(f"[!] Error: The file {log_file_path} was not found.")
        return None

    # Filter brute force attackers based on our threshold
    brute_force_alerts = {
        ip: count
        for ip, count in failed_logins.items()
        self_count := count >= FAILED_LOGIN_THRESHOLD
    }



    # Structure the security report
    report = {
        "metrics": {"total_lines_processed": total_lines},
        "alerts": {
            "brute_force_detected": brute_force_alerts,
            "sql_injection_attempts": sqli_attempts,
        },
    }
    return report


def export_report(report_data, output_path="security_report.json"):
    with open(output_path, "w") as json_file:
        json.dump(report_data, json_file, indent=4)
    print(f"[+] Security report successfully generated: {output_path}")


if __name__ == "__main__":
    print("[*] Starting Log Analysis...")
    log_file = "sample_access.log"

    report = analyze_logs(log_file)
    if report:
        export_report(report)








































