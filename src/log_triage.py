import argparse
import csv
import json
import os
import re
from collections import defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path

import requests
from dotenv import load_dotenv

# Captures syslog timestamp (e.g., "Dec 30 08:12:01"), username, and IPv4 address
FAILED_SSH_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+.*"
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)


def parse_timestamp(ts_str: str, year: int | None = None) -> datetime:
    """Convert syslog timestamp string into a datetime object."""
    target_year = year or datetime.now().year
    # Normalize multiple spaces (e.g., "Dec  5" -> "Dec 5")
    normalized = " ".join(ts_str.split())
    return datetime.strptime(f"{target_year} {normalized}", "%Y %b %d %H:%M:%S")


def parse_log(log_path: Path, year: int | None = None) -> dict[str, list[datetime]]:
    """Return a dict mapping each IP to a sorted list of failed login timestamps."""
    attempts_by_ip: dict[str, list[datetime]] = defaultdict(list)

    with log_path.open("r", encoding="utf-8", errors="ignore") as file:
        for line in file:
            match = FAILED_SSH_PATTERN.search(line)
            if match:
                ts = parse_timestamp(match.group("timestamp"), year=year)
                attempts_by_ip[match.group("ip")].append(ts)

    for ip in attempts_by_ip:
        attempts_by_ip[ip].sort()

    return dict(attempts_by_ip)


def detect_brute_force(
    attempts_by_ip: dict[str, list[datetime]],
    threshold: int = 5,
    window_minutes: int = 5,
) -> list[dict]:
    """Flag IPs that hit `threshold` failed attempts within `window_minutes`."""
    flagged = []
    window_delta = timedelta(minutes=window_minutes)

    for ip, timestamps in attempts_by_ip.items():
        window: deque[datetime] = deque()
        max_burst = 0
        burst_start = None
        burst_end = None

        for ts in timestamps:
            window.append(ts)
            while window and (ts - window[0]) > window_delta:
                window.popleft()

            if len(window) > max_burst:
                max_burst = len(window)
                burst_start = window[0]
                burst_end = window[-1]

        if max_burst >= threshold and burst_start and burst_end:
            flagged.append(
                {
                    "ip": ip,
                    "total_failed_attempts": len(timestamps),
                    "max_attempts_in_window": max_burst,
                    "window_minutes": window_minutes,
                    "burst_start": burst_start.isoformat(),
                    "burst_end": burst_end.isoformat(),
                    "recommended_block_cmd": f"sudo ufw deny from {ip}",
                }
            )

    return flagged


def check_abuseipdb(ip: str, api_key: str) -> dict:
    """Query AbuseIPDB for threat intelligence on a single IP."""
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Accept": "application/json", "Key": api_key}
    params = {"ipAddress": ip, "maxAgeInDays": 90}

    try:
        response = requests.get(url, headers=headers, params=params, timeout=10)
        response.raise_for_status()
        data = response.json().get("data", {})
        return {
            "abuse_score": data.get("abuseConfidenceScore", 0),
            "country": data.get("countryCode", "Unknown"),
            "isp": data.get("isp", "Unknown"),
            "total_reports": data.get("totalReports", 0),
        }
    except requests.RequestException as exc:
        return {"error": str(exc)}


def export_csv(flagged: list[dict], csv_path: Path) -> None:
    """Export flagged IP findings to a flat CSV file."""
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "ip",
        "total_failed_attempts",
        "max_attempts_in_window",
        "window_minutes",
        "burst_start",
        "burst_end",
        "abuse_score",
        "country",
        "isp",
        "recommended_block_cmd",
    ]

    with csv_path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        for entry in flagged:
            intel = entry.get("threat_intel", {})
            writer.writerow(
                {
                    "ip": entry["ip"],
                    "total_failed_attempts": entry["total_failed_attempts"],
                    "max_attempts_in_window": entry["max_attempts_in_window"],
                    "window_minutes": entry["window_minutes"],
                    "burst_start": entry["burst_start"],
                    "burst_end": entry["burst_end"],
                    "abuse_score": intel.get("abuse_score", "N/A"),
                    "country": intel.get("country", "N/A"),
                    "isp": intel.get("isp", "N/A"),
                    "recommended_block_cmd": entry["recommended_block_cmd"],
                }
            )


def main():
    load_dotenv()
    api_key = os.getenv("ABUSEIPDB_API_KEY")

    parser = argparse.ArgumentParser(description="SSH Log Triage & Threat Intel Tool")
    parser.add_argument("--log", required=True, type=Path, help="Path to auth.log file")
    parser.add_argument("--threshold", type=int, default=5, help="Failed login threshold")
    parser.add_argument("--window", type=int, default=5, help="Sliding window in minutes")
    parser.add_argument("--output", type=Path, default=Path("output/report.json"), help="Output JSON path")
    parser.add_argument("--csv", type=Path, default=Path("output/report.csv"), help="Output CSV path")
    parser.add_argument("--enrich", action="store_true", help="Enrich flagged IPs via AbuseIPDB")
    args = parser.parse_args()

    attempts = parse_log(args.log)
    flagged = detect_brute_force(attempts, threshold=args.threshold, window_minutes=args.window)

    if args.enrich and api_key:
        for entry in flagged:
            entry["threat_intel"] = check_abuseipdb(entry["ip"], api_key)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(flagged, indent=2), encoding="utf-8")
    export_csv(flagged, args.csv)

    print(f"Triage complete. {len(flagged)} IP(s) flagged.")
    print(f"JSON saved to: {args.output}")
    print(f"CSV saved to:  {args.csv}")


if __name__ == "__main__":
    main()