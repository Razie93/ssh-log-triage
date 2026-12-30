import argparse
import json
import os
import re
from collections import Counter
from pathlib import Path

import requests
from dotenv import load_dotenv


FAILED_SSH_PATTERN = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)


def parse_log(log_path: Path) -> Counter:
    """Return a Counter of failed SSH login attempts per IP address."""
    ip_counts = Counter()
    with log_path.open("r", encoding="utf-8", errors="ignore") as file:
        for line in file:
            match = FAILED_SSH_PATTERN.search(line)
            if match:
                ip_counts[match.group("ip")] += 1
    return ip_counts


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


def main():
    load_dotenv()
    api_key = os.getenv("ABUSEIPDB_API_KEY")

    parser = argparse.ArgumentParser(description="SSH Log Triage & Threat Intel Tool")
    parser.add_argument("--log", required=True, type=Path, help="Path to auth.log file")
    parser.add_argument("--threshold", type=int, default=5, help="Failed login threshold")
    parser.add_argument("--output", type=Path, default=Path("output/report.json"), help="Output JSON path")
    parser.add_argument("--enrich", action="store_true", help="Enrich flagged IPs via AbuseIPDB")
    args = parser.parse_args()

    ip_counts = parse_log(args.log)
    flagged = []

    for ip, count in ip_counts.items():
        if count >= args.threshold:
            entry = {
                "ip": ip,
                "failed_attempts": count,
                "recommended_block_cmd": f"sudo ufw deny from {ip}",
            }
            if args.enrich and api_key:
                entry["threat_intel"] = check_abuseipdb(ip, api_key)
            flagged.append(entry)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(flagged, indent=2), encoding="utf-8")
    print(f"Triage complete. {len(flagged)} IP(s) flagged. Report saved to {args.output}")


if __name__ == "__main__":
    main()