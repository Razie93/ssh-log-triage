import csv
from datetime import datetime
from pathlib import Path

from src.log_triage import detect_brute_force, export_csv, parse_log


def test_parse_log_extracts_only_failed_ssh(tmp_path: Path):
    sample = tmp_path / "auth.log"
    sample.write_text(
        "Dec 30 08:12:01 srv sshd[1]: Failed password for root from 10.0.0.5 port 22 ssh2\n"
        "Dec 30 08:12:05 srv sshd[2]: Accepted password for john from 10.0.0.9 port 22 ssh2\n"
        "Dec 30 08:12:10 srv sshd[3]: Failed password for invalid user admin from 10.0.0.5 port 22 ssh2\n",
        encoding="utf-8",
    )

    result = parse_log(sample, year=2026)
    assert "10.0.0.5" in result
    assert len(result["10.0.0.5"]) == 2
    assert "10.0.0.9" not in result


def test_detect_brute_force_flags_rapid_burst():
    attempts = {
        "185.220.101.45": [
            datetime(2026, 12, 30, 8, 0, 0),
            datetime(2026, 12, 30, 8, 0, 15),
            datetime(2026, 12, 30, 8, 1, 0),
            datetime(2026, 12, 30, 8, 2, 0),
            datetime(2026, 12, 30, 8, 3, 0),
        ]
    }
    flagged = detect_brute_force(attempts, threshold=5, window_minutes=5)
    assert len(flagged) == 1
    assert flagged[0]["ip"] == "185.220.101.45"
    assert flagged[0]["max_attempts_in_window"] == 5


def test_detect_brute_force_ignores_slow_attempts():
    # 5 attempts spaced 10 minutes apart should NOT trigger a 5-minute window
    attempts = {
        "45.155.205.233": [
            datetime(2026, 12, 30, 8, 0, 0),
            datetime(2026, 12, 30, 8, 10, 0),
            datetime(2026, 12, 30, 8, 20, 0),
            datetime(2026, 12, 30, 8, 30, 0),
            datetime(2026, 12, 30, 8, 40, 0),
        ]
    }
    flagged = detect_brute_force(attempts, threshold=5, window_minutes=5)
    assert len(flagged) == 0


def test_export_csv_writes_valid_rows(tmp_path: Path):
    csv_file = tmp_path / "report.csv"
    flagged = [
        {
            "ip": "185.220.101.45",
            "total_failed_attempts": 6,
            "max_attempts_in_window": 6,
            "window_minutes": 5,
            "burst_start": "2026-12-30T08:12:01",
            "burst_end": "2026-12-30T08:12:25",
            "recommended_block_cmd": "sudo ufw deny from 185.220.101.45",
            "threat_intel": {"abuse_score": 100, "country": "DE", "isp": "Tor Exit"},
        }
    ]

    export_csv(flagged, csv_file)

    with csv_file.open("r", encoding="utf-8") as file:
        rows = list(csv.DictReader(file))

    assert len(rows) == 1
    assert rows[0]["ip"] == "185.220.101.45"
    assert rows[0]["abuse_score"] == "100"