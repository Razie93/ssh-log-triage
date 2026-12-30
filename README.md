# SSH Log Triage & Threat Intelligence Tool

A Python CLI automation tool that parses Linux SSH authentication logs (`auth.log`), detects rapid brute-force attacks using a sliding time window, enriches flagged IPs with threat intelligence from AbuseIPDB, and exports actionable JSON and CSV triage reports.

Built to automate repetitive Tier-1 SOC log triage and reduce alert fatigue by filtering out isolated typos from actual brute-force bursts.

---

## Key Features

* **Syslog Regex Parsing:** Extracts timestamps, usernames, and source IPv4 addresses from failed SSH login attempts while ignoring successful authentications.
* **Sliding Time-Window Detection:** Uses a configurable time window (default: 5+ failed attempts within 5 minutes) to distinguish real brute-force bursts from spread-out login errors.
* **Threat Intelligence Enrichment:** Optionally queries the [AbuseIPDB API](https://www.abuseipdb.com/) to append abuse confidence scores, country codes, ISP details, and total community reports.
* **Actionable Reporting:** Exports both structured **JSON** and flat **CSV** reports, including ready-to-run `ufw` firewall block commands for each flagged IP.
* **Automated Unit Testing:** Includes a `pytest` suite covering log parsing, burst detection, false-positive filtering, and CSV generation.

---

## Tech Stack

* **Language:** Python 3
* **Libraries:** `requests`, `python-dotenv`, `pytest`, `argparse`, `re`, `csv`, `json`
* **Security & Ops:** Linux Syslog (`auth.log`), AbuseIPDB REST API, Git/GitHub

---

## Quick Start

### 1. Clone and Set Up Environment

```bash
git clone https://github.com/Razie93/ssh-log-triage.git
cd ssh-log-triage
python -m venv venv
```

Activate the virtual environment:

* **Windows (PowerShell):** `.\venv\Scripts\Activate.ps1`
* **macOS / Linux:** `source venv/bin/activate`

Install dependencies:

```bash
pip install -r requirements.txt
```

### 2. Configure API Key (Optional — for Threat Intel)

Create a `.env` file in the project root (ignored by Git):

```env
ABUSEIPDB_API_KEY=your_api_key_here
```

### 3. Run the Tool

Basic triage (local log analysis only):

```bash
python src/log_triage.py --log data/sample_auth.log --threshold 5 --window 5
```

With AbuseIPDB enrichment:

```bash
python src/log_triage.py --log data/sample_auth.log --threshold 5 --window 5 --enrich
```

---

## Sample Output

**Terminal:**

```text
Triage complete. 1 IP(s) flagged.
JSON saved to: output/report.json
CSV saved to:  output/report.csv
```

**`output/report.json`:**

```json
[
  {
    "ip": "185.220.101.45",
    "total_failed_attempts": 6,
    "max_attempts_in_window": 6,
    "window_minutes": 5,
    "burst_start": "2026-12-30T08:12:01",
    "burst_end": "2026-12-30T08:12:25",
    "recommended_block_cmd": "sudo ufw deny from 185.220.101.45",
    "threat_intel": {
      "abuse_score": 100,
      "country": "DE",
      "isp": "Tor Exit Node",
      "total_reports": 1420
    }
  }
]
```

---

## Running Tests

```bash
python -m pytest -v
```

---

## Project Structure

```text
ssh-log-triage/
├── data/
│   └── sample_auth.log   # Sanitized sample log for testing and demos
├── src/
│   └── log_triage.py     # Main CLI application
├── tests/
│   └── test_triage.py    # Pytest unit test suite
├── .gitignore            # Excludes .env, venv/, and generated outputs
├── requirements.txt      # Pinned dependencies
└── README.md
```

---

## Security & Privacy Notes

* API keys are loaded via environment variables (`.env`) and are excluded from version control via `.gitignore`.
* Sample logs use sanitized/publicly known test data and contain no real private server credentials.
