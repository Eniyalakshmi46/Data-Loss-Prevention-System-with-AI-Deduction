# Intelligent DLP System

A real-time Data Loss Prevention system for Windows that detects sensitive data
hidden inside encoded, encrypted, or obfuscated files — combining rule-based
detection with a locally hosted LLM for semantic analysis.

---

## Features

| Layer | Technique | What it catches |
|---|---|---|
| File monitoring | watchdog (Windows) | Any new/modified file in real time |
| Encoding detection | Regex + charset analysis | Base64, Hex, URL-encoded payloads |
| Encryption detection | Shannon entropy | Encrypted / compressed files |
| Pattern matching | Regex + Luhn algorithm | Credit cards, SSNs, API keys, private keys, JWTs |
| Keyword scanning | Dictionary lookup | Passwords, confidential terms, financial data |
| Semantic analysis | Local LLM via Ollama | Context-aware sensitive data understanding |
| Alerting | Console + Email + Log file | Real-time multi-channel notifications |

---

## Project Structure

```
dlp_system/
├── main.py                  ← Entry point (CLI)
├── config.py                ← Loads settings from .env
├── requirements.txt
├── .env.example             ← Copy to .env and fill in your values
│
├── core/
│   ├── analyzer.py          ← Full pipeline orchestrator
│   ├── monitor.py           ← Real-time file system watcher
│   ├── decoder.py           ← Base64 / Hex / URL decode
│   ├── entropy.py           ← Shannon entropy (encryption detection)
│   ├── pattern_matcher.py   ← Regex patterns + Luhn algorithm
│   └── llm_analyzer.py      ← Ollama LLM semantic analysis
│
├── alerts/
│   ├── console_alert.py     ← Color-coded terminal alerts
│   └── email_alert.py       ← SMTP email notifications
│
├── utils/
│   └── logger.py            ← Rotating file logger (JSON structured)
│
├── logs/                    ← Auto-created; dlp.log written here
├── quarantine/              ← Reserved for future quarantine feature
└── tests/
    └── test_dlp.py          ← Unit tests (pytest)
```

---

## Prerequisites

### 1. Python 3.11+
Download from https://www.python.org/downloads/
During install, check **"Add Python to PATH"**.

### 2. Ollama (local LLM)
Download from https://ollama.com/download/windows and install.

Then pull a model (pick one):
```cmd
ollama pull llama3
ollama pull mistral
ollama pull gemma2
ollama pull phi3
```

Start the Ollama server (it runs in the background automatically after install).

---

## Installation

### Step 1 — Clone or download this project
Place the `dlp_system` folder anywhere, e.g. `C:\dlp_system`.

### Step 2 — Open Command Prompt in the project folder
```cmd
cd C:\dlp_system
```

### Step 3 — Create a virtual environment
```cmd
python -m venv venv
venv\Scripts\activate
```

### Step 4 — Install dependencies
```cmd
pip install -r requirements.txt
```

### Step 5 — Configure the system
```cmd
copy .env.example .env
notepad .env
```

Fill in your values:

```env
# Directory to monitor
WATCH_DIR=C:/Users/YourName/Desktop/monitored

# Ollama model (must match what you pulled)
OLLAMA_MODEL=llama3

# Email alerts
EMAIL_ENABLED=true
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=your_email@gmail.com
SMTP_PASS=your_gmail_app_password
ALERT_RECIPIENT=security@yourcompany.com
```

> **Gmail App Password**: Go to your Google Account → Security → 2-Step Verification → App Passwords → generate one for "Mail".

---

## Usage

### Monitor a directory (real-time)
```cmd
python main.py
```
Uses `WATCH_DIR` from your `.env`.

```cmd
python main.py --watch C:\Users\YourName\Documents\sensitive
```
Override the watch directory from the command line.

```cmd
python main.py --verbose
```
Also prints a green line for every clean file processed.

### Scan a single file (one-shot)
```cmd
python main.py --scan C:\path\to\suspicious_file.txt
```
Prints a full JSON report to the terminal. Useful for testing.

---

## Running the Tests

```cmd
pip install pytest
python -m pytest tests/ -v
```

Expected output:
```
tests/test_dlp.py::test_base64_detected          PASSED
tests/test_dlp.py::test_hex_detected             PASSED
tests/test_dlp.py::test_url_encoding_detected    PASSED
tests/test_dlp.py::test_clean_text_not_flagged   PASSED
tests/test_dlp.py::test_low_entropy_text         PASSED
tests/test_dlp.py::test_high_entropy_random      PASSED
tests/test_dlp.py::test_normal_text_entropy      PASSED
tests/test_dlp.py::test_luhn_valid_visa          PASSED
tests/test_dlp.py::test_luhn_valid_mastercard    PASSED
tests/test_dlp.py::test_luhn_invalid             PASSED
tests/test_dlp.py::test_detects_credit_card      PASSED
tests/test_dlp.py::test_detects_private_key      PASSED
tests/test_dlp.py::test_detects_aws_key          PASSED
tests/test_dlp.py::test_detects_keywords         PASSED
tests/test_dlp.py::test_clean_text_no_findings   PASSED
tests/test_dlp.py::test_false_positive_card_rejected PASSED
```

---

## Testing the System Manually

### Test 1 — Base64 encoded password
Create a file in your monitored directory:
```python
import base64
payload = base64.b64encode(b"password=Admin@123&api_key=AKIAIOSFODNN7EXAMPLE").decode()
with open("C:/Users/YourName/Desktop/monitored/test_b64.txt", "w") as f:
    f.write(payload * 3)
```
Expected: **HIGH** or **CRITICAL** alert with `base64` encoding and `aws_key` pattern.

### Test 2 — Credit card in plain text
```cmd
echo Card number: 4532015112830366, CVV: 123, Expiry: 12/26 > monitored\test_card.txt
```
Expected: **MEDIUM** or **HIGH** alert with `credit_card` pattern.

### Test 3 — Encrypted/high-entropy file
```python
import os
with open("C:/Users/YourName/Desktop/monitored/test_enc.bin", "wb") as f:
    f.write(os.urandom(8192))
```
Expected: entropy alert (suspicious = True, ~7.9 bits/byte).

### Test 4 — Hex-encoded confidential document
```python
data = "CONFIDENTIAL: Project budget Q4 2025 = $4,200,000".encode().hex()
with open("C:/Users/YourName/Desktop/monitored/test_hex.txt", "w") as f:
    f.write(data)
```
Expected: `hex` encoding detected + `confidential` keyword.

---

## How the Pipeline Works

```
File created/modified
        │
        ▼
[1] Read file bytes + text
        │
        ▼
[2] Shannon entropy check
    entropy ≥ 7.2 → flag as possibly encrypted
        │
        ▼
[3] Encoding detection
    Base64 / Hex / URL → decode hidden payloads
        │
        ▼
[4] Pattern matching (rule-based)
    Credit cards (+ Luhn) / SSN / API keys /
    Private keys / JWT / Keywords
        │
        ▼
[5] LLM semantic analysis (Ollama, local)
    Only triggered if risk_score > 0 or entropy suspicious
        │
        ▼
[6] Threat verdict + severity scoring
    low / medium / high / critical
        │
        ▼
[7] Alerts: Console + Email + Log file
```

---

## Severity Levels

| Severity | Trigger condition |
|---|---|
| **critical** | Risk score ≥ 60, or LLM confidence > 80% |
| **high** | Risk score ≥ 40, or LLM flagged sensitive |
| **medium** | Risk score ≥ 20, or high entropy file |
| **low** | No threat detected |

---

## Log File Format

Logs are written to `logs/dlp.log` as structured JSON lines:

```json
{
  "timestamp": "2025-03-21T14:32:10.123456",
  "file": "C:/monitored/report.txt",
  "severity": "high",
  "summary": "Encoded content detected (base64) | Sensitive patterns: credit_card, aws_key",
  "encoding_methods": ["base64"],
  "entropy": 4.21,
  "pattern_types": ["credit_card", "aws_key"],
  "keywords": ["confidential", "password"],
  "llm_sensitive": true,
  "llm_confidence": 0.91,
  "llm_categories": ["credentials", "financial_data"]
}
```

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `ModuleNotFoundError: watchdog` | Run `pip install -r requirements.txt` inside the venv |
| `Ollama not reachable` | Start Ollama: run `ollama serve` in a separate terminal |
| `LLM returned non-JSON response` | Try a different model; some small models don't follow JSON prompts reliably |
| Email not sending | Check App Password; ensure 2FA is enabled on Gmail |
| No alerts appearing | Use `--verbose` flag; drop a test file in the monitored folder |
| `Access Denied` on a file | DLP tried to read a locked file; it will retry on next modification |

---

## Privacy & Security Notes

- The LLM runs **entirely locally** via Ollama — no data is sent to external servers.
- The system reads files but never modifies or deletes them (quarantine is a future feature).
- Email alerts contain file names and pattern summaries but **not** the full file content.
- Log files are stored locally and rotate automatically at 5 MB.

---

## License
MIT — free to use, modify, and distribute.
