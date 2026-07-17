"""
config.py — Loads all settings from .env file.
Copy .env.example to .env and fill in your values before running.
"""

import os
from dotenv import load_dotenv

load_dotenv()

# ── Monitoring ────────────────────────────────────────────────────────────────
# Default: a "monitored" folder created right inside the project directory.
# No permissions issue — it sits next to main.py.
# Override in .env with any path you like, e.g.:
#   WATCH_DIR=C:/Users/acer/Desktop/monitored
_DEFAULT_WATCH  = os.path.join(os.path.dirname(os.path.abspath(__file__)), "monitored")
WATCH_DIR       = os.getenv("WATCH_DIR", _DEFAULT_WATCH)

# ── Ollama / LLM ─────────────────────────────────────────────────────────────
OLLAMA_URL      = os.getenv("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL    = os.getenv("OLLAMA_MODEL", "llama3")
LLM_SENSITIVITY = float(os.getenv("LLM_SENSITIVITY", "0.5"))

# ── Email ─────────────────────────────────────────────────────────────────────
EMAIL_ENABLED   = os.getenv("EMAIL_ENABLED", "false").lower() == "true"
SMTP_HOST       = os.getenv("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT       = int(os.getenv("SMTP_PORT", "587"))
SMTP_USER       = os.getenv("SMTP_USER", "")
SMTP_PASS       = os.getenv("SMTP_PASS", "")
ALERT_RECIPIENT = os.getenv("ALERT_RECIPIENT", "")

# ── Logging ───────────────────────────────────────────────────────────────────
LOG_FILE        = os.getenv("LOG_FILE", "logs/dlp.log")
LOG_LEVEL       = os.getenv("LOG_LEVEL", "INFO")
