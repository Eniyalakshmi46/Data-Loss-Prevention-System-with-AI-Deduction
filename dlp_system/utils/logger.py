"""
utils/logger.py — Sets up structured logging to both console and a rotating log file.
"""

import logging
import os
import json
import datetime
from logging.handlers import RotatingFileHandler
from config import LOG_FILE, LOG_LEVEL


def setup_logger(name: str = "dlp") -> logging.Logger:
    """Configure and return the DLP logger."""
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)

    logger = logging.getLogger(name)
    logger.setLevel(getattr(logging, LOG_LEVEL.upper(), logging.INFO))

    if logger.handlers:
        return logger  # Already configured

    fmt = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    # File handler — rotates at 5 MB, keeps 5 backups
    fh = RotatingFileHandler(LOG_FILE, maxBytes=5 * 1024 * 1024, backupCount=5, encoding="utf-8")
    fh.setFormatter(fmt)
    logger.addHandler(fh)

    return logger


def log_threat(logger: logging.Logger, report: dict):
    """Log a structured JSON threat report entry."""
    entry = {
        "timestamp": datetime.datetime.now().isoformat(),
        "file":      report.get("file"),
        "severity":  report.get("severity"),
        "summary":   report.get("summary"),
        "encoding_methods":   report.get("encoding", {}).get("methods", []),
        "entropy":            report.get("entropy", {}).get("entropy"),
        "pattern_types":      [f["type"] for f in report.get("patterns", {}).get("findings", [])],
        "keywords":           report.get("patterns", {}).get("keywords_found", []),
        "llm_sensitive":      report.get("llm", {}).get("is_sensitive", False),
        "llm_confidence":     report.get("llm", {}).get("confidence", 0.0),
        "llm_categories":     report.get("llm", {}).get("categories", []),
    }
    logger.warning("THREAT | %s", json.dumps(entry, ensure_ascii=False))


def log_clean(logger: logging.Logger, filepath: str):
    """Log a clean file event at DEBUG level."""
    logger.debug("CLEAN  | %s", filepath)


def log_error(logger: logging.Logger, filepath: str, error: str):
    """Log an analysis error."""
    logger.error("ERROR  | %s | %s", filepath, error)


def write_dashboard_feed(report: dict):
    """
    Append the latest threat report to logs/dashboard_feed.json.
    The dashboard HTML polls this file every 3 seconds to show live alerts.
    """
    import pathlib
    feed_path = pathlib.Path("logs/dashboard_feed.json")
    feed = []
    if feed_path.exists():
        try:
            feed = json.loads(feed_path.read_text(encoding="utf-8"))
        except Exception:
            feed = []
    feed.insert(0, {
        "id":           int(datetime.datetime.now().timestamp() * 1000),
        "timestamp":    datetime.datetime.now().isoformat(),
        "file":         report.get("file", ""),
        "severity":     report.get("severity", "low"),
        "summary":      report.get("summary", ""),
        "methods":      report.get("encoding", {}).get("methods", []),
        "entropy":      report.get("entropy", {}).get("entropy", 0.0),
        "patterns":     [f["type"] for f in report.get("patterns", {}).get("findings", [])],
        "keywords":     report.get("patterns", {}).get("keywords_found", []),
        "llm_sensitive": report.get("llm", {}).get("is_sensitive", False),
        "llm_conf":     report.get("llm", {}).get("confidence", 0.0),
        "llm_reason":   report.get("llm", {}).get("reason", ""),
        "llm_cats":     report.get("llm", {}).get("categories", []),
    })
    feed = feed[:200]  # keep latest 200 alerts
    feed_path.write_text(json.dumps(feed, indent=2, ensure_ascii=False), encoding="utf-8")
