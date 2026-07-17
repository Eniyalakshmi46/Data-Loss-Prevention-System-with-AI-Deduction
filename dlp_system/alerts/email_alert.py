"""
alerts/email_alert.py — Sends email alerts via SMTP when a threat is detected.

Supports Gmail with App Passwords, or any SMTP server.
Set EMAIL_ENABLED=false in .env to disable without removing the code.
"""

import smtplib
import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text      import MIMEText

from config import SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, ALERT_RECIPIENT, EMAIL_ENABLED


def _build_body(report: dict) -> str:
    """Build a plain-text email body from the threat report."""
    ts      = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    sev     = report.get("severity", "low").upper()
    fname   = report.get("file", "unknown")
    summary = report.get("summary", "")

    lines = [
        "DLP SYSTEM — THREAT ALERT",
        "=" * 50,
        f"Timestamp : {ts}",
        f"Severity  : {sev}",
        f"File      : {fname}",
        f"Summary   : {summary}",
        "",
    ]

    enc = report.get("encoding", {})
    if enc.get("detected"):
        lines.append(f"Encoding detected : {', '.join(enc['methods'])}")

    ent = report.get("entropy", {})
    if ent.get("suspicious"):
        lines.append(f"Entropy           : {ent['entropy']} bits/byte (likely encrypted)")

    patterns = report.get("patterns", {})
    if patterns.get("findings"):
        types = list({f["type"] for f in patterns["findings"]})
        lines.append(f"Pattern types     : {', '.join(types)}")
        lines.append("")
        lines.append("Pattern details:")
        for f in patterns["findings"][:10]:
            lines.append(f"  [{f['type']}]  {f['match']}")

    if patterns.get("keywords_found"):
        lines.append(f"\nKeywords found    : {', '.join(patterns['keywords_found'])}")

    llm = report.get("llm", {})
    if llm.get("is_sensitive"):
        lines.append("")
        lines.append(f"LLM analysis      : SENSITIVE  (confidence {llm.get('confidence', 0):.0%})")
        lines.append(f"LLM reason        : {llm.get('reason', '')}")
        if llm.get("categories"):
            lines.append(f"LLM categories    : {', '.join(llm['categories'])}")

    lines += ["", "=" * 50, "This alert was generated automatically by the DLP system."]
    return "\n".join(lines)


def send_email_alert(report: dict):
    """Send a threat-alert email. Silently skips if EMAIL_ENABLED=false."""
    if not EMAIL_ENABLED:
        return

    if not SMTP_USER or not ALERT_RECIPIENT:
        print("[email_alert] SMTP_USER or ALERT_RECIPIENT not configured — skipping email.")
        return

    sev     = report.get("severity", "low").upper()
    fname   = report.get("file", "unknown").split("\\")[-1].split("/")[-1]
    subject = f"[DLP ALERT] [{sev}] Sensitive data detected in {fname}"
    body    = _build_body(report)

    msg = MIMEMultipart()
    msg["From"]    = SMTP_USER
    msg["To"]      = ALERT_RECIPIENT
    msg["Subject"] = subject
    msg.attach(MIMEText(body, "plain"))

    try:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
            server.ehlo()
            server.starttls()
            server.login(SMTP_USER, SMTP_PASS)
            server.sendmail(SMTP_USER, ALERT_RECIPIENT, msg.as_string())
        print(f"[email_alert] Alert sent to {ALERT_RECIPIENT}")
    except Exception as e:
        print(f"[email_alert] Failed to send email: {e}")
