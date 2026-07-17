"""
core/pattern_matcher.py — Rule-based detection of sensitive data patterns.

Covers:
  - Passwords / secrets
  - Credit card numbers (with Luhn validation)
  - Social Security Numbers
  - API keys / tokens
  - Financial keywords
  - Confidential keywords
  - Email addresses in bulk
  - Private keys / certificates
"""

import re


CONFIDENTIAL_KEYWORDS = [
    "confidential", "top secret", "classified", "do not share",
    "internal only", "restricted", "proprietary", "not for distribution",
    "sensitive", "private and confidential",
]

PASSWORD_KEYWORDS = [
    "password", "passwd", "pwd", "secret", "passphrase",
    "api_key", "api key", "apikey", "access_token", "auth_token",
    "bearer", "private_key", "client_secret",
]

FINANCIAL_KEYWORDS = [
    "bank account", "account number", "routing number", "swift code",
    "iban", "wire transfer", "credit card", "debit card", "cvv", "expiry",
    "ssn", "social security", "tax id", "ein", "cardholder",
]

_CARD_CONTEXT_WORDS = {
    "card", "visa", "mastercard", "amex", "cvv", "expir", "cardholder",
    "payment", "credit", "debit", "billing", "checkout", "invoice",
}

PATTERNS = {
    "credit_card": re.compile(
        r'\b(?:\d{4}[\s\-]\d{4}[\s\-]\d{4}[\s\-]\d{4}'
        r'|\d{4}[\s\-]\d{6}[\s\-]\d{5}'
        r'|\d{4}[\s\-]\d{4}[\s\-]\d{4}[\s\-]\d{1,4})\b'
    ),
    "ssn":              re.compile(r'\b\d{3}-\d{2}-\d{4}\b'),
    "email_bulk":       re.compile(r'[\w.+-]{2,}@[\w-]{2,}\.[\w.]{2,}'),
    "private_key":      re.compile(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----'),
    "aws_key":          re.compile(r'\bAKIA[0-9A-Z]{16}\b'),
    "jwt_token":        re.compile(r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'),
    "phone_number":     re.compile(r'\b(?:\+\d{1,3}[\s\-]?)?\(?\d{3}\)?[\s.\-]\d{3}[\s.\-]\d{4}\b'),
    "password_inline":  re.compile(r'(?:password|passwd|pwd|pass)\s*[=:]\s*\S{6,}', re.IGNORECASE),
    "connection_string":re.compile(r'(?:mongodb|mysql|postgres|postgresql|mssql|redis|amqp)://[^\s"\'<>]{8,}', re.IGNORECASE),
    "google_api_key":   re.compile(r'\bAIza[0-9A-Za-z\-_]{35}\b'),
    "github_token":     re.compile(r'\bgh[pousr]_[A-Za-z0-9]{36,}\b'),
    "slack_token":      re.compile(r'\bxox[baprs]-[0-9A-Za-z\-]{10,}\b'),
}


def _luhn_check(number: str) -> bool:
    digits = [int(d) for d in number if d.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    total = 0
    for i, digit in enumerate(reversed(digits)):
        if i % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def _has_card_context(text: str, match_start: int, window: int = 300) -> bool:
    start   = max(0, match_start - window)
    end     = min(len(text), match_start + window)
    snippet = text[start:end].lower()
    return any(w in snippet for w in _CARD_CONTEXT_WORDS)


def _extract_context(text: str, match_start: int, match_end: int,
                     window: int = 120) -> str:
    start   = max(0, match_start - window)
    end     = min(len(text), match_end + window)
    snippet = text[start:end].replace('\n', ' ').replace('\r', '').strip()
    if start > 0:
        snippet = "…" + snippet
    if end < len(text):
        snippet = snippet + "…"
    return snippet


def scan_text(text: str) -> dict:
    text_lower     = text.lower()
    findings       = []
    seen           = set()
    keywords_found = []

    for kw in CONFIDENTIAL_KEYWORDS + PASSWORD_KEYWORDS + FINANCIAL_KEYWORDS:
        if kw in text_lower:
            keywords_found.append(kw)

    for ptype, regex in PATTERNS.items():
        for match in regex.finditer(text):
            raw = match.group(0)
            key = (ptype, raw[:40])
            if key in seen:
                continue
            seen.add(key)

            if ptype == "credit_card":
                clean = re.sub(r'[\s\-]', '', raw)
                if not _luhn_check(clean):
                    continue
                if not _has_card_context(text, match.start()):
                    continue

            context = _extract_context(text, match.start(), match.end())
            findings.append({
                "type":      ptype,
                "match":     raw[:80] + ("…" if len(raw) > 80 else ""),
                "context":   context[:300],
                "validated": True,
            })

    HIGH_VALUE   = {"private_key", "aws_key", "jwt_token", "password_inline",
                    "connection_string", "google_api_key", "github_token", "slack_token"}
    MEDIUM_VALUE = {"credit_card", "ssn"}
    LOW_VALUE    = {"email_bulk", "phone_number"}

    score = 0
    score += min(len(keywords_found) * 8, 30)
    unique_types = set(f["type"] for f in findings)
    for t in unique_types:
        if t in HIGH_VALUE:
            score += 35
        elif t in MEDIUM_VALUE:
            score += 20
        elif t in LOW_VALUE:
            score += 5
    if len(unique_types & HIGH_VALUE) >= 2:
        score += 15
    score = min(score, 100)

    return {
        "findings":       findings,
        "keywords_found": list(set(keywords_found)),
        "risk_score":     score,
    }