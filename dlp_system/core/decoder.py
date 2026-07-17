"""
core/decoder.py — Detects and decodes Base64, Hex, and URL-encoded content.
"""

import re
import base64
import binascii
from urllib.parse import unquote


# ── Regex patterns ────────────────────────────────────────────────────────────

# Base64: groups of 4 base64 chars (with optional padding)
_BASE64_RE = re.compile(
    r'(?:[A-Za-z0-9+/]{4}){4,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?'
)

# Hex string: even-length sequence of hex digits (min 16 chars = 8 bytes)
_HEX_RE = re.compile(r'\b[0-9A-Fa-f]{16,}\b')

# URL encoding: at least 3 percent-encoded sequences
_URL_RE = re.compile(r'(?:%[0-9A-Fa-f]{2}){3,}')


def _try_base64(text: str) -> list[str]:
    """Find and decode Base64 blobs in text."""
    results = []
    for match in _BASE64_RE.finditer(text):
        blob = match.group(0)
        try:
            decoded = base64.b64decode(blob).decode("utf-8", errors="ignore")
            if len(decoded.strip()) > 8:
                results.append(decoded)
        except Exception:
            pass
    return results


def _try_hex(text: str) -> list[str]:
    """Find and decode hex strings in text."""
    results = []
    for match in _HEX_RE.finditer(text):
        blob = match.group(0)
        # Must be even length
        if len(blob) % 2 != 0:
            blob = blob[:-1]
        try:
            decoded = binascii.unhexlify(blob).decode("utf-8", errors="ignore")
            if len(decoded.strip()) > 4:
                results.append(decoded)
        except Exception:
            pass
    return results


def _try_url(text: str) -> list[str]:
    """Find and decode URL-encoded sequences in text."""
    results = []
    for match in _URL_RE.finditer(text):
        try:
            decoded = unquote(match.group(0))
            if decoded != match.group(0) and len(decoded.strip()) > 4:
                results.append(decoded)
        except Exception:
            pass
    return results


def detect_and_decode(raw: str) -> dict:
    """
    Scan raw text for encoding patterns. Returns:
      {
        "detected": bool,
        "methods": ["base64", "hex", "url"],
        "decoded_texts": ["...", ...]
      }
    """
    methods = []
    decoded_texts = []

    b64 = _try_base64(raw)
    if b64:
        methods.append("base64")
        decoded_texts.extend(b64)

    hex_ = _try_hex(raw)
    if hex_:
        methods.append("hex")
        decoded_texts.extend(hex_)

    url = _try_url(raw)
    if url:
        methods.append("url")
        decoded_texts.extend(url)

    return {
        "detected": bool(methods),
        "methods": methods,
        "decoded_texts": decoded_texts,
    }
