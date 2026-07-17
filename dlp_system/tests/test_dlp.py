"""
tests/test_dlp.py — Unit tests for core DLP modules.
Run with:  python -m pytest tests/ -v
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import base64
from core.decoder         import detect_and_decode
from core.entropy         import shannon_entropy, is_likely_encrypted
from core.pattern_matcher import scan_text, _luhn_check


# ── Decoder tests ─────────────────────────────────────────────────────────────

def test_base64_detected():
    secret  = "password=SuperSecret123"
    encoded = base64.b64encode(secret.encode()).decode()
    result  = detect_and_decode(encoded * 2)  # repeat to exceed min length
    assert result["detected"]
    assert "base64" in result["methods"]
    assert any("SuperSecret" in t for t in result["decoded_texts"])


def test_hex_detected():
    secret  = "confidential data here"
    encoded = secret.encode().hex()
    result  = detect_and_decode(encoded)
    assert result["detected"]
    assert "hex" in result["methods"]


def test_url_encoding_detected():
    encoded = "%70%61%73%73%77%6F%72%64%3D%74%65%73%74"  # password=test
    result  = detect_and_decode(encoded)
    assert result["detected"]
    assert "url" in result["methods"]


def test_clean_text_not_flagged():
    result = detect_and_decode("Hello, this is a normal sentence with no encoding.")
    assert not result["detected"]


# ── Entropy tests ─────────────────────────────────────────────────────────────

def test_low_entropy_text():
    data = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    assert shannon_entropy(data) < 1.0


def test_high_entropy_random():
    import os as _os
    data   = _os.urandom(4096)
    result = is_likely_encrypted(data)
    assert result["suspicious"]
    assert result["entropy"] > 7.0


def test_normal_text_entropy():
    data   = b"The quick brown fox jumps over the lazy dog." * 20
    result = is_likely_encrypted(data)
    assert not result["suspicious"]


# ── Luhn tests ────────────────────────────────────────────────────────────────

def test_luhn_valid_visa():
    assert _luhn_check("4532015112830366")


def test_luhn_valid_mastercard():
    assert _luhn_check("5425233430109903")


def test_luhn_invalid():
    assert not _luhn_check("1234567890123456")


# ── Pattern matcher tests ─────────────────────────────────────────────────────

def test_detects_credit_card():
    text   = "Please charge 4532015112830366 for the order."
    result = scan_text(text)
    types  = [f["type"] for f in result["findings"]]
    assert "credit_card" in types
    assert result["risk_score"] > 0


def test_detects_private_key():
    text   = "-----BEGIN RSA PRIVATE KEY-----\nMIIE..."
    result = scan_text(text)
    types  = [f["type"] for f in result["findings"]]
    assert "private_key" in types


def test_detects_aws_key():
    text   = "export AWS_KEY=AKIAIOSFODNN7EXAMPLE"
    result = scan_text(text)
    types  = [f["type"] for f in result["findings"]]
    assert "aws_key" in types


def test_detects_keywords():
    text   = "This is a confidential document. Do not share."
    result = scan_text(text)
    assert "confidential" in result["keywords_found"]


def test_clean_text_no_findings():
    text   = "Meeting notes: discussed project timeline and budget allocation."
    result = scan_text(text)
    assert result["risk_score"] == 0
    assert len(result["findings"]) == 0


def test_false_positive_card_rejected():
    # Invalid Luhn — should NOT appear in findings
    text   = "Reference number: 1234567890123456"
    result = scan_text(text)
    card_findings = [f for f in result["findings"] if f["type"] == "credit_card"]
    assert len(card_findings) == 0
