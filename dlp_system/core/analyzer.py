"""
core/analyzer.py — Orchestrates the full DLP analysis pipeline for a single file.

Pipeline:
  1. Read file content (text extraction)
  2. Entropy check  →  flag encrypted/compressed files
  3. Encoding detection + decoding  →  decode hidden payloads
  4. Pattern matching  →  rule-based sensitive data detection
  5. LLM semantic analysis  →  context-aware verdict (if rule score > 0)
  6. Final verdict  →  combined threat report
"""

import os
from core.entropy         import is_likely_encrypted
from core.decoder         import detect_and_decode
from core.pattern_matcher import scan_text
from core.llm_analyzer    import analyze_with_llm


def _extract_pdf_text(path: str) -> str:
    """Extract plain text from a PDF file using pdfminer (no dependencies needed)."""
    try:
        import pdfminer.high_level
        import io
        with open(path, "rb") as f:
            return pdfminer.high_level.extract_text(f) or ""
    except ImportError:
        # pdfminer not installed — fall back to raw byte decode
        return ""
    except Exception:
        return ""

MAX_TEXT_BYTES  = 500_000
THREAT_THRESHOLD = 30


def _read_file(path: str) -> tuple[bytes, str]:
    with open(path, "rb") as f:
        raw_bytes = f.read(MAX_TEXT_BYTES)
    text = raw_bytes.decode("utf-8", errors="ignore")
    return raw_bytes, text


def _is_likely_binary(raw_bytes: bytes) -> bool:
    sample = raw_bytes[:512]
    if not sample:
        return False
    non_text = sum(1 for b in sample if b < 9 or (13 < b < 32 and b != 27))
    return (non_text / len(sample)) > 0.15


def analyze_file(filepath: str) -> dict:
    report = {
        "file":              filepath,
        "threat_detected":   False,
        "severity":          "low",
        "entropy":           {},
        "encoding":          {},
        "patterns":          {},
        "llm":               {},
        "decoded_snippets":  [],
        "violation_content": [],
        "summary":           "",
    }

    try:
        raw_bytes, text = _read_file(filepath)
    except Exception as e:
        report["summary"] = f"Could not read file: {e}"
        return report

    if _is_likely_binary(raw_bytes):
        report["summary"] = "Binary file — skipped"
        return report

    entropy_result = is_likely_encrypted(raw_bytes)
    report["entropy"] = entropy_result

    encoding_result = detect_and_decode(text)
    report["encoding"] = encoding_result

    decoded_snippets = []
    all_text = text
    if encoding_result["detected"]:
        for decoded in encoding_result["decoded_texts"][:5]:
            snippet = decoded[:400].strip()
            if len(snippet) > 10:
                decoded_snippets.append({
                    "method":  encoding_result["methods"][0] if encoding_result["methods"] else "unknown",
                    "snippet": snippet,
                })
        all_text += "\n" + "\n".join(encoding_result["decoded_texts"])
    report["decoded_snippets"] = decoded_snippets

    pattern_result = scan_text(all_text)
    report["patterns"] = pattern_result

    violation_content = []
    for f in pattern_result["findings"][:20]:
        violation_content.append({
            "type":    f["type"],
            "match":   f["match"],
            "context": f.get("context", ""),
        })
    report["violation_content"] = violation_content

    llm_result = {
        "is_sensitive": False, "confidence": 0.0,
        "reason": "Skipped — risk score below threshold",
        "categories": [], "error": None,
    }
    if pattern_result["risk_score"] >= 20 or entropy_result["suspicious"]:
        llm_result = analyze_with_llm(all_text)
    report["llm"] = llm_result

    risk_score    = pattern_result["risk_score"]
    llm_sensitive = llm_result.get("is_sensitive", False)
    llm_conf      = llm_result.get("confidence", 0.0)
    encrypted     = entropy_result["suspicious"]
    encoded       = encoding_result["detected"]

    threat = (
        risk_score >= THREAT_THRESHOLD
        or (llm_sensitive and llm_conf >= 0.6)
        or (encrypted and encoded and risk_score >= 15)
    )
    report["threat_detected"] = threat

    if threat:
        if risk_score >= 65 or (llm_sensitive and llm_conf > 0.85):
            severity = "critical"
        elif risk_score >= 45 or (llm_sensitive and llm_conf > 0.65):
            severity = "high"
        elif risk_score >= 30 or encrypted:
            severity = "medium"
        else:
            severity = "low"
    else:
        severity = "low"
    report["severity"] = severity

    parts = []
    if encoded:
        parts.append(f"Encoded content ({', '.join(encoding_result['methods'])})")
    if encrypted:
        parts.append(f"High entropy ({entropy_result['entropy']} bits/byte)")
    if pattern_result["findings"]:
        unique_types = list({f["type"] for f in pattern_result["findings"]})
        parts.append(f"Sensitive patterns: {', '.join(unique_types)}")
    if pattern_result["keywords_found"]:
        parts.append(f"Keywords: {', '.join(pattern_result['keywords_found'][:4])}")
    if llm_sensitive:
        parts.append(f"LLM: {llm_result.get('reason', '')}")
    report["summary"] = " | ".join(parts) if parts else "No threats detected"

    return report