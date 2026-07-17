"""
core/entropy.py — Detects likely encrypted or compressed files via Shannon entropy.

A perfectly random byte sequence has entropy ≈ 8.0 bits/byte.
Natural language text sits around 3.5–5.0.
Encrypted / compressed data typically exceeds 7.2.
"""

import math


ENTROPY_THRESHOLD = 7.2  # bits/byte — above this is suspicious


def shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of a byte sequence (0–8 bits/byte)."""
    if not data:
        return 0.0

    freq = [0] * 256
    for byte in data:
        freq[byte] += 1

    length = len(data)
    entropy = 0.0
    for count in freq:
        if count > 0:
            p = count / length
            entropy -= p * math.log2(p)

    return round(entropy, 4)


def is_likely_encrypted(data: bytes) -> dict:
    """
    Returns a dict with:
      - entropy     : float (bits/byte)
      - suspicious  : bool
      - reason      : str
    """
    entropy = shannon_entropy(data)
    suspicious = entropy >= ENTROPY_THRESHOLD

    reason = (
        f"High entropy ({entropy} bits/byte) — likely encrypted or compressed"
        if suspicious
        else f"Normal entropy ({entropy} bits/byte)"
    )

    return {
        "entropy": entropy,
        "suspicious": suspicious,
        "reason": reason,
    }
