"""
generate_test_files.py — Creates sample test files to verify your DLP system.

Run this AFTER starting the monitor (python main.py), then watch the alerts appear.

Usage:
    python generate_test_files.py
    python generate_test_files.py --dir C:/Users/acer/Desktop/monitored

All files are written to the WATCH_DIR in your .env (default: monitored/ inside project).
"""

import os
import sys
import base64
import argparse

sys.path.insert(0, os.path.dirname(__file__))
from config import WATCH_DIR

parser = argparse.ArgumentParser()
parser.add_argument("--dir", help="Override the watch directory for test files")
args = parser.parse_args()

TARGET_DIR = os.path.abspath(args.dir if args.dir else WATCH_DIR)
os.makedirs(TARGET_DIR, exist_ok=True)

tests = []

# ── Test 1: Base64-encoded AWS key ────────────────────────────────────────────
payload1 = b"aws_access_key=AKIAIOSFODNN7EXAMPLE&secret=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
encoded1 = base64.b64encode(payload1).decode() * 4
path1 = os.path.join(TARGET_DIR, "test_1_base64_aws.txt")
with open(path1, "w") as f:
    f.write(encoded1)
tests.append(("Base64 + AWS key", path1))

# ── Test 2: Plain-text credit card ───────────────────────────────────────────
path2 = os.path.join(TARGET_DIR, "test_2_credit_card.txt")
with open(path2, "w") as f:
    f.write(
        "Customer payment details (CONFIDENTIAL)\n"
        "Card: 4532015112830366\n"
        "CVV: 123\n"
        "Expiry: 12/2026\n"
        "Cardholder: John Doe\n"
        "Email: john.doe@example.com\n"
    )
tests.append(("Credit card + keywords", path2))

# ── Test 3: Hex-encoded password ─────────────────────────────────────────────
secret3 = "password=Admin@Super#Secret&db_pass=Pr0d_DB_2025!".encode().hex()
path3 = os.path.join(TARGET_DIR, "test_3_hex_password.txt")
with open(path3, "w") as f:
    f.write(secret3)
tests.append(("Hex-encoded password", path3))

# ── Test 4: Private key ───────────────────────────────────────────────────────
path4 = os.path.join(TARGET_DIR, "test_4_private_key.txt")
with open(path4, "w") as f:
    f.write(
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA2a2rwplBQLzHPZe5TNJSA7WKxjcH0+bAUFK+hTSGBTzBXgfB\n"
        "uSCFNMIJzBZ3zJvV6hiMxZp7EXAMPLEKEYDATA==\n"
        "-----END RSA PRIVATE KEY-----\n"
    )
tests.append(("RSA private key", path4))

# ── Test 5: High-entropy binary (simulated encrypted data) ────────────────────
path5 = os.path.join(TARGET_DIR, "test_5_encrypted.bin")
with open(path5, "wb") as f:
    f.write(os.urandom(8192))
tests.append(("High-entropy (encrypted) binary", path5))

# ── Test 6: JWT token ─────────────────────────────────────────────────────────
path6 = os.path.join(TARGET_DIR, "test_6_jwt.txt")
with open(path6, "w") as f:
    f.write(
        "Authorization token for internal API (do not share):\n"
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFkbWluVXNlciIsImlhdCI6MTUxNjIzOTAyMn0"
        ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\n"
    )
tests.append(("JWT token", path6))

# ── Test 7: Clean file (should produce NO alert) ──────────────────────────────
path7 = os.path.join(TARGET_DIR, "test_7_clean.txt")
with open(path7, "w") as f:
    f.write(
        "Meeting notes — Project Kickoff\n"
        "Date: March 21 2025\n"
        "Attendees: Alice, Bob, Carol\n"
        "Action items:\n"
        "  - Alice will prepare the project timeline\n"
        "  - Bob will set up the development environment\n"
        "  - Carol will draft the communication plan\n"
        "Next meeting: March 28 2025\n"
    )
tests.append(("Clean file (no alert expected)", path7))

# ── Summary ───────────────────────────────────────────────────────────────────
print(f"\n  Generated {len(tests)} test files in:\n  {TARGET_DIR}\n")
for name, path in tests:
    print(f"  [{name}]")
    print(f"    {path}\n")
print("  Watch your DLP monitor terminal for alerts!")
print("  Test 7 (clean file) should produce NO alert.\n")
