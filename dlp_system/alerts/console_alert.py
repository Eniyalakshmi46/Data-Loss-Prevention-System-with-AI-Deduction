"""
alerts/console_alert.py — Prints color-coded threat alerts to the terminal.
"""

from colorama import init, Fore, Style
import datetime

init(autoreset=True)  # Windows requires this

SEVERITY_COLORS = {
    "low":      Fore.GREEN,
    "medium":   Fore.YELLOW,
    "high":     Fore.RED,
    "critical": Fore.MAGENTA,
}


def print_alert(report: dict):
    """Print a formatted, color-coded threat alert to stdout."""
    sev    = report.get("severity", "low")
    color  = SEVERITY_COLORS.get(sev, Fore.WHITE)
    ts     = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    fname  = report.get("file", "unknown")
    summary = report.get("summary", "")

    print(f"\n{color}{'='*70}")
    print(f"  ⚠  DLP ALERT  [{sev.upper()}]  —  {ts}")
    print(f"{'='*70}")
    print(f"  File    : {fname}")
    print(f"  Summary : {summary}")

    # Encoding details
    enc = report.get("encoding", {})
    if enc.get("detected"):
        print(f"  Encoding: {', '.join(enc['methods'])}")

    # Entropy
    ent = report.get("entropy", {})
    if ent.get("suspicious"):
        print(f"  Entropy : {ent['entropy']} bits/byte  ← likely encrypted")

    # Pattern findings
    patterns = report.get("patterns", {})
    if patterns.get("findings"):
        types = list({f["type"] for f in patterns["findings"]})
        print(f"  Patterns: {', '.join(types)}")
    if patterns.get("keywords_found"):
        kws = patterns["keywords_found"][:6]
        print(f"  Keywords: {', '.join(kws)}")

    # LLM result
    llm = report.get("llm", {})
    if llm.get("is_sensitive"):
        cats = llm.get("categories", [])
        conf = llm.get("confidence", 0)
        print(f"  LLM     : SENSITIVE  (confidence {conf:.0%})  — {llm.get('reason','')}")
        if cats:
            print(f"  Categ.  : {', '.join(cats)}")

    print(f"{'='*70}{Style.RESET_ALL}\n")


def print_clean(filepath: str):
    """Minimal green line for clean files (verbose mode)."""
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    print(f"{Fore.GREEN}[{ts}] CLEAN  {filepath}{Style.RESET_ALL}")
