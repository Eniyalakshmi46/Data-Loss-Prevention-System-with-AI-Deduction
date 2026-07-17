"""
main.py — DLP System entry point.

Usage:
    python main.py                          # Start web dashboard + system-wide monitor
    python main.py --port 9000              # Use a custom port (default: 8080)
    python main.py --watch C:/Users/acer    # Monitor a specific directory only
    python main.py --scan  C:/path/file.txt # One-shot scan a single file
    python main.py --monitor-only           # No web server, console only
    python main.py --verbose                # Print clean-file events too
"""

import argparse
import os
import sys
import json


def cmd_serve(watch_dirs, port: int, verbose: bool):
    """Start web server + system-wide monitor."""
    from server import start_server
    start_server(host="0.0.0.0", port=port, watch_dirs=watch_dirs, verbose=verbose)


def cmd_monitor_only(watch_dirs, verbose: bool):
    """Console-only monitor (no web server)."""
    from core.monitor import start_monitor
    start_monitor(watch_dirs=watch_dirs, verbose=verbose)


def cmd_scan(filepath: str):
    """One-shot scan of a single file."""
    from core.analyzer import analyze_file
    from alerts.console_alert import print_alert

    if not os.path.isfile(filepath):
        print(f"[ERROR] File not found: {filepath}")
        sys.exit(1)

    print(f"\n[DLP] Scanning: {filepath}\n")
    report = analyze_file(filepath)

    if report["threat_detected"]:
        print_alert(report)
    else:
        print(f"[DLP] CLEAN — no threats detected in {filepath}")

    print("\n── Full Report (JSON) ──────────────────────────────────────")
    print(json.dumps(report, indent=2, ensure_ascii=False))


def main():
    parser = argparse.ArgumentParser(
        description="DLP Shield — Intelligent Data Loss Prevention System",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--watch",        metavar="DIR",  help="Monitor a specific directory (can repeat)", action="append")
    parser.add_argument("--scan",         metavar="FILE", help="One-shot scan a single file")
    parser.add_argument("--port",         type=int, default=8080, help="Web server port (default: 8080)")
    parser.add_argument("--monitor-only", action="store_true",  help="Console-only mode, no web server")
    parser.add_argument("--verbose",      action="store_true",  help="Print clean-file events")

    args = parser.parse_args()

    if args.scan:
        cmd_scan(args.scan)
        return

    # Resolve watch dirs
    watch_dirs = None
    if args.watch:
        watch_dirs = [os.path.abspath(d) for d in args.watch]

    if args.monitor_only:
        cmd_monitor_only(watch_dirs=watch_dirs, verbose=args.verbose)
    else:
        cmd_serve(watch_dirs=watch_dirs, port=args.port, verbose=args.verbose)


if __name__ == "__main__":
    main()
