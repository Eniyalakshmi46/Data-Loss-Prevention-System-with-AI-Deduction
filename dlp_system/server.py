"""
server.py — Flask web server for the DLP dashboard.

Serves the dashboard at http://localhost:8080
Provides REST API + WebSocket (SocketIO) for live updates.

Runs the file system monitor in a background thread.
"""

import os
import sys
import json
import time
import datetime
import threading
import pathlib

from flask import Flask, jsonify, render_template_string, send_from_directory, abort
from flask_socketio import SocketIO
from flask_cors import CORS

# ── App setup ─────────────────────────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
app      = Flask(__name__, static_folder=os.path.join(BASE_DIR, "dashboard"))
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")

# ── In-memory state (shared between monitor thread and web server) ────────────
from utils.stats import SystemStats
stats = SystemStats()

# ── Dashboard HTML ────────────────────────────────────────────────────────────
DASHBOARD_PATH = os.path.join(BASE_DIR, "dashboard", "dlp_dashboard.html")


@app.route("/")
def index():
    if os.path.exists(DASHBOARD_PATH):
        with open(DASHBOARD_PATH, "r", encoding="utf-8") as f:
            return f.read()
    abort(404)


# ── REST API ──────────────────────────────────────────────────────────────────

@app.route("/api/stats")
def api_stats():
    """Overall system statistics."""
    return jsonify(stats.get_stats())


@app.route("/api/alerts")
def api_alerts():
    """Last 200 threat alerts."""
    return jsonify(stats.get_alerts())


@app.route("/api/feed")
def api_feed():
    """Live dashboard feed (same as logs/dashboard_feed.json)."""
    feed_path = pathlib.Path(os.path.join(BASE_DIR, "logs", "dashboard_feed.json"))
    if feed_path.exists():
        return jsonify(json.loads(feed_path.read_text(encoding="utf-8")))
    return jsonify([])


@app.route("/api/status")
def api_status():
    """System health check."""
    return jsonify({
        "status":    "running",
        "uptime":    stats.uptime_seconds(),
        "timestamp": datetime.datetime.now().isoformat(),
        "version":   "1.0.0",
    })


@app.route("/api/detections")
def api_detections():
    return jsonify(stats.get_detections())


# ── WebSocket events ──────────────────────────────────────────────────────────

@socketio.on("connect")
def on_connect():
    print(f"[server] Dashboard client connected")
    socketio.emit("stats",  stats.get_stats())
    socketio.emit("alerts", stats.get_alerts())


@socketio.on("disconnect")
def on_disconnect():
    print(f"[server] Dashboard client disconnected")


# ── Monitor thread → push updates to WebSocket ────────────────────────────────

def monitor_queue_worker():
    """
    Reads reports from the monitor's event queue and pushes them
    to connected dashboard clients via WebSocket.
    """
    from core.monitor import event_queue
    while True:
        try:
            report = event_queue.get(timeout=1)
            stats.record(report)
            if report["threat_detected"]:
                socketio.emit("alert",  _format_alert(report))
            socketio.emit("stats", stats.get_stats())
        except Exception:
            pass


def _format_alert(report: dict) -> dict:
    now      = datetime.datetime.now()
    enc      = report.get("encoding", {})
    patterns = report.get("patterns", {})
    return {
        "id":               int(now.timestamp() * 1000),
        "time":             now.strftime("%H:%M:%S"),
        "fullTime":         now.isoformat(),
        "file":             os.path.basename(report.get("file", "")),
        "fullFile":         report.get("file", ""),
        "severity":         report.get("severity", "low"),
        "summary":          report.get("summary", ""),
        "methods":          enc.get("methods", []),
        "entropy":          report.get("entropy", {}).get("entropy", 0.0),
        "patterns":         list({f["type"] for f in patterns.get("findings", [])}),
        "keywords":         patterns.get("keywords_found", []),
        "llmSensitive":     report.get("llm", {}).get("is_sensitive", False),
        "llmConf":          report.get("llm", {}).get("confidence", 0.0),
        "llmReason":        report.get("llm", {}).get("reason", ""),
        "llmCats":          report.get("llm", {}).get("categories", []),
        "violationContent": report.get("violation_content", []),
        "decodedSnippets":  report.get("decoded_snippets", []),
        "riskScore":        patterns.get("risk_score", 0),
    }


# ── Start everything ──────────────────────────────────────────────────────────

def start_server(host: str = "0.0.0.0", port: int = 8080,
                 watch_dirs=None, verbose: bool = False):
    """
    Start:
      1. File system monitor in a background thread
      2. Queue worker (monitor → WebSocket) in another thread
      3. Flask + SocketIO server (blocks)
    """
    os.makedirs(os.path.join(BASE_DIR, "logs"), exist_ok=True)

    # ── Start monitor thread ──
    def run_monitor():
        from core.monitor import start_monitor
        start_monitor(watch_dirs=watch_dirs, verbose=verbose)

    monitor_thread = threading.Thread(target=run_monitor, daemon=True, name="DLP-Monitor")
    monitor_thread.start()

    # ── Start queue worker thread ──
    worker_thread = threading.Thread(target=monitor_queue_worker, daemon=True, name="DLP-Queue")
    worker_thread.start()

    print(f"\n{'='*60}")
    print(f"  DLP SHIELD — WEB SERVER")
    print(f"{'='*60}")
    print(f"  Dashboard : http://localhost:{port}")
    print(f"  API       : http://localhost:{port}/api/stats")
    print(f"  Press Ctrl+C to stop.")
    print(f"{'='*60}\n")

    socketio.run(app, host=host, port=port, debug=False, use_reloader=False, allow_unsafe_werkzeug=True)


if __name__ == "__main__":
    start_server()
