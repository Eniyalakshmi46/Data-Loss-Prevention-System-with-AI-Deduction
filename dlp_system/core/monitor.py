"""
core/monitor.py — System-wide real-time file monitor.
"""

import os
import time
import threading
import queue

import psutil
from watchdog.observers import Observer
from watchdog.events    import FileSystemEventHandler

from core.analyzer        import analyze_file
from alerts.console_alert import print_alert, print_clean
from alerts.email_alert   import send_email_alert
from utils.logger         import setup_logger, log_threat, log_clean, log_error, write_dashboard_feed

event_queue = queue.Queue(maxsize=500)

SKIP_EXTENSIONS = {
    ".mp4", ".mp3", ".avi", ".mkv", ".mov", ".wav", ".flac",
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".ico", ".svg",
    ".exe", ".dll", ".sys", ".msi", ".pyd", ".so",
    ".iso", ".img", ".vmdk",
    ".pyc", ".pyo", ".cache",
    ".lnk", ".tmp", ".temp",
    ".ldb", ".log",
    ".sst", ".manifest", ".current",
    ".pak", ".dat", ".db", ".sqlite", ".sqlite3",
    ".bin", ".idx",
}

SKIP_PATH_FRAGMENTS = {
    "\\windows\\", "\\winnt\\", "$recycle.bin",
    "\\system volume information",
    "\\programdata\\microsoft\\",
    "\\windows defender\\",
    "\\appdata\\local\\google\\chrome\\",
    "\\appdata\\local\\microsoft\\edge\\",
    "\\appdata\\local\\mozilla\\firefox\\",
    "\\appdata\\local\\brave\\",
    "\\appdata\\local\\opera\\",
    "indexeddb", "leveldb", "cache", "code cache",
    "\\appdata\\local\\temp\\",
    "\\appdata\\locallow\\",
    "\\appdata\\roaming\\microsoft\\",
    "venv\\", ".git\\", "__pycache__\\", "node_modules\\",
    "\\.gradle\\", "\\.m2\\", "\\target\\", "\\build\\",
    "\\dist\\", "\\.cache\\",
    "dlp_system\\logs\\", "dlp_system\\monitored\\",
}

_DEBOUNCE_SECONDS = 3.0


class DLPEventHandler(FileSystemEventHandler):
    def __init__(self, verbose: bool = False):
        super().__init__()
        self.logger  = setup_logger()
        self.verbose = verbose
        self._locks: dict[str, float] = {}
        self._lock   = threading.Lock()

    def _debounce(self, path: str) -> bool:
        now = time.time()
        with self._lock:
            last = self._locks.get(path, 0)
            if now - last < _DEBOUNCE_SECONDS:
                return True
            self._locks[path] = now
        return False

    def _should_skip(self, path: str) -> bool:
        ext = os.path.splitext(path)[1].lower()
        if ext in SKIP_EXTENSIONS:
            return True
        path_lower = path.lower()
        for fragment in SKIP_PATH_FRAGMENTS:
            if fragment in path_lower:
                return True
        return False

    def _handle(self, path: str):
        if self._debounce(path) or self._should_skip(path):
            return
        if not os.path.isfile(path):
            return
        try:
            report = analyze_file(path)
        except Exception as e:
            log_error(self.logger, path, str(e))
            return
        try:
            event_queue.put_nowait(report)
        except queue.Full:
            pass
        if report["threat_detected"]:
            print_alert(report)
            send_email_alert(report)
            log_threat(self.logger, report)
            write_dashboard_feed(report)
        else:
            if self.verbose:
                print_clean(path)
            log_clean(self.logger, path)

    def on_created(self, event):
        if not event.is_directory:
            self._handle(event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self._handle(event.src_path)


def _get_all_watch_dirs() -> list[str]:
    dirs = []
    home = os.path.expanduser("~")
    dirs.append(home)
    for part in psutil.disk_partitions(all=False):
        drive = part.mountpoint
        if os.path.isdir(drive) and not home.lower().startswith(drive.lower()):
            dirs.append(drive)
    return dirs


def start_monitor(watch_dirs=None, verbose: bool = False):
    os.makedirs("logs", exist_ok=True)
    if watch_dirs is None:
        dirs = _get_all_watch_dirs()
    elif isinstance(watch_dirs, str):
        dirs = [watch_dirs]
    else:
        dirs = watch_dirs

    handler  = DLPEventHandler(verbose=verbose)
    observer = Observer()
    scheduled = []
    for d in dirs:
        if os.path.isdir(d):
            try:
                observer.schedule(handler, d, recursive=True)
                scheduled.append(d)
            except Exception as e:
                print(f"[DLP] Skipping {d}: {e}")

    if not scheduled:
        print("[DLP] No directories could be monitored.")
        return

    observer.start()
    print(f"\n{'='*60}")
    print(f"  DLP SHIELD — SYSTEM-WIDE MONITORING ACTIVE")
    print(f"{'='*60}")
    for d in scheduled:
        print(f"  Watching  : {d}")
    print(f"  Dashboard : http://localhost:8080")
    print(f"  Log file  : logs/dlp.log")
    print(f"  Press Ctrl+C to stop.")
    print(f"{'='*60}\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[DLP] Stopping monitor...")
        observer.stop()

    observer.join()
    print("[DLP] Monitor stopped.")