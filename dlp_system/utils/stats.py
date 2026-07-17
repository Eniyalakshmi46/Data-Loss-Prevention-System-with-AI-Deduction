"""
utils/stats.py — In-memory statistics store shared between monitor and web server.
"""

import time
import datetime
import threading
import os


class SystemStats:
    def __init__(self):
        self._lock       = threading.Lock()
        self._start_time = time.time()
        self._alerts     = []          # list of formatted alert dicts
        self._total      = 0
        self._threats    = 0
        self._clean      = 0
        self._entropy_files = 0
        self._encoded    = 0
        self._entropy_sum   = 0.0
        self._entropy_count = 0
        self._counts     = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        self._detections = {"cc": 0, "api": 0, "pk": 0, "enc": 0, "kw": 0, "jwt": 0, "ssn": 0}
        self._spark      = [0] * 24   # per-hour threat count

    def record(self, report: dict):
        with self._lock:
            self._total += 1
            ent = report.get("entropy", {}).get("entropy", 0.0)
            if ent:
                self._entropy_sum   += ent
                self._entropy_count += 1
            if ent > 7.2:
                self._entropy_files += 1

            enc = report.get("encoding", {})
            if enc.get("detected"):
                self._encoded += 1
                self._detections["enc"] += 1

            patterns = report.get("patterns", {})
            for f in patterns.get("findings", []):
                t = f["type"]
                if t == "credit_card":  self._detections["cc"]  += 1
                if t == "aws_key":      self._detections["api"] += 1
                if t == "private_key":  self._detections["pk"]  += 1
                if t == "jwt_token":    self._detections["jwt"] += 1
                if t == "ssn":          self._detections["ssn"] += 1
            if patterns.get("keywords_found"):
                self._detections["kw"] += 1

            if report["threat_detected"]:
                self._threats += 1
                sev = report.get("severity", "low")
                self._counts[sev] = self._counts.get(sev, 0) + 1
                hour = datetime.datetime.now().hour
                self._spark[hour] += 1

                # Build alert dict
                now = datetime.datetime.now()
                alert = {
                    "id":               int(now.timestamp() * 1000),
                    "time":             now.strftime("%H:%M:%S"),
                    "fullTime":         now.isoformat(),
                    "file":             os.path.basename(report.get("file", "")),
                    "fullFile":         report.get("file", ""),
                    "severity":         report.get("severity", "low"),
                    "summary":          report.get("summary", ""),
                    "methods":          enc.get("methods", []),
                    "entropy":          ent,
                    "patterns":         list({f["type"] for f in patterns.get("findings", [])}),
                    "keywords":         patterns.get("keywords_found", []),
                    "llmSensitive":     report.get("llm", {}).get("is_sensitive", False),
                    "llmConf":          report.get("llm", {}).get("confidence", 0.0),
                    "llmReason":        report.get("llm", {}).get("reason", ""),
                    "llmCats":          report.get("llm", {}).get("categories", []),
                    "violationContent": report.get("violation_content", []),
                    "decodedSnippets":  report.get("decoded_snippets", []),
                    "riskScore":        report.get("patterns", {}).get("risk_score", 0),
                }
                self._alerts.insert(0, alert)
                if len(self._alerts) > 200:
                    self._alerts.pop()
            else:
                self._clean += 1

    def get_stats(self) -> dict:
        with self._lock:
            avg_ent = self._entropy_sum / self._entropy_count if self._entropy_count else 0.0
            return {
                "total":        self._total,
                "threats":      self._threats,
                "clean":        self._clean,
                "entropyFiles": self._entropy_files,
                "encoded":      self._encoded,
                "avgEntropy":   round(avg_ent, 4),
                "counts":       dict(self._counts),
                "detections":   dict(self._detections),
                "sparkData":    list(self._spark),
                "uptime":       self.uptime_seconds(),
            }

    def get_alerts(self) -> list:
        with self._lock:
            return list(self._alerts)

    def get_detections(self) -> dict:
        with self._lock:
            return dict(self._detections)

    def uptime_seconds(self) -> int:
        return int(time.time() - self._start_time)
