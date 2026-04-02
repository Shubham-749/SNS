"""
Alert Manager for the Multi-Source IDS.

Generates alerts, assigns severity levels, enforces deduplication
and cooldown logic, and maintains an alert log for metrics.
"""

import logging
import threading
import time
from collections import defaultdict
from datetime import datetime, timezone
from queue import Queue, Empty

import config
import event_schema

logger = logging.getLogger("AlertManager")


class AlertManager:
    """
    Alert manager that:
    1. Receives alerts from the correlation engine
    2. Enforces severity constraints (single-source → max High)
    3. Deduplicates alerts per (source_ip, rule_name) with cooldown
    4. Logs all alerts for metrics computation
    """

    def __init__(self, alert_queue: Queue):
        """
        Args:
            alert_queue: Queue from which alerts are received
        """
        self.alert_queue = alert_queue
        self._running = False
        self._thread = None
        self._lock = threading.Lock()

        # Alert log: all processed alerts
        self._alert_log = []

        # Deduplication tracker: {(source_ip, rule_name): last_alert_timestamp}
        self._dedup_tracker = {}

        # Statistics
        self._stats = defaultdict(int)

        # Callbacks for real-time alert handling
        self._callbacks = []

    def start(self):
        """Start the alert manager in a background thread."""
        self._running = True
        self._thread = threading.Thread(
            target=self._process_loop, daemon=True, name="AlertManager"
        )
        self._thread.start()
        logger.info("Alert manager started")

    def stop(self):
        """Gracefully stop the alert manager."""
        self._running = False
        if self._thread:
            self._thread.join(timeout=3)
        logger.info("Alert manager stopped")

    def register_callback(self, callback):
        """
        Register a callback function that is invoked for each alert.

        Args:
            callback: Function that takes an alert dict as its argument
        """
        self._callbacks.append(callback)

    def _process_loop(self):
        """Main processing loop: dequeue and process alerts."""
        while self._running:
            try:
                alert = self.alert_queue.get(timeout=0.1)
            except Empty:
                continue

            try:
                self._process_alert(alert)
            except Exception as e:
                logger.error("Error processing alert: %s", e)

    def _process_alert(self, alert: dict):
        """
        Process a single alert: enforce constraints, deduplicate, log.
        """
        source_ip = alert.get("source_ip", "unknown")
        rule_name = alert.get("rule_name", "unknown")
        severity = alert.get("severity", config.SEVERITY_INFO)
        source_count = alert.get("source_count", 1)

        # ── Enforce single-source severity cap ───────────────────────────
        if source_count < 2 and severity == config.SEVERITY_CRITICAL:
            old_severity = severity
            severity = config.SEVERITY_HIGH
            alert["severity"] = severity
            logger.debug(
                "Severity downgraded from %s to %s (single source) for %s/%s",
                old_severity, severity, source_ip, rule_name,
            )

        # ── Deduplication / cooldown ─────────────────────────────────────
        dedup_key = (source_ip, rule_name)
        now = datetime.now(timezone.utc)

        with self._lock:
            if dedup_key in self._dedup_tracker:
                last_alert_time = self._dedup_tracker[dedup_key]
                elapsed = (now - last_alert_time).total_seconds()
                if elapsed < config.ALERT_COOLDOWN:
                    self._stats["deduplicated"] += 1
                    logger.debug(
                        "Alert deduplicated: %s/%s (cooldown: %.0fs remaining)",
                        source_ip, rule_name, config.ALERT_COOLDOWN - elapsed,
                    )
                    return  # Suppress duplicate

            # Record this alert time
            self._dedup_tracker[dedup_key] = now

            # Add processing metadata
            alert["processed_at"] = now.isoformat()
            alert["was_deduplicated"] = False

            # Log the alert
            self._alert_log.append(alert)
            self._stats["total"] += 1
            self._stats[f"severity_{severity}"] += 1
            self._stats[f"rule_{rule_name}"] += 1

        # Pretty-print alert to log
        self._log_alert(alert)

        # Invoke callbacks
        for callback in self._callbacks:
            try:
                callback(alert)
            except Exception as e:
                logger.error("Alert callback error: %s", e)

    def _log_alert(self, alert: dict):
        """Pretty-print an alert to the logger."""
        severity = alert["severity"]
        rule = alert["rule_name"]
        ip = alert["source_ip"]
        desc = alert["description"]
        score = alert.get("score", 0)
        src_count = alert.get("source_count", 1)

        # Choose log level based on severity
        if severity == config.SEVERITY_CRITICAL:
            log_fn = logger.critical
        elif severity == config.SEVERITY_HIGH:
            log_fn = logger.warning
        elif severity == config.SEVERITY_MEDIUM:
            log_fn = logger.warning
        else:
            log_fn = logger.info

        log_fn(
            "🚨 ALERT [%s] %s | IP: %s | Score: %.1f | Sources: %d | %s",
            severity, rule, ip, score, src_count, desc,
        )

    def get_alerts(self) -> list:
        """Return a copy of all processed alerts."""
        with self._lock:
            return list(self._alert_log)

    def get_alerts_by_severity(self, severity: str) -> list:
        """Return alerts filtered by severity."""
        with self._lock:
            return [a for a in self._alert_log if a["severity"] == severity]

    def get_alerts_by_rule(self, rule_name: str) -> list:
        """Return alerts filtered by rule name."""
        with self._lock:
            return [a for a in self._alert_log if a["rule_name"] == rule_name]

    def get_stats(self) -> dict:
        """Return alert statistics."""
        with self._lock:
            return dict(self._stats)

    def reset(self):
        """Reset all alert state."""
        with self._lock:
            self._alert_log.clear()
            self._dedup_tracker.clear()
            self._stats.clear()
        logger.info("Alert manager state reset")

    def print_summary(self):
        """Print a summary of all alerts."""
        with self._lock:
            total = len(self._alert_log)
            if total == 0:
                logger.info("No alerts generated")
                return

            print("\n" + "=" * 70)
            print("ALERT SUMMARY")
            print("=" * 70)

            # Group by severity
            by_severity = defaultdict(list)
            for alert in self._alert_log:
                by_severity[alert["severity"]].append(alert)

            for severity in [
                config.SEVERITY_CRITICAL,
                config.SEVERITY_HIGH,
                config.SEVERITY_MEDIUM,
                config.SEVERITY_LOW,
                config.SEVERITY_INFO,
            ]:
                alerts = by_severity.get(severity, [])
                if alerts:
                    print(f"\n  [{severity}] ({len(alerts)} alerts)")
                    for a in alerts:
                        print(
                            f"    - {a['rule_name']:25s} | "
                            f"IP: {a['source_ip']:15s} | "
                            f"Score: {a.get('score', 0):6.1f} | "
                            f"Sources: {a.get('source_count', 1)}"
                        )
                        print(f"      {a['description']}")

            print(f"\n  Total: {total} | Deduplicated: {self._stats.get('deduplicated', 0)}")
            print("=" * 70 + "\n")
