"""
Correlation Engine for the Multi-Source IDS.

Combines events from multiple sources using a sliding time-window mechanism
and evaluates detection rules. Implements 7 rule-based detectors.
"""

import logging
import threading
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from queue import Queue, Empty

import config
import event_schema
from anomaly_detector import AnomalyDetector

logger = logging.getLogger("CorrelationEngine")


class CorrelationEngine:
    """
    Correlation engine that:
    1. Collects events from all sensors via a shared queue
    2. Groups events by source IP in a sliding time window
    3. Runs 7+ rule-based detectors against correlated events
    4. Uses anomaly detector for statistical deviation
    5. Emits alerts with multi-source evidence tracking
    """

    def __init__(self, event_queue: Queue, alert_queue: Queue):
        """
        Args:
            event_queue: Shared queue from which sensors push events
            alert_queue: Queue to push generated alerts to the alert manager
        """
        self.event_queue = event_queue
        self.alert_queue = alert_queue
        self.anomaly_detector = AnomalyDetector()
        self._running = False
        self._thread = None
        self._lock = threading.Lock()

        # Sliding window storage: {src_ip: [events]}
        self._event_window = defaultdict(list)

        # Track port scans: {src_ip: set(ports)}
        self._port_scans = defaultdict(lambda: {"ports": set(), "timestamps": []})

        # Track login attempts: {src_ip: {"failed": [...], "success": [...]}}
        self._login_tracker = defaultdict(lambda: {"failed": [], "success": []})

        # Flow records for replay detection
        self._flow_history = defaultdict(list)

        # Event rate tracking for noise detection
        self._event_rates = defaultdict(list)

    def start(self):
        """Start the correlation engine in a background thread."""
        self._running = True
        self._thread = threading.Thread(
            target=self._process_loop, daemon=True, name="CorrelationEngine"
        )
        self._thread.start()
        logger.info("Correlation engine started")

    def stop(self):
        """Gracefully stop the correlation engine."""
        self._running = False
        if self._thread:
            self._thread.join(timeout=3)
        logger.info("Correlation engine stopped")

    def _process_loop(self):
        """Main processing loop: dequeue events and run rules."""
        while self._running:
            try:
                event = self.event_queue.get(timeout=0.1)
            except Empty:
                continue

            try:
                self._ingest_event(event)
            except Exception as e:
                logger.error("Error processing event: %s", e)

    def _ingest_event(self, event: dict):
        """
        Ingest a single event: store it in the window,
        update trackers, run all detection rules.
        """
        ip = event_schema.get_event_ip(event)
        ts = event_schema.get_event_timestamp(event)
        event_type = event["event_type"]

        with self._lock:
            # Add to sliding window
            self._event_window[ip].append(event)
            self._cleanup_window(ip, ts)

            # Update specific trackers
            self._update_trackers(ip, event, ts)

            # Run anomaly detection
            anomalies = self.anomaly_detector.process_event(event)
            for anomaly in anomalies:
                self._emit_anomaly_alert(ip, anomaly, event)

            # Run all rule-based detectors
            self._rule_brute_force(ip, ts)
            self._rule_port_scan_fast(ip, ts)
            self._rule_port_scan_slow(ip, ts)
            self._rule_login_after_scan(ip, ts)
            self._rule_privilege_escalation(ip, ts)
            self._rule_replay_attack(ip, ts)
            self._rule_noise_injection(ip, ts)

    def _cleanup_window(self, ip: str, now: datetime):
        """Remove events outside the largest sliding window."""
        cutoff = now - timedelta(seconds=config.SLOW_SCAN_WINDOW)
        self._event_window[ip] = [
            e for e in self._event_window[ip]
            if event_schema.get_event_timestamp(e) > cutoff
        ]

    def _update_trackers(self, ip: str, event: dict, ts: datetime):
        """Update specialized trackers based on event type."""
        event_type = event["event_type"]
        details = event.get("details", {})

        # Track port accesses
        if event_type in (config.EVENT_CONNECTION, config.EVENT_PORT_ACCESS):
            port = details.get("dst_port")
            if port is not None:
                self._port_scans[ip]["ports"].add(port)
                self._port_scans[ip]["timestamps"].append(ts)
                # Clean old entries
                cutoff = ts - timedelta(seconds=config.SLOW_SCAN_WINDOW)
                self._port_scans[ip]["timestamps"] = [
                    t for t in self._port_scans[ip]["timestamps"]
                    if t > cutoff
                ]

        # Track login attempts
        if event_type == config.EVENT_LOGIN_ATTEMPT:
            self._login_tracker[ip]["failed"].append({
                "timestamp": ts,
                "event_id": event["event_id"],
                "username": details.get("username", "unknown"),
            })
        elif event_type == config.EVENT_LOGIN_SUCCESS:
            self._login_tracker[ip]["success"].append({
                "timestamp": ts,
                "event_id": event["event_id"],
                "username": details.get("username", "unknown"),
            })

        # Clean old login entries
        cutoff = ts - timedelta(seconds=config.SLOW_SCAN_WINDOW)
        for key in ("failed", "success"):
            self._login_tracker[ip][key] = [
                entry for entry in self._login_tracker[ip][key]
                if entry["timestamp"] > cutoff
            ]

        # Track flow records for replay detection
        if event_type == config.EVENT_CONNECTION and event["source"] == config.SOURCE_NETWORK:
            flow_sig = self._compute_flow_signature(event)
            self._flow_history[ip].append({
                "timestamp": ts,
                "signature": flow_sig,
                "event_id": event["event_id"],
            })
            # Keep last 200 records per IP
            if len(self._flow_history[ip]) > 200:
                self._flow_history[ip] = self._flow_history[ip][-200:]

        # Track event rates for noise detection
        self._event_rates[ip].append(ts)
        rate_cutoff = ts - timedelta(seconds=60)
        self._event_rates[ip] = [
            t for t in self._event_rates[ip] if t > rate_cutoff
        ]

    def _compute_flow_signature(self, event: dict) -> str:
        """Compute a signature for a flow event for replay detection."""
        details = event.get("details", {})
        return (
            f"{details.get('dst_port', '')}|"
            f"{details.get('protocol', '')}|"
            f"{details.get('bytes_received', '')}|"
            f"{details.get('data_preview', '')[:50]}"
        )

    # ─── Rule-Based Detectors ────────────────────────────────────────────────

    def _rule_brute_force(self, ip: str, now: datetime):
        """
        Rule 1: Brute-force login detection.
        Triggers when >= BRUTE_FORCE_THRESHOLD failed logins occur
        within CORRELATION_WINDOW seconds from the same IP.
        """
        cutoff = now - timedelta(seconds=config.CORRELATION_WINDOW)
        recent_failures = [
            entry for entry in self._login_tracker[ip]["failed"]
            if entry["timestamp"] > cutoff
        ]

        if len(recent_failures) >= config.BRUTE_FORCE_THRESHOLD:
            # Determine sources present
            sources = self._get_sources_in_window(ip, cutoff)
            source_count = len(sources)
            score = len(recent_failures) * config.EVIDENCE_WEIGHTS["failed_login"]

            severity = self._score_to_severity(score, source_count)

            alert = event_schema.create_alert(
                severity=severity,
                rule_name="brute_force_login",
                description=(
                    f"Brute-force login detected: {len(recent_failures)} failed "
                    f"attempts from {ip} in {config.CORRELATION_WINDOW}s"
                ),
                source_ip=ip,
                supporting_events=[e["event_id"] for e in recent_failures],
                source_count=source_count,
                score=score,
            )
            self.alert_queue.put(alert)
            logger.info("Brute-force alert for %s (severity=%s)", ip, severity)

            # Clear tracker to avoid repeated firing
            self._login_tracker[ip]["failed"] = [
                e for e in self._login_tracker[ip]["failed"]
                if e["timestamp"] <= cutoff
            ]

    def _rule_port_scan_fast(self, ip: str, now: datetime):
        """
        Rule 2: Fast port scan detection.
        Triggers when >= FAST_SCAN_PORT_THRESHOLD distinct ports are
        accessed within FAST_SCAN_WINDOW seconds.
        """
        cutoff = now - timedelta(seconds=config.FAST_SCAN_WINDOW)
        recent_events = [
            e for e in self._event_window[ip]
            if (event_schema.get_event_timestamp(e) > cutoff
                and e["event_type"] in (config.EVENT_CONNECTION, config.EVENT_PORT_ACCESS))
        ]
        ports = set()
        event_ids = []
        for e in recent_events:
            port = e.get("details", {}).get("dst_port")
            if port is not None:
                ports.add(port)
                event_ids.append(e["event_id"])

        if len(ports) >= config.FAST_SCAN_PORT_THRESHOLD:
            sources = self._get_sources_in_window(ip, cutoff)
            source_count = len(sources)
            score = len(ports) * config.EVIDENCE_WEIGHTS["port_scan_fast"]

            severity = self._score_to_severity(score, source_count)

            alert = event_schema.create_alert(
                severity=severity,
                rule_name="port_scan_fast",
                description=(
                    f"Fast port scan detected: {len(ports)} ports accessed "
                    f"from {ip} in {config.FAST_SCAN_WINDOW}s"
                ),
                source_ip=ip,
                supporting_events=event_ids[:20],
                source_count=source_count,
                score=score,
            )
            self.alert_queue.put(alert)
            logger.info("Fast port scan alert for %s (severity=%s)", ip, severity)

            # Reset port tracker
            self._port_scans[ip]["ports"].clear()

    def _rule_port_scan_slow(self, ip: str, now: datetime):
        """
        Rule 3: Slow port scan detection.
        Triggers when >= SLOW_SCAN_PORT_THRESHOLD distinct ports are
        accessed within SLOW_SCAN_WINDOW seconds.
        """
        cutoff = now - timedelta(seconds=config.SLOW_SCAN_WINDOW)
        recent_events = [
            e for e in self._event_window[ip]
            if (event_schema.get_event_timestamp(e) > cutoff
                and e["event_type"] in (config.EVENT_CONNECTION, config.EVENT_PORT_ACCESS))
        ]
        ports = set()
        event_ids = []
        for e in recent_events:
            port = e.get("details", {}).get("dst_port")
            if port is not None:
                ports.add(port)
                event_ids.append(e["event_id"])

        if len(ports) >= config.SLOW_SCAN_PORT_THRESHOLD:
            sources = self._get_sources_in_window(ip, cutoff)
            source_count = len(sources)
            score = len(ports) * config.EVIDENCE_WEIGHTS["port_scan_slow"]

            severity = self._score_to_severity(score, source_count)

            alert = event_schema.create_alert(
                severity=severity,
                rule_name="port_scan_slow",
                description=(
                    f"Slow port scan detected: {len(ports)} ports accessed "
                    f"from {ip} in {config.SLOW_SCAN_WINDOW}s"
                ),
                source_ip=ip,
                supporting_events=event_ids[:20],
                source_count=source_count,
                score=score,
            )
            self.alert_queue.put(alert)
            logger.info("Slow port scan alert for %s (severity=%s)", ip, severity)

    def _rule_login_after_scan(self, ip: str, now: datetime):
        """
        Rule 4: Login after port scan (multi-source correlation).
        Triggers when a successful login is detected within
        LOGIN_AFTER_SCAN_WINDOW seconds after a port scan was observed
        on the network sensor.
        """
        cutoff = now - timedelta(seconds=config.LOGIN_AFTER_SCAN_WINDOW)

        # Check for recent port scan evidence (network source)
        scan_events = [
            e for e in self._event_window[ip]
            if (event_schema.get_event_timestamp(e) > cutoff
                and e["source"] == config.SOURCE_NETWORK
                and e["event_type"] in (config.EVENT_CONNECTION, config.EVENT_PORT_ACCESS))
        ]
        scan_ports = set()
        for e in scan_events:
            port = e.get("details", {}).get("dst_port")
            if port is not None:
                scan_ports.add(port)

        # Check for recent successful login (host source)
        recent_logins = [
            entry for entry in self._login_tracker[ip]["success"]
            if entry["timestamp"] > cutoff
        ]

        # Multi-source: network scan + host login
        if len(scan_ports) >= 3 and len(recent_logins) > 0:
            event_ids = (
                [e["event_id"] for e in scan_events[:10]]
                + [e["event_id"] for e in recent_logins[:5]]
            )
            score = (
                config.EVIDENCE_WEIGHTS["successful_login_after_failures"]
                + len(scan_ports) * config.EVIDENCE_WEIGHTS["port_scan_fast"]
            )
            # This is multi-source: network + host
            source_count = 2

            severity = self._score_to_severity(score, source_count)

            alert = event_schema.create_alert(
                severity=severity,
                rule_name="login_after_scan",
                description=(
                    f"Suspicious login after port scan: {ip} scanned "
                    f"{len(scan_ports)} ports then logged in successfully"
                ),
                source_ip=ip,
                supporting_events=event_ids,
                source_count=source_count,
                score=score,
            )
            self.alert_queue.put(alert)
            logger.info("Login-after-scan alert for %s (severity=%s)", ip, severity)

            # Clear success tracker to avoid repeated firing
            self._login_tracker[ip]["success"] = [
                e for e in self._login_tracker[ip]["success"]
                if e["timestamp"] <= cutoff
            ]

    def _rule_privilege_escalation(self, ip: str, now: datetime):
        """
        Rule 5: Privilege escalation after failed logins (multi-source).
        Triggers when a privileged process execution is detected after
        multiple failed login attempts.
        """
        cutoff = now - timedelta(seconds=config.LOGIN_AFTER_SCAN_WINDOW)

        # Check for recent failed logins (host source)
        recent_failures = [
            entry for entry in self._login_tracker[ip]["failed"]
            if entry["timestamp"] > cutoff
        ]

        # Check for privilege escalation events
        priv_events = [
            e for e in self._event_window[ip]
            if (event_schema.get_event_timestamp(e) > cutoff
                and e["event_type"] == config.EVENT_PRIVILEGE_ESCALATION)
        ]

        if len(recent_failures) >= 2 and len(priv_events) > 0:
            event_ids = (
                [e["event_id"] for e in recent_failures[:5]]
                + [e["event_id"] for e in priv_events[:5]]
            )

            sources = self._get_sources_in_window(ip, cutoff)
            source_count = len(sources)
            score = (
                config.EVIDENCE_WEIGHTS["privilege_escalation"]
                + len(recent_failures) * config.EVIDENCE_WEIGHTS["failed_login"]
            )

            severity = self._score_to_severity(score, source_count)

            alert = event_schema.create_alert(
                severity=severity,
                rule_name="privilege_escalation",
                description=(
                    f"Privilege escalation after {len(recent_failures)} "
                    f"failed logins from {ip}"
                ),
                source_ip=ip,
                supporting_events=event_ids,
                source_count=source_count,
                score=score,
            )
            self.alert_queue.put(alert)
            logger.info(
                "Privilege escalation alert for %s (severity=%s)", ip, severity
            )

    def _rule_replay_attack(self, ip: str, now: datetime):
        """
        Rule 6: Replay attack detection.
        Detects near-duplicate traffic patterns with slight timing variation.
        """
        cutoff = now - timedelta(seconds=config.CORRELATION_WINDOW)
        records = [
            r for r in self._flow_history.get(ip, [])
            if r["timestamp"] > cutoff
        ]

        if len(records) < 5:
            return

        # Count signature duplicates
        sig_counts = defaultdict(list)
        for r in records:
            sig_counts[r["signature"]].append(r)

        # Find replayed patterns
        replay_sigs = {
            sig: entries for sig, entries in sig_counts.items()
            if len(entries) >= 3 and sig  # Non-empty signature
        }

        if replay_sigs:
            total_replays = sum(len(v) for v in replay_sigs.values())
            event_ids = []
            for entries in replay_sigs.values():
                event_ids.extend(e["event_id"] for e in entries[:5])

            sources = self._get_sources_in_window(ip, cutoff)
            source_count = len(sources)
            score = total_replays * config.EVIDENCE_WEIGHTS["replay_detected"]

            severity = self._score_to_severity(score, source_count)

            alert = event_schema.create_alert(
                severity=severity,
                rule_name="replay_attack",
                description=(
                    f"Replay attack detected: {total_replays} replayed flow "
                    f"patterns from {ip} ({len(replay_sigs)} unique patterns)"
                ),
                source_ip=ip,
                supporting_events=event_ids[:20],
                source_count=source_count,
                score=score,
            )
            self.alert_queue.put(alert)
            logger.info("Replay attack alert for %s (severity=%s)", ip, severity)

            # Clear flow history to avoid repeated firing
            self._flow_history[ip] = [
                r for r in self._flow_history[ip]
                if r["timestamp"] <= cutoff
            ]

    def _rule_noise_injection(self, ip: str, now: datetime):
        """
        Rule 7: Noise injection detection.
        Flags abnormally high event rates with low information content.
        """
        cutoff = now - timedelta(seconds=60)
        recent_rate = len([
            t for t in self._event_rates.get(ip, [])
            if t > cutoff
        ])

        if recent_rate >= config.NOISE_RATE_THRESHOLD:
            # Check if events are low-information (mostly connections with no data)
            recent_events = [
                e for e in self._event_window[ip]
                if event_schema.get_event_timestamp(e) > cutoff
            ]
            low_info_count = sum(
                1 for e in recent_events
                if e["event_type"] == config.EVENT_CONNECTION
                and e.get("details", {}).get("bytes_received", 0) == 0
            )
            low_info_ratio = low_info_count / max(len(recent_events), 1)

            if low_info_ratio > 0.7:
                event_ids = [e["event_id"] for e in recent_events[:20]]
                sources = self._get_sources_in_window(ip, cutoff)
                source_count = len(sources)
                score = recent_rate * config.EVIDENCE_WEIGHTS["noise_injection"] * 0.1

                severity = self._score_to_severity(score, source_count)

                alert = event_schema.create_alert(
                    severity=severity,
                    rule_name="noise_injection",
                    description=(
                        f"Noise injection suspected: {recent_rate} events/min "
                        f"from {ip}, {low_info_ratio:.0%} low-information"
                    ),
                    source_ip=ip,
                    supporting_events=event_ids,
                    source_count=source_count,
                    score=score,
                )
                self.alert_queue.put(alert)
                logger.info(
                    "Noise injection alert for %s (severity=%s)", ip, severity
                )

                # Reset rate tracker
                self._event_rates[ip] = [
                    t for t in self._event_rates[ip]
                    if t <= cutoff
                ]

    # ─── Helper Methods ──────────────────────────────────────────────────────

    def _get_sources_in_window(self, ip: str, cutoff: datetime) -> set:
        """Get the set of distinct event sources for an IP since cutoff."""
        return {
            e["source"]
            for e in self._event_window.get(ip, [])
            if event_schema.get_event_timestamp(e) > cutoff
        }

    def _score_to_severity(self, score: float, source_count: int) -> str:
        """
        Convert an evidence score to a severity level.
        Enforces: single-source → max High.
        """
        # Determine severity from score
        severity = config.SEVERITY_INFO
        for sev, threshold in sorted(
            config.SCORE_THRESHOLDS.items(),
            key=lambda x: x[1],
            reverse=True,
        ):
            if score >= threshold:
                severity = sev
                break

        # Enforce single-source constraint
        if source_count < 2 and severity == config.SEVERITY_CRITICAL:
            severity = config.SEVERITY_HIGH

        return severity

    def _emit_anomaly_alert(self, ip: str, anomaly: dict, event: dict):
        """Emit an alert from the anomaly detector."""
        score = abs(anomaly["z_score"]) * config.EVIDENCE_WEIGHTS["anomaly_zscore"]
        sources = {event["source"]}
        source_count = len(sources)
        severity = self._score_to_severity(score, source_count)

        alert = event_schema.create_alert(
            severity=severity,
            rule_name="anomaly_zscore",
            description=(
                f"Statistical anomaly: {anomaly['feature']}={anomaly['value']} "
                f"(z={anomaly['z_score']}) for {ip}"
            ),
            source_ip=ip,
            supporting_events=[event["event_id"]],
            source_count=source_count,
            score=score,
        )
        self.alert_queue.put(alert)

    def reset(self):
        """Reset all internal state."""
        with self._lock:
            self._event_window.clear()
            self._port_scans.clear()
            self._login_tracker.clear()
            self._flow_history.clear()
            self._event_rates.clear()
            self.anomaly_detector.reset()
        logger.info("Correlation engine state reset")
