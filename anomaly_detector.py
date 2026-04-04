import logging
import math
import threading
from collections import defaultdict
from datetime import datetime

import config
import event_schema

logger = logging.getLogger("AnomalyDetector")


class FeatureTracker:
    def __init__(self, window_size: int = config.ANOMALY_ROLLING_WINDOW):
        self.window_size = window_size
        self.values = []
        self._sum = 0.0
        self._sum_sq = 0.0

    def add(self, value: float):
        self.values.append(value)
        self._sum += value
        self._sum_sq += value * value

        # Slide the window
        if len(self.values) > self.window_size:
            old = self.values.pop(0)
            self._sum -= old
            self._sum_sq -= old * old

    @property
    def count(self) -> int:
        return len(self.values)

    @property
    def mean(self) -> float:
        if self.count == 0:
            return 0.0
        return self._sum / self.count

    @property
    def std(self) -> float:
        if self.count < 2:
            return 0.0
        variance = (self._sum_sq / self.count) - (self.mean ** 2)
        return math.sqrt(max(0, variance))

    def z_score(self, value: float) -> float:
        epsilon = 1e-6
        return (value - self.mean) / (self.std + epsilon)


class AnomalyDetector:

    def __init__(self, z_threshold: float = config.ANOMALY_Z_THRESHOLD):
        self.z_threshold = z_threshold
        self._lock = threading.Lock()

        # Per-IP feature trackers
        # Structure: {ip: {feature_name: FeatureTracker}}
        self._trackers = defaultdict(lambda: defaultdict(FeatureTracker))

        # Per-IP counters for computing features in time windows
        # {ip: {feature_name: [(timestamp, value), ...]}}
        self._event_history = defaultdict(lambda: defaultdict(list))

    def process_event(self, event: dict) -> list:
        anomalies = []
        ip = event_schema.get_event_ip(event)
        ts = event_schema.get_event_timestamp(event)
        event_type = event["event_type"]

        with self._lock:
            # Update feature counters
            self._update_counters(ip, event_type, ts)

            # Compute current feature values and check for anomalies
            features = self._compute_features(ip, ts)

            for feature_name, feature_value in features.items():
                tracker = self._trackers[ip][feature_name]
                tracker.add(feature_value)

                # Only flag anomalies if we have enough data
                if tracker.count >= config.ANOMALY_MIN_SAMPLES:
                    z = tracker.z_score(feature_value)
                    if abs(z) > self.z_threshold:
                        anomalies.append({
                            "ip": ip,
                            "feature": feature_name,
                            "value": round(feature_value, 3),
                            "z_score": round(z, 3),
                            "mean": round(tracker.mean, 3),
                            "std": round(tracker.std, 3),
                            "threshold": self.z_threshold,
                        })
                        logger.info(
                            "Anomaly detected for IP %s: %s=%.3f (z=%.3f)",
                            ip, feature_name, feature_value, z,
                        )

        return anomalies

    def _update_counters(self, ip: str, event_type: str, ts: datetime):
        history = self._event_history[ip]

        # Track event type occurrences
        history[event_type].append(ts)

        # Track "all events" for rate computation
        history["all_events"].append(ts)

        # Clean old entries (keep last 5 minutes)
        cutoff = ts.timestamp() - 300
        for key in list(history.keys()):
            history[key] = [
                t for t in history[key]
                if t.timestamp() > cutoff
            ]

    def _compute_features(self, ip: str, ts: datetime) -> dict:
        features = {}
        history = self._event_history[ip]
        now_ts = ts.timestamp()
        window_60s = now_ts - 60

        # Failed login rate (per minute)
        failed_logins = [
            t for t in history.get(config.EVENT_LOGIN_ATTEMPT, [])
            if t.timestamp() > window_60s
        ]
        features["failed_login_rate"] = float(len(failed_logins))

        # Port access rate (per minute)
        port_accesses = [
            t for t in history.get(config.EVENT_PORT_ACCESS, [])
            if t.timestamp() > window_60s
        ]
        features["port_access_rate"] = float(len(port_accesses))

        # Connection rate (per minute)
        connections = [
            t for t in history.get(config.EVENT_CONNECTION, [])
            if t.timestamp() > window_60s
        ]
        features["connection_rate"] = float(len(connections))

        # Overall event rate
        all_events = [
            t for t in history.get("all_events", [])
            if t.timestamp() > window_60s
        ]
        features["event_rate"] = float(len(all_events))

        return features

    def get_stats(self, ip: str) -> dict:
        with self._lock:
            if ip not in self._trackers:
                return {}
            return {
                feature: {
                    "mean": round(tracker.mean, 3),
                    "std": round(tracker.std, 3),
                    "count": tracker.count,
                }
                for feature, tracker in self._trackers[ip].items()
            }

    def reset(self):
        with self._lock:
            self._trackers.clear()
            self._event_history.clear()
        logger.info("Anomaly detector statistics reset")
