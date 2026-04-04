import logging
import threading
import time
import os
from collections import defaultdict
from datetime import datetime

logger = logging.getLogger("Metrics")

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False
    logger.warning("psutil not installed; resource metrics will be unavailable")


class MetricsCollector:

    def __init__(self):
        self._ground_truth = []   # Expected alerts
        self._actual_alerts = []  # Actual alerts generated
        self._latencies = []      # Alert latency measurements
        self._start_time = None
        self._end_time = None
        self._resource_samples = []
        self._monitor_thread = None
        self._monitoring = False

    def set_ground_truth(self, expected_alerts: list):
        self._ground_truth = expected_alerts

    def set_actual_alerts(self, alerts: list):
        self._actual_alerts = alerts

    def record_latency(self, event_time: str, alert_time: str):
        try:
            t_event = datetime.fromisoformat(event_time)
            t_alert = datetime.fromisoformat(alert_time)
            latency_ms = (t_alert - t_event).total_seconds() * 1000
            self._latencies.append(latency_ms)
        except Exception:
            pass

    def _compute_latency_from_alerts(self):
        if self._latencies:
            return
        for alert in self._actual_alerts:
            ts_created = alert.get("timestamp")
            ts_processed = alert.get("processed_at")
            if ts_created and ts_processed:
                try:
                    t_created = datetime.fromisoformat(ts_created)
                    t_processed = datetime.fromisoformat(ts_processed)
                    latency_ms = (t_processed - t_created).total_seconds() * 1000
                    if latency_ms >= 0:
                        self._latencies.append(latency_ms)
                except (ValueError, TypeError):
                    pass

    def start_resource_monitoring(self):
        self._start_time = time.time()
        self._monitoring = True
        self._monitor_thread = threading.Thread(target=self._resource_monitor_loop, daemon=True, name="MetricsMonitor")
        self._monitor_thread.start()

    def _resource_monitor_loop(self):
        if HAS_PSUTIL:
            psutil.Process(os.getpid()).cpu_percent()  # Prime: first call always 0.0
        while self._monitoring:
            self._capture_resources()
            time.sleep(1.0)

    def stop_resource_monitoring(self):
        self._monitoring = False
        if self._monitor_thread:
            self._monitor_thread.join(timeout=2)
            self._monitor_thread = None
        self._end_time = time.time()
        self._capture_resources()

    def _capture_resources(self):
        if not HAS_PSUTIL:
            return
        process = psutil.Process(os.getpid())
        self._resource_samples.append({
            "timestamp": time.time(),
            "cpu_percent": process.cpu_percent(interval=0.1),
            "memory_mb": process.memory_info().rss / (1024 * 1024),
        })

    def compute_metrics(self) -> dict:
        # Auto-compute latency from alert timestamps if not manually recorded
        self._compute_latency_from_alerts()

        metrics = {}

        # Detection Metrics
        tp, fp, fn, tn = self._compute_confusion_matrix()

        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (
            2 * precision * recall / (precision + recall)
            if (precision + recall) > 0
            else 0.0
        )
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0

        metrics["detection"] = {
            "true_positives": tp,
            "false_positives": fp,
            "false_negatives": fn,
            "true_negatives": tn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1, 4),
            "false_positive_rate": round(fpr, 4),
            "false_negative_rate": round(fnr, 4),
        }

        # Latency Metrics
        if self._latencies:
            metrics["latency"] = {
                "mean_ms": round(sum(self._latencies) / len(self._latencies), 2),
                "min_ms": round(min(self._latencies), 2),
                "max_ms": round(max(self._latencies), 2),
                "count": len(self._latencies),
            }
        else:
            metrics["latency"] = {
                "mean_ms": 0, "min_ms": 0, "max_ms": 0, "count": 0,
            }

        # Resource Metrics
        if self._resource_samples:
            avg_cpu = sum(s["cpu_percent"] for s in self._resource_samples) / len(
                self._resource_samples
            )
            avg_mem = sum(s["memory_mb"] for s in self._resource_samples) / len(
                self._resource_samples
            )
            metrics["resources"] = {
                "avg_cpu_percent": round(avg_cpu, 2),
                "avg_memory_mb": round(avg_mem, 2),
                "peak_memory_mb": round(
                    max(s["memory_mb"] for s in self._resource_samples), 2
                ),
            }
        else:
            metrics["resources"] = {
                "avg_cpu_percent": 0,
                "avg_memory_mb": 0,
                "peak_memory_mb": 0,
            }

        # Timing
        if self._start_time and self._end_time:
            metrics["experiment_duration_s"] = round(self._end_time - self._start_time, 2)

        # Alert Summary
        severity_counts = defaultdict(int)
        rule_counts = defaultdict(int)
        for alert in self._actual_alerts:
            severity_counts[alert.get("severity", "Unknown")] += 1
            rule_counts[alert.get("rule_name", "unknown")] += 1

        metrics["alert_summary"] = {
            "total_alerts": len(self._actual_alerts),
            "by_severity": dict(severity_counts),
            "by_rule": dict(rule_counts),
        }

        return metrics

    def _compute_confusion_matrix(self):
        # Build sets
        expected_positive = set()
        expected_negative = set()
        for gt in self._ground_truth:
            key = (gt["rule_name"], gt["source_ip"])
            if gt.get("should_fire", True):
                expected_positive.add(key)
            else:
                expected_negative.add(key)

        actual_set = set()
        for alert in self._actual_alerts:
            key = (alert["rule_name"], alert["source_ip"])
            actual_set.add(key)

        tp = len(expected_positive & actual_set)
        fp = len(actual_set - expected_positive)
        fn = len(expected_positive - actual_set)
        tn = len(expected_negative - actual_set)

        return tp, fp, fn, tn

    def print_report(self, metrics: dict = None):
        
        if metrics is None:
            metrics = self.compute_metrics()

        print("\n" + "=" * 70)
        print("IDS EVALUATION METRICS REPORT")
        print("=" * 70)

        # Detection
        det = metrics.get("detection", {})
        print("\n  Detection Performance:")
        print(f"   Precision:           {det.get('precision', 0):.4f}")
        print(f"   Recall:              {det.get('recall', 0):.4f}")
        print(f"   F1-Score:            {det.get('f1_score', 0):.4f}")
        print(f"   False Positive Rate: {det.get('false_positive_rate', 0):.4f}")
        print(f"   False Negative Rate: {det.get('false_negative_rate', 0):.4f}")
        print(f"   TP: {det.get('true_positives', 0)}  FP: {det.get('false_positives', 0)}  "
              f"FN: {det.get('false_negatives', 0)}  TN: {det.get('true_negatives', 0)}")

        # Latency
        lat = metrics.get("latency", {})
        print(f"\n Alert Latency:")
        print(f"   Mean: {lat.get('mean_ms', 0):.2f} ms")
        print(f"   Min:  {lat.get('min_ms', 0):.2f} ms")
        print(f"   Max:  {lat.get('max_ms', 0):.2f} ms")
        print(f"   Samples: {lat.get('count', 0)}")

        # Resources
        res = metrics.get("resources", {})
        print(f"\n  Resource Usage:")
        print(f"   Avg CPU:    {res.get('avg_cpu_percent', 0):.2f}%")
        print(f"   Avg Memory: {res.get('avg_memory_mb', 0):.2f} MB")
        print(f"   Peak Memory: {res.get('peak_memory_mb', 0):.2f} MB")

        # Duration
        if "experiment_duration_s" in metrics:
            print(f"\n  Experiment Duration: {metrics['experiment_duration_s']:.2f}s")

        # Alert Summary
        summary = metrics.get("alert_summary", {})
        print(f"\n  Alert Summary:")
        print(f"   Total Alerts: {summary.get('total_alerts', 0)}")
        if summary.get("by_severity"):
            print(f"   By Severity: {summary['by_severity']}")
        if summary.get("by_rule"):
            print(f"   By Rule:     {summary['by_rule']}")

        print("=" * 70 + "\n")

    def reset(self):
        self._monitoring = False
        if self._monitor_thread:
            self._monitor_thread.join(timeout=2)
            self._monitor_thread = None
        self._ground_truth.clear()
        self._actual_alerts.clear()
        self._latencies.clear()
        self._resource_samples.clear()
        self._start_time = None
        self._end_time = None
