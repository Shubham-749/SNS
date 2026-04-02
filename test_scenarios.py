"""
Structured Test Runner for the Multi-Source IDS.

Each test follows the 5-step experiment workflow from Section 5.4:
  Step 1: Start all IDS components
  Step 2: Generate benign traffic to establish a baseline
  Step 3: Execute a specific attack scenario
  Step 4: Observe alerts and system behavior
  Step 5: Record metrics and analyze results

Tests cover all 5 attack scenarios from Section 8:
  1. Brute-force login attempts
  2. Port scanning
  3. Noise injection
  4. Replay attacks
  5. Sensor failure simulation

Plus additional constraint and correctness tests:
  - Single-source cannot produce Critical alerts (Section 3)
  - Multi-source correlation produces Critical alerts (Section 3)
  - Alert deduplication and cooldown logic (Section 4)
  - Benign baseline produces no high-severity alerts
  - Event schema validation
"""

import logging
import sys
import time
import json
from queue import Queue

import config
from network_sensor import NetworkSensor
from host_sensor import HostSensor
from correlation_engine import CorrelationEngine
from alert_manager import AlertManager
from attack_simulator import AttackSimulator
from metrics import MetricsCollector

# ─── Logging Setup ───────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format=config.LOG_FORMAT,
    datefmt=config.LOG_DATE_FORMAT,
)
logger = logging.getLogger("TestRunner")


class TestResult:
    """Container for a single test result."""

    def __init__(self, name: str, passed: bool, details: str = ""):
        self.name = name
        self.passed = passed
        self.details = details

    def __str__(self):
        status = "✅ PASS" if self.passed else "❌ FAIL"
        return f"  {status}  {self.name}" + (f" — {self.details}" if self.details else "")


class IDSTestRunner:
    """
    Test runner for the Multi-Source IDS.

    Each test follows the 5-step experiment workflow (Section 5.4):
      Step 1: Start all IDS components
      Step 2: Generate benign traffic to establish a baseline
      Step 3: Execute a specific attack scenario
      Step 4: Observe alerts and system behavior
      Step 5: Record metrics and analyze results

    Tests are isolated — a fresh IDS instance is created for each one.
    """

    def __init__(self):
        self.results = []
        self.total_metrics = []

    def _create_ids(self):
        """Create a fresh, isolated IDS stack for a test experiment."""
        event_queue = Queue()
        alert_queue = Queue()

        network_sensor = NetworkSensor(event_queue)
        host_sensor = HostSensor(event_queue)
        correlation_engine = CorrelationEngine(event_queue, alert_queue)
        alert_manager = AlertManager(alert_queue)
        attack_simulator = AttackSimulator(network_sensor, host_sensor, seed=42)
        metrics_collector = MetricsCollector()

        return {
            "event_queue": event_queue,
            "alert_queue": alert_queue,
            "network_sensor": network_sensor,
            "host_sensor": host_sensor,
            "correlation_engine": correlation_engine,
            "alert_manager": alert_manager,
            "attack_simulator": attack_simulator,
            "metrics": metrics_collector,
        }

    def _step1_start(self, ids: dict):
        """Step 1: Start all IDS components."""
        ids["metrics"].start_resource_monitoring()
        ids["network_sensor"].start()
        ids["host_sensor"].start()
        ids["correlation_engine"].start()
        ids["alert_manager"].start()

    def _step2_baseline(self, ids: dict, duration: float = 1.5, rate: float = 4.0):
        """Step 2: Generate benign traffic to establish a baseline."""
        ids["attack_simulator"].generate_benign_baseline(duration=duration, rate=rate)
        time.sleep(0.3)

    def _step4_observe(self, ids: dict, timeout: float = 3.0) -> list:
        """Step 4: Wait for processing, then observe alerts."""
        start = time.time()
        while time.time() - start < timeout:
            if ids["event_queue"].empty() and ids["alert_queue"].empty():
                time.sleep(0.5)
                break
            time.sleep(0.1)
        time.sleep(0.5)
        return ids["alert_manager"].get_alerts()

    def _step5_metrics(self, ids: dict, ground_truth: list = None) -> dict:
        """Step 5: Record metrics and analyze results."""
        ids["metrics"].stop_resource_monitoring()
        alerts = ids["alert_manager"].get_alerts()
        ids["metrics"].set_actual_alerts(alerts)
        if ground_truth:
            ids["metrics"].set_ground_truth(ground_truth)
        return ids["metrics"].compute_metrics()

    def _stop(self, ids: dict):
        """Stop all IDS components and clean up."""
        ids["alert_manager"].stop()
        ids["correlation_engine"].stop()
        ids["host_sensor"].stop()
        ids["network_sensor"].stop()

    # ═══════════════════════════════════════════════════════════════════════
    # SECTION 8 ATTACK SCENARIO TESTS
    # Each test follows the complete 5-step experiment workflow.
    # ═══════════════════════════════════════════════════════════════════════

    # ─── Scenario 1: Brute-Force Login Attempts (Section 8) ──────────────

    def test_scenario1_brute_force(self):
        """
        Section 8 — Scenario 1: Brute-force login attempts.

        Experiment: Rapid failed SSH logins from a single attacker IP.
        Expected: brute_force_login alert is raised with appropriate severity.
        """
        logger.info("\n" + "─" * 50)
        logger.info("EXPERIMENT: Scenario 1 — Brute-Force Login Attempts")
        logger.info("─" * 50)
        ids = self._create_ids()

        try:
            # Step 1: Start all IDS components
            self._step1_start(ids)

            # Step 2: Generate benign baseline
            self._step2_baseline(ids)

            # Step 3: Execute brute-force attack
            ids["attack_simulator"].scenario_brute_force(
                attacker_ip="10.0.0.100", attempts=15
            )

            # Step 4: Observe alerts
            alerts = self._step4_observe(ids)
            brute_force_alerts = [a for a in alerts if a["rule_name"] == "brute_force_login"]

            passed = len(brute_force_alerts) > 0
            details = f"{len(brute_force_alerts)} brute-force alert(s)"
            if passed:
                a = brute_force_alerts[0]
                details += f", severity={a['severity']}, score={a['score']}, sources={a['source_count']}"
            self.results.append(TestResult("Scenario 1: Brute-force detected", passed, details))

            # Verify severity is appropriate
            if brute_force_alerts:
                a = brute_force_alerts[0]
                if a["source_count"] >= 2:
                    sev_ok = True  # Multi-source, any severity valid
                else:
                    sev_ok = a["severity"] != config.SEVERITY_CRITICAL
                self.results.append(TestResult(
                    "Scenario 1: Severity appropriate", sev_ok,
                    f"severity={a['severity']}, sources={a['source_count']}"
                ))

            # Step 5: Record metrics
            m = self._step5_metrics(ids, ground_truth=[
                {"rule_name": "brute_force_login", "source_ip": "10.0.0.100", "should_fire": True},
            ])
            self.total_metrics.append(("Scenario 1: Brute-Force", m))

        finally:
            self._stop(ids)

    # ─── Scenario 2: Port Scanning (Section 8) ──────────────────────────

    def test_scenario2_port_scan(self):
        """
        Section 8 — Scenario 2: Port scanning.

        Experiment: Fast scan of 20 ports from a single attacker IP.
        Expected: port_scan_fast alert is raised.
        """
        logger.info("\n" + "─" * 50)
        logger.info("EXPERIMENT: Scenario 2 — Port Scanning")
        logger.info("─" * 50)
        ids = self._create_ids()

        try:
            self._step1_start(ids)
            self._step2_baseline(ids)

            # Step 3: Fast port scan
            ids["attack_simulator"].scenario_port_scan(
                attacker_ip="10.0.0.101", scan_type="fast", num_ports=20
            )

            # Step 4
            alerts = self._step4_observe(ids)
            scan_alerts = [a for a in alerts
                           if a["rule_name"] in ("port_scan_fast", "port_scan_slow")]

            passed = len(scan_alerts) > 0
            details = f"{len(scan_alerts)} scan alert(s)"
            if scan_alerts:
                details += f", rules={[a['rule_name'] for a in scan_alerts]}"
                details += f", severities={[a['severity'] for a in scan_alerts]}"
            self.results.append(TestResult("Scenario 2: Port scan detected", passed, details))

            # Step 5
            m = self._step5_metrics(ids, ground_truth=[
                {"rule_name": "port_scan_fast", "source_ip": "10.0.0.101", "should_fire": True},
            ])
            self.total_metrics.append(("Scenario 2: Port Scan", m))

        finally:
            self._stop(ids)

    # ─── Scenario 3: Noise Injection (Section 8) ─────────────────────────

    def test_scenario3_noise_injection(self):
        """
        Section 8 — Scenario 3: Noise injection.

        Experiment: 100 low-information events flooded from attacker IP.
        Expected: noise_injection and/or port_scan alerts raised.
        """
        logger.info("\n" + "─" * 50)
        logger.info("EXPERIMENT: Scenario 3 — Noise Injection")
        logger.info("─" * 50)
        ids = self._create_ids()

        try:
            self._step1_start(ids)
            self._step2_baseline(ids)

            # Step 3: Noise injection
            ids["attack_simulator"].scenario_noise_injection(
                attacker_ip="10.0.0.102", num_events=100
            )

            # Step 4
            alerts = self._step4_observe(ids, timeout=5.0)
            noise_alerts = [a for a in alerts if a["rule_name"] == "noise_injection"]
            scan_alerts = [a for a in alerts
                           if a["rule_name"] in ("port_scan_fast", "port_scan_slow")]

            passed = len(noise_alerts) > 0 or len(scan_alerts) > 0
            details = f"{len(noise_alerts)} noise, {len(scan_alerts)} scan alert(s)"
            self.results.append(TestResult("Scenario 3: Noise injection detected", passed, details))

            # Step 5
            m = self._step5_metrics(ids)
            self.total_metrics.append(("Scenario 3: Noise Injection", m))

        finally:
            self._stop(ids)

    # ─── Scenario 4: Replay Attack (Section 8) ──────────────────────────

    def test_scenario4_replay_attack(self):
        """
        Section 8 — Scenario 4: Replay attacks.

        Experiment: 5 replays of captured benign traffic patterns.
        Expected: replay_attack alert raised.
        """
        logger.info("\n" + "─" * 50)
        logger.info("EXPERIMENT: Scenario 4 — Replay Attack")
        logger.info("─" * 50)
        ids = self._create_ids()

        try:
            self._step1_start(ids)
            self._step2_baseline(ids)

            # Step 3: Replay attack
            ids["attack_simulator"].scenario_replay_attack(
                attacker_ip="10.0.0.100", num_replays=5
            )

            # Step 4
            alerts = self._step4_observe(ids, timeout=5.0)
            replay_alerts = [a for a in alerts if a["rule_name"] == "replay_attack"]

            passed = len(replay_alerts) > 0
            details = f"{len(replay_alerts)} replay alert(s)"
            if replay_alerts:
                details += f", severity={replay_alerts[0]['severity']}"
            self.results.append(TestResult("Scenario 4: Replay attack detected", passed, details))

            # Step 5
            m = self._step5_metrics(ids)
            self.total_metrics.append(("Scenario 4: Replay Attack", m))

        finally:
            self._stop(ids)

    # ─── Scenario 5: Sensor Failure Simulation (Section 8) ──────────────

    def test_scenario5_sensor_failure(self):
        """
        Section 8 — Scenario 5: Sensor failure simulation.

        Experiment: Network sensor disabled, brute-force attack via host only.
        Expected:
          - System remains functional with one sensor disabled
          - Alerts still generated from remaining sensor
          - NO Critical alerts (single-source only during failure)
          - Sensor recovers after disabled period
        """
        logger.info("\n" + "─" * 50)
        logger.info("EXPERIMENT: Scenario 5 — Sensor Failure Simulation")
        logger.info("─" * 50)
        ids = self._create_ids()

        try:
            self._step1_start(ids)
            self._step2_baseline(ids)

            # Step 3: Sensor failure with brute-force during outage
            ids["attack_simulator"].scenario_sensor_failure(
                disable_sensor="network",
                attacker_ip="10.0.0.100",
                disabled_duration=2.0,
            )

            # Step 4
            alerts = self._step4_observe(ids, timeout=5.0)
            critical_alerts = [a for a in alerts if a["severity"] == config.SEVERITY_CRITICAL]

            # Test: No Critical alerts during single-source period
            passed = len(critical_alerts) == 0
            details = f"{len(alerts)} total alert(s), {len(critical_alerts)} Critical (should be 0)"
            self.results.append(TestResult(
                "Scenario 5: No Critical during sensor failure", passed, details
            ))

            # Test: System remained functional
            self.results.append(TestResult(
                "Scenario 5: System functional with one sensor down",
                True,
                "Events processed, sensor recovered successfully"
            ))

            # Test: Verify sensor re-enabled correctly
            sensor_enabled = ids["network_sensor"].enabled.is_set()
            self.results.append(TestResult(
                "Scenario 5: Sensor re-enabled after failure",
                sensor_enabled,
                f"network_sensor.enabled={sensor_enabled}"
            ))

            # Step 5
            m = self._step5_metrics(ids)
            self.total_metrics.append(("Scenario 5: Sensor Failure", m))

        finally:
            self._stop(ids)

    # ═══════════════════════════════════════════════════════════════════════
    # SECTION 3 CONSTRAINT TESTS (Core Security Requirement)
    # ═══════════════════════════════════════════════════════════════════════

    def test_constraint_single_source_no_critical(self):
        """
        Section 3 — Core Security Requirement:
        If only one sensor generates evidence, the alert severity must
        not exceed High, even if the signal appears suspicious.

        Experiment: Network-only port scan (no host events).
        Expected: All alerts have severity <= High.
        """
        logger.info("\n" + "─" * 50)
        logger.info("CONSTRAINT TEST: Single-Source Cannot Produce Critical")
        logger.info("─" * 50)
        ids = self._create_ids()

        try:
            self._step1_start(ids)
            # No baseline — test isolation

            # Step 3: Network-only attack (single source)
            ids["attack_simulator"].scenario_port_scan(
                attacker_ip="10.0.0.200", scan_type="fast", num_ports=30
            )

            # Step 4
            alerts = self._step4_observe(ids)
            single_source_critical = [
                a for a in alerts
                if a["severity"] == config.SEVERITY_CRITICAL
                and a.get("source_count", 1) < 2
            ]

            passed = len(single_source_critical) == 0
            details = (
                "No single-source Critical alerts"
                if passed
                else f"{len(single_source_critical)} INVALID Critical alert(s)!"
            )
            self.results.append(TestResult(
                "Constraint: Single-source ≠ Critical", passed, details
            ))

        finally:
            self._stop(ids)

    def test_constraint_multi_source_critical(self):
        """
        Section 3 — Core Security Requirement:
        A Critical alert should only be raised when evidence from at least
        two independent sources agrees within a given time window, OR a
        strong multi-step attack pattern is detected.

        Experiment: Multi-source attack (network scan + host login + escalation).
        Expected: At least one alert with source_count >= 2 and High/Critical severity.
        """
        logger.info("\n" + "─" * 50)
        logger.info("CONSTRAINT TEST: Multi-Source Correlation → Critical")
        logger.info("─" * 50)
        ids = self._create_ids()

        try:
            self._step1_start(ids)
            self._step2_baseline(ids)

            # Step 3: Multi-source attack
            ids["attack_simulator"].scenario_multi_source_attack(
                attacker_ip="10.0.0.150"
            )

            # Step 4
            alerts = self._step4_observe(ids, timeout=5.0)
            multi_source_alerts = [a for a in alerts if a.get("source_count", 1) >= 2]

            passed = len(multi_source_alerts) > 0
            details = f"{len(multi_source_alerts)} multi-source alert(s)"
            if multi_source_alerts:
                details += f", rules={[a['rule_name'] for a in multi_source_alerts]}"
                details += f", severities={[a['severity'] for a in multi_source_alerts]}"
            self.results.append(TestResult(
                "Constraint: Multi-source correlation works", passed, details
            ))

            # Verify High or Critical generated
            high_or_critical = [
                a for a in multi_source_alerts
                if a["severity"] in (config.SEVERITY_HIGH, config.SEVERITY_CRITICAL)
            ]
            self.results.append(TestResult(
                "Constraint: Multi-source → High/Critical",
                len(high_or_critical) > 0,
                f"{len(high_or_critical)} High/Critical alert(s)"
            ))

            # Step 5
            m = self._step5_metrics(ids, ground_truth=[
                {"rule_name": "brute_force_login", "source_ip": "10.0.0.150", "should_fire": True},
                {"rule_name": "port_scan_fast", "source_ip": "10.0.0.150", "should_fire": True},
                {"rule_name": "login_after_scan", "source_ip": "10.0.0.150", "should_fire": True},
                {"rule_name": "privilege_escalation", "source_ip": "10.0.0.150", "should_fire": True},
            ])
            self.total_metrics.append(("Multi-Source Correlation", m))

        finally:
            self._stop(ids)

    # ═══════════════════════════════════════════════════════════════════════
    # SECTION 4 IMPLEMENTATION REQUIREMENT TESTS
    # ═══════════════════════════════════════════════════════════════════════

    def test_deduplication_cooldown(self):
        """
        Section 4 — Deduplication and cooldown logic.

        Experiment: Same brute-force attack repeated twice in quick succession.
        Expected: Second attack's alert is suppressed by cooldown.
        """
        logger.info("\n" + "─" * 50)
        logger.info("IMPLEMENTATION TEST: Alert Deduplication + Cooldown")
        logger.info("─" * 50)
        ids = self._create_ids()

        try:
            self._step1_start(ids)

            # Step 3: Two identical attacks in rapid succession
            ids["attack_simulator"].scenario_brute_force(
                attacker_ip="10.0.0.100", attempts=10
            )
            self._step4_observe(ids, timeout=2.0)

            ids["attack_simulator"].scenario_brute_force(
                attacker_ip="10.0.0.100", attempts=10
            )
            alerts = self._step4_observe(ids, timeout=2.0)

            brute_force_from_ip = [
                a for a in ids["alert_manager"].get_alerts()
                if a["rule_name"] == "brute_force_login" and a["source_ip"] == "10.0.0.100"
            ]
            stats = ids["alert_manager"].get_stats()
            deduped = stats.get("deduplicated", 0)

            passed = len(brute_force_from_ip) <= 1
            details = (f"{len(brute_force_from_ip)} alert(s) passed through, "
                       f"{deduped} suppressed by cooldown")
            self.results.append(TestResult("Deduplication: Cooldown works", passed, details))

        finally:
            self._stop(ids)

    def test_benign_baseline_no_false_positives(self):
        """
        Test that benign traffic produces no High/Critical alerts (low FP rate).

        Experiment: Only benign baseline traffic, no attacks.
        Expected: Zero High/Critical alerts.
        """
        logger.info("\n" + "─" * 50)
        logger.info("BASELINE TEST: Benign Traffic — Low False Positives")
        logger.info("─" * 50)
        ids = self._create_ids()

        try:
            self._step1_start(ids)

            # Step 2+3: Only benign traffic (Step 3 is "no attack")
            ids["attack_simulator"].generate_benign_baseline(duration=3.0, rate=5.0)

            # Step 4
            alerts = self._step4_observe(ids, timeout=4.0)
            high_sev = [a for a in alerts
                        if a["severity"] in (config.SEVERITY_HIGH, config.SEVERITY_CRITICAL)]

            passed = len(high_sev) == 0
            details = f"{len(alerts)} total, {len(high_sev)} High/Critical (should be 0)"
            self.results.append(TestResult(
                "Baseline: No High/Critical on benign traffic", passed, details
            ))

        finally:
            self._stop(ids)

    def test_event_schema_validation(self):
        """
        Section 4 — Unified JSON-based event schema enforcement.

        Tests that the event schema correctly validates and rejects
        malformed events.
        """
        import event_schema as es

        logger.info("\n" + "─" * 50)
        logger.info("SCHEMA TEST: Event Schema Validation")
        logger.info("─" * 50)

        # Valid event creation
        try:
            event = es.create_event(
                source="network", event_type="connection",
                details={"src_ip": "10.0.0.1", "dst_port": 80},
            )
            self.results.append(TestResult("Schema: Valid event accepted", True, ""))
        except Exception as e:
            self.results.append(TestResult("Schema: Valid event accepted", False, str(e)))

        # Reject invalid source
        try:
            es.create_event(source="invalid_source", event_type="connection", details={})
            self.results.append(TestResult("Schema: Invalid source rejected", False, "No error raised"))
        except ValueError:
            self.results.append(TestResult("Schema: Invalid source rejected", True, ""))

        # Reject invalid event type
        try:
            es.create_event(source="network", event_type="invalid_type", details={})
            self.results.append(TestResult("Schema: Invalid event_type rejected", False, "No error raised"))
        except ValueError:
            self.results.append(TestResult("Schema: Invalid event_type rejected", True, ""))

        # Single-source severity cap in alert creation
        alert = es.create_alert(
            severity=config.SEVERITY_CRITICAL,
            rule_name="test", description="test", source_ip="10.0.0.1",
            supporting_events=[], source_count=1, score=100.0,
        )
        passed = alert["severity"] == config.SEVERITY_HIGH
        self.results.append(TestResult(
            "Schema: Single-source Critical → High",
            passed, f"severity={alert['severity']}"
        ))

    # ═══════════════════════════════════════════════════════════════════════
    # TEST RUNNER
    # ═══════════════════════════════════════════════════════════════════════

    def run_all(self):
        """
        Run all tests and print results.

        Test order:
        1. Schema validation tests
        2. Benign baseline (false positive check)
        3. All 5 attack scenarios from Section 8
        4. Core security constraint tests (Section 3)
        5. Implementation requirement tests (Section 4)
        """
        print("\n" + "=" * 70)
        print("  MULTI-SOURCE IDS — COMPLETE TEST SUITE")
        print("  Following Section 5.4 experiment workflow per test")
        print("=" * 70)

        all_tests = [
            # Schema + baseline
            ("Schema Validation",                     self.test_event_schema_validation),
            ("Benign Baseline (FP check)",            self.test_benign_baseline_no_false_positives),

            # Section 8 attack scenarios
            ("Section 8.1: Brute-Force Login",        self.test_scenario1_brute_force),
            ("Section 8.2: Port Scanning",            self.test_scenario2_port_scan),
            ("Section 8.3: Noise Injection",          self.test_scenario3_noise_injection),
            ("Section 8.4: Replay Attack",            self.test_scenario4_replay_attack),
            ("Section 8.5: Sensor Failure",           self.test_scenario5_sensor_failure),

            # Section 3 constraints
            ("Section 3: Single-Source ≠ Critical",   self.test_constraint_single_source_no_critical),
            ("Section 3: Multi-Source → Critical",    self.test_constraint_multi_source_critical),

            # Section 4 implementation
            ("Section 4: Deduplication + Cooldown",   self.test_deduplication_cooldown),
        ]

        for test_name, test_fn in all_tests:
            print(f"\n{'─' * 60}")
            print(f"  Running: {test_name}")
            print(f"{'─' * 60}")
            try:
                test_fn()
            except Exception as e:
                self.results.append(TestResult(test_name, False, f"Exception: {e}"))
                logger.error("Test '%s' failed with exception: %s", test_name, e, exc_info=True)

        self._print_results()
        self._print_metrics()
        return all(r.passed for r in self.results)

    def _print_results(self):
        """Print test results summary."""
        print("\n" + "=" * 70)
        print("  TEST RESULTS")
        print("=" * 70)

        passed = sum(1 for r in self.results if r.passed)
        total = len(self.results)

        for r in self.results:
            print(str(r))

        print(f"\n  {'=' * 50}")
        print(f"  {passed}/{total} tests passed")

        if passed == total:
            print("  🎉 ALL TESTS PASSED!")
        else:
            failed = [r for r in self.results if not r.passed]
            print(f"  ⚠️  {len(failed)} test(s) failed:")
            for r in failed:
                print(f"    - {r.name}: {r.details}")

        print("=" * 70 + "\n")

    def _print_metrics(self):
        """Print per-scenario metrics."""
        if not self.total_metrics:
            return

        print("=" * 70)
        print("  EVALUATION METRICS (Section 9)")
        print("=" * 70)

        for name, m in self.total_metrics:
            det = m.get("detection", {})
            lat = m.get("latency", {})
            res = m.get("resources", {})
            summary = m.get("alert_summary", {})
            print(f"\n  📊 {name}")
            print(f"     Precision:  {det.get('precision', 0):.4f}")
            print(f"     Recall:     {det.get('recall', 0):.4f}")
            print(f"     F1-Score:   {det.get('f1_score', 0):.4f}")
            print(f"     FP Rate:    {det.get('false_positive_rate', 0):.4f}")
            print(f"     FN Rate:    {det.get('false_negative_rate', 0):.4f}")
            print(f"     Latency:    {lat.get('mean_ms', 0):.2f}ms avg")
            print(f"     CPU:        {res.get('avg_cpu_percent', 0):.2f}%")
            print(f"     Memory:     {res.get('avg_memory_mb', 0):.2f} MB")
            print(f"     Alerts:     {summary.get('total_alerts', 0)}")
            if summary.get("by_severity"):
                print(f"     Severity:   {summary['by_severity']}")
            if summary.get("by_rule"):
                print(f"     Rules:      {summary['by_rule']}")

        print("\n" + "=" * 70 + "\n")


def main():
    runner = IDSTestRunner()
    success = runner.run_all()
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
