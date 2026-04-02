"""
Main Orchestrator for the Multi-Source IDS.

Implements the structured experiment workflow from Section 5.4:
  Step 1: Start all IDS components
  Step 2: Generate benign traffic to establish a baseline
  Step 3: Execute a specific attack scenario
  Step 4: Observe alerts and system behavior
  Step 5: Record metrics and analyze results

Each experiment runs isolated — one scenario per experiment.
Components communicate through shared thread-safe queues.
"""

import argparse
import logging
import signal
import sys
import time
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
    level=getattr(logging, config.LOG_LEVEL),
    format=config.LOG_FORMAT,
    datefmt=config.LOG_DATE_FORMAT,
)
logger = logging.getLogger("IDS-Main")


class IDSOrchestrator:
    """
    Main orchestrator that brings all IDS components together and
    runs experiments following the structured 5-step workflow.

    Each experiment follows (Section 5.4):
      Step 1: Start all IDS components
      Step 2: Generate benign traffic to establish a baseline
      Step 3: Execute a specific attack scenario
      Step 4: Observe alerts and system behavior
      Step 5: Record metrics and analyze results
    """

    def __init__(self):
        # Shared queues (inter-component communication)
        self.event_queue = Queue()
        self.alert_queue = Queue()

        # Components
        self.network_sensor = NetworkSensor(self.event_queue)
        self.host_sensor = HostSensor(self.event_queue)
        self.correlation_engine = CorrelationEngine(self.event_queue, self.alert_queue)
        self.alert_manager = AlertManager(self.alert_queue)
        self.attack_simulator = AttackSimulator(self.network_sensor, self.host_sensor)
        self.metrics = MetricsCollector()

        self._running = False

    # ─── Component Lifecycle ─────────────────────────────────────────────

    def _start_components(self):
        """Step 1: Start all IDS components."""
        logger.info("  [Step 1] Starting all IDS components...")
        self._running = True
        self.network_sensor.start()
        self.host_sensor.start()
        self.correlation_engine.start()
        self.alert_manager.start()
        time.sleep(0.3)  # Allow components to initialize
        logger.info("  [Step 1] All components started: NetworkSensor, HostSensor, "
                     "CorrelationEngine, AlertManager")

    def _stop_components(self):
        """Gracefully stop all components."""
        logger.info("  Shutting down all IDS components...")
        self._running = False
        self.alert_manager.stop()
        self.correlation_engine.stop()
        self.host_sensor.stop()
        self.network_sensor.stop()
        logger.info("  All components stopped")

    def _wait_for_processing(self, timeout: float = 3.0):
        """Wait for all queued events and alerts to be processed."""
        start = time.time()
        while time.time() - start < timeout:
            if self.event_queue.empty() and self.alert_queue.empty():
                time.sleep(0.5)
                break
            time.sleep(0.1)
        time.sleep(0.5)  # Final buffer for rule evaluation

    def _observe_alerts(self):
        """Step 4: Observe alerts and system behavior."""
        logger.info("  [Step 4] Observing alerts and system behavior...")
        self._wait_for_processing(timeout=3.0)
        self.alert_manager.print_summary()

    def _record_metrics(self):
        """Step 5: Record metrics and analyze results."""
        logger.info("  [Step 5] Recording metrics and analyzing results...")
        self.metrics.stop_resource_monitoring()
        self.metrics.set_actual_alerts(self.alert_manager.get_alerts())
        metrics = self.metrics.compute_metrics()
        self.metrics.print_report(metrics)
        return metrics

    def _reset_state(self):
        """Reset all component state for a new experiment."""
        self.correlation_engine.reset()
        self.alert_manager.reset()
        self.metrics.reset()
        # Drain queues
        while not self.event_queue.empty():
            try:
                self.event_queue.get_nowait()
            except Exception:
                break
        while not self.alert_queue.empty():
            try:
                self.alert_queue.get_nowait()
            except Exception:
                break

    # ─── Experiment Runner ───────────────────────────────────────────────

    def run_experiment(self, scenario_name: str):
        """
        Run a single experiment following the 5-step workflow (Section 5.4).

        IMPORTANT (Section 5.4): Each experiment follows a structured workflow.
        Avoid mixing multiple attack scenarios in a single experiment.

        Steps:
          1. Start all IDS components
          2. Generate benign traffic to establish a baseline
          3. Execute a specific attack scenario
          4. Observe alerts and system behavior
          5. Record metrics and analyze results

        Args:
            scenario_name: Name of the scenario to execute in Step 3
        """
        # Map scenario names to attack functions
        attack_functions = {
            "brute_force":    ("Brute-Force Login Attempts",  self.attack_simulator.scenario_brute_force),
            "port_scan":      ("Port Scanning",               self.attack_simulator.scenario_port_scan),
            "noise_injection":("Noise Injection",             self.attack_simulator.scenario_noise_injection),
            "replay_attack":  ("Replay Attack",               self.attack_simulator.scenario_replay_attack),
            "sensor_failure": ("Sensor Failure Simulation",   lambda: self.attack_simulator.scenario_sensor_failure(
                                                                  disable_sensor="network", disabled_duration=2.0)),
            "multi_source":   ("Multi-Source Correlated Attack", self.attack_simulator.scenario_multi_source_attack),
            "benign":         ("Benign Baseline Only",        None),
        }

        if scenario_name not in attack_functions:
            logger.error("Unknown scenario: '%s'", scenario_name)
            logger.info("Available scenarios: %s", ", ".join(attack_functions.keys()))
            return

        title, attack_fn = attack_functions[scenario_name]

        print("\n" + "=" * 70)
        print(f"  EXPERIMENT: {title}")
        print(f"  Scenario:   {scenario_name}")
        print("=" * 70)

        self.metrics.start_resource_monitoring()

        try:
            # ── Step 1: Start all IDS components ─────────────────────────
            self._start_components()

            # ── Step 2: Generate benign traffic to establish a baseline ──
            self.attack_simulator.generate_benign_baseline(duration=2.0, rate=5.0)
            time.sleep(0.5)

            # ── Step 3: Execute the specific attack scenario ─────────────
            if attack_fn is not None:
                attack_fn()
            else:
                logger.info("  [Step 3] No attack — benign baseline only")

            # ── Step 4: Observe alerts and system behavior ───────────────
            self._observe_alerts()

            # ── Step 5: Record metrics and analyze results ───────────────
            self._record_metrics()

        finally:
            self._stop_components()

        print("=" * 70 + "\n")

    def run_all_experiments(self):
        """
        Run all 5 required attack scenarios as separate experiments.

        Per Section 5.4: "Avoid mixing multiple attack scenarios in a
        single experiment unless explicitly required."

        Each scenario runs as an isolated experiment with its own:
        - Fresh component startup
        - Benign baseline
        - Single attack execution
        - Alert observation
        - Metrics recording
        """
        scenarios = [
            "benign",
            "brute_force",
            "port_scan",
            "noise_injection",
            "replay_attack",
            "sensor_failure",
            "multi_source",
        ]

        print("\n" + "#" * 70)
        print("  MULTI-SOURCE IDS — RUNNING ALL EXPERIMENTS")
        print(f"  Total: {len(scenarios)} experiments")
        print("#" * 70)

        for i, scenario in enumerate(scenarios, 1):
            print(f"\n{'─' * 70}")
            print(f"  Experiment {i}/{len(scenarios)}: {scenario}")
            print(f"{'─' * 70}")

            self._reset_state()
            self.run_experiment(scenario)
            time.sleep(1.0)  # Gap between experiments

        print("\n" + "#" * 70)
        print("  ALL EXPERIMENTS COMPLETE")
        print("#" * 70 + "\n")


def main():
    parser = argparse.ArgumentParser(
        description="Multi-Source Intrusion Detection System (IDS)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Experiment workflow (Section 5.4):
  Step 1: Start all IDS components
  Step 2: Generate benign traffic to establish a baseline
  Step 3: Execute a specific attack scenario
  Step 4: Observe alerts and system behavior
  Step 5: Record metrics and analyze results

Attack scenarios (Section 8):
  brute_force     - Rapid failed SSH login attempts
  port_scan       - Fast/slow port scanning
  noise_injection - High-volume low-information event flood
  replay_attack   - Replayed traffic patterns with jitter
  sensor_failure  - Attack during sensor outage
  multi_source    - Multi-step attack (scan → brute-force → escalation)
  benign          - Benign traffic only (no attack)
  all             - Run all scenarios as separate experiments
        """,
    )
    parser.add_argument(
        "scenario",
        nargs="?",
        default="all",
        choices=[
            "benign", "brute_force", "port_scan", "noise_injection",
            "replay_attack", "sensor_failure", "multi_source", "all",
        ],
        help="Attack scenario to run (default: all)",
    )
    args = parser.parse_args()

    ids = IDSOrchestrator()

    # Signal handler for graceful shutdown
    def signal_handler(sig, frame):
        logger.info("\nInterrupt received, shutting down...")
        ids._stop_components()
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    if args.scenario == "all":
        ids.run_all_experiments()
    else:
        ids.run_experiment(args.scenario)


if __name__ == "__main__":
    main()
