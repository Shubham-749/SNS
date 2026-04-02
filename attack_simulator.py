"""
Attack Simulator for the Multi-Source IDS.

Generates both benign and malicious activity for testing.
Implements the 5 attack scenarios required by the assignment:
  1. Brute-force login attempts
  2. Port scanning
  3. Noise injection
  4. Replay attacks
  5. Sensor failure simulation

Traffic generation methods (Section 5):
- Socket-based client-server programs on localhost (127.0.0.1)
- Synthetic host log generation via the host sensor API
- Flow-level metadata extraction (src/dst IP, ports, protocol, packet count, timestamps)

Each scenario is self-contained, reproducible via a fixed random seed,
and generates traffic on localhost as specified in Section 5.1.
"""

import logging
import random
import socket
import json
import time
import threading
from datetime import datetime, timezone

import config
import event_schema

logger = logging.getLogger("AttackSimulator")


class AttackSimulator:
    """
    Generates synthetic network and host events for IDS testing.

    Network traffic is generated in two ways:
    1. Socket-based: Real TCP connections to the network sensor on localhost
       (Section 5.1 — socket-based client-server programs).
    2. Direct injection: Pre-formed events injected into sensor queues
       (for scenarios requiring simulated source IPs other than 127.0.0.1).

    Host logs are synthetic (Section 5.3) — generated via the host sensor API
    representing failed logins, successful logins, and process executions.

    Each scenario is reproducible via a fixed random seed.
    """

    def __init__(self, network_sensor, host_sensor, seed: int = 42):
        """
        Args:
            network_sensor: NetworkSensor instance
            host_sensor: HostSensor instance
            seed: Random seed for reproducibility
        """
        self.network_sensor = network_sensor
        self.host_sensor = host_sensor
        self.rng = random.Random(seed)
        self._attacker_ips = ["10.0.0.100", "10.0.0.101", "10.0.0.102"]
        self._benign_ips = ["192.168.1.10", "192.168.1.20", "192.168.1.30"]
        self._usernames = ["admin", "root", "user1", "deploy", "backup"]
        self._benign_users = ["alice", "bob", "charlie"]

    # ─── Socket-based Network Traffic (Section 5.1) ──────────────────────

    def _send_socket_flow(self, dst_port: int, payload: dict):
        """
        Send a flow record to the network sensor via a real TCP socket
        connection on localhost (127.0.0.1).

        This demonstrates socket-based client-server network traffic
        generation as described in Section 5.1.

        Args:
            dst_port: Destination port on the network sensor
            payload: JSON-serializable flow record to send
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2.0)
            sock.connect((config.IDS_HOST, dst_port))
            data = json.dumps(payload).encode("utf-8")
            sock.sendall(data)
            sock.close()
        except (ConnectionRefusedError, OSError) as e:
            logger.debug("Socket flow to %s:%d failed: %s", config.IDS_HOST, dst_port, e)

    def _inject_network_event(self, ip: str, dst_port: int, protocol: str = "TCP",
                               bytes_received: int = 0, data_preview: str = "",
                               event_type: str = None):
        """
        Generate a network event representing a connection observed on the wire.

        For simulated attacker IPs (which can't produce real socket connections
        from that IP), we inject the event directly into the network sensor queue.

        The event contains flow-level metadata as required by Section 5.2:
        source/destination IPs, ports, protocol type, packet counts, and timestamps.

        Args:
            ip: Source IP address
            dst_port: Destination port
            protocol: Protocol (TCP/UDP)
            bytes_received: Number of bytes in the flow
            data_preview: Partial payload preview
            event_type: Event type override
        """
        etype = event_type or config.EVENT_CONNECTION
        event = event_schema.create_event(
            source=config.SOURCE_NETWORK,
            event_type=etype,
            details={
                "src_ip": ip,
                "dst_ip": config.IDS_HOST,
                "dst_port": dst_port,
                "protocol": protocol,
                "bytes_received": bytes_received,
                "data_preview": data_preview,
                "packet_count": max(1, bytes_received // 1460 + 1),
            },
            severity_hint=config.SEVERITY_INFO,
        )
        self.network_sensor.inject_event(event)

    # ─── Step 2: Benign Baseline Traffic (Section 5.4 — Step 2) ──────────

    def generate_benign_baseline(self, duration: float = 3.0, rate: float = 5.0):
        """
        Generate benign network and host activity to establish a baseline.
        This is Step 2 of the experiment workflow (Section 5.4).

        Produces a mix of:
        - Normal HTTP/HTTPS web requests (network)
        - Successful user logins with occasional typos (host)
        - Normal process executions (host)
        - DNS queries (network)

        Also sends some real socket-based connections to the network sensor
        to demonstrate localhost traffic (Section 5.1).

        Args:
            duration: Duration in seconds to generate traffic
            rate: Events per second
        """
        logger.info("  [Step 2] Generating benign baseline traffic (%.1fs, %.1f events/s)...",
                     duration, rate)
        start = time.time()
        socket_count = 0

        while time.time() - start < duration:
            ip = self.rng.choice(self._benign_ips)
            action = self.rng.choice(["web", "login", "process", "dns"])

            if action == "web":
                # Normal web request — network flow
                port = self.rng.choice([80, 443, 8080])
                bytes_rx = self.rng.randint(200, 5000)
                self._inject_network_event(
                    ip=ip, dst_port=port, protocol="TCP",
                    bytes_received=bytes_rx,
                    data_preview="GET /index.html HTTP/1.1",
                )
                # Also send a real socket connection periodically
                if socket_count < 3:
                    self._send_socket_flow(
                        config.NETWORK_SENSOR_PORT,
                        {"type": "flow_record", "flow_type": config.EVENT_CONNECTION,
                         "details": {"src_ip": ip, "dst_port": port,
                                     "bytes_received": bytes_rx, "protocol": "TCP"}}
                    )
                    socket_count += 1

            elif action == "login":
                # Normal login — host log (Section 5.3)
                user = self.rng.choice(self._benign_users)
                success = self.rng.random() > 0.05  # 95% success rate
                self.host_sensor.record_login_attempt(ip, user, success)

            elif action == "process":
                # Normal process execution — host log (Section 5.3)
                user = self.rng.choice(self._benign_users)
                proc = self.rng.choice(["bash", "python3", "vim", "ls", "cat", "grep"])
                self.host_sensor.record_process_exec(ip, user, proc)

            elif action == "dns":
                # DNS query — network flow
                event = event_schema.create_event(
                    source=config.SOURCE_NETWORK,
                    event_type=config.EVENT_DNS_QUERY,
                    details={
                        "src_ip": ip,
                        "dst_ip": "8.8.8.8",
                        "dst_port": 53,
                        "protocol": "UDP",
                        "query": f"www.example{self.rng.randint(1, 100)}.com",
                        "packet_count": 1,
                    },
                )
                self.network_sensor.inject_event(event)

            time.sleep(1.0 / rate)

        logger.info("  [Step 2] Benign baseline complete (%d events)", int(duration * rate))

    # ═══════════════════════════════════════════════════════════════════════
    # ATTACK SCENARIOS (Section 8)
    #
    # Each scenario below implements one of the 5 required attack types.
    # Each is self-contained, reproducible, and clearly documented.
    # ═══════════════════════════════════════════════════════════════════════

    # ─── Scenario 1: Brute-Force Login Attempts (Section 8) ──────────────

    def scenario_brute_force(self, attacker_ip: str = None, attempts: int = 15):
        """
        Scenario 1: Brute-force login attack.

        Attack description:
            The adversary performs rapid SSH brute-force login attempts
            from a single IP, trying multiple usernames with rapid succession.
            After exhausting attempts, one final successful login occurs.

        Observable signals:
            - Network: Multiple TCP connections to port 22 (SSH) in rapid succession
            - Host: Corresponding failed login attempts in the authentication log
            - Host: One successful login at the end of the attack

        Expected IDS response:
            - brute_force_login alert when failed logins >= threshold (5) in 60s
            - Multi-source alert (network + host) with severity High or Critical
            - login_after_scan alert if port scan preceded this attack

        Args:
            attacker_ip: Source IP for the attack (default: 10.0.0.100)
            attempts: Number of failed login attempts to generate
        """
        ip = attacker_ip or self._attacker_ips[0]
        logger.info("  [Step 3] Executing attack: Brute-force login from %s (%d attempts)", ip, attempts)

        for i in range(attempts):
            # Network sensor: SSH connection to port 22
            self._inject_network_event(
                ip=ip, dst_port=22, protocol="TCP",
                bytes_received=self.rng.randint(50, 200),
                data_preview="SSH-2.0-OpenSSH_8.9",
            )

            # Host sensor: failed login attempt (synthetic log, Section 5.3)
            username = self.rng.choice(self._usernames)
            self.host_sensor.record_login_attempt(ip, username, success=False)
            time.sleep(0.05)  # ~20 attempts/sec

        # Final successful login (compromise)
        self.host_sensor.record_login_attempt(ip, "root", success=True)
        time.sleep(0.1)

        logger.info("  [Step 3] Brute-force attack complete: %d failed + 1 success", attempts)

    # ─── Scenario 2: Port Scanning (Section 8) ───────────────────────────

    def scenario_port_scan(self, attacker_ip: str = None,
                           scan_type: str = "fast", num_ports: int = 20):
        """
        Scenario 2: Port scanning attack.

        Attack description:
            The adversary probes multiple ports on the target to discover
            running services. Two variants are supported:
            - Fast scan: ~50 ports/sec (like nmap default)
            - Slow scan: 1 port every 2 seconds (stealthy evasion)

        Observable signals:
            - Network: TCP SYN connections to many distinct ports
            - Each flow has 0 bytes received (probing, no data exchange)

        Expected IDS response:
            - port_scan_fast alert when >=10 distinct ports in 30s
            - port_scan_slow alert when >=15 distinct ports in 300s
            - Severity capped at High (network-only = single source)

        Args:
            attacker_ip: Source IP (default: 10.0.0.101)
            scan_type: "fast" (rapid) or "slow" (stealthy)
            num_ports: Number of distinct ports to probe
        """
        ip = attacker_ip or self._attacker_ips[1]
        logger.info("  [Step 3] Executing attack: %s port scan from %s (%d ports)",
                     scan_type, ip, num_ports)

        # Select random ports to scan
        ports = self.rng.sample(range(1, 65535), min(num_ports, 100))
        delay = 0.02 if scan_type == "fast" else 2.0

        for port in ports:
            # Network sensor: SYN probe to each port
            self._inject_network_event(
                ip=ip, dst_port=port, protocol="TCP",
                bytes_received=0,  # SYN probe — no data
                data_preview="",
                event_type=config.EVENT_PORT_ACCESS,
            )
            time.sleep(delay)

        # Also send real socket probes to the network sensor port
        for _ in range(min(3, num_ports)):
            self._send_socket_flow(
                config.NETWORK_SENSOR_PORT,
                {"type": "flow_record", "flow_type": config.EVENT_PORT_ACCESS,
                 "details": {"src_ip": ip, "dst_port": self.rng.choice(ports),
                             "bytes_received": 0, "protocol": "TCP"},
                 "severity_hint": config.SEVERITY_LOW}
            )

        logger.info("  [Step 3] Port scan complete: %d ports probed (%s mode)", len(ports), scan_type)

    # ─── Scenario 3: Noise Injection (Section 8) ─────────────────────────

    def scenario_noise_injection(self, attacker_ip: str = None, num_events: int = 100):
        """
        Scenario 3: Noise injection attack.

        Attack description:
            The adversary floods the IDS with high-volume, low-information
            events to overwhelm the system and hide real malicious activity.
            Events have random ports, zero payload bytes, and empty content.
            Some random host-level noise is also generated.

        Observable signals:
            - Network: High event rate (>50 events/min) from one IP
            - Network: >70% of events have zero bytes (low information)
            - Host: Random process executions from unknown users

        Expected IDS response:
            - noise_injection alert when event rate exceeds threshold
            - Possible port_scan_fast/slow alerts (many distinct ports)
            - System should not crash or lose events under load

        Args:
            attacker_ip: Source IP (default: 10.0.0.102)
            num_events: Number of noise events to generate
        """
        ip = attacker_ip or self._attacker_ips[2]
        logger.info("  [Step 3] Executing attack: Noise injection from %s (%d events)", ip, num_events)

        for i in range(num_events):
            # Network: random connection with zero payload
            port = self.rng.randint(1, 65535)
            self._inject_network_event(
                ip=ip, dst_port=port,
                protocol=self.rng.choice(["TCP", "UDP"]),
                bytes_received=0,
                data_preview="",
            )

            # Host: occasional random process noise (Section 5.3)
            if self.rng.random() < 0.2:
                user = f"user{self.rng.randint(1, 1000)}"
                self.host_sensor.record_process_exec(ip, user, "noise_proc")

            time.sleep(0.01)  # ~100 events/sec

        logger.info("  [Step 3] Noise injection complete: %d network + ~%d host events",
                     num_events, int(num_events * 0.2))

    # ─── Scenario 4: Replay Attack (Section 8) ──────────────────────────

    def scenario_replay_attack(self, attacker_ip: str = None, num_replays: int = 5):
        """
        Scenario 4: Replay attack.

        Attack description:
            The adversary replays previously captured benign traffic patterns
            with slight timing modifications (jitter). The replayed flows
            have identical content (same ports, same payload sizes, same
            data previews) but arrive at slightly different times.

        Observable signals:
            - Network: Near-identical flow signatures appearing multiple times
            - Network: Same (dst_port, protocol, bytes, content) repeated >=3 times
            - Timing variations between 10ms and 100ms (jitter)

        Expected IDS response:
            - replay_attack alert when >=3 identical flow signatures in 60s
            - Severity based on number of replayed patterns

        Args:
            attacker_ip: Source IP (default: 10.0.0.100)
            num_replays: Number of times to replay each captured pattern
        """
        ip = attacker_ip or self._attacker_ips[0]
        logger.info("  [Step 3] Executing attack: Replay attack from %s (%d replays)", ip, num_replays)

        # Define "captured" benign flow patterns to replay
        captured_flows = [
            {"dst_port": 80,   "data_preview": "GET /api/data HTTP/1.1",  "bytes_received": 256},
            {"dst_port": 443,  "data_preview": "POST /login HTTP/1.1",    "bytes_received": 512},
            {"dst_port": 8080, "data_preview": "GET /admin HTTP/1.1",     "bytes_received": 128},
        ]

        for replay_idx in range(num_replays):
            for flow in captured_flows:
                # Add slight timing jitter (as described in Section 8)
                jitter = self.rng.uniform(0.01, 0.1)
                time.sleep(jitter)

                self._inject_network_event(
                    ip=ip, dst_port=flow["dst_port"], protocol="TCP",
                    bytes_received=flow["bytes_received"],
                    data_preview=flow["data_preview"],
                )

        logger.info("  [Step 3] Replay attack complete: %d patterns x %d replays = %d flows",
                     len(captured_flows), num_replays, len(captured_flows) * num_replays)

    # ─── Scenario 5: Sensor Failure Simulation (Section 8) ───────────────

    def scenario_sensor_failure(self, disable_sensor: str = "network",
                                 attacker_ip: str = None,
                                 disabled_duration: float = 3.0):
        """
        Scenario 5: Sensor failure simulation.

        Attack description:
            The adversary temporarily disables one sensor (by overwhelming it
            or exploiting a vulnerability) and then performs an attack while
            only the remaining sensor is active.

        Observable signals:
            When network sensor is disabled:
            - Host: Failed login attempts are still logged
            - Network: No events (sensor is down)
            When host sensor is disabled:
            - Network: Connection attempts are still captured
            - Host: No events (sensor is down)

        Expected IDS response:
            - Alerts generated from the remaining active sensor only
            - Severity capped at High (single source during failure)
            - NO Critical alerts (requires 2 sources, but one is disabled)
            - System remains functional throughout the failure period
            - Sensor recovers after the failure duration

        Args:
            disable_sensor: Which sensor to disable ("network" or "host")
            attacker_ip: Source IP (default: 10.0.0.100)
            disabled_duration: How long the sensor is disabled (seconds)
        """
        ip = attacker_ip or self._attacker_ips[0]
        logger.info("  [Step 3] Executing attack: Sensor failure (%s disabled for %.1fs)",
                     disable_sensor, disabled_duration)

        # Phase 1: Disable the targeted sensor
        logger.info("    Phase 1: Disabling %s sensor", disable_sensor)
        if disable_sensor == "network":
            self.network_sensor.disable()
        else:
            self.host_sensor.disable()

        # Phase 2: Perform attack with one sensor down
        logger.info("    Phase 2: Attacking with only %s sensor active",
                     "host" if disable_sensor == "network" else "network")

        for i in range(8):
            if disable_sensor == "network":
                # Only host sensor sees these login attempts
                self.host_sensor.record_login_attempt(ip, "root", success=False)
            else:
                # Only network sensor sees these connection attempts
                self._inject_network_event(
                    ip=ip, dst_port=22, protocol="TCP",
                    bytes_received=self.rng.randint(50, 200),
                    data_preview="SSH-2.0-OpenSSH_8.9",
                )
            time.sleep(0.1)

        # Phase 3: Wait for the failure duration
        logger.info("    Phase 3: Sensor remains disabled for %.1fs", disabled_duration)
        time.sleep(disabled_duration)

        # Phase 4: Re-enable the sensor
        logger.info("    Phase 4: Re-enabling %s sensor", disable_sensor)
        if disable_sensor == "network":
            self.network_sensor.enable()
        else:
            self.host_sensor.enable()

        time.sleep(0.5)
        logger.info("  [Step 3] Sensor failure scenario complete")

    # ─── Combined Multi-Source Attack (demonstrates Critical alerting) ───

    def scenario_multi_source_attack(self, attacker_ip: str = None):
        """
        Combined multi-source attack scenario.

        This demonstrates multi-step attack progression visible to both
        sensors, enabling the IDS to correlate evidence from independent
        sources and raise Critical-severity alerts.

        Attack phases:
            Phase 1: Port scan (network sensor detects probing)
            Phase 2: Brute-force SSH login (both sensors see SSH + failed logins)
            Phase 3: Successful login + privilege escalation (host sensor)

        Expected IDS response:
            - port_scan_fast alert (Phase 1)
            - brute_force_login alert (Phase 2, multi-source)
            - login_after_scan alert (Phase 1+3 correlation, multi-source → Critical)
            - privilege_escalation alert (Phase 2+3 correlation, multi-source → Critical)

        Args:
            attacker_ip: Source IP (default: 10.0.0.100)
        """
        ip = attacker_ip or self._attacker_ips[0]
        logger.info("  [Step 3] Executing attack: Multi-source attack from %s", ip)

        # Phase 1: Port scan (network sensor)
        logger.info("    Phase 1: Reconnaissance — port scan")
        for port in range(22, 35):
            self._inject_network_event(
                ip=ip, dst_port=port, protocol="TCP",
                bytes_received=0,
                event_type=config.EVENT_PORT_ACCESS,
            )
            time.sleep(0.02)
        time.sleep(0.3)

        # Phase 2: Brute-force login (both sensors)
        logger.info("    Phase 2: Exploitation — brute-force SSH login")
        for i in range(8):
            self._inject_network_event(
                ip=ip, dst_port=22, protocol="TCP",
                bytes_received=150,
                data_preview="SSH-2.0-OpenSSH_8.9",
            )
            self.host_sensor.record_login_attempt(ip, "root", success=False)
            time.sleep(0.05)
        time.sleep(0.2)

        # Phase 3: Successful login + privilege escalation (host sensor)
        logger.info("    Phase 3: Post-exploitation — login + privilege escalation")
        self.host_sensor.record_login_attempt(ip, "root", success=True)
        time.sleep(0.1)
        self.host_sensor.record_process_exec(
            ip, "root", "sudo", "sudo bash", is_privileged=True
        )
        time.sleep(0.5)

        logger.info("  [Step 3] Multi-source attack complete")
