import logging
import random
import socket
import json
import time
import config
import event_schema

logger = logging.getLogger("AttackSimulator")


class AttackSimulator:

    def __init__(self, network_sensor, host_sensor, seed: int = 42):
        self.network_sensor = network_sensor
        self.host_sensor = host_sensor
        self.rng = random.Random(seed)
        self._attacker_ips = ["10.0.0.100", "10.0.0.101", "10.0.0.102"]
        self._benign_ips = ["192.168.1.10", "192.168.1.20", "192.168.1.30"]
        self._usernames = ["admin", "root", "user1", "deploy", "backup"]
        self._benign_users = ["alice", "bob", "charlie"]

    # Socket-based Network Traffic

    def _send_socket_flow(self, dst_port: int, payload: dict):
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

    # Step 2: Benign Baseline Traffic
    def generate_benign_baseline(self, duration: float = 3.0, rate: float = 5.0):
        logger.info("  [Step 2] Generating benign baseline traffic (%.1fs, %.1f events/s)...",duration, rate)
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
                # Normal login — host log
                user = self.rng.choice(self._benign_users)
                success = self.rng.random() > 0.05  # 95% success rate
                self.host_sensor.record_login_attempt(ip, user, success)

            elif action == "process":
                # Normal process execution — host log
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

    # ATTACK SCENARIOS
    
    # Scenario 1: Brute-Force Login Attempts

    def scenario_brute_force(self, attacker_ip: str = None, attempts: int = 15):
        ip = attacker_ip or self._attacker_ips[0]
        logger.info("  [Step 3] Executing attack: Brute-force login from %s (%d attempts)", ip, attempts)

        for i in range(attempts):
            # Network sensor: SSH connection to port 22
            self._inject_network_event(
                ip=ip, dst_port=22, protocol="TCP",
                bytes_received=self.rng.randint(50, 200),
                data_preview="SSH-2.0-OpenSSH_8.9",
            )

            # Host sensor: failed login attempt (synthetic log)
            username = self.rng.choice(self._usernames)
            self.host_sensor.record_login_attempt(ip, username, success=False)
            time.sleep(0.05)  # ~20 attempts/sec

        # Final successful login (compromise)
        self.host_sensor.record_login_attempt(ip, "root", success=True)
        time.sleep(0.1)

        logger.info("  [Step 3] Brute-force attack complete: %d failed + 1 success", attempts)

    # Scenario 2: Port Scanning

    def scenario_port_scan(self, attacker_ip: str = None, scan_type: str = "fast", num_ports: int = 20):
        ip = attacker_ip or self._attacker_ips[1]
        logger.info("  [Step 3] Executing attack: %s port scan from %s (%d ports)", scan_type, ip, num_ports)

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

    # Scenario 3: Noise Injection

    def scenario_noise_injection(self, attacker_ip: str = None, num_events: int = 100):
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

            # Host: occasional random process noise
            if self.rng.random() < 0.2:
                user = f"user{self.rng.randint(1, 1000)}"
                self.host_sensor.record_process_exec(ip, user, "noise_proc")

            time.sleep(0.01)  # ~100 events/sec

        logger.info("  [Step 3] Noise injection complete: %d network + ~%d host events",
                     num_events, int(num_events * 0.2))

    # Scenario 4: Replay Attack

    def scenario_replay_attack(self, attacker_ip: str = None, num_replays: int = 5):
        ip = attacker_ip or self._attacker_ips[0]
        logger.info("  [Step 3] Executing attack: Replay attack from %s (%d replays)", ip, num_replays)

        # Define captured benign flow patterns to replay
        captured_flows = [
            {"dst_port": 80,   "data_preview": "GET /api/data HTTP/1.1",  "bytes_received": 256},
            {"dst_port": 443,  "data_preview": "POST /login HTTP/1.1",    "bytes_received": 512},
            {"dst_port": 8080, "data_preview": "GET /admin HTTP/1.1",     "bytes_received": 128},
        ]

        for replay_idx in range(num_replays):
            for flow in captured_flows:
                # Add slight timing jitter
                jitter = self.rng.uniform(0.01, 0.1)
                time.sleep(jitter)

                self._inject_network_event(
                    ip=ip, dst_port=flow["dst_port"], protocol="TCP",
                    bytes_received=flow["bytes_received"],
                    data_preview=flow["data_preview"],
                )

        logger.info("  [Step 3] Replay attack complete: %d patterns x %d replays = %d flows",
                     len(captured_flows), num_replays, len(captured_flows) * num_replays)

    # Scenario 5: Sensor Failure Simulation

    def scenario_sensor_failure(self, disable_sensor: str = "network", attacker_ip: str = None, disabled_duration: float = 3.0):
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
        logger.info("    Phase 2: Attacking with only %s sensor active", "host" if disable_sensor == "network" else "network")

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

    # Combined Multi-Source Attack (demonstrates Critical alerting)

    def scenario_multi_source_attack(self, attacker_ip: str = None):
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
                bytes_received=self.rng.randint(50, 200),  # randomise to avoid false replay alert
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
