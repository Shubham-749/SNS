

import logging
import socket
import threading
import json
from queue import Queue
from typing import Optional

import config
import event_schema

logger = logging.getLogger("NetworkSensor")


class NetworkSensor:
    def __init__(self, event_queue: Queue, enabled_event: Optional[threading.Event] = None):
        self.event_queue = event_queue
        self.enabled = enabled_event or threading.Event()
        self.enabled.set()  # Sensor is enabled by default
        self._running = False
        self._server_socket = None
        self._thread = None
        self._flow_records = []  # Store recent flows for replay detection
        self._lock = threading.Lock()

    def start(self):
        self._running = True
        self._thread = threading.Thread(target=self._listen, daemon=True,
                                         name="NetworkSensor-Listener")
        self._thread.start()
        logger.info("Network sensor started on %s:%d",config.IDS_HOST, config.NETWORK_SENSOR_PORT,)

    def stop(self):
        self._running = False
        if self._server_socket:
            try:
                self._server_socket.close()
            except OSError:
                pass
        if self._thread:
            self._thread.join(timeout=3)
        logger.info("Network sensor stopped")

    def _listen(self):
        try:
            self._server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._server_socket.settimeout(1.0)
            self._server_socket.bind((config.IDS_HOST, config.NETWORK_SENSOR_PORT))
            self._server_socket.listen(128)
        except OSError as e:
            logger.error("Failed to bind network sensor: %s", e)
            return

        while self._running:
            try:
                conn, addr = self._server_socket.accept()
            except socket.timeout:
                continue
            except OSError:
                if self._running:
                    logger.error("Socket error in network sensor")
                break

            if not self.enabled.is_set():
                # Sensor is disabled (simulating sensor failure)
                conn.close()
                continue

            threading.Thread(
                target=self._handle_connection,
                args=(conn, addr),
                daemon=True,
            ).start()

    def _handle_connection(self, conn: socket.socket, addr: tuple):
        src_ip, src_port = addr
        try:
            conn.settimeout(2.0)
            data = b""
            try:
                data = conn.recv(4096)
            except socket.timeout:
                pass

            # Try to parse as a simulator command
            if data:
                try:
                    payload = json.loads(data.decode("utf-8", errors="ignore"))
                    if payload.get("type") == "flow_record":
                        self._process_flow_record(payload, src_ip, src_port)
                        return
                except (json.JSONDecodeError, UnicodeDecodeError):
                    pass

            # Generic connection event
            event = event_schema.create_event(
                source=config.SOURCE_NETWORK,
                event_type=config.EVENT_CONNECTION,
                details={
                    "src_ip": str(src_ip),
                    "src_port": src_port,
                    "dst_ip": config.IDS_HOST,
                    "dst_port": config.NETWORK_SENSOR_PORT,
                    "protocol": "TCP",
                    "bytes_received": len(data),
                    "data_preview": data[:100].decode("utf-8", errors="replace") if data else "",
                },
                severity_hint=config.SEVERITY_INFO,
            )
            self.event_queue.put(event)
            logger.debug("Connection event from %s:%d", src_ip, src_port)

        except Exception as e:
            logger.error("Error handling connection from %s: %s", addr, e)
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _process_flow_record(self, payload: dict, src_ip: str, src_port: int):
        flow_type = payload.get("flow_type", config.EVENT_CONNECTION)
        details = payload.get("details", {})
        details.setdefault("src_ip", str(src_ip))
        details.setdefault("src_port", src_port)
        details.setdefault("dst_ip", config.IDS_HOST)
        details.setdefault("protocol", "TCP")

        severity = payload.get("severity_hint", config.SEVERITY_INFO)

        event = event_schema.create_event(
            source=config.SOURCE_NETWORK,
            event_type=flow_type,
            details=details,
            severity_hint=severity,
        )
        self.event_queue.put(event)

        # Store flow for replay detection
        with self._lock:
            self._flow_records.append({
                "timestamp": event["timestamp"],
                "details": details,
            })
            # Keep only last 1000 records
            if len(self._flow_records) > 1000:
                self._flow_records = self._flow_records[-1000:]

    def inject_event(self, event: dict):
        if not self.enabled.is_set():
            logger.debug("Network sensor disabled, dropping injected event")
            return
        event_schema.validate_event(event)
        self.event_queue.put(event)

    def get_flow_records(self) -> list:
        with self._lock:
            return list(self._flow_records)

    def disable(self):
        self.enabled.clear()
        logger.warning("Network sensor DISABLED (simulating failure)")

    def enable(self):
        self.enabled.set()
        logger.info("Network sensor re-enabled")
