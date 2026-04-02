"""
Network Sensor Module for the Multi-Source IDS.

Captures and processes network-level information such as connection attempts,
ports accessed, and traffic patterns. Uses socket-based simulation on localhost
to generate flow-level metadata without requiring root privileges.
"""

import logging
import socket
import threading
import time
import json
from datetime import datetime, timezone
from queue import Queue
from typing import Optional

import config
import event_schema

logger = logging.getLogger("NetworkSensor")


class NetworkSensor:
    """
    Network sensor that listens for incoming connections on a local port
    and emits normalized events to the shared event queue.

    It also exposes a method to accept externally-generated flow records
    from the attack simulator.
    """

    def __init__(self, event_queue: Queue, enabled_event: Optional[threading.Event] = None):
        """
        Args:
            event_queue: Thread-safe queue to push normalized events
            enabled_event: Threading event to signal sensor enabled/disabled state
        """
        self.event_queue = event_queue
        self.enabled = enabled_event or threading.Event()
        self.enabled.set()  # Sensor is enabled by default
        self._running = False
        self._server_socket = None
        self._thread = None
        self._flow_records = []  # Store recent flows for replay detection
        self._lock = threading.Lock()

    def start(self):
        """Start the network sensor listener in a background thread."""
        self._running = True
        self._thread = threading.Thread(target=self._listen, daemon=True,
                                         name="NetworkSensor-Listener")
        self._thread.start()
        logger.info(
            "Network sensor started on %s:%d",
            config.IDS_HOST, config.NETWORK_SENSOR_PORT,
        )

    def stop(self):
        """Gracefully stop the network sensor."""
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
        """
        Main listener loop. Accepts TCP connections and generates
        flow-level events.
        """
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
        """
        Handle an incoming connection: read any data sent,
        extract flow metadata, and emit an event.
        """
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
        """
        Process a flow record sent by the attack simulator.
        Converts it to a normalized event.
        """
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
        """
        Directly inject a pre-formed event into the sensor queue.
        Used by the attack simulator for direct event injection.
        """
        if not self.enabled.is_set():
            logger.debug("Network sensor disabled; dropping injected event")
            return
        event_schema.validate_event(event)
        self.event_queue.put(event)

    def get_flow_records(self) -> list:
        """Return a copy of recent flow records (for replay detection)."""
        with self._lock:
            return list(self._flow_records)

    def disable(self):
        """Disable the sensor (simulate sensor failure)."""
        self.enabled.clear()
        logger.warning("Network sensor DISABLED (simulating failure)")

    def enable(self):
        """Re-enable the sensor."""
        self.enabled.set()
        logger.info("Network sensor re-enabled")
