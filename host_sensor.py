"""
Host Sensor Module for the Multi-Source IDS.

Monitors system-level events such as login attempts, process creation,
and user activity. Generates synthetic host logs conforming to the
unified event schema.
"""

import logging
import threading
import time
from datetime import datetime, timezone
from queue import Queue
from typing import Optional

import config
import event_schema

logger = logging.getLogger("HostSensor")


class HostSensor:
    """
    Host sensor that monitors synthetic system-level events.
    Events can be injected directly (by the attack simulator)
    or generated from a simulated log stream.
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
        self._thread = None
        self._log_buffer = []
        self._lock = threading.Lock()

    def start(self):
        """Start the host sensor in a background thread."""
        self._running = True
        self._thread = threading.Thread(
            target=self._monitor_loop, daemon=True, name="HostSensor-Monitor"
        )
        self._thread.start()
        logger.info("Host sensor started")

    def stop(self):
        """Gracefully stop the host sensor."""
        self._running = False
        if self._thread:
            self._thread.join(timeout=3)
        logger.info("Host sensor stopped")

    def _monitor_loop(self):
        """
        Main monitoring loop. Processes events from the log buffer.
        In a real system, this would read from syslog or audit logs.
        """
        while self._running:
            if not self.enabled.is_set():
                time.sleep(0.1)
                continue

            # Process buffered log entries
            with self._lock:
                events_to_process = list(self._log_buffer)
                self._log_buffer.clear()

            for event in events_to_process:
                self.event_queue.put(event)
                logger.debug(
                    "Host event emitted: %s from %s",
                    event["event_type"],
                    event_schema.get_event_ip(event),
                )

            time.sleep(0.05)  # Small delay to avoid busy-waiting

    def inject_event(self, event: dict):
        """
        Directly inject a pre-formed event into the sensor.
        Used by the attack simulator.
        """
        if not self.enabled.is_set():
            logger.debug("Host sensor disabled; dropping injected event")
            return
        event_schema.validate_event(event)
        with self._lock:
            self._log_buffer.append(event)

    def record_login_attempt(
        self,
        src_ip: str,
        username: str,
        success: bool,
        method: str = "ssh",
    ):
        """
        Record a login attempt event.

        Args:
            src_ip: Source IP of the login attempt
            username: Username attempted
            success: Whether login succeeded
            method: Authentication method (ssh, console, etc.)
        """
        if not self.enabled.is_set():
            return

        event_type = config.EVENT_LOGIN_SUCCESS if success else config.EVENT_LOGIN_ATTEMPT
        severity = config.SEVERITY_INFO if success else config.SEVERITY_LOW

        event = event_schema.create_event(
            source=config.SOURCE_HOST,
            event_type=event_type,
            details={
                "src_ip": src_ip,
                "username": username,
                "success": success,
                "method": method,
            },
            severity_hint=severity,
        )
        with self._lock:
            self._log_buffer.append(event)

    def record_process_exec(
        self,
        src_ip: str,
        username: str,
        process_name: str,
        command_line: str = "",
        is_privileged: bool = False,
    ):
        """
        Record a process execution event.

        Args:
            src_ip: IP associated with the session
            username: User who executed the process
            process_name: Name of the process
            command_line: Full command line
            is_privileged: Whether the process requires elevated privileges
        """
        if not self.enabled.is_set():
            return

        event_type = config.EVENT_PRIVILEGE_ESCALATION if is_privileged else config.EVENT_PROCESS_EXEC
        severity = config.SEVERITY_MEDIUM if is_privileged else config.SEVERITY_INFO

        event = event_schema.create_event(
            source=config.SOURCE_HOST,
            event_type=event_type,
            details={
                "src_ip": src_ip,
                "username": username,
                "process_name": process_name,
                "command_line": command_line,
                "is_privileged": is_privileged,
            },
            severity_hint=severity,
        )
        with self._lock:
            self._log_buffer.append(event)

    def record_file_access(
        self,
        src_ip: str,
        username: str,
        file_path: str,
        access_type: str = "read",
    ):
        """Record a file access event."""
        if not self.enabled.is_set():
            return

        event = event_schema.create_event(
            source=config.SOURCE_HOST,
            event_type=config.EVENT_FILE_ACCESS,
            details={
                "src_ip": src_ip,
                "username": username,
                "file_path": file_path,
                "access_type": access_type,
            },
            severity_hint=config.SEVERITY_INFO,
        )
        with self._lock:
            self._log_buffer.append(event)

    def disable(self):
        """Disable the sensor (simulate sensor failure)."""
        self.enabled.clear()
        logger.warning("Host sensor DISABLED (simulating failure)")

    def enable(self):
        """Re-enable the sensor."""
        self.enabled.set()
        logger.info("Host sensor re-enabled")
