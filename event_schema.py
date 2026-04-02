"""
Unified JSON-based event schema for the Multi-Source IDS.
All modules must use this schema for inter-component communication.
"""

import uuid
import json
from datetime import datetime, timezone
from typing import Optional

import config


# ─── Event Schema ────────────────────────────────────────────────────────────

REQUIRED_FIELDS = {"event_id", "timestamp", "source", "event_type", "details"}
VALID_SOURCES = {config.SOURCE_NETWORK, config.SOURCE_HOST}
VALID_EVENT_TYPES = {
    config.EVENT_CONNECTION,
    config.EVENT_LOGIN_ATTEMPT,
    config.EVENT_LOGIN_SUCCESS,
    config.EVENT_PROCESS_EXEC,
    config.EVENT_PORT_ACCESS,
    config.EVENT_DNS_QUERY,
    config.EVENT_FILE_ACCESS,
    config.EVENT_PRIVILEGE_ESCALATION,
}
VALID_SEVERITIES = {
    config.SEVERITY_INFO,
    config.SEVERITY_LOW,
    config.SEVERITY_MEDIUM,
    config.SEVERITY_HIGH,
    config.SEVERITY_CRITICAL,
}


def create_event(
    source: str,
    event_type: str,
    details: dict,
    severity_hint: str = config.SEVERITY_INFO,
    timestamp: Optional[str] = None,
    event_id: Optional[str] = None,
) -> dict:
    """
    Create a new event conforming to the unified schema.

    Args:
        source: "network" or "host"
        event_type: Type of event (e.g., "connection", "login_attempt")
        details: Dictionary of event-specific details
        severity_hint: Initial severity hint from the sensor
        timestamp: ISO-8601 timestamp (auto-generated if None)
        event_id: UUID string (auto-generated if None)

    Returns:
        A validated event dictionary
    """
    event = {
        "event_id": event_id or str(uuid.uuid4()),
        "timestamp": timestamp or datetime.now(timezone.utc).isoformat(),
        "source": source,
        "event_type": event_type,
        "severity_hint": severity_hint,
        "details": details,
    }
    validate_event(event)
    return event


def validate_event(event: dict) -> bool:
    """
    Validate an event against the unified schema.
    Raises ValueError if the event is malformed.

    Args:
        event: The event dictionary to validate

    Returns:
        True if valid

    Raises:
        ValueError: If the event fails validation
    """
    # Check required fields
    missing = REQUIRED_FIELDS - set(event.keys())
    if missing:
        raise ValueError(f"Event missing required fields: {missing}")

    # Validate source
    if event["source"] not in VALID_SOURCES:
        raise ValueError(
            f"Invalid source '{event['source']}'. Must be one of {VALID_SOURCES}"
        )

    # Validate event type
    if event["event_type"] not in VALID_EVENT_TYPES:
        raise ValueError(
            f"Invalid event_type '{event['event_type']}'. "
            f"Must be one of {VALID_EVENT_TYPES}"
        )

    # Validate severity hint if present
    if "severity_hint" in event and event["severity_hint"] not in VALID_SEVERITIES:
        raise ValueError(
            f"Invalid severity_hint '{event['severity_hint']}'. "
            f"Must be one of {VALID_SEVERITIES}"
        )

    # Validate details is a dict
    if not isinstance(event["details"], dict):
        raise ValueError("Event 'details' must be a dictionary")

    # Validate timestamp format
    try:
        datetime.fromisoformat(event["timestamp"])
    except (ValueError, TypeError):
        raise ValueError(
            f"Invalid timestamp format: '{event['timestamp']}'. Must be ISO-8601"
        )

    return True


def parse_timestamp(ts_string: str) -> datetime:
    """Parse an ISO-8601 timestamp string into a datetime object."""
    return datetime.fromisoformat(ts_string)


def event_to_json(event: dict) -> str:
    """Serialize an event to a JSON string."""
    return json.dumps(event, indent=2, default=str)


def event_from_json(json_string: str) -> dict:
    """Deserialize a JSON string into an event dictionary."""
    event = json.loads(json_string)
    validate_event(event)
    return event


def get_event_ip(event: dict) -> str:
    """Extract the primary IP address associated with an event."""
    details = event.get("details", {})
    return details.get("src_ip", details.get("ip", "unknown"))


def get_event_timestamp(event: dict) -> datetime:
    """Extract and parse the timestamp from an event."""
    return parse_timestamp(event["timestamp"])


# ─── Alert Schema ────────────────────────────────────────────────────────────

def create_alert(
    severity: str,
    rule_name: str,
    description: str,
    source_ip: str,
    supporting_events: list,
    source_count: int,
    score: float,
    alert_id: Optional[str] = None,
    timestamp: Optional[str] = None,
) -> dict:
    """
    Create an alert conforming to the alert schema.

    Args:
        severity: Alert severity level
        rule_name: Name of the detection rule that triggered
        description: Human-readable description
        source_ip: The IP address under investigation
        supporting_events: List of event_ids that support this alert
        source_count: Number of independent sources contributing evidence
        score: Computed evidence score
        alert_id: UUID (auto-generated if None)
        timestamp: ISO-8601 timestamp (auto-generated if None)

    Returns:
        An alert dictionary
    """
    # Enforce: single-source → max severity = High
    if source_count < 2 and severity == config.SEVERITY_CRITICAL:
        severity = config.SEVERITY_HIGH

    alert = {
        "alert_id": alert_id or str(uuid.uuid4()),
        "timestamp": timestamp or datetime.now(timezone.utc).isoformat(),
        "severity": severity,
        "rule_name": rule_name,
        "description": description,
        "source_ip": source_ip,
        "supporting_events": supporting_events,
        "source_count": source_count,
        "score": round(score, 2),
    }
    return alert


def alert_to_json(alert: dict) -> str:
    """Serialize an alert to a JSON string."""
    return json.dumps(alert, indent=2, default=str)
