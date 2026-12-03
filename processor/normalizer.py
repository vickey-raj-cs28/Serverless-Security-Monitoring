from datetime import datetime, timezone
from detection.severity import classify_severity


def normalize_event(event):
    """Convert AWS or sample events into a common schema."""

    detail = event.get("detail", {})
    if not isinstance(detail, dict):
        detail = {}

    identity = detail.get("userIdentity", {})
    if not isinstance(identity, dict):
        identity = {}

    session = identity.get("sessionContext", {})
    if not isinstance(session, dict):
        session = {}

    session_issuer = session.get("sessionIssuer", {})
    if not isinstance(session_issuer, dict):
        session_issuer = {}

    username = (
        event.get("Username")
        or detail.get("userName")
        or identity.get("userName")
        or session_issuer.get("userName")
        or "Unknown"
    )

    normalized = {
        "event_id": (
            event.get("Event ID")
            or detail.get("eventID")
            or event.get("id")
            or "Unknown"
        ),
        "event_name": (
            event.get("Event Name")
            or detail.get("eventName")
            or "Unknown"
        ),
        "username": username,
        "source": (
            event.get("Source")
            or detail.get("eventSource")
            or event.get("source")
            or "Unknown"
        ),
        "event_time": (
            event.get("Event Time")
            or detail.get("eventTime")
            or event.get("time")
            or datetime.now(timezone.utc).isoformat()
        )
    }

    normalized["severity"] = classify_severity(normalized)

    return normalized


def normalize_events(events):
    """Normalize multiple security events."""
    return [normalize_event(event) for event in events]