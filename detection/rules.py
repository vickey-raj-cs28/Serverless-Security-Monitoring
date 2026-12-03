def detect_threats(events):
    """Detect suspicious privilege and configuration changes (R-03)."""

    alerts = []

    suspicious_events = {
        "AttachRolePolicy",
        "DetachRolePolicy",
        "PutRolePolicy",
        "DeleteRolePolicy",
        "CreateAccessKey",
        "PutBucketPolicy",
        "DeleteBucketPolicy",
        "AuthorizeSecurityGroupIngress",
        "RevokeSecurityGroupIngress"
    }

    for event in events:
        event_name = event.get("event_name", "Unknown")

        if event_name in suspicious_events:
            alerts.append({
                "rule_id": "R-03",
                "rule_name": "Unexpected privilege or configuration change",
                "username": event.get("username", "Unknown"),
                "event": event_name,
                "source": event.get("source", "Unknown"),
                "severity": "HIGH",
                "reason": (
                    "A security-sensitive privilege or "
                    "configuration change was detected."
                )
            })

    return alerts