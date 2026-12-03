
from collections import defaultdict
from datetime import datetime, timedelta


# Adjustable demonstration thresholds
FAILED_LOGIN_THRESHOLD = 5
FAILED_LOGIN_WINDOW_MINUTES = 10

INVOCATION_SPIKE_THRESHOLD = 100
LAMBDA_ERROR_THRESHOLD = 5


R03_EVENTS = {
    "attachrolepolicy",
    "detachrolepolicy",
    "putrolepolicy",
    "deleterolepolicy",
    "createaccesskey",
    "putbucketpolicy",
    "deletebucketpolicy",
    "authorizesecuritygroupingress",
    "revokesecuritygroupingress"
}

R04_EVENTS = {
    "stoplogging",
    "deletetrail",
    "updatetrail",
    "puteventselectors",
    "deletedataeventstore",
    "disablerule",
    "removetargets"
}


def parse_time(value):
    try:
        return datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )
    except (ValueError, TypeError):
        return None


def detect_threats(events, lambda_metrics=None):
    """Apply explainable rules to CloudTrail and CloudWatch data."""

    alerts = []
    failed_events = defaultdict(list)

    # R-01: Repeated access failures
    for event in events:
        event_name = str(event.get("event_name", "")).lower()

        if (
            "failed" in event_name
            or "unauthorized" in event_name
            or "denied" in event_name
        ):
            username = event.get("username", "Unknown")
            event_time = parse_time(event.get("event_time"))

            if event_time:
                failed_events[username].append(event_time)

    for username, timestamps in failed_events.items():
        timestamps.sort()

        for start in timestamps:
            end = start + timedelta(
                minutes=FAILED_LOGIN_WINDOW_MINUTES
            )

            count = sum(start <= t <= end for t in timestamps)

            if count >= FAILED_LOGIN_THRESHOLD:
                alerts.append({
                    "rule_id": "R-01",
                    "rule_name": "Repeated access failures",
                    "username": username,
                    "severity": "HIGH",
                    "reason": (
                        f"{count} access failures occurred within "
                        f"{FAILED_LOGIN_WINDOW_MINUTES} minutes."
                    )
                })
                break

    # R-03 and R-04: CloudTrail security changes
    for event in events:
        event_name = str(
            event.get("event_name", "")
        ).lower()

        common = {
            "username": event.get("username", "Unknown"),
            "event": event.get("event_name", "Unknown"),
            "source": event.get("source", "Unknown")
        }

        if event_name in R03_EVENTS:
            alerts.append({
                "rule_id": "R-03",
                "rule_name": "Unexpected privilege or configuration change",
                **common,
                "severity": "HIGH",
                "reason": "A security-sensitive privilege or configuration change was detected."
            })

        elif event_name in R04_EVENTS:
            alerts.append({
                "rule_id": "R-04",
                "rule_name": "Monitoring control change",
                **common,
                "severity": "HIGH",
                "reason": "An action affecting logging or monitoring controls was detected."
            })

    # R-02 and R-05: CloudWatch Lambda metrics
    for metric in lambda_metrics or []:
        function_name = metric.get("function_name", "Unknown")
        metric_name = str(metric.get("metric_name", "")).lower()
        value = float(metric.get("value", 0))

        if (
            metric_name == "invocations"
            and value >= INVOCATION_SPIKE_THRESHOLD
        ):
            alerts.append({
                "rule_id": "R-02",
                "rule_name": "Unusual Lambda invocation spike",
                "function_name": function_name,
                "severity": "MEDIUM",
                "reason": (
                    f"{value:g} invocations detected in the metric period; "
                    f"threshold is {INVOCATION_SPIKE_THRESHOLD}."
                )
            })

        elif (
            metric_name == "errors"
            and value >= LAMBDA_ERROR_THRESHOLD
        ):
            alerts.append({
                "rule_id": "R-05",
                "rule_name": "Repeated Lambda errors",
                "function_name": function_name,
                "severity": "HIGH",
                "reason": (
                    f"{value:g} errors detected in the metric period; "
                    f"threshold is {LAMBDA_ERROR_THRESHOLD}."
                )
            })

    return alerts
