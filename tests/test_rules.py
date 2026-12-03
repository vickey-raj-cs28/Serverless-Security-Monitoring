
from detection.rules import detect_threats


def test_r01_repeated_access_failures():
    events = [
        {
            "event_name": "ConsoleLoginFailed",
            "username": "admin",
            "event_time": f"2026-12-01 10:{minute}:00",
            "source": "signin.amazonaws.com"
        }
        for minute in range(30, 35)
    ]

    alerts = detect_threats(events, [])

    assert any(alert["rule_id"] == "R-01" for alert in alerts)


def test_r02_invocation_spike():
    metrics = [
        {
            "function_name": "TestFunction",
            "metric_name": "Invocations",
            "value": 150
        }
    ]

    alerts = detect_threats([], metrics)

    assert any(alert["rule_id"] == "R-02" for alert in alerts)


def test_r03_privilege_change():
    events = [
        {
            "event_name": "AttachRolePolicy",
            "username": "admin",
            "source": "iam.amazonaws.com"
        }
    ]

    alerts = detect_threats(events, [])

    assert any(alert["rule_id"] == "R-03" for alert in alerts)


def test_r04_monitoring_change():
    events = [
        {
            "event_name": "PutEventSelectors",
            "username": "admin",
            "source": "cloudtrail.amazonaws.com"
        }
    ]

    alerts = detect_threats(events, [])

    assert any(alert["rule_id"] == "R-04" for alert in alerts)


def test_r05_lambda_errors():
    metrics = [
        {
            "function_name": "TestFunction",
            "metric_name": "Errors",
            "value": 8
        }
    ]

    alerts = detect_threats([], metrics)

    assert any(alert["rule_id"] == "R-05" for alert in alerts)
