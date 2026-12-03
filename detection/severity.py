
def classify_severity(event):
    """Classify security event severity."""

    event_name = str(event.get("event_name", "")).lower()

    high_risk_events = {
        "attachrolepolicy",
        "detachrolepolicy",
        "putrolepolicy",
        "deleterolepolicy",
        "createaccesskey",
        "putbucketpolicy",
        "deletebucketpolicy",
        "authorizesecuritygroupingress",
        "revokesecuritygroupingress",
        "stoplogging",
        "deletetrail"
    }

    if event_name in high_risk_events:
        return "HIGH"

    if any(word in event_name for word in [
        "failed", "unauthorized", "denied"
    ]):
        return "HIGH"

    if any(word in event_name for word in [
        "delete", "policy", "updatetrail"
    ]):
        return "MEDIUM"

    return "LOW"


def get_severity_color(severity):
    colors = {
        "HIGH": "red",
        "MEDIUM": "orange",
        "LOW": "green"
    }

    return colors.get(str(severity).upper(), "gray")
