
from collections import defaultdict


def correlate_events(events):
    """Group security events by username."""

    user_events = defaultdict(list)

    for event in events:
        username = event.get("username", "Unknown")
        user_events[username].append(event)

    correlated = []

    for username, user_event_list in user_events.items():
        correlated.append({
            "username": username,
            "total_events": len(user_event_list),
            "events": user_event_list
        })

    return correlated
