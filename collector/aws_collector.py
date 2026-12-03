
import boto3
import json
from datetime import datetime, timedelta, timezone


def get_aws_events(region="ap-southeast-2", hours=24):
    """
    Fetch recent AWS CloudTrail management events.
    Preserve original event details for security analysis.
    """

    client = boto3.client("cloudtrail", region_name=region)

    start_time = datetime.now(timezone.utc) - timedelta(hours=hours)

    events = []

    paginator = client.get_paginator("lookup_events")

    for page in paginator.paginate(
        StartTime=start_time,
        MaxResults=50
    ):
        for item in page.get("Events", []):

            raw_event = {}

            try:
                raw_event = json.loads(item.get("CloudTrailEvent", "{}"))
            except (json.JSONDecodeError, TypeError):
                pass

            events.append({
                "Event ID": item.get("EventId", "Unknown"),
                "Event Name": item.get("EventName", "Unknown"),
                "Username": item.get("Username", "Unknown"),
                "Event Time": str(item.get("EventTime", "")),
                "Source": item.get("EventSource", "Unknown"),
                "Raw Event": raw_event
            })

    return events
