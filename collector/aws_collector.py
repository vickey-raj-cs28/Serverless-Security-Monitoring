import boto3
from datetime import datetime, timedelta, timezone


def get_aws_events(region="ap-southeast-2", hours=24):
    """
    Fetch recent AWS CloudTrail management events.
    Requires valid AWS credentials and cloudtrail:LookupEvents permission.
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
            events.append({
                "Event ID": item.get("EventId", "Unknown"),
                "Event Name": item.get("EventName", "Unknown"),
                "Username": item.get("Username", "Unknown"),
                "Event Time": str(item.get("EventTime", "")),
                "Source": item.get("EventSource", "Unknown")
            })

    return events