
import boto3
from datetime import datetime, timedelta, timezone


def get_lambda_metrics(region="ap-southeast-2"):
    """Collect Lambda invocation and error metrics in 5-minute periods."""

    lambda_client = boto3.client("lambda", region_name=region)
    cloudwatch = boto3.client("cloudwatch", region_name=region)

    start_time = datetime.now(timezone.utc) - timedelta(minutes=15)
    end_time = datetime.now(timezone.utc)

    metrics = []

    paginator = lambda_client.get_paginator("list_functions")

    for page in paginator.paginate():
        for function in page.get("Functions", []):
            function_name = function["FunctionName"]

            for metric_name in ["Invocations", "Errors"]:
                response = cloudwatch.get_metric_statistics(
                    Namespace="AWS/Lambda",
                    MetricName=metric_name,
                    Dimensions=[
                        {
                            "Name": "FunctionName",
                            "Value": function_name
                        }
                    ],
                    StartTime=start_time,
                    EndTime=end_time,
                    Period=300,
                    Statistics=["Sum"]
                )

                for point in response.get("Datapoints", []):
                    metrics.append({
                        "function_name": function_name,
                        "metric_name": metric_name,
                        "value": point["Sum"],
                        "period_start": point["Timestamp"].isoformat()
                    })

    return metrics
