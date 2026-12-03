
import json
import streamlit as st
from pathlib import Path

from collector.aws_collector import get_aws_events
from collector.cloudwatch_collector import get_lambda_metrics
from processor.normalizer import normalize_events
from processor.correlator import correlate_events
from detection.rules import detect_threats
from dashboard.ui import show_dashboard


st.set_page_config(
    page_title="Serverless Security Monitor",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Serverless Security Monitoring Framework")
st.caption("AWS CloudTrail | CloudWatch | EventBridge | Lambda | SNS")

st.sidebar.header("Data Source")

source = st.sidebar.radio(
    "Choose monitoring mode",
    ["Sample Data", "Live AWS CloudTrail"]
)

raw_events = []
lambda_metrics = []

if source == "Sample Data":

    data_file = Path(__file__).parent / "data" / "sample_events.json"

    try:
        with open(data_file, "r", encoding="utf-8") as file:
            raw_events = json.load(file)

    except FileNotFoundError:
        st.error("sample_events.json was not found.")
        st.stop()

    except json.JSONDecodeError:
        st.error("Invalid JSON in sample_events.json.")
        st.stop()

else:

    st.sidebar.info("AWS Region: ap-southeast-2")

    hours = st.sidebar.selectbox(
        "Look-back period",
        [1, 6, 12, 24, 48],
        index=3
    )

    if st.sidebar.button("Fetch AWS Events"):

        try:
            with st.spinner("Fetching AWS CloudTrail events..."):
                raw_events = get_aws_events(
                    region="ap-southeast-2",
                    hours=hours
                )

            st.session_state["aws_events"] = raw_events

        except Exception as error:
            st.error(f"AWS connection failed: {error}")

        try:
            with st.spinner("Fetching Lambda metrics..."):
                lambda_metrics = get_lambda_metrics(
                    region="ap-southeast-2"
                )

            st.session_state["lambda_metrics"] = lambda_metrics

        except Exception as error:
            st.warning(f"Could not fetch Lambda metrics: {error}")

    raw_events = st.session_state.get("aws_events", [])
    lambda_metrics = st.session_state.get("lambda_metrics", [])

    if not raw_events:
        st.info("Click Fetch AWS Events to retrieve records.")


if raw_events:

    normalized_events = normalize_events(raw_events)

    # Export E-02 evidence for live AWS events
    if source == "Live AWS CloudTrail":

        evidence_dir = Path(__file__).parent / "data" / "evidence"
        evidence_dir.mkdir(parents=True, exist_ok=True)

        with open(
            evidence_dir / "raw_cloudtrail_events.json",
            "w",
            encoding="utf-8"
        ) as file:
            json.dump(raw_events[:10], file, indent=4, default=str)

        with open(
            evidence_dir / "normalized_events.json",
            "w",
            encoding="utf-8"
        ) as file:
            json.dump(normalized_events[:10], file, indent=4, default=str)

    # Run detection rules
    alerts = detect_threats(
        normalized_events,
        lambda_metrics
    )

    correlated_events = correlate_events(normalized_events)

    # Display dashboard
    show_dashboard(
    normalized_events,
    alerts,
    correlated_events,
    lambda_metrics
    )

    st.sidebar.success(f"{len(raw_events)} events loaded")

else:
    st.info("No events available yet.")
