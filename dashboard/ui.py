
import streamlit as st
import pandas as pd


def show_dashboard(events, alerts, correlated_events, lambda_metrics=None):

    events_df = pd.DataFrame(events)
    alerts_df = pd.DataFrame(alerts)
    correlated_df = pd.DataFrame(correlated_events)
    metrics_df = pd.DataFrame(lambda_metrics or [])

    st.title("🛡️ Serverless Security Monitoring")
    st.caption("AWS Cloud Security Monitoring Framework")

    # Security Overview
    st.subheader("Security Overview")

    col1, col2, col3 = st.columns(3)

    col1.metric("Total Events", len(events_df))

    col2.metric(
        "High Severity",
        sum(str(e.get("severity", "")).upper() == "HIGH" for e in events)
    )

    col3.metric("Total Alerts", len(alerts_df))

    st.divider()

    # Lambda Metrics
    st.subheader("AWS Lambda Metrics")

    if not metrics_df.empty:
        st.dataframe(metrics_df, use_container_width=True)

        if "metric_name" in metrics_df.columns:
            chart_data = metrics_df.pivot_table(
                index="period_start",
                columns="metric_name",
                values="value",
                aggfunc="sum"
            ).fillna(0)

            st.line_chart(chart_data)
    else:
        st.info("No Lambda metrics available.")

    st.divider()

    # Security Events
    st.subheader("Security Events")

    if not events_df.empty:
        st.dataframe(events_df, use_container_width=True)
    else:
        st.info("No events available.")

    # Threat Detection
    st.subheader("🚨 Threat Detection Alerts")

    if not alerts_df.empty:
        st.dataframe(alerts_df, use_container_width=True)
    else:
        st.success("No suspicious events detected.")

    # User Activity
    st.subheader("User Activity Correlation")

    if not correlated_df.empty:
        st.dataframe(correlated_df, use_container_width=True)
    else:
        st.info("No correlated activity available.")

    # Severity Distribution
    if not events_df.empty and "severity" in events_df.columns:
        st.subheader("Severity Distribution")
        st.bar_chart(events_df["severity"].value_counts())
