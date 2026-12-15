"""PAGE 1 - Executive Overview."""

from __future__ import annotations

import streamlit as st

from src.analysis import alerts_to_dataframe, compute_kpis

from . import charts
from .state import current, get_store
from .theme import disclaimer, kpi_card, page_header


def render() -> None:
    parse, result = current()
    k = compute_kpis(result)
    page_header("Executive Overview", f"Source: {st.session_state['source_name']}",
                chip=f"{parse.summary()['total_lines']} lines analysed offline")

    cols = st.columns(6)
    with cols[0]:
        kpi_card("Auth events", k["total_events"], "parsed authentication events")
    with cols[1]:
        kpi_card("Successful logins", k["successful_logins"], "accepted authentications", "ok")
    with cols[2]:
        kpi_card("Failed logins", k["failed_logins"], "distinct failed attempts", "warn")
    with cols[3]:
        kpi_card("Suspicious IPs", k["suspicious_ips"], "IPs in at least one alert", "warn")
    with cols[4]:
        kpi_card("Detected alerts", k["alerts"], f"{k['high_alerts']} high", "accent")
    with cols[5]:
        kpi_card("Critical alerts", k["critical_alerts"], "score >= "
                 f"{result.config.weights.critical_from}", "danger")

    st.write("")
    disclaimer("All figures are calculated from the loaded log. Alerts are indicators for investigation, "
               "not proof that an account was compromised.")

    c1, c2 = st.columns([2, 1])
    with c1:
        charts.show(st, charts.activity_over_time(result.events), "ov_activity")
    with c2:
        charts.show(st, charts.success_vs_failure(result.events), "ov_pie")

    c3, c4, c5 = st.columns(3)
    with c3:
        charts.show(st, charts.top_suspicious_ips(result.events, result.alerts), "ov_ips")
    with c4:
        charts.show(st, charts.most_targeted_usernames(result.events), "ov_users")
    with c5:
        charts.show(st, charts.detection_types(result.alerts), "ov_types")

    st.subheader("Recent alerts")
    df = alerts_to_dataframe(result.alerts, get_store().get_reviews())
    if df.empty:
        st.info("No alerts were generated for this log with the current configuration.")
        return
    df = df.sort_values("detected_at", ascending=False).head(10)
    st.dataframe(
        df[["alert_id", "detected_at", "alert_type", "severity", "risk_score", "source_ips", "usernames",
            "related_events", "review_status"]],
        hide_index=True,
        column_config={
            "risk_score": st.column_config.ProgressColumn("Risk score", min_value=0, max_value=100, format="%d"),
            "detected_at": st.column_config.DatetimeColumn("Detected", format="YYYY-MM-DD HH:mm:ss"),
        })
