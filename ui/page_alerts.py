"""PAGE 3 - Security Alerts: list, investigate evidence, analyst review."""

from __future__ import annotations

import html

import pandas as pd
import streamlit as st

from src.analysis import alerts_to_dataframe, evidence_dataframe
from src.utils import REVIEW_STATUSES, RULE_NAMES, display_user, fmt_ts

from . import charts
from .state import current, get_store
from .theme import disclaimer, page_header, severity_badge


def render() -> None:
    page_header("Security Alerts", "Detections with explainable risk scores and original evidence")
    _, result = current()
    store = get_store()
    reviews = store.get_reviews()
    df = alerts_to_dataframe(result.alerts, reviews)
    if df.empty:
        st.info("No alerts for the loaded log with the current configuration. Try the Detection Lab.")
        return

    f1, f2, f3 = st.columns(3)
    with f1:
        sev = st.multiselect("Severity", ["Critical", "High", "Medium", "Low"])
    with f2:
        types = st.multiselect("Alert type", sorted(df["alert_type"].unique()))
    with f3:
        status = st.multiselect("Review status", REVIEW_STATUSES)
    view = df
    if sev:
        view = view[view["severity"].isin(sev)]
    if types:
        view = view[view["alert_type"].isin(types)]
    if status:
        view = view[view["review_status"].isin(status)]

    st.dataframe(
        view[["alert_id", "alert_type", "severity", "risk_score", "source_ips", "usernames", "detected_at",
              "related_events", "failed_attempts", "successful_logins_after", "review_status"]],
        hide_index=True,
        column_config={
            "risk_score": st.column_config.ProgressColumn("Risk score", min_value=0, max_value=100, format="%d"),
            "detected_at": st.column_config.DatetimeColumn("Detected", format="YYYY-MM-DD HH:mm:ss"),
        })
    if view.empty:
        return

    st.markdown("---")
    ids = view["alert_id"].tolist()
    default = st.session_state.get("open_alert") or st.query_params.get("alert")
    alert_id = st.selectbox(
        "Open alert for investigation", ids, index=ids.index(default) if default in ids else 0,
        format_func=lambda i: f"{i} - {df.loc[df.alert_id == i, 'alert_type'].iloc[0]} "
                              f"({df.loc[df.alert_id == i, 'severity'].iloc[0]})")
    st.session_state["open_alert"] = alert_id
    alert = result.alert_by_id(alert_id)
    _detail(alert, store)


def _detail(alert, store) -> None:
    st.markdown(
        f"<div class='panel'><h4>{html.escape(alert.alert_id)} &middot; {html.escape(alert.alert_type)} "
        f"&nbsp;{severity_badge(alert.severity, alert.risk_score)}</h4>"
        f"<div class='muted'>Rule {alert.rule_id} &middot; {html.escape(alert.mitre)}</div></div>",
        unsafe_allow_html=True)

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Source IP(s)", len(alert.source_ips))
    c2.metric("Username(s)", len(alert.usernames))
    c3.metric("Related events", alert.event_count)
    c4.metric("Successful logins after", alert.success_count)

    left, right = st.columns([3, 2])
    with left:
        st.markdown("**Why this alert was raised**")
        st.write(alert.explanation)
        st.markdown(f"- **Source IP(s):** {', '.join(alert.source_ips)}\n"
                    f"- **Username(s):** {', '.join(display_user(u) for u in alert.usernames)}\n"
                    f"- **Activity:** {fmt_ts(alert.first_seen)} → {fmt_ts(alert.last_seen)}\n"
                    f"- **Detection timestamp (threshold reached):** {fmt_ts(alert.detected_at)}\n"
                    f"- **Rules fired for the same source:** "
                    f"{', '.join(f'{r} ({RULE_NAMES[r]})' for r in alert.related_rules)}")
        if alert.metrics:
            st.json(alert.metrics, expanded=False)
    with right:
        charts.show(st, charts.risk_breakdown(alert), f"risk_{alert.alert_id}")

    st.markdown("**Risk score explanation**")
    st.dataframe(pd.DataFrame([{"factor": f.name, "points": round(f.points, 2), "max_points": f.max_points,
                                "detail": f.detail} for f in alert.risk_factors]), hide_index=True)
    disclaimer(f"Risk Score {alert.risk_score}/100 is a deterministic indicator calculated from the factors above. "
               "It is not a probability that the account was compromised.")

    st.markdown("**Supporting evidence (original log lines)**")
    ev = evidence_dataframe(alert)
    st.dataframe(ev, hide_index=True, column_config={
        "timestamp": st.column_config.DatetimeColumn("timestamp", format="YYYY-MM-DD HH:mm:ss"),
        "original_log_line": st.column_config.TextColumn("original log line", width="large")})
    with st.expander("Raw evidence block"):
        st.code("\n".join(f"{r.line:>5}: {r.original_log_line}" for r in ev.itertuples()), language="log")
    charts.show(st, charts.timeline(alert.evidence + [e for e in alert.related_successes if e not in alert.evidence],
                                    "Evidence timeline"), f"tl_{alert.alert_id}")

    st.markdown("#### Analyst review")
    current_review = store.get_review(alert.alert_id) or {}
    with st.form(f"review_{alert.alert_id}"):
        r1, r2 = st.columns([1, 1])
        with r1:
            status = st.selectbox("Status", REVIEW_STATUSES,
                                  index=REVIEW_STATUSES.index(current_review.get("status", "New")))
        with r2:
            analyst = st.text_input("Analyst (initials or role)", value=current_review.get("analyst", ""),
                                    max_chars=100)
        note = st.text_area("Investigation note", value=current_review.get("note", ""), max_chars=2000)
        if st.form_submit_button("Save review", type="primary"):
            store.save_review(alert.alert_id, alert.rule_id, status, analyst, note)
            st.success(f"Review saved locally (SQLite) as '{status}'.")
            st.rerun()
    history = store.get_history(alert.alert_id)
    if history:
        st.caption("Review history (stored in database/soc_reviews.db)")
        st.dataframe(pd.DataFrame(history), hide_index=True)
