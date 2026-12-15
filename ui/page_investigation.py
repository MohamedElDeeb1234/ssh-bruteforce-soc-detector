"""PAGE 5 - IP and Username Investigation."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from src.analysis import alerts_to_dataframe, ip_profile, user_profile
from src.parser import events_to_dataframe
from src.utils import display_user, fmt_ts

from . import charts
from .state import current, get_store
from .theme import kpi_card, page_header


def _event_table(events) -> None:
    df = events_to_dataframe(events)
    if df.empty:
        return
    st.dataframe(df[["line_number", "timestamp", "result", "event_type", "username", "source_ip", "method",
                     "raw_line"]], hide_index=True,
                 column_config={"timestamp": st.column_config.DatetimeColumn("timestamp", format="YYYY-MM-DD HH:mm:ss"),
                                "raw_line": st.column_config.TextColumn("original log line", width="large")})


def _alert_table(alerts) -> None:
    if not alerts:
        st.caption("No alerts involve this entity.")
        return
    df = alerts_to_dataframe(alerts, get_store().get_reviews())
    st.dataframe(df[["alert_id", "alert_type", "severity", "risk_score", "source_ips", "usernames", "detected_at",
                     "review_status"]], hide_index=True,
                 column_config={"risk_score": st.column_config.ProgressColumn("Risk score", min_value=0,
                                                                               max_value=100, format="%d")})


def render() -> None:
    page_header("IP & Username Investigation", "Pivot on a source address or an account")
    _, result = current()
    if not result.events:
        st.info("No authentication events loaded.")
        return
    tab_ip, tab_user = st.tabs(["Source IP", "Username"])

    with tab_ip:
        fails = pd.Series([e.source_ip for e in result.events if e.is_counted_failure]).value_counts()
        worst = {}
        for a in result.alerts:
            for i in a.source_ips:
                worst[i] = max(worst.get(i, 0), a.risk_score)
        ips = sorted({e.source_ip for e in result.events},
                     key=lambda ip: (-worst.get(ip, 0), -int(fails.get(ip, 0)), ip))
        wanted = st.query_params.get("ip")
        ip = st.selectbox("Source IP (highest risk first)", ips, index=ips.index(wanted) if wanted in ips else 0,
                          format_func=lambda i: f"{i}  ({int(fails.get(i, 0))} failures)")
        p = ip_profile(result, ip)
        c = st.columns(6)
        with c[0]:
            kpi_card("Attempts", p["attempts"])
        with c[1]:
            kpi_card("Failures", p["failures"], tone="warn")
        with c[2]:
            kpi_card("Successes", p["successes"], tone="ok")
        with c[3]:
            kpi_card("Usernames targeted", len(p["usernames"]), f"{len(p['invalid_usernames'])} non-existent")
        with c[4]:
            kpi_card("Related alerts", len(p["alerts"]), f"max: {p['max_severity']}", "danger")
        with c[5]:
            span = (p["last_seen"] - p["first_seen"]).total_seconds() / 60 if p["first_seen"] else 0
            kpi_card("Active period", f"{span:.1f} min",
                     f"{fmt_ts(p['first_seen'])[11:]} → {fmt_ts(p['last_seen'])[11:]}")
        st.markdown(f"**First seen:** {fmt_ts(p['first_seen'])} &nbsp; **Last seen:** {fmt_ts(p['last_seen'])}  \n"
                    f"**Usernames:** {', '.join(display_user(u) for u in p['usernames'])}")
        charts.show(st, charts.timeline(p["events"], f"Chronological activity of {ip}"), "ip_tl")
        st.markdown("**Related alerts**")
        _alert_table(p["alerts"])
        st.markdown("**All events from this IP**")
        _event_table(p["events"])

    with tab_user:
        fails_u = pd.Series([e.username for e in result.events if e.is_counted_failure]).value_counts()
        users = sorted({e.username for e in result.events}, key=lambda u: (-int(fails_u.get(u, 0)), u))
        user = st.selectbox("Username (sorted by failed attempts)", users,
                            format_func=lambda u: f"{display_user(u)}  ({int(fails_u.get(u, 0))} failures)")
        p = user_profile(result, user)
        c = st.columns(5)
        with c[0]:
            kpi_card("Failed attempts", p["failures"], tone="warn")
        with c[1]:
            kpi_card("Distinct source IPs", len(p["source_ips"]), f"{len(p['failing_ips'])} with failures")
        with c[2]:
            kpi_card("Successful logins", len(p["successes"]), tone="ok")
        with c[3]:
            kpi_card("Related alerts", len(p["alerts"]), tone="danger")
        with c[4]:
            kpi_card("Account exists?", "No" if p["is_invalid"] else "Yes / unknown",
                     "sshd reported 'invalid user'" if p["is_invalid"] else "no 'invalid user' message seen")
        charts.show(st, charts.timeline(p["events"], f"Activity against '{display_user(user)}'",
                                        colour_by="ip"), "user_tl")
        if p["successes"]:
            st.markdown("**Successful authentication events**")
            _event_table(p["successes"])
        st.markdown("**Related suspicious activity**")
        _alert_table(p["alerts"])
        st.markdown("**All events for this username**")
        _event_table(p["events"])
