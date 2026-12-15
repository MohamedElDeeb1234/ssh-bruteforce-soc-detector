"""PAGE 2 - Log Analysis: import, parsing statistics, record search and filters."""

from __future__ import annotations

from datetime import datetime, time

import pandas as pd
import streamlit as st

from src.analysis import groups_to_dataframe
from src.detector import find_invalid_user_attempts
from src.parser import events_to_dataframe
from src.validator import validate_upload

from .state import current, load_sample, load_text
from .theme import kpi_card, page_header


def _import_panel() -> None:
    st.markdown("#### Import authentication log")
    c1, c2 = st.columns([3, 1])
    with c1:
        upload = st.file_uploader("Upload a Linux SSH authentication log (.log or .txt, max 10 MB)",
                                  type=["log", "txt"], key="uploader")
        if upload is not None and st.session_state.get("last_upload_id") != upload.file_id:
            res = validate_upload(upload.name, upload.getvalue())
            st.session_state["last_upload_id"] = upload.file_id
            st.session_state["upload_messages"] = (res.errors, res.warnings)
            if res.ok:
                load_text(res.text, upload.name)
        errors, warnings = st.session_state.get("upload_messages", ([], []))
        for e in errors:
            st.error(e)
        for w in warnings:
            st.warning(w)
    with c2:
        st.write("")
        if st.button("Load built-in sample dataset", type="primary", width="stretch"):
            load_sample()
            st.session_state["upload_messages"] = ([], [])
            st.rerun()
        st.number_input(
            "Year for syslog timestamps", min_value=1990, max_value=2100, step=1, key="year_input",
            value=int(st.session_state["year"]),
            on_change=lambda: st.session_state.update(year=int(st.session_state["year_input"])),
            help="Traditional syslog lines have no year. Choose the year the log was written. "
                 "A December -> January change is treated as a New Year rollover.")


def render() -> None:
    page_header("Log Analysis", "Import, validate and inspect parsed SSH authentication records")
    _import_panel()
    parse, result = current()
    s = parse.summary()

    st.markdown(f"**Loaded:** `{st.session_state['source_name']}`")
    cols = st.columns(5)
    with cols[0]:
        kpi_card("Lines read", s["total_lines"], f"{s['blank_lines']} blank")
    with cols[1]:
        kpi_card("Auth events", s["auth_events"], "after expanding repeats", "ok")
    with cols[2]:
        kpi_card("Parsed lines", s["parsed_lines"], "lines with an auth event", "ok")
    with cols[3]:
        kpi_card("Ignored lines", s["ignored_lines"], "valid but not authentication", "accent")
    with cols[4]:
        kpi_card("Malformed / unsupported", s["malformed_lines"], "reported, never fatal", "danger")

    with st.expander("Parsing assumptions", expanded=False):
        for a in parse.assumptions:
            st.markdown(f"- {a}")

    tabs = st.tabs(["Parsed records", "Event groups (Rule 3)", "Invalid users (Rule 4)",
                    f"Malformed lines ({s['malformed_lines']})", f"Ignored lines ({s['ignored_lines']})"])

    with tabs[0]:
        df = events_to_dataframe(result.events)
        if df.empty:
            st.info("No authentication events were parsed from this file.")
        else:
            _records(df)
    with tabs[1]:
        st.caption(f"Events grouped by source IP and username; a new group starts after a gap longer than "
                   f"{result.config.time_window_minutes} minutes. Sequence: F = counted failure, "
                   "S = success, n = duplicate 'Invalid user' notice.")
        gdf = groups_to_dataframe(result.groups)
        st.dataframe(gdf, hide_index=True)
        if not gdf.empty:
            gid = st.selectbox("Open a group to see its chronological records", gdf["group_id"].tolist())
            grp = next(g for g in result.groups if g.group_id == gid)
            st.code("\n".join(f"{e.line_number:>5}: {e.raw_line}" for e in grp.events), language="log")
    with tabs[2]:
        inv = find_invalid_user_attempts(result.events)
        st.caption("Every event where sshd reported a username that does not exist on the server.")
        st.dataframe(events_to_dataframe(inv)[["line_number", "timestamp", "source_ip", "username", "event_type",
                                                "counts_as_attempt", "raw_line"]] if inv else pd.DataFrame(),
                     hide_index=True)
    with tabs[3]:
        st.dataframe(pd.DataFrame([{"line": m.line_number, "reason": m.reason, "original_line": m.raw_line}
                                   for m in parse.malformed]), hide_index=True)
    with tabs[4]:
        st.dataframe(pd.DataFrame([{"line": m.line_number, "reason": m.reason, "original_line": m.raw_line}
                                   for m in parse.ignored]), hide_index=True)


def _records(df: pd.DataFrame) -> None:
    f1, f2, f3, f4 = st.columns([2, 2, 2, 1])
    with f1:
        text = st.text_input("Search (any field or original line)", placeholder="e.g. invalid user, 203.0.113")
    with f2:
        users = st.multiselect("Username", sorted(df["username"].unique()))
    with f3:
        ips = st.multiselect("Source IP", sorted(df["source_ip"].unique()))
    with f4:
        res = st.selectbox("Result", ["All", "Success", "Failure"])

    dmin, dmax = df["timestamp"].min().date(), df["timestamp"].max().date()
    d1, d2, d3 = st.columns([2, 1, 1])
    with d1:
        dates = st.date_input("Date range", value=(dmin, dmax), min_value=dmin, max_value=dmax)
    with d2:
        t_from = st.time_input("From time", value=time(0, 0), step=300)
    with d3:
        t_to = st.time_input("To time", value=time(23, 59), step=300)

    view = df
    if text:
        mask = view.astype(str).apply(lambda col: col.str.contains(text, case=False, regex=False)).any(axis=1)
        view = view[mask]
    if users:
        view = view[view["username"].isin(users)]
    if ips:
        view = view[view["source_ip"].isin(ips)]
    if res != "All":
        view = view[view["result"] == res]
    if isinstance(dates, (list, tuple)) and len(dates) == 2:
        start = datetime.combine(dates[0], t_from)
        end = datetime.combine(dates[1], t_to.replace(second=59))
        view = view[(view["timestamp"] >= start) & (view["timestamp"] <= end)]

    st.caption(f"Showing {len(view)} of {len(df)} authentication events")
    st.dataframe(
        view[["line_number", "timestamp", "result", "event_type", "username", "source_ip", "port", "method",
              "invalid_user", "counts_as_attempt", "hostname", "raw_line"]],
        hide_index=True,
        column_config={"timestamp": st.column_config.DatetimeColumn("timestamp", format="YYYY-MM-DD HH:mm:ss"),
                       "raw_line": st.column_config.TextColumn("original log line", width="large")})
    if not view.empty:
        line = st.selectbox("Inspect original log line", view["line_number"].unique().tolist())
        row = view[view["line_number"] == line].iloc[0]
        st.code(row["raw_line"], language="log")
