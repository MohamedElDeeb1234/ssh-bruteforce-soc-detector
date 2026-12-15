"""Plotly chart builders. Every chart is computed from real parsed data."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

from src.models import Alert, AuthEvent
from src.utils import SEVERITY_ORDER

from .theme import RESULT_COLOURS, SERIES, SEVERITY_COLOURS, style_fig

SHORT_NAMES = {"R1": "R1 Repeated failures", "R2": "R2 Success after failures", "R4": "R4 Invalid users",
               "IN1": "IN1 Password spraying", "IN2": "IN2 Distributed attack"}


def show(st, fig, key: str | None = None) -> None:
    st.plotly_chart(fig, theme=None, key=key, config={"displaylogo": False})


def _bucket(span: pd.Timedelta) -> str:
    hours = span.total_seconds() / 3600
    if hours <= 3:
        return "5min"
    if hours <= 48:
        return "30min"
    if hours <= 24 * 14:
        return "6h"
    return "1D"


def activity_over_time(events: list[AuthEvent]) -> go.Figure:
    df = pd.DataFrame([{"timestamp": e.timestamp, "result": e.result}
                       for e in events if e.counts_as_attempt])
    if df.empty:
        return style_fig(go.Figure(), 300)
    freq = _bucket(df["timestamp"].max() - df["timestamp"].min())
    df["bucket"] = df["timestamp"].dt.floor(freq)
    counts = df.groupby(["bucket", "result"]).size().reset_index(name="events")
    fig = px.bar(counts, x="bucket", y="events", color="result", color_discrete_map=RESULT_COLOURS,
                 title=f"Authentication activity over time ({freq} buckets)")
    fig.update_layout(barmode="stack", xaxis_title=None, yaxis_title="Attempts")
    return style_fig(fig, 320)


def success_vs_failure(events: list[AuthEvent]) -> go.Figure:
    succ = sum(1 for e in events if e.is_success)
    fail = sum(1 for e in events if e.is_counted_failure)
    fig = go.Figure(go.Pie(labels=["Success", "Failure"], values=[succ, fail], hole=0.62,
                           marker=dict(colors=[RESULT_COLOURS["Success"], RESULT_COLOURS["Failure"]]),
                           textinfo="value+percent"))
    fig.update_layout(title="Successful vs failed logins", showlegend=True)
    return style_fig(fig, 320)


def top_suspicious_ips(events: list[AuthEvent], alerts: list[Alert], limit: int = 10) -> go.Figure:
    sev_by_ip: dict[str, str] = {}
    for a in alerts:
        for ip in a.source_ips:
            if SEVERITY_ORDER[a.severity] >= SEVERITY_ORDER.get(sev_by_ip.get(ip, "Low"), 0):
                sev_by_ip[ip] = a.severity
    rows = [{"source_ip": ip, "failures": sum(1 for e in events if e.source_ip == ip and e.is_counted_failure),
             "max_severity": sev} for ip, sev in sev_by_ip.items()]
    df = pd.DataFrame(rows, columns=["source_ip", "failures", "max_severity"])
    df = df.sort_values(["failures", "source_ip"], ascending=[False, True]).head(limit)
    fig = px.bar(df, x="failures", y="source_ip", orientation="h", color="max_severity",
                 color_discrete_map=SEVERITY_COLOURS, title="Top suspicious source IPs",
                 category_orders={"max_severity": list(SEVERITY_COLOURS), "source_ip": df["source_ip"].tolist()})
    fig.update_layout(yaxis_title=None, xaxis_title="Failed attempts")
    return style_fig(fig, 340)


def most_targeted_usernames(events: list[AuthEvent], limit: int = 10) -> go.Figure:
    df = pd.DataFrame([{"username": e.username or "(empty)", "invalid": "Non-existent user" if e.invalid_user
                        else "Existing / unknown"} for e in events if e.is_counted_failure])
    if df.empty:
        return style_fig(go.Figure(), 340)
    counts = df.groupby(["username", "invalid"]).size().reset_index(name="failures")
    order = counts.groupby("username")["failures"].sum().sort_values(ascending=False).head(limit).index.tolist()
    counts = counts[counts["username"].isin(order)]
    fig = px.bar(counts, x="failures", y="username", color="invalid", orientation="h",
                 color_discrete_sequence=[SERIES[1], SERIES[2]], title="Most targeted usernames",
                 category_orders={"username": order})
    fig.update_layout(yaxis_title=None, xaxis_title="Failed attempts")
    return style_fig(fig, 340)


def detection_types(alerts: list[Alert]) -> go.Figure:
    df = pd.DataFrame([{"type": SHORT_NAMES[a.rule_id], "severity": a.severity} for a in alerts],
                      columns=["type", "severity"])
    counts = df.groupby(["type", "severity"]).size().reset_index(name="alerts")
    fig = px.bar(counts, x="alerts", y="type", color="severity", orientation="h",
                 color_discrete_map=SEVERITY_COLOURS, title="Detection types distribution",
                 category_orders={"severity": list(SEVERITY_COLOURS)})
    fig.update_layout(yaxis_title=None, xaxis_title="Alerts")
    return style_fig(fig, 340)


def timeline(events: list[AuthEvent], title: str, colour_by: str = "result") -> go.Figure:
    df = pd.DataFrame([{"timestamp": e.timestamp, "result": e.result, "username": e.username or "(empty)",
                        "source_ip": e.source_ip, "line": e.line_number, "event": e.event_type,
                        "log": e.raw_line[:140]} for e in events])
    if df.empty:
        return style_fig(go.Figure(), 280)
    y = "username" if colour_by == "result" else "source_ip"
    fig = px.scatter(df, x="timestamp", y=y, color="result", color_discrete_map=RESULT_COLOURS,
                     symbol="event", hover_data=["line", "source_ip", "username", "log"], title=title)
    fig.update_traces(marker=dict(size=11, line=dict(width=1, color="#0B1220")))
    fig.update_layout(yaxis_title=None, xaxis_title=None)
    return style_fig(fig, 300)


def risk_breakdown(alert: Alert) -> go.Figure:
    names = [f.name for f in alert.risk_factors]
    pts = [round(f.points, 1) for f in alert.risk_factors]
    fig = go.Figure(go.Bar(x=pts, y=names, orientation="h", marker_color=SERIES[0], text=pts,
                           textposition="outside"))
    fig.update_layout(title=f"Risk score composition ({alert.risk_score}/100)", xaxis_title="Points",
                      yaxis=dict(autorange="reversed"))
    return style_fig(fig, 300)
