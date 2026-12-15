"""Report and CSV export.

All exports are produced from the same ``AnalysisResult`` and DataFrame
builders the dashboard displays, so downloaded data matches what is on screen.

CSV safety: values that start with ``= + - @`` (or tab/CR) are prefixed with an
apostrophe so spreadsheet programs do not interpret attacker-controlled text
from a log (for example a username) as a formula ("CSV injection").
"""

from __future__ import annotations

import html
from datetime import datetime

import pandas as pd

from .analysis import AnalysisResult, alerts_to_dataframe, compute_kpis, severity_counts
from .parser import ParseResult, events_to_dataframe
from .utils import display_user, fmt_ts

_DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _sanitise_cell(value):
    if isinstance(value, str) and value.startswith(_DANGEROUS_PREFIXES):
        return "'" + value
    return value


def dataframe_to_csv(df: pd.DataFrame) -> str:
    safe = df.copy()
    for col in safe.columns:
        if safe[col].dtype == object or pd.api.types.is_string_dtype(safe[col]):
            safe[col] = safe[col].map(_sanitise_cell)
    return safe.to_csv(index=False, date_format="%Y-%m-%d %H:%M:%S")


def alerts_csv(result: AnalysisResult, reviews: dict[str, dict] | None = None) -> str:
    return dataframe_to_csv(alerts_to_dataframe(result.alerts, reviews))


def events_csv(events) -> str:
    return dataframe_to_csv(events_to_dataframe(events))


def simulation_csv(comparison: pd.DataFrame) -> str:
    return dataframe_to_csv(comparison)


def investigation_summary_markdown(result: AnalysisResult, parse: ParseResult,
                                   reviews: dict[str, dict] | None = None) -> str:
    reviews = reviews or {}
    k = compute_kpis(result)
    sev = severity_counts(result.alerts)
    s = parse.summary()
    lines = [
        "# SSH Brute-Force Investigation Summary",
        "",
        f"- Generated: {datetime.now():%Y-%m-%d %H:%M:%S} (offline, local analysis)",
        f"- Source: {parse.source_name or 'uploaded log'}",
        f"- Lines read: {s['total_lines']} | Authentication events: {s['auth_events']} | "
        f"Ignored lines: {s['ignored_lines']} | Malformed lines: {s['malformed_lines']}",
        "",
        "> Alerts and risk scores are deterministic indicators that need analyst review. "
        "They do not prove that any account was compromised.",
        "",
        "## Key figures",
        "",
        "| Metric | Value |", "|---|---|",
        f"| Authentication events | {k['total_events']} |",
        f"| Successful logins | {k['successful_logins']} |",
        f"| Failed logins (counted attempts) | {k['failed_logins']} |",
        f"| Suspicious source IPs | {k['suspicious_ips']} |",
        f"| Alerts | {k['alerts']} (Critical {sev['Critical']}, High {sev['High']}, "
        f"Medium {sev['Medium']}, Low {sev['Low']}) |",
        "",
        "## Parsing assumptions",
        "",
        *[f"- {a}" for a in parse.assumptions],
        "",
        "## Alerts",
        "",
    ]
    if not result.alerts:
        lines.append("No alerts were generated with the current configuration.")
    for a in result.alerts:
        lines += [
            f"### {a.alert_id} - {a.alert_type} ({a.severity}, {a.risk_score}/100)",
            "",
            f"- Review status: {reviews.get(a.alert_id, {}).get('status', 'New')}",
            f"- Source IP(s): {', '.join(a.source_ips)}",
            f"- Username(s): {', '.join(display_user(u) for u in a.usernames)}",
            f"- Activity: {fmt_ts(a.first_seen)} to {fmt_ts(a.last_seen)}; detected at {fmt_ts(a.detected_at)}",
            f"- Related events: {a.event_count}; MITRE ATT&CK: {a.mitre}",
            "",
            a.explanation,
            "",
            "Risk factors:",
            *[f"- {r}" for r in a.reasons()],
            "",
            "Evidence (original log lines):",
            "",
            "```",
            *[f"{e.line_number:>5}: {e.raw_line}" for e in a.evidence],
            *[f"{e.line_number:>5}: {e.raw_line}   <- related success"
              for e in a.related_successes if e not in a.evidence],
            "```",
            "",
        ]
    lines += ["## Configuration used", "", "```json", result.config.to_json(), "```", ""]
    return "\n".join(lines)


_SEV_COLOURS = {"Critical": "#b91c1c", "High": "#c2410c", "Medium": "#a16207", "Low": "#1d4ed8"}


def investigation_summary_html(result: AnalysisResult, parse: ParseResult,
                               reviews: dict[str, dict] | None = None) -> str:
    """Self-contained printable HTML report (open it and use the browser's Print -> PDF)."""
    reviews = reviews or {}
    esc = html.escape
    k = compute_kpis(result)
    sev = severity_counts(result.alerts)
    s = parse.summary()
    kpi_html = "".join(
        f"<div class='kpi'><div class='v'>{v}</div><div class='l'>{esc(l)}</div></div>" for l, v in [
            ("Auth events", k["total_events"]), ("Successful", k["successful_logins"]),
            ("Failed", k["failed_logins"]), ("Suspicious IPs", k["suspicious_ips"]),
            ("Alerts", k["alerts"]), ("Critical", sev["Critical"])])
    rows = "".join(
        f"<tr><td>{esc(a.alert_id)}</td><td>{esc(a.alert_type)}</td>"
        f"<td><span class='sev' style='background:{_SEV_COLOURS[a.severity]}'>{a.severity}</span></td>"
        f"<td>{a.risk_score}</td><td>{esc(', '.join(a.source_ips))}</td>"
        f"<td>{esc(', '.join(display_user(u) for u in a.usernames))}</td><td>{esc(fmt_ts(a.detected_at))}</td>"
        f"<td>{esc(reviews.get(a.alert_id, {}).get('status', 'New'))}</td></tr>" for a in result.alerts)
    details = []
    for a in result.alerts:
        ev = "\n".join([esc(f"{e.line_number:>5}: {e.raw_line}") for e in a.evidence]
                       + [esc(f"{e.line_number:>5}: {e.raw_line}   <- related success")
                          for e in a.related_successes if e not in a.evidence])
        reasons = "".join(f"<li>{esc(r)}</li>" for r in a.reasons())
        details.append(
            f"<section class='alert'><h3>{esc(a.alert_id)} &middot; {esc(a.alert_type)} "
            f"<span class='sev' style='background:{_SEV_COLOURS[a.severity]}'>{a.severity} {a.risk_score}/100</span></h3>"
            f"<p>{esc(a.explanation)}</p><p><b>MITRE ATT&amp;CK:</b> {esc(a.mitre)}</p>"
            f"<p><b>Why this score:</b></p><ul>{reasons}</ul><pre>{ev}</pre></section>")
    assumptions = "".join(f"<li>{esc(x)}</li>" for x in parse.assumptions)
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>SSH Investigation Summary</title>
<style>
body{{font-family:Segoe UI,Arial,sans-serif;color:#0f172a;margin:32px;max-width:1100px}}
h1{{margin:0 0 4px;font-size:24px}} .sub{{color:#475569;margin-bottom:18px}}
.note{{border-left:4px solid #0891b2;background:#ecfeff;padding:8px 12px;margin:12px 0}}
.kpis{{display:flex;gap:10px;flex-wrap:wrap;margin:16px 0}}
.kpi{{border:1px solid #cbd5e1;border-radius:8px;padding:10px 14px;min-width:120px}}
.kpi .v{{font-size:22px;font-weight:700}} .kpi .l{{font-size:12px;color:#475569}}
table{{border-collapse:collapse;width:100%;font-size:13px}} th,td{{border:1px solid #cbd5e1;padding:5px 7px;text-align:left}}
th{{background:#e2e8f0}} .sev{{color:#fff;border-radius:4px;padding:1px 6px;font-size:12px}}
pre{{background:#f1f5f9;padding:8px;font-size:11px;white-space:pre-wrap;word-break:break-all}}
section.alert{{page-break-inside:avoid;border-top:1px solid #cbd5e1;margin-top:14px}}
@media print{{body{{margin:12mm}}}}
</style></head><body>
<h1>SSH Authentication Investigation Summary</h1>
<div class="sub">Generated {datetime.now():%Y-%m-%d %H:%M:%S} &middot; Source: {esc(parse.source_name or 'uploaded log')}
&middot; {s['total_lines']} lines, {s['auth_events']} auth events, {s['ignored_lines']} ignored, {s['malformed_lines']} malformed</div>
<div class="note">Alerts and risk scores are deterministic indicators produced by documented rules. They require analyst
review and do not prove that an account was compromised.</div>
<div class="kpis">{kpi_html}</div>
<h2>Alert overview</h2>
<table><tr><th>ID</th><th>Type</th><th>Severity</th><th>Score</th><th>Source IP(s)</th><th>Username(s)</th><th>Detected</th><th>Review</th></tr>
{rows or '<tr><td colspan="8">No alerts</td></tr>'}</table>
<h2>Parsing assumptions</h2><ul>{assumptions}</ul>
<h2>Alert details and evidence</h2>{''.join(details)}
<h2>Configuration</h2><pre>{esc(result.config.to_json())}</pre>
</body></html>"""
