"""PAGE 6 - Reports and Export."""

from __future__ import annotations

from datetime import datetime

import pandas as pd
import streamlit as st

from src.analysis import compare_results
from src.config import DetectionConfig
from src.exporter import (alerts_csv, dataframe_to_csv, events_csv, investigation_summary_html,
                          investigation_summary_markdown, simulation_csv)

from .state import analyse_with, current, get_store
from .theme import disclaimer, page_header


def render() -> None:
    page_header("Reports & Export", "Download the data shown in the dashboard")
    parse, result = current()
    store = get_store()
    reviews = store.get_reviews()
    stamp = datetime.now().strftime("%Y%m%d_%H%M")
    disclaimer("Exports are generated from the same analysis the dashboard displays (active configuration). "
               "Text from the log is neutralised against spreadsheet formula injection.")

    c1, c2 = st.columns(2)
    with c1:
        st.markdown("#### Alert summary")
        st.caption(f"{len(result.alerts)} alerts with severity, score, reasons, evidence line numbers and review status.")
        st.download_button("Download alerts (CSV)", alerts_csv(result, reviews), f"alerts_{stamp}.csv", "text/csv",
                           type="primary")
        st.markdown("#### Parsed authentication records")
        st.caption(f"{len(result.events)} events including the original log line and line number.")
        st.download_button("Download parsed records (CSV)", events_csv(result.events), f"auth_events_{stamp}.csv",
                           "text/csv")
        if parse.malformed:
            st.download_button("Download malformed-line report (CSV)", dataframe_to_csv(pd.DataFrame(
                [{"line": m.line_number, "reason": m.reason, "original_line": m.raw_line} for m in parse.malformed])),
                f"malformed_lines_{stamp}.csv", "text/csv")
    with c2:
        st.markdown("#### Investigation summary")
        st.caption("Printable report: open the HTML file in a browser and use Print → Save as PDF.")
        html_report = investigation_summary_html(result, parse, reviews)
        md_report = investigation_summary_markdown(result, parse, reviews)
        st.download_button("Download printable summary (HTML)", html_report, f"investigation_summary_{stamp}.html",
                           "text/html", type="primary")
        st.download_button("Download summary (Markdown)", md_report, f"investigation_summary_{stamp}.md",
                           "text/markdown")
        st.markdown("#### Detection simulation results")
        comparison = st.session_state.get("lab_comparison")
        if comparison is None:
            comparison = compare_results(analyse_with(DetectionConfig()), result)
            st.caption("No Detection Lab run yet in this session: comparing the baseline with the active configuration.")
        else:
            st.caption("Results of the latest Detection Lab run (baseline vs adjusted).")
        st.download_button("Download simulation comparison (CSV)", simulation_csv(comparison),
                           f"detection_lab_{stamp}.csv", "text/csv")
        evaluation = st.session_state.get("lab_evaluation")
        if evaluation is not None:
            st.download_button("Download controlled evaluation (CSV)", dataframe_to_csv(evaluation),
                               f"detection_lab_evaluation_{stamp}.csv", "text/csv")

    st.markdown("---")
    st.markdown("#### Report preview")
    with st.container(height=520):
        st.markdown(md_report)

    st.markdown("#### Analysis run history (SQLite)")
    runs = store.recent_runs()
    if runs:
        st.dataframe(pd.DataFrame(runs).drop(columns=["config_json"]), hide_index=True)
