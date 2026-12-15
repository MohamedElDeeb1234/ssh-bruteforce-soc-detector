"""SSH Authentication Log Brute-Force Detector - Streamlit entry point.

Run with:  streamlit run app.py

This file only wires navigation together; all detection logic lives in
``src/`` and every page renderer lives in ``ui/``. The application is fully
offline: it reads local files only and never contacts any remote system.
"""

from __future__ import annotations

import streamlit as st

st.set_page_config(page_title="SSH Brute-Force Detector | SOC", page_icon="🛡️", layout="wide")

from src.config import DetectionConfig  # noqa: E402
from ui import (page_alerts, page_investigation, page_lab, page_logs, page_overview,  # noqa: E402
                page_reports)
from ui.state import current, init_state  # noqa: E402
from ui.theme import apply_theme  # noqa: E402

PAGES = {
    "Executive Overview": page_overview.render,
    "Log Analysis": page_logs.render,
    "Security Alerts": page_alerts.render,
    "Detection Lab": page_lab.render,
    "IP & Username Investigation": page_investigation.render,
    "Reports & Export": page_reports.render,
}


# Short names for deep links, e.g. http://localhost:8501/?page=lab
PAGE_SLUGS = {"overview": "Executive Overview", "logs": "Log Analysis", "alerts": "Security Alerts",
              "lab": "Detection Lab", "investigation": "IP & Username Investigation", "reports": "Reports & Export"}


def sidebar_navigation() -> tuple[str, object]:
    with st.sidebar:
        st.markdown("### 🛡️ SSH Brute-Force Detector")
        st.caption("Offline SOC investigation tool · CyberOps Project 6")
        if "nav" not in st.session_state:
            requested = PAGE_SLUGS.get(str(st.query_params.get("page", "")).lower())
            st.session_state["nav"] = requested or "Executive Overview"
        page = st.radio("Navigation", list(PAGES), key="nav", label_visibility="collapsed")
        st.markdown("---")
        status_box = st.container()
    return page, status_box


def sidebar_status(status_box) -> None:
    """Filled after the page runs, so an upload on this run is already reflected."""
    with status_box:
        parse, result = current()
        s = parse.summary()
        st.markdown(f"**Dataset**  \n`{st.session_state['source_name']}`")
        st.caption(f"{s['auth_events']} auth events · {s['malformed_lines']} malformed · "
                   f"{len(result.alerts)} alerts · year {st.session_state['year']}")
        is_base = st.session_state["config"].to_json() == DetectionConfig().to_json()
        st.markdown("**Configuration**  \n" + ("Baseline (defaults)" if is_base else "⚙️ Adjusted in Detection Lab"))
        st.markdown("---")
        st.caption("Defensive use only. No network connections, no SSH attempts, no automated blocking. "
                   "Alerts are indicators, not proof of compromise.")


def main() -> None:
    apply_theme()
    init_state()
    page, status_box = sidebar_navigation()
    PAGES[page]()
    sidebar_status(status_box)


main()
