"""Session state: which log is loaded, the active configuration and cached analysis."""

from __future__ import annotations

from datetime import datetime

import streamlit as st

from src.analysis import AnalysisResult, run_analysis
from src.config import DetectionConfig
from src.parser import ParseResult, parse_text
from src.storage import ReviewStore
from src.utils import SAMPLE_LOG

SAMPLE_NAME = "sample_auth.log (built-in synthetic dataset)"
SAMPLE_YEAR = 2026  # the synthetic dataset was written for this year


@st.cache_resource
def get_store() -> ReviewStore:
    return ReviewStore()


@st.cache_data(show_spinner=False, max_entries=16)
def _analyse(text: str, year: int, config_json: str, source_name: str) -> tuple[ParseResult, AnalysisResult]:
    parse = parse_text(text, year=year, source_name=source_name)
    import json
    result = run_analysis(parse.events, DetectionConfig.from_dict(json.loads(config_json)))
    return parse, result


def init_state() -> None:
    ss = st.session_state
    ss.setdefault("config", DetectionConfig())
    ss.setdefault("year", SAMPLE_YEAR)
    if "log_text" not in ss:
        load_sample()


def load_sample() -> None:
    st.session_state["log_text"] = SAMPLE_LOG.read_text(encoding="utf-8")
    st.session_state["source_name"] = SAMPLE_NAME
    st.session_state["is_sample"] = True
    st.session_state["year"] = SAMPLE_YEAR
    st.session_state["run_recorded"] = False
    st.session_state.pop("year_input", None)


def load_text(text: str, name: str) -> None:
    st.session_state["log_text"] = text
    st.session_state["source_name"] = name
    st.session_state["is_sample"] = False
    st.session_state["year"] = datetime.now().year
    st.session_state["run_recorded"] = False
    st.session_state.pop("year_input", None)


def current() -> tuple[ParseResult, AnalysisResult]:
    """Parse + analyse the loaded log with the active config (cached)."""
    ss = st.session_state
    parse, result = _analyse(ss["log_text"], int(ss["year"]), ss["config"].to_json(), ss["source_name"])
    if not ss.get("run_recorded"):
        s = parse.summary()
        get_store().record_run(ss["source_name"], s["total_lines"], s["auth_events"], s["malformed_lines"],
                               len(result.alerts), ss["config"].to_json())
        ss["run_recorded"] = True
    return parse, result


def analyse_with(config: DetectionConfig) -> AnalysisResult:
    ss = st.session_state
    return _analyse(ss["log_text"], int(ss["year"]), config.to_json(), ss["source_name"])[1]


def analyse_sample_with(config: DetectionConfig) -> AnalysisResult:
    return _analyse(SAMPLE_LOG.read_text(encoding="utf-8"), SAMPLE_YEAR, config.to_json(), SAMPLE_NAME)[1]
