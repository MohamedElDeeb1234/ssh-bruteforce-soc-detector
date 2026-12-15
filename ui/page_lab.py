"""PAGE 4 - DETECTION LAB: simulate and tune detection thresholds and risk weights."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from src.analysis import compare_results, evaluate, load_labels, severity_counts
from src.config import DetectionConfig, RiskWeights
from src.exporter import simulation_csv
from src.utils import RULE_NAMES

from . import charts
from .state import analyse_sample_with, analyse_with
from .theme import SEVERITY_COLOURS, disclaimer, kpi_card, page_header, style_fig

# (session key, config attribute, label, min, max, help)
THRESHOLDS = [
    ("max_failed_attempts", "Maximum failed attempts (Rule 1)", 1, 20, "Alert when failures exceed this"),
    ("time_window_minutes", "Detection time window, minutes (Rule 1)", 1, 180, None),
    ("min_failures_before_success", "Failures before a success (Rule 2)", 1, 20, None),
    ("correlation_window_minutes", "Success correlation window, minutes (Rule 2)", 1, 240, None),
    ("invalid_user_min_attempts", "Invalid-user attempts per IP (Rule 4)", 1, 20, None),
    ("spray_min_usernames", "Min usernames for password spraying (IN1)", 2, 15, None),
    ("spray_min_failures", "Min failures for password spraying (IN1)", 2, 30, None),
    ("spray_window_minutes", "Spraying window, minutes (IN1)", 1, 240, None),
    ("distributed_min_ips", "Min source IPs for distributed attack (IN2)", 2, 15, None),
    ("distributed_min_failures", "Min failures for distributed attack (IN2)", 2, 50, None),
    ("distributed_window_minutes", "Distributed window, minutes (IN2)", 1, 240, None),
]
WEIGHTS = [
    ("failed_attempts", "Weight: failed attempts"),
    ("frequency", "Weight: attempt frequency"),
    ("distinct_usernames", "Weight: distinct usernames"),
    ("distinct_ips", "Weight: distinct source IPs"),
    ("success_after_failures", "Weight: success after failures"),
    ("rules_triggered", "Weight: number of rules triggered"),
]

PRESETS = {
    "Baseline (defaults)": {},
    "Sensitive - catch low-and-slow": {"time_window_minutes": 120, "max_failed_attempts": 4},
    "Quiet - fewer false positives": {"max_failed_attempts": 5, "min_failures_before_success": 6},
    "Too quiet - misses attacks": {"max_failed_attempts": 10, "min_failures_before_success": 10},
    "Aggressive spraying hunt": {"spray_min_usernames": 2, "spray_min_failures": 2},
}


def _set_from_config(cfg: DetectionConfig) -> None:
    for attr, *_ in THRESHOLDS:
        st.session_state[f"lab_{attr}"] = getattr(cfg, attr)
    for attr, _ in WEIGHTS:
        st.session_state[f"lab_w_{attr}"] = int(getattr(cfg.weights, attr))
    st.session_state["lab_w_escalation_floor"] = cfg.weights.escalation_floor


def _apply_preset() -> None:
    _set_from_config(DetectionConfig().copy(**PRESETS[st.session_state["lab_preset"]]))


def _config_from_state() -> DetectionConfig:
    w = RiskWeights(**{attr: float(st.session_state[f"lab_w_{attr}"]) for attr, _ in WEIGHTS},
                    escalation_floor=int(st.session_state["lab_w_escalation_floor"]))
    return DetectionConfig(weights=w, **{attr: int(st.session_state[f"lab_{attr}"]) for attr, *_ in THRESHOLDS})


def render() -> None:
    page_header("Detection Lab", "Adjust thresholds and risk weights, re-run detection, compare with the baseline",
                chip="Simulation & tuning")
    # deep link: ?page=lab&preset=sensitive pre-selects and runs a preset (used for demos/screenshots)
    slug = str(st.query_params.get("preset", "")).lower()
    match = next((p for p in PRESETS if slug and p.lower().startswith(slug)), None)
    if match and "lab_config" not in st.session_state:
        st.session_state["lab_preset"] = match
        st.session_state["lab_config"] = DetectionConfig().copy(**PRESETS[match])
    if "lab_max_failed_attempts" not in st.session_state:
        # widget state is cleared when the user visits another page; restore the last run
        _set_from_config(st.session_state.get("lab_config", DetectionConfig()))

    st.selectbox("Start from a preset", list(PRESETS), key="lab_preset", on_change=_apply_preset,
                 help="Presets only pre-fill the controls below; press 'Run adjusted analysis' to apply.")

    with st.form("lab_form"):
        st.markdown("##### Detection thresholds")
        cols = st.columns(3)
        for i, (attr, label, lo, hi, hlp) in enumerate(THRESHOLDS):
            with cols[i % 3]:
                st.slider(label, lo, hi, key=f"lab_{attr}", help=hlp)
        st.markdown("##### Risk scoring weights (maximum points per factor)")
        wcols = st.columns(4)
        for i, (attr, label) in enumerate(WEIGHTS):
            with wcols[i % 4]:
                st.slider(label, 0, 50, key=f"lab_w_{attr}")
        with wcols[2]:
            st.slider("Escalation floor (success after failures)", 0, 100, key="lab_w_escalation_floor")
        submitted = st.form_submit_button("Run adjusted analysis", type="primary")

    if submitted or "lab_config" not in st.session_state:
        st.session_state["lab_config"] = _config_from_state()
    adjusted_cfg: DetectionConfig = st.session_state["lab_config"]
    baseline_cfg = DetectionConfig()
    problems = adjusted_cfg.validate()
    if problems:
        st.error("; ".join(problems))
        return
    if adjusted_cfg.weights.total_weight > 100:
        st.warning(f"Weights add up to {adjusted_cfg.weights.total_weight:g}; scores are capped at 100.")

    base = analyse_with(baseline_cfg)
    adj = analyse_with(adjusted_cfg)
    comparison = compare_results(base, adj)
    st.session_state["lab_comparison"] = comparison

    _changed_settings(baseline_cfg, adjusted_cfg)
    st.markdown(f"### 1 · Loaded log: `{st.session_state['source_name']}`")
    _dataset_comparison(base, adj, comparison)

    st.markdown("### 2 · Controlled evaluation on labelled synthetic scenarios")
    disclaimer("These metrics use data/sample_auth.log and data/evaluation_labels.csv, where the correct answer for "
               "every scenario is known. They measure the rules in a controlled test only. For real-world logs the "
               "ground truth is unknown, so alerts there must be reviewed by an analyst.")
    _evaluation(baseline_cfg, adjusted_cfg)

    st.markdown("### 3 · Use these settings")
    b1, b2, b3 = st.columns(3)
    with b1:
        if st.button("Apply adjusted configuration to all pages", type="primary", width="stretch"):
            st.session_state["config"] = adjusted_cfg
            st.success("All dashboard pages now use the adjusted configuration.")
    with b2:
        if st.button("Reset dashboard to baseline", width="stretch"):
            st.session_state["config"] = DetectionConfig()
            st.success("Dashboard reset to the baseline configuration.")
    with b3:
        st.download_button("Download simulation results (CSV)", simulation_csv(comparison),
                           file_name="detection_lab_comparison.csv", mime="text/csv", width="stretch")


def _changed_settings(base: DetectionConfig, adj: DetectionConfig) -> None:
    rows = [{"setting": label, "baseline": getattr(base, attr), "adjusted": getattr(adj, attr)}
            for attr, label, *_ in THRESHOLDS if getattr(base, attr) != getattr(adj, attr)]
    rows += [{"setting": label, "baseline": getattr(base.weights, attr), "adjusted": getattr(adj.weights, attr)}
             for attr, label in WEIGHTS if getattr(base.weights, attr) != getattr(adj.weights, attr)]
    if base.weights.escalation_floor != adj.weights.escalation_floor:
        rows.append({"setting": "Escalation floor", "baseline": base.weights.escalation_floor,
                     "adjusted": adj.weights.escalation_floor})
    with st.expander(f"Settings that differ from baseline ({len(rows)})", expanded=bool(rows)):
        if rows:
            st.dataframe(pd.DataFrame(rows).astype(str), hide_index=True)
        else:
            st.caption("The adjusted configuration equals the baseline. Change a slider and run again.")


def _dataset_comparison(base, adj, comparison: pd.DataFrame) -> None:
    sb, sa = severity_counts(base.alerts), severity_counts(adj.alerts)
    c = st.columns(5)
    with c[0]:
        kpi_card("Baseline alerts", len(base.alerts))
    with c[1]:
        delta = len(adj.alerts) - len(base.alerts)
        kpi_card("Adjusted alerts", len(adj.alerts), f"{delta:+d} vs baseline", "warn" if delta else "accent")
    with c[2]:
        kpi_card("New detections", int((comparison["change"] == "New").sum()) if not comparison.empty else 0, "", "ok")
    with c[3]:
        kpi_card("Removed detections", int((comparison["change"] == "Removed").sum()) if not comparison.empty else 0,
                 "", "danger")
    with c[4]:
        changed = int(comparison["change"].isin(["Escalated", "De-escalated"]).sum()) if not comparison.empty else 0
        kpi_card("Severity changes", changed, "escalated or de-escalated", "warn")

    g1, g2 = st.columns(2)
    with g1:
        df = pd.DataFrame([{"severity": s, "config": "Baseline", "alerts": sb[s]} for s in sb] +
                          [{"severity": s, "config": "Adjusted", "alerts": sa[s]} for s in sa])
        fig = px.bar(df, x="severity", y="alerts", color="config", barmode="group",
                     color_discrete_sequence=["#64748B", "#22D3EE"], title="Alerts by severity")
        charts.show(st, style_fig(fig, 300), "lab_sev")
    with g2:
        rules = list(RULE_NAMES)
        df = pd.DataFrame([{"rule": r, "config": "Baseline", "alerts": sum(a.rule_id == r for a in base.alerts)}
                           for r in rules] +
                          [{"rule": r, "config": "Adjusted", "alerts": sum(a.rule_id == r for a in adj.alerts)}
                           for r in rules])
        fig = px.bar(df, x="rule", y="alerts", color="config", barmode="group",
                     color_discrete_sequence=["#64748B", "#22D3EE"], title="Alerts by rule")
        charts.show(st, style_fig(fig, 300), "lab_rules")

    st.markdown("**Detection differences between configurations**")
    if comparison.empty:
        st.info("Neither configuration produced alerts for this log.")
    else:
        st.dataframe(comparison, hide_index=True)


def _evaluation(base_cfg: DetectionConfig, adj_cfg: DetectionConfig) -> None:
    labels = load_labels()
    eb = evaluate(analyse_sample_with(base_cfg), labels)
    ea = evaluate(analyse_sample_with(adj_cfg), labels)
    def fmt(v) -> str:
        return f"{v:.2f}" if isinstance(v, float) else str(v)

    metrics = pd.DataFrame([
        {"metric": m, "baseline": fmt(eb[k]), "adjusted": fmt(ea[k])} for m, k in [
            ("True positives", "tp"), ("False positives", "fp"), ("Missed detections (FN)", "fn"),
            ("True negatives", "tn"), ("Precision", "precision"), ("Recall (detection rate)", "recall"),
            ("F1 score", "f1"), ("False-positive rate", "false_positive_rate")]])
    m1, m2 = st.columns([1, 1])
    with m1:
        st.dataframe(metrics, hide_index=True)
        if eb["unlabelled_alerts"] or ea["unlabelled_alerts"]:
            st.caption(f"Alerts not covered by any label - baseline: {len(eb['unlabelled_alerts'])}, "
                       f"adjusted: {len(ea['unlabelled_alerts'])}")
    with m2:
        df = pd.DataFrame([{"outcome": o, "config": c, "count": e[k]}
                           for c, e in (("Baseline", eb), ("Adjusted", ea))
                           for o, k in (("TP", "tp"), ("FP", "fp"), ("FN", "fn"))])
        fig = px.bar(df, x="outcome", y="count", color="config", barmode="group",
                     color_discrete_sequence=["#64748B", "#22D3EE"], title="Controlled test outcomes")
        charts.show(st, style_fig(fig, 280), "lab_eval")

    table = eb["table"][["scenario_id", "scenario", "rule_id", "source_ip", "username", "ground_truth", "outcome"]]
    table = table.rename(columns={"outcome": "baseline_outcome"})
    table["adjusted_outcome"] = ea["table"]["outcome"].values
    table["notes"] = eb["table"]["notes"].values

    def colour(val: str) -> str:
        if val.startswith("TP") or val == "TN":
            return "color: #34D399"
        if val.startswith("FP"):
            return "color: #F97316"
        if val.startswith("FN"):
            return "color: #F43F5E"
        return ""

    st.dataframe(table.style.map(colour, subset=["baseline_outcome", "adjusted_outcome"]), hide_index=True)
    st.session_state["lab_evaluation"] = table
