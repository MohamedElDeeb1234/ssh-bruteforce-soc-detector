"""Visual theme: CSS, KPI cards, severity badges and the Plotly layout."""

from __future__ import annotations

import html

import streamlit as st

SEVERITY_COLOURS = {"Critical": "#F43F5E", "High": "#F97316", "Medium": "#EAB308", "Low": "#38BDF8"}
RESULT_COLOURS = {"Success": "#34D399", "Failure": "#F87171"}
ACCENT = "#22D3EE"
SERIES = ["#22D3EE", "#3B82F6", "#A78BFA", "#34D399", "#F59E0B", "#F472B6"]

CSS = """
<style>
.block-container {padding-top: 3.2rem; padding-bottom: 2rem; max-width: 1400px;}
[data-testid="stSidebar"] {background: #0E1729; border-right: 1px solid #1E2A44;}
h1, h2, h3 {letter-spacing: .2px;}
.soc-header {display:flex; align-items:center; justify-content:space-between; margin-bottom:.6rem;}
.soc-title {font-size:1.65rem; font-weight:700; color:#F1F5F9; margin:0;}
.soc-sub {color:#94A3B8; font-size:.9rem; margin-top:.15rem;}
.soc-chip {display:inline-block; padding:.18rem .6rem; border-radius:999px; font-size:.75rem;
           border:1px solid #1E3A5F; color:#7DD3FC; background:#0C1E33;}
.kpi-card {background: linear-gradient(180deg,#111C31 0%,#0E182B 100%); border:1px solid #1E2A44;
           border-radius:12px; padding:14px 16px; height:100%;}
.kpi-label {color:#94A3B8; font-size:.78rem; text-transform:uppercase; letter-spacing:.06em;}
.kpi-value {color:#F8FAFC; font-size:1.75rem; font-weight:700; line-height:1.2; margin-top:4px;}
.kpi-foot {color:#64748B; font-size:.75rem; margin-top:2px;}
.kpi-card.accent {border-left:3px solid #22D3EE;}
.kpi-card.danger {border-left:3px solid #F43F5E;}
.kpi-card.warn {border-left:3px solid #F97316;}
.kpi-card.ok {border-left:3px solid #34D399;}
.sev {display:inline-block; padding:.1rem .55rem; border-radius:6px; font-weight:600; font-size:.78rem; color:#0B1220;}
.panel {background:#0F192D; border:1px solid #1E2A44; border-radius:12px; padding:14px 18px; margin-bottom:10px;}
.panel h4 {margin:0 0 .4rem 0; color:#E2E8F0; font-size:1rem;}
.muted {color:#94A3B8; font-size:.85rem;}
.factor-row {display:flex; justify-content:space-between; border-bottom:1px dashed #1E2A44; padding:4px 0; font-size:.88rem;}
.disclaimer {border-left:3px solid #22D3EE; background:#0C1E33; padding:8px 12px; border-radius:6px;
             color:#BAE6FD; font-size:.84rem; margin:6px 0 12px 0;}
code, pre {font-size:.8rem !important;}
</style>
"""


def apply_theme() -> None:
    st.markdown(CSS, unsafe_allow_html=True)


def page_header(title: str, subtitle: str, chip: str | None = None) -> None:
    chip_html = f"<span class='soc-chip'>{html.escape(chip)}</span>" if chip else ""
    st.markdown(
        f"<div class='soc-header'><div><p class='soc-title'>{html.escape(title)}</p>"
        f"<div class='soc-sub'>{html.escape(subtitle)}</div></div>{chip_html}</div>",
        unsafe_allow_html=True)


def kpi_card(label: str, value, foot: str = "", tone: str = "accent") -> None:
    st.markdown(
        f"<div class='kpi-card {tone}'><div class='kpi-label'>{html.escape(label)}</div>"
        f"<div class='kpi-value'>{html.escape(str(value))}</div>"
        f"<div class='kpi-foot'>{html.escape(foot)}</div></div>", unsafe_allow_html=True)


def severity_badge(severity: str, score: int | None = None) -> str:
    colour = SEVERITY_COLOURS.get(severity, "#64748B")
    text = f"{severity} {score}/100" if score is not None else severity
    return f"<span class='sev' style='background:{colour}'>{html.escape(text)}</span>"


def disclaimer(text: str) -> None:
    st.markdown(f"<div class='disclaimer'>{html.escape(text)}</div>", unsafe_allow_html=True)


def style_fig(fig, height: int = 320):
    fig.update_layout(
        template="plotly_dark", height=height, margin=dict(l=10, r=10, t=40, b=10),
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#CBD5E1", size=12), title_font=dict(size=14, color="#E2E8F0"),
        legend=dict(bgcolor="rgba(0,0,0,0)", orientation="h", yanchor="top", y=-0.22, title_text=""),
    )
    fig.update_xaxes(gridcolor="#1E2A44", zerolinecolor="#1E2A44")
    fig.update_yaxes(gridcolor="#1E2A44", zerolinecolor="#1E2A44")
    return fig
