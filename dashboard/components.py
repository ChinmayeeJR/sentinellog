"""dashboard/components.py — reusable UI building blocks."""
from __future__ import annotations

import html

import streamlit as st

from dashboard.theme import ACCENT, INK_2, RISK_COLORS, badge


def header(eyebrow: str, title: str, subtitle: str = "") -> None:
    st.markdown(f'<div class="sl-eyebrow">{html.escape(eyebrow)}</div>'
                f'<div class="sl-title">{html.escape(title)}</div>'
                f'<div class="sl-sub">{html.escape(subtitle)}</div>', unsafe_allow_html=True)
    synthetic_banner()


def synthetic_banner() -> None:
    st.markdown('<div class="sl-banner">🧪 <b>Prototype on synthetic data.</b> Employees, IP addresses and events are '
                'simulated; SentinelLog is not connected to any real company system. Scores are decision support for '
                'human analysts, not verdicts.</div>', unsafe_allow_html=True)


def kpi(label: str, value: str, note: str = "", color: str = ACCENT) -> None:
    st.markdown(f'<div class="sl-card"><div class="sl-kpi-label">{html.escape(label)}</div>'
                f'<div class="sl-kpi-value">{html.escape(value)}</div>'
                f'<div class="sl-kpi-note">{html.escape(note)}</div>'
                f'<div class="sl-kpi-bar" style="--kc:{color}"></div></div>', unsafe_allow_html=True)


def section(title: str) -> None:
    st.markdown(f'<div class="sl-section">{html.escape(title)}</div>', unsafe_allow_html=True)


def evidence_card(rule_id: str, name: str, severity: str, contribution: float, condition: str, evidence: str) -> None:
    color = RISK_COLORS["CRITICAL"] if severity == "HIGH" else RISK_COLORS["MEDIUM"]
    st.markdown(
        f'<div class="sl-evidence" style="--bc:{color}"><b>{html.escape(rule_id)} · {html.escape(name)}</b> '
        f'&nbsp;<span class="sl-badge" style="--bc:{color}">{html.escape(severity)}</span> '
        f'<span style="color:{INK_2};font-size:.8rem">+{contribution:.0f} pts</span><br>'
        f'<span style="font-size:.88rem">{html.escape(evidence)}</span><br>'
        f'<span class="cond">trigger: {html.escape(condition)}</span></div>', unsafe_allow_html=True)


def risk_badge(category: str) -> None:
    st.markdown(badge(category), unsafe_allow_html=True)


def status_row(label: str, ok: bool, detail: str) -> None:
    c = RISK_COLORS["LOW"] if ok else RISK_COLORS["CRITICAL"]
    icon = "✔" if ok else "✖"
    st.markdown(f'<div style="padding:4px 0"><span class="sl-status-dot" style="background:{c}"></span>'
                f'<b>{icon} {html.escape(label)}</b> <span style="color:{INK_2}">— {html.escape(detail)}</span></div>',
                unsafe_allow_html=True)


def open_investigation(employee_id: str, activity_date: str) -> None:
    """Navigate to the investigation page for a user-day."""
    st.session_state["inv_employee"] = employee_id
    st.session_state["inv_date"] = activity_date
    from dashboard import nav
    st.switch_page(nav.PAGES["investigation"])
