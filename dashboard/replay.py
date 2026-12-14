"""Page 7 — Live Replay (SIMULATED continuous monitoring)."""
from __future__ import annotations

import time

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

import config
from dashboard import data as D
from dashboard.components import header, kpi, open_investigation, section
from dashboard.theme import RISK_COLORS, RISK_ICONS, SERIES, style_fig
from database import db_manager
from src.replay import ReplayEngine


@st.cache_resource(show_spinner="Preparing replay engine (loading history and baselines)…", max_entries=3)
def _engine(date: str) -> ReplayEngine:
    with db_manager.get_connection() as conn:
        return ReplayEngine(conn, date)


def _mask(ip: str) -> str:
    p = str(ip).split(".")
    return ".".join(p[:3] + ["x"]) if len(p) == 4 else str(ip)


def render() -> None:
    header("Detection Intelligence · Simulation", "Live Replay (simulated)",
           "Replays a stored day event by event through the real scoring pipeline to demonstrate continuous monitoring.")
    st.warning("SIMULATION — this replays stored synthetic events. It is not a live connection to any system.", icon="⏯️")
    a = D.assessments()
    hold = a[a["is_training"] == 0]
    days = sorted(hold["activity_date"].unique()) or sorted(a["activity_date"].unique())
    # default: the holdout day with the highest-risk incident (most interesting demo)
    best = hold.sort_values("risk_score", ascending=False)["activity_date"].iloc[0] if len(hold) else days[-1]
    # deep link: ?day=2026-10-08&hour=6 (ignored when not a known day / valid hour)
    qp = st.query_params
    if str(qp.get("day", "")) in days:
        best = str(qp.get("day"))
    try:
        start_hour = min(24.0, max(0.0, round(float(qp.get("hour", 12)) * 2) / 2))
    except ValueError:
        start_hour = 12.0
    c1, c2, c3 = st.columns([2, 3, 1.4])
    date = c1.selectbox("Day to replay", days, index=days.index(best))
    hour = c2.slider("Replay clock (hour of day)", 0.0, 24.0, start_hour, step=0.5, format="%.1f h")
    play = c3.button("▶ Play full day", type="primary")
    eng = _engine(date)

    kpi_ph, body_ph = st.empty(), st.empty()
    if play:
        alerts: dict[str, float] = {}
        for h in range(5, 25):  # hourly steps; each step re-scores everyone (~1 s)
            _frame(eng, float(h), kpi_ph, body_ph, alerts, interactive=False)
            time.sleep(0.05)
        st.session_state["replay_alerts"] = alerts
    else:
        _frame(eng, hour, kpi_ph, body_ph, {}, interactive=True)


def _frame(eng: ReplayEngine, hour: float, kpi_ph, body_ph, alerts: dict, interactive: bool) -> None:
    scored, part = eng.score_until(hour)
    clock = f"{int(hour):02d}:{int((hour % 1) * 60):02d}"
    with kpi_ph.container():
        c = st.columns(5)
        with c[0]: kpi("Replay clock", clock, eng.date)
        with c[1]: kpi("Events streamed", f"{len(part):,}", f"of {len(eng.day_events):,} that day")
        with c[2]: kpi("Active employees", f"{part['employee_id'].nunique() if len(part) else 0}", "scored so far")
        n_al = int((scored["risk_score"] >= config.ALERT_THRESHOLD).sum()) if len(scored) else 0
        n_inc = int((scored["risk_score"] >= config.INCIDENT_MIN_SCORE).sum()) if len(scored) else 0
        with c[3]: kpi("Open alerts (≥ 60)", f"{n_al}", f"{n_inc} incidents ≥ {config.INCIDENT_MIN_SCORE}",
                       RISK_COLORS["CRITICAL"])
        top = scored["risk_score"].max() if len(scored) else 0
        with c[4]: kpi("Highest risk now", f"{top:.0f}", config.risk_category(top), RISK_COLORS[config.risk_category(top)])
    with body_ph.container():
        if scored.empty:
            st.info("No events yet at this time of day.")
            return
        for r in scored[scored["risk_score"] >= config.ALERT_THRESHOLD].itertuples():
            alerts.setdefault(r.employee_id, hour)
        left, right = st.columns([3, 2])
        with left:
            section("Live risk board (partial-day scores)")
            board = scored.head(15)
            fig = go.Figure(go.Bar(x=board["risk_score"], y=board["name"] + " · " + board["employee_id"], orientation="h",
                                   marker_color=board["risk_category"].map(RISK_COLORS),
                                   text=board["risk_category"].map(lambda c: f"{RISK_ICONS[c]} {c}"), textposition="inside",
                                   customdata=board[["triggered_rules", "ml_score", "rule_score"]].fillna(""),
                                   hovertemplate="%{y}<br>risk <b>%{x:.1f}</b> · ML %{customdata[1]:.0f} · rules "
                                                 "%{customdata[2]:.0f}<br>rules: %{customdata[0]}<extra></extra>"))
            fig.add_vline(x=config.ALERT_THRESHOLD, line=dict(color=RISK_COLORS["CRITICAL"], dash="dot", width=1))
            fig.update_xaxes(range=[0, 100], title="hybrid risk (so far today)")
            fig.update_yaxes(autorange="reversed")
            st.plotly_chart(style_fig(fig, 460, legend=False), width="stretch",
                            key=f"board_{hour}" if not interactive else None)
        with right:
            section("Event stream (latest 14, IPs masked)")
            feed = part.tail(14)[["timestamp", "employee_id", "event_type", "resource_id", "ip_address", "location"]].iloc[::-1]
            feed["ip_address"] = feed["ip_address"].map(_mask)
            feed["timestamp"] = feed["timestamp"].str[11:]
            st.dataframe(feed, hide_index=True, width="stretch", height=300)
            section("Alert log")
            if alerts:
                for e, h in sorted(alerts.items(), key=lambda x: x[1]):
                    st.markdown(f"🔴 **{int(h):02d}:{int((h % 1) * 60):02d}** — `{e}` crossed risk {config.ALERT_THRESHOLD}")
            else:
                st.caption("No employee has crossed the alert threshold yet.")
        if interactive:
            al = scored[scored["risk_score"] >= config.ALERT_THRESHOLD]
            if len(al):
                pick = st.selectbox("Open the full-day investigation for", list(al["employee_id"]))
                if st.button("🔎 Investigate"):
                    open_investigation(pick, eng.date)
