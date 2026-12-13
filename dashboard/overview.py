"""Page 1 — Security Overview."""
from __future__ import annotations

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

import config
from dashboard import data as D
from dashboard.components import header, kpi, open_investigation, section, status_row
from dashboard.theme import ACCENT, RISK_COLORS, RISK_ICONS, RISK_ORDER, SERIES, style_fig
from database import db_manager


def render() -> None:
    header("Security Operations · Overview", "Security Overview",
           "Organisation-wide view of monitored behaviour, detected anomalies and engine health.")
    a, emp, daily, counts = D.assessments(), D.employees(), D.daily_events(), D.counts()
    inc = a[a["risk_score"] >= config.INCIDENT_MIN_SCORE]
    alerts = a[a["risk_score"] >= config.ALERT_THRESHOLD]
    crit = a[a["risk_category"] == "CRITICAL"]
    high_emp = a[a["risk_category"].isin(["HIGH", "CRITICAL"])]["employee_id"].nunique()

    c = st.columns(6)
    with c[0]: kpi("Monitored employees", f"{len(emp):,}", f"{emp['department'].nunique()} departments")
    with c[1]: kpi("Access events", f"{counts['access_logs']:,}", f"{daily['activity_date'].nunique()} days of logs")
    with c[2]: kpi("Anomalies detected", f"{len(inc):,}", f"user-days with risk ≥ {config.INCIDENT_MIN_SCORE}", RISK_COLORS["MEDIUM"])
    with c[3]: kpi("Critical incidents", f"{len(crit):,}", f"{len(alerts)} alerts ≥ {config.ALERT_THRESHOLD}", RISK_COLORS["CRITICAL"])
    with c[4]: kpi("High-risk employees", f"{high_emp}", "≥ 1 HIGH/CRITICAL day", RISK_COLORS["HIGH"])
    with c[5]: kpi("Average risk score", f"{a['risk_score'].mean():.1f}", f"incidents avg {inc['risk_score'].mean():.1f}")

    left, right = st.columns([2, 1])
    with left:
        section("Daily activity trend")
        fig = go.Figure(go.Scatter(x=daily["activity_date"], y=daily["events"], mode="lines", fill="tozeroy",
                                   line=dict(color=SERIES[0], width=2), fillcolor="rgba(51,140,237,0.15)",
                                   name="Access events",
                                   hovertemplate="%{x}<br><b>%{y:,}</b> events<extra></extra>"))
        st.plotly_chart(style_fig(fig, 250, legend=False), width="stretch")
        section("Incidents per day by risk category")
        per = inc.groupby(["activity_date", "risk_category"]).size().unstack(fill_value=0)
        fig = go.Figure()
        for cat in ["MEDIUM", "HIGH", "CRITICAL"]:
            if cat in per:
                fig.add_bar(x=per.index, y=per[cat], name=f"{RISK_ICONS[cat]} {cat}", marker_color=RISK_COLORS[cat],
                            marker_line=dict(color="#111c33", width=1),
                            hovertemplate=f"%{{x}}<br>{cat}: <b>%{{y}}</b><extra></extra>")
        fig.update_layout(barmode="stack")
        st.plotly_chart(style_fig(fig, 250), width="stretch")
    with right:
        section("Risk distribution (all user-days)")
        cnt = a["risk_category"].value_counts().reindex(RISK_ORDER, fill_value=0)
        fig = go.Figure(go.Bar(y=[f"{RISK_ICONS[k]} {k}" for k in cnt.index], x=cnt.values, orientation="h",
                               marker_color=[RISK_COLORS[k] for k in cnt.index], text=[f"{v:,}" for v in cnt.values],
                               textposition="outside", textfont=dict(color="#e6edf7"),
                               hovertemplate="%{y}: <b>%{x:,}</b> user-days<extra></extra>"))
        import math
        fig.update_xaxes(type="log", title="user-days (log scale)", dtick=1,
                         range=[0, math.log10(max(cnt.max(), 10) * 4)])
        fig.update_yaxes(autorange="reversed")
        st.plotly_chart(style_fig(fig, 250, legend=False), width="stretch")
        section("Detection engine status")
        render_status()

    section("Recent suspicious activity (HIGH / CRITICAL, newest first)")
    recent = alerts.sort_values(["activity_date", "risk_score"], ascending=[False, False]).head(8)
    if recent.empty:
        st.info("No alerts at the current threshold.")
    for r in recent.itertuples():
        cols = st.columns([1.1, 2.2, 1.6, 1, 1.1, 2.6, 1])
        cols[0].markdown(f"**{r.activity_date}**")
        cols[1].markdown(f"{r.name} · `{r.employee_id}`")
        cols[2].markdown(f"{r.department}")
        cols[3].markdown(f"**{r.risk_score:.0f}**")
        cols[4].markdown(f'<span class="sl-badge" style="--bc:{RISK_COLORS[r.risk_category]}">'
                         f'{RISK_ICONS[r.risk_category]} {r.risk_category}</span>', unsafe_allow_html=True)
        cols[5].markdown(f"rules: `{r.triggered_rules or '—'}` · conf {r.confidence_label}")
        if cols[6].button("Investigate", key=f"ov_{r.employee_id}_{r.activity_date}"):
            open_investigation(r.employee_id, r.activity_date)


def render_status() -> None:
    m = D.active_model()
    runs = D.runs()
    rules = D.rules_catalogue()
    integ = db_manager.integrity_report()
    status_row("Isolation Forest", m is not None,
               f"{m['model_version']} trained {str(m['trained_at'])[:16]}" if m is not None else "no active model")
    status_row("Rule engine", int(rules["enabled"].sum()) > 0, f"{int(rules['enabled'].sum())}/9 rules enabled")
    last = runs.iloc[0] if len(runs) else None
    status_row("Last pipeline run", last is not None and last["status"] == "OK",
               f"{last['run_id']} · {str(last['finished_at'])[:16]}" if last is not None else "never")
    status_row("Database integrity", bool(integ["ok"]),
               f"FK violations {integ['foreign_key_violations']}, unscored days {integ['features_without_assessment']}")
    status_row("Data source", True, "Synthetic event stream (simulated)")
