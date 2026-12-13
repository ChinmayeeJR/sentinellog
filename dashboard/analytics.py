"""Page 5 — Analytics & Reports."""
from __future__ import annotations

import io
import json
import zipfile

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

import config
from dashboard import data as D
from dashboard.components import header, section
from dashboard.theme import RISK_COLORS, RISK_ICONS, SEQ_BLUE, SERIES, style_fig
from src.explainability import report_to_markdown, report_to_pdf_bytes


def render() -> None:
    header("Detection Intelligence · Analytics", "Analytics & Reports",
           "Who carries the most risk, which rules fire, how risk trends — and where the engine is wrong.")
    a, hits = D.assessments(), D.rule_hits()
    inc = a[a["risk_score"] >= config.INCIDENT_MIN_SCORE]

    c1, c2 = st.columns(2)
    with c1:
        section("Employee risk comparison — top 15 by peak risk")
        g = a.groupby(["employee_id", "name"]).agg(peak=("risk_score", "max"), mean=("risk_score", "mean"),
                                                   incidents=("risk_score", lambda s: (s >= config.INCIDENT_MIN_SCORE).sum())
                                                   ).reset_index().sort_values("peak", ascending=False).head(15)
        g["cat"] = g["peak"].map(config.risk_category)
        fig = go.Figure(go.Bar(x=g["peak"], y=g["name"] + " · " + g["employee_id"], orientation="h",
                               marker_color=g["cat"].map(RISK_COLORS), text=g["cat"].map(lambda c: f"{RISK_ICONS[c]} {c}"),
                               textposition="inside", customdata=g[["mean", "incidents"]],
                               hovertemplate="%{y}<br>peak risk <b>%{x:.1f}</b><br>mean %{customdata[0]:.1f} · "
                                             "%{customdata[1]} incident days<extra></extra>"))
        fig.update_yaxes(autorange="reversed")
        fig.update_xaxes(range=[0, 100], title="peak hybrid risk")
        st.plotly_chart(style_fig(fig, 430, legend=False), width="stretch")
    with c2:
        section("Department-level risk distribution (incident user-days)")
        d = inc.groupby(["department", "risk_category"]).size().unstack(fill_value=0)
        d = d.loc[d.sum(axis=1).sort_values().index]
        fig = go.Figure()
        for cat in ["MEDIUM", "HIGH", "CRITICAL"]:
            if cat in d:
                fig.add_bar(y=d.index, x=d[cat], orientation="h", name=f"{RISK_ICONS[cat]} {cat}",
                            marker_color=RISK_COLORS[cat], marker_line=dict(color="#111c33", width=2),
                            hovertemplate="%{y}<br>" + cat + ": <b>%{x}</b><extra></extra>")
        fig.update_layout(barmode="stack")
        fig.update_xaxes(title="incident user-days")
        st.plotly_chart(style_fig(fig, 430), width="stretch")

    c1, c2 = st.columns(2)
    with c1:
        section("Most frequently triggered rules")
        rc = hits.groupby(["rule_id", "rule_name"]).agg(n=("rule_id", "size"),
                                                       high=("severity", lambda s: (s == "HIGH").sum())).reset_index()
        rc = rc.sort_values("n")
        fig = go.Figure(go.Bar(x=rc["n"], y=rc["rule_id"] + " · " + rc["rule_name"], orientation="h",
                               marker_color=SERIES[0], text=rc["n"], textposition="outside",
                               customdata=rc["high"], hovertemplate="%{y}<br><b>%{x}</b> hits "
                                                                    "(%{customdata} HIGH)<extra></extra>"))
        fig.update_xaxes(range=[0, rc["n"].max() * 1.15 if len(rc) else 1], title="user-days on which the rule fired")
        st.plotly_chart(style_fig(fig, 340, legend=False), width="stretch")
    with c2:
        section("Anomaly trend — weekly incident user-days")
        w = inc.copy()
        w["week"] = pd.to_datetime(w["activity_date"]).dt.to_period("W").dt.start_time.dt.strftime("%Y-%m-%d")
        wk = w.groupby(["week", "risk_category"]).size().unstack(fill_value=0)
        fig = go.Figure()
        for cat in ["MEDIUM", "HIGH", "CRITICAL"]:
            if cat in wk:
                fig.add_scatter(x=wk.index, y=wk[cat], name=f"{RISK_ICONS[cat]} {cat}", mode="lines+markers",
                                line=dict(color=RISK_COLORS[cat], width=2), marker=dict(size=8))
        fig.update_xaxes(title="week starting")
        st.plotly_chart(style_fig(fig, 340), width="stretch")

    section("Download-volume analysis")
    c1, c2 = st.columns([3, 2])
    with c1:
        daily = D.daily_events()
        fig = go.Figure(go.Bar(x=daily["activity_date"], y=daily["download_mb"] / 1024, marker_color=SERIES[0],
                               hovertemplate="%{x}<br><b>%{y:,.2f} GB</b> downloaded<extra></extra>"))
        fig.update_yaxes(title="GB downloaded per day (all employees)")
        st.plotly_chart(style_fig(fig, 300, legend=False), width="stretch")
    with c2:
        f = a[a["download_mb"] > 0]
        fig = go.Figure()
        for cat in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]:
            s = f[f["risk_category"] == cat]
            fig.add_scatter(x=s["download_mb"], y=s["risk_score"], mode="markers", name=f"{RISK_ICONS[cat]} {cat}",
                            marker=dict(color=RISK_COLORS[cat], size=8, opacity=0.75, line=dict(color="#111c33", width=1)),
                            customdata=s[["employee_id", "activity_date"]],
                            hovertemplate="%{customdata[0]} · %{customdata[1]}<br>%{x:,.0f} MB → risk "
                                          "<b>%{y:.0f}</b><extra></extra>")
        fig.update_xaxes(type="log", dtick=1, title="downloaded MB (log)")
        fig.update_yaxes(title="hybrid risk")
        st.plotly_chart(style_fig(fig, 300), width="stretch")
    st.caption("Large downloads alone do not mean high risk: the engine scores downloads against each employee's own "
               "baseline and combines them with other signals.")

    _false_positive_analysis()
    _exports(a)


def _false_positive_analysis() -> None:
    section("False-positive analysis")
    c1, c2 = st.columns(2)
    with c1:
        st.markdown("**Against synthetic ground truth (holdout, alert threshold "
                    f"{config.ALERT_THRESHOLD})**")
        try:
            from src.evaluation import evaluate
            ev = evaluate(config.ALERT_THRESHOLD, "holdout")
        except FileNotFoundError:
            ev = {}
        if "hybrid" not in ev:
            st.info("No ground truth for this data.")
        else:
            b = ev["benign_unusual"]
            st.markdown(f"- Alerts raised: **{ev['hybrid']['tp'] + ev['hybrid']['fp']}**, of which false positives: "
                        f"**{ev['hybrid']['fp']}** (FPR {ev['hybrid']['false_positive_rate']:.2%})\n"
                        f"- Benign-but-unusual days (travel, overtime, DHCP, large legitimate downloads): "
                        f"**{b['alerted']} of {b['user_days']}** crossed the threshold")
            bt = pd.DataFrame([dict(type=k, user_days=v["n"], alerted=v["alerted"], median_risk=v["median_risk"])
                               for k, v in b["by_type"].items()])
            st.dataframe(bt, hide_index=True, width="stretch")
            if ev["false_positives"]:
                st.dataframe(pd.DataFrame(ev["false_positives"]), hide_index=True, width="stretch")
            st.caption("Benign-unusual days mostly land in MEDIUM: visible to analysts, but below auto-escalation.")
    with c2:
        st.markdown("**Analyst feedback (persisted verdicts)**")
        fb = D.feedback()
        if fb.empty:
            st.info("No analyst verdicts yet — record them on the Investigation page.")
        else:
            latest = fb.drop_duplicates(["employee_id", "activity_date"])
            cnt = latest["verdict"].value_counts()
            fig = go.Figure(go.Bar(x=cnt.index, y=cnt.values, marker_color=SERIES[0], text=cnt.values,
                                   textposition="outside"))
            st.plotly_chart(style_fig(fig, 220, legend=False), width="stretch")
            tp, fp = int(cnt.get("TRUE_POSITIVE", 0)), int(cnt.get("FALSE_POSITIVE", 0))
            if tp + fp:
                st.markdown(f"Analyst-confirmed precision: **{tp / (tp + fp):.0%}** ({tp} TP / {fp} FP).")
            st.dataframe(latest[["created_at", "employee_id", "activity_date", "verdict", "analyst", "notes"]],
                         hide_index=True, width="stretch")


def _exports(a: pd.DataFrame) -> None:
    section("Export reports")
    c1, c2, c3 = st.columns(3)
    cols = ["employee_id", "name", "department", "role", "activity_date", "risk_score", "risk_category", "ml_score",
            "rule_score", "confidence", "confidence_label", "n_rules_triggered", "triggered_rules"]
    c1.download_button("⬇ All risk assessments (CSV)", a[cols].to_csv(index=False).encode("utf-8"),
                       "sentinellog_risk_assessments.csv", "text/csv")
    reps = D.all_reports()
    c2.download_button("⬇ All investigation narratives (CSV)", reps.to_csv(index=False).encode("utf-8"),
                       "sentinellog_investigations.csv", "text/csv")
    n = c3.number_input("Top-N reports as PDF + Markdown (ZIP)", 1, 25, 5)
    if c3.button("Prepare ZIP"):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for r in reps.head(int(n)).itertuples():
                rep = D.report(r.employee_id, r.activity_date)
                stem = f"{r.employee_id}_{r.activity_date}"
                z.writestr(f"{stem}.md", report_to_markdown(rep))
                z.writestr(f"{stem}.pdf", report_to_pdf_bytes(rep))
                z.writestr(f"{stem}.json", json.dumps(rep, indent=2, default=str))
        c3.download_button("⬇ Download ZIP", buf.getvalue(), "sentinellog_top_reports.zip", "application/zip")
