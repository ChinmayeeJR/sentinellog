"""Page 2 — Incident Queue: every elevated user-day ranked by hybrid risk."""
from __future__ import annotations

import pandas as pd
import streamlit as st

import config
from dashboard import data as D
from dashboard.components import header, open_investigation, section
from dashboard.theme import RISK_ICONS, RISK_ORDER


def render() -> None:
    header("Security Operations · Triage", "Incident Queue",
           "Every user-day at or above the incident threshold, ranked by hybrid risk. Select a row to investigate.")
    a = D.assessments()
    fb = D.feedback()
    latest_fb = fb.drop_duplicates(["employee_id", "activity_date"]).set_index(["employee_id", "activity_date"])["verdict"] \
        if len(fb) else pd.Series(dtype=object)

    f1, f2, f3, f4, f5 = st.columns([2.2, 2, 2, 1.6, 1.6])
    q = f1.text_input("Search employee / ID", placeholder="e.g. EMP023 or Kavya", max_chars=60)
    cats = f2.multiselect("Risk category", RISK_ORDER, default=["CRITICAL", "HIGH", "MEDIUM"])
    depts = f3.multiselect("Department", sorted(a["department"].unique()))
    min_score = f4.slider("Min risk", 0, 100, config.INCIDENT_MIN_SCORE)
    conf = f5.multiselect("Confidence", ["HIGH", "MEDIUM", "LOW"], default=["HIGH", "MEDIUM", "LOW"])
    d1, d2, d3 = st.columns([2, 2, 4])
    dmin, dmax = pd.to_datetime(a["activity_date"]).min().date(), pd.to_datetime(a["activity_date"]).max().date()
    dr = d1.date_input("Detection date range", (dmin, dmax), min_value=dmin, max_value=dmax)
    window = d2.selectbox("Window", ["All days", "Holdout window only", "Training window only"])
    hide_fp = d3.checkbox("Hide user-days an analyst marked FALSE_POSITIVE", value=False)

    v = a[(a["risk_score"] >= min_score) & a["risk_category"].isin(cats) & a["confidence_label"].isin(conf)]
    if depts:
        v = v[v["department"].isin(depts)]
    if q:
        ql = q.strip().lower()
        v = v[v["employee_id"].str.lower().str.contains(ql, regex=False) | v["name"].str.lower().str.contains(ql, regex=False)]
    if isinstance(dr, tuple) and len(dr) == 2:
        v = v[(v["activity_date"] >= str(dr[0])) & (v["activity_date"] <= str(dr[1]))]
    if window.startswith("Holdout"):
        v = v[v["is_training"] == 0]
    elif window.startswith("Training"):
        v = v[v["is_training"] == 1]
    v = v.copy()
    v["analyst_verdict"] = [latest_fb.get((e, d), "") for e, d in zip(v["employee_id"], v["activity_date"])] \
        if len(latest_fb) else ""
    if hide_fp:
        v = v[v["analyst_verdict"] != "FALSE_POSITIVE"]
    v = v.sort_values(["risk_score", "confidence"], ascending=False)

    table = pd.DataFrame({
        "Employee ID": v["employee_id"], "Employee": v["name"], "Department": v["department"],
        "Risk": v["risk_score"].round(1), "Category": v["risk_category"].map(lambda c: f"{RISK_ICONS[c]} {c}"),
        "Confidence": v["confidence"].round(0), "Conf.": v["confidence_label"], "Detected": v["activity_date"],
        "Rules": v["n_rules_triggered"], "Triggered": v["triggered_rules"], "ML": v["ml_score"].round(0),
        "Rule score": v["rule_score"].round(0), "Verdict": v["analyst_verdict"],
    }).reset_index(drop=True)

    section(f"{len(table):,} incidents")
    ev = st.dataframe(
        table, hide_index=True, height=520, on_select="rerun", selection_mode="single-row", width="stretch",
        column_config={
            "Risk": st.column_config.ProgressColumn("Risk", min_value=0, max_value=100, format="%.1f"),
            "Confidence": st.column_config.NumberColumn("Confidence %", format="%d"),
            "Rules": st.column_config.NumberColumn("# rules", help="Number of the 9 rules that fired"),
            "ML": st.column_config.NumberColumn("ML score", format="%d"),
        })
    sel = ev.selection.rows if ev and ev.selection else []
    c1, c2, _ = st.columns([2, 2, 4])
    if sel:
        row = table.iloc[sel[0]]
        c1.success(f"Selected {row['Employee']} · {row['Detected']} · risk {row['Risk']}")
        if c2.button("🔎 Open investigation", type="primary"):
            open_investigation(row["Employee ID"], row["Detected"])
    else:
        c1.caption("Select a row (click its left edge) to open the investigation.")
    st.download_button("⬇ Export queue (CSV)", table.to_csv(index=False).encode("utf-8"),
                       file_name="sentinellog_incident_queue.csv", mime="text/csv")
