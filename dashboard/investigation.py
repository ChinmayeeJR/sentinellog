"""Page 3 — Employee Investigation: evidence, narrative, history and actions for one user-day."""
from __future__ import annotations

import html
import json
from datetime import datetime, timedelta

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

import config
from dashboard import data as D
from dashboard.auth_ui import current_user
from dashboard.components import evidence_card, header, kpi, section
from dashboard.theme import (CONF_COLORS, INK_2, RISK_COLORS, RISK_ICONS, SEQ_BLUE, SERIES, badge,
                             style_fig)
from database import db_manager
from src.baseline import behaviour_drift
from src.explainability import report_to_markdown, report_to_pdf_bytes


@st.cache_data(show_spinner=False, max_entries=64)
def _pdf(report_json: str) -> bytes:
    return report_to_pdf_bytes(json.loads(report_json))


def _mask_ip(ip: str) -> str:
    parts = str(ip).split(".")
    return ".".join(parts[:3] + ["x"]) if len(parts) == 4 else str(ip)


def _pick_target(a: pd.DataFrame) -> tuple[str, str]:
    inc = a[a["risk_score"] >= config.INCIDENT_MIN_SCORE].sort_values("risk_score", ascending=False)
    # deep link: ?employee=EMP023&date=2026-10-27 (validated against known ids/dates below)
    qp = st.query_params
    if "inv_employee" not in st.session_state and qp.get("employee"):
        st.session_state["inv_employee"] = str(qp.get("employee"))[:16].upper()
        if qp.get("date"):
            st.session_state["inv_date"] = str(qp.get("date"))[:10]
    emp = st.session_state.get("inv_employee") or (inc["employee_id"].iloc[0] if len(inc) else a["employee_id"].iloc[0])
    emps = D.employees()
    labels = {r.employee_id: f"{r.employee_id} · {r.name} ({r.role})" for r in emps.itertuples()}
    ids = list(labels)
    c1, c2, c3 = st.columns([2.5, 2, 1.5])
    emp = c1.selectbox("Employee", ids, index=ids.index(emp) if emp in ids else 0, format_func=labels.get)
    days = a[a["employee_id"] == emp].sort_values("activity_date")
    only_inc = c3.toggle("Incidents only", value=True)
    pool = days[days["risk_score"] >= config.INCIDENT_MIN_SCORE] if only_inc else days
    if pool.empty:
        pool = days
    opts = list(pool["activity_date"])
    want = st.session_state.get("inv_date")
    default = opts.index(want) if want in opts else (int(pool["risk_score"].values.argmax()) if len(pool) else 0)
    fmt = {r.activity_date: f"{r.activity_date} · risk {r.risk_score:.0f} {RISK_ICONS[r.risk_category]} {r.risk_category}"
           for r in pool.itertuples()}
    date = c2.selectbox("User-day", opts, index=default, format_func=fmt.get)
    st.session_state["inv_employee"], st.session_state["inv_date"] = emp, date
    return emp, date


def render() -> None:
    header("Security Operations · Investigation", "Employee Investigation",
           "Why was this user-day flagged, how does it compare with normal behaviour, and what should happen next?")
    a = D.assessments()
    emp_id, date = _pick_target(a)
    row = a[(a["employee_id"] == emp_id) & (a["activity_date"] == date)].iloc[0]
    emp = D.employees().set_index("employee_id").loc[emp_id]
    feats = D.features()
    frow = feats[(feats["employee_id"] == emp_id) & (feats["activity_date"] == date)].iloc[0]
    report = D.report(emp_id, date)
    if report is None:  # LOW-risk day: build the same report on demand (deterministic)
        report = _build_on_demand(emp_id, date)

    # ---- profile + scores -------------------------------------------------
    p, s = st.columns([1.25, 3])
    with p:
        st.markdown(
            f'<div class="sl-card"><div class="sl-kpi-label">Employee profile</div>'
            f'<div style="font-size:1.2rem;font-weight:700;margin-top:4px">{html.escape(emp["name"])}</div>'
            f'<div style="color:{INK_2};font-size:.85rem">{emp_id} · {html.escape(emp["role"])}<br>'
            f'{html.escape(emp["department"])} · {html.escape(str(emp["office"]))}<br>'
            f'Schedule {int(emp["schedule_start"] or 9):02d}:00–{int(emp["schedule_end"] or 18):02d}:00 · '
            f'hired {emp["hire_date"]}</div><div style="margin-top:8px">{badge(row["risk_category"])}</div></div>',
            unsafe_allow_html=True)
    with s:
        c = st.columns(4)
        with c[0]: kpi("Hybrid risk", f"{row['risk_score']:.1f}", f"{row['risk_category']} · {date}", RISK_COLORS[row["risk_category"]])
        with c[1]: kpi("ML anomaly score", f"{row['ml_score']:.0f}", f"+{row['ml_contribution']:.1f} pts · model {row['model_version']}", SERIES[0])
        with c[2]: kpi("Rule score", f"{row['rule_score']:.0f}", f"+{row['rule_contribution']:.1f} pts · {row['n_rules_triggered']}/9 rules", SERIES[1])
        with c[3]: kpi("Confidence", f"{row['confidence']:.0f}%", f"{row['confidence_label']} · families: {row['signal_families'] or 'none'}",
                       CONF_COLORS[row["confidence_label"]])
        fig = go.Figure()
        fig.add_bar(y=["Risk"], x=[row["ml_contribution"]], orientation="h", name="ML contribution (0.5 × ML)",
                    marker_color=SERIES[0], text=[f"ML {row['ml_contribution']:.1f}"], textposition="inside",
                    hovertemplate="ML contribution: <b>%{x:.1f}</b><extra></extra>")
        fig.add_bar(y=["Risk"], x=[row["rule_contribution"]], orientation="h", name="Rule contribution (0.5 × Rules)",
                    marker_color=SERIES[1], text=[f"Rules {row['rule_contribution']:.1f}"], textposition="inside",
                    hovertemplate="Rule contribution: <b>%{x:.1f}</b><extra></extra>")
        for b, lab in ((30, "MEDIUM"), (60, "HIGH"), (80, "CRITICAL")):
            fig.add_vline(x=b, line=dict(color=RISK_COLORS[lab], width=1, dash="dot"))
        fig.update_layout(barmode="stack", xaxis=dict(range=[0, 100], title="hybrid risk score"),
                          legend_traceorder="normal")
        st.plotly_chart(style_fig(fig, 150), width="stretch")

    tabs = st.tabs(["🧾 Evidence", "📝 Narrative & actions", "📈 Behaviour vs baseline", "🕒 Timeline & access",
                    "⬇ Downloads", "🧭 Drift & role", "🗂 Incident history", "✅ Feedback & export"])
    with tabs[0]:
        _evidence(report)
    with tabs[1]:
        section("Investigation narrative (deterministic, evidence-backed)")
        st.markdown(f'<div class="sl-narrative">{html.escape(report["narrative"])}</div>', unsafe_allow_html=True)
        section("Recommended analyst actions")
        for i, act in enumerate(report["recommended_actions"], 1):
            st.markdown(f"{i}. {act}")
    with tabs[2]:
        _baseline(report, feats, emp_id, date)
    with tabs[3]:
        _timeline(emp_id, date, frow)
    with tabs[4]:
        _downloads(emp_id, date, feats)
    with tabs[5]:
        _drift_role(feats, emp_id, emp, frow)
    with tabs[6]:
        _history(a, emp_id, date, row)
    with tabs[7]:
        _feedback_export(emp_id, date, report)


def _build_on_demand(emp_id: str, date: str) -> dict:
    from src import anomaly_detection as ad
    from src.explainability import build_report
    with db_manager.get_connection() as conn:
        bundle = ad.load_active(conn)
        feat = pd.read_sql_query("SELECT * FROM user_day_features WHERE employee_id=? AND activity_date=?",
                                 conn, params=(emp_id, date)).iloc[0].to_dict()
        ass = pd.read_sql_query("SELECT * FROM risk_assessments WHERE employee_id=? AND activity_date=?",
                                conn, params=(emp_id, date)).iloc[0].to_dict()
        pred = pd.read_sql_query("SELECT * FROM model_predictions WHERE employee_id=? AND activity_date=?",
                                 conn, params=(emp_id, date)).iloc[0].to_dict()
        hits = pd.read_sql_query("SELECT h.*, d.name AS rule_name, d.family FROM rule_hits h JOIN detection_rules d "
                                 "USING(rule_id) WHERE employee_id=? AND activity_date=?", conn, params=(emp_id, date))
        e = pd.read_sql_query("SELECT * FROM employees WHERE employee_id=?", conn, params=(emp_id,)).iloc[0].to_dict()
    return build_report(e, feat, ass, hits.to_dict("records"), pred, ad.top_model_drivers(bundle, feat))


def _evidence(report: dict) -> None:
    left, right = st.columns([3, 2])
    with left:
        section(f"Triggered rules ({len(report['triggered_rules'])} of 9)")
        if not report["triggered_rules"]:
            st.info("No rule fired for this user-day.")
        for h in report["triggered_rules"]:
            evidence_card(h["rule_id"], h["rule_name"], h["severity"], h["contribution"], h["condition"], h["evidence"])
    with right:
        section("ML anomaly contribution")
        m = report["model"]
        st.markdown(f"Model **{m['version']}** scored this day **{report['risk']['ml_score']:.0f}/100** — "
                    f"**{'beyond' if m['beyond_boundary'] else 'within'}** the Isolation Forest decision boundary "
                    f"(decision score {float(m['decision_score'] or 0):+.4f}; negative = anomalous).")
        if m["top_drivers"]:
            d = pd.DataFrame(m["top_drivers"])
            fig = go.Figure(go.Bar(x=d["deviation"].abs(), y=d["feature"], orientation="h", marker_color=SERIES[0],
                                   customdata=d[["value", "training_median"]],
                                   hovertemplate="%{y}<br>value %{customdata[0]} vs training median %{customdata[1]}"
                                                 "<br>distance <b>%{x:.1f}</b><extra></extra>"))
            fig.update_yaxes(autorange="reversed")
            fig.update_xaxes(title="standardised distance from training population")
            st.plotly_chart(style_fig(fig, 240, legend=False), width="stretch")
            st.caption("Inputs furthest from the training population — a transparent approximation of what made "
                       "this day easy to isolate (Isolation Forest has no exact per-feature attribution).")
        section("Confidence breakdown")
        cf = report["confidence"]
        st.markdown(f"- **Signal agreement** {cf['agreement']:.2f} — families: {', '.join(cf['families']) or 'none'}\n"
                    f"- **ML ↔ rule concordance** {cf['concordance']:.2f}\n"
                    f"- **Baseline reliability** {cf['reliability']:.2f} ({cf['history_days']} prior days)\n\n"
                    f"`confidence = 100 × (0.5·agreement + 0.25·concordance + 0.25·reliability)` = **{cf['score']:.0f}%**")


def _baseline(report: dict, feats: pd.DataFrame, emp_id: str, date: str) -> None:
    comp = pd.DataFrame(report["behaviour_comparison"])
    left, right = st.columns([3, 2])
    with left:
        section("Today vs personal baseline (prior 30 active days, median + MAD)")
        show = comp.rename(columns={"label": "Signal", "today": "Today", "personal_median": "Personal median",
                                    "robust_z": "Robust z", "peer_z": "Role peer z", "ratio": "× median"})
        st.dataframe(show[["Signal", "Today", "Personal median", "× median", "Robust z", "Role peer z"]],
                     hide_index=True, width="stretch")
    with right:
        section("Robust z-score per signal")
        z = comp.dropna(subset=["robust_z"])
        fig = go.Figure(go.Bar(x=z["robust_z"], y=z["label"], orientation="h",
                               marker_color=[RISK_COLORS["CRITICAL"] if abs(v) >= 3.5 else SERIES[0] for v in z["robust_z"]],
                               hovertemplate="%{y}: z = <b>%{x:.1f}</b><extra></extra>"))
        fig.add_vline(x=3.5, line=dict(color=RISK_COLORS["MEDIUM"], dash="dot", width=1))
        fig.update_yaxes(autorange="reversed")
        st.plotly_chart(style_fig(fig, 300, legend=False), width="stretch")
        st.caption("Red bars exceed the R1/R6/R9 trigger level (z ≥ 3.5). z is clipped at ±25.")
    section("Historical behaviour — 45 days around this user-day")
    hist = feats[feats["employee_id"] == emp_id].sort_values("activity_date")
    d0 = (datetime.fromisoformat(date) - timedelta(days=35)).strftime("%Y-%m-%d")
    d1 = (datetime.fromisoformat(date) + timedelta(days=10)).strftime("%Y-%m-%d")
    hist = hist[(hist["activity_date"] >= d0) & (hist["activity_date"] <= d1)]
    metric = st.radio("Signal", ["download_mb", "upload_mb", "total_events", "after_hours_events", "sensitive_accesses",
                                 "failed_logins"], horizontal=True)
    fig = go.Figure()
    fig.add_scatter(x=hist["activity_date"], y=hist[metric], mode="lines+markers", name=metric,
                    line=dict(color=SERIES[0], width=2), marker=dict(size=8, line=dict(color="#111c33", width=2)),
                    hovertemplate="%{x}<br><b>%{y:,.1f}</b><extra></extra>")
    if f"{metric}_med" in hist:
        fig.add_scatter(x=hist["activity_date"], y=hist[f"{metric}_med"], mode="lines", name="rolling personal median",
                        line=dict(color=SERIES[2], width=2, dash="dash"))
    fig.add_vline(x=date, line=dict(color=RISK_COLORS["CRITICAL"], width=1.5, dash="dot"))
    st.plotly_chart(style_fig(fig, 280), width="stretch")


def _timeline(emp_id: str, date: str, frow: pd.Series) -> None:
    nxt = (datetime.fromisoformat(date) + timedelta(days=1)).strftime("%Y-%m-%d")
    ev = D.employee_events(emp_id, date, nxt)
    if ev.empty:
        st.info("No events.")
        return
    ev["time"] = pd.to_datetime(ev["timestamp"])
    ev["mb"] = ev["bytes_transferred"] / 1048576
    section(f"Activity timeline — {len(ev):,} events on {date} (times in {config.TIMEZONE_LABEL})")
    order = ["LOGIN_FAILED", "ACCESS_DENIED", "LOGIN", "LOGOUT", "FILE_ACCESS", "DB_QUERY", "BI_VIEW", "API_CALL",
             "DOWNLOAD", "UPLOAD"]
    sens = ev["sensitivity"].isin(list(config.SENSITIVE_LEVELS))
    fig = go.Figure()
    for flag, name, color, sym in ((False, "public / internal resource", SERIES[0], "circle"),
                                   (True, "confidential / restricted resource", SERIES[1], "diamond")):
        sub = ev[sens == flag]
        fig.add_scatter(x=sub["time"], y=sub["event_type"], mode="markers", name=name,
                        marker=dict(color=color, symbol=sym, size=(4 + sub["mb"].clip(0, 400) ** 0.5).clip(8, 26),
                                    line=dict(color="#111c33", width=1.5), opacity=0.9),
                        customdata=sub[["resource_id", "mb", "location", "status"]].fillna("-"),
                        hovertemplate="%{x|%H:%M:%S} · %{y}<br>%{customdata[0]}<br>%{customdata[1]:.1f} MB · "
                                      "%{customdata[2]} · %{customdata[3]}<extra></extra>")
    fig.update_yaxes(categoryorder="array", categoryarray=order[::-1])
    st.plotly_chart(style_fig(fig, 360), width="stretch")
    st.caption("Marker size grows with bytes transferred.")
    c1, c2 = st.columns(2)
    with c1:
        section("IP addresses & locations (last octet masked)")
        new_ips = set(str(frow.get("new_ips") or "").split(";")) - {""}
        new_locs = set(str(frow.get("new_locations") or "").split(";")) - {""}
        ips = ev.groupby(["ip_address", "location"]).agg(events=("event_id", "count"), first=("timestamp", "min"),
                                                        last=("timestamp", "max")).reset_index()
        ips["first-time IP"] = ips["ip_address"].isin(new_ips).map({True: "🆕 yes", False: ""})
        ips["first-time location"] = ips["location"].isin(new_locs).map({True: "🆕 yes", False: ""})
        ips["ip_address"] = ips["ip_address"].map(_mask_ip)
        st.dataframe(ips, hide_index=True, width="stretch")
    with c2:
        section("Resources accessed")
        res = ev[ev["resource_id"].notna()].groupby(["resource_id", "sensitivity"]).agg(
            events=("event_id", "count"), mb=("mb", "sum")).reset_index().sort_values("events", ascending=False)
        oor = set(str(frow.get("out_of_role_resource_list") or "").split(";")) - {""}
        newr = set(str(frow.get("new_resources") or "").split(";")) - {""}
        res["outside role"] = res["resource_id"].isin(oor).map({True: "⚠ yes", False: ""})
        res["first-time"] = res["resource_id"].isin(newr).map({True: "🆕 yes", False: ""})
        res["mb"] = res["mb"].round(1)
        st.dataframe(res, hide_index=True, width="stretch")
    with st.expander("Raw events (evidence)"):
        raw = ev[["timestamp", "event_type", "resource_id", "sensitivity", "ip_address", "location", "status", "mb"]].copy()
        raw["ip_address"] = raw["ip_address"].map(_mask_ip)
        st.dataframe(raw, hide_index=True, width="stretch", height=300)


def _downloads(emp_id: str, date: str, feats: pd.DataFrame) -> None:
    nxt = (datetime.fromisoformat(date) + timedelta(days=1)).strftime("%Y-%m-%d")
    ev = D.employee_events(emp_id, date, nxt)
    tr = ev[ev["event_type"].isin(["DOWNLOAD", "UPLOAD"])].copy()
    c1, c2 = st.columns(2)
    with c1:
        section("Data transferred by resource on this day")
        if tr.empty:
            st.info("No downloads or uploads.")
        else:
            tr["mb"] = tr["bytes_transferred"] / 1048576
            g = tr.groupby(["resource_id", "event_type"])["mb"].sum().unstack(fill_value=0)
            fig = go.Figure()
            for i, col in enumerate(["DOWNLOAD", "UPLOAD"]):
                if col in g:
                    fig.add_bar(y=g.index, x=g[col], orientation="h", name=col.title(), marker_color=SERIES[i],
                                hovertemplate="%{y}<br>" + col.lower() + " <b>%{x:,.1f} MB</b><extra></extra>")
            fig.update_layout(barmode="group")
            fig.update_xaxes(title="MB")
            st.plotly_chart(style_fig(fig, 320), width="stretch")
    with c2:
        section("Daily download volume — full history")
        h = feats[feats["employee_id"] == emp_id].sort_values("activity_date")
        fig = go.Figure(go.Bar(x=h["activity_date"], y=h["download_mb"],
                               marker_color=[RISK_COLORS["CRITICAL"] if d == date else SERIES[0] for d in h["activity_date"]],
                               hovertemplate="%{x}<br><b>%{y:,.1f} MB</b><extra></extra>"))
        fig.update_yaxes(type="log", dtick=1, title="MB (log)")
        st.plotly_chart(style_fig(fig, 320, legend=False), width="stretch")
        st.caption("The investigated day is highlighted in red.")


def _drift_role(feats: pd.DataFrame, emp_id: str, emp: pd.Series, frow: pd.Series) -> None:
    snaps = D.baselines()
    c1, c2 = st.columns(2)
    with c1:
        section(f"Behavioural drift — last {config.DRIFT_RECENT_DAYS} days vs training baseline")
        dr = behaviour_drift(feats, emp_id, snaps)
        if dr.empty:
            st.info("No baseline snapshot for this employee.")
        else:
            dr["status"] = dr["drifting"].map({True: "⚠ drifting", False: "stable"})
            st.dataframe(dr.drop(columns=["drifting"]), hide_index=True, width="stretch")
            st.caption(f"Shift measured in robust-z units of the training baseline; |shift| ≥ {config.DRIFT_Z_THRESHOLD} "
                       "is flagged. Gradual drift can indicate a changing role — or slow-and-low data collection.")
    with c2:
        section(f"Role comparison — {emp['role']} peers (training window)")
        role = snaps[(snaps["scope"] == "role") & (snaps["scope_id"] == emp["role"])].set_index("feature")
        me = snaps[(snaps["scope"] == "employee") & (snaps["scope_id"] == emp_id)].set_index("feature")
        rows = []
        for feat in config.PEER_FEATURES:
            if feat in role.index:
                rows.append(dict(signal=feat, today=round(float(frow[feat]), 1),
                                 employee_median=me["median"].get(feat), role_median=role.loc[feat, "median"],
                                 role_p95=role.loc[feat, "p95"], peer_z=frow.get(f"{feat}_peer_z")))
        st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
        allr = snaps[(snaps["scope"] == "role") & (snaps["feature"] == "download_mb")].sort_values("median")
        fig = go.Figure(go.Bar(x=allr["median"], y=allr["scope_id"], orientation="h",
                               marker_color=[SERIES[1] if r == emp["role"] else SERIES[0] for r in allr["scope_id"]],
                               hovertemplate="%{y}<br>median %{x:,.1f} MB/day<extra></extra>"))
        fig.update_xaxes(title="median daily download MB (training window)")
        st.plotly_chart(style_fig(fig, 330, legend=False), width="stretch")
        st.caption("The same download volume can be routine for one role and anomalous for another — "
                   "this is why SentinelLog scores against personal and role baselines rather than one global cutoff.")


def _history(a: pd.DataFrame, emp_id: str, date: str, row: pd.Series) -> None:
    c1, c2 = st.columns(2)
    with c1:
        section("This employee's incident history")
        h = a[(a["employee_id"] == emp_id) & (a["risk_score"] >= config.INCIDENT_MIN_SCORE)].sort_values("activity_date")
        st.dataframe(h[["activity_date", "risk_score", "risk_category", "confidence_label", "triggered_rules"]],
                     hide_index=True, width="stretch")
        fig = go.Figure(go.Scatter(x=a[a["employee_id"] == emp_id]["activity_date"],
                                   y=a[a["employee_id"] == emp_id]["risk_score"], mode="lines",
                                   line=dict(color=SERIES[0], width=2),
                                   hovertemplate="%{x}<br>risk <b>%{y:.1f}</b><extra></extra>"))
        for b, lab in ((30, "MEDIUM"), (60, "HIGH"), (80, "CRITICAL")):
            fig.add_hline(y=b, line=dict(color=RISK_COLORS[lab], dash="dot", width=1))
        fig.update_yaxes(range=[0, 100], title="risk")
        st.plotly_chart(style_fig(fig, 220, legend=False), width="stretch")
    with c2:
        section("Similar past incidents (other employees, same rule pattern)")
        mine = set(str(row["triggered_rules"] or "").split(",")) - {""}
        others = a[(a["employee_id"] != emp_id) & (a["risk_score"] >= config.INCIDENT_MIN_SCORE)].copy()
        if not mine:
            st.info("No rules fired, so there is no rule pattern to compare.")
            return
        others["similarity"] = others["triggered_rules"].fillna("").map(
            lambda t: len(mine & set(t.split(","))) / len(mine | set(t.split(",")) - {""}) if t else 0.0)
        sim = others[others["similarity"] > 0].sort_values(["similarity", "risk_score"], ascending=False).head(10)
        fb = D.feedback()
        verdict = fb.drop_duplicates(["employee_id", "activity_date"]).set_index(["employee_id", "activity_date"])["verdict"] \
            if len(fb) else pd.Series(dtype=object)
        sim["analyst_verdict"] = [verdict.get((e, d), "") for e, d in zip(sim["employee_id"], sim["activity_date"])]
        st.dataframe(sim[["employee_id", "name", "activity_date", "risk_score", "triggered_rules", "similarity",
                          "analyst_verdict"]].round({"similarity": 2}), hide_index=True, width="stretch")
        st.caption("Similarity = Jaccard overlap of triggered rule sets. Analyst verdicts on similar cases help "
                   "calibrate this one.")


def _feedback_export(emp_id: str, date: str, report: dict) -> None:
    c1, c2 = st.columns(2)
    with c1:
        section("Analyst feedback")
        with st.form("feedback"):
            verdict = st.radio("Verdict", ["TRUE_POSITIVE", "FALSE_POSITIVE", "NEEDS_REVIEW"], horizontal=True)
            me = current_user() or {}
            analyst = me.get("full_name", "analyst")
            st.caption(f"Recorded as **{analyst}** (@{me.get('username', '-')})")
            notes = st.text_area("Notes", max_chars=1000)
            if st.form_submit_button("Save verdict", type="primary"):
                with db_manager.get_connection() as conn:
                    conn.execute("INSERT INTO analyst_feedback(employee_id, activity_date, verdict, notes, analyst, created_at) "
                                 "VALUES (?,?,?,?,?,?)", (emp_id, date, verdict, notes.strip(), analyst,
                                                         datetime.now().isoformat(timespec="seconds")))
                st.success("Verdict saved — it persists in SQLite and appears in the queue and analytics.")
        fb = D.feedback()
        mine = fb[(fb["employee_id"] == emp_id) & (fb["activity_date"] == date)]
        if len(mine):
            st.dataframe(mine[["created_at", "verdict", "analyst", "notes"]], hide_index=True, width="stretch")
    with c2:
        section("Export this investigation")
        stem = f"SentinelLog_{emp_id}_{date}"
        st.download_button("⬇ Report (PDF)", _pdf(json.dumps(report, default=str)), f"{stem}.pdf", "application/pdf")
        st.download_button("⬇ Report (Markdown)", report_to_markdown(report).encode("utf-8"), f"{stem}.md", "text/markdown")
        st.download_button("⬇ Report (JSON)", json.dumps(report, indent=2, default=str).encode("utf-8"), f"{stem}.json",
                           "application/json")
        nxt = (datetime.fromisoformat(date) + timedelta(days=1)).strftime("%Y-%m-%d")
        ev = D.employee_events(emp_id, date, nxt)
        st.download_button("⬇ Raw evidence events (CSV)", ev.to_csv(index=False).encode("utf-8"), f"{stem}_events.csv",
                           "text/csv")
