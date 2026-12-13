"""Page 6 — Data Management (access-gated): uploads, validation, ingestion, pipeline, rule configuration."""
from __future__ import annotations

import hmac
import json

import pandas as pd
import streamlit as st

import config
from dashboard import data as D
from dashboard.components import header, section, status_row
from database import db_manager
from src.ingestion import DataFrameLogSource, ingest, validate_upload
from src.rules import RULE_DESCRIPTIONS, effective_rules, reset_overrides, save_overrides

TEMPLATE = pd.DataFrame([
    dict(event_id="", timestamp="2026-11-02 09:14:05", employee_id="EMP001", event_type="LOGIN", resource_id="",
         source_system="SSO", ip_address="10.10.1.3", location="Bengaluru", bytes_transferred=800, status="SUCCESS",
         session_id="S1"),
    dict(event_id="", timestamp="2026-11-02 09:20:41", employee_id="EMP001", event_type="DOWNLOAD",
         resource_id="repo_core_platform", source_system="FILE_SHARE", ip_address="10.10.1.3", location="Bengaluru",
         bytes_transferred=5242880, status="SUCCESS", session_id="S1"),
])


def _mask(df: pd.DataFrame) -> pd.DataFrame:
    out = df.copy()
    if "ip_address" in out:
        out["ip_address"] = out["ip_address"].astype(str).map(
            lambda ip: ".".join(ip.split(".")[:3] + ["x"]) if ip.count(".") == 3 else ip)
    return out


def render() -> None:
    header("Administration", "Data Management",
           "Ingest and validate access logs, monitor data health and run the detection pipeline.")
    if not st.session_state.get("admin_ok"):
        with st.form("gate"):
            st.markdown("This area can change data and models. Enter the admin access code "
                        "(set `SENTINELLOG_ADMIN_CODE`; demo default documented in the README).")
            code = st.text_input("Access code", type="password")
            if st.form_submit_button("Unlock"):
                if hmac.compare_digest(code.encode(), config.ADMIN_ACCESS_CODE.encode()):
                    st.session_state["admin_ok"] = True
                    st.rerun()
                else:
                    st.error("Invalid access code.")
        st.caption("Note: this is a prototype gate, not production authentication.")
        return

    counts = D.counts()
    section("Record counts")
    cols = st.columns(6)
    for col, (t, label) in zip(cols, [("employees", "Employees"), ("access_logs", "Access events"),
                                      ("user_day_features", "User-days"), ("risk_assessments", "Assessments"),
                                      ("rule_hits", "Rule hits"), ("investigation_reports", "Reports")]):
        col.metric(label, f"{counts[t]:,}")
    c1, c2 = st.columns([3, 2])
    with c1:
        section("Ingestion history")
        b = D.batches()
        st.dataframe(b[["batch_id", "source_name", "source_type", "ingested_at", "rows_received", "rows_accepted",
                        "rows_rejected", "rows_duplicate", "status"]], hide_index=True, width="stretch")
    with c2:
        section("Data integrity")
        integ = db_manager.integrity_report()
        status_row("SQLite integrity check", integ["sqlite_integrity"] == "ok", integ["sqlite_integrity"])
        status_row("Foreign keys", integ["foreign_key_violations"] == 0, f"{integ['foreign_key_violations']} violations")
        status_row("Events with unknown employee", integ["events_unknown_employee"] == 0, str(integ["events_unknown_employee"]))
        status_row("User-days awaiting scoring", integ["features_without_assessment"] == 0,
                   f"{integ['features_without_assessment']} (run the pipeline after uploads)")
        status_row("Exactly one active model", integ["active_models"] == 1, f"{integ['active_models']} active")

    tabs = st.tabs(["⬆ Upload & validate CSV", "▶ Run detection pipeline", "🔍 Sample records", "⚙ Rule configuration"])
    with tabs[0]:
        _upload()
    with tabs[1]:
        _run_pipeline()
    with tabs[2]:
        section("Sample stored events (IP last octet masked)")
        n = st.slider("Rows", 10, 200, 25)
        sample = db_manager.read_sql("SELECT * FROM access_logs ORDER BY timestamp DESC LIMIT ?", (int(n),))
        st.dataframe(_mask(sample), hide_index=True, width="stretch")
    with tabs[3]:
        _rule_config()


def _upload() -> None:
    section("Upload access logs (CSV)")
    st.markdown(f"Required columns: `{', '.join(config.REQUIRED_EVENT_COLUMNS)}` · optional: "
                f"`{', '.join(config.OPTIONAL_EVENT_COLUMNS)}` · max {config.MAX_UPLOAD_MB} MB / "
                f"{config.MAX_UPLOAD_ROWS:,} rows. Common aliases (user, date, ip, action…) are mapped automatically.")
    st.download_button("⬇ CSV template", TEMPLATE.to_csv(index=False).encode("utf-8"), "sentinellog_template.csv", "text/csv")
    up = st.file_uploader("CSV file", type=["csv"], accept_multiple_files=False)
    if up is None:
        return
    df, rep = validate_upload(up.getvalue(), up.name)
    if rep["errors"]:
        for e in rep["errors"]:
            st.error(e)
        return
    c = st.columns(4)
    c[0].metric("Rows received", f"{rep['rows_received']:,}")
    c[1].metric("Valid rows", f"{rep['rows_accepted']:,}")
    c[2].metric("Rejected", f"{rep['rows_rejected']:,}")
    c[3].metric("Duplicates in file", f"{rep['rows_duplicate']:,}")
    if rep["rejected"]:
        st.warning("Rejection reasons: " + ", ".join(f"{k} × {v}" for k, v in rep["rejected"].items()))
    if rep["fixes"]:
        st.info("Automatic repairs: " + ", ".join(f"{k} × {v}" for k, v in rep["fixes"].items()))
    for w in rep["warnings"]:
        st.warning(w)
    with st.expander("Preview (first 20 rows, IPs masked)"):
        st.dataframe(_mask(df.head(20)), hide_index=True, width="stretch")
    if st.button(f"Ingest {rep['rows_accepted']:,} valid rows into SQLite", type="primary"):
        with db_manager.get_connection() as conn:
            res = ingest(DataFrameLogSource(df, up.name), conn)
        D.clear()
        st.success(f"Batch {res['batch_id']}: {res['rows_accepted']:,} new events stored, {res['rows_rejected']} rejected, "
                   f"{res['rows_duplicate']} duplicates skipped. Run the detection pipeline to score them.")
        for w in res["warnings"]:
            st.warning(w)


def _run_pipeline() -> None:
    section("Run the detection pipeline with the active model")
    st.markdown("Rebuilds user-day features and baselines from **all** stored events, then scores every user-day "
                "with the active Isolation Forest and the current rule configuration. The model itself is not retrained "
                "(use ML Intelligence → Retrain for that).")
    if st.button("▶ Rebuild features & re-score", type="primary"):
        from src.pipeline import rebuild_features, score
        with st.status("Running pipeline…", expanded=True) as s:
            with db_manager.get_connection() as conn:
                f = rebuild_features(conn, st.write)
                summ = score(conn, f, progress=st.write)
            try:
                from src.evaluation import evaluate_and_store
                evaluate_and_store()
            except FileNotFoundError:
                pass
            s.update(label=f"Run {summ['run_id']} complete — {summ['incidents']} incidents", state="complete")
        D.clear()
        st.json(summ)
    section("Pipeline run history")
    st.dataframe(D.runs()[["run_id", "started_at", "finished_at", "status", "model_version", "n_user_days",
                           "n_incidents"]], hide_index=True, width="stretch")


def _rule_config() -> None:
    section("Detection rule configuration")
    st.markdown("Weights are the points a rule adds at **HIGH** severity (MEDIUM adds 60 %). The rule score is the "
                "capped sum (0–100). Changes are validated, saved to `data/rule_overrides.json` and take effect on the "
                "next pipeline run. Defaults live in `config.py`.")
    rules = effective_rules()
    rows = [dict(rule_id=k, name=r["name"], family=r["family"], enabled=bool(r.get("enabled", True)),
                 weight=float(r["weight"]), thresholds=json.dumps(r["thresholds"]), description=RULE_DESCRIPTIONS[k])
            for k, r in rules.items()]
    ed = st.data_editor(pd.DataFrame(rows), hide_index=True, width="stretch", disabled=["rule_id", "name", "family",
                                                                                         "description"],
                        column_config={"weight": st.column_config.NumberColumn(min_value=1, max_value=100, step=1),
                                       "thresholds": st.column_config.TextColumn(help="JSON; keys cannot be added")})
    c1, c2 = st.columns(2)
    if c1.button("Save rule configuration", type="primary"):
        try:
            overrides = {r["rule_id"]: dict(weight=float(r["weight"]), enabled=bool(r["enabled"]),
                                            thresholds=json.loads(r["thresholds"])) for r in ed.to_dict("records")}
            save_overrides(overrides)
            with db_manager.get_connection() as conn:
                db_manager.sync_rule_catalogue(conn)
            D.clear()
            st.success("Saved. Run the detection pipeline to apply the new configuration.")
        except (ValueError, json.JSONDecodeError) as e:
            st.error(f"Invalid configuration: {e}")
    if c2.button("Reset to config.py defaults"):
        reset_overrides()
        with db_manager.get_connection() as conn:
            db_manager.sync_rule_catalogue(conn)
        D.clear()
        st.success("Overrides removed. Run the detection pipeline to apply.")
