"""
src/pipeline.py — orchestration shared by the CLI entry points and the dashboard.

    bootstrap()        first-run: generate data → init DB → ingest → features → train → score
    rebuild_features() access_logs → user_day_features (+ baselines snapshot)
    train_new_model()  fit + version + register a new Isolation Forest
    score()            active model + rules → risk → confidence → reports (persisted)
"""
from __future__ import annotations

import json
import logging
import sqlite3
import uuid
from datetime import datetime
from typing import Callable

import pandas as pd

import config
from database import db_manager
from src import anomaly_detection as ad
from src.baseline import add_peer_z, add_rolling_baselines, snapshot_baselines
from src.explainability import build_report, report_json
from src.features import build_user_day_features, training_cutoff
from src.ingestion import ingest_synthetic
from src.risk_scoring import assess
from src.rules import apply_rules, effective_rules

log = logging.getLogger(__name__)
Progress = Callable[[str], None]


def _noop(_: str) -> None:
    pass


# ------------------------------------------------------------------ loaders
def load_events(conn: sqlite3.Connection) -> pd.DataFrame:
    return pd.read_sql_query("SELECT * FROM access_logs ORDER BY timestamp", conn)


def load_employees(conn: sqlite3.Connection) -> pd.DataFrame:
    return pd.read_sql_query("SELECT * FROM employees", conn)


def load_resources(conn: sqlite3.Connection) -> pd.DataFrame:
    return pd.read_sql_query("SELECT * FROM resources", conn)


def load_features(conn: sqlite3.Connection) -> pd.DataFrame:
    return pd.read_sql_query("SELECT * FROM user_day_features ORDER BY employee_id, activity_date", conn)


# ----------------------------------------------------------------- stages
def active_model_cutoff(conn: sqlite3.Connection) -> str | None:
    """First day after the active model's training window, or None when no model is registered."""
    row = conn.execute("SELECT training_end FROM model_metadata WHERE is_active=1").fetchone()
    if not row or not row[0]:
        return None
    return (pd.Timestamp(row[0]) + pd.Timedelta(days=1)).strftime("%Y-%m-%d")


def rebuild_features(conn: sqlite3.Connection, progress: Progress = _noop,
                     keep_model_window: bool = True) -> pd.DataFrame:
    """Rebuild user-day features and baselines from all stored events.

    With an active model and keep_model_window=True, the training window stays the model's own window, so
    appending new days (uploads) never shifts the train/holdout split or the role baselines of existing days.
    Training a new model passes keep_model_window=False to derive the window from the data again.
    """
    progress("Engineering user-day features…")
    events, emp, res = load_events(conn), load_employees(conn), load_resources(conn)
    if events.empty:
        raise RuntimeError("access_logs is empty — ingest data first")
    cutoff = active_model_cutoff(conn) if keep_model_window else None
    if cutoff is None:
        dates = pd.to_datetime(events["timestamp"]).dt.strftime("%Y-%m-%d")
        cutoff = training_cutoff(dates)
    f = build_user_day_features(events, emp, res, cutoff=cutoff)
    progress("Computing behavioural baselines (median / MAD, prior days only)…")
    f = add_rolling_baselines(f)
    snaps = snapshot_baselines(f, emp)
    f = add_peer_z(f, snaps, emp)
    db_manager.clear_derived(conn)
    db_manager.write_frame(conn, "user_day_features", f)
    conn.execute("DELETE FROM behavioural_baselines")
    db_manager.write_frame(conn, "behavioural_baselines", snaps)
    f.to_csv(config.FEATURES_CSV, index=False)
    log.info("Features rebuilt: %d user-days, cutoff %s", len(f), cutoff)
    return f


def train_new_model(conn: sqlite3.Connection, f: pd.DataFrame | None = None, notes: str = "",
                    params: dict | None = None, progress: Progress = _noop) -> ad.ModelBundle:
    f = load_features(conn) if f is None else f
    train_rows = f[f["is_training"] == 1]
    progress(f"Training Isolation Forest on {len(train_rows):,} training-window user-days…")
    bundle = ad.train(train_rows, ad.next_version(conn), params=params)
    ad.save_and_register(conn, bundle, notes=notes)
    return bundle


def score(conn: sqlite3.Connection, f: pd.DataFrame | None = None, bundle: ad.ModelBundle | None = None,
          progress: Progress = _noop) -> dict:
    """Score every user-day with the active model + rules and persist everything."""
    f = load_features(conn) if f is None else f
    bundle = bundle or ad.load_active(conn)
    run_id = f"R{datetime.now():%Y%m%d%H%M%S}-{uuid.uuid4().hex[:4]}"
    conn.execute("INSERT INTO pipeline_runs(run_id, started_at, status, model_version) VALUES (?,?,?,?)",
                 (run_id, datetime.now().isoformat(timespec="seconds"), "RUNNING", bundle.version))
    progress(f"Scoring {len(f):,} user-days with model {bundle.version}…")
    preds = ad.predict(bundle, f)
    rules = effective_rules()
    db_manager.sync_rule_catalogue(conn, rules)
    progress("Evaluating the 9 detection rules…")
    hits, rule_scores = apply_rules(f, rules)
    progress("Computing hybrid risk and confidence…")
    a = assess(f, preds, hits, rule_scores, run_id=run_id)

    for t in ("investigation_reports", "risk_assessments", "rule_hits", "model_predictions"):
        conn.execute(f"DELETE FROM {t}")
    db_manager.write_frame(conn, "model_predictions", preds)
    db_manager.write_frame(conn, "rule_hits", hits)  # only table columns are written
    db_manager.write_frame(conn, "risk_assessments", a)

    progress("Writing investigation narratives…")
    inc = a[a["risk_score"] >= config.INCIDENT_MIN_SCORE]
    emp = load_employees(conn).set_index("employee_id")
    fidx = f.set_index(["employee_id", "activity_date"])
    pidx = preds.set_index(["employee_id", "activity_date"])
    hit_groups = {k: g for k, g in hits.groupby(["employee_id", "activity_date"])} if len(hits) else {}
    reports = []
    for rec in inc.to_dict("records"):
        key = (rec["employee_id"], rec["activity_date"])
        feat = fidx.loc[key].to_dict()
        feat.update(employee_id=key[0], activity_date=key[1])
        e = emp.loc[key[0]].to_dict()
        e["employee_id"] = key[0]
        hh = hit_groups.get(key)
        drivers = ad.top_model_drivers(bundle, feat)
        r = build_report(e, feat, rec, hh.to_dict("records") if hh is not None else [],
                         pidx.loc[key].to_dict() | {"model_version": bundle.version}, drivers)
        reports.append(dict(employee_id=key[0], activity_date=key[1], risk_score=rec["risk_score"],
                            risk_category=rec["risk_category"], narrative=r["narrative"],
                            report_json=report_json(r), generated_at=r["generated_at"]))
    db_manager.write_frame(conn, "investigation_reports", pd.DataFrame(reports))
    summary = dict(run_id=run_id, model_version=bundle.version, user_days=len(a), incidents=len(inc),
                   by_category=a["risk_category"].value_counts().to_dict(), rule_hits=len(hits))
    conn.execute("UPDATE pipeline_runs SET finished_at=?, status='OK', n_user_days=?, n_incidents=?, notes=? "
                 "WHERE run_id=?", (datetime.now().isoformat(timespec="seconds"), len(a), len(inc),
                                    json.dumps(summary), run_id))
    a.to_csv(config.PROCESSED_DIR / "risk_assessments.csv", index=False)
    log.info("Scoring run %s: %s", run_id, summary)
    return summary


# --------------------------------------------------------------- bootstrap
def bootstrap(progress: Progress = _noop, force: bool = False) -> dict:
    """Self-bootstrapping first run (as promised in the deck): every stage is
    skipped when its output already exists, so restarts reuse persisted data."""
    status: dict = {}
    db_manager.init_db()
    if force or not config.SYNTH_EVENTS_CSV.exists():
        progress("Generating synthetic dataset…")
        from src.generate_data import generate
        generate()
        status["generated"] = True
    with db_manager.get_connection() as conn:
        if db_manager.count_rows(conn, "access_logs") == 0:
            progress("Ingesting synthetic access logs into SQLite…")
            status["ingestion"] = ingest_synthetic(conn)
        f = None
        if db_manager.count_rows(conn, "user_day_features") == 0:
            f = rebuild_features(conn, progress)
        if conn.execute("SELECT COUNT(*) FROM model_metadata WHERE is_active=1").fetchone()[0] == 0:
            train_new_model(conn, f, notes="bootstrap", progress=progress)
        if db_manager.count_rows(conn, "risk_assessments") == 0:
            status["scoring"] = score(conn, f, progress=progress)
    try:
        from src.evaluation import evaluate_and_store
        evaluate_and_store()
    except FileNotFoundError:
        pass
    progress("Ready.")
    return status
