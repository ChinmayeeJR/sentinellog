"""
src/train_model.py — independent training pipeline.

    python -m src.train_model                    # train a new version on the current data
    python -m src.train_model --rebuild-features # re-engineer features first
    python -m src.train_model --contamination 0.04 --notes "sensitivity test"

Steps: init DB → ingest synthetic data if the DB is empty → build features if
missing → fit Isolation Forest on the training window (labels never loaded)
→ save models/isolation_forest_vN.joblib + registry row → training report.
"""
from __future__ import annotations

import argparse
import json

import numpy as np

import config
from database import db_manager
from src import anomaly_detection as ad
from src.ingestion import ingest_synthetic
from src.logging_setup import setup_logging
from src.pipeline import load_features, rebuild_features, train_new_model


def training_report(bundle: ad.ModelBundle, f) -> dict:
    tr = f[f["is_training"] == 1]
    ho = f[f["is_training"] == 0]
    p_tr = ad.predict(bundle, tr)
    p_ho = ad.predict(bundle, ho) if len(ho) else None
    rep = dict(model_version=bundle.version, trained_at=bundle.trained_at, model_type="IsolationForest",
               sklearn_version=bundle.sklearn_version, params=bundle.params,
               n_training_records=bundle.n_training_records,
               training_window=[bundle.training_start, bundle.training_end],
               n_features=len(bundle.feature_list), features=bundle.feature_list, calibration=bundle.calibration,
               training_anomaly_rate=round(float(p_tr["is_anomaly"].mean()), 4),
               training_ml_score_percentiles={str(q): round(float(np.percentile(p_tr["ml_score"], q)), 2)
                                              for q in (50, 90, 95, 99, 100)},
               labels_used_for_training=False)
    if p_ho is not None:
        rep["holdout_anomaly_rate"] = round(float(p_ho["is_anomaly"].mean()), 4)
    path = config.REPORTS_DIR / f"training_report_{bundle.version}.json"
    path.write_text(json.dumps(rep, indent=2), encoding="utf-8")
    md = [f"# Training report — {bundle.version}", "",
          f"* Trained: {bundle.trained_at} · scikit-learn {bundle.sklearn_version}",
          f"* Training window: {bundle.training_start} → {bundle.training_end} "
          f"({bundle.n_training_records:,} user-days); **labels used: no**",
          f"* Params: {bundle.params}",
          f"* Calibration: median anomaly {bundle.calibration['a_median']:.4f} → ML 0; boundary → 50; "
          f"p{bundle.calibration['top_percentile']} {bundle.calibration['a_top']:.4f} → 100",
          f"* Share of training days beyond the boundary: {rep['training_anomaly_rate']:.2%} "
          f"(contamination setting {bundle.params['contamination']})",
          f"* Holdout share beyond boundary: {rep.get('holdout_anomaly_rate', float('nan')):.2%}",
          f"* Features ({len(bundle.feature_list)}): {', '.join(bundle.feature_list)}"]
    (config.REPORTS_DIR / f"training_report_{bundle.version}.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return rep


def main(argv=None) -> None:
    setup_logging()
    p = argparse.ArgumentParser(description="Train a new SentinelLog Isolation Forest version.")
    p.add_argument("--rebuild-features", action="store_true")
    p.add_argument("--contamination", type=float, default=None)
    p.add_argument("--n-estimators", type=int, default=None)
    p.add_argument("--notes", default="cli training run")
    a = p.parse_args(argv)
    params = {}
    if a.contamination is not None:
        if not 0 < a.contamination < 0.5:
            p.error("--contamination must be in (0, 0.5)")
        params["contamination"] = a.contamination
    if a.n_estimators is not None:
        if not 50 <= a.n_estimators <= 2000:
            p.error("--n-estimators must be in [50, 2000]")
        params["n_estimators"] = a.n_estimators

    db_manager.init_db()
    with db_manager.get_connection() as conn:
        if db_manager.count_rows(conn, "access_logs") == 0:
            if not config.SYNTH_EVENTS_CSV.exists():
                raise SystemExit("No data: run `python -m src.generate_data` first.")
            print("[..] ingesting synthetic logs into SQLite")
            rep = ingest_synthetic(conn)
            print(f"[OK] ingested {rep['rows_accepted']:,} events ({rep['rows_rejected']} rejected)")
        if a.rebuild_features or db_manager.count_rows(conn, "user_day_features") == 0:
            f = rebuild_features(conn, progress=lambda m: print("[..]", m), keep_model_window=False)
        else:
            f = load_features(conn)
        bundle = train_new_model(conn, f, notes=a.notes, params=params, progress=lambda m: print("[..]", m))
        rep = training_report(bundle, f)
    print(f"[OK] model {bundle.version} trained on {bundle.n_training_records:,} user-days "
          f"({bundle.training_start} → {bundle.training_end}); saved to models/isolation_forest_{bundle.version}.joblib")
    print(f"     training anomaly rate {rep['training_anomaly_rate']:.2%}, "
          f"holdout anomaly rate {rep.get('holdout_anomaly_rate', 0):.2%}")
    print("     next: python -m src.run_pipeline")


if __name__ == "__main__":
    main()
