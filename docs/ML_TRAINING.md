# ML training documentation (Phase 5)

## Why Isolation Forest?
* **Unsupervised.** Real organisations rarely have labelled insider attacks. The model learns only what *normal*
  user-days look like.
* **Built for anomalies.** It isolates rare points directly, instead of modelling density.
* **Fast and light.** It trains on 2,590 user-days in under a second on a laptop and needs no GPU or cloud.

## How it works
1. Build `n_estimators = 300` random trees, each on `max_samples = 256` randomly sampled user-days.
2. At each node, pick a **random feature** and a **random split value** between that feature's min and max.
3. Keep splitting until every point is isolated (or a depth limit is reached).
4. Anomalous user-days, such as a 4 GB download at 23:00, become isolated **after very few splits**, so their
   average **path length** across trees is short.
5. `score_samples` turns the average path length into an anomaly score. `contamination` (0.03) sets the decision
   boundary: the 3 % most isolated training days lie beyond it.

## Training pipeline (`python -m src.train_model`)
1. `database.db_manager.init_db()` creates the schema (idempotent).
2. If `access_logs` is empty, the synthetic CSVs are ingested.
3. Features and baselines are built if missing (`src.pipeline.rebuild_features`).
4. **Training set = user-days with `is_training = 1`** (the first 60 days). Labels are not loaded:
   `anomaly_detection.train` raises an error if a `label` or `scenario` column is passed.
5. Fit `IsolationForest(n_estimators, max_samples, contamination, random_state=42)` on `config.MODEL_FEATURES`.
6. **Calibrate to 0–100** using training scores only, where a = −decision_function:
   * a ≤ 0 (inside the boundary): `ml = 50 × (a − a_median) / (0 − a_median)`. A typical day scores about 0.
   * a > 0 (beyond the boundary): `ml = 50 + 50 × a / a_p99.5`. The boundary is 50 and extreme days reach 100.

   This puts the ML score on the same 0–100 scale as the rule score, so the 0.5/0.5 blend is meaningful.
7. Store per-input training medians and scales. These are used for the "most unusual inputs" explanation.
8. **Save and version:** `models/isolation_forest_vN.joblib`, a SHA-256 checksum, a `model_metadata` row (params,
   window, feature list, calibration) and a copy to `models/isolation_forest.joblib` (the active pointer).
9. Write `reports/training_report_vN.{md,json}`.

Result for v1: 2,590 training user-days (2026-08-03 → 2026-10-01). 3.01 % of training days and 4.90 % of holdout days
fall beyond the boundary.

## Loading and validation
`load_active` / `load_version` check that the artefact exists, its **SHA-256 matches the registry** (tampering is
detected and tested), that it is a SentinelLog Isolation Forest bundle, that its feature list matches the registry
and the current code, and that the scikit-learn major.minor version matches (a warning is logged if not).

## Prediction
`predict(bundle, features)` returns `raw_score`, `decision_score`, `ml_score` (0–100) and `is_anomaly` for every
user-day. The dashboard reads these stored predictions; no ML numbers are hard-coded anywhere.

## Retraining and versioning
* CLI: `python -m src.train_model --contamination 0.04 --notes "..."` creates v2 and activates it.
* Dashboard (ML Intelligence → Retrain) is protected by: the admin role, a required change note, a confirmation
  checkbox, minimum-row validation, automatic re-scoring and re-evaluation, and kept history with **one-click rollback**.
* Each version's holdout metrics are stored in `model_metadata.metrics` and charted (performance monitoring).

## Evaluation
See `src/evaluation.py` and [EVALUATION_REPORT.md](EVALUATION_REPORT.md): a temporal holdout with precision,
recall, F1, FPR, confusion matrix, ROC-AUC, average precision, per-scenario detection, a threshold sweep, an
ML-only vs rules-only vs hybrid ablation, and benign-unusual false-positive analysis.

### Reading the ablation honestly
* At the operating threshold (60), the hybrid's F1 of 0.82 beats ML-only (0.53) and rules-only (0.57).
* As a threshold-free *ranking*, the rule score alone has slightly higher ROC-AUC (0.999 vs 0.993). The synthetic
  scenarios were designed around behaviours the rules describe, so rules rank them very well. On real data, novel
  behaviour that no rule anticipates is what the ML half exists for. This is the deck's line: *"ML finds the
  unknown, rules explain the known."*
