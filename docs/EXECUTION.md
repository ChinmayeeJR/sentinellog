# Execution guide

All commands run from the project root.

| Command | What it does | Main outputs |
|---|---|---|
| `python -m src.generate_data [--employees 60 --days 90 --seed 42]` | Generates the synthetic dataset (10–500 employees, 45–365 days) | `data/synthetic/{access_logs,employees,resources,ground_truth}.csv` |
| `python -m src.train_model [--rebuild-features] [--contamination 0.03] [--n-estimators 300] [--notes "..."]` | Initialises the DB, ingests the data if the DB is empty, builds features and baselines, and trains a **new model version** | `models/isolation_forest_vN.joblib`, `reports/training_report_vN.{md,json}` |
| `python -m src.run_pipeline [--rebuild-features] [--threshold 60] [--top 6]` | Scores every user-day with the active model and rules, writes narratives, evaluates on the holdout, and exports sample reports | DB tables, `docs/EVALUATION_REPORT.md`, `reports/evaluation_report.json`, `reports/investigations/*` |
| `streamlit run app.py` | Analyst dashboard (self-bootstraps if no DB exists) | http://localhost:8501 |
| `python -m src.cert_pipeline [--max-users 200] [--with-http]` | Runs SentinelLog on CERT r4.2 files placed in `data/external/cert/` | `data/processed/cert_risk_assessments.csv`, `reports/cert_summary.json` |
| `python -m src.make_live_demo [--reset]` | Writes a one-day CSV for a live upload demo (one simulated attack, five ordinary days, three bad rows); `--reset` removes all uploaded batches and re-scores | `data/demo/live_demo_upload.csv`, `data/demo/LIVE_DEMO_SCENARIO.md` |
| `python -m pytest tests -q` | 66 tests (the dashboard and replay tests use the scored DB) | — |

## Typical flows

**Fresh demo build (about 45 s):**
```bash
python -m src.generate_data && python -m src.train_model && python -m src.run_pipeline && streamlit run app.py
```

**After uploading new logs in the dashboard:** use Data Management → *Run detection pipeline*, or
`python -m src.run_pipeline --rebuild-features`.

**After editing rule weights/thresholds:** either change `config.py` or use the dashboard's rule editor (which writes
`data/rule_overrides.json`), then re-run the pipeline.

**Retrain:** `python -m src.train_model --notes "why"` (creates v2, v3, …; the newest becomes active), then
`python -m src.run_pipeline`. In the dashboard, ML Intelligence → *Retrain* does both steps, and older versions can be
re-activated (rollback).

**Reset everything:** delete `data/sentinellog.db*`, `models/*.joblib` and `data/rule_overrides.json`, then run the
fresh-build flow.

## Logs
Runtime logs go to `logs/sentinellog.log` (rotating). Rejected upload rows are saved to `data/raw/rejected_<batch>.csv`.
