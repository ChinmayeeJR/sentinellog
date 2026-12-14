# Module and API reference

This is a short tour for team members: what each file does, and the functions you will actually call.

## Configuration and storage
| Module | Purpose | Key API |
|---|---|---|
| `config.py` | Every path, parameter, threshold and weight, validated at import | `validate_config()`, `risk_category(score)`, `confidence_label(score)`, `RULES`, `MODEL_FEATURES`, `RISK_BANDS` |
| `database/schema.sql` | 15-table schema (incl. `app_users` accounts) | — |
| `database/db_manager.py` | Safe SQLite access | `connect()`, `get_connection()` (commits or rolls back), `init_db()`, `write_frame(df, table, mode)`, `read_sql(sql, params)`, `table_counts()`, `clear_derived()`, `db_ready()`, `integrity_report()` |

## Data layer
| Module | Purpose | Key API |
|---|---|---|
| `src/generate_data.py` | Synthetic organisation, events, benign anomalies, 7 threat scenarios, separate ground truth | `Generator(config).run()`, CLI `python -m src.generate_data` |
| `src/preprocessing.py` | Validation, cleaning, repairs, de-duplication and enrichment | `normalise_events(df) → (clean, rejected, CleaningReport)`, `enrich_events(events, employees, resources)` |
| `src/ingestion.py` | Pluggable log sources and batch ingestion | `CSVLogSource`, `DataFrameLogSource`, `SQLiteLogSource`, `JSONLinesLogSource`, `ingest(source)`, `validate_upload(name, bytes)`, `ingest_synthetic()` |
| `src/features.py` | Builds user-day features | `build_user_day_features(events, employees, resources, cutoff, history)`, `add_model_columns(df)`, `training_cutoff()` |
| `src/baseline.py` | Robust per-employee and per-role baselines | `robust_stats`, `robust_z`, `add_rolling_baselines`, `snapshot_baselines`, `add_peer_z`, `behaviour_drift` |

## Detection
| Module | Purpose | Key API |
|---|---|---|
| `src/anomaly_detection.py` | Isolation Forest training, calibration, registry and validated loading | `train(features)`, `predict(bundle, features)`, `top_model_drivers(bundle, row)`, `save_and_register(bundle)`, `load_active()`, `activate_version(v)` |
| `src/rules.py` | The 9 explainable rules and overrides | `evaluate_rules(row) → [RuleHit]`, `rule_score(hits)`, `apply_rules(features)`, `effective_rules()`, `save_overrides(dict)`, `reset_overrides()` |
| `src/risk_scoring.py` | Hybrid score and category | `hybrid_score(ml, rules)`, `assess(features, predictions, hits)` |
| `src/confidence.py` | Confidence, independent of risk | `signal_families(...)`, `confidence_components(...)`, `compute_confidence(...)` |
| `src/auth.py` | Local accounts and roles (admin / employee), salted PBKDF2 hashes | `create_user(...)`, `authenticate(u, pw)`, `get_user`, `list_users`, `update_user(role=, is_active=)`, `delete_user`, `change_password` |
| `src/explainability.py` | Narratives, evidence, actions and exports | `build_report(...)`, `narrative(report)`, `recommended_actions(report)`, `report_to_markdown`, `report_to_pdf_bytes`, `report_json` |

## Orchestration
| Module | Purpose | Key API |
|---|---|---|
| `src/pipeline.py` | End-to-end orchestration | `rebuild_features()`, `train_new_model(...)`, `score(threshold)`, `bootstrap()` |
| `src/train_model.py` | Training CLI | `python -m src.train_model` |
| `src/run_pipeline.py` | Scoring, evaluation and export CLI | `python -m src.run_pipeline` |
| `src/evaluation.py` | **The only module that reads labels** | `evaluate(scored, labels, threshold)`, `evaluate_and_store()` |
| `src/replay.py` | Event-by-event replay (simulation) | `ReplayEngine(day).score_until(timestamp)` |
| `src/cert_pipeline.py` | CERT r4.2 adapter | `python -m src.cert_pipeline` |
| `src/logging_setup.py` | Rotating log and UTF-8 console | `setup_logging()` |

## Dashboard
`app.py` sets up sign-in, role-based navigation and first-run bootstrapping (`dashboard/auth_ui.py`: login, sign-up, User Management). Pages live in `dashboard/`: `overview.py`, `incidents.py`,
`investigation.py`, `intelligence.py`, `analytics.py`, `replay.py` and `data_management.py`. Shared pieces are
`theme.py` (styling and palette), `components.py` (header, KPI and evidence cards), `data.py` (cached DB loaders)
and `nav.py`.

## Data flow in one line
CSV/DB/JSONL → `ingestion.ingest` → `access_logs` → `features` + `baseline` → `user_day_features` →
`anomaly_detection.predict` and `rules.apply_rules` → `risk_scoring.assess` + `confidence` → `explainability` →
`risk_assessments` / `investigation_reports` → dashboard. Labels branch off only into `evaluation`.

## Tests (`tests/`, 66 tests)
* `test_data_and_ingestion.py`: generator determinism, label separation, cleaning and rejection, de-duplication, upload validation
* `test_engines.py`: robust z (zero MAD), rules, hybrid bands, confidence, narratives
* `test_model_pipeline.py`: training refuses labels, a source scan for label leakage, checksum tamper detection, replay = batch at 24:00, the CERT format fixture
* `test_config_db.py`: config validation, safe writes, rollback, integrity
* `test_dashboard.py`: every page renders without exceptions (Streamlit AppTest)
