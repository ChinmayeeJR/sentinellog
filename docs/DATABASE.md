# Database documentation (Phase 9)

* Engine: **SQLite** (`data/sentinellog.db`), schema in `database/schema.sql`, access layer in `database/db_manager.py`.
* `init_db()` is idempotent (`CREATE TABLE IF NOT EXISTS`) and seeds `detection_rules` from the effective rule configuration.
* Connections enable `PRAGMA foreign_keys = ON` and WAL journalling, so the dashboard can read while a pipeline
  run writes.
* `get_connection()` commits on success and **rolls back on any exception** (tested).
* All queries are **parameterised**. Dynamic table names are checked against an allow-list, and `write_frame` only
  inserts columns that exist in the target table (tested against injection-style names).
* **Ground-truth labels are never stored in the database.**

## Tables

| Table | Primary key | Foreign keys | Contents |
|---|---|---|---|
| `employees` | `employee_id` | — | Name, department, role, office, country, schedule, hire date, `is_synthetic` |
| `resources` | `resource_id` | — | Name, type, sensitivity (CHECK-constrained), owner department, source system |
| `ingestion_batches` | `batch_id` | — | Source, type, timestamp, received/accepted/rejected/duplicate counts, status, JSON notes |
| `access_logs` | `event_id` | employees, resources, ingestion_batches | Normalised events (`bytes_transferred ≥ 0` CHECK); indexed on (employee, time) and time |
| `user_day_features` | (`employee_id`, `activity_date`) | employees | All engineered features, rolling medians, robust and peer z-scores, `is_training` |
| `behavioural_baselines` | (`scope`, `scope_id`, `feature`) | — | Training-window snapshot per **employee** and per **role**: median, MAD, robust scale, mean, p95, n_days |
| `model_metadata` | `model_version` | — | Model registry: artefact path, SHA-256, sklearn version, params, window, features, calibration, metrics, `is_active` |
| `model_predictions` | (`employee_id`, `activity_date`, `model_version`) | user_day_features, model_metadata | raw score, decision score, ML score (0–100 CHECK), is_anomaly |
| `detection_rules` | `rule_id` | — | The 9 rules: name, family, weight, enabled, thresholds (JSON), description |
| `rule_hits` | (`employee_id`, `activity_date`, `rule_id`) | user_day_features, detection_rules | Severity, contribution, condition, evidence |
| `pipeline_runs` | `run_id` | — | Run history: start, finish, status, model, counts, summary JSON |
| `risk_assessments` | (`employee_id`, `activity_date`) | user_day_features, pipeline_runs | ML and rule scores, contributions, risk (0–100 CHECK), category, confidence, families, triggered rules |
| `investigation_reports` | `report_id` (UNIQUE user-day) | risk_assessments | Narrative text and the full structured report JSON, for every user-day with risk ≥ 30 |
| `analyst_feedback` | `feedback_id` | employees | TRUE_POSITIVE / FALSE_POSITIVE / NEEDS_REVIEW, notes, analyst, time. **Survives re-scoring** |

## Avoiding duplication
* Events are deduplicated by `event_id` (`INSERT OR IGNORE`). Re-ingesting the same file adds nothing (tested).
* Derived tables are rebuilt as a unit (`clear_derived`) when features are recomputed, so stale scores never mix
  with new features.
* Employee and resource attributes are stored once and joined; they are not copied into events or assessments.

## Persistence
Everything the dashboard shows is read from this file. It was verified that two full restarts of the Streamlit
server left the event, assessment, report, model and last-run counts identical, and the app did not re-bootstrap.

## Integrity checks (`integrity_report()`, shown on the Data Management page)
SQLite `integrity_check`, foreign-key violations, events with unknown employees, unscored user-days, and exactly
one active model.
