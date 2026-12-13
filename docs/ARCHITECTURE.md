# SentinelLog — System Architecture (Phase 1 Blueprint)

> **Source of truth:** the team's Avishkaar pitch deck (`ZeroTrace` / SentinelLog, 8 slides).
> This build keeps the deck's concept, terminology and promises — *per-user median+MAD
> baselines, first-time detection, Isolation Forest, 9 weighted explainable rules,
> Hybrid = 0.5 × ML + 0.5 × Rules, confidence that rises when independent signals agree,
> narratives + recommended actions, built-in evaluation, CERT pipeline, labels used for
> evaluation only* — and implements them as a fuller, tested prototype.
>
> Note: the deck's validation slide quotes numbers from an earlier prototype (v1).
> **This build re-measures everything**; see `docs/EVALUATION_REPORT.md` for the
> numbers that this code actually produces.

---

## 1. Three-layer system architecture

```mermaid
flowchart TB
  subgraph DL["1 · DATA LAYER"]
    G[Synthetic generator<br/>src/generate_data.py] --> SC[(data/synthetic/*.csv<br/>events · employees · resources)]
    GT[(data/synthetic/ground_truth.csv<br/>EVALUATION ONLY)]
    G --> GT
    UP[CSV upload<br/>dashboard] --> RAW[(data/raw/)]
    CERT[(data/external/cert/<br/>CERT r4.2 / r6.2 files)]
    DB[(SQLite<br/>data/sentinellog.db)]
  end

  subgraph AL["2 · APPLICATION LAYER (Python detection core)"]
    ING[Ingestion<br/>src/ingestion.py] --> PRE[Preprocessing<br/>src/preprocessing.py]
    PRE --> FE[Feature engineering<br/>src/features.py<br/>one row per user-day]
    FE --> BL[Behavioural baselines<br/>src/baseline.py<br/>median · MAD · robust z]
    BL --> IF[Isolation Forest<br/>src/anomaly_detection.py]
    BL --> RE[Rule engine — 9 rules<br/>src/rules.py]
    IF --> RS[Hybrid risk scoring<br/>src/risk_scoring.py]
    RE --> RS
    RS --> CF[Confidence<br/>src/confidence.py]
    CF --> EX[Explainability<br/>src/explainability.py<br/>narrative + actions]
    EX --> EV[Evaluation<br/>src/evaluation.py]
  end

  subgraph PL["3 · PRESENTATION LAYER (Streamlit)"]
    P1[Security Overview]
    P2[Incident Queue]
    P3[Employee Investigation]
    P4[ML Intelligence / Metrics]
    P5[Analytics & Reports]
    P6[Data Management]
    P7[Live Replay - simulated]
  end

  SC --> ING
  RAW --> ING
  CERT --> CP[src/cert_pipeline.py] --> FE
  ING --> DB
  FE --> DB
  BL --> DB
  IF --> DB
  RE --> DB
  RS --> DB
  EX --> DB
  GT -. labels joined ONLY here .-> EV
  DB --> PL
```

**Key invariant:** `ground_truth.csv` is read by exactly one module, `src/evaluation.py`.
No feature, baseline, model or rule code imports it, and the SQLite database never stores it.
(`tests/test_leakage.py` enforces this.)

---

## 2. Component architecture

| Component | Module | Responsibility | Main outputs |
|---|---|---|---|
| Configuration | `config.py` | Every path, weight, threshold, role, resource and model hyper-parameter; validated at import | `validate_config()` |
| Data generator | `src/generate_data.py` | 60 employees × 90 days of realistic multi-source access logs + 7 controlled threat scenarios + benign "noise" anomalies | `data/synthetic/*.csv` |
| Ingestion | `src/ingestion.py` | Pluggable sources (CSV now; DB / API adapters behind the same interface); schema validation; batch tracking | `access_logs`, `ingestion_batches` |
| Preprocessing | `src/preprocessing.py` | Timestamp normalisation, type coercion, invalid-record rejection, deduplication, enrichment (sensitivity, role permission, after-hours) | clean event frame + rejection report |
| Feature engineering | `src/features.py` | Aggregate events → one row per (employee, day); first-time IP/location/resource indicators | `user_day_features` |
| Baseline engine | `src/baseline.py` | Rolling *prior-only* per-user median/MAD → robust z-scores; training-window snapshots per user and per role; peer (role) z-scores; drift detection | z-score columns, `behavioural_baselines` |
| ML engine | `src/anomaly_detection.py` | Train / version / save / load / validate Isolation Forest; calibrated 0–100 ML score | `models/*.joblib`, `model_metadata`, `model_predictions` |
| Rule engine | `src/rules.py` | 9 weighted, explainable rules with evidence and severity | `rule_hits`, rule score 0–100 |
| Risk scoring | `src/risk_scoring.py` | 0.5 × ML + 0.5 × Rules, categories LOW / MEDIUM / HIGH / CRITICAL | `risk_assessments` |
| Confidence | `src/confidence.py` | Agreement of independent signal families + ML/rule concordance + baseline reliability | confidence 0–100 + label |
| Explainability | `src/explainability.py` | Deterministic, evidence-traceable narrative, historical comparison, recommended actions; CSV/PDF export | `investigation_reports` |
| Evaluation | `src/evaluation.py` | Temporal-holdout precision / recall / F1 / FPR / confusion matrix / per-scenario detection / ablation | `reports/evaluation_*.json`, `docs/EVALUATION_REPORT.md` |
| CERT pipeline | `src/cert_pipeline.py` | Maps CERT r4.2-style logon/device/file/http/email logs onto the SentinelLog event schema | ranked CERT risk table |
| Orchestration | `src/pipeline.py`, `src/train_model.py`, `src/run_pipeline.py` | CLI entry points + dashboard bootstrap | pipeline runs |
| Persistence | `database/schema.sql`, `database/db_manager.py` | Schema, connections, parameterised queries, integrity checks | `data/sentinellog.db` |
| Dashboard | `app.py`, `dashboard/*.py` | 7 analyst pages, dark SOC theme | — |

---

## 3. Data flow

```mermaid
sequenceDiagram
  participant Src as Log source (CSV/DB/API)
  participant Ing as Ingestion+Preprocess
  participant DB as SQLite
  participant Feat as Features+Baselines
  participant ML as Isolation Forest
  participant Rules as Rule engine
  participant Score as Risk+Confidence
  participant Exp as Explainability
  participant UI as Dashboard

  Src->>Ing: raw events
  Ing->>Ing: validate · coerce · dedupe · reject invalid
  Ing->>DB: access_logs (+ ingestion_batches)
  DB->>Feat: events (all history)
  Feat->>Feat: user-day aggregation, first-seen sets,<br/>rolling PRIOR-only median/MAD → robust z
  Feat->>DB: user_day_features, behavioural_baselines
  Feat->>ML: model feature matrix
  ML->>DB: model_predictions (raw, decision, ml_score 0-100)
  Feat->>Rules: features + z-scores
  Rules->>DB: rule_hits (evidence, severity, contribution)
  ML->>Score: ml_score
  Rules->>Score: rule_score
  Score->>DB: risk_assessments (risk, category, confidence)
  Score->>Exp: assessment + evidence
  Exp->>DB: investigation_reports (narrative, actions)
  DB->>UI: read-only queries (cached)
  UI->>DB: analyst_feedback, retrain/upload (gated)
```

### Time split (prevents leakage)

```
day 0 ─────────── day 59 │ day 60 ───────── day 89
   TRAINING WINDOW       │     HOLDOUT WINDOW
 Isolation Forest fit    │  evaluation metrics reported here
 role/user snapshots     │  (model never saw these days)
```

* Baseline z-scores for any day use **only that employee's previous days** (rolling window of
  30 prior active days, ≥ 5 needed) — never the day itself or the future.
* First-time indicators compare against everything the employee did **before** that day, after
  a 7-day warm-up during which nothing is "first-time".
* Ground-truth labels are joined only in `evaluation.py`, only for reporting.

---

## 4. Database schema (SQLite)

```mermaid
erDiagram
  employees ||--o{ access_logs : generates
  resources ||--o{ access_logs : "accessed in"
  ingestion_batches ||--o{ access_logs : loaded
  employees ||--o{ user_day_features : "aggregated to"
  user_day_features ||--o{ model_predictions : scored
  model_metadata ||--o{ model_predictions : produced
  detection_rules ||--o{ rule_hits : fires
  user_day_features ||--o{ rule_hits : triggers
  user_day_features ||--|| risk_assessments : assessed
  risk_assessments ||--o| investigation_reports : explained
  risk_assessments ||--o{ analyst_feedback : reviewed
  employees ||--o{ behavioural_baselines : "baseline of"
  pipeline_runs ||--o{ risk_assessments : wrote
```

| Table | Primary key | Purpose |
|---|---|---|
| `employees` | `employee_id` | Directory: name, department, role, office, schedule (synthetic) |
| `resources` | `resource_id` | Catalogue: type, sensitivity, owning department, source system |
| `ingestion_batches` | `batch_id` | Provenance of every load (source, counts accepted/rejected) |
| `access_logs` | `event_id` | Normalised events (FK → employees, resources, batch) |
| `user_day_features` | (`employee_id`, `activity_date`) | Engineered features + robust z-scores |
| `behavioural_baselines` | (`scope`, `scope_id`, `feature`) | Training-window snapshot per employee and per role |
| `model_metadata` | `model_version` | Versioned model registry (params, calibration, metrics, active flag) |
| `model_predictions` | (`employee_id`, `activity_date`, `model_version`) | Raw/decision/normalised ML scores |
| `detection_rules` | `rule_id` | The 9 rules, weights, thresholds, enabled flag |
| `rule_hits` | (`employee_id`, `activity_date`, `rule_id`) | Triggered rules with evidence + contribution |
| `risk_assessments` | (`employee_id`, `activity_date`) | Hybrid score, category, confidence |
| `investigation_reports` | `report_id` (unique on user-day) | Narrative + structured JSON report |
| `analyst_feedback` | `feedback_id` | True / false-positive verdicts from analysts |
| `pipeline_runs` | `run_id` | Run history for monitoring |

Full DDL: `database/schema.sql`. Details: `docs/DATABASE.md`.

---

## 5. ML pipeline architecture

```mermaid
flowchart LR
  A[user_day_features<br/>training window only] --> B[select MODEL_FEATURES<br/>log1p volumes · ratios ·<br/>clipped robust z · novelty counts]
  B --> C[IsolationForest<br/>n_estimators, max_samples,<br/>contamination from config]
  C --> D[calibration on training scores<br/>median → 0 · decision boundary → 50 ·<br/>99th pct → 100]
  D --> E[(models/isolation_forest_vN.joblib<br/>+ model_metadata row)]
  E --> F[load + validate<br/>feature list · sklearn version · checksum]
  F --> G[score all user-days → ml_score 0-100]
```

* **Unsupervised:** `fit()` receives only the feature matrix; labels are not loaded.
* **Versioning:** each training run creates `vN`; the registry flags exactly one active model;
  the dashboard can retrain (behind a confirmation + access code) and keeps previous versions.

---

## 6. Directory structure

```
Sentinellog/
├── app.py                     # Streamlit entry (navigation, theme, bootstrap)
├── config.py                  # single source of truth + validation
├── requirements.txt
├── .streamlit/config.toml     # dark theme
├── data/
│   ├── synthetic/             # generator output (events, employees, resources, ground_truth)
│   ├── raw/                   # uploaded / external raw CSVs
│   ├── processed/             # user_day_features.csv, scored outputs
│   └── external/cert/         # place CERT files here (not shipped)
├── database/
│   ├── schema.sql
│   └── db_manager.py
├── src/
│   ├── generate_data.py   ingestion.py   preprocessing.py   features.py
│   ├── baseline.py        anomaly_detection.py   rules.py   risk_scoring.py
│   ├── confidence.py      explainability.py      evaluation.py   reporting.py
│   ├── pipeline.py        train_model.py         run_pipeline.py cert_pipeline.py
│   ├── replay.py          logging_setup.py
├── dashboard/
│   ├── theme.py  data.py  components.py
│   ├── overview.py  incidents.py  investigation.py  intelligence.py
│   ├── analytics.py  data_management.py  replay.py
├── models/                    # versioned joblib artifacts
├── reports/                   # evaluation + sample investigation reports (md/json/pdf)
├── logs/                      # sentinellog.log
├── tests/                     # pytest suite
└── docs/                      # this blueprint + all documentation
```

---

## 7. Module dependency plan

```mermaid
flowchart TD
  config --> db_manager
  config --> generate_data
  config --> preprocessing
  preprocessing --> ingestion
  db_manager --> ingestion
  config --> features
  features --> baseline
  baseline --> anomaly_detection
  baseline --> rules
  anomaly_detection --> risk_scoring
  rules --> risk_scoring
  risk_scoring --> confidence
  confidence --> explainability
  explainability --> reporting
  pipeline --> ingestion & features & baseline & anomaly_detection & rules & risk_scoring & confidence & explainability
  evaluation --> pipeline
  train_model --> pipeline
  run_pipeline --> pipeline & evaluation & reporting
  dashboard --> db_manager & pipeline & evaluation & explainability & replay
```

Rules of the dependency graph:
1. `config.py` imports nothing from the project.
2. Detection modules (`features` → `explainability`) never import `evaluation` or read labels.
3. The dashboard only reads the database (plus gated write actions that call `pipeline`).
4. No module talks to the network; everything is local-first.
