-- SentinelLog SQLite schema
-- Ground-truth labels are deliberately NOT stored in this database.
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS employees (
    employee_id     TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    department      TEXT NOT NULL,
    role            TEXT NOT NULL,
    office          TEXT,
    country         TEXT,
    schedule_start  INTEGER,
    schedule_end    INTEGER,
    hire_date       TEXT,
    is_synthetic    INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS resources (
    resource_id      TEXT PRIMARY KEY,
    name             TEXT NOT NULL,
    resource_type    TEXT NOT NULL,
    sensitivity      TEXT NOT NULL CHECK (sensitivity IN ('PUBLIC','INTERNAL','CONFIDENTIAL','RESTRICTED')),
    owner_department TEXT,
    source_system    TEXT
);

CREATE TABLE IF NOT EXISTS ingestion_batches (
    batch_id       TEXT PRIMARY KEY,
    source_name    TEXT NOT NULL,
    source_type    TEXT NOT NULL,
    ingested_at    TEXT NOT NULL,
    rows_received  INTEGER NOT NULL,
    rows_accepted  INTEGER NOT NULL,
    rows_rejected  INTEGER NOT NULL,
    rows_duplicate INTEGER NOT NULL DEFAULT 0,
    status         TEXT NOT NULL,
    notes          TEXT
);

CREATE TABLE IF NOT EXISTS access_logs (
    event_id          TEXT PRIMARY KEY,
    timestamp         TEXT NOT NULL,
    employee_id       TEXT NOT NULL REFERENCES employees(employee_id),
    event_type        TEXT NOT NULL,
    resource_id       TEXT REFERENCES resources(resource_id),
    source_system     TEXT,
    ip_address        TEXT NOT NULL,
    location          TEXT,
    bytes_transferred INTEGER NOT NULL DEFAULT 0 CHECK (bytes_transferred >= 0),
    status            TEXT NOT NULL,
    session_id        TEXT,
    batch_id          TEXT REFERENCES ingestion_batches(batch_id)
);
CREATE INDEX IF NOT EXISTS ix_logs_emp_time ON access_logs(employee_id, timestamp);
CREATE INDEX IF NOT EXISTS ix_logs_time ON access_logs(timestamp);

CREATE TABLE IF NOT EXISTS user_day_features (
    employee_id            TEXT NOT NULL REFERENCES employees(employee_id),
    activity_date          TEXT NOT NULL,
    is_training            INTEGER NOT NULL,
    total_events           INTEGER, login_count INTEGER, failed_logins INTEGER,
    denied_accesses        INTEGER, download_count INTEGER, download_mb REAL,
    upload_count           INTEGER, upload_mb REAL, external_upload_mb REAL,
    unique_ips             INTEGER, unique_locations INTEGER, unique_resources INTEGER,
    after_hours_events     INTEGER, after_hours_ratio REAL, night_events INTEGER,
    first_hour             INTEGER, last_hour INTEGER,
    sensitive_accesses     INTEGER, sensitive_ratio REAL, out_of_role_accesses INTEGER,
    out_of_role_sensitive  INTEGER, out_of_role_resource_list TEXT,
    avg_session_minutes    REAL, is_weekend INTEGER,
    new_ip_count           INTEGER, new_location_count INTEGER, new_foreign_location_count INTEGER,
    new_resource_count     INTEGER, new_sensitive_resource_count INTEGER,
    new_ips TEXT, new_locations TEXT, new_resources TEXT,
    history_days           INTEGER,
    total_events_med REAL, total_events_z REAL,
    download_mb_med REAL, download_mb_z REAL,
    upload_mb_med REAL, upload_mb_z REAL,
    after_hours_events_med REAL, after_hours_events_z REAL,
    failed_logins_med REAL, failed_logins_z REAL,
    sensitive_accesses_med REAL, sensitive_accesses_z REAL,
    unique_resources_med REAL, unique_resources_z REAL,
    denied_accesses_med REAL, denied_accesses_z REAL,
    download_mb_peer_z REAL, total_events_peer_z REAL,
    sensitive_accesses_peer_z REAL, after_hours_events_peer_z REAL,
    PRIMARY KEY (employee_id, activity_date)
);

CREATE TABLE IF NOT EXISTS behavioural_baselines (
    scope        TEXT NOT NULL CHECK (scope IN ('employee','role')),
    scope_id     TEXT NOT NULL,
    feature      TEXT NOT NULL,
    median       REAL, mad REAL, robust_scale REAL, mean REAL, p95 REAL,
    n_days       INTEGER,
    window_start TEXT, window_end TEXT, computed_at TEXT,
    PRIMARY KEY (scope, scope_id, feature)
);

CREATE TABLE IF NOT EXISTS model_metadata (
    model_version      TEXT PRIMARY KEY,
    model_type         TEXT NOT NULL,
    trained_at         TEXT NOT NULL,
    artifact_path      TEXT NOT NULL,
    artifact_sha256    TEXT NOT NULL,
    sklearn_version    TEXT,
    n_training_records INTEGER NOT NULL,
    training_start     TEXT, training_end TEXT,
    contamination      REAL, n_estimators INTEGER, max_samples INTEGER,
    feature_list       TEXT NOT NULL,
    calibration        TEXT NOT NULL,
    metrics            TEXT,
    is_active          INTEGER NOT NULL DEFAULT 0,
    notes              TEXT
);

CREATE TABLE IF NOT EXISTS model_predictions (
    employee_id    TEXT NOT NULL,
    activity_date  TEXT NOT NULL,
    model_version  TEXT NOT NULL REFERENCES model_metadata(model_version),
    raw_score      REAL NOT NULL,
    decision_score REAL NOT NULL,
    ml_score       REAL NOT NULL CHECK (ml_score BETWEEN 0 AND 100),
    is_anomaly     INTEGER NOT NULL,
    PRIMARY KEY (employee_id, activity_date, model_version),
    FOREIGN KEY (employee_id, activity_date) REFERENCES user_day_features(employee_id, activity_date)
);

CREATE TABLE IF NOT EXISTS detection_rules (
    rule_id     TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    family      TEXT NOT NULL,
    weight      REAL NOT NULL,
    enabled     INTEGER NOT NULL DEFAULT 1,
    thresholds  TEXT NOT NULL,
    description TEXT
);

CREATE TABLE IF NOT EXISTS rule_hits (
    employee_id   TEXT NOT NULL,
    activity_date TEXT NOT NULL,
    rule_id       TEXT NOT NULL REFERENCES detection_rules(rule_id),
    severity      TEXT NOT NULL,
    contribution  REAL NOT NULL,
    condition     TEXT NOT NULL,
    evidence      TEXT NOT NULL,
    PRIMARY KEY (employee_id, activity_date, rule_id),
    FOREIGN KEY (employee_id, activity_date) REFERENCES user_day_features(employee_id, activity_date)
);

CREATE TABLE IF NOT EXISTS pipeline_runs (
    run_id        TEXT PRIMARY KEY,
    started_at    TEXT NOT NULL,
    finished_at   TEXT,
    status        TEXT NOT NULL,
    model_version TEXT,
    n_user_days   INTEGER,
    n_incidents   INTEGER,
    notes         TEXT
);

CREATE TABLE IF NOT EXISTS risk_assessments (
    employee_id       TEXT NOT NULL,
    activity_date     TEXT NOT NULL,
    run_id            TEXT REFERENCES pipeline_runs(run_id),
    model_version     TEXT,
    ml_score          REAL NOT NULL,
    rule_score        REAL NOT NULL,
    ml_contribution   REAL NOT NULL,
    rule_contribution REAL NOT NULL,
    risk_score        REAL NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    risk_category     TEXT NOT NULL,
    confidence        REAL NOT NULL CHECK (confidence BETWEEN 0 AND 100),
    confidence_label  TEXT NOT NULL,
    signal_families   TEXT,
    n_rules_triggered INTEGER NOT NULL,
    triggered_rules   TEXT,
    assessed_at       TEXT NOT NULL,
    PRIMARY KEY (employee_id, activity_date),
    FOREIGN KEY (employee_id, activity_date) REFERENCES user_day_features(employee_id, activity_date)
);
CREATE INDEX IF NOT EXISTS ix_risk_score ON risk_assessments(risk_score DESC);

CREATE TABLE IF NOT EXISTS investigation_reports (
    report_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    employee_id   TEXT NOT NULL,
    activity_date TEXT NOT NULL,
    risk_score    REAL NOT NULL,
    risk_category TEXT NOT NULL,
    narrative     TEXT NOT NULL,
    report_json   TEXT NOT NULL,
    generated_at  TEXT NOT NULL,
    UNIQUE (employee_id, activity_date),
    FOREIGN KEY (employee_id, activity_date) REFERENCES risk_assessments(employee_id, activity_date)
);

CREATE TABLE IF NOT EXISTS analyst_feedback (
    feedback_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    employee_id   TEXT NOT NULL REFERENCES employees(employee_id),
    activity_date TEXT NOT NULL,
    verdict       TEXT NOT NULL CHECK (verdict IN ('TRUE_POSITIVE','FALSE_POSITIVE','NEEDS_REVIEW')),
    notes         TEXT,
    analyst       TEXT,
    created_at    TEXT NOT NULL
);

-- Dashboard accounts (role-based access). Passwords stored only as salted PBKDF2-SHA256 hashes.
CREATE TABLE IF NOT EXISTS app_users (
    username      TEXT PRIMARY KEY,
    full_name     TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('admin','employee')),
    password_salt TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    is_active     INTEGER NOT NULL DEFAULT 1,
    created_at    TEXT NOT NULL,
    last_login    TEXT
);
