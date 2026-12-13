"""
config.py — SentinelLog single source of truth.

Every path, synthetic-data parameter, model hyper-parameter, rule weight, rule
threshold and risk band lives here. Nothing else in the project hard-codes a
"magic number". `validate_config()` runs at import time and fails fast if the
configuration is inconsistent.
"""
from __future__ import annotations

import os
from pathlib import Path

# ---------------------------------------------------------------------------
# 1. PATHS
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
SYNTHETIC_DIR = DATA_DIR / "synthetic"      # generator output (+ ground truth)
RAW_DIR = DATA_DIR / "raw"                  # uploaded / external raw logs
PROCESSED_DIR = DATA_DIR / "processed"      # engineered features, scored output
CERT_DIR = DATA_DIR / "external" / "cert"   # place CERT files here
MODELS_DIR = BASE_DIR / "models"
REPORTS_DIR = BASE_DIR / "reports"
LOGS_DIR = BASE_DIR / "logs"
DOCS_DIR = BASE_DIR / "docs"
DB_PATH = DATA_DIR / "sentinellog.db"
SCHEMA_PATH = BASE_DIR / "database" / "schema.sql"
RULE_OVERRIDES_PATH = DATA_DIR / "rule_overrides.json"

SYNTH_EVENTS_CSV = SYNTHETIC_DIR / "access_logs.csv"
SYNTH_EMPLOYEES_CSV = SYNTHETIC_DIR / "employees.csv"
SYNTH_RESOURCES_CSV = SYNTHETIC_DIR / "resources.csv"
GROUND_TRUTH_CSV = SYNTHETIC_DIR / "ground_truth.csv"   # EVALUATION ONLY
FEATURES_CSV = PROCESSED_DIR / "user_day_features.csv"
ACTIVE_MODEL_POINTER = MODELS_DIR / "isolation_forest.joblib"  # copy of active version

for _d in (SYNTHETIC_DIR, RAW_DIR, PROCESSED_DIR, CERT_DIR, MODELS_DIR, REPORTS_DIR, LOGS_DIR):
    _d.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------------------
# 2. SYNTHETIC DATA
# ---------------------------------------------------------------------------
SEED = 42
N_EMPLOYEES = 60
N_DAYS = 90
START_DATE = "2026-08-03"          # a Monday
TRAIN_DAYS = 60                    # first 60 days = training window, last 30 = holdout
WEEKEND_WORK_PROB = 0.06           # chance an employee does some weekend work
ABSENCE_PROB = 0.05                # leave / sick days on weekdays
TIMEZONE_LABEL = "IST (UTC+05:30)"  # all synthetic timestamps are local office time
HOME_COUNTRY = "IN"

OFFICES = {
    "Bengaluru": {"country": "IN", "subnet": "10.10"},
    "Mumbai": {"country": "IN", "subnet": "10.20"},
    "Pune": {"country": "IN", "subnet": "10.30"},
    "Hyderabad": {"country": "IN", "subnet": "10.40"},
}
DOMESTIC_TRAVEL_CITIES = ["Delhi", "Chennai", "Kolkata", "Ahmedabad", "Jaipur"]
FOREIGN_LOCATIONS = {   # used ONLY by the compromised-account scenario / benign travel
    "Frankfurt, DE": "DE", "Singapore, SG": "SG", "Amsterdam, NL": "NL",
    "Sao Paulo, BR": "BR", "Toronto, CA": "CA",
}

SENSITIVITY_LEVELS = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"]
SENSITIVE_LEVELS = {"CONFIDENTIAL", "RESTRICTED"}

# Resource catalogue: id -> (display name, type, sensitivity, owner department, source system)
RESOURCES = {
    "fs_public_docs":      ("Company Public Docs", "FILE_SHARE", "PUBLIC", "Shared", "FILE_SHARE"),
    "fs_policies":         ("Policies & Handbooks", "FILE_SHARE", "INTERNAL", "Shared", "FILE_SHARE"),
    "app_email":           ("Corporate Email", "API", "INTERNAL", "Shared", "API"),
    "app_wiki":            ("Engineering Wiki", "FILE_SHARE", "INTERNAL", "Engineering", "FILE_SHARE"),
    "repo_core_platform":  ("Core Platform Source Repo", "REPOSITORY", "RESTRICTED", "Engineering", "FILE_SHARE"),
    "repo_mobile_app":     ("Mobile App Source Repo", "REPOSITORY", "CONFIDENTIAL", "Engineering", "FILE_SHARE"),
    "api_orders":          ("Orders API", "API", "INTERNAL", "Engineering", "API"),
    "cloud_build_artifacts": ("Build Artifact Storage", "CLOUD_STORAGE", "INTERNAL", "Engineering", "CLOUD"),
    "db_prod_replica":     ("Production DB Replica", "DATABASE", "RESTRICTED", "IT Operations", "DATABASE"),
    "sys_admin_console":   ("Infrastructure Admin Console", "API", "RESTRICTED", "IT Operations", "API"),
    "cloud_backups":       ("Cloud Backup Vault", "CLOUD_STORAGE", "CONFIDENTIAL", "IT Operations", "CLOUD"),
    "db_finance_ledger":   ("General Ledger DB", "DATABASE", "CONFIDENTIAL", "Finance", "DATABASE"),
    "db_payroll":          ("Payroll & Salary DB", "DATABASE", "RESTRICTED", "Finance", "DATABASE"),
    "bi_finance_reports":  ("Finance BI Reports", "BI", "CONFIDENTIAL", "Finance", "BI"),
    "fs_hr_records":       ("HR Employee Records", "FILE_SHARE", "RESTRICTED", "HR", "FILE_SHARE"),
    "app_hr_portal":       ("HR Portal", "API", "CONFIDENTIAL", "HR", "API"),
    "db_crm_customers":    ("CRM Customer DB (PII)", "DATABASE", "RESTRICTED", "Sales", "DATABASE"),
    "bi_sales_dashboard":  ("Sales BI Dashboard", "BI", "INTERNAL", "Sales", "BI"),
    "fs_sales_proposals":  ("Sales Proposals Share", "FILE_SHARE", "CONFIDENTIAL", "Sales", "FILE_SHARE"),
    "bi_marketing":        ("Marketing Analytics", "BI", "INTERNAL", "Marketing", "BI"),
    "cloud_marketing_assets": ("Marketing Asset Storage", "CLOUD_STORAGE", "INTERNAL", "Marketing", "CLOUD"),
    "fs_legal_contracts":  ("Legal Contracts Vault", "FILE_SHARE", "RESTRICTED", "Legal", "FILE_SHARE"),
    "db_support_tickets":  ("Support Ticket DB", "DATABASE", "INTERNAL", "Customer Support", "DATABASE"),
    "fs_board_materials":  ("Board Materials", "FILE_SHARE", "RESTRICTED", "Executive", "FILE_SHARE"),
    "ext_personal_cloud":  ("External Cloud Upload (unsanctioned)", "EXTERNAL", "PUBLIC", "External", "CLOUD"),
}
EXTERNAL_DESTINATIONS = {"ext_personal_cloud"}

# Role profiles. `resources` maps resource -> relative usage weight (its permission set).
# schedule = (start_hour, end_hour) local time. dl = downloads: (prob per resource event,
# lognormal median MB, sigma). travel = prob/day of working from another city.
ROLE_PROFILES = {
    "Software Engineer": dict(department="Engineering", count=10, events=(22, 42), schedule=(9, 18),
        resources={"repo_core_platform": 5, "repo_mobile_app": 3, "app_wiki": 4, "api_orders": 3,
                   "cloud_build_artifacts": 2, "app_email": 3, "fs_public_docs": 1},
        dl=(0.10, 6.0, 0.9), ul=(0.05, 3.0, 0.8), travel=0.00, remote=0.25),
    "DevOps Engineer": dict(department="Engineering", count=4, events=(25, 45), schedule=(10, 19),
        resources={"cloud_build_artifacts": 5, "db_prod_replica": 3, "sys_admin_console": 3,
                   "repo_core_platform": 3, "app_wiki": 2, "app_email": 2},
        dl=(0.12, 15.0, 1.0), ul=(0.08, 10.0, 1.0), travel=0.00, remote=0.30),
    "System Administrator": dict(department="IT Operations", count=4, events=(25, 45), schedule=(7, 16),
        resources={"sys_admin_console": 5, "cloud_backups": 3, "db_prod_replica": 2, "app_wiki": 2,
                   "app_email": 2, "fs_policies": 1},
        dl=(0.08, 10.0, 1.0), ul=(0.05, 8.0, 1.0), travel=0.00, remote=0.20),
    "Financial Analyst": dict(department="Finance", count=6, events=(20, 38), schedule=(9, 18),
        resources={"db_finance_ledger": 5, "bi_finance_reports": 4, "app_email": 3, "fs_policies": 1},
        dl=(0.10, 4.0, 0.8), ul=(0.03, 2.0, 0.7), travel=0.00, remote=0.15),
    "Finance Manager": dict(department="Finance", count=2, events=(18, 34), schedule=(9, 19),
        resources={"db_finance_ledger": 3, "db_payroll": 3, "bi_finance_reports": 4, "app_email": 4},
        dl=(0.10, 5.0, 0.8), ul=(0.03, 2.0, 0.7), travel=0.03, remote=0.15),
    "HR Specialist": dict(department="HR", count=4, events=(16, 30), schedule=(9, 18),
        resources={"fs_hr_records": 5, "app_hr_portal": 5, "app_email": 3, "fs_policies": 2},
        dl=(0.07, 2.0, 0.8), ul=(0.04, 1.5, 0.7), travel=0.00, remote=0.15),
    "HR Manager": dict(department="HR", count=1, events=(16, 30), schedule=(9, 18),
        resources={"fs_hr_records": 4, "app_hr_portal": 4, "db_payroll": 2, "app_email": 4},
        dl=(0.07, 2.0, 0.8), ul=(0.04, 1.5, 0.7), travel=0.02, remote=0.15),
    "Sales Executive": dict(department="Sales", count=8, events=(18, 36), schedule=(9, 18),
        resources={"db_crm_customers": 4, "bi_sales_dashboard": 4, "fs_sales_proposals": 3, "app_email": 4},
        dl=(0.08, 3.0, 0.9), ul=(0.04, 2.0, 0.8), travel=0.06, remote=0.20),
    "Sales Manager": dict(department="Sales", count=2, events=(18, 34), schedule=(9, 19),
        resources={"db_crm_customers": 3, "bi_sales_dashboard": 5, "fs_sales_proposals": 3, "app_email": 4},
        dl=(0.08, 3.0, 0.9), ul=(0.04, 2.0, 0.8), travel=0.08, remote=0.20),
    "Marketing Specialist": dict(department="Marketing", count=5, events=(16, 32), schedule=(10, 19),
        resources={"bi_marketing": 5, "cloud_marketing_assets": 4, "app_email": 3, "fs_public_docs": 2},
        dl=(0.12, 8.0, 1.0), ul=(0.10, 8.0, 1.0), travel=0.02, remote=0.30),
    "Legal Counsel": dict(department="Legal", count=3, events=(14, 28), schedule=(9, 18),
        resources={"fs_legal_contracts": 6, "app_email": 4, "fs_policies": 2},
        dl=(0.08, 2.0, 0.7), ul=(0.04, 1.5, 0.7), travel=0.02, remote=0.15),
    "Support Agent": dict(department="Customer Support", count=8, events=(28, 48), schedule=(8, 17),
        resources={"db_support_tickets": 7, "api_orders": 3, "app_email": 3, "fs_public_docs": 1},
        dl=(0.03, 1.0, 0.6), ul=(0.02, 1.0, 0.6), travel=0.00, remote=0.25),
    "Executive": dict(department="Executive", count=3, events=(12, 26), schedule=(8, 19),
        resources={"fs_board_materials": 4, "bi_finance_reports": 3, "bi_sales_dashboard": 3, "app_email": 5},
        dl=(0.08, 4.0, 0.8), ul=(0.04, 2.0, 0.8), travel=0.10, remote=0.20),
}

# Controlled threat scenarios. instances = (in training window, in holdout window).
# Each scenario lasts `days` consecutive working days. The ground truth is written
# to GROUND_TRUTH_CSV and NEVER used for training.
THREAT_SCENARIOS = {
    "malicious_exfiltration":   dict(instances=(1, 3), days=3, roles=["Financial Analyst", "Software Engineer", "Sales Executive", "DevOps Engineer"]),
    "compromised_account":      dict(instances=(1, 3), days=1, roles=None),
    "out_of_role_access":       dict(instances=(1, 3), days=2, roles=["Sales Executive", "Marketing Specialist", "Support Agent", "Software Engineer"]),
    "late_night_access":        dict(instances=(1, 3), days=1, roles=None),
    "negligent_bulk_download":  dict(instances=(1, 3), days=1, roles=["Marketing Specialist", "Sales Executive", "Financial Analyst", "Software Engineer"]),
    "repeated_access_attempts": dict(instances=(1, 3), days=1, roles=None),
    "first_time_resource":      dict(instances=(1, 3), days=1, roles=["Support Agent", "Sales Executive", "Marketing Specialist", "Software Engineer"]),
}
# Benign-but-unusual events (labelled NORMAL) so the benchmark contains realistic
# false-positive pressure: business travel, quarter-end overtime, legitimate large
# release downloads, DHCP address changes.
BENIGN_ANOMALY_RATES = dict(dhcp_new_ip=0.015, overtime=0.02, big_legit_download=0.01)

# ---------------------------------------------------------------------------
# 3. INGESTION / VALIDATION
# ---------------------------------------------------------------------------
REQUIRED_EVENT_COLUMNS = ["timestamp", "employee_id", "event_type", "ip_address", "status"]
OPTIONAL_EVENT_COLUMNS = ["event_id", "resource_id", "source_system", "location",
                          "bytes_transferred", "session_id"]
VALID_EVENT_TYPES = {"LOGIN", "LOGIN_FAILED", "LOGOUT", "FILE_ACCESS", "DB_QUERY",
                     "BI_VIEW", "API_CALL", "DOWNLOAD", "UPLOAD", "ACCESS_DENIED"}
VALID_STATUSES = {"SUCCESS", "FAILURE", "DENIED"}
MAX_UPLOAD_MB = 50
MAX_UPLOAD_ROWS = 500_000
MAX_BYTES_PER_EVENT = 50 * 1024 ** 3   # 50 GB — anything larger is a corrupt record
ADMIN_ACCESS_CODE = os.environ.get("SENTINELLOG_ADMIN_CODE", "sentinel-admin")  # demo gate, NOT real auth

# ---------------------------------------------------------------------------
# 4. FEATURES & BASELINES
# ---------------------------------------------------------------------------
AFTER_HOURS_GRACE_H = 1          # activity > 1h outside the personal schedule = after hours
NIGHT_HOURS = (0, 5)             # 00:00–04:59 local is "night"
WARMUP_DAYS = 7                  # first 7 active days: nothing counts as "first-time"
BASELINE_WINDOW = 30             # rolling window of prior active days
BASELINE_MIN_DAYS = 5            # need ≥ 5 prior days before z-scores are trusted
MAD_SCALE = 1.4826               # makes MAD consistent with σ for normal data
Z_CLIP = 25.0                    # clip extreme robust z-scores for numerical stability
# Robust-z features and their minimum scale (used when MAD == 0, e.g. a user who
# never downloads: a 1 MB download should not produce z = ∞).
BASELINE_FEATURES = {
    "total_events": 4.0,
    "download_mb": 10.0,
    "upload_mb": 10.0,
    "after_hours_events": 2.0,
    "failed_logins": 1.0,
    "sensitive_accesses": 3.0,
    "unique_resources": 1.0,
    "denied_accesses": 1.0,
}
PEER_FEATURES = ["download_mb", "total_events", "sensitive_accesses", "after_hours_events"]
DRIFT_RECENT_DAYS = 14
DRIFT_Z_THRESHOLD = 2.0

# ---------------------------------------------------------------------------
# 5. MACHINE LEARNING (Isolation Forest)
# ---------------------------------------------------------------------------
MODEL_FEATURES = [
    "log_total_events", "log_download_mb", "log_upload_mb", "failed_logins",
    "denied_accesses", "after_hours_ratio", "night_events", "sensitive_ratio",
    "out_of_role_accesses", "unique_ips", "unique_locations",
    "new_ip_count", "new_location_count", "new_resource_count",
    "total_events_z", "download_mb_z", "upload_mb_z", "after_hours_events_z",
    "failed_logins_z", "sensitive_accesses_z", "download_mb_peer_z",
]
ISO_N_ESTIMATORS = 300
ISO_MAX_SAMPLES = 256
ISO_CONTAMINATION = 0.03          # expected share of anomalous user-days
ISO_RANDOM_STATE = 42
ML_SCORE_TOP_PERCENTILE = 99.5    # training anomaly at this percentile maps to ML score 100

# ---------------------------------------------------------------------------
# 6. RULE ENGINE — 9 weighted, explainable rules
# ---------------------------------------------------------------------------
# weight = points contributed at HIGH severity; MEDIUM contributes weight × 0.6.
# The rule score is the capped sum (0–100). `family` groups rules into
# independent signal families used by the confidence engine.
SEVERITY_MULTIPLIER = {"MEDIUM": 0.6, "HIGH": 1.0}
RULES = {
    "R1": dict(name="Unusual data download volume", family="volume", weight=30,
               thresholds=dict(z_medium=3.5, z_high=6.0, min_mb=200.0, high_mb=1000.0)),
    "R2": dict(name="First-time IP address", family="novelty", weight=15,
               thresholds=dict(count_medium=1, count_high=2)),
    "R3": dict(name="First-time location", family="novelty", weight=25,
               thresholds=dict(count_medium=1)),
    "R4": dict(name="First-time resource access", family="novelty", weight=20,
               thresholds=dict(count_medium=1)),
    "R5": dict(name="Unusual login hours", family="context", weight=15,
               thresholds=dict(events_medium=5, z_medium=3.0, night_high=5)),
    "R6": dict(name="Excessive access frequency", family="volume", weight=15,
               thresholds=dict(z_medium=3.5, z_high=6.0, min_ratio=1.5)),
    "R7": dict(name="Sensitive resource access", family="context", weight=20,
               thresholds=dict(out_of_role_sensitive_high=1, z_medium=4.0, min_count=10)),
    "R8": dict(name="Multiple failed login / access attempts", family="context", weight=20,
               thresholds=dict(failed_medium=5, failed_high=10, denied_high=5)),
    "R9": dict(name="Unusual upload / data transfer", family="volume", weight=25,
               thresholds=dict(z_medium=3.5, min_mb=100.0, high_mb=500.0)),
}

# ---------------------------------------------------------------------------
# 7. HYBRID RISK SCORING & CONFIDENCE
# ---------------------------------------------------------------------------
W_ML = 0.5
W_RULES = 0.5
RISK_BANDS = [  # (lower bound inclusive, label) — evaluated top-down
    (80, "CRITICAL"),
    (60, "HIGH"),
    (30, "MEDIUM"),
    (0, "LOW"),
]
INCIDENT_MIN_SCORE = 30           # user-days ≥ this enter the incident queue
ALERT_THRESHOLD = 60              # default escalation threshold (used for evaluation)
ML_ANOMALY_BOUNDARY = 50          # ML score ≥ 50 ⇔ beyond Isolation Forest decision boundary

CONFIDENCE_WEIGHTS = dict(agreement=0.5, concordance=0.25, reliability=0.25)
CONFIDENCE_FULL_HISTORY_DAYS = 20
CONFIDENCE_BANDS = [(70, "HIGH"), (45, "MEDIUM"), (0, "LOW")]
SIGNAL_FAMILIES = ["ml", "volume", "novelty", "context"]


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def risk_category(score: float, bands=None) -> str:
    """Map a 0–100 risk score to LOW / MEDIUM / HIGH / CRITICAL."""
    for lower, label in (bands or RISK_BANDS):
        if score >= lower:
            return label
    return "LOW"


def confidence_label(score: float) -> str:
    for lower, label in CONFIDENCE_BANDS:
        if score >= lower:
            return label
    return "LOW"


def validate_config() -> None:
    """Fail fast on inconsistent configuration."""
    errors = []
    if abs(W_ML + W_RULES - 1.0) > 1e-9:
        errors.append("W_ML + W_RULES must equal 1.0")
    if not 0 < ISO_CONTAMINATION < 0.5:
        errors.append("ISO_CONTAMINATION must be in (0, 0.5)")
    if not 0 < TRAIN_DAYS < N_DAYS:
        errors.append("TRAIN_DAYS must be between 0 and N_DAYS")
    bounds = [b for b, _ in RISK_BANDS]
    if bounds != sorted(bounds, reverse=True) or bounds[-1] != 0:
        errors.append("RISK_BANDS must be descending and end at 0")
    if len(RULES) != 9:
        errors.append("exactly 9 detection rules are expected")
    for rid, rule in RULES.items():
        if rule["family"] not in SIGNAL_FAMILIES:
            errors.append(f"{rid}: unknown family {rule['family']}")
        if not 0 < rule["weight"] <= 100:
            errors.append(f"{rid}: weight must be in (0, 100]")
    if abs(sum(CONFIDENCE_WEIGHTS.values()) - 1.0) > 1e-9:
        errors.append("CONFIDENCE_WEIGHTS must sum to 1.0")
    if sum(p["count"] for p in ROLE_PROFILES.values()) != N_EMPLOYEES:
        errors.append("ROLE_PROFILES counts must sum to N_EMPLOYEES")
    for role, p in ROLE_PROFILES.items():
        unknown = set(p["resources"]) - set(RESOURCES)
        if unknown:
            errors.append(f"{role}: unknown resources {unknown}")
    if BASELINE_MIN_DAYS > BASELINE_WINDOW:
        errors.append("BASELINE_MIN_DAYS must be ≤ BASELINE_WINDOW")
    if errors:
        raise ValueError("Invalid SentinelLog configuration:\n  - " + "\n  - ".join(errors))


validate_config()
