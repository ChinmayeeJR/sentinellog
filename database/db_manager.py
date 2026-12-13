"""
database/db_manager.py — SQLite access layer.

* One place that opens connections (foreign keys ON, WAL journal for the
  dashboard + pipeline running side by side).
* All queries are parameterised; table / column names used in dynamic SQL are
  checked against an allow-list.
* Bulk DataFrame writes go through `write_frame`, which only inserts columns
  that exist in the target table.
"""
from __future__ import annotations

import json
import logging
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

import pandas as pd

import config

log = logging.getLogger(__name__)

TABLES = (
    "employees", "resources", "ingestion_batches", "access_logs", "user_day_features",
    "behavioural_baselines", "model_metadata", "model_predictions", "detection_rules",
    "rule_hits", "pipeline_runs", "risk_assessments", "investigation_reports",
    "analyst_feedback",
)
# Tables derived from access_logs; cleared (children first) when features are rebuilt.
DERIVED_TABLES = ("investigation_reports", "risk_assessments", "rule_hits",
                  "model_predictions", "user_day_features")


def connect(db_path: Path | str | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path or config.DB_PATH), timeout=30)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = NORMAL")
    return conn


@contextmanager
def get_connection(db_path: Path | str | None = None) -> Iterator[sqlite3.Connection]:
    """Context manager: commit on success, rollback on error, always close."""
    conn = connect(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Path | str | None = None) -> None:
    """Create all tables (idempotent) and seed the rule catalogue."""
    schema = Path(config.SCHEMA_PATH).read_text(encoding="utf-8")
    with get_connection(db_path) as conn:
        conn.executescript(schema)
        sync_rule_catalogue(conn)
    log.info("Database initialised at %s", db_path or config.DB_PATH)


def sync_rule_catalogue(conn: sqlite3.Connection, rules: dict | None = None) -> None:
    """Write the effective rule configuration into `detection_rules`."""
    from src.rules import RULE_DESCRIPTIONS, effective_rules  # local import avoids a cycle
    rules = rules or effective_rules()
    conn.executemany(
        """INSERT INTO detection_rules(rule_id, name, family, weight, enabled, thresholds, description)
           VALUES (?,?,?,?,?,?,?)
           ON CONFLICT(rule_id) DO UPDATE SET name=excluded.name, family=excluded.family,
             weight=excluded.weight, enabled=excluded.enabled, thresholds=excluded.thresholds,
             description=excluded.description""",
        [(rid, r["name"], r["family"], float(r["weight"]), int(r.get("enabled", True)),
          json.dumps(r["thresholds"]), RULE_DESCRIPTIONS[rid]) for rid, r in rules.items()],
    )


def _check_table(table: str) -> None:
    if table not in TABLES:
        raise ValueError(f"Unknown table: {table!r}")


def table_columns(conn: sqlite3.Connection, table: str) -> list[str]:
    _check_table(table)
    return [row[1] for row in conn.execute(f"PRAGMA table_info({table})")]


def write_frame(conn: sqlite3.Connection, table: str, df: pd.DataFrame,
                mode: str = "append", chunk: int = 20_000) -> int:
    """Insert a DataFrame into an existing table (mode: append | replace-rows | ignore)."""
    _check_table(table)
    if df.empty:
        return 0
    cols = [c for c in table_columns(conn, table) if c in df.columns]
    verb = {"append": "INSERT", "replace-rows": "INSERT OR REPLACE", "ignore": "INSERT OR IGNORE"}[mode]
    sql = f"{verb} INTO {table} ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})"
    data = df[cols].astype(object).where(df[cols].notna(), None)
    rows = data.itertuples(index=False, name=None)
    total = 0
    batch: list[tuple] = []
    for row in rows:
        batch.append(tuple(_py(v) for v in row))
        if len(batch) >= chunk:
            conn.executemany(sql, batch)
            total += len(batch)
            batch = []
    if batch:
        conn.executemany(sql, batch)
        total += len(batch)
    return total


def _py(v):
    """Convert numpy / pandas scalars to plain Python for sqlite3."""
    if v is None:
        return None
    if hasattr(v, "item"):
        return v.item()
    if isinstance(v, pd.Timestamp):
        return v.isoformat()
    return v


def read_sql(query: str, params: tuple | dict = (), db_path: Path | str | None = None) -> pd.DataFrame:
    with get_connection(db_path) as conn:
        return pd.read_sql_query(query, conn, params=params)


def count_rows(conn: sqlite3.Connection, table: str) -> int:
    _check_table(table)
    return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def table_counts(db_path: Path | str | None = None) -> dict[str, int]:
    with get_connection(db_path) as conn:
        return {t: count_rows(conn, t) for t in TABLES}


def clear_derived(conn: sqlite3.Connection) -> None:
    for t in DERIVED_TABLES:
        conn.execute(f"DELETE FROM {t}")


def db_ready(db_path: Path | str | None = None) -> bool:
    """True when the database exists and holds scored risk assessments."""
    path = Path(db_path or config.DB_PATH)
    if not path.exists():
        return False
    try:
        with get_connection(path) as conn:
            return count_rows(conn, "risk_assessments") > 0
    except sqlite3.Error:
        return False


def integrity_report(db_path: Path | str | None = None) -> dict:
    """Data-integrity checks surfaced on the Data Management page."""
    with get_connection(db_path) as conn:
        checks = {
            "sqlite_integrity": conn.execute("PRAGMA integrity_check").fetchone()[0],
            "foreign_key_violations": len(conn.execute("PRAGMA foreign_key_check").fetchall()),
            "events_unknown_employee": conn.execute(
                "SELECT COUNT(*) FROM access_logs l LEFT JOIN employees e USING(employee_id) "
                "WHERE e.employee_id IS NULL").fetchone()[0],
            "features_without_assessment": conn.execute(
                "SELECT COUNT(*) FROM user_day_features f LEFT JOIN risk_assessments r "
                "USING(employee_id, activity_date) WHERE r.employee_id IS NULL").fetchone()[0],
            "active_models": conn.execute(
                "SELECT COUNT(*) FROM model_metadata WHERE is_active = 1").fetchone()[0],
        }
    checks["ok"] = (checks["sqlite_integrity"] == "ok" and checks["foreign_key_violations"] == 0
                    and checks["events_unknown_employee"] == 0 and checks["active_models"] <= 1)
    return checks
