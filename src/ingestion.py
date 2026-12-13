"""
src/ingestion.py — pluggable log ingestion into SQLite.

Every source implements `LogSource.load() -> DataFrame` with raw columns; the
shared `ingest()` path then validates (src.preprocessing), registers unknown
employees/resources, de-duplicates against what is already stored and records
an `ingestion_batches` row for provenance.

Implemented sources:
    CSVLogSource        a CSV file on disk (synthetic data, uploads, exports)
    DataFrameLogSource  an in-memory frame (dashboard uploads)
    SQLiteLogSource     a table / query in another SQLite database
    JSONLinesLogSource  JSON-lines export, the usual format of SIEM / REST APIs
A live REST/SIEM connector would subclass LogSource the same way (not shipped:
the prototype does not connect to real company systems).
"""
from __future__ import annotations

import io
import json
import logging
import sqlite3
import uuid
from abc import ABC, abstractmethod
from datetime import datetime
from pathlib import Path

import pandas as pd

import config
from database import db_manager
from src.preprocessing import CleaningReport, normalise_events

log = logging.getLogger(__name__)


class LogSource(ABC):
    source_type = "abstract"

    def __init__(self, name: str):
        self.name = name

    @abstractmethod
    def load(self) -> pd.DataFrame: ...


class CSVLogSource(LogSource):
    source_type = "csv"

    def __init__(self, path: Path | str):
        super().__init__(Path(path).name)
        self.path = Path(path)

    def load(self) -> pd.DataFrame:
        if not self.path.exists():
            raise FileNotFoundError(self.path)
        return pd.read_csv(self.path, dtype=str, keep_default_na=False, na_values=[""])


class DataFrameLogSource(LogSource):
    source_type = "upload"

    def __init__(self, df: pd.DataFrame, name: str = "upload"):
        super().__init__(name)
        self.df = df

    def load(self) -> pd.DataFrame:
        return self.df


class SQLiteLogSource(LogSource):
    source_type = "database"

    def __init__(self, db_path: Path | str, table: str):
        super().__init__(f"{Path(db_path).name}:{table}")
        if not table.replace("_", "").isalnum():
            raise ValueError("table name must be alphanumeric/underscore")
        self.db_path, self.table = Path(db_path), table

    def load(self) -> pd.DataFrame:
        with sqlite3.connect(self.db_path) as conn:
            return pd.read_sql_query(f"SELECT * FROM {self.table}", conn)


class JSONLinesLogSource(LogSource):
    source_type = "api-export"

    def __init__(self, path: Path | str):
        super().__init__(Path(path).name)
        self.path = Path(path)

    def load(self) -> pd.DataFrame:
        rows = [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()]
        return pd.DataFrame(rows)


# --------------------------------------------------------------------------
def load_reference_data(conn: sqlite3.Connection, employees: pd.DataFrame, resources: pd.DataFrame) -> None:
    """Upsert the employee directory and resource catalogue."""
    db_manager.write_frame(conn, "employees", employees, mode="replace-rows")
    db_manager.write_frame(conn, "resources", resources, mode="replace-rows")


def _register_unknowns(conn, clean: pd.DataFrame, rep: CleaningReport) -> None:
    known_e = {r[0] for r in conn.execute("SELECT employee_id FROM employees")}
    new_e = sorted(set(clean["employee_id"]) - known_e)
    if new_e:
        conn.executemany(
            "INSERT INTO employees(employee_id, name, department, role, office, country, is_synthetic) "
            "VALUES (?, ?, 'Unassigned', 'Unknown', 'Unknown', 'UNKNOWN', 0)",
            [(e, f"Unregistered {e}") for e in new_e])
        rep.warnings.append(f"{len(new_e)} unknown employee id(s) auto-registered as 'Unassigned': "
                            f"{', '.join(new_e[:5])}{'…' if len(new_e) > 5 else ''}")
    known_r = {r[0] for r in conn.execute("SELECT resource_id FROM resources")}
    res_ids = set(clean["resource_id"].dropna()) - {""}
    new_r = sorted(res_ids - known_r)
    if new_r:
        conn.executemany(
            "INSERT INTO resources(resource_id, name, resource_type, sensitivity, owner_department, source_system) "
            "VALUES (?, ?, 'UNKNOWN', 'INTERNAL', 'Unknown', 'UNKNOWN')", [(r, r) for r in new_r])
        rep.warnings.append(f"{len(new_r)} unknown resource(s) registered with sensitivity INTERNAL")


def ingest(source: LogSource, conn: sqlite3.Connection) -> dict:
    """Validate + store events from `source`. Returns the ingestion report."""
    batch_id = f"B{datetime.now():%Y%m%d%H%M%S}-{uuid.uuid4().hex[:6]}"
    raw = source.load()
    if len(raw) > config.MAX_UPLOAD_ROWS and source.source_type == "upload":
        raise ValueError(f"Too many rows ({len(raw):,} > {config.MAX_UPLOAD_ROWS:,})")
    clean, rejected, rep = normalise_events(raw)
    conn.execute("INSERT INTO ingestion_batches(batch_id, source_name, source_type, ingested_at, rows_received, "
                 "rows_accepted, rows_rejected, rows_duplicate, status, notes) VALUES (?,?,?,?,?,?,?,?,?,?)",
                 (batch_id, source.name, source.source_type, datetime.now().isoformat(timespec="seconds"),
                  rep.rows_received, 0, rep.rows_rejected, rep.rows_duplicate, "RUNNING", None))
    _register_unknowns(conn, clean, rep)
    clean = clean.copy()
    clean["timestamp"] = clean["timestamp"].dt.strftime("%Y-%m-%d %H:%M:%S")
    clean["batch_id"] = batch_id
    before = db_manager.count_rows(conn, "access_logs")
    db_manager.write_frame(conn, "access_logs", clean, mode="ignore")
    inserted = db_manager.count_rows(conn, "access_logs") - before
    already = len(clean) - inserted
    rep.rows_duplicate += already
    rep.rows_accepted = inserted
    if already:
        rep.warnings.append(f"{already:,} event(s) were already stored and were skipped")
    status = "OK" if rep.rows_rejected == 0 else "OK_WITH_REJECTIONS"
    conn.execute("UPDATE ingestion_batches SET rows_accepted=?, rows_rejected=?, rows_duplicate=?, status=?, notes=? "
                 "WHERE batch_id=?", (inserted, rep.rows_rejected, rep.rows_duplicate, status,
                                      json.dumps(rep.as_dict())[:4000], batch_id))
    if len(rejected):
        rejected.head(5000).to_csv(config.RAW_DIR / f"rejected_{batch_id}.csv", index=False)
    log.info("Ingested %s: %d accepted, %d rejected, %d duplicate", source.name, inserted,
             rep.rows_rejected, rep.rows_duplicate)
    out = rep.as_dict()
    out["batch_id"] = batch_id
    out["status"] = status
    return out


def ingest_synthetic(conn: sqlite3.Connection, synthetic_dir: Path = config.SYNTHETIC_DIR) -> dict:
    """Load the generated synthetic dataset (employees, resources, events)."""
    load_reference_data(conn, pd.read_csv(synthetic_dir / "employees.csv"),
                        pd.read_csv(synthetic_dir / "resources.csv"))
    return ingest(CSVLogSource(synthetic_dir / "access_logs.csv"), conn)


def validate_upload(content: bytes, filename: str) -> tuple[pd.DataFrame | None, dict]:
    """Pre-flight checks for a dashboard upload (before anything touches the DB)."""
    report: dict = {"filename": filename, "errors": [], "warnings": []}
    if not filename.lower().endswith(".csv"):
        report["errors"].append("Only .csv files are accepted.")
        return None, report
    size_mb = len(content) / 1024 / 1024
    report["size_mb"] = round(size_mb, 2)
    if size_mb > config.MAX_UPLOAD_MB:
        report["errors"].append(f"File is {size_mb:.1f} MB; the limit is {config.MAX_UPLOAD_MB} MB.")
        return None, report
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        report["errors"].append("File is not valid UTF-8 text.")
        return None, report
    try:
        df = pd.read_csv(io.StringIO(text), dtype=str, keep_default_na=False, na_values=[""])
    except Exception as exc:  # pandas raises several parser error types
        report["errors"].append(f"Could not parse CSV: {exc}")
        return None, report
    if df.empty:
        report["errors"].append("The file contains no rows.")
        return None, report
    if len(df) > config.MAX_UPLOAD_ROWS:
        report["errors"].append(f"{len(df):,} rows exceeds the {config.MAX_UPLOAD_ROWS:,}-row limit.")
        return None, report
    # formula-injection guard for values that may later be exported to spreadsheets
    risky = df.apply(lambda s: s.astype(str).str.match(r"^[=+\-@]\S*\(").sum()).sum()
    if risky:
        report["warnings"].append(f"{int(risky)} cell(s) look like spreadsheet formulas; they will be stored as text.")
    try:
        clean, rejected, rep = normalise_events(df)
    except ValueError as exc:
        report["errors"].append(str(exc))
        return None, report
    report.update(rep.as_dict())
    report["columns"] = list(df.columns)
    if rep.rows_accepted == 0:
        report["errors"].append("No valid rows after validation.")
    return df, report
