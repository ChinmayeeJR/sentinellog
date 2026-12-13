"""
src/preprocessing.py — cleaning, validation and enrichment of raw access events.

`normalise_events` turns a raw frame from *any* source into the canonical event
schema and returns a rejection report (row-level reasons) instead of silently
dropping data. `enrich_events` adds the context needed for feature engineering
(sensitivity, role permission, after-hours, night, MB).
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field

import numpy as np
import pandas as pd

import config

CANONICAL_COLUMNS = ["event_id", "timestamp", "employee_id", "event_type", "resource_id",
                     "source_system", "ip_address", "location", "bytes_transferred",
                     "status", "session_id"]

COLUMN_ALIASES = {
    "user": "employee_id", "user_id": "employee_id", "userid": "employee_id", "employee": "employee_id",
    "date": "timestamp", "time": "timestamp", "datetime": "timestamp", "event_time": "timestamp",
    "ip": "ip_address", "src_ip": "ip_address", "source_ip": "ip_address",
    "action": "event_type", "activity": "event_type", "type": "event_type",
    "resource": "resource_id", "object": "resource_id", "bytes": "bytes_transferred",
    "size": "bytes_transferred", "result": "status", "outcome": "status", "id": "event_id",
    "session": "session_id", "geo": "location", "city": "location", "source": "source_system",
}
STATUS_ALIASES = {"OK": "SUCCESS", "SUCCEEDED": "SUCCESS", "PASS": "SUCCESS", "ALLOWED": "SUCCESS",
                  "FAIL": "FAILURE", "FAILED": "FAILURE", "ERROR": "FAILURE",
                  "DENY": "DENIED", "BLOCKED": "DENIED", "FORBIDDEN": "DENIED"}
_SAFE_ID = re.compile(r"^[A-Za-z0-9_.@\-]{1,64}$")


@dataclass
class CleaningReport:
    rows_received: int = 0
    rows_accepted: int = 0
    rows_duplicate: int = 0
    rejected: dict = field(default_factory=dict)       # reason -> count
    fixes: dict = field(default_factory=dict)          # repair -> count
    warnings: list = field(default_factory=list)

    @property
    def rows_rejected(self) -> int:
        return int(sum(self.rejected.values()))

    def add(self, bucket: dict, key: str, n: int) -> None:
        if n:
            bucket[key] = bucket.get(key, 0) + int(n)

    def as_dict(self) -> dict:
        return dict(rows_received=self.rows_received, rows_accepted=self.rows_accepted,
                    rows_rejected=self.rows_rejected, rows_duplicate=self.rows_duplicate,
                    rejected=self.rejected, fixes=self.fixes, warnings=self.warnings)


def _valid_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def _hash_id(row: pd.Series) -> str:
    key = "|".join(str(row[c]) for c in ("timestamp", "employee_id", "event_type", "resource_id",
                                         "ip_address", "bytes_transferred", "status"))
    return "H" + hashlib.sha1(key.encode("utf-8")).hexdigest()[:16]


def normalise_events(raw: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame, CleaningReport]:
    """Validate + coerce a raw event frame. Returns (clean, rejected_rows, report)."""
    rep = CleaningReport(rows_received=len(raw))
    df = raw.copy()
    df.columns = [str(c).strip().lower().replace(" ", "_") for c in df.columns]
    df = df.rename(columns={c: COLUMN_ALIASES[c] for c in df.columns
                            if c in COLUMN_ALIASES and COLUMN_ALIASES[c] not in df.columns})
    missing = [c for c in config.REQUIRED_EVENT_COLUMNS if c not in df.columns]
    if missing:
        raise ValueError(f"Missing required column(s): {', '.join(missing)}")
    for c in CANONICAL_COLUMNS:
        if c not in df.columns:
            df[c] = np.nan
    df = df[CANONICAL_COLUMNS].copy()

    reason = pd.Series("", index=df.index, dtype=object)

    def reject(mask: pd.Series, why: str):
        m = mask & (reason == "")
        reason[m] = why
        rep.add(rep.rejected, why, int(m.sum()))

    # timestamps: mixed formats / timezones -> naive local time
    ts = pd.to_datetime(df["timestamp"], errors="coerce", format="mixed", utc=False)
    if getattr(ts.dt, "tz", None) is not None:
        ts = ts.dt.tz_localize(None)
    reject(ts.isna(), "invalid_timestamp")
    reject(ts > pd.Timestamp.now() + pd.Timedelta(days=1), "timestamp_in_future")
    reject(ts < pd.Timestamp("2000-01-01"), "timestamp_too_old")
    df["timestamp"] = ts

    for c in ("employee_id", "event_type", "status", "resource_id", "source_system", "ip_address",
              "location", "session_id", "event_id"):
        df[c] = df[c].astype("string").str.strip()
    df["employee_id"] = df["employee_id"].str.upper()
    reject(df["employee_id"].isna() | (df["employee_id"] == ""), "missing_employee_id")
    reject(~df["employee_id"].fillna("").str.match(_SAFE_ID), "invalid_employee_id")

    df["event_type"] = df["event_type"].str.upper().str.replace(" ", "_")
    reject(~df["event_type"].isin(config.VALID_EVENT_TYPES), "invalid_event_type")

    st = df["status"].str.upper()
    df["status"] = st.map(lambda s: STATUS_ALIASES.get(s, s) if isinstance(s, str) else s)
    reject(~df["status"].isin(config.VALID_STATUSES), "invalid_status")

    reject(~df["ip_address"].fillna("").map(_valid_ip), "invalid_ip_address")

    b = pd.to_numeric(df["bytes_transferred"], errors="coerce")
    rep.add(rep.fixes, "missing_bytes_set_to_0", int(b.isna().sum()))
    b = b.fillna(0)
    reject(b < 0, "negative_bytes")
    reject(b > config.MAX_BYTES_PER_EVENT, "implausible_bytes")
    df["bytes_transferred"] = b.clip(lower=0).round().astype("int64")

    # consistency repairs (counted, not silent)
    bad_fail = (df["event_type"] == "LOGIN_FAILED") & (df["status"] == "SUCCESS")
    rep.add(rep.fixes, "login_failed_status_set_to_FAILURE", int(bad_fail.sum()))
    df.loc[bad_fail, "status"] = "FAILURE"
    bad_deny = (df["event_type"] == "ACCESS_DENIED") & (df["status"] != "DENIED")
    rep.add(rep.fixes, "access_denied_status_set_to_DENIED", int(bad_deny.sum()))
    df.loc[bad_deny, "status"] = "DENIED"

    rid = df["resource_id"].fillna("")
    reject((rid != "") & ~rid.str.match(_SAFE_ID), "invalid_resource_id")
    df["resource_id"] = rid.replace("", pd.NA)
    rep.add(rep.fixes, "missing_location_set_to_Unknown", int(df["location"].isna().sum()))
    df["location"] = df["location"].fillna("Unknown")
    df["source_system"] = df["source_system"].fillna("UNKNOWN")

    rejected = raw.loc[reason != ""].copy()
    rejected["rejection_reason"] = reason[reason != ""]
    clean = df.loc[reason == ""].copy()

    missing_id = clean["event_id"].isna() | (clean["event_id"] == "")
    if missing_id.any():
        clean.loc[missing_id, "event_id"] = clean.loc[missing_id].apply(_hash_id, axis=1)
        rep.add(rep.fixes, "event_id_generated", int(missing_id.sum()))
    before = len(clean)
    clean = clean.drop_duplicates("event_id", keep="first")
    rep.rows_duplicate = before - len(clean)
    clean["session_id"] = clean["session_id"].fillna("")
    clean = clean.sort_values(["timestamp", "employee_id"], kind="stable").reset_index(drop=True)
    rep.rows_accepted = len(clean)
    return clean, rejected, rep


def location_country(loc: str, home: str = config.HOME_COUNTRY) -> str:
    """'Frankfurt, DE' -> 'DE'; known office / domestic cities -> home country."""
    if not isinstance(loc, str) or loc in ("", "Unknown"):
        return "UNKNOWN"
    m = re.search(r",\s*([A-Z]{2})$", loc)
    if m:
        return m.group(1)
    return home


def permitted_resources(role: str, department: str, resources: pd.DataFrame) -> set[str]:
    """A resource is in-role if the role profile grants it, or the employee's own
    department / 'Shared' owns it (fallback for roles not in config)."""
    allowed = set(config.ROLE_PROFILES.get(role, {}).get("resources", {}))
    own = resources.loc[resources["owner_department"].isin([department, "Shared"]), "resource_id"]
    return allowed | set(own)


def enrich_events(events: pd.DataFrame, employees: pd.DataFrame, resources: pd.DataFrame) -> pd.DataFrame:
    """Add per-event context used by feature engineering."""
    ev = events.copy()
    ev["timestamp"] = pd.to_datetime(ev["timestamp"])
    ev["activity_date"] = ev["timestamp"].dt.strftime("%Y-%m-%d")
    ev["hour"] = ev["timestamp"].dt.hour + ev["timestamp"].dt.minute / 60.0
    emp = employees.set_index("employee_id")
    res = resources.set_index("resource_id")
    ev["role"] = ev["employee_id"].map(emp["role"]).fillna("Unknown")
    ev["department"] = ev["employee_id"].map(emp["department"]).fillna("Unknown")
    sched_s = ev["employee_id"].map(emp["schedule_start"]).fillna(9).astype(float)
    sched_e = ev["employee_id"].map(emp["schedule_end"]).fillna(18).astype(float)
    g = config.AFTER_HOURS_GRACE_H
    ev["after_hours"] = ((ev["hour"] < sched_s - g) | (ev["hour"] > sched_e + g)).astype(int)
    ev["night"] = ((ev["hour"] >= config.NIGHT_HOURS[0]) & (ev["hour"] < config.NIGHT_HOURS[1])).astype(int)
    ev["sensitivity"] = ev["resource_id"].map(res["sensitivity"])
    ev["is_sensitive"] = ev["sensitivity"].isin(config.SENSITIVE_LEVELS).astype(int)
    ev["mb"] = ev["bytes_transferred"].astype(float) / (1024 * 1024)
    ev["is_external_dest"] = ev["resource_id"].isin(config.EXTERNAL_DESTINATIONS).astype(int)
    perm = {e: permitted_resources(r["role"], r["department"], resources) for e, r in emp.iterrows()}
    has_res = ev["resource_id"].notna() & (ev["resource_id"] != "")
    in_role = [(not h) or (rid in perm.get(e, set())) or rid in config.EXTERNAL_DESTINATIONS
               for e, rid, h in zip(ev["employee_id"], ev["resource_id"], has_res)]
    ev["out_of_role"] = (~pd.Series(in_role, index=ev.index)).astype(int)
    ev["country"] = ev["location"].map(location_country)
    return ev
