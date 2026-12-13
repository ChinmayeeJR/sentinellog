"""
src/features.py — event logs → one engineered record per (employee, day).

Feature catalogue (why each matters is documented in docs/FEATURES.md):

  volume       total_events, login_count, download_count/_mb, upload_count/_mb,
               external_upload_mb, unique_resources
  access ctl   failed_logins, denied_accesses
  timing       after_hours_events/_ratio (vs the employee's OWN schedule),
               night_events, first_hour, last_hour, is_weekend
  sensitivity  sensitive_accesses/_ratio, out_of_role_accesses, out_of_role_sensitive
  origin       unique_ips, unique_locations
  novelty      new_ip_count, new_location_count, new_foreign_location_count,
               new_resource_count, new_sensitive_resource_count (+ the values)
  sessions     avg_session_minutes
  deviation    *_z robust z-scores and *_peer_z (added by src.baseline)

No ground-truth label is read anywhere in this module.
"""
from __future__ import annotations

import logging

import numpy as np
import pandas as pd

import config
from src.preprocessing import enrich_events

log = logging.getLogger(__name__)

ACCESS_TYPES = {"FILE_ACCESS", "DB_QUERY", "BI_VIEW", "API_CALL", "DOWNLOAD", "UPLOAD"}


def training_cutoff(dates: pd.Series) -> str:
    """First date of the holdout window. Synthetic data: START + TRAIN_DAYS.
    Any other data: the first TRAIN_DAYS/N_DAYS fraction of its date range."""
    d = pd.to_datetime(pd.Series(dates).dropna().unique())
    lo, hi = d.min(), d.max()
    span = (hi - lo).days + 1
    frac = config.TRAIN_DAYS / config.N_DAYS
    return (lo + pd.Timedelta(days=int(round(span * frac)))).strftime("%Y-%m-%d")


def _novelty(ev: pd.DataFrame, col: str, mask: pd.Series | None = None) -> pd.DataFrame:
    """For each employee/day: which values of `col` were never seen before that day."""
    sub = ev if mask is None else ev[mask]
    sub = sub[sub[col].notna() & (sub[col] != "")]
    first = sub.groupby(["employee_id", col])["activity_date"].min().reset_index()
    return first.rename(columns={"activity_date": "first_seen"})


def build_user_day_features(events: pd.DataFrame, employees: pd.DataFrame, resources: pd.DataFrame,
                            cutoff: str | None = None, history: pd.DataFrame | None = None) -> pd.DataFrame:
    """Aggregate events into user-day features (without z-scores).

    `history` (optional) holds earlier events used only to decide what is
    "first-time" — used by the live replay, which scores a partial day.
    """
    ev = enrich_events(events, employees, resources)
    if ev.empty:
        return pd.DataFrame()
    ev["is_download"] = (ev["event_type"] == "DOWNLOAD").astype(int)
    ev["is_upload"] = (ev["event_type"] == "UPLOAD").astype(int)
    ev["is_login"] = ((ev["event_type"] == "LOGIN") & (ev["status"] == "SUCCESS")).astype(int)
    ev["is_failed"] = (ev["event_type"] == "LOGIN_FAILED").astype(int)
    ev["is_denied"] = ((ev["event_type"] == "ACCESS_DENIED") | (ev["status"] == "DENIED")).astype(int)
    ev["is_access"] = (ev["event_type"].isin(ACCESS_TYPES) & (ev["status"] == "SUCCESS")).astype(int)
    ev["dl_mb"] = ev["mb"] * ev["is_download"]
    ev["ul_mb"] = ev["mb"] * ev["is_upload"]
    ev["ext_ul_mb"] = ev["ul_mb"] * ev["is_external_dest"]
    ev["sens_access"] = ev["is_sensitive"] * ev["is_access"]
    ev["oor_access"] = ev["out_of_role"] * ev["is_access"]
    ev["oor_sens"] = ev["out_of_role"] * ev["sens_access"]
    ev["res_for_unique"] = ev["resource_id"].where(ev["is_access"] == 1)

    g = ev.groupby(["employee_id", "activity_date"])
    f = pd.DataFrame({
        "total_events": g.size(),
        "login_count": g["is_login"].sum(),
        "failed_logins": g["is_failed"].sum(),
        "denied_accesses": g["is_denied"].sum(),
        "download_count": g["is_download"].sum(),
        "download_mb": g["dl_mb"].sum(),
        "upload_count": g["is_upload"].sum(),
        "upload_mb": g["ul_mb"].sum(),
        "external_upload_mb": g["ext_ul_mb"].sum(),
        "unique_ips": g["ip_address"].nunique(),
        "unique_locations": g["location"].nunique(),
        "unique_resources": g["res_for_unique"].nunique(),
        "after_hours_events": g["after_hours"].sum(),
        "night_events": g["night"].sum(),
        "first_hour": g["hour"].min().astype(int),
        "last_hour": g["hour"].max().astype(int),
        "sensitive_accesses": g["sens_access"].sum(),
        "out_of_role_accesses": g["oor_access"].sum(),
        "out_of_role_sensitive": g["oor_sens"].sum(),
    }).reset_index()
    f["after_hours_ratio"] = (f["after_hours_events"] / f["total_events"]).round(4)
    access_total = g["is_access"].sum().values
    f["sensitive_ratio"] = np.where(access_total > 0, f["sensitive_accesses"] / np.maximum(access_total, 1), 0).round(4)
    f["is_weekend"] = (pd.to_datetime(f["activity_date"]).dt.day_of_week >= 5).astype(int)
    oor = ev[ev["oor_access"] == 1].groupby(["employee_id", "activity_date"])["resource_id"].agg(
        lambda v: ";".join(sorted(set(str(x) for x in v))))
    f = f.merge(oor.rename("out_of_role_resource_list").reset_index(), on=["employee_id", "activity_date"], how="left")
    f["out_of_role_resource_list"] = f["out_of_role_resource_list"].astype(object).where(
        f["out_of_role_resource_list"].notna(), "")

    # session duration (minutes) — sessions without an id are ignored
    s = ev[ev["session_id"].fillna("") != ""].groupby(["employee_id", "activity_date", "session_id"])["timestamp"]
    sess = ((s.max() - s.min()).dt.total_seconds() / 60).groupby(["employee_id", "activity_date"]).mean()
    f = f.merge(sess.rename("avg_session_minutes").reset_index(), on=["employee_id", "activity_date"], how="left")
    f["avg_session_minutes"] = f["avg_session_minutes"].fillna(0).round(1)

    # ---- novelty / first-time indicators --------------------------------
    full = ev if history is None else pd.concat(
        [enrich_events(history, employees, resources), ev], ignore_index=True)
    active_days = full.groupby("employee_id")["activity_date"].apply(lambda s: sorted(s.unique()))
    warm_end = {e: (days[config.WARMUP_DAYS] if len(days) > config.WARMUP_DAYS else "9999-12-31")
                for e, days in active_days.items()}
    res_sens = resources.set_index("resource_id")["sensitivity"]
    full_access = (full["event_type"].isin(ACCESS_TYPES)) & (full["status"] == "SUCCESS")
    specs = {
        "ip": ("ip_address", None),
        "location": ("location", None),
        "resource": ("resource_id", full_access),
    }
    for key, (col, mask) in specs.items():
        first = _novelty(full, col, mask)
        first = first[first["first_seen"] >= first["employee_id"].map(warm_end)]
        # aggregate to a ';'-joined string (pandas 3 would otherwise build an arrow list dtype)
        new = first.groupby(["employee_id", "first_seen"])[col].agg(
            lambda v: ";".join(sorted(str(x) for x in v))).reset_index()
        new = new.rename(columns={"first_seen": "activity_date", col: f"new_{key}s"})
        f = f.merge(new, on=["employee_id", "activity_date"], how="left")
        f[f"new_{key}s"] = [str(v).split(";") if isinstance(v, str) and v else []
                            for v in f[f"new_{key}s"].astype(object)]
        f[f"new_{key}_count"] = f[f"new_{key}s"].map(len).astype(int)
    from src.preprocessing import location_country
    f["new_foreign_location_count"] = f["new_locations"].apply(
        lambda locs: sum(location_country(l) not in (config.HOME_COUNTRY, "UNKNOWN") for l in locs))
    f["new_sensitive_resource_count"] = f["new_resources"].apply(
        lambda rs: sum(res_sens.get(r) in config.SENSITIVE_LEVELS for r in rs))
    for c in ("new_ips", "new_locations", "new_resources"):
        f[c] = f[c].apply(lambda v: ";".join(v))

    cutoff = cutoff or training_cutoff(f["activity_date"])
    f["is_training"] = (f["activity_date"] < cutoff).astype(int)
    for c in ("download_mb", "upload_mb", "external_upload_mb"):
        f[c] = f[c].round(2)
    f = f.sort_values(["employee_id", "activity_date"]).reset_index(drop=True)
    log.info("Built %d user-day feature rows (cutoff %s)", len(f), cutoff)
    return f


def add_model_columns(f: pd.DataFrame) -> pd.DataFrame:
    """Derived columns consumed by the Isolation Forest (log-scaled volumes)."""
    f = f.copy()
    f["log_total_events"] = np.log1p(f["total_events"])
    f["log_download_mb"] = np.log1p(f["download_mb"])
    f["log_upload_mb"] = np.log1p(f["upload_mb"])
    return f
