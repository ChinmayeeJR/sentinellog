"""
src/replay.py — replayable event-stream simulation (continuous monitoring demo).

SIMULATION: no live feed exists. The engine replays one stored day of events in
time order and, at each "clock" step, scores every employee's PARTIAL day with
the real pipeline components:

    partial events → user-day features → first-time checks against everything
    seen before that day → robust z vs the prior-30-day baseline → role peer z
    → active Isolation Forest → 9 rules → hybrid risk + confidence

Partial-day counts are compared with full-day baselines, so volume-based
scores rise as the day progresses — which is exactly what a streaming
deployment would see.
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta

import numpy as np
import pandas as pd

import config
from src import anomaly_detection as ad
from src.baseline import FEATURES, add_peer_z, baseline_for_day, robust_z
from src.features import ACCESS_TYPES, build_user_day_features
from src.preprocessing import location_country
from src.risk_scoring import assess
from src.rules import apply_rules, effective_rules


class ReplayEngine:
    def __init__(self, conn: sqlite3.Connection, date: str):
        self.date = date
        nxt = (datetime.fromisoformat(date) + timedelta(days=1)).strftime("%Y-%m-%d")
        q = pd.read_sql_query
        self.employees = q("SELECT * FROM employees", conn)
        self.resources = q("SELECT * FROM resources", conn)
        self.day_events = q("SELECT * FROM access_logs WHERE timestamp >= ? AND timestamp < ? ORDER BY timestamp",
                            conn, params=(date, nxt))
        self.day_events["ts"] = pd.to_datetime(self.day_events["timestamp"])
        hist = q("SELECT employee_id, substr(timestamp,1,10) AS d, ip_address, location, resource_id, event_type, status "
                 "FROM access_logs WHERE timestamp < ?", conn, params=(date,))
        self.active_days = hist.groupby("employee_id")["d"].nunique().to_dict()
        self.seen_ips = hist.groupby("employee_id")["ip_address"].agg(set).to_dict()
        self.seen_locs = hist.groupby("employee_id")["location"].agg(set).to_dict()
        acc = hist[hist["event_type"].isin(ACCESS_TYPES) & (hist["status"] == "SUCCESS") & hist["resource_id"].notna()]
        self.seen_res = acc.groupby("employee_id")["resource_id"].agg(set).to_dict()
        self.hist_feats = q("SELECT * FROM user_day_features WHERE activity_date < ?", conn, params=(date,))
        self.snapshots = q("SELECT * FROM behavioural_baselines", conn)
        self.bundle = ad.load_active(conn)
        self.rules = effective_rules()
        self.sens = self.resources.set_index("resource_id")["sensitivity"].to_dict()
        self._baselines = {e: baseline_for_day(g) for e, g in self.hist_feats.groupby("employee_id")}

    def events_until(self, hour: float) -> pd.DataFrame:
        cut = datetime.fromisoformat(self.date) + timedelta(hours=hour)
        return self.day_events[self.day_events["ts"] < cut]

    def score_until(self, hour: float) -> tuple[pd.DataFrame, pd.DataFrame]:
        part = self.events_until(hour)
        if part.empty:
            return pd.DataFrame(), part
        f = build_user_day_features(part.drop(columns=["ts"]), self.employees, self.resources, cutoff="0000-00-00")
        self._novelty(f, part)
        self._deviation(f)
        f = add_peer_z(f, self.snapshots, self.employees)
        preds = ad.predict(self.bundle, f)
        hits, rs = apply_rules(f, self.rules)
        a = assess(f, preds, hits, rs, run_id="replay")
        a = a.merge(self.employees[["employee_id", "name", "department", "role"]], on="employee_id", how="left")
        return a.sort_values("risk_score", ascending=False).reset_index(drop=True), part

    def _novelty(self, f: pd.DataFrame, part: pd.DataFrame) -> None:
        acc = part[part["event_type"].isin(ACCESS_TYPES) & (part["status"] == "SUCCESS") & part["resource_id"].notna()]
        for i, e in f["employee_id"].items():
            warm = self.active_days.get(e, 0) >= config.WARMUP_DAYS
            p = part[part["employee_id"] == e]
            ips = sorted(set(p["ip_address"]) - self.seen_ips.get(e, set())) if warm else []
            locs = sorted(set(p["location"]) - self.seen_locs.get(e, set())) if warm else []
            res = sorted(set(acc[acc["employee_id"] == e]["resource_id"]) - self.seen_res.get(e, set())) if warm else []
            f.at[i, "new_ips"], f.at[i, "new_ip_count"] = ";".join(ips), len(ips)
            f.at[i, "new_locations"], f.at[i, "new_location_count"] = ";".join(locs), len(locs)
            f.at[i, "new_resources"], f.at[i, "new_resource_count"] = ";".join(res), len(res)
            f.at[i, "new_foreign_location_count"] = sum(location_country(l) not in (config.HOME_COUNTRY, "UNKNOWN")
                                                        for l in locs)
            f.at[i, "new_sensitive_resource_count"] = sum(self.sens.get(r) in config.SENSITIVE_LEVELS for r in res)

    def _deviation(self, f: pd.DataFrame) -> None:
        for feat in FEATURES:
            f[f"{feat}_med"] = np.nan
            f[f"{feat}_z"] = 0.0
        f["history_days"] = 0
        for i, e in f["employee_id"].items():
            b = self._baselines.get(e)
            if b is None:
                continue
            x = f.loc[i, FEATURES].to_numpy(float)
            z = robust_z(x, b["med"], b["scale"])
            for j, feat in enumerate(FEATURES):
                f.at[i, f"{feat}_med"] = round(float(b["med"][j]), 3)
                f.at[i, f"{feat}_z"] = round(float(z[j]), 3)
            f.at[i, "history_days"] = b["n"]
