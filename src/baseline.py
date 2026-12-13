"""
src/baseline.py — per-employee behavioural baselines (median + MAD, robust z).

Why median + MAD instead of mean + std?
    An attack day with 4 GB of downloads inflates a mean and a standard
    deviation so much that the attack hides inside its own baseline. The median
    and the Median Absolute Deviation ignore a few extreme days ("resistant to
    attack-day inflation"), so the reference stays honest.

    robust_z = (x − median) / max(1.4826 × MAD  (or 1.2533 × meanAD if MAD = 0), floor)

    1.4826 × MAD equals σ for normally distributed data. If MAD is 0 (e.g. an
    employee who almost never downloads), we fall back to the mean absolute
    deviation and finally to a per-feature floor from config, so z never
    becomes infinite and a 2 MB download is not flagged as "infinitely unusual".

Leakage control: the baseline for day d uses ONLY that employee's previous
BASELINE_WINDOW active days (never day d itself, never the future). Snapshots
written to `behavioural_baselines` use the training window only.
"""
from __future__ import annotations

from datetime import datetime

import numpy as np
import pandas as pd

import config

FEATURES = list(config.BASELINE_FEATURES)
FLOORS = np.array([config.BASELINE_FEATURES[f] for f in FEATURES], dtype=float)


def robust_stats(window: np.ndarray, floors: np.ndarray = FLOORS) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """median, MAD and safe robust scale for each column of `window` (rows = days)."""
    med = np.median(window, axis=0)
    mad = np.median(np.abs(window - med), axis=0)
    mean_ad = np.mean(np.abs(window - med), axis=0)
    # MAD first; the mean absolute deviation is only a fallback when MAD is exactly 0
    # (using it unconditionally would let a single attack day inflate the scale).
    primary = np.where(mad > 0, config.MAD_SCALE * mad, 1.2533 * mean_ad)
    scale = np.maximum(primary, floors)
    return med, mad, scale


def robust_z(x, med, scale):
    return np.clip((np.asarray(x, float) - med) / scale, -config.Z_CLIP, config.Z_CLIP)


def add_rolling_baselines(f: pd.DataFrame) -> pd.DataFrame:
    """Add `<feat>_med`, `<feat>_z` and `history_days` using prior days only."""
    f = f.sort_values(["employee_id", "activity_date"]).reset_index(drop=True)
    n_f = len(FEATURES)
    med_out = np.full((len(f), n_f), np.nan)
    z_out = np.zeros((len(f), n_f))
    hist = np.zeros(len(f), dtype=int)
    X_all = f[FEATURES].to_numpy(float)
    for _, idx in f.groupby("employee_id").indices.items():
        X = X_all[idx]
        for i in range(len(idx)):
            w = X[max(0, i - config.BASELINE_WINDOW):i]
            hist[idx[i]] = len(w)
            if len(w) >= config.BASELINE_MIN_DAYS:
                med, _, scale = robust_stats(w)
                med_out[idx[i]] = med
                z_out[idx[i]] = robust_z(X[i], med, scale)
    for j, feat in enumerate(FEATURES):
        f[f"{feat}_med"] = np.round(med_out[:, j], 3)
        f[f"{feat}_z"] = np.round(z_out[:, j], 3)
    f["history_days"] = hist
    return f


def baseline_for_day(history_rows: pd.DataFrame) -> dict | None:
    """Baseline from an employee's prior feature rows (used by the live replay)."""
    h = history_rows.sort_values("activity_date").tail(config.BASELINE_WINDOW)
    if len(h) < config.BASELINE_MIN_DAYS:
        return None
    med, mad, scale = robust_stats(h[FEATURES].to_numpy(float))
    return dict(med=med, mad=mad, scale=scale, n=len(h))


def snapshot_baselines(f: pd.DataFrame, employees: pd.DataFrame) -> pd.DataFrame:
    """Training-window baseline per employee and per role (for reports + peer z)."""
    train = f[f["is_training"] == 1].merge(employees[["employee_id", "role"]], on="employee_id", how="left")
    if train.empty:
        return pd.DataFrame()
    now = datetime.now().isoformat(timespec="seconds")
    w_start, w_end = train["activity_date"].min(), train["activity_date"].max()
    rows = []
    for scope, key in (("employee", "employee_id"), ("role", "role")):
        for sid, grp in train.groupby(key):
            X = grp[FEATURES].to_numpy(float)
            med, mad, scale = robust_stats(X)
            for j, feat in enumerate(FEATURES):
                rows.append(dict(scope=scope, scope_id=sid, feature=feat, median=round(med[j], 3),
                                 mad=round(mad[j], 3), robust_scale=round(scale[j], 3),
                                 mean=round(float(X[:, j].mean()), 3),
                                 p95=round(float(np.percentile(X[:, j], 95)), 3),
                                 n_days=len(grp), window_start=w_start, window_end=w_end, computed_at=now))
    return pd.DataFrame(rows)


def add_peer_z(f: pd.DataFrame, snapshots: pd.DataFrame, employees: pd.DataFrame) -> pd.DataFrame:
    """Compare each user-day with the employee's ROLE baseline (training window).

    This distinguishes "normal for a DevOps engineer, unusual for an HR
    specialist": the same 400 MB download gets a small peer z for one role
    and a large one for another."""
    f = f.copy()
    role = f["employee_id"].map(employees.set_index("employee_id")["role"])
    roles = snapshots[snapshots["scope"] == "role"] if not snapshots.empty else snapshots
    for feat in config.PEER_FEATURES:
        if roles.empty:
            f[f"{feat}_peer_z"] = 0.0
            continue
        r = roles[roles["feature"] == feat].set_index("scope_id")
        med = role.map(r["median"])
        scale = role.map(r["robust_scale"])
        z = ((f[feat] - med) / scale).clip(-config.Z_CLIP, config.Z_CLIP)
        f[f"{feat}_peer_z"] = z.fillna(0).round(3)
    return f


def behaviour_drift(f: pd.DataFrame, employee_id: str, snapshots: pd.DataFrame,
                    recent_days: int = config.DRIFT_RECENT_DAYS) -> pd.DataFrame:
    """Has the employee's typical behaviour shifted? Recent-window median vs the
    training-window baseline, in robust-z units, per feature."""
    rows = f[f["employee_id"] == employee_id].sort_values("activity_date").tail(recent_days)
    snap = snapshots[(snapshots["scope"] == "employee") & (snapshots["scope_id"] == employee_id)]
    out = []
    for feat in FEATURES:
        s = snap[snap["feature"] == feat]
        if s.empty or rows.empty:
            continue
        base, scale = float(s["median"].iloc[0]), float(s["robust_scale"].iloc[0])
        recent = float(rows[feat].median())
        shift = (recent - base) / scale if scale else 0.0
        out.append(dict(feature=feat, baseline_median=base, recent_median=recent,
                        shift_z=round(shift, 2), drifting=abs(shift) >= config.DRIFT_Z_THRESHOLD))
    return pd.DataFrame(out)
