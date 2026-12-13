"""
src/anomaly_detection.py — Isolation Forest engine (unsupervised).

How Isolation Forest works (short version, see docs/ML_TRAINING.md):
    It builds many random binary trees. Each tree repeatedly picks a random
    feature and a random split value. Unusual points are *easy to isolate*:
    they end up alone after only a few splits, i.e. at a short path length.
    The anomaly score is derived from the average path length across trees —
    shorter average path = more anomalous. No labels are needed.

Calibration to a 0–100 ML score (so it can be blended with the rule score):
    a = −decision_function(x)      (a > 0 ⇔ beyond the contamination boundary)
    a ≤ 0:  ml = 50 × (a − a_median) / (0 − a_median)      → 0 … 50
    a > 0:  ml = 50 + 50 × a / a_top                       → 50 … 100
    where a_median and a_top (99.5th pct) come from the TRAINING scores only.
    So: typical training day ≈ 0, decision boundary = 50, extreme = 100.

Versioning: each training creates models/isolation_forest_vN.joblib, a
`model_metadata` row (params, calibration, SHA-256, metrics) and copies the
active version to models/isolation_forest.joblib. Loading verifies the
checksum, the scikit-learn version and the feature list.
"""
from __future__ import annotations

import hashlib
import json
import logging
import shutil
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import IsolationForest

import config
from src.features import add_model_columns

log = logging.getLogger(__name__)
Z_FEATURES = [c for c in config.MODEL_FEATURES if c.endswith("_z")]


class ModelValidationError(RuntimeError):
    pass


@dataclass
class ModelBundle:
    model: IsolationForest
    version: str
    feature_list: list[str]
    calibration: dict
    trained_at: str
    sklearn_version: str
    params: dict
    n_training_records: int
    training_start: str
    training_end: str
    feature_reference: dict = field(default_factory=dict)  # training median / scale per input


def build_matrix(f: pd.DataFrame, feature_list: list[str] | None = None) -> np.ndarray:
    feature_list = feature_list or config.MODEL_FEATURES
    f = add_model_columns(f)
    missing = [c for c in feature_list if c not in f.columns]
    if missing:
        raise ModelValidationError(f"feature frame is missing model inputs: {missing}")
    X = f[feature_list].astype(float).fillna(0.0)
    for c in feature_list:
        if c.endswith("_z"):
            X[c] = X[c].clip(-config.Z_CLIP, config.Z_CLIP)
    return X.to_numpy()


def _calibrate(a_train: np.ndarray) -> dict:
    a_med = float(np.median(a_train))
    a_top = float(np.percentile(a_train, config.ML_SCORE_TOP_PERCENTILE))
    return dict(a_median=min(a_med, -1e-6), a_top=max(a_top, 1e-6),
                top_percentile=config.ML_SCORE_TOP_PERCENTILE,
                train_anomaly_rate=float((a_train > 0).mean()))


def to_ml_score(a: np.ndarray, cal: dict) -> np.ndarray:
    a = np.asarray(a, float)
    low = 50.0 * (a - cal["a_median"]) / (0.0 - cal["a_median"])
    high = 50.0 + 50.0 * a / cal["a_top"]
    return np.round(np.clip(np.where(a <= 0, low, high), 0, 100), 2)


def train(f_train: pd.DataFrame, version: str, params: dict | None = None) -> ModelBundle:
    """Fit an Isolation Forest on training-window user-days. Labels are never used."""
    if "label" in f_train.columns or "scenario" in f_train.columns:
        raise ModelValidationError("ground-truth columns must not be passed to training")
    if len(f_train) < 50:
        raise ModelValidationError(f"only {len(f_train)} training rows; need at least 50")
    p = dict(n_estimators=config.ISO_N_ESTIMATORS, max_samples=min(config.ISO_MAX_SAMPLES, len(f_train)),
             contamination=config.ISO_CONTAMINATION, random_state=config.ISO_RANDOM_STATE, n_jobs=-1)
    p.update(params or {})
    X = build_matrix(f_train)
    model = IsolationForest(**p).fit(X)
    a = -model.decision_function(X)
    med = np.median(X, axis=0)
    scale = np.maximum(1.4826 * np.median(np.abs(X - med), axis=0), np.std(X, axis=0) * 0.5) + 1e-6
    ref = {c: dict(median=float(m), scale=float(s)) for c, m, s in zip(config.MODEL_FEATURES, med, scale)}
    return ModelBundle(model=model, version=version, feature_list=list(config.MODEL_FEATURES),
                       calibration=_calibrate(a), trained_at=datetime.now().isoformat(timespec="seconds"),
                       sklearn_version=sklearn.__version__, params={k: v for k, v in p.items() if k != "n_jobs"},
                       n_training_records=len(f_train), training_start=str(f_train["activity_date"].min()),
                       training_end=str(f_train["activity_date"].max()), feature_reference=ref)


def predict(bundle: ModelBundle, f: pd.DataFrame) -> pd.DataFrame:
    """Score user-days with the trained model (no hard-coded scores)."""
    X = build_matrix(f, bundle.feature_list)
    raw = bundle.model.score_samples(X)
    dec = bundle.model.decision_function(X)
    ml = to_ml_score(-dec, bundle.calibration)
    return pd.DataFrame({"employee_id": f["employee_id"].values, "activity_date": f["activity_date"].values,
                         "model_version": bundle.version, "raw_score": np.round(raw, 5),
                         "decision_score": np.round(dec, 5), "ml_score": ml,
                         "is_anomaly": (dec < 0).astype(int)}, index=f.index)


def top_model_drivers(bundle: ModelBundle, row: pd.Series | dict, k: int = 5) -> list[dict]:
    """Which model inputs sit furthest from the training population for this user-day.

    This is a transparent *approximation* of what made the point easy to
    isolate (Isolation Forest has no exact per-feature attribution); it reports
    the input value, the training median and the standardised distance.
    """
    df = add_model_columns(pd.DataFrame([dict(row)]))
    out = []
    for c in bundle.feature_list:
        ref = bundle.feature_reference.get(c)
        if not ref or c not in df.columns:
            continue
        v = float(pd.to_numeric(df[c].iloc[0], errors="coerce") or 0.0)
        d = (v - ref["median"]) / ref["scale"]
        out.append(dict(feature=c, value=round(v, 3), training_median=round(ref["median"], 3),
                        deviation=round(float(np.clip(d, -99, 99)), 2)))
    out.sort(key=lambda x: -abs(x["deviation"]))
    return [o for o in out if abs(o["deviation"]) >= 1.0][:k]


# ------------------------------------------------------------- persistence
def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def next_version(conn: sqlite3.Connection) -> str:
    n = conn.execute("SELECT COUNT(*) FROM model_metadata").fetchone()[0]
    return f"v{n + 1}"


def save_and_register(conn: sqlite3.Connection, bundle: ModelBundle, metrics: dict | None = None,
                      notes: str = "", activate: bool = True) -> Path:
    path = config.MODELS_DIR / f"isolation_forest_{bundle.version}.joblib"
    joblib.dump(bundle, path)
    sha = _sha256(path)
    if activate:
        conn.execute("UPDATE model_metadata SET is_active = 0")
    conn.execute(
        """INSERT INTO model_metadata(model_version, model_type, trained_at, artifact_path, artifact_sha256,
           sklearn_version, n_training_records, training_start, training_end, contamination, n_estimators,
           max_samples, feature_list, calibration, metrics, is_active, notes)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (bundle.version, "IsolationForest", bundle.trained_at, path.name, sha, bundle.sklearn_version,
         bundle.n_training_records, bundle.training_start, bundle.training_end,
         bundle.params["contamination"], bundle.params["n_estimators"], bundle.params["max_samples"],
         json.dumps(bundle.feature_list), json.dumps(bundle.calibration), json.dumps(metrics or {}),
         int(activate), notes))
    if activate:
        shutil.copyfile(path, config.ACTIVE_MODEL_POINTER)
    log.info("Saved model %s -> %s (sha256 %s…)", bundle.version, path.name, sha[:12])
    return path


def activate_version(conn: sqlite3.Connection, version: str) -> None:
    row = conn.execute("SELECT artifact_path FROM model_metadata WHERE model_version = ?", (version,)).fetchone()
    if not row:
        raise ModelValidationError(f"unknown model version {version}")
    load_version(conn, version)  # validates before switching
    conn.execute("UPDATE model_metadata SET is_active = CASE WHEN model_version = ? THEN 1 ELSE 0 END", (version,))
    shutil.copyfile(config.MODELS_DIR / row[0], config.ACTIVE_MODEL_POINTER)


def update_metrics(conn: sqlite3.Connection, version: str, metrics: dict) -> None:
    conn.execute("UPDATE model_metadata SET metrics = ? WHERE model_version = ?", (json.dumps(metrics), version))


def load_version(conn: sqlite3.Connection, version: str) -> ModelBundle:
    row = conn.execute("SELECT artifact_path, artifact_sha256, feature_list FROM model_metadata "
                       "WHERE model_version = ?", (version,)).fetchone()
    if not row:
        raise ModelValidationError(f"model {version} is not registered")
    path = config.MODELS_DIR / row[0]
    if not path.exists():
        raise ModelValidationError(f"model artifact missing: {path.name}")
    if _sha256(path) != row[1]:
        raise ModelValidationError(f"checksum mismatch for {path.name} — artifact was modified")
    bundle = joblib.load(path)
    if not isinstance(bundle, ModelBundle) or not isinstance(bundle.model, IsolationForest):
        raise ModelValidationError("artifact is not a SentinelLog Isolation Forest bundle")
    if bundle.feature_list != json.loads(row[2]):
        raise ModelValidationError("feature list in artifact does not match the registry")
    missing = set(bundle.feature_list) - set(config.MODEL_FEATURES)
    if missing:
        raise ModelValidationError(f"model expects features no longer produced: {missing}")
    if bundle.sklearn_version.split(".")[:2] != sklearn.__version__.split(".")[:2]:
        log.warning("model trained with scikit-learn %s, running %s", bundle.sklearn_version, sklearn.__version__)
    return bundle


def load_active(conn: sqlite3.Connection) -> ModelBundle:
    row = conn.execute("SELECT model_version FROM model_metadata WHERE is_active = 1").fetchone()
    if not row:
        raise ModelValidationError("no active model — run `python -m src.train_model` first")
    return load_version(conn, row[0])
