"""
src/risk_scoring.py — Hybrid risk score.

    Hybrid Risk = W_ML × ML score + W_RULES × Rule score      (0.5 / 0.5 by default)

Both inputs are already on 0–100 scales:
    ML score   — calibrated Isolation Forest output (src.anomaly_detection.to_ml_score)
    Rule score — capped sum of weighted rule contributions (src.rules.rule_score)

Categories come from config.RISK_BANDS (LOW < 30 ≤ MEDIUM < 60 ≤ HIGH < 80 ≤ CRITICAL).
"""
from __future__ import annotations

from datetime import datetime

import numpy as np
import pandas as pd

import config
from src.confidence import compute_confidence


def hybrid_score(ml_score, rule_score, w_ml: float = config.W_ML, w_rules: float = config.W_RULES):
    ml = np.clip(np.asarray(ml_score, float), 0, 100)
    rs = np.clip(np.asarray(rule_score, float), 0, 100)
    return np.round(w_ml * ml + w_rules * rs, 2)


def assess(features: pd.DataFrame, predictions: pd.DataFrame, hits: pd.DataFrame,
           rule_scores: pd.Series, run_id: str | None = None) -> pd.DataFrame:
    """Combine ML predictions and rule hits into one risk assessment per user-day."""
    keys = ["employee_id", "activity_date"]
    a = features[keys + ["history_days"]].copy()
    a["rule_score"] = rule_scores.values
    a = a.merge(predictions[keys + ["ml_score", "model_version"]], on=keys, how="left")
    if a["ml_score"].isna().any():
        raise ValueError("every user-day must have an ML prediction before risk scoring")
    a["ml_contribution"] = np.round(config.W_ML * a["ml_score"], 2)
    a["rule_contribution"] = np.round(config.W_RULES * a["rule_score"], 2)
    a["risk_score"] = hybrid_score(a["ml_score"], a["rule_score"])
    a["risk_category"] = a["risk_score"].map(config.risk_category)

    if len(hits):
        grp = hits.sort_values("contribution", ascending=False).groupby(keys)
        agg = pd.DataFrame({
            "triggered_rules": grp["rule_id"].agg(lambda s: ",".join(s)),
            "families": grp["family"].agg(lambda s: ",".join(sorted(set(s)))),
            "n_rules_triggered": grp.size(),
        }).reset_index()
        a = a.merge(agg, on=keys, how="left")
    else:
        a["triggered_rules"], a["families"], a["n_rules_triggered"] = "", "", 0
    a["triggered_rules"] = a["triggered_rules"].fillna("")
    a["families"] = a["families"].fillna("")
    a["n_rules_triggered"] = a["n_rules_triggered"].fillna(0).astype(int)

    conf = compute_confidence(a)
    a = pd.concat([a, conf], axis=1)
    a["run_id"] = run_id
    a["assessed_at"] = datetime.now().isoformat(timespec="seconds")
    return a.drop(columns=["families"])
