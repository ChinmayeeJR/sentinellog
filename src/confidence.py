"""
src/confidence.py — how much should an analyst trust this assessment?

Confidence is NOT the risk score. Risk answers "how bad does this look?";
confidence answers "how sure are we about that verdict?". A day with one huge
rule hit but a calm ML model is risky-looking yet uncertain; a day where the
model, volume rules, novelty rules and context rules all agree is both risky
and well-supported.

    confidence = 100 × ( 0.50 × agreement + 0.25 × concordance + 0.25 × reliability )

  agreement    independent signal families supporting the verdict.
               Families: ml (ML score ≥ 50, i.e. beyond the IF boundary),
               volume (R1/R6/R9), novelty (R2/R3/R4), context (R5/R7/R8).
               If the verdict is elevated (risk ≥ MEDIUM): supporting = k/3,
               capped at 1 (three independent families agreeing = full support).
               If the verdict is LOW: supporting = (4 − k)/4 (quiet signals
               support a "normal" verdict).
  concordance  1 − |ML score − Rule score| / 100 — do the two engines agree?
  reliability  min(1, history_days / 20) — is the personal baseline mature?

Weights and bands live in config (CONFIDENCE_WEIGHTS, CONFIDENCE_BANDS).
"""
from __future__ import annotations

import numpy as np
import pandas as pd

import config


def signal_families(ml_score: float, rule_families: str) -> list[str]:
    fams = set(f for f in str(rule_families or "").split(",") if f)
    if ml_score >= config.ML_ANOMALY_BOUNDARY:
        fams.add("ml")
    return [f for f in config.SIGNAL_FAMILIES if f in fams]


def confidence_components(ml_score: float, rule_score: float, risk_score: float,
                          families: list[str], history_days: int) -> dict:
    k = len(families)
    elevated = risk_score >= config.INCIDENT_MIN_SCORE
    agreement = min(1.0, k / 3.0) if elevated else (len(config.SIGNAL_FAMILIES) - k) / len(config.SIGNAL_FAMILIES)
    concordance = 1.0 - abs(ml_score - rule_score) / 100.0
    reliability = min(1.0, history_days / config.CONFIDENCE_FULL_HISTORY_DAYS)
    w = config.CONFIDENCE_WEIGHTS
    score = 100.0 * (w["agreement"] * agreement + w["concordance"] * concordance + w["reliability"] * reliability)
    score = float(np.clip(round(score, 1), 0, 100))
    return dict(confidence=score, confidence_label=config.confidence_label(score),
                agreement=round(agreement, 3), concordance=round(concordance, 3),
                reliability=round(reliability, 3), n_families=k)


def compute_confidence(a: pd.DataFrame) -> pd.DataFrame:
    """Vectorised over an assessment frame with ml_score, rule_score, risk_score, families, history_days."""
    out = []
    for ml, rs, risk, fam, hist in zip(a["ml_score"], a["rule_score"], a["risk_score"], a["families"],
                                       a["history_days"]):
        fams = signal_families(ml, fam)
        c = confidence_components(ml, rs, risk, fams, int(hist))
        out.append(dict(confidence=c["confidence"], confidence_label=c["confidence_label"],
                        signal_families=",".join(fams)))
    return pd.DataFrame(out, index=a.index)
