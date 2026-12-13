"""
src/evaluation.py — the ONLY module that reads ground-truth labels.

Methodology (temporal holdout):
    * The Isolation Forest is fitted on training-window user-days only
      (first TRAIN_DAYS days); labels are never passed to it.
    * Baselines for any day use prior days only.
    * Metrics are reported on the HOLDOUT window (the last N_DAYS − TRAIN_DAYS
      days), which the model never saw.
    * Rule thresholds/weights and the 0.5/0.5 blend were fixed a priori in
      config.py from domain reasoning, not fitted to holdout labels.

A user-day is POSITIVE if the generator injected a threat scenario on it
(label = 1). Every other user-day — including the benign-but-unusual days
(travel, overtime, DHCP, legitimate large downloads) — is NEGATIVE.
A prediction is POSITIVE if risk_score ≥ threshold (default ALERT_THRESHOLD = 60).
"""
from __future__ import annotations

import json
import logging
from datetime import datetime

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, confusion_matrix, roc_auc_score

import config
from database import db_manager

log = logging.getLogger(__name__)


def load_labels() -> pd.DataFrame:
    if not config.GROUND_TRUTH_CSV.exists():
        raise FileNotFoundError("ground truth not found — evaluation is only possible on synthetic data")
    return pd.read_csv(config.GROUND_TRUTH_CSV)


def load_scored(db_path=None) -> pd.DataFrame:
    """Scored user-days that are covered by the synthetic ground truth.

    User-days containing events from dashboard uploads (source_type 'upload') have no labels, so they are left
    out of evaluation instead of being silently counted as negatives.
    """
    scored = db_manager.read_sql(
        "SELECT r.employee_id, r.activity_date, r.risk_score, r.risk_category, r.ml_score, r.rule_score, "
        "r.confidence, r.triggered_rules, f.is_training FROM risk_assessments r "
        "JOIN user_day_features f USING(employee_id, activity_date)", db_path=db_path)
    uploaded = db_manager.read_sql(
        "SELECT DISTINCT a.employee_id, substr(a.timestamp, 1, 10) AS activity_date FROM access_logs a "
        "JOIN ingestion_batches b ON a.batch_id = b.batch_id WHERE b.source_type = 'upload'", db_path=db_path)
    if len(uploaded):
        keys = set(zip(uploaded["employee_id"], uploaded["activity_date"]))
        mask = [(e, d) not in keys for e, d in zip(scored["employee_id"], scored["activity_date"])]
        scored = scored[mask].reset_index(drop=True)
    return scored


def labelled(scored: pd.DataFrame, labels: pd.DataFrame | None = None) -> pd.DataFrame:
    labels = load_labels() if labels is None else labels
    pos = labels[labels["label"] == 1][["employee_id", "activity_date", "scenario"]]
    ben = labels[labels["label"] == 0].groupby(["employee_id", "activity_date"])["scenario"].agg(",".join)
    m = scored.merge(pos, on=["employee_id", "activity_date"], how="left")
    m["y_true"] = m["scenario"].notna().astype(int)
    m["benign_tag"] = m.set_index(["employee_id", "activity_date"]).index.map(ben).fillna("").values
    m["scenario"] = m["scenario"].fillna("")
    return m


def _metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return dict(tp=int(tp), fp=int(fp), fn=int(fn), tn=int(tn), precision=round(prec, 4), recall=round(rec, 4),
                f1=round(f1, 4), false_positive_rate=round(fp / (fp + tn) if fp + tn else 0.0, 5),
                detection_rate=round(rec, 4), accuracy=round((tp + tn) / max(1, tp + tn + fp + fn), 4))


def evaluate(threshold: float = config.ALERT_THRESHOLD, window: str = "holdout",
             scored: pd.DataFrame | None = None, labels: pd.DataFrame | None = None) -> dict:
    scored = load_scored() if scored is None else scored
    m = labelled(scored, labels)
    coverage = None
    if labels is not None or config.GROUND_TRUTH_CSV.exists():
        lab = load_labels() if labels is None else labels
        pos = lab[lab["label"] == 1]
        keys = set(zip(m["employee_id"], m["activity_date"]))
        coverage = float(np.mean([(e, d) in keys for e, d in zip(pos["employee_id"], pos["activity_date"])])) if len(pos) else 0
    if window == "holdout":
        m = m[m["is_training"] == 0]
    elif window == "training":
        m = m[m["is_training"] == 1]
    y = m["y_true"].to_numpy()
    res = dict(threshold=threshold, window=window, n_user_days=int(len(m)), n_positive=int(y.sum()),
               label_coverage=coverage, evaluated_at=datetime.now().isoformat(timespec="seconds"))
    if len(m) == 0 or y.sum() == 0:
        res["error"] = "no labelled positives in this window"
        return res
    res["hybrid"] = _metrics(y, (m["risk_score"] >= threshold).to_numpy().astype(int))
    res["ml_only"] = _metrics(y, (m["ml_score"] >= config.ML_ANOMALY_BOUNDARY).to_numpy().astype(int))
    res["rules_only"] = _metrics(y, (m["rule_score"] >= threshold).to_numpy().astype(int))
    res["roc_auc"] = {k: round(float(roc_auc_score(y, m[c])), 4) for k, c in
                      (("hybrid", "risk_score"), ("ml_only", "ml_score"), ("rules_only", "rule_score"))}
    res["average_precision"] = {k: round(float(average_precision_score(y, m[c])), 4) for k, c in
                                (("hybrid", "risk_score"), ("ml_only", "ml_score"), ("rules_only", "rule_score"))}
    pred = m["risk_score"] >= threshold
    per = []
    for sc, g in m[m["y_true"] == 1].groupby("scenario"):
        per.append(dict(scenario=sc, user_days=int(len(g)), detected=int((g["risk_score"] >= threshold).sum()),
                        detection_rate=round(float((g["risk_score"] >= threshold).mean()), 3),
                        median_risk=round(float(g["risk_score"].median()), 1),
                        categories=g["risk_category"].value_counts().to_dict()))
    res["per_scenario"] = per
    ben = m[m["benign_tag"] != ""]
    res["benign_unusual"] = dict(user_days=int(len(ben)), alerted=int((ben["risk_score"] >= threshold).sum()),
                                 by_type={t: dict(n=int(len(g)), alerted=int((g["risk_score"] >= threshold).sum()),
                                                  median_risk=round(float(g["risk_score"].median()), 1))
                                          for t, g in ben.groupby("benign_tag")})
    fp = m[pred & (m["y_true"] == 0)]
    res["false_positives"] = fp.sort_values("risk_score", ascending=False)[
        ["employee_id", "activity_date", "risk_score", "triggered_rules", "benign_tag"]].head(25).to_dict("records")
    fn = m[~pred & (m["y_true"] == 1)]
    res["missed"] = fn.sort_values("risk_score", ascending=False)[
        ["employee_id", "activity_date", "scenario", "risk_score", "ml_score", "rule_score"]].to_dict("records")
    curve = []
    for t in range(5, 100, 5):
        mm = _metrics(y, (m["risk_score"] >= t).to_numpy().astype(int))
        curve.append(dict(threshold=t, precision=mm["precision"], recall=mm["recall"], f1=mm["f1"],
                          fp=mm["fp"], tp=mm["tp"]))
    res["threshold_curve"] = curve
    return res


def evaluate_and_store(threshold: float = config.ALERT_THRESHOLD) -> dict:
    """Evaluate on holdout + training windows, store JSON, update model metrics, write markdown."""
    hold = evaluate(threshold, "holdout")
    train = evaluate(threshold, "training")
    out = dict(holdout=hold, training=train)
    (config.REPORTS_DIR / "evaluation_report.json").write_text(json.dumps(out, indent=2, default=str), encoding="utf-8")
    with db_manager.get_connection() as conn:
        row = conn.execute("SELECT model_version FROM model_metadata WHERE is_active=1").fetchone()
        if row and "hybrid" in hold:
            from src.anomaly_detection import update_metrics
            update_metrics(conn, row[0], {k: hold[k] for k in ("hybrid", "ml_only", "rules_only", "roc_auc",
                                                                 "average_precision", "threshold")}
                           | {"evaluated_at": hold["evaluated_at"], "n_positive": hold["n_positive"]})
    write_markdown(out)
    return out


def write_markdown(out: dict) -> None:
    h = out["holdout"]
    if "hybrid" not in h:
        return
    L = ["# SentinelLog — Evaluation Report (auto-generated)", "",
         f"_Generated {h['evaluated_at']} by `src/evaluation.py` from the persisted risk assessments. "
         "Numbers below are produced by the code, not written by hand._", "",
         "## Methodology", "",
         "* **Data:** synthetic dataset (see `docs/DATASET.md`); labels come from `data/synthetic/ground_truth.csv` "
         "and are read only by `src/evaluation.py`.",
         f"* **Split:** temporal. Model fitted on the first {config.TRAIN_DAYS} days; metrics reported on the "
         f"later **holdout window** ({h['n_user_days']:,} user-days, {h['n_positive']} labelled threat user-days).",
         f"* **Positive prediction:** hybrid risk ≥ **{h['threshold']}** (HIGH or CRITICAL).",
         "* **Negatives include 'benign-but-unusual' days** (travel, overtime, DHCP changes, legitimate large "
         "downloads) so the false-positive rate is not trivially zero by construction.",
         "* Rule weights/thresholds were fixed in `config.py` before evaluation and were not tuned on holdout labels.",
         "", "## Holdout results", "",
         "| Detector | Precision | Recall | F1 | FPR | TP | FP | FN | TN | ROC-AUC | Avg. precision |",
         "|---|---|---|---|---|---|---|---|---|---|---|"]
    for k, name in (("hybrid", "**Hybrid (0.5 ML + 0.5 rules)**"), ("ml_only", "ML only (IF boundary)"),
                    ("rules_only", f"Rules only (rule score ≥ {h['threshold']})")):
        m = h[k]
        L.append(f"| {name} | {m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | {m['false_positive_rate']:.4f} | "
                 f"{m['tp']} | {m['fp']} | {m['fn']} | {m['tn']} | {h['roc_auc'][k]:.3f} | {h['average_precision'][k]:.3f} |")
    m = h["hybrid"]
    L += ["", "### Confusion matrix (hybrid, holdout)", "", "| | Predicted threat | Predicted normal |", "|---|---|---|",
          f"| **Actual threat** | {m['tp']} (TP) | {m['fn']} (FN) |",
          f"| **Actual normal** | {m['fp']} (FP) | {m['tn']} (TN) |", "",
          "### Detection by scenario (holdout)", "", "| Scenario | User-days | Detected | Rate | Median risk | Categories |",
          "|---|---|---|---|---|---|"]
    for p in h["per_scenario"]:
        L.append(f"| {p['scenario']} | {p['user_days']} | {p['detected']} | {p['detection_rate']:.0%} | "
                 f"{p['median_risk']} | {', '.join(f'{k}: {v}' for k, v in p['categories'].items())} |")
    b = h["benign_unusual"]
    L += ["", "### Benign-but-unusual days (false-positive pressure)", "",
          f"{b['alerted']} of {b['user_days']} benign-unusual holdout user-days crossed the alert threshold.", "",
          "| Type | User-days | Alerted | Median risk |", "|---|---|---|---|"]
    for t, v in b["by_type"].items():
        L.append(f"| {t} | {v['n']} | {v['alerted']} | {v['median_risk']} |")
    L += ["", "### Missed threats (holdout)", ""]
    if h["missed"]:
        L += ["| Employee | Date | Scenario | Risk | ML | Rules |", "|---|---|---|---|---|---|"]
        L += [f"| {x['employee_id']} | {x['activity_date']} | {x['scenario']} | {x['risk_score']} | {x['ml_score']} | "
              f"{x['rule_score']} |" for x in h["missed"]]
    else:
        L.append("None at this threshold.")
    L += ["", "### Threshold sweep (hybrid, holdout)", "", "| Threshold | Precision | Recall | F1 | TP | FP |",
          "|---|---|---|---|---|---|"]
    L += [f"| {c['threshold']} | {c['precision']:.3f} | {c['recall']:.3f} | {c['f1']:.3f} | {c['tp']} | {c['fp']} |"
          for c in h["threshold_curve"]]
    t = out["training"]
    if "hybrid" in t:
        L += ["", "## Training-window results (for reference — the model has seen these days)", "",
              f"Precision {t['hybrid']['precision']:.3f} · Recall {t['hybrid']['recall']:.3f} · "
              f"F1 {t['hybrid']['f1']:.3f} on {t['n_user_days']:,} user-days ({t['n_positive']} positives)."]
    L += ["", "## Honest limitations", "",
          "* Synthetic scenarios are cleaner than real insider activity; real-world precision/recall will be lower.",
          "* The holdout contains only a few dozen positive user-days, so each miss moves recall by several points.",
          "* Subtle scenarios (single first-time access to a sensitive resource) are designed to be hard and are "
          "frequently scored MEDIUM rather than escalated — this is reported, not hidden.",
          "* No CERT ground truth was available in this environment, so no accuracy claim is made for CERT data "
          "(see `docs/CERT_DATASET.md`)."]
    (config.DOCS_DIR / "EVALUATION_REPORT.md").write_text("\n".join(L) + "\n", encoding="utf-8")
