"""Baselines, features, rules, risk scoring, confidence and explainability."""
import json

import numpy as np
import pandas as pd
import pytest

import config
from src import rules as R
from src.baseline import add_peer_z, add_rolling_baselines, robust_stats, snapshot_baselines
from src.confidence import confidence_components
from src.explainability import build_report, report_to_pdf_bytes
from src.features import build_user_day_features
from src.risk_scoring import hybrid_score
from tests.conftest import base_row


# ------------------------------------------------------------------ baseline
def test_zero_mad_is_safe():
    window = np.zeros((10, len(config.BASELINE_FEATURES)))
    med, mad, scale = robust_stats(window)
    assert np.all(mad == 0) and np.all(scale > 0)


def _feat_rows(values, emp="E1"):
    rows = []
    for i, v in enumerate(values):
        r = {f: 1.0 for f in config.BASELINE_FEATURES}
        r.update(employee_id=emp, activity_date=f"2026-09-{i + 1:02d}", download_mb=v, is_training=1)
        rows.append(r)
    return pd.DataFrame(rows)


def test_baseline_uses_prior_days_only():
    vals = [10, 12, 11, 9, 10, 11, 10, 500, 10, 10]
    f1 = add_rolling_baselines(_feat_rows(vals))
    vals2 = vals[:-1] + [99999]          # change the FUTURE (last day)
    f2 = add_rolling_baselines(_feat_rows(vals2))
    assert f1.loc[7, "download_mb_z"] == f2.loc[7, "download_mb_z"], "a day's z must not depend on later days"
    assert f1.loc[7, "download_mb_z"] > 10
    assert f1.loc[3, "history_days"] == 3 and f1.loc[3, "download_mb_z"] == 0.0   # below BASELINE_MIN_DAYS


def test_robust_baseline_resists_attack_day_inflation():
    vals = [10, 11, 9, 10, 12, 10, 5000, 11, 10, 300]
    f = add_rolling_baselines(_feat_rows(vals))
    assert f.loc[9, "download_mb_med"] < 15     # the 5 GB day does not drag the median up
    assert f.loc[9, "download_mb_z"] > 3.5


def test_peer_z_differs_by_role():
    rows = pd.concat([_feat_rows([400] * 8, "DEV"), _feat_rows([2] * 8, "HR")], ignore_index=True)
    emp = pd.DataFrame(dict(employee_id=["DEV", "HR"], role=["DevOps Engineer", "HR Specialist"]))
    snaps = snapshot_baselines(rows, emp)
    probe = pd.DataFrame([dict(employee_id="DEV", download_mb=400.0), dict(employee_id="HR", download_mb=400.0)])
    for f in config.PEER_FEATURES:
        if f not in probe:
            probe[f] = 1.0
    z = add_peer_z(probe, snaps, emp)["download_mb_peer_z"]
    assert abs(z.iloc[0]) < 1 and z.iloc[1] > 10


# ------------------------------------------------------------------ features
def test_first_time_ip_only_after_warmup():
    emp = pd.DataFrame([dict(employee_id="E1", role="Unknown", department="X", schedule_start=9, schedule_end=18)])
    res = pd.DataFrame([dict(resource_id="r1", sensitivity="INTERNAL", owner_department="X")])
    ev = []
    for d in range(1, 13):
        ip = "10.0.0.1" if d not in (2, 11) else f"10.0.0.{d + 50}"
        ev.append(dict(event_id=f"e{d}", timestamp=f"2026-09-{d:02d} 10:00:00", employee_id="E1", event_type="FILE_ACCESS",
                       resource_id="r1", ip_address=ip, location="Pune", bytes_transferred=10, status="SUCCESS",
                       session_id="s"))
    ev.append(dict(event_id="late", timestamp="2026-09-12 23:30:00", employee_id="E1", event_type="FILE_ACCESS",
                   resource_id="r1", ip_address="10.0.0.1", location="Pune", bytes_transferred=10, status="SUCCESS",
                   session_id="s"))
    f = build_user_day_features(pd.DataFrame(ev), emp, res).set_index("activity_date")
    assert f.loc["2026-09-02", "new_ip_count"] == 0        # inside warm-up: suppressed
    assert f.loc["2026-09-11", "new_ip_count"] == 1        # after warm-up: flagged
    assert f.loc["2026-09-11", "new_ips"] == "10.0.0.61"
    assert f.loc["2026-09-12", "after_hours_events"] == 1  # 23:30 is outside the 09–18 schedule


# --------------------------------------------------------------------- rules
def test_quiet_day_fires_nothing():
    assert R.evaluate_rules(base_row()) == []


@pytest.mark.parametrize("rid, overrides, sev", [
    ("R1", dict(download_mb=2500, download_mb_z=25), "HIGH"),
    ("R1", dict(download_mb=300, download_mb_z=4), "MEDIUM"),
    ("R2", dict(new_ip_count=1, new_ips="1.2.3.4"), "MEDIUM"),
    ("R3", dict(new_location_count=1, new_locations="Frankfurt, DE", new_foreign_location_count=1), "HIGH"),
    ("R4", dict(new_resource_count=1, new_resources="db_payroll", new_sensitive_resource_count=1), "HIGH"),
    ("R5", dict(night_events=12, after_hours_events=12), "HIGH"),
    ("R6", dict(total_events=120, total_events_z=8), "HIGH"),
    ("R7", dict(out_of_role_sensitive=3, out_of_role_resource_list="fs_hr_records"), "HIGH"),
    ("R8", dict(failed_logins=12), "HIGH"),
    ("R9", dict(external_upload_mb=800, upload_mb=800), "HIGH"),
])
def test_each_rule_triggers_with_evidence(rid, overrides, sev):
    hits = {h.rule_id: h for h in R.evaluate_rules(base_row(**overrides))}
    assert rid in hits
    h = hits[rid]
    assert h.severity == sev and h.evidence and h.condition
    assert h.contribution == config.RULES[rid]["weight"] * config.SEVERITY_MULTIPLIER[sev]


def test_rule_score_is_capped_and_rules_can_be_disabled():
    row = base_row(download_mb=3000, download_mb_z=25, external_upload_mb=900, upload_mb=900, night_events=20,
                   failed_logins=20, out_of_role_sensitive=5, new_location_count=1, new_foreign_location_count=1)
    assert R.rule_score(R.evaluate_rules(row)) == 100
    rules = R.effective_rules_defaults()
    rules["R1"]["enabled"] = False
    assert "R1" not in {h.rule_id for h in R.evaluate_rules(row, rules)}


def test_rule_overrides_are_validated():
    with pytest.raises(ValueError):
        R.apply_overrides(R.effective_rules_defaults(), {"R1": {"weight": 500}})
    with pytest.raises(ValueError):
        R.apply_overrides(R.effective_rules_defaults(), {"R1": {"thresholds": {"bogus": 1}}})
    with pytest.raises(ValueError):
        R.apply_overrides(R.effective_rules_defaults(), {"R99": {"weight": 5}})


# ------------------------------------------------------------- risk + conf
def test_hybrid_formula_and_categories():
    assert hybrid_score(80, 40) == pytest.approx(60.0)
    assert hybrid_score(150, -5) == pytest.approx(50.0)   # inputs are clipped to 0–100
    assert [config.risk_category(s) for s in (0, 29.9, 30, 59.9, 60, 79.9, 80, 100)] == \
        ["LOW", "LOW", "MEDIUM", "MEDIUM", "HIGH", "HIGH", "CRITICAL", "CRITICAL"]


def test_confidence_is_not_risk_and_rises_with_agreement():
    lone = confidence_components(ml_score=10, rule_score=90, risk_score=50, families=["volume"], history_days=30)
    agree = confidence_components(ml_score=90, rule_score=90, risk_score=90,
                                  families=["ml", "volume", "novelty", "context"], history_days=30)
    young = confidence_components(ml_score=90, rule_score=90, risk_score=90,
                                  families=["ml", "volume", "novelty", "context"], history_days=2)
    assert agree["confidence"] > lone["confidence"]
    assert agree["confidence"] > young["confidence"]           # immature baselines lower confidence
    quiet = confidence_components(ml_score=0, rule_score=0, risk_score=0, families=[], history_days=30)
    assert quiet["confidence"] == 100 and quiet["confidence_label"] == "HIGH"  # confidently normal


# ----------------------------------------------------------- explainability
def test_report_is_evidence_traceable():
    row = base_row(download_mb=2500.0, download_mb_z=25.0, download_count=40, external_upload_mb=800.0, upload_mb=800.0)
    hits = [h.to_dict() for h in R.evaluate_rules(row)]
    rs = R.rule_score(R.evaluate_rules(row))
    ass = dict(ml_score=100.0, rule_score=rs, risk_score=float(hybrid_score(100, rs)),
               risk_category=config.risk_category(float(hybrid_score(100, rs))))
    emp = dict(employee_id="E1", name="Test User", role="Financial Analyst", department="Finance", office="Pune",
               schedule_start=9, schedule_end=18)
    rep = build_report(emp, row, ass, hits, dict(model_version="vT", decision_score=-0.2))
    assert "2,500 MB" in rep["narrative"] and "Test User" in rep["narrative"]
    assert "EXFILTRATION" in rep["recommended_actions"][0]
    assert {h["rule_id"] for h in rep["triggered_rules"]} == {"R1", "R9"}
    assert "not proof" in rep["narrative"]
    json.dumps(rep)  # serialisable
    assert report_to_pdf_bytes(rep)[:4] == b"%PDF"
