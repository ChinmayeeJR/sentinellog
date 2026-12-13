"""Isolation Forest engine, persistence, end-to-end pipeline, leakage, replay consistency, CERT mapping."""
import re
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

import config
from database import db_manager
from src import anomaly_detection as ad

ROOT = Path(__file__).resolve().parents[1]


def _toy_features(n=400, seed=0):
    rng = np.random.default_rng(seed)
    f = pd.DataFrame({c: rng.normal(0, 1, n) for c in config.MODEL_FEATURES if c.endswith("_z")})
    for c in ("total_events", "download_mb", "upload_mb"):
        f[c] = rng.lognormal(3, 0.3, n)
    for c in ("failed_logins", "denied_accesses", "after_hours_ratio", "night_events", "sensitive_ratio",
              "out_of_role_accesses", "new_ip_count", "new_location_count", "new_resource_count"):
        f[c] = 0.0
    f["unique_ips"], f["unique_locations"] = 1, 1
    f["employee_id"] = [f"E{i % 20}" for i in range(n)]
    f["activity_date"] = [f"2026-09-{i % 28 + 1:02d}" for i in range(n)]
    return f


def test_model_trains_scores_and_ranks_outliers():
    f = _toy_features()
    b = ad.train(f, "vT")
    odd = f.iloc[[0]].copy()
    odd["download_mb_z"], odd["download_mb"], odd["new_location_count"], odd["night_events"] = 25, 5000, 1, 30
    p = ad.predict(b, pd.concat([f.iloc[[1]], odd]))
    assert p["ml_score"].between(0, 100).all()
    assert p["ml_score"].iloc[1] > max(config.ML_ANOMALY_BOUNDARY, p["ml_score"].iloc[0] + 25)
    assert p["is_anomaly"].iloc[1] == 1


def test_training_refuses_labels():
    f = _toy_features()
    f["label"] = 0
    with pytest.raises(ad.ModelValidationError):
        ad.train(f, "vT")


def test_model_save_load_and_tamper_detection(isolated_paths):
    db_manager.init_db()
    b = ad.train(_toy_features(), "v1")
    with db_manager.get_connection() as conn:
        path = ad.save_and_register(conn, b)
        loaded = ad.load_active(conn)
        assert loaded.version == "v1" and config.ACTIVE_MODEL_POINTER.exists()
        path.write_bytes(path.read_bytes() + b"tamper")
        with pytest.raises(ad.ModelValidationError, match="checksum"):
            ad.load_active(conn)


def test_end_to_end_pipeline_and_persistence(isolated_paths, small_dataset):
    """generate → ingest → features → train → score → evaluate-ready, then reopen the DB (restart)."""
    out, data = small_dataset
    from src.ingestion import CSVLogSource, ingest, load_reference_data
    from src.pipeline import rebuild_features, score, train_new_model
    db_manager.init_db()
    with db_manager.get_connection() as conn:
        load_reference_data(conn, data["employees"], data["resources"])
        ingest(CSVLogSource(out / "access_logs.csv"), conn)
        f = rebuild_features(conn)
        b = train_new_model(conn, f)
        s = score(conn, f, b)
    assert s["user_days"] == len(f) and s["incidents"] > 0
    # "restart": brand-new connection, everything is still there
    counts = db_manager.table_counts()
    assert counts["risk_assessments"] == len(f) and counts["investigation_reports"] == s["incidents"]
    assert counts["model_metadata"] == 1 and db_manager.integrity_report()["ok"]
    a = db_manager.read_sql("SELECT * FROM risk_assessments")
    assert a["risk_score"].between(0, 100).all() and a["confidence"].between(0, 100).all()
    assert np.allclose(a["risk_score"], 0.5 * a["ml_score"] + 0.5 * a["rule_score"], atol=0.01)
    # labelled threats should rank far above normal days even on this small dataset
    truth = data["truth"]
    pos = a.merge(truth[truth.label == 1][["employee_id", "activity_date"]], on=["employee_id", "activity_date"])
    assert pos["risk_score"].median() > a["risk_score"].quantile(0.95)


def test_uploaded_day_does_not_shift_history_or_metrics(isolated_paths, small_dataset):
    """Appending a later uploaded day must not move the train/holdout split, change any existing score,
    or enter the evaluation (uploads carry no labels)."""
    out, data = small_dataset
    from src.evaluation import evaluate, load_scored
    from src.ingestion import CSVLogSource, DataFrameLogSource, ingest, load_reference_data
    from src.pipeline import rebuild_features, score, train_new_model
    db_manager.init_db()
    with db_manager.get_connection() as conn:
        load_reference_data(conn, data["employees"], data["resources"])
        ingest(CSVLogSource(out / "access_logs.csv"), conn)
        f = rebuild_features(conn)
        score(conn, f, train_new_model(conn, f))
    before = db_manager.read_sql("SELECT employee_id, activity_date, risk_score FROM risk_assessments")
    split_before = db_manager.read_sql("SELECT employee_id, activity_date, is_training FROM user_day_features")
    m_before = evaluate(60, "holdout", labels=data["truth"])

    ev = data["events"]
    last = ev["timestamp"].str.slice(0, 10).max()
    new_day = (pd.Timestamp(last) + pd.Timedelta(days=7)).strftime("%Y-%m-%d")
    emp = ev["employee_id"].iloc[0]
    upload = ev[ev["employee_id"] == emp].tail(20).copy()
    upload["timestamp"] = new_day + upload["timestamp"].str.slice(10)
    upload["event_id"] = ""
    with db_manager.get_connection() as conn:
        ingest(DataFrameLogSource(upload, "upload.csv"), conn)
        f2 = rebuild_features(conn)
        score(conn, f2)
    after = db_manager.read_sql("SELECT employee_id, activity_date, risk_score FROM risk_assessments")
    split_after = db_manager.read_sql("SELECT employee_id, activity_date, is_training FROM user_day_features")
    assert len(after) == len(before) + 1
    m = before.merge(after, on=["employee_id", "activity_date"], suffixes=("_b", "_a"))
    assert len(m) == len(before) and np.allclose(m["risk_score_b"], m["risk_score_a"])
    assert split_before.merge(split_after, on=["employee_id", "activity_date"]).eval("is_training_x == is_training_y").all()
    scored = load_scored()
    assert not ((scored["employee_id"] == emp) & (scored["activity_date"] == new_day)).any()
    m_after = evaluate(60, "holdout", labels=data["truth"])
    assert m_after["n_user_days"] == m_before["n_user_days"] and m_after["hybrid"] == m_before["hybrid"]


def test_ground_truth_only_read_by_evaluation():
    """Leakage guard: no detection module references the ground-truth labels."""
    offenders = []
    for py in list((ROOT / "src").glob("*.py")) + list((ROOT / "dashboard").glob("*.py")):
        if py.name in ("evaluation.py", "generate_data.py", "cert_pipeline.py"):
            continue  # evaluation reads labels; generator writes them; CERT evaluator reads CERT answers
        text = py.read_text(encoding="utf-8")
        if re.search(r"GROUND_TRUTH|ground_truth|load_labels|y_true", text):
            offenders.append(py.name)
    assert offenders == []
    assert not any(c in ("label", "scenario") for c in config.MODEL_FEATURES)
    schema = (ROOT / "database" / "schema.sql").read_text(encoding="utf-8").lower()
    assert "scenario" not in schema and " label " not in schema


@pytest.mark.skipif(not db_manager.db_ready(), reason="needs the scored demo database")
def test_replay_end_of_day_matches_batch_scores():
    from src.replay import ReplayEngine
    a = db_manager.read_sql("SELECT employee_id, activity_date, risk_score FROM risk_assessments "
                            "ORDER BY risk_score DESC LIMIT 1")
    d = a["activity_date"].iloc[0]
    with db_manager.get_connection() as conn:
        eng = ReplayEngine(conn, d)
    scored, _ = eng.score_until(24)
    batch = db_manager.read_sql("SELECT employee_id, risk_score FROM risk_assessments WHERE activity_date=?", (d,))
    m = scored.merge(batch, on="employee_id", suffixes=("_replay", "_batch"))
    assert len(m) == len(batch)
    assert np.allclose(m["risk_score_replay"], m["risk_score_batch"], atol=0.05)


def test_cert_pipeline_on_format_fixture(isolated_paths, tmp_path):
    """Runs the CERT mapping on a tiny file set in the documented r4.2 layout (a FORMAT fixture, not CERT data)."""
    from src.cert_pipeline import run
    cert = tmp_path / "cert"
    (cert / "answers").mkdir(parents=True)
    rng = np.random.default_rng(3)
    logon, device, email = [], [], []
    users = [f"AAA{i:04d}" for i in range(12)]
    for day in range(1, 61):
        for u in users:
            if day % 7 in (0, 6):
                continue
            h = 8 + rng.integers(0, 2)
            logon.append(dict(id=f"{{L{day}{u}}}", date=f"{(day - 1) // 30 + 1:02d}/{(day - 1) % 30 + 1:02d}/2010 0{h}:1{rng.integers(0, 9)}:00",
                              user=u, pc=f"PC-{u[-2:]}", activity="Logon"))
            for k in range(int(rng.integers(3, 8))):
                email.append(dict(id=f"{{E{day}{u}{k}}}", date=f"{(day - 1) // 30 + 1:02d}/{(day - 1) % 30 + 1:02d}/2010 1{k}:00:00",
                                  user=u, pc=f"PC-{u[-2:]}", to="x@dtaa.com", cc="", bcc="", **{"from": f"{u}@dtaa.com"},
                                  size=str(int(rng.integers(10_000, 40_000))), attachments="0"))
    for k in range(25):  # insider: late-night USB use + large external emails on 02/20
        device.append(dict(id=f"{{D{k}}}", date=f"02/20/2010 23:{k + 10:02d}:00", user="AAA0003", pc="PC-03", activity="Connect"))
        email.append(dict(id=f"{{X{k}}}", date=f"02/20/2010 22:{k + 10:02d}:00", user="AAA0003", pc="PC-03",
                          to="drop@gmail.com", cc="", bcc="", **{"from": "AAA0003@dtaa.com"}, size="9000000", attachments="3"))
    pd.DataFrame(logon).to_csv(cert / "logon.csv", index=False)
    pd.DataFrame(device).to_csv(cert / "device.csv", index=False)
    pd.DataFrame(email).to_csv(cert / "email.csv", index=False)
    pd.DataFrame([dict(dataset="4.2", scenario="2", details="x", user="AAA0003", start="02/20/2010 00:00:00",
                       end="02/20/2010 23:59:59")]).to_csv(cert / "answers" / "insiders.csv", index=False)
    s = run(cert, out_dir=tmp_path)
    assert s["users"] == 12 and s["labelled"] is True
    out = pd.read_csv(tmp_path / "cert_risk_assessments.csv")
    top = out.iloc[0]
    assert top["employee_id"] == "AAA0003" and top["activity_date"] == "2010-02-20"
    assert s["insiders_flagged"] == 1
