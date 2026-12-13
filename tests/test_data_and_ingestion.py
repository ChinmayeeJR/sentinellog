"""Generator, preprocessing, ingestion and upload validation."""
import io

import pandas as pd
import pytest

import config
from database import db_manager
from src.ingestion import CSVLogSource, DataFrameLogSource, ingest, load_reference_data, validate_upload
from src.preprocessing import normalise_events


def test_generator_outputs(small_dataset):
    out, data = small_dataset
    ev, truth = data["events"], data["truth"]
    assert len(data["employees"]) == 24
    assert ev["event_id"].is_unique
    assert {"label", "scenario"}.isdisjoint(ev.columns), "labels must not be inside the event log"
    assert set(truth["label"]) == {0, 1}
    assert truth[truth.label == 1]["scenario"].nunique() >= 5
    assert set(ev["event_type"]) <= config.VALID_EVENT_TYPES
    for f in ("access_logs.csv", "employees.csv", "resources.csv", "ground_truth.csv"):
        assert (out / f).exists()


def test_default_dataset_size_is_at_least_100k():
    if not config.SYNTH_EVENTS_CSV.exists():
        pytest.skip("default dataset not generated")
    n = sum(1 for _ in open(config.SYNTH_EVENTS_CSV, encoding="utf-8")) - 1
    assert n >= 100_000


def test_normalise_rejects_invalid_records():
    raw = pd.DataFrame([
        dict(timestamp="2026-10-01 09:00:00", employee_id="emp001", event_type="login", ip_address="10.0.0.1", status="ok"),
        dict(timestamp="not a date", employee_id="EMP001", event_type="LOGIN", ip_address="10.0.0.1", status="SUCCESS"),
        dict(timestamp="2026-10-01 09:00:00", employee_id="EMP001", event_type="TELEPORT", ip_address="10.0.0.1", status="SUCCESS"),
        dict(timestamp="2026-10-01 09:00:00", employee_id="EMP001", event_type="LOGIN", ip_address="999.1.1.1", status="SUCCESS"),
        dict(timestamp="2026-10-01 09:00:00", employee_id="EMP001", event_type="DOWNLOAD", ip_address="10.0.0.1",
             status="SUCCESS", bytes_transferred="-5"),
        dict(timestamp="2026-10-01 09:05:00", employee_id="EMP001", event_type="LOGIN_FAILED", ip_address="10.0.0.1",
             status="SUCCESS"),
        dict(timestamp="2026-10-01 09:00:00", employee_id="", event_type="LOGIN", ip_address="10.0.0.1", status="SUCCESS"),
    ])
    clean, rejected, rep = normalise_events(raw)
    assert len(clean) == 2
    assert clean.iloc[0]["employee_id"] == "EMP001" and clean.iloc[0]["status"] == "SUCCESS"
    assert rep.rejected == {"invalid_timestamp": 1, "invalid_event_type": 1, "invalid_ip_address": 1,
                           "negative_bytes": 1, "missing_employee_id": 1}
    assert rep.fixes["login_failed_status_set_to_FAILURE"] == 1
    assert len(rejected) == 5 and "rejection_reason" in rejected


def test_normalise_aliases_and_dedupe():
    raw = pd.DataFrame([dict(date="2026-10-01T09:00:00", user="E1", action="LOGIN", ip="10.0.0.1", result="SUCCESS")] * 3)
    clean, _, rep = normalise_events(raw)
    assert len(clean) == 1 and rep.rows_duplicate == 2  # identical rows hash to the same event id


def test_missing_required_column_raises():
    with pytest.raises(ValueError, match="Missing required"):
        normalise_events(pd.DataFrame([dict(timestamp="2026-10-01", employee_id="E1")]))


def test_validate_upload_guards():
    assert validate_upload(b"x", "logs.txt")[1]["errors"]
    assert validate_upload(b"\xff\xfe\x00bad", "a.csv")[1]["errors"]
    assert validate_upload(b"timestamp,employee_id\n2026-10-01,E1\n", "a.csv")[1]["errors"]
    big = b"a" * (config.MAX_UPLOAD_MB * 1024 * 1024 + 10)
    assert "limit" in validate_upload(big, "a.csv")[1]["errors"][0]
    ok = (b"timestamp,employee_id,event_type,ip_address,status\n"
          b"2026-10-01 09:00:00,EMP001,LOGIN,10.0.0.1,SUCCESS\n")
    df, rep = validate_upload(ok, "a.csv")
    assert not rep["errors"] and rep["rows_accepted"] == 1


def test_ingest_registers_unknowns_and_skips_duplicates(isolated_paths, small_dataset):
    out, data = small_dataset
    db_manager.init_db()
    with db_manager.get_connection() as conn:
        load_reference_data(conn, data["employees"], data["resources"])
        r1 = ingest(CSVLogSource(out / "access_logs.csv"), conn)
        assert r1["rows_accepted"] == len(data["events"])
        r2 = ingest(CSVLogSource(out / "access_logs.csv"), conn)  # same file again
        assert r2["rows_accepted"] == 0 and r2["rows_duplicate"] == len(data["events"])
        up = pd.DataFrame([dict(timestamp="2026-10-01 09:00:00", employee_id="NEW999", event_type="DOWNLOAD",
                                resource_id="mystery_share", ip_address="10.9.9.9", status="SUCCESS",
                                bytes_transferred=1000)])
        r3 = ingest(DataFrameLogSource(up, "upload.csv"), conn)
        assert r3["rows_accepted"] == 1 and any("auto-registered" in w for w in r3["warnings"])
        assert conn.execute("SELECT department FROM employees WHERE employee_id='NEW999'").fetchone()[0] == "Unassigned"
    assert db_manager.integrity_report()["foreign_key_violations"] == 0
