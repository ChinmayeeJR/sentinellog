import sys
from pathlib import Path

import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config  # noqa: E402


@pytest.fixture
def isolated_paths(tmp_path, monkeypatch):
    """Redirect every artefact path to a temp dir so tests never touch real data/models."""
    for name, sub in (("MODELS_DIR", "models"), ("REPORTS_DIR", "reports"), ("PROCESSED_DIR", "processed"),
                      ("RAW_DIR", "raw"), ("DOCS_DIR", "docs")):
        d = tmp_path / sub
        d.mkdir()
        monkeypatch.setattr(config, name, d)
    monkeypatch.setattr(config, "ACTIVE_MODEL_POINTER", tmp_path / "models" / "isolation_forest.joblib")
    monkeypatch.setattr(config, "FEATURES_CSV", tmp_path / "processed" / "user_day_features.csv")
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "test.db")
    monkeypatch.setattr(config, "RULE_OVERRIDES_PATH", tmp_path / "rule_overrides.json")
    return tmp_path


@pytest.fixture(scope="session")
def small_dataset(tmp_path_factory):
    """A small but complete synthetic dataset (24 employees × 60 days)."""
    from src.generate_data import generate
    out = tmp_path_factory.mktemp("synthetic")
    data = generate(n_employees=24, n_days=60, seed=7, start=config.START_DATE, out_dir=out)
    return out, data


def base_row(**kw) -> dict:
    """A quiet, fully-baselined user-day feature row for rule tests."""
    row = dict(employee_id="E1", activity_date="2026-10-10", history_days=30, total_events=30, total_events_med=30,
               total_events_z=0.0, download_mb=10.0, download_mb_med=10.0, download_mb_z=0.0, download_count=2,
               download_mb_peer_z=0.0, upload_mb=1.0, upload_mb_med=1.0, upload_mb_z=0.0, external_upload_mb=0.0,
               after_hours_events=0, after_hours_events_med=0, after_hours_events_z=0.0, night_events=0,
               first_hour=9, last_hour=17, failed_logins=0, failed_logins_med=0, denied_accesses=0,
               sensitive_accesses=5, sensitive_accesses_med=5, sensitive_accesses_z=0.0, out_of_role_sensitive=0,
               out_of_role_resource_list="", new_ip_count=0, new_ips="", new_location_count=0, new_locations="",
               new_foreign_location_count=0, new_resource_count=0, new_resources="", new_sensitive_resource_count=0)
    row.update(kw)
    return row


@pytest.fixture
def quiet_row():
    return base_row


def frame(rows):
    return pd.DataFrame(rows)
