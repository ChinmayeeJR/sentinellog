"""Configuration validation and database layer."""
import pandas as pd
import pytest

import config
from database import db_manager


def test_config_is_valid():
    config.validate_config()
    assert len(config.RULES) == 9
    assert config.W_ML == 0.5 and config.W_RULES == 0.5


def test_invalid_config_fails_fast(monkeypatch):
    monkeypatch.setattr(config, "W_ML", 0.7)
    with pytest.raises(ValueError, match="W_ML"):
        config.validate_config()


def test_init_db_is_idempotent_and_seeds_rules(isolated_paths):
    db_manager.init_db()
    db_manager.init_db()
    with db_manager.get_connection() as conn:
        assert db_manager.count_rows(conn, "detection_rules") == 9
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1


def test_write_frame_only_known_tables_and_columns(isolated_paths):
    db_manager.init_db()
    with db_manager.get_connection() as conn:
        with pytest.raises(ValueError):
            db_manager.write_frame(conn, "employees; DROP TABLE x", pd.DataFrame([{"a": 1}]))
        n = db_manager.write_frame(conn, "employees", pd.DataFrame([dict(employee_id="E1", name="A", department="D",
                                                                         role="R", junk_column="ignored")]))
        assert n == 1


def test_transaction_rolls_back_on_error(isolated_paths):
    db_manager.init_db()
    with pytest.raises(RuntimeError):
        with db_manager.get_connection() as conn:
            conn.execute("INSERT INTO employees(employee_id, name, department, role) VALUES ('E9','x','d','r')")
            raise RuntimeError("boom")
    with db_manager.get_connection() as conn:
        assert db_manager.count_rows(conn, "employees") == 0
