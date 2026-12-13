"""
dashboard/data.py — read-only, cached data access for the dashboard pages.

Every number on every page comes from these queries against SQLite (no
hard-coded metrics). Write actions call `clear()` so the next render reloads.
"""
from __future__ import annotations

import json

import pandas as pd
import streamlit as st

from database import db_manager

TTL = 600


def clear() -> None:
    st.cache_data.clear()


@st.cache_data(ttl=TTL, show_spinner=False)
def employees() -> pd.DataFrame:
    return db_manager.read_sql("SELECT * FROM employees ORDER BY employee_id")


@st.cache_data(ttl=TTL, show_spinner=False)
def resources() -> pd.DataFrame:
    return db_manager.read_sql("SELECT * FROM resources")


@st.cache_data(ttl=TTL, show_spinner=False)
def assessments() -> pd.DataFrame:
    """Risk assessments joined with employee directory and key features."""
    return db_manager.read_sql(
        """SELECT r.*, e.name, e.department, e.role, e.office,
                  f.is_training, f.total_events, f.download_mb, f.upload_mb, f.after_hours_events,
                  f.failed_logins, f.new_ip_count, f.new_location_count, f.new_resource_count
           FROM risk_assessments r
           JOIN employees e USING(employee_id)
           JOIN user_day_features f USING(employee_id, activity_date)""")


@st.cache_data(ttl=TTL, show_spinner=False)
def features() -> pd.DataFrame:
    return db_manager.read_sql("SELECT * FROM user_day_features")


@st.cache_data(ttl=TTL, show_spinner=False)
def rule_hits() -> pd.DataFrame:
    return db_manager.read_sql(
        "SELECT h.*, d.name AS rule_name, d.family FROM rule_hits h JOIN detection_rules d USING(rule_id)")


@st.cache_data(ttl=TTL, show_spinner=False)
def rules_catalogue() -> pd.DataFrame:
    return db_manager.read_sql("SELECT * FROM detection_rules ORDER BY CAST(SUBSTR(rule_id, 2) AS INTEGER)")


@st.cache_data(ttl=TTL, show_spinner=False)
def daily_events() -> pd.DataFrame:
    return db_manager.read_sql(
        """SELECT substr(timestamp, 1, 10) AS activity_date, COUNT(*) AS events,
                  SUM(CASE WHEN event_type='DOWNLOAD' THEN bytes_transferred ELSE 0 END)/1048576.0 AS download_mb,
                  SUM(CASE WHEN event_type='LOGIN_FAILED' THEN 1 ELSE 0 END) AS failed_logins,
                  COUNT(DISTINCT employee_id) AS active_employees
           FROM access_logs GROUP BY 1 ORDER BY 1""")


@st.cache_data(ttl=TTL, show_spinner=False)
def models() -> pd.DataFrame:
    return db_manager.read_sql("SELECT * FROM model_metadata ORDER BY trained_at DESC")


@st.cache_data(ttl=TTL, show_spinner=False)
def predictions() -> pd.DataFrame:
    return db_manager.read_sql(
        "SELECT p.*, f.is_training FROM model_predictions p JOIN user_day_features f USING(employee_id, activity_date)")


@st.cache_data(ttl=TTL, show_spinner=False)
def runs() -> pd.DataFrame:
    return db_manager.read_sql("SELECT * FROM pipeline_runs ORDER BY started_at DESC")


@st.cache_data(ttl=TTL, show_spinner=False)
def batches() -> pd.DataFrame:
    return db_manager.read_sql("SELECT * FROM ingestion_batches ORDER BY ingested_at DESC")


@st.cache_data(ttl=TTL, show_spinner=False)
def baselines() -> pd.DataFrame:
    return db_manager.read_sql("SELECT * FROM behavioural_baselines")


@st.cache_data(ttl=TTL, show_spinner=False)
def counts() -> dict:
    return db_manager.table_counts()


def feedback() -> pd.DataFrame:  # not cached: analysts expect their verdict to show immediately
    return db_manager.read_sql("SELECT * FROM analyst_feedback ORDER BY created_at DESC")


@st.cache_data(ttl=TTL, show_spinner=False)
def employee_events(employee_id: str, start: str, end: str) -> pd.DataFrame:
    return db_manager.read_sql(
        "SELECT l.*, r.sensitivity, r.name AS resource_name FROM access_logs l LEFT JOIN resources r USING(resource_id) "
        "WHERE l.employee_id = ? AND l.timestamp >= ? AND l.timestamp < ? ORDER BY l.timestamp",
        (employee_id, start, end))


@st.cache_data(ttl=TTL, show_spinner=False)
def report(employee_id: str, activity_date: str) -> dict | None:
    df = db_manager.read_sql("SELECT report_json FROM investigation_reports WHERE employee_id=? AND activity_date=?",
                             (employee_id, activity_date))
    return json.loads(df["report_json"].iloc[0]) if len(df) else None


@st.cache_data(ttl=TTL, show_spinner=False)
def all_reports() -> pd.DataFrame:
    return db_manager.read_sql(
        "SELECT i.employee_id, i.activity_date, i.risk_score, i.risk_category, i.narrative, e.name, e.department "
        "FROM investigation_reports i JOIN employees e USING(employee_id) ORDER BY i.risk_score DESC")


def active_model() -> pd.Series | None:
    m = models()
    act = m[m["is_active"] == 1]
    return act.iloc[0] if len(act) else None
