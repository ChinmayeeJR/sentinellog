"""Build a small CSV for a *live* upload demo, and undo the demo afterwards.

    python -m src.make_live_demo            # writes data/demo/live_demo_upload.csv (+ a scenario note)
    python -m src.make_live_demo --reset    # removes every dashboard-uploaded batch and re-scores

The file holds ONE new working day (a week after the synthetic period ends) for six existing employees:

* five ordinary days: each employee's own Monday from the synthetic log, moved forward one week;
* one simulated attack on top of a sixth employee's ordinary day: night-time login from an unknown overseas IP
  after failed attempts, HR/payroll data the role never uses, a 2.8 GB download and 2 GB sent to an unsanctioned
  personal cloud;
* three deliberately bad rows (invalid timestamp, invalid IP, an exact duplicate) to show validation.

Everything is SYNTHETIC. The overseas IP is from 203.0.113.0/24, a range reserved for documentation (RFC 5737).
The data is written to a file only: nothing reaches the database until someone uploads it in the dashboard.
Uploaded days carry no labels, so src.evaluation leaves them out of precision/recall.
"""
from __future__ import annotations

import argparse
import sqlite3

import pandas as pd

import config
from database import db_manager
from src.logging_setup import setup_logging

DEMO_DIR = config.BASE_DIR / "data" / "demo"
DEMO_CSV = DEMO_DIR / "live_demo_upload.csv"
NOTE_MD = DEMO_DIR / "LIVE_DEMO_SCENARIO.md"
SOURCE_DAY, DEMO_DAY = "2026-10-26", "2026-11-02"   # both Mondays; DEMO_DAY is after the 90-day period
ATTACK_IP, ATTACK_LOC = "203.0.113.45", "Singapore, SG"
MB = 1024 * 1024
COLS = ["event_id", "timestamp", "employee_id", "event_type", "resource_id", "source_system", "ip_address",
        "location", "bytes_transferred", "status", "session_id"]


def _pick_employees(events: pd.DataFrame, emp: pd.DataFrame, risk: pd.DataFrame):
    """Five quiet employees from different departments + one quiet Sales/Marketing employee as the attacker."""
    flagged = set(risk.loc[risk["risk_score"] >= config.ALERT_THRESHOLD, "employee_id"])  # never alerted before
    quiet = set(risk[(risk["activity_date"] == SOURCE_DAY) & (risk["risk_score"] < 15)]["employee_id"])
    active = events[events["timestamp"].str.startswith(SOURCE_DAY)].groupby("employee_id").size()
    pool = emp[emp["employee_id"].isin(quiet - flagged) & emp["employee_id"].isin(active[active >= 15].index)]
    pool = pool.sort_values("employee_id")
    attacker_pool = pool[pool["department"].isin(["Sales", "Marketing"])]
    if attacker_pool.empty:
        attacker_pool = pool
    attacker = attacker_pool.iloc[0]
    normals = (pool[pool["employee_id"] != attacker["employee_id"]]
               .drop_duplicates("department").head(5))
    return attacker, normals


def _shift_day(day_events: pd.DataFrame) -> pd.DataFrame:
    out = day_events.copy()
    out["timestamp"] = DEMO_DAY + out["timestamp"].str.slice(10)
    out["event_id"] = ""                       # let ingestion hash new ids (old ids would be skipped as duplicates)
    out["session_id"] = out["session_id"].astype(str) + "-D"
    return out


def _attack_events(emp_id: str) -> pd.DataFrame:
    src = {k: v[4] for k, v in config.RESOURCES.items()}
    rows = []

    def add(t, etype, res="", nbytes=800, status="SUCCESS"):
        rows.append(dict(event_id="", timestamp=f"{DEMO_DAY} {t}", employee_id=emp_id, event_type=etype,
                         resource_id=res, source_system=src.get(res, "VPN"), ip_address=ATTACK_IP,
                         location=ATTACK_LOC, bytes_transferred=int(nbytes), status=status, session_id="SDEMO-ATTACK"))
    for t in ("22:38:12", "22:38:40", "22:39:05"):
        add(t, "LOGIN_FAILED", status="FAILURE")
    add("22:39:31", "LOGIN")
    add("22:42:10", "FILE_ACCESS", "fs_hr_records", 52_000)
    add("22:44:02", "DB_QUERY", "db_payroll", 81_000)
    add("22:46:30", "ACCESS_DENIED", "fs_board_materials", 0, "DENIED")
    add("22:47:05", "ACCESS_DENIED", "fs_board_materials", 0, "DENIED")
    for i, mb in enumerate((310, 280, 255, 240, 230, 215)):            # payroll extract, ~1.5 GB
        add(f"22:{50 + i}:{(i * 7) % 60:02d}", "DOWNLOAD", "db_payroll", mb * MB)
    for i, mb in enumerate((360, 330, 320, 300)):                      # HR records, ~1.3 GB
        add(f"23:{10 + 3 * i}:{(i * 11) % 60:02d}", "DOWNLOAD", "fs_hr_records", mb * MB)
    for i, mb in enumerate((540, 520, 510, 480)):                      # ~2 GB out to personal cloud
        add(f"23:{35 + 4 * i}:{(i * 13) % 60:02d}", "UPLOAD", "ext_personal_cloud", mb * MB)
    add("23:56:40", "LOGOUT")
    return pd.DataFrame(rows)


def build() -> dict:
    with db_manager.get_connection() as conn:
        events = pd.read_sql("SELECT * FROM access_logs WHERE timestamp LIKE ?", conn, params=(f"{SOURCE_DAY}%",))
        emp = pd.read_sql("SELECT employee_id, name AS full_name, department, role FROM employees", conn)
        risk = pd.read_sql("SELECT employee_id, activity_date, risk_score FROM risk_assessments", conn)
    if events.empty or risk.empty:
        raise SystemExit("Run the pipeline first: python -m src.generate_data, src.train_model, src.run_pipeline")
    attacker, normals = _pick_employees(events, emp, risk)
    chosen = list(normals["employee_id"]) + [attacker["employee_id"]]
    normal_days = _shift_day(events[events["employee_id"].isin(chosen)][COLS])
    attack = _attack_events(attacker["employee_id"])
    bad = pd.DataFrame([
        {**attack.iloc[4].to_dict(), "timestamp": "2026-13-45 25:61:00"},   # invalid timestamp
        {**attack.iloc[5].to_dict(), "ip_address": "999.10.1.1"},          # invalid IP
        attack.iloc[-2].to_dict(),                                         # exact duplicate
    ])
    out = pd.concat([normal_days, attack, bad], ignore_index=True).sort_values("timestamp", kind="stable")
    DEMO_DIR.mkdir(parents=True, exist_ok=True)
    out.to_csv(DEMO_CSV, index=False)

    dl = attack.loc[attack["event_type"] == "DOWNLOAD", "bytes_transferred"].sum() / MB
    ul = attack.loc[attack["event_type"] == "UPLOAD", "bytes_transferred"].sum() / MB
    who = f"{attacker['full_name']} ({attacker['employee_id']}, {attacker['role']}, {attacker['department']})"
    lines = [
        "# Live upload demo: scenario (synthetic)", "",
        f"File: `data/demo/live_demo_upload.csv`, {len(out)} rows for **{DEMO_DAY}** (Monday, one week after the "
        "synthetic period).", "",
        "## What is inside", "",
        f"* **Attack:** {who}. Their ordinary Monday, then at 22:38 three failed logins and a login from "
        f"{ATTACK_IP} ({ATTACK_LOC}, never seen before), HR records and payroll DB access (outside the role), "
        f"two denied attempts on Board Materials, **{dl:,.0f} MB downloaded** and **{ul:,.0f} MB uploaded** to the "
        "unsanctioned personal cloud, logout at 23:56.",
        "* **Normal days:** " + ", ".join(f"{r.full_name} ({r.employee_id}, {r.department})"
                                          for r in normals.itertuples()) + ".",
        "* **Bad rows:** 1 invalid timestamp, 1 invalid IP (both rejected), 1 exact duplicate (skipped).", "",
        "## Demo steps", "",
        "1. Data Management, enter the admin code, tab *Upload & validate CSV*, choose the file.",
        "2. Show the validation: rows received, valid, 2 rejected with reasons, 1 duplicate.",
        "3. Click *Ingest*, then tab *Run detection pipeline*, *Rebuild features & re-score* (about 30-60 s).",
        f"4. Incident Queue: search {attacker['employee_id']}. The {DEMO_DAY} day should be CRITICAL; the five "
        "normal employees stay LOW.",
        "5. Open the investigation: evidence, narrative, timeline at 22:38-23:56.", "",
        "Uploaded days have no labels, so the evaluation metrics on ML Intelligence do not change.", "",
        "## After the demo", "",
        "`python -m src.make_live_demo --reset` removes every uploaded batch and re-scores, restoring the original "
        "results. Stop the dashboard first.",
    ]
    NOTE_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return dict(csv=str(DEMO_CSV), rows=len(out), attacker=who, normals=list(normals["employee_id"]),
                download_mb=round(dl), upload_mb=round(ul))


def reset() -> dict:
    """Delete all dashboard-uploaded events/batches, then rebuild features, re-score and re-evaluate."""
    from src.evaluation import evaluate_and_store
    from src.pipeline import rebuild_features, score
    with db_manager.get_connection() as conn:
        ids = [r[0] for r in conn.execute("SELECT batch_id FROM ingestion_batches WHERE source_type='upload'")]
        if not ids:
            return dict(removed_batches=0, removed_events=0)
        q = ",".join("?" * len(ids))
        n = conn.execute(f"DELETE FROM access_logs WHERE batch_id IN ({q})", ids).rowcount
        conn.execute(f"DELETE FROM ingestion_batches WHERE batch_id IN ({q})", ids)
        f = rebuild_features(conn, print)
        summ = score(conn, f, progress=print)
    evaluate_and_store()
    return dict(removed_batches=len(ids), removed_events=n, run_id=summ["run_id"], incidents=summ["incidents"])


def main() -> None:
    setup_logging()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--reset", action="store_true", help="remove uploaded batches and re-score")
    args = ap.parse_args()
    try:
        print(reset() if args.reset else build())
    except sqlite3.OperationalError as e:
        raise SystemExit(f"Database busy or missing ({e}). Stop the dashboard and try again.")


if __name__ == "__main__":
    main()
