"""
src/run_pipeline.py — detection pipeline with the ACTIVE model.

    python -m src.run_pipeline                    # score, evaluate, export sample reports
    python -m src.run_pipeline --rebuild-features # re-engineer features first (e.g. after new uploads)
    python -m src.run_pipeline --top 8            # number of sample investigation reports to export

Outputs: model_predictions, rule_hits, risk_assessments, investigation_reports
(SQLite), data/processed/risk_assessments.csv, reports/evaluation_report.json,
docs/EVALUATION_REPORT.md and reports/investigations/*.md|.json|.pdf.
"""
from __future__ import annotations

import argparse
import json

import config
from database import db_manager
from src.explainability import report_to_markdown, report_to_pdf_bytes
from src.logging_setup import setup_logging
from src.pipeline import bootstrap, load_features, rebuild_features, score


def export_samples(top: int) -> list[str]:
    out_dir = config.REPORTS_DIR / "investigations"
    out_dir.mkdir(exist_ok=True)
    for old in out_dir.glob("*"):
        old.unlink()
    rows = db_manager.read_sql("SELECT employee_id, activity_date, report_json FROM investigation_reports "
                               "ORDER BY risk_score DESC LIMIT ?", (top,))
    written = []
    seen_emp = set()
    for r in rows.itertuples():
        rep = json.loads(r.report_json)
        stem = f"{r.employee_id}_{r.activity_date}"
        (out_dir / f"{stem}.md").write_text(report_to_markdown(rep), encoding="utf-8")
        (out_dir / f"{stem}.json").write_text(r.report_json, encoding="utf-8")
        if r.employee_id not in seen_emp:
            (out_dir / f"{stem}.pdf").write_bytes(report_to_pdf_bytes(rep))
            seen_emp.add(r.employee_id)
        written.append(stem)
    return written


def main(argv=None) -> None:
    setup_logging()
    p = argparse.ArgumentParser(description="Run SentinelLog detection with the active model.")
    p.add_argument("--rebuild-features", action="store_true")
    p.add_argument("--top", type=int, default=6)
    p.add_argument("--threshold", type=float, default=config.ALERT_THRESHOLD)
    a = p.parse_args(argv)
    if not 1 <= a.top <= 50:
        p.error("--top must be between 1 and 50")
    if not 0 < a.threshold <= 100:
        p.error("--threshold must be in (0, 100]")
    db_manager.init_db()
    with db_manager.get_connection() as conn:
        has_model = conn.execute("SELECT COUNT(*) FROM model_metadata WHERE is_active=1").fetchone()[0]
        empty = db_manager.count_rows(conn, "access_logs") == 0
    if empty or not has_model:
        print("[..] database or model missing — running first-time bootstrap")
        bootstrap(progress=lambda m: print("[..]", m))
    with db_manager.get_connection() as conn:
        f = rebuild_features(conn, lambda m: print("[..]", m)) if a.rebuild_features else load_features(conn)
        s = score(conn, f, progress=lambda m: print("[..]", m))
    print(f"[OK] run {s['run_id']} — model {s['model_version']}: {s['user_days']:,} user-days scored, "
          f"{s['incidents']} incidents (risk ≥ {config.INCIDENT_MIN_SCORE}), {s['rule_hits']} rule hits")
    print(f"     categories: {s['by_category']}")
    try:
        from src.evaluation import evaluate_and_store
        ev = evaluate_and_store(a.threshold)["holdout"]
        if "hybrid" in ev:
            h = ev["hybrid"]
            print(f"[OK] holdout evaluation @ risk ≥ {a.threshold:g} ({ev['n_user_days']:,} user-days, "
                  f"{ev['n_positive']} labelled threats): precision {h['precision']:.3f}, recall {h['recall']:.3f}, "
                  f"F1 {h['f1']:.3f}, FPR {h['false_positive_rate']:.4f}")
            print("     full report: docs/EVALUATION_REPORT.md")
    except FileNotFoundError:
        print("[--] no ground truth available — evaluation skipped (unlabelled data)")
    stems = export_samples(a.top)
    print(f"[OK] exported {len(stems)} sample investigation reports to reports/investigations/")


if __name__ == "__main__":
    main()
