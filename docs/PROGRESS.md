# Development progress log

Build date: 2026-12-12. Environment: Windows 11, Python 3.14.3, scikit-learn 1.9.1, pandas 3.1.2, Streamlit 1.68.

| Phase | Status | Main files | Verified by |
|---|---|---|---|
| 1 Architecture | Done | `docs/ARCHITECTURE.md`, `config.py` | Review against the ZeroTrace deck |
| 2 Dataset and ingestion | Done | `src/generate_data.py`, `src/preprocessing.py`, `src/ingestion.py` | 123,948 events; 40 threat user-days (30 in the holdout); 190 benign-unusual days; tests |
| 3 Features | Done | `src/features.py` | 3,835 user-days; novelty counts verified |
| 4 Baselines | Done | `src/baseline.py` | Zero-MAD tests; prior-days-only rolling window |
| 5 Isolation Forest | Done | `src/anomaly_detection.py`, `src/train_model.py` | v1 trained on 2,590 days; checksum and tamper test |
| 6 Rules | Done | `src/rules.py` | 386 hits; per-rule unit tests |
| 7 Hybrid and confidence | Done | `src/risk_scoring.py`, `src/confidence.py` | Band tests |
| 8 Explainability | Done | `src/explainability.py` | Reports exported to `reports/investigations/` |
| 9 Database | Done | `database/` | 15 tables (incl. accounts); integrity report clean; restart persistence |
| 10 Dashboard | Done | `app.py`, `dashboard/` | AppTest for 7 pages; screenshots reviewed |
| Advanced: replay, drift, role comparison, threshold, feedback, reports, rule config, retrain/rollback, model performance history | Done | `src/replay.py`, dashboard pages | Replay at 24:00 equals the batch scores (test) |
| Evaluation | Done | `src/evaluation.py` | `docs/EVALUATION_REPORT.md` |
| CERT pipeline | Implemented; **not run on real data** (data unavailable) | `src/cert_pipeline.py` | Format-fixture test |
| Docs and tests | Done | `docs/`, `tests/` | 66 passed (`-W error::DeprecationWarning`) |

## End-to-end verification (fresh build)
1. `pip install -r requirements.txt` into a clean venv.
2. `python -m src.generate_data` → 123,948 events.
3. `python -m src.train_model` → model v1 (training anomaly rate 3.01 %). A second run created v2 on the same training days, which is the active version.
4. `python -m src.run_pipeline` → 3,835 scored; LOW 3,685 / MEDIUM 122 / HIGH 12 / CRITICAL 16; 150 incident reports.
5. `streamlit run app.py` → every page rendered (screenshots and AppTest).
6. CSV upload on a copy of the DB → 33 rows: 31 accepted, 2 rejected (invalid timestamp, invalid IP); the uploaded
   day scored CRITICAL.
7. Two server restarts → identical counts and no re-bootstrap.

## Holdout results (threshold 60)
| | TP | FP | FN | Precision | Recall | F1 | ROC-AUC |
|---|---|---|---|---|---|---|---|
| Hybrid | 21 | 0 | 9 | 1.000 | 0.700 | 0.824 | 0.993 |
| ML only | 24 | 37 | 6 | 0.393 | 0.800 | 0.528 | 0.966 |
| Rules only | 12 | 0 | 18 | 1.000 | 0.400 | 0.571 | 0.999 |

Per scenario (hybrid): exfiltration 9/9, compromised 3/3, late-night 3/3, negligent bulk 3/3, out-of-role 2/6,
repeated attempts 1/3, first-time resource 0/3.

## Problems found and fixed
| Problem | Fix |
|---|---|
| `pip.exe` access denied | Use `python -m pip` |
| Smart App Control blocked the scikit-learn 1.10 DLL | Pinned scikit-learn 1.9.1 |
| pandas 3 list aggregation produced an arrow dtype, so novelty counts were 0 | Aggregate `;`-joined strings |
| cp1252 console crash on "→" | Reconfigure stdout to UTF-8 |
| Robust scale applied mean-AD unconditionally, which defeated MAD | Mean-AD is now a fallback only when MAD = 0; everything was rebuilt (recall moved from 0.733 to 0.700, reported honestly) |
| Generator crashed with fewer than 28 employees | Reuse employees for non-overlapping scenario days |
| pandas `weekday` deprecation | `dt.day_of_week` |
| The train/holdout cutoff was recomputed from the data's date range, so uploading a later day shifted the split and changed existing scores | Once a model exists, the cutoff is fixed to the active model's training window (`pipeline.active_model_cutoff`); a regression test checks that an upload changes no existing score |
| Evaluation counted unlabelled uploaded days as negatives | Days containing uploaded events are left out of evaluation (`evaluation.load_scored`) |
| Chart issues (log-axis clutter, clipped labels, low-contrast confusion matrix) | Fixed and re-screenshotted |

## Known limitations and next steps
* Subtle scenarios (first-time resource, low-volume out-of-role) are under-detected. Candidates: a
  sequence-aware model and peer-group novelty.
* Synthetic scenarios are partly shaped like the rules, so rules-only ranking is optimistic. Real-data validation is required.
* The CERT pipeline awaits the dataset.
* Local accounts with two roles (admin / employee), salted PBKDF2 hashes and a per-session lockout after 5 failed sign-ins. Not production auth: no e-mail verification, password reset, MFA or SSO.
