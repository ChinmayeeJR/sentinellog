# Hackathon demonstration guide (about 7 minutes)

All cases below are real outputs of this build: seed 42, active model v2 (retrained on the same 2,590 training days as v1), threshold 60. If you regenerate the data with
another seed, the names and dates change; pick the equivalent cases from the Incident Queue.

## Before the demo
```bash
python -m src.generate_data && python -m src.train_model && python -m src.run_pipeline
streamlit run app.py
```
Open http://localhost:8501 and sign in as `admin` / `sentinel-admin` (or your `SENTINELLOG_ADMIN_CODE`). To show role-based access, create an Employee account on the *Create account* tab and sign in with it: Data Management and User Management disappear.
Have `tests/` passing (`python -m pytest -q`) in case a judge asks.

**Say up front:** *"Everything you see is synthetic data from a simulated company of 60 employees and 90 days.
It is clearly labelled, and it is not connected to real systems."*

## 1. Overview: the SOC at a glance (45 s)
* KPIs: 123,948 events, 60 employees, 150 incidents, 28 alerts at HIGH or above.
* Point at the risk trend and the top-risk employees. *"Each dot is an employee-day scored by two engines."*

## 2. Incident Queue: triage (45 s)
* Filter by **CRITICAL**. Kavya Agarwal (EMP023) appears on three days: **2026-10-23, 10-26 and 10-27**.
* *"Three days of escalation. That is the malicious-exfiltration pattern."* Open the 10-27 incident.

## 3. Investigation: why was she flagged? (2 min)
* **Summary tab:** risk **CRITICAL**, ML score and rule score side by side, confidence **HIGH**. *"Risk says how bad it
  looks; confidence says how sure we are, because several independent signal families agree."*
* **Narrative:** a plain-language explanation generated deterministically from the evidence (no LLM, so it cannot
  hallucinate).
* **Rules tab:** R1 (download volume many robust standard deviations above her own median), R9 (upload to an
  unsanctioned external cloud), R5 (after-hours), R7 (sensitive, out-of-role resource). Every hit shows the exact condition.
* **Behaviour comparison:** today versus her 30-day personal baseline and versus her role.
* **Timeline:** the after-hours download, then the upload sequence.
* **Actions:** contain the external transfer, preserve evidence, review her access, and involve HR/legal.
* Export the **PDF** report and submit **analyst feedback** (True positive). The feedback persists.

## 4. Live Replay: watch it happen (1 min)
* Replay **2026-10-08**, employee **Priya Hegde (EMP028)**, the compromised-account scenario. Press Play.
* Around 01:00–03:00 the failed logins from a foreign IP arrive, then a successful login, new location and sensitive
  access, and the risk crosses 60 and then reaches **100** before office hours. *"An analyst would have had this
  before breakfast."*
* Say it clearly: replay re-scores **stored synthetic events**, in time order. It is a simulation.

## 5. Not every anomaly is a threat (30 s)
* Search for **Riya Agarwal (EMP025), 2026-10-28**: legitimate business travel. New IP and new city fire R2 and R3,
  but the behaviour is otherwise normal, so the risk is **48, MEDIUM**: queued for review, not an alert.
* *"Both engines must agree before we reach HIGH. Across the holdout, none of the 66 benign-but-unusual days
  (travel, overtime, DHCP changes, legitimate large downloads) became an alert."*

## 6. Honest limits (30 s)
* **EMP042 on 2026-10-23**, a subtle first-time access to a sensitive resource with no downloads, scored **29 (LOW)**:
  missed at threshold 60. *"Our recall is 70 %. We'd rather show you the miss than hide it. Here is the analyst
  slider that trades precision for recall."*

## 7. ML Intelligence: show your work (1 min)
* Holdout (last 30 days, 1,245 user-days, 30 threats): **precision 1.00, recall 0.70, F1 0.82, FPR 0 %**.
* The **ablation**: ML-only F1 0.53 (37 false positives), rules-only F1 0.57, hybrid 0.82. *"That is the case for the
  hybrid."*
* Move the **threshold slider** to 45. The confusion matrix and metrics update live from stored scores.
* The model registry shows the version, SHA-256 checksum, training window and parameters. Retrain and rollback are
  behind the admin gate.

## 8. Live calculation: upload a new day (90 s)
Prepare once: `python -m src.make_live_demo` writes `data/demo/live_demo_upload.csv` (228 rows for 2026-11-02, one
week after the synthetic period). `data/demo/LIVE_DEMO_SCENARIO.md` names who is inside.

* Data Management (signed in as admin) → *Upload & validate CSV* → choose the file. Show: 228 received, 225 valid,
  **2 rejected with reasons** (invalid timestamp, invalid IP), 1 duplicate skipped.
* Click *Ingest*, then *Run detection pipeline* → *Rebuild features & re-score* (about 10 s on this laptop).
* Incident Queue → search **EMP032 (Pooja Joshi, Sales Executive)**: 2026-11-02 is **CRITICAL 100**, with all 9 rules.
  At 22:38: failed logins, then a login from a never-seen overseas IP; payroll and HR data outside the role; 2.8 GB
  downloaded; 2 GB uploaded to a personal cloud. The five ordinary employees in the same file stay **LOW**.
* *"This day did not exist a minute ago. Nothing was pre-computed: it was validated, baselined against her own
  history, scored by both engines and explained live."*
* Uploaded days have no labels, so they are left out of the evaluation: ML Intelligence metrics do not change.

**After the demo:** stop the dashboard, then `python -m src.make_live_demo --reset` (removes uploaded batches and
re-scores; the original results come back exactly).

## Likely judge questions
| Question | Answer |
|---|---|
| "Are labels used in training?" | No. Isolation Forest is unsupervised, `train()` refuses label columns, and a test scans the code for leakage. Labels are read only by `src/evaluation.py`. |
| "Why is precision 100 %?" | It is on synthetic data with a temporal holdout. The point is the *relative* gain of the hybrid over each engine alone. Real data will be noisier, and the threshold slider exists for that. |
| "Did you test on CERT?" | The CERT r4.2 pipeline is implemented and tested on a format fixture. The data was not available here, so we claim no CERT accuracy. |
| "Why not deep learning?" | Insider labels are scarce. An unsupervised model plus explainable rules is auditable, fast and runs on a laptop. |
| "How is confidence different from risk?" | Confidence measures agreement between independent evidence families, ML–rule concordance, and how much baseline history exists. |
