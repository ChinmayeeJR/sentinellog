# Live upload demo: scenario (synthetic)

File: `data/demo/live_demo_upload.csv`, 228 rows for **2026-11-02** (Monday, one week after the synthetic period).

## What is inside

* **Attack:** Pooja Joshi (EMP032, Sales Executive, Sales). Their ordinary Monday, then at 22:38 three failed logins and a login from 203.0.113.45 (Singapore, SG, never seen before), HR records and payroll DB access (outside the role), two denied attempts on Board Materials, **2,840 MB downloaded** and **2,050 MB uploaded** to the unsanctioned personal cloud, logout at 23:56.
* **Normal days:** Arjun Khan (EMP002, Engineering), Vivaan Das (EMP016, IT Operations), Harsh Bose (EMP020, Finance), Tanvi Reddy (EMP029, HR), Tenzin Menon (EMP033, Sales).
* **Bad rows:** 1 invalid timestamp, 1 invalid IP (both rejected), 1 exact duplicate (skipped).

## Demo steps

1. Data Management, enter the admin code, tab *Upload & validate CSV*, choose the file.
2. Show the validation: rows received, valid, 2 rejected with reasons, 1 duplicate.
3. Click *Ingest*, then tab *Run detection pipeline*, *Rebuild features & re-score* (about 30-60 s).
4. Incident Queue: search EMP032. The 2026-11-02 day should be CRITICAL; the five normal employees stay LOW.
5. Open the investigation: evidence, narrative, timeline at 22:38-23:56.

Uploaded days have no labels, so the evaluation metrics on ML Intelligence do not change.

## After the demo

`python -m src.make_live_demo --reset` removes every uploaded batch and re-scores, restoring the original results. Stop the dashboard first.
