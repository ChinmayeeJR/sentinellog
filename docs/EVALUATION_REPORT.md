# SentinelLog — Evaluation Report (auto-generated)

_Generated 2026-12-13T12:03:29 by `src/evaluation.py` from the persisted risk assessments. Numbers below are produced by the code, not written by hand._

## Methodology

* **Data:** synthetic dataset (see `docs/DATASET.md`); labels come from `data/synthetic/ground_truth.csv` and are read only by `src/evaluation.py`.
* **Split:** temporal. Model fitted on the first 60 days; metrics reported on the later **holdout window** (1,245 user-days, 30 labelled threat user-days).
* **Positive prediction:** hybrid risk ≥ **60** (HIGH or CRITICAL).
* **Negatives include 'benign-but-unusual' days** (travel, overtime, DHCP changes, legitimate large downloads) so the false-positive rate is not trivially zero by construction.
* Rule weights/thresholds were fixed in `config.py` before evaluation and were not tuned on holdout labels.

## Holdout results

| Detector | Precision | Recall | F1 | FPR | TP | FP | FN | TN | ROC-AUC | Avg. precision |
|---|---|---|---|---|---|---|---|---|---|---|
| **Hybrid (0.5 ML + 0.5 rules)** | 1.000 | 0.700 | 0.824 | 0.0000 | 21 | 0 | 9 | 1215 | 0.993 | 0.879 |
| ML only (IF boundary) | 0.393 | 0.800 | 0.527 | 0.0305 | 24 | 37 | 6 | 1178 | 0.966 | 0.706 |
| Rules only (rule score ≥ 60) | 1.000 | 0.400 | 0.571 | 0.0000 | 12 | 0 | 18 | 1215 | 0.999 | 0.956 |

### Confusion matrix (hybrid, holdout)

| | Predicted threat | Predicted normal |
|---|---|---|
| **Actual threat** | 21 (TP) | 9 (FN) |
| **Actual normal** | 0 (FP) | 1215 (TN) |

### Detection by scenario (holdout)

| Scenario | User-days | Detected | Rate | Median risk | Categories |
|---|---|---|---|---|---|
| compromised_account | 3 | 3 | 100% | 100.0 | CRITICAL: 3 |
| first_time_resource | 3 | 0 | 0% | 26.6 | LOW: 3 |
| late_night_access | 3 | 3 | 100% | 62.0 | HIGH: 3 |
| malicious_exfiltration | 9 | 9 | 100% | 99.5 | CRITICAL: 9 |
| negligent_bulk_download | 3 | 3 | 100% | 65.0 | HIGH: 3 |
| out_of_role_access | 6 | 2 | 33% | 46.3 | MEDIUM: 4, HIGH: 2 |
| repeated_access_attempts | 3 | 1 | 33% | 55.4 | MEDIUM: 2, HIGH: 1 |

### Benign-but-unusual days (false-positive pressure)

0 of 66 benign-unusual holdout user-days crossed the alert threshold.

| Type | User-days | Alerted | Median risk |
|---|---|---|---|
| benign_dhcp | 12 | 0 | 18.7 |
| benign_large_legit_download | 8 | 0 | 34.0 |
| benign_overtime | 26 | 0 | 29.6 |
| benign_travel | 20 | 0 | 36.5 |

### Missed threats (holdout)

| Employee | Date | Scenario | Risk | ML | Rules |
|---|---|---|---|---|---|
| EMP019 | 2026-10-26 | repeated_access_attempts | 55.36 | 81.72 | 29.0 |
| EMP033 | 2026-10-23 | repeated_access_attempts | 53.73 | 78.46 | 29.0 |
| EMP056 | 2026-10-14 | out_of_role_access | 50.82 | 61.63 | 40.0 |
| EMP044 | 2026-10-20 | out_of_role_access | 41.84 | 43.67 | 40.0 |
| EMP008 | 2026-10-06 | out_of_role_access | 38.91 | 37.82 | 40.0 |
| EMP008 | 2026-10-05 | out_of_role_access | 32.46 | 24.92 | 40.0 |
| EMP042 | 2026-10-23 | first_time_resource | 29.19 | 18.38 | 40.0 |
| EMP051 | 2026-10-19 | first_time_resource | 26.58 | 13.16 | 40.0 |
| EMP050 | 2026-10-07 | first_time_resource | 23.15 | 6.3 | 40.0 |

### Threshold sweep (hybrid, holdout)

| Threshold | Precision | Recall | F1 | TP | FP |
|---|---|---|---|---|---|
| 5 | 0.088 | 1.000 | 0.162 | 30 | 311 |
| 10 | 0.126 | 1.000 | 0.224 | 30 | 208 |
| 15 | 0.182 | 1.000 | 0.308 | 30 | 135 |
| 20 | 0.240 | 1.000 | 0.387 | 30 | 95 |
| 25 | 0.330 | 0.967 | 0.491 | 29 | 59 |
| 30 | 0.386 | 0.900 | 0.540 | 27 | 43 |
| 35 | 0.426 | 0.867 | 0.571 | 26 | 35 |
| 40 | 0.610 | 0.833 | 0.704 | 25 | 16 |
| 45 | 0.800 | 0.800 | 0.800 | 24 | 6 |
| 50 | 0.857 | 0.800 | 0.828 | 24 | 4 |
| 55 | 0.917 | 0.733 | 0.815 | 22 | 2 |
| 60 | 1.000 | 0.700 | 0.824 | 21 | 0 |
| 65 | 1.000 | 0.567 | 0.723 | 17 | 0 |
| 70 | 1.000 | 0.433 | 0.605 | 13 | 0 |
| 75 | 1.000 | 0.400 | 0.571 | 12 | 0 |
| 80 | 1.000 | 0.400 | 0.571 | 12 | 0 |
| 85 | 1.000 | 0.400 | 0.571 | 12 | 0 |
| 90 | 1.000 | 0.400 | 0.571 | 12 | 0 |
| 95 | 1.000 | 0.367 | 0.537 | 11 | 0 |

## Training-window results (for reference — the model has seen these days)

Precision 0.714 · Recall 0.500 · F1 0.588 on 2,590 user-days (10 positives).

## Honest limitations

* Synthetic scenarios are cleaner than real insider activity; real-world precision/recall will be lower.
* The holdout contains only a few dozen positive user-days, so each miss moves recall by several points.
* Subtle scenarios (single first-time access to a sensitive resource) are designed to be hard and are frequently scored MEDIUM rather than escalated — this is reported, not hidden.
* No CERT ground truth was available in this environment, so no accuracy claim is made for CERT data (see `docs/CERT_DATASET.md`).
