# Rule engine, hybrid risk and confidence (Phases 6–7)

## The nine rules (`src/rules.py`, weights and thresholds in `config.RULES`)

A rule's **weight** is the number of points it adds at **HIGH** severity. At **MEDIUM** it adds weight × 0.6.
**Rule score = min(100, Σ contributions).** Every hit records its rule id, name, family, severity, contribution, the
exact **condition** that passed, and an **evidence** sentence built from feature values.

| ID | Rule | Family | Weight | MEDIUM when | HIGH when |
|---|---|---|---|---|---|
| R1 | Unusual data download volume | volume | 30 | `download_mb_z ≥ 3.5` and `download_mb ≥ 200` | additionally `z ≥ 6` and `≥ 1000 MB` |
| R2 | First-time IP address | novelty | 15 | ≥ 1 new IP | ≥ 2 new IPs |
| R3 | First-time location | novelty | 25 | ≥ 1 new location | the new location is outside the home country |
| R4 | First-time resource access | novelty | 20 | ≥ 1 never-accessed resource | the new resource is CONFIDENTIAL/RESTRICTED |
| R5 | Unusual login hours | context | 15 | ≥ 5 after-hours events and `after_hours_z ≥ 3` | ≥ 5 events between 00:00 and 05:00 |
| R6 | Excessive access frequency | volume | 15 | `total_events_z ≥ 3.5` and ≥ 1.5 × personal median | `z ≥ 6` |
| R7 | Sensitive resource access | context | 20 | `sensitive_accesses_z ≥ 4` and ≥ 10 accesses | any sensitive access outside the role's permission set |
| R8 | Multiple failed login / access attempts | context | 20 | ≥ 5 failed logins or ≥ 2 denied | ≥ 10 failed or ≥ 5 denied |
| R9 | Unusual upload / data transfer | volume | 25 | `upload_mb_z ≥ 3.5` and ≥ 100 MB | ≥ 500 MB, or **any** upload to an unsanctioned external destination |

Design choices:
* **Relative rules** (R1, R5, R6, R7-medium, R9) compare against the employee's own robust baseline, never a single
  global cut-off. The deck's CERT finding is the motivation: a fixed global rule fired on 72 % of user-days.
* **Absolute floors** (for example `≥ 200 MB` in R1) stop tiny absolute changes from firing on very quiet users.
* **Novelty rules** are muted for the first 7 active days (warm-up), when everything is new.
* Weights and thresholds were set from domain reasoning **before** evaluation. They can be changed in `config.py`
  or in the dashboard's rule editor; overrides are validated (known rules and keys only, weights in (0, 100],
  finite non-negative thresholds).

## Hybrid risk (`src/risk_scoring.py`)

```
Hybrid Risk = 0.5 × ML score + 0.5 × Rule score          (both 0–100)
ML contribution = 0.5 × ML score      Rule contribution = 0.5 × Rule score
```

| Risk | Category | Meaning in the queue |
|---|---|---|
| 0–29 | LOW | Not queued |
| 30–59 | MEDIUM | Incident queue, analyst review |
| 60–79 | HIGH | **Alert** (default evaluation threshold) |
| 80–100 | CRITICAL | Priority incident |

Both engines must contribute to reach HIGH: a perfect rule score with a calm model gives 50 (MEDIUM). This is
deliberate. It suppresses single-signal false alarms, such as legitimate travel, which fires R2+R3 but is otherwise
normal. Bands, weights, `INCIDENT_MIN_SCORE` and `ALERT_THRESHOLD` are all in `config.py`.

## Confidence (`src/confidence.py`)

Confidence is **not** the risk score. Risk asks *"how bad does this look?"*; confidence asks *"how sure are we of
this verdict?"*

```
confidence = 100 × (0.50 × agreement + 0.25 × concordance + 0.25 × reliability)
```

| Component | Definition | Rationale |
|---|---|---|
| **agreement** | Independent signal families supporting the verdict. Families: `ml` (ML ≥ 50), `volume` (R1/R6/R9), `novelty` (R2/R3/R4), `context` (R5/R7/R8). Elevated verdict: k/3 (capped at 1). LOW verdict: (4 − k)/4 | Agreement between *independent* kinds of evidence is the strongest guard against false positives |
| **concordance** | 1 − \|ML − Rules\| / 100 | Do the statistical and expert views agree? |
| **reliability** | min(1, history_days / 20) | A personal baseline built from 3 days is not trustworthy |

Bands: HIGH ≥ 70, MEDIUM ≥ 45, LOW otherwise. Examples from this build:
* Compromised account (EMP028): 8 rules and ML 100 → confidence **HIGH 100 %**.
* Negligent bulk download (EMP021): ML 100 with a single volume rule → risk HIGH, confidence **MEDIUM**. The model
  is alarmed but only one evidence family supports it.
* Legitimate business travel (EMP025, 2026-10-28): ML 62 with R2+R3 → risk **48 MEDIUM** (not an alert), confidence
  HIGH 76 %. Two families (ML and novelty) agree that something *unusual* happened. Confidence rates the evidence,
  not intent. That is why the analyst still reviews it, and why it stays below the alert threshold.
