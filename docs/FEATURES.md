# Feature engineering (Phase 3)

`src/features.py` aggregates events into **one row per (employee, day)**. No label is ever read.

## Preprocessing first (`src/preprocessing.py`)
* **Timestamps:** mixed formats are parsed. Timezone-aware values become naive local time. Unparseable, future
  (more than 1 day ahead) and pre-2000 values are **rejected**.
* **Types:** IDs are trimmed and upper-cased. `bytes_transferred` is converted to a number; missing becomes 0
  (counted as a fix); negative or larger than 50 GB is rejected.
* **Categoricals:** `event_type` and `status` are validated against allow-lists, and status aliases are mapped
  (OK → SUCCESS, FAIL → FAILURE, BLOCKED → DENIED).
* **IP addresses** are validated with the `ipaddress` module. Invalid ones are rejected.
* **Consistency repairs:** a `LOGIN_FAILED` with SUCCESS status becomes FAILURE, and an `ACCESS_DENIED` without
  DENIED status becomes DENIED. Both repairs are counted.
* **Duplicates:** removed by `event_id`. Rows without one get a deterministic content hash.
* **Enrichment:** resource sensitivity, whether the resource is in-role, after-hours (relative to the employee's
  **own** schedule ± 1 h grace), night (00:00–05:00), MB, external destination, and country of location.

Categorical variables (resource, IP, location) are not one-hot encoded. They become numeric behaviour signals:
counts, distinct counts, sensitivity shares and first-time indicators. These are what matter for this problem, and
they keep the model input small and stable.

## Feature catalogue

| Feature | Definition | Why it matters for insider threat |
|---|---|---|
| `total_events` | All events that day | Access frequency; scripted harvesting inflates it |
| `login_count`, `failed_logins` | Successful / failed logins | Failed bursts indicate password guessing or a compromised account |
| `denied_accesses` | ACCESS_DENIED events | Probing for resources the user is not entitled to |
| `download_count`, `download_mb` | Downloads and their volume | The most direct exfiltration signal |
| `upload_count`, `upload_mb`, `external_upload_mb` | Uploads; uploads to unsanctioned destinations | The second half of exfiltration (staging, then sending out) |
| `unique_ips`, `unique_locations` | Distinct origins that day | Concurrent or new origins suggest account sharing or takeover |
| `unique_resources` | Distinct resources accessed | Breadth of access (reconnaissance) |
| `after_hours_events`, `after_hours_ratio` | Activity outside the **personal** schedule | Insiders often act when nobody is watching; per-person schedules avoid flagging early birds |
| `night_events` | Events 00:00–05:00 | Strong context for compromise or covert activity |
| `first_hour`, `last_hour` | Activity span | Used in the narrative evidence |
| `sensitive_accesses`, `sensitive_ratio` | Accesses to CONFIDENTIAL/RESTRICTED resources | Impact: sensitive data is what is at risk |
| `out_of_role_accesses`, `out_of_role_sensitive`, `out_of_role_resource_list` | Resources outside the role's permission set | Lateral movement and need-to-know violations |
| `avg_session_minutes` | Mean session duration | Unusual session lengths |
| `is_weekend` | Saturday/Sunday | Context |
| `new_ip_count` / `new_ips` | IPs never used by this employee before (after a 7-active-day warm-up) | **First-time detection**: catches compromised accounts early |
| `new_location_count`, `new_foreign_location_count` | Never-seen locations, and those outside the home country | Impossible travel / account takeover |
| `new_resource_count`, `new_sensitive_resource_count` | Never-accessed resources, and the sensitive subset | Data discovery before theft |
| `history_days` | Prior active days available for the baseline | Feeds the confidence score's reliability term |

### Deviation features (added by `src/baseline.py`)
For `total_events, download_mb, upload_mb, after_hours_events, failed_logins, sensitive_accesses, unique_resources,
denied_accesses`:

* `<f>_med`: the employee's rolling median over the previous 30 active days (minimum 5).
* `<f>_z`: **robust z = (x − median) / (1.4826 × MAD)**, with safe fallbacks when MAD = 0, clipped to ±25. This
  covers "access frequency deviation" (`total_events_z`) and "data transfer deviation" (`download_mb_z`, `upload_mb_z`).
* `<f>_peer_z` (downloads, events, sensitive, after-hours): the same day compared with the **role's** training-window
  baseline. This separates "normal for a DevOps engineer" from "unusual for an HR specialist".

### Model inputs
The Isolation Forest uses 21 of these (`config.MODEL_FEATURES`): log-scaled volumes, ratios, counts, novelty counts
and clipped robust/peer z-scores. Raw identifiers and labels are never model inputs.
