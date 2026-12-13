# CERT Insider Threat Test Dataset — pipeline and limitations

## Status in this build
* **Implemented:** `src/cert_pipeline.py` (run with `python -m src.cert_pipeline`).
* **Tested:** on a small *format fixture* that copies the documented r4.2 file layout
  (`tests/test_model_pipeline.py::test_cert_pipeline_on_format_fixture`). The fixture is not CERT data.
* **Not run on real CERT data here.** The CERT files were not present on this machine, so **no CERT result or accuracy
  is claimed by this build.** The deck's CERT figures (a fixed global rule fired on 72 % of user-days; per-user
  relative rules fired on 0.06–5.9 %) come from the team's earlier email-only prototype, not from this code.

## Getting the data
The CERT Insider Threat Test Dataset is published by Carnegie Mellon University's Software Engineering Institute
(KiltHub repository, "Insider Threat Test Dataset"). Download release **r4.2** (and its `answers` archive if you want
coarse evaluation), then extract into:

```
data/external/cert/
    logon.csv  device.csv  file.csv  email.csv  [http.csv]
    LDAP/2010-01.csv … (optional)
    answers/insiders.csv (optional, evaluation only)
```

## Schema studied and how it is mapped

| CERT file | Columns used | SentinelLog event |
|---|---|---|
| `logon.csv` | id, date, user, pc, activity | Logon → LOGIN, Logoff → LOGOUT |
| `device.csv` | id, date, user, pc, activity | Connect → FILE_ACCESS on `removable_media` (CONFIDENTIAL) |
| `file.csv` | id, date, user, pc, filename | DOWNLOAD on `file_copy_<ext>` (files copied to removable media) |
| `email.csv` | id, date, user, pc, to, cc, bcc, size | Internal → API_CALL `app_email`; any external recipient → UPLOAD to `ext_email` (unsanctioned external destination), bytes = size |
| `http.csv` | id, date, user, pc | Optional (`--with-http`), API_CALL `web_browsing`. It is skipped by default because the file has tens of millions of rows |
| `LDAP/*.csv` | user_id, employee_name, role, department | Employee directory (latest month) |

Further transformations:
* Dates use the format `MM/DD/YYYY HH:MM:SS`.
* `pc` is hashed to a deterministic pseudo-IP (`10.250.x.y`), so **first-time device** use is detected by rule R2.
* CERT has **no geolocation**, so location is `Unknown` and rule R3 cannot fire.
* CERT has **no byte counts** for file copies, so MB-based rules use only email sizes. Count-based features and the
  Isolation Forest still capture the volume of copies.
* There are no personal schedules, so 08:00–18:00 is assumed for every user.
* A separate model is trained (`models/cert_isolation_forest.joblib`) on the first two-thirds of the CERT period. The
  synthetic model is never reused on CERT, because the feature distributions differ.
* `--max-users N` samples users for laptop-sized runs, and always keeps labelled insiders when the answers file is present.

## Evaluation assumptions
* Without `answers/insiders.csv`, the output is a **ranked review list only**. Unlabelled data cannot establish
  detection accuracy, and the pipeline says so.
* With it, user-days inside each insider's `[start, end]` window count as positive. This is a **coarse** label: the
  window also contains that insider's ordinary days, so user-day precision is a lower bound and user-day recall is
  pessimistic. A user-level metric ("was the insider flagged at least once") is reported too. Metrics cover the
  holdout period only.
* Not all CERT scenarios are visible in the files we map. Scenarios that rely on web uploads need `--with-http`, and
  some rely on content that SentinelLog does not analyse.
