# Training report — v1

* Trained: 2026-12-12T20:41:27 · scikit-learn 1.9.1
* Training window: 2026-08-03 → 2026-10-01 (2,590 user-days); **labels used: no**
* Params: {'n_estimators': 300, 'max_samples': 256, 'contamination': 0.03, 'random_state': 42}
* Calibration: median anomaly -0.1792 → ML 0; boundary → 50; p99.5 0.0680 → 100
* Share of training days beyond the boundary: 3.01% (contamination setting 0.03)
* Holdout share beyond boundary: 4.90%
* Features (21): log_total_events, log_download_mb, log_upload_mb, failed_logins, denied_accesses, after_hours_ratio, night_events, sensitive_ratio, out_of_role_accesses, unique_ips, unique_locations, new_ip_count, new_location_count, new_resource_count, total_events_z, download_mb_z, upload_mb_z, after_hours_events_z, failed_logins_z, sensitive_accesses_z, download_mb_peer_z
