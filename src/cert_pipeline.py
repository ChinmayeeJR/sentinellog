"""
src/cert_pipeline.py — run SentinelLog on the CERT Insider Threat Test Dataset (r4.2 layout).

Place the files you have under data/external/cert/ (any subset):
    logon.csv   id,date,user,pc,activity                  (Logon / Logoff)
    device.csv  id,date,user,pc,activity                  (Connect / Disconnect, removable media)
    file.csv    id,date,user,pc,filename[,content]         (files copied to removable media)
    email.csv   id,date,user,pc,to,cc,bcc,from,size,attachments[,content]
    LDAP/*.csv  employee_name,user_id,email,role,...,department,...   (optional directory)
    answers/insiders.csv  dataset,scenario,details,user,start,end    (optional, EVALUATION ONLY)

Then:  python -m src.cert_pipeline [--max-users 200] [--internal-domain dtaa.com]

Mapping onto the SentinelLog event schema (documented honestly):
    logon Logon/Logoff → LOGIN / LOGOUT
    device Connect     → FILE_ACCESS on resource `removable_media`
    file copy          → DOWNLOAD on resource `file_copy_<ext>` (bytes unknown → 0)
    email internal     → API_CALL on `app_email` (bytes = size)
    email external     → UPLOAD to `ext_email` (unsanctioned external destination, bytes = size)
    pc                 → deterministic pseudo-IP 10.250.x.y so "first-time device" uses rule R2
    location           → "Unknown" (CERT has no geo data, so rule R3 cannot fire)
    http.csv is NOT loaded by default (tens of millions of rows; --with-http to enable, counted
    as API_CALL on `web_browsing`).

The model is trained separately (models/cert_isolation_forest.joblib) on the first
TRAIN_DAYS/N_DAYS fraction of the CERT period; labels are never used for training.
If answers/insiders.csv is present, user-days inside an insider's [start, end]
window are treated as positive — a COARSE label (the window also contains benign
days), so precision on those labels is a lower bound. Without that file no
accuracy is reported: unlabelled data cannot establish detection accuracy.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

import config
from src import anomaly_detection as ad
from src.baseline import add_peer_z, add_rolling_baselines, snapshot_baselines
from src.features import build_user_day_features, training_cutoff
from src.logging_setup import setup_logging
from src.preprocessing import normalise_events
from src.risk_scoring import assess
from src.rules import apply_rules, effective_rules

log = logging.getLogger(__name__)
DATE_FMT = "%m/%d/%Y %H:%M:%S"

CERT_RESOURCES = pd.DataFrame([
    dict(resource_id="removable_media", name="Removable media device", resource_type="DEVICE", sensitivity="CONFIDENTIAL",
         owner_department="IT Operations", source_system="ENDPOINT"),
    dict(resource_id="app_email", name="Corporate email", resource_type="API", sensitivity="INTERNAL",
         owner_department="Shared", source_system="API"),
    dict(resource_id="ext_email", name="Email to external domain", resource_type="EXTERNAL", sensitivity="PUBLIC",
         owner_department="External", source_system="API"),
    dict(resource_id="web_browsing", name="Web browsing", resource_type="API", sensitivity="PUBLIC",
         owner_department="Shared", source_system="PROXY"),
])


def pc_to_ip(pc: str) -> str:
    h = int(hashlib.md5(str(pc).encode()).hexdigest()[:4], 16)
    return f"10.250.{h // 254 % 254 + 1}.{h % 254 + 1}"


def _read(path: Path, usecols: list[str], users: set[str] | None) -> pd.DataFrame:
    if not path.exists():
        return pd.DataFrame(columns=usecols)
    parts = []
    for chunk in pd.read_csv(path, usecols=lambda c: c in usecols, dtype=str, chunksize=500_000):
        if users is not None:
            chunk = chunk[chunk["user"].isin(users)]
        parts.append(chunk)
    df = pd.concat(parts, ignore_index=True) if parts else pd.DataFrame(columns=usecols)
    df["timestamp"] = pd.to_datetime(df["date"], format=DATE_FMT, errors="coerce")
    return df


def load_cert_events(cert_dir: Path, internal_domain: str = "dtaa.com", max_users: int | None = None,
                     with_http: bool = False, seed: int = config.SEED) -> pd.DataFrame:
    users = None
    logon_path = cert_dir / "logon.csv"
    if max_users and logon_path.exists():
        all_users = pd.read_csv(logon_path, usecols=["user"], dtype=str)["user"].unique()
        rng = np.random.default_rng(seed)
        users = set(rng.choice(all_users, size=min(max_users, len(all_users)), replace=False))
        ans = cert_dir / "answers" / "insiders.csv"
        if ans.exists():  # keep labelled insiders in the sample so evaluation is possible
            users |= set(pd.read_csv(ans, dtype=str)["user"])
    frames = []
    lg = _read(logon_path, ["id", "date", "user", "pc", "activity"], users)
    if len(lg):
        frames.append(pd.DataFrame(dict(event_id="L" + lg["id"].str[-14:], timestamp=lg["timestamp"],
                                        employee_id=lg["user"],
                                        event_type=np.where(lg["activity"].str.lower() == "logon", "LOGIN", "LOGOUT"),
                                        resource_id=None, source_system="ENDPOINT", ip_address=lg["pc"].map(pc_to_ip),
                                        location="Unknown", bytes_transferred=0, status="SUCCESS", session_id="")))
    dv = _read(cert_dir / "device.csv", ["id", "date", "user", "pc", "activity"], users)
    dv = dv[dv["activity"].str.lower() == "connect"] if len(dv) else dv
    if len(dv):
        frames.append(pd.DataFrame(dict(event_id="D" + dv["id"].str[-14:], timestamp=dv["timestamp"], employee_id=dv["user"],
                                        event_type="FILE_ACCESS", resource_id="removable_media", source_system="ENDPOINT",
                                        ip_address=dv["pc"].map(pc_to_ip), location="Unknown", bytes_transferred=0,
                                        status="SUCCESS", session_id="")))
    fl = _read(cert_dir / "file.csv", ["id", "date", "user", "pc", "filename"], users)
    if len(fl):
        ext = fl["filename"].str.extract(r"\.([A-Za-z0-9]{1,5})$")[0].str.lower().fillna("other")
        frames.append(pd.DataFrame(dict(event_id="F" + fl["id"].str[-14:], timestamp=fl["timestamp"], employee_id=fl["user"],
                                        event_type="DOWNLOAD", resource_id="file_copy_" + ext, source_system="ENDPOINT",
                                        ip_address=fl["pc"].map(pc_to_ip), location="Unknown", bytes_transferred=0,
                                        status="SUCCESS", session_id="")))
    em = _read(cert_dir / "email.csv", ["id", "date", "user", "pc", "to", "cc", "bcc", "size"], users)
    if len(em):
        rcpt = (em["to"].fillna("") + ";" + em["cc"].fillna("") + ";" + em["bcc"].fillna("")).str.lower()
        external = rcpt.str.split(";").map(lambda xs: any(x and "@" in x and not x.endswith("@" + internal_domain)
                                                          for x in xs))
        frames.append(pd.DataFrame(dict(event_id="E" + em["id"].str[-14:], timestamp=em["timestamp"], employee_id=em["user"],
                                        event_type=np.where(external, "UPLOAD", "API_CALL"),
                                        resource_id=np.where(external, "ext_email", "app_email"), source_system="API",
                                        ip_address=em["pc"].map(pc_to_ip), location="Unknown",
                                        bytes_transferred=pd.to_numeric(em["size"], errors="coerce").fillna(0),
                                        status="SUCCESS", session_id="")))
    if with_http:
        ht = _read(cert_dir / "http.csv", ["id", "date", "user", "pc"], users)
        if len(ht):
            frames.append(pd.DataFrame(dict(event_id="H" + ht["id"].str[-14:], timestamp=ht["timestamp"],
                                            employee_id=ht["user"], event_type="API_CALL", resource_id="web_browsing",
                                            source_system="PROXY", ip_address=ht["pc"].map(pc_to_ip), location="Unknown",
                                            bytes_transferred=0, status="SUCCESS", session_id="")))
    if not frames:
        raise FileNotFoundError(f"No CERT files found in {cert_dir} (expected logon.csv / device.csv / file.csv / email.csv)")
    ev = pd.concat(frames, ignore_index=True)
    ev["timestamp"] = ev["timestamp"].dt.strftime("%Y-%m-%d %H:%M:%S")
    return ev


def load_cert_directory(cert_dir: Path, users: set[str]) -> pd.DataFrame:
    ldap = sorted((cert_dir / "LDAP").glob("*.csv")) if (cert_dir / "LDAP").exists() else []
    if ldap:
        d = pd.read_csv(ldap[-1], dtype=str).rename(columns={"user_id": "employee_id", "employee_name": "name"})
        d = d[d["employee_id"].isin(users)]
    else:
        d = pd.DataFrame({"employee_id": sorted(users)})
    d["name"] = d.get("name", d["employee_id"])
    d["role"] = d.get("role", pd.Series("Unknown", index=d.index)).fillna("Unknown")
    d["department"] = d.get("department", pd.Series("Unknown", index=d.index)).fillna("Unknown")
    missing = sorted(users - set(d["employee_id"]))
    if missing:
        d = pd.concat([d, pd.DataFrame(dict(employee_id=missing, name=missing, role="Unknown", department="Unknown"))])
    d["office"], d["country"] = "Unknown", "UNKNOWN"
    d["schedule_start"], d["schedule_end"] = 8, 18   # CERT has no schedules; assume a standard working day
    return d[["employee_id", "name", "role", "department", "office", "country", "schedule_start", "schedule_end"]]


def run(cert_dir: Path = config.CERT_DIR, internal_domain: str = "dtaa.com", max_users: int | None = None,
        with_http: bool = False, out_dir: Path = config.PROCESSED_DIR) -> dict:
    raw = load_cert_events(cert_dir, internal_domain, max_users, with_http)
    clean, _, rep = normalise_events(raw)
    emp = load_cert_directory(cert_dir, set(clean["employee_id"]))
    exts = sorted(set(clean["resource_id"].dropna()) - set(CERT_RESOURCES["resource_id"]))
    res = pd.concat([CERT_RESOURCES, pd.DataFrame(dict(resource_id=exts, name=exts, resource_type="FILE",
                                                         sensitivity="INTERNAL", owner_department="Shared",
                                                         source_system="ENDPOINT"))], ignore_index=True)
    dates = pd.to_datetime(clean["timestamp"]).dt.strftime("%Y-%m-%d")
    cutoff = training_cutoff(dates)
    f = build_user_day_features(clean, emp, res, cutoff=cutoff)
    f = add_rolling_baselines(f)
    snaps = snapshot_baselines(f, emp)
    f = add_peer_z(f, snaps, emp)
    bundle = ad.train(f[f["is_training"] == 1], version="cert-v1")
    joblib.dump(bundle, config.MODELS_DIR / "cert_isolation_forest.joblib")
    preds = ad.predict(bundle, f)
    rules = effective_rules()
    hits, rs = apply_rules(f, rules)
    a = assess(f, preds, hits, rs, run_id="cert")
    a = a.merge(f[["employee_id", "activity_date", "is_training"]], on=["employee_id", "activity_date"], how="left")
    a = a.merge(emp[["employee_id", "role", "department"]], on="employee_id", how="left")
    out_dir.mkdir(parents=True, exist_ok=True)
    a.sort_values("risk_score", ascending=False).to_csv(out_dir / "cert_risk_assessments.csv", index=False)
    summary = dict(events=int(rep.rows_accepted), rejected=int(rep.rows_rejected), users=int(f["employee_id"].nunique()),
                   user_days=len(f), cutoff=cutoff, alert_rate=round(float((a["risk_score"] >= config.ALERT_THRESHOLD).mean()), 5),
                   incident_rate=round(float((a["risk_score"] >= config.INCIDENT_MIN_SCORE).mean()), 5),
                   rule_fire_rates={k: round(float(v) / len(f), 5) for k, v in hits["rule_id"].value_counts().items()},
                   labelled=False)
    ans = cert_dir / "answers" / "insiders.csv"
    if ans.exists():
        summary.update(evaluate_cert(a, pd.read_csv(ans, dtype=str)))
    (config.REPORTS_DIR / "cert_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def evaluate_cert(a: pd.DataFrame, insiders: pd.DataFrame, dataset: str | None = "4.2") -> dict:
    """Coarse evaluation against CERT answer windows (see module docstring for caveats)."""
    ins = insiders.copy()
    if dataset and "dataset" in ins:
        ins = ins[ins["dataset"].astype(str).str.startswith(dataset)]
    if ins.empty:
        return dict(labelled=False)
    ins["start"] = pd.to_datetime(ins["start"], errors="coerce")
    ins["end"] = pd.to_datetime(ins["end"], errors="coerce")
    d = pd.to_datetime(a["activity_date"])
    y = np.zeros(len(a), dtype=int)
    for r in ins.itertuples():
        y |= ((a["employee_id"] == r.user) & (d >= r.start.normalize()) & (d <= r.end)).to_numpy().astype(int)
    hold = (a["is_training"] == 0).to_numpy()   # report on the holdout period only
    a, y = a[hold], y[hold]
    pred = (a["risk_score"] >= config.ALERT_THRESHOLD).to_numpy()
    tp, fp, fn = int((pred & (y == 1)).sum()), int((pred & (y == 0)).sum()), int((~pred & (y == 1)).sum())
    user_hit = a.assign(y=y, p=pred).groupby("employee_id").agg(y=("y", "max"), p=("p", "max"))
    return dict(labelled=True, label_note="coarse insider windows — positives include benign days inside the window",
                userday_tp=tp, userday_fp=fp, userday_fn=fn,
                userday_precision=round(tp / max(tp + fp, 1), 4), userday_recall=round(tp / max(tp + fn, 1), 4),
                insiders=int(user_hit["y"].sum()), insiders_flagged=int((user_hit["y"] & user_hit["p"]).sum()),
                non_insiders_flagged=int(((user_hit["y"] == 0) & user_hit["p"]).sum()), evaluated_window="holdout")


def main(argv=None) -> None:
    setup_logging()
    p = argparse.ArgumentParser(description="Run SentinelLog on CERT Insider Threat (r4.2-style) files.")
    p.add_argument("--cert-dir", default=str(config.CERT_DIR))
    p.add_argument("--internal-domain", default="dtaa.com")
    p.add_argument("--max-users", type=int, default=None)
    p.add_argument("--with-http", action="store_true")
    a = p.parse_args(argv)
    try:
        s = run(Path(a.cert_dir), a.internal_domain, a.max_users, a.with_http)
    except FileNotFoundError as e:
        print(f"[--] {e}\n     Download the CERT dataset (see docs/CERT_DATASET.md) and place the CSVs there.")
        raise SystemExit(1)
    print(json.dumps(s, indent=2))
    print("[OK] ranked output: data/processed/cert_risk_assessments.csv · summary: reports/cert_summary.json")
    if not s.get("labelled"):
        print("     No answers/insiders.csv found — results are a ranked review list, NOT an accuracy measurement.")


if __name__ == "__main__":
    main()
