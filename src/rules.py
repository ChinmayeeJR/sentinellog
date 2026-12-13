"""
src/rules.py — the explainable rule engine (9 weighted rules).

Each rule inspects ONE user-day feature row and, if its trigger condition holds,
returns a RuleHit with:
    rule_id, rule_name, family, severity (MEDIUM | HIGH), condition (the exact
    test that passed), evidence (plain-English, built from feature values), and
    contribution = weight × SEVERITY_MULTIPLIER[severity].

Rule score = min(100, Σ contributions).  All weights and thresholds come from
config.RULES, optionally overridden (validated) via data/rule_overrides.json,
which the dashboard's rule-configuration panel edits.

Relative rules (R1, R5, R6, R7-medium, R9) compare against the employee's OWN
robust baseline, so the same 300 MB download can be normal for a DevOps
engineer and anomalous for an HR specialist.
"""
from __future__ import annotations

import copy
import json
import math
from dataclasses import asdict, dataclass
from typing import Callable, Mapping

import pandas as pd

import config

RULE_DESCRIPTIONS = {
    "R1": "Downloads far above the employee's own robust baseline (and above an absolute floor).",
    "R2": "Activity from an IP address never used by this employee before (after warm-up).",
    "R3": "Activity from a location never used by this employee before; HIGH if outside the home country.",
    "R4": "First-ever access to a resource; HIGH if the new resource is CONFIDENTIAL/RESTRICTED.",
    "R5": "Activity outside the employee's personal working schedule; HIGH for sustained night activity.",
    "R6": "Event volume far above the employee's own baseline.",
    "R7": "Sensitive resources accessed outside the role's permission set, or a sensitive-access spike.",
    "R8": "Repeated failed logins and/or denied access attempts.",
    "R9": "Unusual upload volume, or any upload to an unsanctioned external destination.",
}


@dataclass
class RuleHit:
    rule_id: str
    rule_name: str
    family: str
    severity: str
    contribution: float
    condition: str
    evidence: str

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------- overrides
def effective_rules() -> dict:
    """config.RULES merged with validated overrides from RULE_OVERRIDES_PATH."""
    rules = copy.deepcopy(config.RULES)
    for r in rules.values():
        r.setdefault("enabled", True)
    path = config.RULE_OVERRIDES_PATH
    if path.exists():
        try:
            overrides = json.loads(path.read_text(encoding="utf-8"))
            rules = apply_overrides(rules, overrides)
        except (ValueError, json.JSONDecodeError):
            pass  # invalid override file → defaults (the UI validates before saving)
    return rules


def apply_overrides(rules: dict, overrides: Mapping) -> dict:
    """Validate and apply {rule_id: {weight, enabled, thresholds{...}}}."""
    out = copy.deepcopy(rules)
    for rid, ov in overrides.items():
        if rid not in out:
            raise ValueError(f"unknown rule {rid}")
        if "weight" in ov:
            w = float(ov["weight"])
            if not 0 < w <= 100:
                raise ValueError(f"{rid}: weight must be in (0, 100]")
            out[rid]["weight"] = w
        if "enabled" in ov:
            out[rid]["enabled"] = bool(ov["enabled"])
        for k, v in (ov.get("thresholds") or {}).items():
            if k not in out[rid]["thresholds"]:
                raise ValueError(f"{rid}: unknown threshold {k}")
            v = float(v)
            if not math.isfinite(v) or v < 0:
                raise ValueError(f"{rid}.{k}: must be a finite, non-negative number")
            out[rid]["thresholds"][k] = v
    return out


def save_overrides(overrides: Mapping) -> None:
    apply_overrides(effective_rules_defaults(), overrides)  # raises if invalid
    config.RULE_OVERRIDES_PATH.write_text(json.dumps(overrides, indent=2), encoding="utf-8")


def reset_overrides() -> None:
    if config.RULE_OVERRIDES_PATH.exists():
        config.RULE_OVERRIDES_PATH.unlink()


def effective_rules_defaults() -> dict:
    rules = copy.deepcopy(config.RULES)
    for r in rules.values():
        r["enabled"] = True
    return rules


# ------------------------------------------------------------------- rules
def _v(row: Mapping, key: str, default=0.0) -> float:
    v = row.get(key, default)
    try:
        v = float(v)
    except (TypeError, ValueError):
        return default
    return default if math.isnan(v) else v


def _med(row, key) -> str:
    m = row.get(f"{key}_med")
    try:
        m = float(m)
    except (TypeError, ValueError):
        return "n/a (insufficient history)"
    return "n/a (insufficient history)" if math.isnan(m) else f"{m:,.1f}"


def _list(row, key) -> list[str]:
    v = row.get(key) or ""
    return [x for x in str(v).split(";") if x and x != "nan"]


def r1_download(row, t):
    dl, z = _v(row, "download_mb"), _v(row, "download_mb_z")
    no_hist = _v(row, "history_days") < config.BASELINE_MIN_DAYS
    if no_hist and dl >= 3 * t["high_mb"]:
        return ("MEDIUM", f"no baseline yet AND download_mb ≥ {3 * t['high_mb']:.0f}",
                f"Downloaded {dl:,.0f} MB with no personal baseline available yet.")
    if z >= t["z_medium"] and dl >= t["min_mb"]:
        sev = "HIGH" if (z >= t["z_high"] and dl >= t["high_mb"]) else "MEDIUM"
        return (sev, f"download_mb_z ≥ {t['z_medium']} AND download_mb ≥ {t['min_mb']:.0f}",
                f"Downloaded {dl:,.0f} MB in {int(_v(row, 'download_count'))} downloads vs a personal median of "
                f"{_med(row, 'download_mb')} MB/day (robust z = {z:.1f}; role peer z = {_v(row, 'download_mb_peer_z'):.1f}).")
    return None


def r2_new_ip(row, t):
    n = int(_v(row, "new_ip_count"))
    if n >= t["count_medium"]:
        sev = "HIGH" if n >= t["count_high"] else "MEDIUM"
        return (sev, f"new_ip_count ≥ {t['count_medium']:.0f}",
                f"{n} never-before-seen IP address(es): {', '.join(_list(row, 'new_ips'))}.")
    return None


def r3_new_location(row, t):
    n = int(_v(row, "new_location_count"))
    if n >= t["count_medium"]:
        foreign = int(_v(row, "new_foreign_location_count"))
        sev = "HIGH" if foreign else "MEDIUM"
        where = ", ".join(_list(row, "new_locations"))
        extra = " — outside the home country" if foreign else ""
        return (sev, f"new_location_count ≥ {t['count_medium']:.0f}", f"First activity ever from: {where}{extra}.")
    return None


def r4_new_resource(row, t):
    n = int(_v(row, "new_resource_count"))
    if n >= t["count_medium"]:
        sens = int(_v(row, "new_sensitive_resource_count"))
        sev = "HIGH" if sens else "MEDIUM"
        return (sev, f"new_resource_count ≥ {t['count_medium']:.0f}",
                f"First-ever access to {n} resource(s): {', '.join(_list(row, 'new_resources'))}"
                f"{f' ({sens} CONFIDENTIAL/RESTRICTED)' if sens else ''}.")
    return None


def r5_hours(row, t):
    ah, z, night = _v(row, "after_hours_events"), _v(row, "after_hours_events_z"), _v(row, "night_events")
    if night >= t["night_high"]:
        return ("HIGH", f"night_events ≥ {t['night_high']:.0f}",
                f"{int(night)} events between 00:00 and 05:00 (first activity at {int(_v(row, 'first_hour')):02d}:00); "
                f"{int(ah)} events outside the personal schedule.")
    if ah >= t["events_medium"] and z >= t["z_medium"]:
        return ("MEDIUM", f"after_hours_events ≥ {t['events_medium']:.0f} AND after_hours_events_z ≥ {t['z_medium']}",
                f"{int(ah)} events outside the personal schedule vs a median of {_med(row, 'after_hours_events')} "
                f"(robust z = {z:.1f}); activity spanned {int(_v(row, 'first_hour')):02d}:00–{int(_v(row, 'last_hour')):02d}:59.")
    return None


def r6_frequency(row, t):
    n, z = _v(row, "total_events"), _v(row, "total_events_z")
    med = _v(row, "total_events_med", default=float("nan"))
    ratio = n / med if med and not math.isnan(med) and med > 0 else 0
    if z >= t["z_medium"] and ratio >= t["min_ratio"]:
        sev = "HIGH" if z >= t["z_high"] else "MEDIUM"
        return (sev, f"total_events_z ≥ {t['z_medium']} AND total_events ≥ {t['min_ratio']}× median",
                f"{int(n)} events vs a personal median of {med:,.0f} ({ratio:.1f}×, robust z = {z:.1f}).")
    return None


def r7_sensitive(row, t):
    oor = int(_v(row, "out_of_role_sensitive"))
    if oor >= t["out_of_role_sensitive_high"]:
        res = _list(row, "out_of_role_resource_list")
        return ("HIGH", f"out_of_role_sensitive ≥ {t['out_of_role_sensitive_high']:.0f}",
                f"{oor} access(es) to CONFIDENTIAL/RESTRICTED resources outside the role's permission set"
                f"{': ' + ', '.join(res) if res else ''}.")
    n, z = _v(row, "sensitive_accesses"), _v(row, "sensitive_accesses_z")
    if z >= t["z_medium"] and n >= t["min_count"]:
        return ("MEDIUM", f"sensitive_accesses_z ≥ {t['z_medium']} AND sensitive_accesses ≥ {t['min_count']:.0f}",
                f"{int(n)} sensitive-resource accesses vs a median of {_med(row, 'sensitive_accesses')} (robust z = {z:.1f}).")
    return None


def r8_failed(row, t):
    f, d = int(_v(row, "failed_logins")), int(_v(row, "denied_accesses"))
    if f >= t["failed_high"] or d >= t["denied_high"]:
        return ("HIGH", f"failed_logins ≥ {t['failed_high']:.0f} OR denied_accesses ≥ {t['denied_high']:.0f}",
                f"{f} failed login(s) and {d} denied access attempt(s) (personal median {_med(row, 'failed_logins')} failures/day).")
    if f >= t["failed_medium"] or d >= 2:
        return ("MEDIUM", f"failed_logins ≥ {t['failed_medium']:.0f} OR denied_accesses ≥ 2",
                f"{f} failed login(s) and {d} denied access attempt(s).")
    return None


def r9_upload(row, t):
    up, z, ext = _v(row, "upload_mb"), _v(row, "upload_mb_z"), _v(row, "external_upload_mb")
    if ext >= 1:
        return ("HIGH", "external_upload_mb ≥ 1 (unsanctioned destination)",
                f"Uploaded {ext:,.0f} MB to an unsanctioned external destination (total uploads {up:,.0f} MB).")
    if z >= t["z_medium"] and up >= t["min_mb"]:
        sev = "HIGH" if up >= t["high_mb"] else "MEDIUM"
        return (sev, f"upload_mb_z ≥ {t['z_medium']} AND upload_mb ≥ {t['min_mb']:.0f}",
                f"Uploaded {up:,.0f} MB vs a personal median of {_med(row, 'upload_mb')} MB (robust z = {z:.1f}).")
    return None


RULE_FUNCTIONS: dict[str, Callable] = {
    "R1": r1_download, "R2": r2_new_ip, "R3": r3_new_location, "R4": r4_new_resource,
    "R5": r5_hours, "R6": r6_frequency, "R7": r7_sensitive, "R8": r8_failed, "R9": r9_upload,
}


def evaluate_rules(row: Mapping, rules: dict | None = None) -> list[RuleHit]:
    """Evaluate all enabled rules on one user-day feature row."""
    rules = rules or effective_rules()
    hits = []
    for rid, fn in RULE_FUNCTIONS.items():
        r = rules[rid]
        if not r.get("enabled", True):
            continue
        res = fn(row, r["thresholds"])
        if res:
            sev, cond, ev = res
            contrib = round(r["weight"] * config.SEVERITY_MULTIPLIER[sev], 2)
            hits.append(RuleHit(rid, r["name"], r["family"], sev, contrib, cond, ev))
    return hits


def rule_score(hits: list[RuleHit]) -> float:
    return round(min(100.0, sum(h.contribution for h in hits)), 2)


def apply_rules(features: pd.DataFrame, rules: dict | None = None) -> tuple[pd.DataFrame, pd.Series]:
    """Run the engine over every user-day. Returns (hits table, rule score per row)."""
    rules = rules or effective_rules()
    rows, scores = [], []
    for rec in features.to_dict("records"):
        hits = evaluate_rules(rec, rules)
        scores.append(rule_score(hits))
        for h in hits:
            d = h.to_dict()
            d.update(employee_id=rec["employee_id"], activity_date=rec["activity_date"])
            rows.append(d)
    cols = ["employee_id", "activity_date", "rule_id", "rule_name", "family", "severity",
            "contribution", "condition", "evidence"]
    return pd.DataFrame(rows, columns=cols), pd.Series(scores, index=features.index, name="rule_score")
