"""
src/explainability.py — evidence-traceable investigation reports.

Every sentence produced here is generated from stored values only:
    * the user-day feature row (counts, MB, first-time lists, robust z, medians)
    * rule hits (condition + evidence strings built by src.rules)
    * the model prediction (ml_score, decision score, model version, drivers)
    * the confidence components (src.confidence)
No free-text generation, no external LLM, no invented facts. The narrative is
deterministic: the same inputs always produce the same report.
"""
from __future__ import annotations

import json
import math
from datetime import datetime

import pandas as pd

import config
from src.confidence import confidence_components, signal_families

COMPARISON_FEATURES = [  # (feature, label, unit)
    ("download_mb", "Data downloaded", "MB"),
    ("upload_mb", "Data uploaded", "MB"),
    ("total_events", "Access events", "events"),
    ("after_hours_events", "After-hours events", "events"),
    ("sensitive_accesses", "Sensitive-resource accesses", "accesses"),
    ("failed_logins", "Failed logins", "attempts"),
    ("denied_accesses", "Denied access attempts", "attempts"),
    ("unique_resources", "Distinct resources", "resources"),
]

CATEGORY_ACTIONS = {
    "CRITICAL": ["Open a priority incident and notify the incident-response lead (target: within 1 hour).",
                 "Preserve evidence: export the raw events for this user-day before any remediation.",
                 "With proper authorisation, consider temporarily restricting the account's access to "
                 "sensitive resources while the review is under way."],
    "HIGH": ["Open an investigation ticket and review it within the same business day.",
             "Preserve the raw events for this user-day as evidence."],
    "MEDIUM": ["Add to the analyst review queue; confirm with the employee's manager whether the activity "
               "was expected."],
    "LOW": ["No action required; continue routine monitoring."],
}
RULE_ACTIONS = {
    "R1": "Identify which datasets were downloaded and whether they left the corporate environment.",
    "R2": "Verify the new IP address with the employee through a known-good channel.",
    "R3": "Confirm the login location with the employee (travel records, HR); if unrecognised, reset "
          "credentials and revoke active sessions.",
    "R4": "Ask the resource owner whether the employee has a business need for the newly accessed resource(s).",
    "R5": "Check whether after-hours work was approved or expected (on-call, deadline, travel time zone).",
    "R6": "Review the activity timeline for signs of scripted or automated access.",
    "R7": "Review access entitlements: sensitive resources outside the role's permission set were accessed.",
    "R8": "Check for password guessing / credential stuffing; review lockout and MFA status for the account.",
    "R9": "Identify the upload destination and content; correlate with proxy / DLP logs where available.",
}
DISCLAIMER = ("SentinelLog is decision support. This report highlights evidence for a human analyst; it is not "
              "proof of malicious intent. All data in this prototype is SYNTHETIC.")


def _f(v, nd=1) -> float:
    try:
        v = float(v)
        return v if not math.isnan(v) else float("nan")
    except (TypeError, ValueError):
        return float("nan")


def behaviour_comparison(feat: dict) -> list[dict]:
    rows = []
    for key, label, unit in COMPARISON_FEATURES:
        today = _f(feat.get(key))
        med = _f(feat.get(f"{key}_med"))
        z = _f(feat.get(f"{key}_z"))
        peer = _f(feat.get(f"{key}_peer_z"))
        rows.append(dict(feature=key, label=label, unit=unit, today=round(today, 2),
                         personal_median=None if math.isnan(med) else round(med, 2),
                         robust_z=None if math.isnan(z) else round(z, 2),
                         peer_z=None if math.isnan(peer) else round(peer, 2),
                         ratio=None if (math.isnan(med) or med <= 0) else round(today / med, 1)))
    return rows


def recommended_actions(category: str, rule_ids: list[str], hits: list[dict]) -> list[str]:
    actions = list(CATEGORY_ACTIONS.get(category, []))
    sev = {h["rule_id"]: h["severity"] for h in hits}
    if "R3" in sev and ("R8" in sev or "R2" in sev) and sev.get("R3") == "HIGH":
        actions.insert(0, "Pattern consistent with ACCOUNT COMPROMISE (new foreign origin + failed/new-IP "
                          "signals): prioritise credential reset, session revocation and MFA re-enrolment.")
    if "R1" in sev and "R9" in sev:
        actions.insert(0, "Pattern consistent with DATA STAGING AND EXFILTRATION (download spike + upload): "
                          "involve Legal/HR per policy before contacting the employee.")
    if category != "LOW":
        for rid in rule_ids:
            if rid in RULE_ACTIONS and RULE_ACTIONS[rid] not in actions:
                actions.append(RULE_ACTIONS[rid])
    return actions


def build_report(employee: dict, feat: dict, assessment: dict, hits: list[dict],
                 prediction: dict, drivers: list[dict] | None = None) -> dict:
    """Assemble the structured report (all fields traceable to stored values)."""
    ml, rs, risk = float(assessment["ml_score"]), float(assessment["rule_score"]), float(assessment["risk_score"])
    hits = sorted(hits, key=lambda h: -float(h["contribution"]))
    fams = signal_families(ml, ",".join(sorted({h["family"] for h in hits})))
    comp = confidence_components(ml, rs, risk, fams, int(feat.get("history_days", 0)))
    report = dict(
        generated_at=datetime.now().isoformat(timespec="seconds"),
        data_notice="SYNTHETIC DATA — prototype demonstration",
        employee=dict(employee_id=employee.get("employee_id"), name=employee.get("name"),
                      role=employee.get("role"), department=employee.get("department"),
                      office=employee.get("office"),
                      schedule=f"{int(employee.get('schedule_start') or 9):02d}:00–{int(employee.get('schedule_end') or 18):02d}:00"),
        activity_date=feat["activity_date"],
        risk=dict(risk_score=risk, risk_category=assessment["risk_category"], ml_score=ml, rule_score=rs,
                  ml_contribution=round(config.W_ML * ml, 2), rule_contribution=round(config.W_RULES * rs, 2),
                  formula=f"{config.W_ML} × ML ({ml:.1f}) + {config.W_RULES} × Rules ({rs:.1f}) = {risk:.1f}"),
        confidence=dict(score=comp["confidence"], label=comp["confidence_label"], families=fams,
                        agreement=comp["agreement"], concordance=comp["concordance"],
                        reliability=comp["reliability"], history_days=int(feat.get("history_days", 0))),
        model=dict(version=prediction.get("model_version"), ml_score=ml,
                   decision_score=prediction.get("decision_score"),
                   beyond_boundary=bool(ml >= config.ML_ANOMALY_BOUNDARY), top_drivers=drivers or []),
        triggered_rules=[dict(rule_id=h["rule_id"], rule_name=h["rule_name"], family=h["family"],
                              severity=h["severity"], contribution=float(h["contribution"]),
                              condition=h["condition"], evidence=h["evidence"]) for h in hits],
        behaviour_comparison=behaviour_comparison(feat),
        activity=dict(total_events=int(feat.get("total_events", 0)), download_mb=_f(feat.get("download_mb")),
                      upload_mb=_f(feat.get("upload_mb")), external_upload_mb=_f(feat.get("external_upload_mb")),
                      unique_ips=int(feat.get("unique_ips", 0)), unique_locations=int(feat.get("unique_locations", 0)),
                      new_ips=feat.get("new_ips") or "", new_locations=feat.get("new_locations") or "",
                      new_resources=feat.get("new_resources") or "",
                      out_of_role_resources=feat.get("out_of_role_resource_list") or "",
                      first_hour=int(feat.get("first_hour", 0)), last_hour=int(feat.get("last_hour", 0))),
    )
    report["recommended_actions"] = recommended_actions(assessment["risk_category"],
                                                        [h["rule_id"] for h in hits], hits)
    report["narrative"] = narrative(report)
    report["disclaimer"] = DISCLAIMER
    return report


def narrative(r: dict) -> str:
    e, risk, conf, model = r["employee"], r["risk"], r["confidence"], r["model"]
    parts = [
        f"On {r['activity_date']}, {e['name']} ({e['employee_id']}, {e['role']}, {e['department']}, "
        f"{e['office']}) generated activity scored {risk['risk_score']:.0f}/100 — {risk['risk_category']} risk — "
        f"with {conf['label']} confidence ({conf['score']:.0f}%)."
    ]
    n = len(r["triggered_rules"])
    boundary = "beyond" if model["beyond_boundary"] else "within"
    parts.append(
        f"The Isolation Forest model ({model['version']}) rated this user-day {risk['ml_score']:.0f}/100, "
        f"{boundary} its learned anomaly boundary, contributing {risk['ml_contribution']:.1f} points. "
        f"{n} of 9 detection rules fired, contributing {risk['rule_contribution']:.1f} points "
        f"({risk['formula']}).")
    if r["triggered_rules"]:
        lines = [f"  • {h['rule_name']} [{h['severity']}, +{h['contribution']:.0f}]: {h['evidence']}"
                 for h in r["triggered_rules"]]
        parts.append("Evidence from the rule engine:\n" + "\n".join(lines))
    elif risk["ml_score"] >= config.ML_ANOMALY_BOUNDARY:
        drv = ", ".join(f"{d['feature']} = {d['value']} (training median {d['training_median']})"
                        for d in model["top_drivers"][:3])
        parts.append("No rule fired: the elevated score comes from the ML model alone because this combination "
                     f"of behaviours is rare in the training data{(' — most unusual inputs: ' + drv) if drv else ''}. "
                     "Treat it as a lower-confidence lead.")
    devs = [c for c in r["behaviour_comparison"] if c["robust_z"] is not None and abs(c["robust_z"]) >= 3]
    if devs:
        txt = "; ".join(
            f"{c['label'].lower()} {c['today']:,.1f} {c['unit']} vs personal median {c['personal_median']:,.1f} "
            f"(robust z {c['robust_z']:+.1f}{', peer z ' + format(c['peer_z'], '+.1f') if c['peer_z'] is not None and c['feature'] in config.PEER_FEATURES else ''})"
            for c in devs)
        parts.append(f"Compared with this employee's own history ({conf['history_days']} prior active days), "
                     f"the largest deviations were: {txt}.")
    elif conf["history_days"] < config.BASELINE_MIN_DAYS:
        parts.append(f"Only {conf['history_days']} prior active days are available, so personal-baseline "
                     "comparisons are not yet reliable.")
    fams = ", ".join(conf["families"]) or "none"
    agree = "agree" if conf["concordance"] >= 0.7 else "partly disagree"
    parts.append(f"Confidence: {len(conf['families'])} independent signal families support the verdict ({fams}); "
                 f"the ML model and rules {agree} (concordance {conf['concordance']:.2f}); baseline maturity "
                 f"{conf['history_days']} days (reliability {conf['reliability']:.2f}).")
    parts.append("This assessment is decision support for a human analyst, not proof of malicious intent.")
    return "\n\n".join(parts)


def report_to_markdown(r: dict) -> str:
    e, risk = r["employee"], r["risk"]
    md = [f"# SentinelLog Investigation Report — {e['employee_id']} · {r['activity_date']}",
          f"*{r['data_notice']}* · generated {r['generated_at']}", "",
          f"| Employee | Role | Department | Risk | Category | Confidence |", "|---|---|---|---|---|---|",
          f"| {e['name']} ({e['employee_id']}) | {e['role']} | {e['department']} | {risk['risk_score']:.1f} | "
          f"{risk['risk_category']} | {r['confidence']['label']} ({r['confidence']['score']:.0f}%) |", "",
          f"**Score breakdown:** {risk['formula']}", "", "## Narrative", "", r["narrative"], "",
          "## Triggered rules", ""]
    if r["triggered_rules"]:
        md += ["| Rule | Severity | +Points | Condition | Evidence |", "|---|---|---|---|---|"]
        md += [f"| {h['rule_id']} {h['rule_name']} | {h['severity']} | {h['contribution']:.0f} | `{h['condition']}` | "
               f"{h['evidence']} |" for h in r["triggered_rules"]]
    else:
        md.append("_No rules fired._")
    md += ["", "## Behaviour vs personal baseline", "", "| Signal | Today | Personal median | Robust z | Peer z |",
           "|---|---|---|---|---|"]
    for c in r["behaviour_comparison"]:
        md.append(f"| {c['label']} | {c['today']:,.1f} | {'' if c['personal_median'] is None else format(c['personal_median'], ',.1f')} | "
                  f"{'' if c['robust_z'] is None else c['robust_z']} | {'' if c['peer_z'] is None else c['peer_z']} |")
    if r["model"]["top_drivers"]:
        md += ["", "## Most unusual model inputs (vs training population)", "",
               "| Input | Value | Training median | Std. distance |", "|---|---|---|---|"]
        md += [f"| {d['feature']} | {d['value']} | {d['training_median']} | {d['deviation']:+.1f} |"
               for d in r["model"]["top_drivers"]]
    md += ["", "## Recommended analyst actions", ""] + [f"{i}. {a}" for i, a in enumerate(r["recommended_actions"], 1)]
    md += ["", f"> {r['disclaimer']}"]
    return "\n".join(md)


def report_to_pdf_bytes(r: dict) -> bytes:
    """Render a report to PDF with matplotlib (no extra dependency)."""
    import io
    import textwrap

    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.backends.backend_pdf import PdfPages

    e, risk = r["employee"], r["risk"]
    lines: list[tuple[str, str]] = [
        ("title", f"SentinelLog Investigation Report"),
        ("sub", f"{e['name']} ({e['employee_id']}) · {e['role']}, {e['department']} · {r['activity_date']}"),
        ("sub", f"{r['data_notice']} · generated {r['generated_at']}"),
        ("h", f"Risk {risk['risk_score']:.1f}/100 — {risk['risk_category']}   ·   Confidence "
              f"{r['confidence']['label']} ({r['confidence']['score']:.0f}%)"),
        ("p", risk["formula"]), ("h", "Narrative")]
    for para in r["narrative"].split("\n"):
        lines.append(("p", para))
    lines.append(("h", "Triggered rules"))
    for h in r["triggered_rules"] or [dict(rule_id="-", rule_name="No rules fired", severity="", contribution=0, evidence="")]:
        lines.append(("p", f"{h['rule_id']} {h['rule_name']} [{h['severity']}, +{h['contribution']:.0f}] {h['evidence']}"))
    lines.append(("h", "Behaviour vs personal baseline"))
    for c in r["behaviour_comparison"]:
        lines.append(("p", f"{c['label']}: today {c['today']:,.1f} · median "
                           f"{'n/a' if c['personal_median'] is None else format(c['personal_median'], ',.1f')} · z "
                           f"{'n/a' if c['robust_z'] is None else c['robust_z']}"))
    lines.append(("h", "Recommended actions"))
    for i, a in enumerate(r["recommended_actions"], 1):
        lines.append(("p", f"{i}. {a}"))
    lines.append(("sub", r["disclaimer"]))

    style = {"title": (15, "bold", "#0b1f3a"), "h": (11, "bold", "#0b4f8a"), "p": (8.5, "normal", "#111111"),
             "sub": (8, "normal", "#555555")}
    wrap = {"title": 70, "h": 95, "p": 118, "sub": 125}
    buf = io.BytesIO()
    with PdfPages(buf) as pdf:
        fig = plt.figure(figsize=(8.27, 11.69))
        y = 0.96
        for kind, text in lines:
            size, weight, color = style[kind]
            for wl in textwrap.wrap(text, wrap[kind]) or [""]:
                if y < 0.05:
                    pdf.savefig(fig); plt.close(fig)
                    fig = plt.figure(figsize=(8.27, 11.69)); y = 0.96
                fig.text(0.06, y, wl, fontsize=size, weight=weight, color=color, family="DejaVu Sans")
                y -= 0.0165 * size / 8.5 + 0.002
            y -= 0.006 if kind == "p" else 0.012
        pdf.savefig(fig); plt.close(fig)
    return buf.getvalue()


def report_json(r: dict) -> str:
    return json.dumps(r, default=str, indent=2)


def report_from_db_rows(employee: dict, feat: dict, assessment: dict, hits: pd.DataFrame,
                        prediction: dict, drivers=None) -> dict:
    return build_report(employee, feat, assessment, hits.to_dict("records") if len(hits) else [], prediction, drivers)
