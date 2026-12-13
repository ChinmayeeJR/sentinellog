"""Page 4 — ML Intelligence: model card, evaluation at an adjustable threshold, registry, retraining."""
from __future__ import annotations

import hmac
import json

import numpy as np
import pandas as pd
import plotly.graph_objects as go
import streamlit as st

import config
from dashboard import data as D
from dashboard.components import header, kpi, section
from dashboard.theme import INK_2, RISK_COLORS, SEQ_BLUE, SERIES, style_fig
from database import db_manager


@st.cache_data(ttl=600, show_spinner=False)
def _evaluate(threshold: float) -> dict:
    from src.evaluation import evaluate
    try:
        return evaluate(threshold, "holdout")
    except FileNotFoundError:
        return {"error": "no ground truth"}


def render() -> None:
    header("Detection Intelligence · Model", "ML Intelligence",
           "The unsupervised Isolation Forest behind the ML score — how it was trained and how well the hybrid engine performs.")
    m = D.active_model()
    if m is None:
        st.error("No active model.")
        return
    cal = json.loads(m["calibration"])
    feats = json.loads(m["feature_list"])
    c = st.columns(6)
    with c[0]: kpi("Model", "Isolation Forest", f"scikit-learn {m['sklearn_version']}")
    with c[1]: kpi("Active version", m["model_version"], f"trained {str(m['trained_at'])[:16]}")
    with c[2]: kpi("Training records", f"{int(m['n_training_records']):,}", "user-days (training window)")
    with c[3]: kpi("Training window", f"{m['training_start'][5:]} → {m['training_end'][5:]}", m["training_start"][:4])
    with c[4]: kpi("Contamination", f"{m['contamination']:.3f}", "config.ISO_CONTAMINATION")
    with c[5]: kpi("Trees / samples", f"{m['n_estimators']} / {m['max_samples']}", f"{len(feats)} input features")

    left, right = st.columns([3, 2])
    with left:
        section("Anomaly score distribution (calibrated ML score 0–100)")
        p = D.predictions()
        fig = go.Figure()
        for i, (flag, name) in enumerate(((1, "Training window"), (0, "Holdout window"))):
            sub = p[p["is_training"] == flag]
            fig.add_histogram(x=sub["ml_score"], name=f"{name} (n={len(sub):,})", xbins=dict(start=0, end=100, size=5),
                              histnorm="percent", marker_color=SERIES[i], marker_line=dict(color="#111c33", width=1),
                              hovertemplate="ML %{x}<br><b>%{y:.1f}%</b> of window<extra></extra>")
        fig.add_vline(x=config.ML_ANOMALY_BOUNDARY, line=dict(color=RISK_COLORS["CRITICAL"], dash="dot", width=1.5),
                      annotation_text="decision boundary (50)", annotation_font_color=INK_2)
        fig.update_layout(barmode="group", bargap=0.15)
        fig.update_yaxes(type="log", dtick=1, title="% of user-days in window (log)")
        fig.update_xaxes(title="ML score")
        st.plotly_chart(style_fig(fig, 300), width="stretch")
        st.caption(f"Calibration from training scores only: median anomaly {cal['a_median']:.4f} → 0, contamination "
                   f"boundary → 50, p{cal['top_percentile']} ({cal['a_top']:.4f}) → 100. "
                   f"{cal['train_anomaly_rate']:.1%} of training days lie beyond the boundary.")
    with right:
        section("How Isolation Forest scores a user-day")
        st.markdown(
            "1. Build many random trees; each split picks a **random feature** and a **random cut value**.\n"
            "2. Unusual user-days get **isolated in few splits** → short average path length.\n"
            "3. Short path ⇒ high anomaly score. **No labels are used** — the model learns what normal looks like.\n"
            "4. The raw score is calibrated to 0–100 and blended 50/50 with the rule score.")
        with st.expander(f"Model inputs ({len(feats)})"):
            st.write(", ".join(f"`{f}`" for f in feats))

    section("Evaluation on the holdout window (synthetic ground truth — labels used for evaluation only)")
    thr = st.slider("Alert threshold (hybrid risk ≥)", 5, 95, int(config.ALERT_THRESHOLD), step=5,
                    help="Adjust to see the precision / recall trade-off. Metrics are recomputed from the database.")
    ev = _evaluate(float(thr))
    if "hybrid" not in ev:
        st.info("No labelled ground truth is available for the current data, so accuracy is not reported "
                "(unlabelled data cannot establish detection accuracy).")
    else:
        h = ev["hybrid"]
        c = st.columns(6)
        with c[0]: kpi("Precision", f"{h['precision']:.1%}", f"{h['tp']} TP / {h['tp'] + h['fp']} alerts", SERIES[0])
        with c[1]: kpi("Recall / detection rate", f"{h['recall']:.1%}", f"{h['tp']} of {ev['n_positive']} threat days", SERIES[0])
        with c[2]: kpi("F1 score", f"{h['f1']:.3f}", f"threshold {thr}", SERIES[0])
        with c[3]: kpi("False-positive rate", f"{h['false_positive_rate']:.2%}", f"{h['fp']} of {h['fp'] + h['tn']:,} normal days", RISK_COLORS["HIGH"])
        with c[4]: kpi("ROC-AUC", f"{ev['roc_auc']['hybrid']:.3f}", "threshold-free ranking quality")
        with c[5]: kpi("Avg. precision", f"{ev['average_precision']['hybrid']:.3f}", f"{ev['n_user_days']:,} holdout user-days")
        a, b = st.columns([2, 3])
        with a:
            section("Confusion matrix (hybrid)")
            z = [[h["tp"], h["fn"]], [h["fp"], h["tn"]]]
            fig = go.Figure(go.Heatmap(z=np.log1p(z), x=["Predicted threat", "Predicted normal"],
                                       y=["Actual threat", "Actual normal"], colorscale=[[0, "#16233f"], [1, "#1b64be"]], showscale=False,
                                       text=[[f"TP {h['tp']}", f"FN {h['fn']}"], [f"FP {h['fp']}", f"TN {h['tn']:,}"]],
                                       texttemplate="%{text}", textfont=dict(size=16, color="#ffffff"),
                                       customdata=z, hovertemplate="%{y} / %{x}: <b>%{customdata}</b><extra></extra>",
                                       xgap=2, ygap=2))
            fig.update_yaxes(autorange="reversed")
            st.plotly_chart(style_fig(fig, 260, legend=False), width="stretch")
        with b:
            section("Precision & recall across thresholds")
            cv = pd.DataFrame(ev["threshold_curve"])
            fig = go.Figure()
            fig.add_scatter(x=cv["threshold"], y=cv["precision"], name="Precision", mode="lines+markers",
                            line=dict(color=SERIES[0], width=2), marker=dict(size=8))
            fig.add_scatter(x=cv["threshold"], y=cv["recall"], name="Recall", mode="lines+markers",
                            line=dict(color=SERIES[1], width=2), marker=dict(size=8, symbol="diamond"))
            fig.add_vline(x=thr, line=dict(color=INK_2, dash="dot", width=1))
            fig.update_yaxes(range=[0, 1.05], tickformat=".0%")
            fig.update_xaxes(title="hybrid risk threshold")
            st.plotly_chart(style_fig(fig, 260), width="stretch")
        section("Ablation — is the hybrid better than either engine alone?")
        rows = []
        for k, name in (("hybrid", "Hybrid 0.5·ML + 0.5·Rules"), ("ml_only", "ML only (score ≥ 50)"),
                        ("rules_only", f"Rules only (rule score ≥ {thr})")):
            x = ev[k]
            rows.append({"Detector": name, "Precision": x["precision"], "Recall": x["recall"], "F1": x["f1"],
                         "FPR": x["false_positive_rate"], "TP": x["tp"], "FP": x["fp"], "FN": x["fn"],
                         "ROC-AUC": ev["roc_auc"][k], "Avg precision": ev["average_precision"][k]})
        st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
        c1, c2 = st.columns(2)
        with c1:
            section("Detection by scenario")
            ps = pd.DataFrame(ev["per_scenario"])
            ps["categories"] = ps["categories"].map(lambda d: ", ".join(f"{k}:{v}" for k, v in d.items()))
            st.dataframe(ps, hide_index=True, width="stretch")
        with c2:
            section("Missed threats at this threshold")
            st.dataframe(pd.DataFrame(ev["missed"]), hide_index=True, width="stretch")
        st.caption("Methodology: temporal holdout — the model never saw these days; rule weights were fixed in "
                   "config.py before evaluation. Synthetic scenarios are cleaner than real attacks, so treat these "
                   "numbers as an upper bound. See docs/EVALUATION_REPORT.md.")

    _registry()
    _retrain()


def _registry() -> None:
    section("Model registry & performance monitoring")
    ms = D.models()
    rows = []
    for r in ms.itertuples():
        met = json.loads(r.metrics or "{}")
        hy = met.get("hybrid", {})
        rows.append({"Version": r.model_version, "Active": "✔" if r.is_active else "", "Trained": str(r.trained_at)[:16],
                     "Records": r.n_training_records, "Contamination": r.contamination, "Trees": r.n_estimators,
                     "Precision": hy.get("precision"), "Recall": hy.get("recall"), "F1": hy.get("f1"),
                     "Evaluated": str(met.get("evaluated_at", ""))[:16], "SHA-256": r.artifact_sha256[:12] + "…",
                     "Notes": r.notes})
    reg = pd.DataFrame(rows)
    st.dataframe(reg, hide_index=True, width="stretch")
    if len(reg) > 1 and reg["F1"].notna().sum() > 1:
        fig = go.Figure(go.Scatter(x=reg["Version"][::-1], y=reg["F1"][::-1], mode="lines+markers",
                                   line=dict(color=SERIES[0], width=2), marker=dict(size=9),
                                   hovertemplate="%{x}: F1 <b>%{y:.3f}</b><extra></extra>"))
        fig.update_yaxes(range=[0, 1], title="holdout F1 @ alert threshold")
        st.plotly_chart(style_fig(fig, 200, legend=False), width="stretch")


def _retrain() -> None:
    section("Retrain the model (gated)")
    with st.form("retrain"):
        c1, c2, c3 = st.columns(3)
        cont = c1.number_input("Contamination", 0.005, 0.2, float(config.ISO_CONTAMINATION), step=0.005, format="%.3f")
        trees = c2.number_input("Trees (n_estimators)", 50, 1000, int(config.ISO_N_ESTIMATORS), step=50)
        code = c3.text_input("Admin access code", type="password")
        note = st.text_input("Change note (required)", max_chars=200)
        confirm = st.checkbox("I understand this trains a new version, activates it and re-scores every user-day. "
                              "Previous versions remain available for rollback.")
        go_ = st.form_submit_button("Train & activate new version", type="primary")
    if go_:
        if not hmac.compare_digest(code.encode(), config.ADMIN_ACCESS_CODE.encode()):
            st.error("Invalid access code.")
        elif not confirm or not note.strip():
            st.error("Confirm the checkbox and enter a change note.")
        else:
            from src.evaluation import evaluate_and_store
            from src.pipeline import score, train_new_model
            with st.status("Retraining…", expanded=True) as s:
                with db_manager.get_connection() as conn:
                    b = train_new_model(conn, notes=note.strip(), params=dict(contamination=float(cont), n_estimators=int(trees)),
                                        progress=st.write)
                    score(conn, bundle=b, progress=st.write)
                try:
                    evaluate_and_store()
                except FileNotFoundError:
                    pass
                s.update(label=f"Model {b.version} trained and active", state="complete")
            D.clear()
            _evaluate.clear()
            st.rerun()
    ms = D.models()
    if len(ms) > 1:
        with st.expander("Roll back to a previous version"):
            v = st.selectbox("Version", list(ms["model_version"]))
            code = st.text_input("Admin access code ", type="password", key="rb_code")
            if st.button("Activate & re-score"):
                if not hmac.compare_digest(code.encode(), config.ADMIN_ACCESS_CODE.encode()):
                    st.error("Invalid access code.")
                else:
                    from src import anomaly_detection as ad
                    from src.evaluation import evaluate_and_store
                    from src.pipeline import score
                    with db_manager.get_connection() as conn:
                        ad.activate_version(conn, v)
                        score(conn)
                    evaluate_and_store()
                    D.clear(); _evaluate.clear()
                    st.rerun()
