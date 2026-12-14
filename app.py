"""
app.py — SentinelLog analyst dashboard (Streamlit entry point).

    streamlit run app.py

On first launch with an empty database the app self-bootstraps (generate
synthetic data → SQLite → features → baselines → train → score). Afterwards it
only reads the persisted database, so results survive restarts.
"""
from __future__ import annotations

import streamlit as st

st.set_page_config(page_title="SentinelLog · Insider-Threat Risk Engine", page_icon="🛡️", layout="wide",
                   initial_sidebar_state="expanded")

import config  # noqa: E402
from dashboard import auth_ui, nav  # noqa: E402
from dashboard import (analytics, data_management, incidents, intelligence, investigation,  # noqa: E402
                       overview, replay)
from dashboard import data as D  # noqa: E402
from dashboard.theme import CSS, INK_2  # noqa: E402
from database import db_manager  # noqa: E402
from src.logging_setup import setup_logging  # noqa: E402

setup_logging()
st.markdown(CSS, unsafe_allow_html=True)


def ensure_ready() -> bool:
    if db_manager.db_ready():
        return True
    st.markdown('<div class="sl-title">🛡️ SentinelLog — first-time setup</div>', unsafe_allow_html=True)
    st.info("No scored database found. SentinelLog will generate the synthetic dataset, build the SQLite "
            "database, engineer features, train the Isolation Forest and score every user-day. This takes "
            "roughly 30–60 seconds and only happens once.")
    with st.status("Bootstrapping SentinelLog…", expanded=True) as status:
        from src.pipeline import bootstrap
        bootstrap(progress=lambda m: st.write(m))
        status.update(label="Ready", state="complete")
    D.clear()
    st.rerun()
    return False


user = auth_ui.current_user() if ensure_ready() else None
if user is None:
    auth_ui.login_page()
    st.stop()

admin = user["role"] == "admin"
pages = {
    "overview": st.Page(overview.render, title="Security Overview", icon="🛰️", default=True),
    "incidents": st.Page(incidents.render, title="Incident Queue", icon="🚨", url_path="incidents"),
    "investigation": st.Page(investigation.render, title="Investigation", icon="🔎", url_path="investigation"),
    "intelligence": st.Page(intelligence.render, title="ML Intelligence", icon="🧠", url_path="ml-intelligence"),
    "analytics": st.Page(analytics.render, title="Analytics & Reports", icon="📊", url_path="analytics"),
    "replay": st.Page(replay.render, title="Live Replay (simulated)", icon="⏯️", url_path="replay"),
}
groups = {"Monitor": [pages["overview"], pages["incidents"], pages["investigation"]],
          "Intelligence": [pages["intelligence"], pages["analytics"], pages["replay"]]}
if admin:  # role-based access: admin-only pages are not even registered for employees
    pages["data"] = st.Page(data_management.render, title="Data Management", icon="🗄️", url_path="data")
    pages["users"] = st.Page(auth_ui.users_page, title="User Management", icon="👥", url_path="users")
    groups["Administration"] = [pages["data"], pages["users"]]
nav.PAGES.update(pages)
pg = st.navigation(groups)
with st.sidebar:
    st.markdown("### 🛡️ SentinelLog")
    st.caption("The insider-threat and data-access risk engine")
    m = D.active_model()
    if m is not None:
        st.markdown(f'<div style="color:{INK_2};font-size:.8rem">Model <b>{m["model_version"]}</b> · '
                    f'Isolation Forest<br>Hybrid = {config.W_ML} × ML + {config.W_RULES} × Rules<br>'
                    f'Alert threshold ≥ {config.ALERT_THRESHOLD}</div>', unsafe_allow_html=True)
    st.caption("Local-first · no cloud · synthetic data")
    st.divider()
    auth_ui.sidebar_account(user)
pg.run()
