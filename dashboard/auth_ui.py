"""Login / sign-up screen, session helpers and the admin-only User Management page."""
from __future__ import annotations

import time

import streamlit as st

from dashboard.components import header, section
from dashboard.theme import INK_2
from src import auth

_KEY = "auth_user"
_MAX_FAILS, _WINDOW_S = 5, 60


def current_user() -> dict | None:
    """The signed-in user, re-checked against the database (disabled or deleted accounts are signed out)."""
    u = st.session_state.get(_KEY)
    if not u:
        return None
    fresh = auth.get_user(u["username"])
    if fresh is None:
        st.session_state.pop(_KEY, None)
        return None
    st.session_state[_KEY] = fresh
    return fresh


def is_admin() -> bool:
    u = current_user()
    return bool(u and u["role"] == "admin")


def require_admin() -> bool:
    """Page guard: show a notice and return False unless the signed-in user is an admin."""
    if is_admin():
        return True
    st.error("🔒 Admins only. Your account does not have access to this area.")
    return False


def logout() -> None:
    for k in (_KEY, "inv_employee", "inv_date"):
        st.session_state.pop(k, None)
    st.rerun()


def _locked() -> int:
    now = time.time()
    fails = [t for t in st.session_state.get("auth_fails", []) if now - t < _WINDOW_S]
    st.session_state["auth_fails"] = fails
    return int(_WINDOW_S - (now - fails[0])) + 1 if len(fails) >= _MAX_FAILS else 0


def login_page() -> None:
    """Full-page sign-in / sign-up. Sets st.session_state[auth_user] and reruns on success."""
    _, mid, _ = st.columns([1, 1.4, 1])
    with mid:
        st.markdown('<div class="sl-title" style="text-align:center">🛡️ SentinelLog</div>'
                    f'<div style="text-align:center;color:{INK_2};margin-bottom:14px">'
                    'Insider-threat and data-access risk engine</div>', unsafe_allow_html=True)
        t_in, t_up = st.tabs(["Sign in", "Create account"])
        with t_in:
            with st.form("signin"):
                username = st.text_input("Username")
                password = st.text_input("Password", type="password")
                submitted = st.form_submit_button("Sign in", type="primary", width="stretch")
            if submitted:
                wait = _locked()
                if wait:
                    st.error(f"Too many failed attempts. Try again in {wait} s.")
                else:
                    user = auth.authenticate(username, password)
                    if user:
                        st.session_state[_KEY] = user
                        st.session_state["auth_fails"] = []
                        st.rerun()
                    st.session_state["auth_fails"].append(time.time())
                    st.error("Incorrect username or password.")
        with t_up:
            with st.form("signup", clear_on_submit=False):
                full_name = st.text_input("Full name", max_chars=60)
                new_user = st.text_input("Username", max_chars=32, help="3–32 characters: a–z, 0–9, '.', '_' or '-'.")
                pw = st.text_input("Password", type="password", help="At least 8 characters, with a letter and a digit.")
                pw2 = st.text_input("Confirm password", type="password")
                invite = st.text_input("Admin invite code (optional)", type="password",
                                       help="Leave empty to register as an Employee. An admin can promote you later.")
                created = st.form_submit_button("Create account", type="primary", width="stretch")
            if created:
                try:
                    user = auth.create_user(new_user, full_name, pw, pw2, invite_code=invite)
                except auth.AuthError as e:
                    st.error(str(e))
                else:
                    st.session_state[_KEY] = user
                    st.success(f"Account created as {user['role'].title()}.")
                    st.rerun()
        st.caption("Employees can view monitoring pages and record verdicts. Admins can also manage data, "
                   "retrain the model and manage users.")


def sidebar_account(user: dict) -> None:
    badge = "🛡️ Admin" if user["role"] == "admin" else "👤 Employee"
    st.markdown(f'<div style="font-size:.85rem">Signed in as <b>{user["full_name"]}</b><br>'
                f'<span style="color:{INK_2}">@{user["username"]} · {badge}</span></div>', unsafe_allow_html=True)
    with st.popover("Account", width="stretch"):
        with st.form("chpw", clear_on_submit=True):
            old = st.text_input("Current password", type="password")
            new = st.text_input("New password", type="password")
            new2 = st.text_input("Confirm new password", type="password")
            if st.form_submit_button("Change password"):
                try:
                    auth.change_password(user["username"], old, new, new2)
                    st.success("Password changed.")
                except auth.AuthError as e:
                    st.error(str(e))
    if st.button("Sign out", width="stretch"):
        logout()


def users_page() -> None:
    """Admin-only: list accounts, change roles, enable/disable, delete."""
    header("Administration", "User Management", "Accounts and role-based access for this SentinelLog instance.")
    if not require_admin():
        return
    me = current_user()["username"]
    users = auth.list_users()
    c = st.columns(3)
    c[0].metric("Accounts", len(users))
    c[1].metric("Admins", int((users["role"] == "admin").sum()))
    c[2].metric("Employees", int((users["role"] == "employee").sum()))
    view = users.assign(status=users["is_active"].map({1: "active", 0: "disabled"})).drop(columns="is_active")
    st.dataframe(view, hide_index=True, width="stretch")

    section("Change an account")
    others = [u for u in users["username"] if u != me]
    if not others:
        st.info("No other accounts yet. New sign-ups appear here as Employees.")
        return
    with st.form("manage_user"):
        target = st.selectbox("Account", others)
        action = st.radio("Action", ["Make admin", "Make employee", "Disable", "Enable", "Delete"], horizontal=True)
        sure = st.checkbox("I confirm this change")
        go = st.form_submit_button("Apply", type="primary")
    if go:
        if not sure:
            st.error("Tick the confirmation box first.")
            return
        try:
            if action == "Make admin":
                auth.update_user(target, role="admin")
            elif action == "Make employee":
                auth.update_user(target, role="employee")
            elif action == "Disable":
                auth.update_user(target, is_active=False)
            elif action == "Enable":
                auth.update_user(target, is_active=True)
            else:
                auth.delete_user(target)
        except auth.AuthError as e:
            st.error(str(e))
        else:
            st.success(f"{action}: @{target} done.")
            st.rerun()
