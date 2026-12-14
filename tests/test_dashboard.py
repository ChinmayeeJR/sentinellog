"""Headless render tests for every dashboard page (Streamlit AppTest)."""
import pytest
from streamlit.testing.v1 import AppTest

from database import db_manager

PAGES = ["overview", "incidents", "investigation", "intelligence", "analytics", "replay", "data_management"]

pytestmark = pytest.mark.skipif(not db_manager.db_ready(), reason="run the pipeline first (python -m src.run_pipeline)")


def _page_script(name: str, role: str = "admin"):
    import importlib

    import streamlit as st

    from dashboard.theme import CSS
    from src import auth
    auth.list_users()  # ensures the accounts table and default admin exist
    st.markdown(CSS, unsafe_allow_html=True)
    # Pages re-check the role in the database, so these must be real accounts.
    username = "test-employee" if role == "employee" else "admin"
    st.session_state["auth_user"] = {"username": username, "full_name": username, "role": role}
    if name == "users":
        from dashboard import auth_ui
        auth_ui.users_page()
    else:
        importlib.import_module(f"dashboard.{name}").render()


@pytest.fixture(scope="module")
def test_employee():
    from src import auth
    try:
        auth.create_user("test-employee", "Test Employee", "secret123")
    except auth.AuthError:
        pass  # already exists
    yield "test-employee"
    auth.delete_user("test-employee")


@pytest.mark.parametrize("page", PAGES + ["users"])
def test_page_renders_without_exception(page):
    at = AppTest.from_function(_page_script, args=(page,), default_timeout=120)
    at.run()
    assert not at.exception, [e.value for e in at.exception]


def _all_text(at) -> str:
    return " ".join(str(x.value) for x in list(at.markdown) + list(at.error) + list(at.caption))


@pytest.mark.parametrize("page", ["data_management", "users"])
def test_employee_blocked_from_admin_pages(page, test_employee):
    at = AppTest.from_function(_page_script, args=(page, "employee"), default_timeout=120).run()
    assert not at.exception
    assert "Admins only" in _all_text(at)


def test_employee_cannot_see_retrain(test_employee):
    at = AppTest.from_function(_page_script, args=("intelligence", "employee"), default_timeout=120).run()
    assert not at.exception
    assert "Retrain the model" not in _all_text(at)
    admin = AppTest.from_function(_page_script, args=("intelligence",), default_timeout=120).run()
    assert "Retrain the model" in _all_text(admin)


def test_full_app_requires_login_then_signs_in():
    import config
    at = AppTest.from_file("../app.py", default_timeout=120)
    at.run()
    assert not at.exception, [e.value for e in at.exception]
    assert "Security Overview" not in _all_text(at)  # only the login screen is shown
    at.text_input[0].input("admin")
    at.text_input[1].input(config.ADMIN_ACCESS_CODE)
    at.button[0].click().run()
    assert not at.exception, [e.value for e in at.exception]
    assert at.session_state["auth_user"]["role"] == "admin"


def test_full_app_wrong_password_rejected():
    at = AppTest.from_file("../app.py", default_timeout=120).run()
    at.text_input[0].input("admin")
    at.text_input[1].input("not-the-password1")
    at.button[0].click().run()
    assert "Incorrect username or password." in _all_text(at)
    assert "auth_user" not in at.session_state
