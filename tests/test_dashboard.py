"""Headless render tests for every dashboard page (Streamlit AppTest)."""
import pytest
from streamlit.testing.v1 import AppTest

from database import db_manager

PAGES = ["overview", "incidents", "investigation", "intelligence", "analytics", "replay", "data_management"]

pytestmark = pytest.mark.skipif(not db_manager.db_ready(), reason="run the pipeline first (python -m src.run_pipeline)")


def _page_script(name: str):
    import importlib

    import streamlit as st

    from dashboard.theme import CSS
    st.markdown(CSS, unsafe_allow_html=True)
    st.session_state.setdefault("admin_ok", True)
    importlib.import_module(f"dashboard.{name}").render()


@pytest.mark.parametrize("page", PAGES)
def test_page_renders_without_exception(page):
    at = AppTest.from_function(_page_script, args=(page,), default_timeout=120)
    at.run()
    assert not at.exception, [e.value for e in at.exception]


def test_full_app_entrypoint_renders():
    at = AppTest.from_file("../app.py", default_timeout=120)
    at.run()
    assert not at.exception, [e.value for e in at.exception]
