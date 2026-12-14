"""Accounts and role-based access (src/auth.py)."""
import pytest

import config
from src import auth


@pytest.fixture
def db(isolated_paths):
    return isolated_paths / "test.db"


def test_default_admin_created_and_password_hashed(db):
    users = auth.list_users(db_path=db)
    assert list(users["username"]) == ["admin"] and users["role"].iloc[0] == "admin"
    assert auth.authenticate("admin", config.ADMIN_ACCESS_CODE, db_path=db)["role"] == "admin"
    from database import db_manager
    raw = db_manager.read_sql("SELECT * FROM app_users", db_path=db)
    assert config.ADMIN_ACCESS_CODE not in raw.to_string()  # never stored in plain text


def test_signup_is_employee_and_login_works(db):
    u = auth.create_user("Priya.K", "Priya K", "secret123", "secret123", db_path=db)
    assert u == {"username": "priya.k", "full_name": "Priya K", "role": "employee"}
    assert auth.authenticate("priya.k", "secret123", db_path=db)["role"] == "employee"
    assert auth.authenticate("priya.k", "wrongpass1", db_path=db) is None
    assert auth.authenticate("nobody", "secret123", db_path=db) is None


def test_invite_code_grants_admin_and_bad_code_rejected(db):
    assert auth.create_user("boss", "Boss", "secret123", invite_code=config.ADMIN_ACCESS_CODE, db_path=db)["role"] == "admin"
    with pytest.raises(auth.AuthError):
        auth.create_user("sneaky", "Sneaky", "secret123", invite_code="guess", db_path=db)


@pytest.mark.parametrize("username,name,pw,pw2", [
    ("ab", "A", "secret123", "secret123"),          # username too short
    ("bad name", "A", "secret123", "secret123"),    # space in username
    ("okname", "", "secret123", "secret123"),       # no full name
    ("okname", "A", "short1", "short1"),            # password too short
    ("okname", "A", "lettersonly", "lettersonly"),  # no digit
    ("okname", "A", "secret123", "secret124"),      # mismatch
])
def test_signup_validation(db, username, name, pw, pw2):
    with pytest.raises(auth.AuthError):
        auth.create_user(username, name, pw, pw2, db_path=db)


def test_duplicate_username_rejected(db):
    auth.create_user("emp1", "E One", "secret123", db_path=db)
    with pytest.raises(auth.AuthError):
        auth.create_user("EMP1", "E Two", "secret123", db_path=db)


def test_last_admin_cannot_be_removed_and_disabled_cannot_login(db):
    auth.list_users(db_path=db)
    for kw in (dict(role="employee"), dict(is_active=False)):
        with pytest.raises(auth.AuthError):
            auth.update_user("admin", db_path=db, **kw)
    with pytest.raises(auth.AuthError):
        auth.delete_user("admin", db_path=db)
    auth.create_user("emp1", "E One", "secret123", db_path=db)
    auth.update_user("emp1", is_active=False, db_path=db)
    assert auth.authenticate("emp1", "secret123", db_path=db) is None
    assert auth.get_user("emp1", db_path=db) is None
    auth.update_user("emp1", is_active=True, role="admin", db_path=db)
    auth.update_user("admin", role="employee", db_path=db)  # allowed now: emp1 is an active admin
    assert auth.get_user("admin", db_path=db)["role"] == "employee"


def test_change_password(db):
    auth.create_user("emp1", "E One", "secret123", db_path=db)
    with pytest.raises(auth.AuthError):
        auth.change_password("emp1", "wrong", "newpass99", "newpass99", db_path=db)
    auth.change_password("emp1", "secret123", "newpass99", "newpass99", db_path=db)
    assert auth.authenticate("emp1", "newpass99", db_path=db)
    assert auth.authenticate("emp1", "secret123", db_path=db) is None
