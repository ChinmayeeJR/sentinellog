"""
src/auth.py — local accounts and role-based access for the dashboard.

Two roles:
  * admin    — everything, including Data Management, retraining/rollback and user management.
  * employee — read-only monitoring pages plus recording analyst verdicts.

Passwords are never stored: each account keeps a random 16-byte salt and a
PBKDF2-HMAC-SHA256 hash (200,000 iterations, Python standard library only).
Public sign-up always creates an `employee`; an account becomes `admin` only
with the admin invite code (config.ADMIN_ACCESS_CODE) or by another admin.

On first use a default admin is created (username `admin`, password =
config.ADMIN_ACCESS_CODE) so a fresh database is never locked out. This is
prototype authentication: no e-mail verification, password reset or MFA.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import sqlite3
from datetime import datetime

import config
from database import db_manager

ROLES = ("admin", "employee")
DEFAULT_ADMIN = "admin"
_ITERATIONS = 200_000
_USERNAME_RE = re.compile(r"^[a-z0-9_.-]{3,32}$")

_DDL = """
CREATE TABLE IF NOT EXISTS app_users (
    username      TEXT PRIMARY KEY,
    full_name     TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('admin','employee')),
    password_salt TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    is_active     INTEGER NOT NULL DEFAULT 1,
    created_at    TEXT NOT NULL,
    last_login    TEXT
)"""


class AuthError(ValueError):
    """A user-facing validation or permission error."""


def _now() -> str:
    return datetime.now().isoformat(timespec="seconds")


def _hash(password: str, salt_hex: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), _ITERATIONS).hex()


def ensure_table(conn: sqlite3.Connection) -> None:
    """Create the accounts table and the default admin if no active admin exists."""
    conn.execute(_DDL)
    has_admin = conn.execute("SELECT 1 FROM app_users WHERE role='admin' AND is_active=1 LIMIT 1").fetchone()
    if not has_admin:
        salt = secrets.token_hex(16)
        conn.execute(
            "INSERT INTO app_users(username, full_name, role, password_salt, password_hash, is_active, created_at) "
            "VALUES (?,?,?,?,?,1,?) ON CONFLICT(username) DO UPDATE SET role='admin', is_active=1, "
            "password_salt=excluded.password_salt, password_hash=excluded.password_hash",
            (DEFAULT_ADMIN, "Default administrator", "admin", salt, _hash(config.ADMIN_ACCESS_CODE, salt), _now()))


def validate_signup(username: str, full_name: str, password: str, confirm: str) -> str:
    """Return the normalised username or raise AuthError with a readable message."""
    u = (username or "").strip().lower()
    if not _USERNAME_RE.match(u):
        raise AuthError("Username must be 3–32 characters: lowercase letters, digits, '.', '_' or '-'.")
    if not (full_name or "").strip() or len(full_name.strip()) > 60:
        raise AuthError("Enter your full name (up to 60 characters).")
    if len(password or "") < 8 or not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        raise AuthError("Password must be at least 8 characters and contain a letter and a digit.")
    if password != confirm:
        raise AuthError("Passwords do not match.")
    return u


def create_user(username: str, full_name: str, password: str, confirm: str | None = None,
                invite_code: str = "", db_path=None) -> dict:
    """Register an account. Role is admin only when the invite code matches, otherwise employee."""
    u = validate_signup(username, full_name, password, password if confirm is None else confirm)
    role = "admin" if invite_code and hmac.compare_digest(invite_code.encode(), config.ADMIN_ACCESS_CODE.encode()) \
        else "employee"
    if invite_code and role != "admin":
        raise AuthError("Invalid admin invite code. Leave it empty to register as an employee.")
    salt = secrets.token_hex(16)
    with db_manager.get_connection(db_path) as conn:
        ensure_table(conn)
        if conn.execute("SELECT 1 FROM app_users WHERE username=?", (u,)).fetchone():
            raise AuthError("That username is already taken.")
        conn.execute("INSERT INTO app_users(username, full_name, role, password_salt, password_hash, is_active, "
                     "created_at) VALUES (?,?,?,?,?,1,?)", (u, full_name.strip(), role, salt, _hash(password, salt), _now()))
    return {"username": u, "full_name": full_name.strip(), "role": role}


def authenticate(username: str, password: str, db_path=None) -> dict | None:
    """Return the user dict on success, None on any failure (same answer for unknown user or bad password)."""
    u = (username or "").strip().lower()
    with db_manager.get_connection(db_path) as conn:
        ensure_table(conn)
        row = conn.execute("SELECT username, full_name, role, password_salt, password_hash, is_active "
                           "FROM app_users WHERE username=?", (u,)).fetchone()
        if row is None:
            _hash(password or "", "00" * 16)  # similar timing for unknown users
            return None
        ok = hmac.compare_digest(_hash(password or "", row[3]), row[4])
        if not ok or not row[5]:
            return None
        conn.execute("UPDATE app_users SET last_login=? WHERE username=?", (_now(), u))
    return {"username": row[0], "full_name": row[1], "role": row[2]}


def get_user(username: str, db_path=None) -> dict | None:
    with db_manager.get_connection(db_path) as conn:
        ensure_table(conn)
        row = conn.execute("SELECT username, full_name, role, is_active FROM app_users WHERE username=?",
                           (username,)).fetchone()
    if row is None or not row[3]:
        return None
    return {"username": row[0], "full_name": row[1], "role": row[2]}


def list_users(db_path=None):
    with db_manager.get_connection(db_path) as conn:
        ensure_table(conn)
    return db_manager.read_sql("SELECT username, full_name, role, is_active, created_at, last_login "
                               "FROM app_users ORDER BY role, username", db_path=db_path)


def _active_admins(conn, excluding: str) -> int:
    return conn.execute("SELECT COUNT(*) FROM app_users WHERE role='admin' AND is_active=1 AND username<>?",
                        (excluding,)).fetchone()[0]


def update_user(username: str, *, role: str | None = None, is_active: bool | None = None, db_path=None) -> None:
    """Change a user's role or active flag. Refuses to remove the last active admin."""
    if role is not None and role not in ROLES:
        raise AuthError(f"Unknown role {role!r}.")
    with db_manager.get_connection(db_path) as conn:
        ensure_table(conn)
        row = conn.execute("SELECT role, is_active FROM app_users WHERE username=?", (username,)).fetchone()
        if row is None:
            raise AuthError("No such user.")
        losing_admin = row[0] == "admin" and row[1] and (role == "employee" or is_active is False)
        if losing_admin and _active_admins(conn, username) == 0:
            raise AuthError("There must always be at least one active admin.")
        if role is not None:
            conn.execute("UPDATE app_users SET role=? WHERE username=?", (role, username))
        if is_active is not None:
            conn.execute("UPDATE app_users SET is_active=? WHERE username=?", (int(is_active), username))


def delete_user(username: str, db_path=None) -> None:
    with db_manager.get_connection(db_path) as conn:
        ensure_table(conn)
        row = conn.execute("SELECT role, is_active FROM app_users WHERE username=?", (username,)).fetchone()
        if row is None:
            raise AuthError("No such user.")
        if row[0] == "admin" and row[1] and _active_admins(conn, username) == 0:
            raise AuthError("There must always be at least one active admin.")
        conn.execute("DELETE FROM app_users WHERE username=?", (username,))


def change_password(username: str, old: str, new: str, confirm: str, db_path=None) -> None:
    if authenticate(username, old, db_path=db_path) is None:
        raise AuthError("Current password is incorrect.")
    validate_signup(username, "x", new, confirm)
    salt = secrets.token_hex(16)
    with db_manager.get_connection(db_path) as conn:
        conn.execute("UPDATE app_users SET password_salt=?, password_hash=? WHERE username=?",
                     (salt, _hash(new, salt), username))
