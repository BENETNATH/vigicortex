"""Portal accounts, roles and login sessions.

Roles:
  viewer    reads everything
  operator  + acknowledges, mutes, resolves findings, writes notes, enrolls hosts, manages watches
  admin     + accounts, API tokens, host revocation

Sessions: a random 256-bit value in an HttpOnly cookie; only its SHA-256 is stored. A session
ends after IDLE seconds without activity or MAX_AGE seconds in total, when the user logs out,
when their password changes, or when the account is disabled or deleted. The role is read from
the account on every request, so a change applies immediately.
"""
from __future__ import annotations

import json
import re
import secrets
import time

from . import db as dbm
from .security import hash_password, hash_secret, verify_password

ROLES = ("viewer", "operator", "admin")
USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$")
MIN_PASSWORD = 12
IDLE = 12 * 3600
MAX_AGE = 7 * 86400

# what each kind of principal may do (API tokens keep their historical scopes)
CAPS = {
    "viewer": frozenset({"read"}),
    "operator": frozenset({"read", "operate"}),
    "admin": frozenset({"read", "operate", "agent", "admin"}),
    # API token scopes
    "read": frozenset({"read"}),
    "agent": frozenset({"read", "agent"}),
}
_DUMMY: list = []


def _dummy_hash() -> str:
    """A valid hash, to spend the same time when the user does not exist."""
    if not _DUMMY:
        _DUMMY.append(hash_password(secrets.token_hex(16)))
    return _DUMMY[0]


class AccountError(ValueError):
    pass


def check_username(name: str) -> str:
    name = (name or "").strip()
    if not USERNAME_RE.match(name):
        raise AccountError("user name: 1-64 characters, letters, digits and . _ @ -")
    return name


def check_password(pw: str) -> str:
    if len(pw or "") < MIN_PASSWORD:
        raise AccountError(f"password: at least {MIN_PASSWORD} characters")
    if len(pw) > 256:
        raise AccountError("password: at most 256 characters")
    return pw


def check_role(role: str) -> str:
    if role not in ROLES:
        raise AccountError("role: viewer, operator or admin")
    return role


def list_users(c) -> list[dict]:
    return [dict(r) for r in c.execute(
        "SELECT id, username, role, disabled, created_at, last_login, pw_changed_at, "
        "(SELECT COUNT(*) FROM sessions s WHERE s.user_id=users.id) AS sessions FROM users ORDER BY username")]


def get_user(c, username: str):
    return c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()


def _active_admins(c, excluding: int | None = None) -> int:
    return c.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0 AND id IS NOT ?",
                     (excluding,)).fetchone()[0]


def create_user(c, username: str, password: str, role: str, now: float | None = None) -> int:
    username, role = check_username(username), check_role(role)
    check_password(password)
    if get_user(c, username):
        raise AccountError(f"user {username!r} already exists")
    now = now or time.time()
    return c.execute("INSERT INTO users(username, pw_hash, role, created_at, pw_changed_at) VALUES(?,?,?,?,?)",
                     (username, hash_password(password), role, now, now)).lastrowid


def set_password(c, username: str, password: str, now: float | None = None) -> None:
    u = get_user(c, username)
    if not u:
        raise AccountError(f"no user {username!r}")
    check_password(password)
    c.execute("UPDATE users SET pw_hash=?, pw_changed_at=? WHERE id=?",
              (hash_password(password), now or time.time(), u["id"]))
    c.execute("DELETE FROM sessions WHERE user_id=?", (u["id"],))   # log out everywhere


def update_user(c, username: str, role: str | None = None, disabled: bool | None = None) -> None:
    u = get_user(c, username)
    if not u:
        raise AccountError(f"no user {username!r}")
    loses_admin = (u["role"] == "admin" and not u["disabled"]
                   and ((role is not None and role != "admin") or disabled))
    if loses_admin and _active_admins(c, excluding=u["id"]) == 0:
        raise AccountError("this is the last active admin: create another admin first")
    if role is not None:
        c.execute("UPDATE users SET role=? WHERE id=?", (check_role(role), u["id"]))
    if disabled is not None:
        c.execute("UPDATE users SET disabled=? WHERE id=?", (int(bool(disabled)), u["id"]))
        if disabled:
            c.execute("DELETE FROM sessions WHERE user_id=?", (u["id"],))


def delete_user(c, username: str) -> None:
    u = get_user(c, username)
    if not u:
        raise AccountError(f"no user {username!r}")
    if u["role"] == "admin" and not u["disabled"] and _active_admins(c, excluding=u["id"]) == 0:
        raise AccountError("this is the last active admin: create another admin first")
    c.execute("DELETE FROM sessions WHERE user_id=?", (u["id"],))
    c.execute("DELETE FROM users WHERE id=?", (u["id"],))


def authenticate(c, username: str, password: str):
    """The user row if the credentials are right and the account is enabled, else None.
    Always spends one scrypt so a missing account is not faster to reject."""
    u = get_user(c, username) if USERNAME_RE.match(username or "") else None
    ok = verify_password(password or "", u["pw_hash"] if u else _dummy_hash())
    if not (u and ok and not u["disabled"]):
        return None
    return u


# ------------------------------------------------------------------ sessions --
def new_session(c, user_id: int, ip: str, now: float | None = None) -> str:
    now = now or time.time()
    sid = secrets.token_urlsafe(32)
    c.execute("INSERT INTO sessions(sid_hash, user_id, created_at, last_seen, ip) VALUES(?,?,?,?,?)",
              (hash_secret(sid), user_id, now, now, ip[:64]))
    c.execute("UPDATE users SET last_login=? WHERE id=?", (now, user_id))
    c.execute("DELETE FROM sessions WHERE last_seen<? OR created_at<?", (now - IDLE, now - MAX_AGE))
    return sid


def session_user(c, sid: str, now: float | None = None):
    """The enabled user of a live session (and refreshes its idle timer), else None."""
    if not sid or len(sid) > 100:
        return None
    now = now or time.time()
    h = hash_secret(sid)
    r = c.execute("SELECT u.*, s.created_at AS s_created, s.last_seen AS s_seen FROM sessions s "
                  "JOIN users u ON u.id=s.user_id WHERE s.sid_hash=?", (h,)).fetchone()
    if not r or r["disabled"] or r["s_seen"] < now - IDLE or r["s_created"] < now - MAX_AGE:
        if r:
            c.execute("DELETE FROM sessions WHERE sid_hash=?", (h,))
        return None
    if now - r["s_seen"] > 60:
        c.execute("UPDATE sessions SET last_seen=? WHERE sid_hash=?", (now, h))
    return r


def end_session(c, sid: str) -> None:
    if sid:
        c.execute("DELETE FROM sessions WHERE sid_hash=?", (hash_secret(sid),))


# ------------------------------------------------------------------ bootstrap --
def bootstrap(db_path, settings) -> str | None:
    """First start after the upgrade: the single v2.0 operator (operator.json, or
    VC_OPERATOR_PASSWORD_HASH) becomes an admin account. Only while there is no admin account
    (and no account of that name), so it never overrides what an admin set up."""
    with dbm.session(db_path) as c:
        if c.execute("SELECT COUNT(*) FROM users WHERE role='admin'").fetchone()[0]:
            return None
        user, h = settings.operator_user, settings.operator_password_hash
        if not h:
            try:
                j = json.loads(settings.operator_file.read_text())
                user, h = j.get("user") or user, j["hash"]
            except (OSError, ValueError, KeyError):
                return None
        if not (USERNAME_RE.match(user) and h.startswith("scrypt$")) or get_user(c, user):
            return None
        now = time.time()
        c.execute("INSERT INTO users(username, pw_hash, role, created_at, pw_changed_at) VALUES(?,?,?,?,?)",
                  (user, h, "admin", now, now))
        dbm.audit(c, "system", "user-imported", f"{user}:admin")
        return user
