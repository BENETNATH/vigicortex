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
    return [
        dict(r)
        for r in c.execute(
            "SELECT id, username, role, disabled, created_at, last_login, pw_changed_at, mfa, email, "
            "(SELECT COUNT(*) FROM sessions s WHERE s.user_id=users.id) AS sessions FROM users ORDER BY username"
        )
    ]


def get_user(c, username: str):
    return c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()


def _active_admins(c, excluding: int | None = None) -> int:
    return c.execute(
        "SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0 AND id IS NOT ?",
        (excluding,),
    ).fetchone()[0]


def create_user(
    c, username: str, password: str, role: str, now: float | None = None
) -> int:
    username, role = check_username(username), check_role(role)
    check_password(password)
    if get_user(c, username):
        raise AccountError(f"user {username!r} already exists")
    now = now or time.time()
    return c.execute(
        "INSERT INTO users(username, pw_hash, role, created_at, pw_changed_at) VALUES(?,?,?,?,?)",
        (username, hash_password(password), role, now, now),
    ).lastrowid


def set_password(c, username: str, password: str, now: float | None = None) -> None:
    u = get_user(c, username)
    if not u:
        raise AccountError(f"no user {username!r}")
    check_password(password)
    c.execute(
        "UPDATE users SET pw_hash=?, pw_changed_at=? WHERE id=?",
        (hash_password(password), now or time.time(), u["id"]),
    )
    c.execute("DELETE FROM sessions WHERE user_id=?", (u["id"],))  # log out everywhere


def update_user(
    c, username: str, role: str | None = None, disabled: bool | None = None
) -> None:
    u = get_user(c, username)
    if not u:
        raise AccountError(f"no user {username!r}")
    loses_admin = (
        u["role"] == "admin"
        and not u["disabled"]
        and ((role is not None and role != "admin") or disabled)
    )
    if loses_admin and _active_admins(c, excluding=u["id"]) == 0:
        raise AccountError("this is the last active admin: create another admin first")
    if role is not None:
        c.execute("UPDATE users SET role=? WHERE id=?", (check_role(role), u["id"]))
    if disabled is not None:
        c.execute(
            "UPDATE users SET disabled=? WHERE id=?", (int(bool(disabled)), u["id"])
        )
        if disabled:
            c.execute("DELETE FROM sessions WHERE user_id=?", (u["id"],))


def delete_user(c, username: str) -> None:
    u = get_user(c, username)
    if not u:
        raise AccountError(f"no user {username!r}")
    if (
        u["role"] == "admin"
        and not u["disabled"]
        and _active_admins(c, excluding=u["id"]) == 0
    ):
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
def new_session(
    c, user_id: int, ip: str, now: float | None = None, limited: bool = False
) -> str:
    """`limited`: 2FA is required and the user has none yet: the session may only set it up."""
    now = now or time.time()
    sid = secrets.token_urlsafe(32)
    c.execute(
        "INSERT INTO sessions(sid_hash, user_id, created_at, last_seen, ip, limited) VALUES(?,?,?,?,?,?)",
        (hash_secret(sid), user_id, now, now, ip[:64], int(limited)),
    )
    c.execute("UPDATE users SET last_login=? WHERE id=?", (now, user_id))
    c.execute(
        "DELETE FROM sessions WHERE last_seen<? OR created_at<?",
        (now - IDLE, now - MAX_AGE),
    )
    return sid


def session_user(c, sid: str, now: float | None = None):
    """The enabled user of a live session (and refreshes its idle timer), else None."""
    if not sid or len(sid) > 100:
        return None
    now = now or time.time()
    h = hash_secret(sid)
    r = c.execute(
        "SELECT u.*, s.created_at AS s_created, s.last_seen AS s_seen, s.limited AS s_limited FROM sessions s "
        "JOIN users u ON u.id=s.user_id WHERE s.sid_hash=?",
        (h,),
    ).fetchone()
    if (
        not r
        or r["disabled"]
        or r["s_seen"] < now - IDLE
        or r["s_created"] < now - MAX_AGE
    ):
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
        if not (USERNAME_RE.match(user) and h.startswith("scrypt$")) or get_user(
            c, user
        ):
            return None
        now = time.time()
        c.execute(
            "INSERT INTO users(username, pw_hash, role, created_at, pw_changed_at) VALUES(?,?,?,?,?)",
            (user, h, "admin", now, now),
        )
        dbm.audit(c, "system", "user-imported", f"{user}:admin")
        return user


# ------------------------------------------------------------ two-factor (2FA) --
# Authenticator app: TOTP (RFC 6238, SHA-1, 30 s, 6 digits), +/- one step of clock drift, and a
# code is accepted once only (replay). E-mail: a 6-digit code, valid 10 minutes, 5 tries.
# Both come with 10 single-use recovery codes, stored as SHA-256 only.
import base64 as _b64
import hashlib as _hl
import hmac as _hmac
import struct as _struct

CHALLENGE_TTL = 600
MAX_ATTEMPTS = 5
RESEND_AFTER = 60
TOTP_STEP = 30


def new_totp_secret() -> str:
    return _b64.b32encode(secrets.token_bytes(20)).decode("ascii")


def totp(secret: str, step: int) -> str:
    key = _b64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    d = _hmac.new(key, _struct.pack(">Q", step), _hl.sha1).digest()
    o = d[-1] & 0x0F
    return f"{(_struct.unpack('>I', d[o : o + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def _match_totp(secret: str, code: str, last_step: int, now: float) -> int | None:
    """The step the code belongs to (now -1/0/+1), if newer than the last accepted one."""
    if not (secret and re.fullmatch(r"\d{6}", code or "")):
        return None
    cur = int(now // TOTP_STEP)
    for step in (cur - 1, cur, cur + 1):
        if step > last_step and _hmac.compare_digest(totp(secret, step), code):
            return step
    return None


def otpauth_uri(secret: str, username: str, issuer: str = "VigiCortex") -> str:
    from urllib.parse import quote

    return (
        f"otpauth://totp/{quote(issuer)}:{quote(username)}?secret={secret}"
        f"&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period={TOTP_STEP}"
    )


def qr_data_uri(text: str) -> str:
    import segno

    return segno.make(text, error="m").svg_data_uri(scale=5, border=2)


def mask_email(addr: str) -> str:
    local, _, dom = addr.partition("@")
    return (local[:1] + "***@" + dom) if dom else "***"


def _code6() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def _new_recovery(c, user_id: int) -> list[str]:
    codes = [f"{secrets.token_hex(3)}-{secrets.token_hex(3)}" for _ in range(10)]
    c.execute(
        "UPDATE users SET recovery=? WHERE id=?",
        (json.dumps([hash_secret(x) for x in codes]), user_id),
    )
    return codes


def _use_recovery(c, u, code: str) -> bool:
    code = (code or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{6}-[0-9a-f]{6}", code):
        return False
    left = json.loads(u["recovery"] or "[]")
    h = hash_secret(code)
    if h not in left:
        return False
    left.remove(h)
    c.execute("UPDATE users SET recovery=? WHERE id=?", (json.dumps(left), u["id"]))
    return True


def recovery_left(u) -> int:
    return len(json.loads(u["recovery"] or "[]"))


EMAIL_RE = re.compile(r"^[^@\s<>\"']{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,}$")


# ---- login, second step
def start_login(
    c, u, ip: str, now: float | None = None, may_mail=lambda: True
) -> tuple[str, str]:
    """Second step of a login. Returns (handle for the cookie, e-mail code to send or '').
    A live challenge of the account is reused (new handle, same row) so repeated sign-ins do
    not pile up rows or mail: a new code only goes out once RESEND_AFTER passed, and only if
    may_mail() agrees. Without a new code the last one sent stays valid."""
    now = now or time.time()
    c.execute("DELETE FROM mfa_challenges WHERE created_at<?", (now - CHALLENGE_TTL,))
    old = c.execute(
        "SELECT * FROM mfa_challenges WHERE user_id=? AND purpose='login' AND created_at>=? "
        "AND attempts<? ORDER BY created_at DESC LIMIT 1",
        (u["id"], now - CHALLENGE_TTL, MAX_ATTEMPTS),
    ).fetchone()
    handle = secrets.token_urlsafe(32)
    if old:
        c.execute(
            "UPDATE mfa_challenges SET id_hash=? WHERE id_hash=?",
            (hash_secret(handle), old["id_hash"]),
        )
        if u["mfa"] == "email" and now - old["sent_at"] >= RESEND_AFTER and may_mail():
            code = _code6()
            c.execute(
                "UPDATE mfa_challenges SET code_hash=?, sent_at=? WHERE id_hash=?",
                (hash_secret(code), now, hash_secret(handle)),
            )
            return handle, code
        return handle, ""
    code = _code6() if u["mfa"] == "email" and may_mail() else ""
    c.execute(
        "INSERT INTO mfa_challenges(id_hash, user_id, purpose, created_at, sent_at, code_hash, ip) "
        "VALUES(?,?,?,?,?,?,?)",
        (
            hash_secret(handle),
            u["id"],
            "login",
            now,
            now if code else 0,
            hash_secret(code) if code else "",
            ip[:64],
        ),
    )
    return handle, code


def login_challenge(c, handle: str, now: float | None = None):
    """(challenge row, user row) of a live login challenge, else (None, None)."""
    now = now or time.time()
    if not handle or len(handle) > 100:
        return None, None
    ch = c.execute(
        "SELECT * FROM mfa_challenges WHERE id_hash=? AND purpose='login'",
        (hash_secret(handle),),
    ).fetchone()
    if (
        not ch
        or ch["created_at"] < now - CHALLENGE_TTL
        or ch["attempts"] >= MAX_ATTEMPTS
    ):
        return None, None
    u = c.execute("SELECT * FROM users WHERE id=?", (ch["user_id"],)).fetchone()
    if not u or u["disabled"] or not u["mfa"]:
        return None, None
    return ch, u


def resend_login_code(
    c, handle: str, now: float | None = None, may_mail=lambda: True
) -> str:
    """A new e-mail code if the last one is older than RESEND_AFTER seconds and may_mail()
    agrees, else ''."""
    now = now or time.time()
    ch, u = login_challenge(c, handle, now)
    if (
        not ch
        or u["mfa"] != "email"
        or now - ch["sent_at"] < RESEND_AFTER
        or not may_mail()
    ):
        return ""
    code = _code6()
    c.execute(
        "UPDATE mfa_challenges SET code_hash=?, sent_at=? WHERE id_hash=?",
        (hash_secret(code), now, ch["id_hash"]),
    )
    return code


def finish_login(c, handle: str, code: str, now: float | None = None):
    """The user row when `code` (app, e-mail or recovery code) is right; the challenge is then
    consumed. None when wrong (the try is counted) or when the challenge is gone."""
    now = now or time.time()
    ch, u = login_challenge(c, handle, now)
    if not ch:
        return None
    code = (code or "").strip().replace(" ", "")
    ok = False
    if u["mfa"] == "totp":
        step = _match_totp(u["totp_secret"], code, u["totp_last_step"], now)
        if step is not None:
            c.execute("UPDATE users SET totp_last_step=? WHERE id=?", (step, u["id"]))
            ok = True
    elif (
        u["mfa"] == "email"
        and re.fullmatch(r"\d{6}", code)
        and ch["code_hash"]
        and now - ch["sent_at"] <= CHALLENGE_TTL
    ):
        ok = _hmac.compare_digest(hash_secret(code), ch["code_hash"])
    if not ok:
        ok = _use_recovery(c, u, code)
    if not ok:
        c.execute(
            "UPDATE mfa_challenges SET attempts=attempts+1 WHERE id_hash=?",
            (ch["id_hash"],),
        )
        return None
    c.execute("DELETE FROM mfa_challenges WHERE id_hash=?", (ch["id_hash"],))
    return u


# ---- set up / change / turn off (from "My account")
def _pending(c, user_id: int, purpose: str, now: float):
    r = c.execute(
        "SELECT * FROM mfa_challenges WHERE user_id=? AND purpose=? ORDER BY created_at DESC LIMIT 1",
        (user_id, purpose),
    ).fetchone()
    if not r or r["created_at"] < now - CHALLENGE_TTL or r["attempts"] >= MAX_ATTEMPTS:
        return None
    return r


def setup_totp_start(c, u, now: float | None = None) -> dict:
    now = now or time.time()
    c.execute(
        "DELETE FROM mfa_challenges WHERE user_id=? AND purpose LIKE 'setup-%'",
        (u["id"],),
    )
    secret = new_totp_secret()
    c.execute(
        "INSERT INTO mfa_challenges(id_hash, user_id, purpose, created_at, secret) VALUES(?,?,?,?,?)",
        (hash_secret(secrets.token_urlsafe(16)), u["id"], "setup-totp", now, secret),
    )
    uri = otpauth_uri(secret, u["username"])
    return {"secret": secret, "uri": uri, "qr": qr_data_uri(uri)}


def setup_email_start(c, u, email: str, now: float | None = None) -> str:
    """Returns the code to e-mail to `email`."""
    now = now or time.time()
    email = (email or "").strip()
    if not EMAIL_RE.match(email):
        raise AccountError("e-mail address: not valid")
    prev = _pending(c, u["id"], "setup-email", now)
    if prev and now - prev["sent_at"] < RESEND_AFTER:
        raise AccountError("a code was sent less than a minute ago")
    c.execute(
        "DELETE FROM mfa_challenges WHERE user_id=? AND purpose LIKE 'setup-%'",
        (u["id"],),
    )
    code = _code6()
    c.execute(
        "INSERT INTO mfa_challenges(id_hash, user_id, purpose, created_at, sent_at, code_hash, secret) "
        "VALUES(?,?,?,?,?,?,?)",
        (
            hash_secret(secrets.token_urlsafe(16)),
            u["id"],
            "setup-email",
            now,
            now,
            hash_secret(code),
            email,
        ),
    )
    return code


def setup_confirm(
    c, u, kind: str, code: str, keep_sid: str = "", now: float | None = None
) -> list[str]:
    """Turns 2FA on (or switches method) once the user proved they receive codes. Returns the
    recovery codes (shown once). Other sessions of the user are closed."""
    now = now or time.time()
    p = _pending(c, u["id"], "setup-" + kind, now)
    if not p:
        raise AccountError("no set-up in progress (or it expired): start again")
    code = (code or "").strip().replace(" ", "")
    if kind == "totp":
        step = _match_totp(p["secret"], code, 0, now)
        ok = step is not None
    else:
        ok = bool(re.fullmatch(r"\d{6}", code)) and _hmac.compare_digest(
            hash_secret(code), p["code_hash"]
        )
    if not ok:
        c.execute(
            "UPDATE mfa_challenges SET attempts=attempts+1 WHERE id_hash=?",
            (p["id_hash"],),
        )
        raise AccountError("wrong code")
    if kind == "totp":
        c.execute(
            "UPDATE users SET mfa='totp', totp_secret=?, totp_last_step=? WHERE id=?",
            (p["secret"], step, u["id"]),
        )
    else:
        c.execute(
            "UPDATE users SET mfa='email', email=?, totp_secret='', totp_last_step=0 WHERE id=?",
            (p["secret"], u["id"]),
        )
    c.execute("DELETE FROM mfa_challenges WHERE user_id=?", (u["id"],))
    c.execute(
        "DELETE FROM sessions WHERE user_id=? AND sid_hash<>?",
        (u["id"], hash_secret(keep_sid) if keep_sid else ""),
    )
    c.execute("UPDATE sessions SET limited=0 WHERE user_id=?", (u["id"],))
    return _new_recovery(c, u["id"])


def new_recovery_codes(c, u) -> list[str]:
    if not u["mfa"]:
        raise AccountError("two-factor authentication is off")
    return _new_recovery(c, u["id"])


def disable_mfa(c, username: str) -> None:
    u = get_user(c, username)
    if not u:
        raise AccountError(f"no user {username!r}")
    c.execute(
        "UPDATE users SET mfa='', totp_secret='', totp_last_step=0, recovery='[]' WHERE id=?",
        (u["id"],),
    )
    c.execute("DELETE FROM mfa_challenges WHERE user_id=?", (u["id"],))
    c.execute("DELETE FROM sessions WHERE user_id=?", (u["id"],))
