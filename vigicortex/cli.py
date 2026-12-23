"""vigicortex-hub: administration of the hub itself (runs ON the hub VM)."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import time
import urllib.parse

from . import config
from . import db as dbm
from .security import hash_secret, new_enroll_code, new_token, normalize_code


def _settings():
    return config.load()


def cmd_init(a) -> int:
    s = _settings()
    s.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(s.data_dir, 0o700)
    dbm.init(s.db_path)
    print(f"initialised {s.data_dir}")
    if not _has_admin(s):
        print(
            "next: vigicortex-hub set-password && systemctl enable --now vigicortex-hub"
        )
    return 0


def _has_admin(s) -> bool:
    dbm.init(s.db_path)
    with dbm.reader(s.db_path) as c:
        return bool(
            c.execute(
                "SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0"
            ).fetchone()[0]
        )


def cmd_hosts(a) -> int:
    """Enrolled hosts (not revoked): name, address seen by the hub, last report. --json for tools
    (vc-deploy --enrolled)."""
    s = _settings()
    dbm.init(s.db_path)
    with dbm.reader(s.db_path) as c:
        rows = [
            dict(r)
            for r in c.execute(
                "SELECT name, last_ip AS ip, last_seen FROM hosts WHERE status='active' ORDER BY name"
            )
        ]
    if a.json:
        print(json.dumps(rows))
        return 0
    for r in rows:
        seen = (
            time.strftime("%Y-%m-%d %H:%M", time.localtime(r["last_seen"]))
            if r["last_seen"]
            else "never"
        )
        print(f"{r['name']:<32} {r['ip'] or '-':<40} last report {seen}")
    if not rows:
        print("no enrolled host")
    return 0


def cmd_has_admin(a) -> int:
    """Exit 0 when an enabled admin account exists (install-hub.sh asks for a password otherwise)."""
    return 0 if _has_admin(_settings()) else 1


def _ask_password(given: str = "") -> str | None:
    from . import accounts

    pw = given or getpass.getpass("password: ")
    try:
        accounts.check_password(pw)
    except accounts.AccountError as e:
        print(e, file=sys.stderr)
        return None
    if not given and getpass.getpass("again: ") != pw:
        print("passwords differ", file=sys.stderr)
        return None
    return pw


def cmd_set_password(a) -> int:
    """Password of a portal account (default: the first admin, VC_OPERATOR_USER). Creates it as
    an admin when it does not exist: this is also the recovery path when nobody can log in."""
    from . import accounts

    s = _settings()
    s.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    _has_admin(s)
    user = a.user or s.operator_user
    pw = _ask_password(a.password)
    if pw is None:
        return 2
    with dbm.session(s.db_path) as c:
        try:
            if accounts.get_user(c, user):
                accounts.set_password(c, user, pw)
                dbm.audit(c, "cli", "user-password-reset", user)
                print(f"password set for {user} (their sessions were closed)")
            else:
                accounts.create_user(c, user, pw, "admin")
                dbm.audit(c, "cli", "user-created", f"{user}:admin")
                print(f"admin account {user} created")
        except accounts.AccountError as e:
            print(e, file=sys.stderr)
            return 2
    return 0


def cmd_user(a) -> int:
    from . import accounts

    s = _settings()
    _has_admin(s)
    if a.action == "list":
        with dbm.reader(s.db_path) as c:
            rows = accounts.list_users(c)
        day = lambda t: (
            time.strftime("%Y-%m-%d %H:%M", time.localtime(t)) if t else "never"
        )
        for r in rows:
            print(
                f"{r['username']:<24} {r['role']:<9} 2FA {r['mfa'] or 'off':<6}"
                f" last sign-in {day(r['last_login'])}{'  DISABLED' if r['disabled'] else ''}"
            )
        if not rows:
            print("no account: vigicortex-hub set-password")
        return 0
    if not a.name:
        print("a user name is required", file=sys.stderr)
        return 2
    if a.action == "role" and not a.role:
        print("--role viewer|operator|admin is required", file=sys.stderr)
        return 2
    if a.action in ("add", "passwd"):
        pw = _ask_password()
        if pw is None:
            return 2
    else:
        pw = ""  # jamais lu hors des branches add/passwd ci-dessous
    with dbm.session(s.db_path) as c:
        try:
            if a.action == "add":
                accounts.create_user(c, a.name, pw, a.role or "operator")
            elif a.action == "passwd":
                accounts.set_password(c, a.name, pw)
            elif a.action == "role":
                accounts.update_user(c, a.name, role=a.role)
            elif a.action == "disable":
                accounts.update_user(c, a.name, disabled=True)
            elif a.action == "enable":
                accounts.update_user(c, a.name, disabled=False)
            elif a.action == "delete":
                accounts.delete_user(c, a.name)
            elif a.action == "reset-2fa":
                accounts.disable_mfa(c, a.name)
            dbm.audit(c, "cli", f"user-{a.action}", a.name)
        except accounts.AccountError as e:
            print(e, file=sys.stderr)
            return 2
    print(f"{a.action}: {a.name} done")
    return 0


def cmd_token(a) -> int:
    s = _settings()
    dbm.init(s.db_path)
    tok = new_token("vca")
    with dbm.session(s.db_path) as c:
        c.execute(
            "INSERT INTO api_tokens(token_hash, label, scope, created_at) VALUES(?,?,?,?)",
            (hash_secret(tok), a.label, a.scope, time.time()),
        )
        dbm.audit(c, "cli", "api-token-created", f"{a.label}:{a.scope}")
    print(tok)
    print("(shown once; only its SHA-256 is stored)", file=sys.stderr)
    return 0


def cmd_tokens(a) -> int:
    s = _settings()
    dbm.init(s.db_path)
    with dbm.session(s.db_path) as c:
        rows = c.execute(
            "SELECT label, scope, created_at, last_used, revoked FROM api_tokens "
            "ORDER BY created_at"
        ).fetchall()
    day = lambda t: time.strftime("%Y-%m-%d %H:%M", time.localtime(t)) if t else "never"
    for r in rows:
        print(
            f"{r['label']:<20} {r['scope']:<6} created {day(r['created_at'])}"
            f"  last used {day(r['last_used'])}{'  REVOKED' if r['revoked'] else ''}"
        )
    if not rows:
        print("no API token")
    return 0


def cmd_token_revoke(a) -> int:
    s = _settings()
    dbm.init(s.db_path)
    with dbm.session(s.db_path) as c:
        n = c.execute(
            "UPDATE api_tokens SET revoked=1 WHERE label=? AND revoked=0", (a.label,)
        ).rowcount
        if n:
            dbm.audit(c, "cli", "api-token-revoked", a.label)
    print(f"revoked {n} token(s) labelled {a.label!r}")
    return 0 if n else 1


def cmd_enroll_code(a) -> int:
    s = _settings()
    dbm.init(s.db_path)
    code, now = new_enroll_code(), time.time()
    with dbm.session(s.db_path) as c:
        c.execute(
            "INSERT INTO enroll_codes(code_hash, label, created_at, expires_at) VALUES(?,?,?,?)",
            (hash_secret(normalize_code(code)), a.label or "", now, now + a.ttl * 60),
        )
        dbm.audit(c, "cli", "enroll-code-created", a.label or "")
    print(code)
    return 0


def cmd_serve(a) -> int:
    from . import server

    s = _settings()
    for name, hint in config.unknown_vars():
        print(f"warning: {name} is ignored: {hint}", file=sys.stderr)
    server.serve(s)
    return 0


def cmd_feeds(a) -> int:
    from . import scheduler

    print(json.dumps(scheduler.sync_feeds(_settings()), indent=2))
    return 0


def cmd_cycle(a) -> int:
    from . import scheduler

    print(json.dumps(scheduler.run_cycle(_settings()), indent=2, default=str))
    return 0


def cmd_daily(a) -> int:
    from . import scheduler

    print(
        json.dumps(
            scheduler.run_daily(_settings(), send=not a.no_send), indent=2, default=str
        )
    )
    return 0


def cmd_check(a) -> int:
    s = _settings()
    from . import notify, server

    server.check_transport(s)
    print("data dir      :", s.data_dir)
    print(
        f"listeners     : ingest {'https' if s.tls_cert else 'http'}://"
        f"{s.ingest_bind}:{s.ingest_port}, portal "
        f"{'https' if server.admin_tls(s) else 'http'}://{s.admin_bind}:{s.admin_port}"
    )
    print(
        "public url    :",
        s.public_url or "(unset: alert links and enrollment hints disabled)",
    )
    if urllib.parse.urlsplit(s.public_url).hostname in (
        "127.0.0.1",
        "::1",
        "localhost",
    ):
        print(
            f"note          : alert links point to {s.public_url}: they open only through the SSH tunnel. Set "
            "VC_PUBLIC_URL to the portal address you use (e.g. your HAProxy name)"
        )
    print(
        "portal admin  :",
        "yes" if _has_admin(s) else "NONE: run vigicortex-hub set-password",
    )
    for msg in server.portal_exposure(s):
        print("warning       :", msg)
    print("notifications :", ", ".join(notify.channels(s)) or "none")
    print(
        "heartbeat     :",
        (f"{urllib.parse.urlsplit(s.heartbeat_url).netloc} (pinged after every cycle)")
        if s.heartbeat_url
        else "none: nobody is told if the hub itself stops (set VC_HEARTBEAT_URL)",
    )
    if "email" in notify.channels(s):
        mode = (
            "implicit TLS"
            if s.smtp_port == 465
            else ("STARTTLS" if s.smtp_starttls else "NO TLS (VC_SMTP_STARTTLS=0)")
        )
        if s.smtp_ca_file:
            mode += ", certificate checked against " + s.smtp_ca_file
        elif not s.smtp_tls_verify:
            mode += ", certificate NOT verified (VC_SMTP_TLS_VERIFY=0: a network attacker could read alerts)"
        crit = (
            " (+critical: " + ", ".join(s.smtp_critical_to) + ")"
            if s.smtp_critical_to
            else ""
        )
        print(
            f"e-mail        : {s.smtp_host}:{s.smtp_port}, {mode},"
            f" to {', '.join(s.smtp_to)}{crit}"
        )
    from . import logs

    bad = [r for r in s.log_rules_off if r not in logs.RULE_IDS]
    if bad:
        print(
            "warning       : VC_LOG_RULES_OFF: unknown rule(s) {}; known: {}".format(
                ", ".join(bad), ", ".join(logs.RULE_IDS)
            )
        )
    elif s.log_rules_off:
        print("log rules off :", ", ".join(s.log_rules_off))
    problems = notify.config_problems(s)
    for msg in problems:
        print("warning       :", msg)
    print(
        "agent alerts  :",
        (
            f"on (grace {s.agent_grace_critical_min} min critical,"
            f" {s.agent_grace_min} min other)"
        )
        if s.agent_alerts
        else "off",
    )
    print("suites        :", s.debian_suites, s.ubuntu_codenames)
    unknown = config.unknown_vars()
    for name, hint in unknown:
        print(f"warning       : {name} is ignored: {hint}")
    return 1 if unknown or problems else 0


def cmd_notify_test(args) -> int:
    from . import notify

    s = config.load()
    chans = notify.channels(s)
    for msg in notify.config_problems(s):
        print("warning:", msg)
    if not chans:
        print(
            "no notification channel configured (see VC_SMTP_*, VC_NTFY_*, VC_MATRIX_*, VC_WEBHOOK_*)"
        )
        return 1
    errors: dict = {}
    ok = notify.deliver(
        s,
        "VigiCortex test notification",
        "If you read this, this channel works.",
        "critical",
        {"title": "VigiCortex test notification", "severity": "critical", "test": True},
        errors,
    )
    for ch in chans:
        status = "OK" if ch in ok else "FAILED: " + errors.get(ch, "unknown error")
        print(f"{ch:<8} {status}")
    return 0 if len(ok) == len(chans) else 1


def _load_env_file() -> None:
    path = os.environ.get("VC_ENV_FILE", "")
    if not path:
        return
    from . import envfile

    try:
        envfile.load(path)
    except PermissionError:
        raise SystemExit(f"cannot read {path}: run with sudo") from None
    except OSError as e:
        raise SystemExit(f"cannot read {path}: {e.strerror}") from None


def main(argv=None) -> int:
    _load_env_file()
    p = argparse.ArgumentParser(prog="vigicortex-hub")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init").set_defaults(fn=cmd_init)
    sp = sub.add_parser("set-password")
    sp.add_argument("--user")
    sp.add_argument(
        "--password", help="avoid: visible in the process list; prefer the prompt"
    )
    sp.set_defaults(fn=cmd_set_password)
    su = sub.add_parser(
        "user",
        help="portal accounts: list | add | passwd | role | disable | enable | delete | reset-2fa",
    )
    su.add_argument(
        "action",
        choices=(
            "list",
            "add",
            "passwd",
            "role",
            "disable",
            "enable",
            "delete",
            "reset-2fa",
        ),
    )
    su.add_argument("name", nargs="?")
    su.add_argument("--role", choices=("viewer", "operator", "admin"))
    su.set_defaults(fn=cmd_user)
    st = sub.add_parser("token")
    st.add_argument("--label", required=True)
    st.add_argument("--scope", choices=("read", "agent", "admin"), required=True)
    st.set_defaults(fn=cmd_token)
    sub.add_parser("tokens", help="list API tokens (never their value)").set_defaults(
        fn=cmd_tokens
    )
    sr = sub.add_parser("token-revoke", help="revoke the API token(s) with this label")
    sr.add_argument("label")
    sr.set_defaults(fn=cmd_token_revoke)
    se = sub.add_parser("enroll-code")
    se.add_argument("--label", default="")
    se.add_argument("--ttl", type=int, default=15, help="minutes")
    se.set_defaults(fn=cmd_enroll_code)
    sub.add_parser(
        "has-admin", help="exit 0 if an enabled admin account exists"
    ).set_defaults(fn=cmd_has_admin)
    sh = sub.add_parser("hosts", help="enrolled hosts with the address the hub sees")
    sh.add_argument("--json", action="store_true")
    sh.set_defaults(fn=cmd_hosts)
    sub.add_parser("serve").set_defaults(fn=cmd_serve)
    sub.add_parser("feeds-sync").set_defaults(fn=cmd_feeds)
    sub.add_parser("cycle").set_defaults(fn=cmd_cycle)
    sd = sub.add_parser("daily")
    sd.add_argument("--no-send", action="store_true")
    sd.set_defaults(fn=cmd_daily)
    sub.add_parser("check").set_defaults(fn=cmd_check)
    sub.add_parser(
        "notify-test", help="send a test message on every configured channel"
    ).set_defaults(fn=cmd_notify_test)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
