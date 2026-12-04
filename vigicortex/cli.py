"""vigicortex-hub: administration of the hub itself (runs ON the hub VM)."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import time
import urllib.parse

from . import config, db as dbm, security
from .security import hash_secret, new_enroll_code, new_token, normalize_code


def _settings():
    return config.load()


def cmd_init(a) -> int:
    s = _settings()
    s.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(s.data_dir, 0o700)
    dbm.init(s.db_path)
    print(f"initialised {s.data_dir}")
    if not (s.operator_password_hash or s.operator_file.exists()):
        print("next: vigicortex-hub set-password && systemctl enable --now vigicortex-hub")
    return 0


def cmd_set_password(a) -> int:
    s = _settings()
    pw = a.password or getpass.getpass("operator password: ")
    if len(pw) < 12:
        print("password must be at least 12 characters", file=sys.stderr)
        return 2
    if not a.password and getpass.getpass("again: ") != pw:
        print("passwords differ", file=sys.stderr)
        return 2
    s.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = s.operator_file.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"user": a.user or s.operator_user, "hash": security.hash_password(pw)}, f)
    os.replace(tmp, s.operator_file)
    print(f"operator password set for user {a.user or s.operator_user}")
    return 0


def cmd_token(a) -> int:
    s = _settings()
    dbm.init(s.db_path)
    tok = new_token("vca")
    with dbm.session(s.db_path) as c:
        c.execute("INSERT INTO api_tokens(token_hash, label, scope, created_at) VALUES(?,?,?,?)",
                  (hash_secret(tok), a.label, a.scope, time.time()))
        dbm.audit(c, "cli", "api-token-created", f"{a.label}:{a.scope}")
    print(tok)
    print("(shown once; only its SHA-256 is stored)", file=sys.stderr)
    return 0


def cmd_tokens(a) -> int:
    s = _settings()
    dbm.init(s.db_path)
    with dbm.session(s.db_path) as c:
        rows = c.execute("SELECT label, scope, created_at, last_used, revoked FROM api_tokens "
                         "ORDER BY created_at").fetchall()
    day = lambda t: time.strftime("%Y-%m-%d %H:%M", time.localtime(t)) if t else "never"
    for r in rows:
        print("%-20s %-6s created %s  last used %s%s" % (r["label"], r["scope"], day(r["created_at"]),
                                                         day(r["last_used"]), "  REVOKED" if r["revoked"] else ""))
    if not rows:
        print("no API token")
    return 0


def cmd_token_revoke(a) -> int:
    s = _settings()
    dbm.init(s.db_path)
    with dbm.session(s.db_path) as c:
        n = c.execute("UPDATE api_tokens SET revoked=1 WHERE label=? AND revoked=0", (a.label,)).rowcount
        if n:
            dbm.audit(c, "cli", "api-token-revoked", a.label)
    print(f"revoked {n} token(s) labelled {a.label!r}")
    return 0 if n else 1


def cmd_enroll_code(a) -> int:
    s = _settings()
    dbm.init(s.db_path)
    code, now = new_enroll_code(), time.time()
    with dbm.session(s.db_path) as c:
        c.execute("INSERT INTO enroll_codes(code_hash, label, created_at, expires_at) VALUES(?,?,?,?)",
                  (hash_secret(normalize_code(code)), a.label or "", now, now + a.ttl * 60))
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
    print(json.dumps(scheduler.run_daily(_settings(), send=not a.no_send), indent=2, default=str))
    return 0


def cmd_check(a) -> int:
    s = _settings()
    from . import notify, server
    server.check_transport(s)
    print("data dir      :", s.data_dir)
    print("public url    :", s.public_url or "(unset: alert links and enrollment hints disabled)")
    if urllib.parse.urlsplit(s.public_url).hostname in ("127.0.0.1", "::1", "localhost"):
        print("note          : alert links point to %s: they open only through the SSH tunnel. Set "
              "VC_PUBLIC_URL to the portal address you use (e.g. your HAProxy name)" % s.public_url)
    print("operator      :", "set" if (s.operator_password_hash or s.operator_file.exists()) else "NOT SET")
    print("notifications :", ", ".join(notify.channels(s)) or "none")
    if "email" in notify.channels(s):
        mode = "implicit TLS" if s.smtp_port == 465 else ("STARTTLS" if s.smtp_starttls else "NO TLS (VC_SMTP_STARTTLS=0)")
        if s.smtp_ca_file:
            mode += ", certificate checked against " + s.smtp_ca_file
        elif not s.smtp_tls_verify:
            mode += ", certificate NOT verified (VC_SMTP_TLS_VERIFY=0: a network attacker could read alerts)"
        print("e-mail        : %s:%d, %s, to %s%s" % (s.smtp_host, s.smtp_port, mode, ", ".join(s.smtp_to),
                                                       " (+critical: %s)" % ", ".join(s.smtp_critical_to)
                                                       if s.smtp_critical_to else ""))
    problems = notify.config_problems(s)
    for msg in problems:
        print("warning       :", msg)
    print("agent alerts  :", ("on (grace %d min critical, %d min other)" % (
        s.agent_grace_critical_min, s.agent_grace_min)) if s.agent_alerts else "off")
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
        print("no notification channel configured (see VC_SMTP_*, VC_NTFY_*, VC_MATRIX_*, VC_WEBHOOK_*)")
        return 1
    errors: dict = {}
    ok = notify.deliver(s, "VigiCortex test notification",
                        "If you read this, this channel works.", "critical",
                        {"title": "VigiCortex test notification", "severity": "critical", "test": True}, errors)
    for ch in chans:
        print("%-8s %s" % (ch, "OK" if ch in ok else "FAILED: " + errors.get(ch, "unknown error")))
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
    sp.add_argument("--password", help="avoid: visible in the process list; prefer the prompt")
    sp.set_defaults(fn=cmd_set_password)
    st = sub.add_parser("token")
    st.add_argument("--label", required=True)
    st.add_argument("--scope", choices=("read", "agent", "admin"), required=True)
    st.set_defaults(fn=cmd_token)
    sub.add_parser("tokens", help="list API tokens (never their value)").set_defaults(fn=cmd_tokens)
    sr = sub.add_parser("token-revoke", help="revoke the API token(s) with this label")
    sr.add_argument("label")
    sr.set_defaults(fn=cmd_token_revoke)
    se = sub.add_parser("enroll-code")
    se.add_argument("--label", default="")
    se.add_argument("--ttl", type=int, default=15, help="minutes")
    se.set_defaults(fn=cmd_enroll_code)
    sub.add_parser("serve").set_defaults(fn=cmd_serve)
    sub.add_parser("feeds-sync").set_defaults(fn=cmd_feeds)
    sub.add_parser("cycle").set_defaults(fn=cmd_cycle)
    sd = sub.add_parser("daily")
    sd.add_argument("--no-send", action="store_true")
    sd.set_defaults(fn=cmd_daily)
    sub.add_parser("check").set_defaults(fn=cmd_check)
    sub.add_parser("notify-test", help="send a test message on every configured channel").set_defaults(
        fn=cmd_notify_test)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
