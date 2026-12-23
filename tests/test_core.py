"""Core modules: security primitives, log rules, hygiene, notifications, transport policy."""

import json
import os
import sqlite3
import stat
import time
import urllib.error
from types import SimpleNamespace
from typing import ClassVar

import pytest
from pydantic import ValidationError

from vigicortex import config, hygiene, logs, notify, scheduler, security
from vigicortex import db as dbm
from vigicortex import findings as fnd
from vigicortex.models import LogEvent, Pkg, Report
from vigicortex.server import check_transport

DAY = 86400


@pytest.fixture()
def s(tmp_path, monkeypatch):
    monkeypatch.setenv("VC_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("VC_ALLOW_INSECURE_HTTP", "1")
    monkeypatch.setenv("VC_DISABLE_FEEDS", "1")
    st = config.load()
    st.data_dir.mkdir(parents=True)
    dbm.init(st.db_path)
    return st


def add_host(st, name="vm1"):
    with dbm.session(st.db_path) as c:
        return c.execute(
            "INSERT INTO hosts(name, token_hash, created_at) VALUES(?,?,?)",
            (name, security.hash_secret(name), time.time()),
        ).lastrowid


def ev(src, tpl, n=1, sev="info", ips=None, sample=""):
    return LogEvent(src=src, tpl=tpl, n=n, sev=sev, ips=ips or {}, sample=sample or tpl)


# ------------------------------------------------------------------ security primitives


def test_password_hash_and_verify():
    h = security.hash_password("a long enough password")
    assert h != "a long enough password" and security.verify_password(
        "a long enough password", h
    )
    assert not security.verify_password("wrong", h) and not security.verify_password(
        "x", "garbage"
    )


def test_tokens_codes_are_hashed_and_unique():
    a, b = security.new_token("vct"), security.new_token("vct")
    assert a != b and a.startswith("vct_") and len(a) >= 40
    c = security.new_enroll_code()
    assert security.normalize_code(
        c.lower().replace("-", " ")
    ) == security.normalize_code(c)
    assert security.hash_secret(a) != a and len(security.hash_secret(a)) == 64


def test_ip_allowlist_fails_closed():
    assert security.ip_allowed("10.1.2.3", ())  # no list configured: open
    assert security.ip_allowed("10.1.2.3", ("10.0.0.0/8",))
    assert not security.ip_allowed("198.51.100.1", ("10.0.0.0/8",))
    assert not security.ip_allowed("not-an-ip", ("10.0.0.0/8",))
    assert not security.ip_allowed(
        "10.1.2.3", ("garbage",)
    )  # broken config never opens the door


def test_lockout_and_ratelimit():
    lock = security.Lockout(max_fail=3, window=60, block=60)
    for _ in range(3):
        lock.fail("k")
    assert lock.remaining("k") > 0 and lock.remaining("other") == 0
    lock.ok("k")  # a success does not lift an active block...
    assert lock.remaining("k") > 0
    assert lock.remaining("k", now=time.time() + 120) == 0  # ...it expires on its own
    rl = security.RateLimiter(limit=2, window=60)
    assert rl.allow("a") and rl.allow("a") and not rl.allow("a") and rl.allow("b")


def test_clean_text_strips_control_and_bidi():
    t = security.clean_text("ok\x00\x1b[31m red ‮⁦ end﻿", 100)  # noqa: PLE2502
    assert (
        "\x1b" not in t
        and "‮" not in t  # noqa: PLE2502
        and "⁦" not in t  # noqa: PLE2502
        and "\x00" not in t
        and "end" in t
    )
    assert len(security.clean_text("x" * 1000, 50)) <= 50
    assert "\n" in security.clean_text(
        "a\nb", 20, multiline=True
    ) and "\n" not in security.clean_text("a\nb", 20)


def test_models_reject_hostile_fields():
    with pytest.raises(ValidationError):
        Pkg(name="evil;rm -rf", version="1")
    with pytest.raises(ValidationError):
        Report(hostname="a b")
    e = LogEvent(src="s", tpl="t", ips={"999.1.1.1": 3, "1.2.3.4": 2, "::1": 1, "x": 1})
    assert e.ips == {"1.2.3.4": 2, "::1": 1}
    assert (
        len(LogEvent(src="s", tpl="t", ips={f"10.0.0.{i}": 1 for i in range(20)}).ips)
        == 5
    )


# ------------------------------------------------------------------ log rules


def evaluate(st, hid, events, now=None):
    now = now or time.time()
    with dbm.session(st.db_path) as c:
        logs.store_events(c, hid, events, now)
        logs.evaluate(c, hid, now)
        return [
            dict(r)
            for r in c.execute(
                "SELECT kind, key, severity, title FROM findings WHERE host_id=?",
                (hid,),
            )
        ]


def test_ssh_bruteforce_thresholds(s):
    hid = add_host(s)
    f = evaluate(
        s,
        hid,
        [
            ev(
                "sshd",
                "Failed password for <u> from <ip> port <n> ssh2",
                n=25,
                ips={"1.2.3.4": 25},
            )
        ],
    )
    assert [
        (x["key"].split(":")[1], x["severity"]) for x in f if x["kind"] == "log"
    ] == [("ssh-auth-fail", "low")]
    f = evaluate(
        s,
        hid,
        [
            ev(
                "sshd",
                "Failed password for <u> from <ip> port <n> ssh2",
                n=400,
                ips={"1.2.3.4": 400},
            )
        ],
    )
    assert any(x["severity"] == "high" for x in f)


def test_ssh_success_after_bruteforce_is_critical(s):
    hid = add_host(s)
    f = evaluate(
        s,
        hid,
        [
            ev(
                "sshd",
                "Failed password for <u> from <ip> port <n> ssh2",
                n=80,
                ips={"203.0.113.7": 80},
            ),
            ev(
                "sshd",
                "Accepted password for <u> from <ip> port <n> ssh2",
                n=1,
                ips={"203.0.113.7": 1},
            ),
        ],
    )
    crit = [x for x in f if x["severity"] == "critical"]
    assert crit and crit[0]["key"] == "log:ssh-compromise:203.0.113.7"


def test_ssh_compromise_shows_example_lines(s):
    hid = add_host(s)
    evaluate(
        s,
        hid,
        [
            ev(
                "sshd",
                "Failed password for <u> from <ip> port <n> ssh2",
                n=12,
                ips={"203.0.113.7": 12},
                sample="Failed password for alice from 203.0.113.7 port 50000 ssh2",
            ),
            ev(
                "sshd",
                "Accepted password for <u> from <ip> port <n> ssh2",
                n=1,
                ips={"203.0.113.7": 1},
                sample="Accepted password for alice from 203.0.113.7 port 50001 ssh2",
            ),
        ],
    )
    with dbm.reader(s.db_path) as c:
        d = json.loads(
            c.execute(
                "SELECT detail FROM findings WHERE key LIKE 'log:ssh-compromise:%'"
            ).fetchone()[0]
        )
    assert (
        "alice" in d["untrusted_sample_failure"]
        and "Accepted password for alice" in d["untrusted_sample_success"]
    )


def test_no_false_compromise_for_other_ip(s):
    hid = add_host(s)
    f = evaluate(
        s,
        hid,
        [
            ev(
                "sshd",
                "Failed password for <u> from <ip> port <n> ssh2",
                n=80,
                ips={"203.0.113.7": 80},
            ),
            ev(
                "sshd",
                "Accepted publickey for <u> from <ip> port <n> ssh2",
                n=1,
                ips={"198.51.100.1": 1},
            ),
        ],
    )
    assert not [x for x in f if x["severity"] == "critical"]


def test_kernel_and_service_rules(s):
    hid = add_host(s)
    f = evaluate(
        s,
        hid,
        [
            ev("kernel", "Out of memory: Killed process <n> (java)", n=1, sev="err"),
            ev(
                "kernel", "EXT4-fs error (device sda1): ext4_find_entry", n=1, sev="err"
            ),
            ev(
                "systemd",
                "app.service: Failed with result 'exit-code'.",
                n=1,
                sev="warn",
            ),
            ev(
                "sudo",
                "pam_sss(sudo:auth): authentication failure; logname=<u> uid=<n>",
                n=4,
                sev="warn",
            ),
        ],
    )
    keys = {x["key"].split(":")[1] for x in f if x["kind"] == "log"}
    assert {"oom-kill", "fs-error", "service-failed", "sudo-fail"} <= keys
    assert max(x["severity"] for x in f if "fs-error" in x["key"]) == "high"


def test_rule_ignores_wrong_source(s):
    hid = add_host(s)
    f = evaluate(
        s,
        hid,
        [ev("myapp", "Failed password for <u> from <ip>", n=500, ips={"1.2.3.4": 500})],
    )
    assert not [
        x for x in f if "ssh-auth-fail" in x["key"]
    ]  # a container cannot fake sshd findings


def test_row_cap_per_host(s, monkeypatch):
    monkeypatch.setattr(logs, "MAX_ROWS_PER_HOST", 50)
    hid = add_host(s)
    for i in range(10):
        with dbm.session(s.db_path) as c:
            logs.store_events(
                c,
                hid,
                [ev("app", f"ERROR e{j}", sev="err") for j in range(20)],
                time.time() + i,
            )
    with dbm.reader(s.db_path) as c:
        assert (
            c.execute(
                "SELECT COUNT(*) FROM log_events WHERE host_id=?", (hid,)
            ).fetchone()[0]
            <= 50
        )


# ------------------------------------------------------------------ findings lifecycle


def test_finding_dedup_escalation_and_mute(s):
    hid = add_host(s)
    with dbm.session(s.db_path) as c:
        fid, e = fnd.upsert(c, hid, "host", "host:x", "low", "t", {}, 1000)
        assert e == "new"
        assert fnd.upsert(c, hid, "host", "host:x", "low", "t", {}, 1100) == (
            fid,
            "updated",
        )  # dedup
        assert fnd.upsert(c, hid, "host", "host:x", "high", "t", {}, 1200) == (
            fid,
            "escalated",
        )
        assert fnd.set_status(c, fid, "ack", "seen")
        assert (
            fnd.upsert(c, hid, "host", "host:x", "high", "t", {}, 1300)[1] == "updated"
        )  # acked stays acked
        assert (
            fnd.upsert(c, hid, "host", "host:x", "critical", "t", {}, 1400)[1]
            == "escalated"
        )  # but escalation reopens
        assert fnd.set_status(c, fid, "mute", "noise", until=2000)
        assert (
            fnd.upsert(c, hid, "host", "host:x", "critical", "t", {}, 1500)[1]
            == "suppressed"
        )
        assert (
            fnd.upsert(c, hid, "host", "host:x", "critical", "t", {}, 2500)[1]
            == "reopened"
        )  # mute expired
        fnd.resolve_absent(c, hid, "host", set(), 3000)
        assert (
            c.execute("SELECT status FROM findings WHERE id=?", (fid,)).fetchone()[
                "status"
            ]
            == "resolved"
        )
        assert (
            fnd.upsert(c, hid, "host", "host:x", "low", "t", {}, 3100)[1] == "reopened"
        )


# ------------------------------------------------------------------ hygiene


def test_purge_retention_and_ports_expiry(s):
    hid = add_host(s)
    now = time.time()
    with dbm.session(s.db_path) as c:
        logs.store_events(c, hid, [ev("a", "old ERROR", sev="err")], now - 30 * DAY)
        logs.store_events(c, hid, [ev("a", "new ERROR", sev="err")], now - 1 * DAY)
        fid, _ = fnd.upsert(
            c, hid, "ports", "ports:new", "low", "new listener", {}, now - 10 * DAY
        )
        old, _ = fnd.upsert(c, hid, "host", "host:old", "low", "t", {}, now - 200 * DAY)
        c.execute(
            "UPDATE findings SET status='resolved', resolved_at=? WHERE id=?",
            (now - 120 * DAY, old),
        )
        c.execute(
            "INSERT INTO audit(ts, actor, action, detail) VALUES(?,?,?,?)",
            (now - 400 * DAY, "x", "old", ""),
        )
        out = hygiene.purge(c, s, now)
    assert out["log_events"] == 1 and out["findings"] == 1 and out["audit"] == 1
    with dbm.reader(s.db_path) as c:
        assert (
            c.execute("SELECT status FROM findings WHERE id=?", (fid,)).fetchone()[
                "status"
            ]
            == "resolved"
        )
        assert c.execute("SELECT COUNT(*) FROM log_events").fetchone()[0] == 1


def test_backup_is_consistent_private_and_rotated(s, monkeypatch):
    add_host(s)
    base = time.time()
    [hygiene.backup(s, base + i * DAY) for i in range(10)]
    files = sorted(s.backup_dir.glob("vigicortex-*.db"))
    assert len(files) == s.backup_keep == 7
    assert stat.S_IMODE(files[-1].stat().st_mode) == 0o600
    con = sqlite3.connect(files[-1])
    assert con.execute("SELECT COUNT(*) FROM hosts").fetchone()[0] == 1
    assert con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    con.close()
    assert stat.S_IMODE(os.stat(s.db_path).st_mode) == 0o600


def test_hub_self_checks_report_missing_setup(s):
    with dbm.session(s.db_path) as c:
        hygiene.self_checks(c, s)
        keys = {
            r["key"] for r in c.execute("SELECT key FROM findings WHERE kind='hub'")
        }
    assert {"hub:no-notify", "hub:no-operator"} <= keys
    with dbm.session(s.db_path) as c:
        hygiene.self_checks(c, s, integrity_ok=False)
        assert (
            c.execute(
                "SELECT severity FROM findings WHERE key='hub:db-integrity'"
            ).fetchone()["severity"]
            == "critical"
        )


def test_daily_job_runs_end_to_end(s):
    add_host(s)
    out = scheduler.run_daily(s, send=False)
    assert out["maintenance"]["integrity_ok"] and out["backup"].endswith(".db")
    with dbm.reader(s.db_path) as c:
        d = c.execute(
            "SELECT kind, title, body FROM digests ORDER BY id DESC"
        ).fetchone()
    assert d["kind"] == "deterministic" and d["body"]


def test_cycle_flags_silent_hosts(s):
    hid = add_host(s)
    with dbm.session(s.db_path) as c:
        c.execute(
            "UPDATE hosts SET last_seen=? WHERE id=?", (time.time() - 3 * 3600, hid)
        )
    scheduler.run_cycle(s)
    with dbm.reader(s.db_path) as c:
        assert c.execute(
            "SELECT 1 FROM findings WHERE host_id=? AND status='open' AND key='host:silent'",
            (hid,),
        ).fetchone()


# ------------------------------------------------------------------ notifications


def test_notify_dispatch_retries_until_accepted(s, monkeypatch):
    monkeypatch.setenv("VC_WEBHOOK_URL", "https://hooks.example.org/x")
    st = config.load()
    hid = add_host(st)
    with dbm.session(st.db_path) as c:
        fnd.upsert(c, hid, "host", "host:boom", "critical", "boom", {}, time.time())
        fnd.upsert(c, hid, "host", "host:meh", "low", "meh", {}, time.time())
    calls = []

    def post(url, data, headers, timeout=15):
        calls.append(json.loads(data))
        if len(calls) == 1:
            raise OSError("down")

    monkeypatch.setattr(notify, "_post", post)
    notify._retry_at.clear()
    t = time.time()
    assert (
        notify.dispatch_pending(st, t) == 0
    )  # channel failed: nothing marked as notified
    assert (
        notify.dispatch_pending(st, t + 20) == 0
    )  # no hammering: next try after 5 min
    assert notify.dispatch_pending(st, t + 301) == 1  # retried, only >= high
    assert notify.dispatch_pending(st, t + 700) == 0  # not repeated
    assert [c["severity"] for c in calls] == ["critical", "critical"]


def test_webhook_is_signed(s, monkeypatch):
    monkeypatch.setenv("VC_WEBHOOK_URL", "https://hooks.example.org/x")
    monkeypatch.setenv("VC_WEBHOOK_SECRET", "topsecret")
    st = config.load()
    seen = {}
    monkeypatch.setattr(
        notify,
        "_post",
        lambda url, data, headers, timeout=15: seen.update(h=headers, d=data),
    )
    notify.send_webhook(st, {"a": 1})
    sig = {k.lower(): v for k, v in seen["h"].items()}
    assert any("signature" in k for k in sig)


# ------------------------------------------------------------------ transport policy and config


def settings_with(monkeypatch, **env):
    for k in list(os.environ):
        if k.startswith("VC_"):
            monkeypatch.delenv(k)
    for k, v in env.items():
        monkeypatch.setenv("VC_" + k, v)
    return config.load()


def test_refuses_plain_http_off_loopback(monkeypatch, tmp_path):
    base = {"DATA_DIR": str(tmp_path)}
    check_transport(settings_with(monkeypatch, **base))  # loopback default: fine
    with pytest.raises(SystemExit):
        check_transport(settings_with(monkeypatch, INGEST_BIND="0.0.0.0", **base))
    with pytest.raises(SystemExit):
        check_transport(settings_with(monkeypatch, ADMIN_BIND="10.0.0.5", **base))
    check_transport(
        settings_with(
            monkeypatch, INGEST_BIND="0.0.0.0", TLS_CERT="/c", TLS_KEY="/k", **base
        )
    )
    with pytest.raises(SystemExit):
        check_transport(
            settings_with(monkeypatch, TLS_CERT="/c", **base)
        )  # cert without key
    check_transport(
        settings_with(
            monkeypatch, INGEST_BIND="0.0.0.0", ALLOW_INSECURE_HTTP="1", **base
        )
    )


def test_config_validation(monkeypatch, tmp_path):
    with pytest.raises(SystemExit):
        settings_with(monkeypatch, DATA_DIR=str(tmp_path), INGEST_PORT="abc")
    with pytest.raises(SystemExit):
        settings_with(monkeypatch, DATA_DIR=str(tmp_path), NOTIFY_MIN_SEVERITY="urgent")
    st = settings_with(monkeypatch, DATA_DIR=str(tmp_path))
    assert (
        st.ingest_port != st.admin_port
        and st.ingest_bind == "127.0.0.1"
        and st.admin_bind == "127.0.0.1"
    )


def test_web_error_flood_rules(s):
    hid = add_host(s)
    f = evaluate(
        s,
        hid,
        [
            ev("nginx", "HTTP GET status=404", n=400, sev="warn"),
            ev("docker:shop", "HTTP POST status=503", n=250, sev="err"),
            ev("nginx", "HTTP GET status=200", n=9999),
        ],
    )
    got = {x["key"]: x["severity"] for x in f if x["kind"] == "log"}
    assert got.get("log:web-4xx") == "low" and got.get("log:web-5xx") == "medium"


def test_novel_error_after_baseline(s):
    hid = add_host(s)
    now = time.time()
    with dbm.session(s.db_path) as c:
        logs.store_events(
            c, hid, [ev("app", "ERROR old known", sev="err")], now - 3 * DAY
        )
        logs.store_events(c, hid, [ev("app", "ERROR old known", sev="err")], now - 600)
        logs.store_events(
            c, hid, [ev("app", "ERROR brand new thing", sev="err")], now - 600
        )
        logs.evaluate(c, hid, now)
        row = c.execute(
            "SELECT detail FROM findings WHERE key='log:novel-errors'"
        ).fetchone()
    tpls = [t["template"] for t in json.loads(row["detail"])["untrusted_templates"]]
    assert tpls == ["ERROR brand new thing"]


def test_no_novelty_without_baseline(s):
    hid = add_host(s)
    f = evaluate(s, hid, [ev("app", "ERROR first day", sev="err")])
    assert not [x for x in f if x["key"] == "log:novel-errors"]


def test_error_spike(s):
    hid = add_host(s)
    now = time.time()
    with dbm.session(s.db_path) as c:
        for k in range(1, 20):
            logs.store_events(
                c,
                hid,
                [ev("app", "ERROR db timeout", n=10, sev="err")],
                now - 3600 - k * 900,
            )
        logs.store_events(
            c, hid, [ev("app", "ERROR db timeout", n=200, sev="err")], now - 60
        )
        logs.evaluate(c, hid, now)
        assert c.execute(
            "SELECT 1 FROM findings WHERE key LIKE 'log:spike:%' AND status='open'"
        ).fetchone()


def test_feeds_due_follows_refresh_interval(monkeypatch, tmp_path):
    st = settings_with(
        monkeypatch,
        DATA_DIR=str(tmp_path),
        FEED_REFRESH_HOURS="2",
        DEBIAN_SUITES="bookworm",
        UBUNTU_CODENAMES="",
    )
    st.data_dir.mkdir(exist_ok=True)
    dbm.init(st.db_path)
    assert scheduler.feeds_due(st)  # never fetched
    with dbm.session(st.db_path) as c:
        c.execute(
            "INSERT INTO feed_meta(name, fetched_at, ok, detail) VALUES('debian', ?, 1, '')",
            (time.time(),),
        )
    assert not scheduler.feeds_due(st)
    assert scheduler.feeds_due(st, now=time.time() + 3 * 3600)


def test_failing_feed_backs_off(monkeypatch, tmp_path):
    st = settings_with(
        monkeypatch,
        DATA_DIR=str(tmp_path),
        DEBIAN_SUITES="bookworm",
        UBUNTU_CODENAMES="",
    )
    st.data_dir.mkdir(exist_ok=True)
    dbm.init(st.db_path)
    with dbm.session(st.db_path) as c:
        c.execute(
            "INSERT INTO feed_meta(name, fetched_at, ok, detail) VALUES('debian', ?, 0, 'boom')",
            (time.time(),),
        )
    assert not scheduler.feeds_due(st)
    assert scheduler.feeds_due(st, now=time.time() + 1900)


def test_backup_skipped_on_low_disk_raises_finding_and_digest_still_runs(
    s, monkeypatch
):
    import shutil as _sh

    add_host(s)
    real = _sh.disk_usage
    monkeypatch.setattr(
        _sh, "disk_usage", lambda p: SimpleNamespace(total=1, used=1, free=1024)
    )
    out = scheduler.run_daily(s, send=False)
    assert (
        out["backup"] is None
        and not list(s.backup_dir.glob("*.db"))
        and not list(s.backup_dir.glob("*.tmp"))
    )
    with dbm.reader(s.db_path) as c:
        f = c.execute(
            "SELECT severity, status, title FROM findings WHERE key='hub:backup'"
        ).fetchone()
        assert (
            f["severity"] == "high"
            and f["status"] == "open"
            and "not enough" in f["title"]
        )
        assert c.execute("SELECT COUNT(*) FROM digests").fetchone()[0] == 1
    scheduler.run_cycle(s)  # a 15-min cycle keeps the daily verdict
    with dbm.reader(s.db_path) as c:
        assert (
            c.execute("SELECT status FROM findings WHERE key='hub:backup'").fetchone()[
                "status"
            ]
            == "open"
        )
    monkeypatch.setattr(_sh, "disk_usage", real)
    scheduler.run_daily(s, send=False)  # space back: backup made, finding resolved
    with dbm.reader(s.db_path) as c:
        assert (
            c.execute("SELECT status FROM findings WHERE key='hub:backup'").fetchone()[
                "status"
            ]
            == "resolved"
        )


# ------------------------------------------------------------------ e-mail variants and Matrix


class FakeSMTP:
    sent: ClassVar[list] = []

    def __init__(self, host, port, timeout=20, context=None):
        self.kind = "ssl" if context is not None and port == 465 else "plain"
        self.calls: list = [(self.kind, host, port)]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        FakeSMTP.sent.append(self.calls)

    def starttls(self, context=None):
        self.calls.append("starttls")

    def login(self, u, p):
        self.calls.append(("login", u))

    def send_message(self, msg):
        self.calls.append(("to", msg["To"], msg["From"]))


def test_email_465_starttls_and_critical_recipients(monkeypatch, tmp_path):
    import smtplib

    FakeSMTP.sent = []
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(smtplib, "SMTP_SSL", FakeSMTP)
    st = settings_with(
        monkeypatch,
        DATA_DIR=str(tmp_path),
        SMTP_HOST="smtp.example.org",
        SMTP_PORT="465",
        SMTP_USER="bot@example.org",
        SMTP_PASSWORD="x",
        SMTP_TO="me@example.org",
        SMTP_CRITICAL_TO="oncall@example.org,me@example.org",
    )
    assert "email" in notify.channels(st)  # From defaults to the SMTP user
    notify.send_email(st, "t", "b", "high")
    notify.send_email(st, "t", "b", "critical")
    first, second = FakeSMTP.sent
    assert first[0] == ("ssl", "smtp.example.org", 465) and "starttls" not in first
    assert ("to", "me@example.org", "bot@example.org") in first
    assert ("to", "me@example.org, oncall@example.org", "bot@example.org") in second
    FakeSMTP.sent = []
    st = settings_with(
        monkeypatch,
        DATA_DIR=str(tmp_path),
        SMTP_HOST="smtp.example.org",
        SMTP_PORT="587",
        SMTP_FROM="vc@example.org",
        SMTP_TO="me@example.org",
    )
    notify.send_email(st, "t", "b", "high")
    assert (
        FakeSMTP.sent[0][0] == ("plain", "smtp.example.org", 587)
        and "starttls" in FakeSMTP.sent[0]
    )


@pytest.fixture()
def matrix_server():
    import http.server
    import threading

    state: dict = {"logins": 0, "sent": [], "expire_next": False}

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def _json(self, code, obj):
            raw = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(n) or b"{}")

        def do_POST(self):
            b = self._body()
            if self.path.endswith("/login") and b.get("password") == "pw":
                state["logins"] += 1
                return self._json(200, {"access_token": f"tok{state['logins']}"})
            self._json(403, {"errcode": "M_FORBIDDEN"})

        def do_GET(self):
            if "/directory/room/%23alerts%3Aexample.org" in self.path:
                return self._json(200, {"room_id": "!abc:example.org"})
            self._json(404, {})

        def do_PUT(self):
            b = self._body()
            if state["expire_next"]:
                state["expire_next"] = False
                return self._json(401, {"errcode": "M_UNKNOWN_TOKEN"})
            state["sent"].append(
                (
                    self.path.split("/send/")[0].rsplit("/", 1)[1],
                    self.headers["Authorization"],
                    b["body"],
                )
            )
            self._json(200, {"event_id": "$e"})

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}", state
    srv.shutdown()


def test_matrix_login_alias_send_and_relogin(matrix_server, monkeypatch, tmp_path):
    url, state = matrix_server
    notify._matrix_cache.clear()
    st = settings_with(
        monkeypatch,
        DATA_DIR=str(tmp_path),
        MATRIX_URL=url,
        MATRIX_USER="vc",
        MATRIX_PASSWORD="pw",
        MATRIX_ROOM="#alerts:example.org",
    )
    assert "matrix" in notify.channels(st)
    assert notify.deliver(st, "SSH brute force", "host vm1", "high") == ["matrix"]
    notify.send_matrix(st, "again", "b", "low")
    assert state["logins"] == 1  # token reused
    assert [s[0] for s in state["sent"]] == [
        "%21abc%3Aexample.org"
    ] * 2  # alias resolved once
    assert state["sent"][0][2].startswith("[HIGH] SSH brute force")
    state["expire_next"] = True
    with pytest.raises(urllib.error.HTTPError):
        notify.send_matrix(
            st, "x", "b", "low"
        )  # 401: delivery fails, retried next cycle
    notify.send_matrix(st, "y", "b", "low")
    assert state["logins"] == 2  # ... with a fresh login


def test_matrix_token_mode_and_https_only(matrix_server, monkeypatch, tmp_path):
    url, state = matrix_server
    notify._matrix_cache.clear()
    st = settings_with(
        monkeypatch,
        DATA_DIR=str(tmp_path),
        MATRIX_URL=url,
        MATRIX_TOKEN="static",
        MATRIX_ROOM="!abc:example.org",
    )
    notify.send_matrix(st, "t", "b", "critical")
    assert state["logins"] == 0 and state["sent"][-1][1] == "Bearer static"
    st = settings_with(
        monkeypatch,
        DATA_DIR=str(tmp_path),
        MATRIX_URL="http://matrix.example.org",
        MATRIX_TOKEN="t",
        MATRIX_ROOM="!a:b",
    )
    with pytest.raises(ValueError):
        notify.send_matrix(st, "t", "b", "low")


def test_notify_test_command(matrix_server, monkeypatch, tmp_path, capsys):
    from vigicortex import cli

    url, _state = matrix_server
    notify._matrix_cache.clear()
    settings_with(
        monkeypatch,
        DATA_DIR=str(tmp_path),
        MATRIX_URL=url,
        MATRIX_TOKEN="t",
        MATRIX_ROOM="!a:b",
        WEBHOOK_URL="https://hooks.example.invalid/x",
    )
    rc = cli.main(["notify-test"])
    out = capsys.readouterr().out
    assert rc == 1 and "matrix   OK" in out and "webhook  FAILED" in out
    settings_with(monkeypatch, DATA_DIR=str(tmp_path))
    assert (
        cli.main(["notify-test"]) == 1
        and "no notification channel" in capsys.readouterr().out
    )


def test_unknown_settings_are_reported(monkeypatch, tmp_path, capsys):
    from vigicortex import cli

    settings_with(
        monkeypatch,
        DATA_DIR=str(tmp_path),
        SMTP_HOST="smtp.example.org",
        SMTP_TO="me@example.org",
        SMTP_USER="bot@example.org",
        SMTP_MAIL_USE_TLS="True",
        NTFY_UR="https://x",
        CA="/x.pem",
    )
    names = dict(config.unknown_vars())
    assert "STARTTLS by default" in names["VC_SMTP_MAIL_USE_TLS"]
    assert names["VC_NTFY_UR"] == "did you mean VC_NTFY_URL?"
    assert "VC_CA" not in names  # used by other tools, not a typo
    os.environ["VC_ENV_FILE"] = (
        "/etc/vigicortex-hub/hub.env"  # set by the admin wrapper
    )
    try:
        assert "VC_ENV_FILE" not in dict(config.unknown_vars())
    finally:
        del os.environ["VC_ENV_FILE"]
    (tmp_path).mkdir(exist_ok=True)
    assert cli.main(["check"]) == 1
    out = capsys.readouterr().out
    assert "e-mail        : smtp.example.org:587, STARTTLS" in out
    assert (
        "VC_SMTP_MAIL_USE_TLS is ignored" in out and "did you mean VC_NTFY_URL?" in out
    )


# ------------------------------------------------------------------ hub.env read like systemd, never by a shell

TRICKY_ENV = """# comment
; other comment
VC_SMTP_PASSWORD=ab<i>c;d&e$HOME`id`
VC_SMTP_FROM="VigiCortex <alerts@example.org>"
VC_SMTP_TO='me@example.org, you@example.org'
export VC_NTFY_URL=https://ntfy.example.org/t
VC_ESCAPED="say \\"hi\\" \\$5"
not a line
VC_EMPTY=
"""


def test_envfile_parses_like_systemd(tmp_path):
    from vigicortex import envfile

    v = envfile.parse(TRICKY_ENV)
    assert (
        v["VC_SMTP_PASSWORD"] == "ab<i>c;d&e$HOME`id`"
    )  # nothing interpreted, nothing executed
    assert v["VC_SMTP_FROM"] == "VigiCortex <alerts@example.org>"
    assert v["VC_SMTP_TO"] == "me@example.org, you@example.org"
    assert v["VC_NTFY_URL"] == "https://ntfy.example.org/t"
    assert v["VC_ESCAPED"] == 'say "hi" $5' and v["VC_EMPTY"] == ""
    assert "not a line" not in " ".join(v)


def test_cli_loads_env_file_and_explains_unreadable(tmp_path, monkeypatch, capsys):
    from vigicortex import cli

    f = tmp_path / "hub.env"
    f.write_text(
        TRICKY_ENV + f"VC_DATA_DIR={tmp_path}/data\nVC_SMTP_HOST=smtp.example.org\n"
    )
    for k in list(os.environ):
        if k.startswith("VC_"):
            monkeypatch.delenv(k)
    monkeypatch.setenv("VC_ENV_FILE", str(f))
    for k in __import__("vigicortex.envfile", fromlist=["x"]).parse(f.read_text()):
        monkeypatch.setenv(
            k, "__placeholder__"
        )  # registered so monkeypatch restores them afterwards
        monkeypatch.delenv(k)
    cli.main(["check"])
    out = capsys.readouterr().out
    assert (
        "e-mail        : smtp.example.org:587, STARTTLS, to me@example.org, you@example.org"
        in out
    )
    assert os.environ["VC_SMTP_PASSWORD"] == "ab<i>c;d&e$HOME`id`"
    monkeypatch.setenv("VC_ENV_FILE", str(tmp_path / "missing.env"))
    with pytest.raises(SystemExit):
        cli.main(["check"])


def test_install_script_reads_hub_env_without_a_shell(tmp_path):
    import subprocess
    from pathlib import Path

    script = (
        Path(__file__).resolve().parent.parent / "deploy" / "install-hub.sh"
    ).read_text()
    fn = script[
        script.index("envget() {") : script.index("\n}\n", script.index("envget() {"))
        + 3
    ]
    (tmp_path / "hub.env").write_text(
        TRICKY_ENV + "VC_DATA_DIR=/data/vigicortex\nVC_INGEST_PORT='8790'\n"
    )
    marker = tmp_path / "pwned"
    (tmp_path / "hub.env").write_text(
        (tmp_path / "hub.env").read_text() + f"VC_X=$(touch {marker})\n"
    )
    out = subprocess.run(
        [
            "bash",
            "-c",
            fn + f"\nETC={tmp_path}\nenvget VC_DATA_DIR /var/lib/vigicortex; "
            "envget VC_INGEST_PORT 8780; envget VC_ADMIN_PORT 8781; envget VC_SMTP_PASSWORD x",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert out.stdout.splitlines() == [
        "/data/vigicortex",
        "8790",
        "8781",
        "ab<i>c;d&e$HOME`id`",
    ]
    assert not marker.exists()


def test_smtp_certificate_options_and_readable_errors(monkeypatch, tmp_path):
    import ssl

    st = settings_with(
        monkeypatch,
        DATA_DIR=str(tmp_path),
        SMTP_HOST="smtp.example.org",
        SMTP_TO="a@example.org",
    )
    assert (
        st.smtp_tls_verify and notify.smtp_context(st).verify_mode == ssl.CERT_REQUIRED
    )
    st = settings_with(monkeypatch, DATA_DIR=str(tmp_path), SMTP_TLS_VERIFY="0")
    ctx = notify.smtp_context(st)
    assert ctx.verify_mode == ssl.CERT_NONE and not ctx.check_hostname
    err = ssl.SSLCertVerificationError(
        1,
        "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
        "self-signed certificate in certificate chain",
    )
    err.verify_message = "self-signed certificate in certificate chain"
    msg = notify.explain_error(err)
    assert "self-signed certificate" in msg and "VC_SMTP_CA_FILE" in msg
    import smtplib

    assert "VC_SMTP_PASSWORD" in notify.explain_error(
        smtplib.SMTPAuthenticationError(535, b"bad")
    )
    assert "cannot reach" in notify.explain_error(
        ConnectionRefusedError(111, "refused")
    )


def test_notify_test_prints_the_reason(monkeypatch, tmp_path, capsys):
    import smtplib
    import ssl

    from vigicortex import cli

    class Boom(FakeSMTP):
        def starttls(self, context=None):
            e = ssl.SSLCertVerificationError(1, "certificate verify failed")
            e.verify_message = (
                "Hostname mismatch, certificate is not valid for 'smtp.example.org'"
            )
            raise e

    monkeypatch.setattr(smtplib, "SMTP", Boom)
    settings_with(
        monkeypatch,
        DATA_DIR=str(tmp_path),
        SMTP_HOST="smtp.example.org",
        SMTP_TO="a@example.org",
        SMTP_USER="b@example.org",
    )
    assert cli.main(["notify-test"]) == 1
    out = capsys.readouterr().out
    assert "email    FAILED: server certificate not trusted (Hostname mismatch" in out


def test_cli_tokens_list_and_revoke(monkeypatch, tmp_path, capsys):
    from vigicortex import cli

    settings_with(monkeypatch, DATA_DIR=str(tmp_path))
    assert cli.main(["token", "--label", "deploy", "--scope", "admin"]) == 0
    tok = capsys.readouterr().out.strip()
    assert cli.main(["tokens"]) == 0
    out = capsys.readouterr().out
    assert "deploy" in out and "admin" in out and tok not in out
    assert cli.main(["token-revoke", "deploy"]) == 0
    assert cli.main(["tokens"]) == 0 and "REVOKED" in capsys.readouterr().out
    assert cli.main(["token-revoke", "deploy"]) == 1


def test_log_finding_closed_by_hand_reopens_only_on_new_events(s):
    hid = add_host(s)
    t0 = time.time() - 600
    fail = ev(
        "sshd",
        "Failed password for <u> from <ip> port <n> ssh2",
        n=25,
        ips={"1.2.3.4": 25},
    )
    evaluate(s, hid, [fail], now=t0)
    with dbm.session(s.db_path) as c:
        fid = c.execute(
            "SELECT id FROM findings WHERE key='log:ssh-auth-fail'"
        ).fetchone()[0]
        fnd.set_status(c, fid, "resolve", now=t0 + 60)
        logs.evaluate(c, hid, t0 + 120)  # next report, no new event: stays closed
        assert (
            c.execute("SELECT status FROM findings WHERE id=?", (fid,)).fetchone()[0]
            == "resolved"
        )
    evaluate(s, hid, [fail], now=t0 + 180)  # new failures: reopened
    with dbm.reader(s.db_path) as c:
        assert (
            c.execute("SELECT status FROM findings WHERE id=?", (fid,)).fetchone()[0]
            == "open"
        )


def test_plain_http_portal_only_behind_an_allow_list(monkeypatch, tmp_path):
    from vigicortex import server

    base = {
        "DATA_DIR": str(tmp_path),
        "TLS_CERT": "/x/hub.pem",
        "TLS_KEY": "/x/hub.key",
        "ADMIN_BIND": "0.0.0.0",
    }
    s = settings_with(monkeypatch, **base)
    server.check_transport(s)  # TLS: fine
    assert server.admin_tls(s)
    s = settings_with(monkeypatch, **base, ADMIN_TLS="0")
    with pytest.raises(SystemExit, match="VC_ADMIN_ALLOW_CIDRS"):
        server.check_transport(s)
    s = settings_with(monkeypatch, **base, ADMIN_TLS="0", ADMIN_ALLOW_CIDRS="0.0.0.0/0")
    with pytest.raises(SystemExit, match="VC_ADMIN_ALLOW_CIDRS"):
        server.check_transport(s)
    s = settings_with(
        monkeypatch,
        **base,
        ADMIN_TLS="0",
        ADMIN_ALLOW_CIDRS="127.0.0.1/32,192.0.2.5/32",
    )
    server.check_transport(s)
    assert not server.admin_tls(s)
    assert (
        server._config(None, "0.0.0.0", 8781, s, server.admin_tls(s)).ssl_certfile
        is None
    )
    assert (
        server._config(None, "0.0.0.0", 8780, s).ssl_certfile == "/x/hub.pem"
    )  # ingest keeps TLS


def test_low_port_needs_the_capability(monkeypatch, tmp_path):
    from vigicortex import server

    s = settings_with(monkeypatch, DATA_DIR=str(tmp_path), ADMIN_PORT="80")
    monkeypatch.setattr(server.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(server, "_can_bind_low_ports", lambda: False)
    with pytest.raises(SystemExit, match="vigicortex-update --force"):
        server.check_transport(s)
    monkeypatch.setattr(server, "_can_bind_low_ports", lambda: True)
    server.check_transport(s)


def test_check_warns_when_the_portal_is_open_to_the_clients_network(
    monkeypatch, tmp_path
):
    from vigicortex import server

    base = {
        "DATA_DIR": str(tmp_path),
        "ADMIN_BIND": "0.0.0.0",
        "INGEST_ALLOW_CIDRS": "192.0.2.0/24",
    }
    s = settings_with(
        monkeypatch,
        **base,
        ADMIN_ALLOW_CIDRS="127.0.0.1/32,192.0.2.8/29,198.51.100.0/24",
    )
    assert server.portal_exposure(s) and "192.0.2.8/29" in server.portal_exposure(s)[0]
    s = settings_with(
        monkeypatch,
        **base,
        ADMIN_ALLOW_CIDRS="127.0.0.1/32,192.0.2.9/32,198.51.100.0/24",
    )
    assert (
        server.portal_exposure(s) == []
    )  # the proxy alone, inside the clients' network: fine


def test_kernel_cve_finding_says_reboot_when_the_fixed_kernel_is_installed(s):
    from vigicortex import analysis

    hid = add_host(s)
    with dbm.session(s.db_path) as c:
        c.execute(
            "INSERT INTO packages(host_id, name, version) VALUES(?,?,?),(?,?,?)",
            (
                hid,
                "linux-image-6.12.115+deb13.1-amd64",
                "6.12.115-1",
                hid,
                "linux-image-6.12.118+deb13-amd64",
                "6.12.118-1",
            ),
        )
        for i in range(3):
            c.execute(
                "INSERT INTO cve_matches(host_id, cve, package, installed, fixed, severity, classification) "
                "VALUES(?,?,?,?,?,?,?)",
                (
                    hid,
                    f"CVE-2026-{i:04d}",
                    "linux-image-6.12.115+deb13.1-amd64",
                    "6.12.115-1",
                    "6.12.118-1",
                    "low",
                    "update-available",
                ),
            )
        host = c.execute("SELECT * FROM hosts WHERE id=?", (hid,)).fetchone()
        analysis.sync_cve_findings(c, host, "ok", time.time())
        t, d = c.execute(
            "SELECT title, detail FROM findings WHERE key LIKE 'cve:linux-image%'"
        ).fetchone()
    assert (
        "fixed by rebooting" in t
        and "6.12.118-1 is installed" in t
        and json.loads(d)["action"] == "reboot"
    )


def test_old_events_sent_again_do_not_raise_alerts(s):
    """Seen on a real host: the same old kernel OOM lines arriving with every report became
    'Out-of-memory kills: 4 in the last hour' although no OOM had happened for hours."""
    hid = add_host(s)
    now = time.time()
    old = LogEvent(
        src="kernel",
        tpl="Out of memory: Killed process <n> (java)",
        n=1,
        sev="err",
        first=now - 6 * 3600,
        last=now - 6 * 3600,
    )
    for k in range(4):
        f = evaluate(s, hid, [old], now=now - 3000 + k * 900)
    assert not [x for x in f if x["key"] == "log:oom-kill"]
    new = LogEvent(
        src="kernel",
        tpl="Out of memory: Killed process <n> (java)",
        n=1,
        sev="err",
        first=now - 60,
        last=now - 60,
    )
    f = evaluate(s, hid, [new], now=now)
    assert [x for x in f if x["key"] == "log:oom-kill"]


def test_directory_logins_are_not_failures(s):
    """Seen on the real fleet (SSSD): every successful login or sudo writes
    'pam_unix(...:auth): authentication failure' just before pam_sss succeeds. 13 normal
    deployment logins became a critical 'SSH login succeeded after 13 failures'."""
    hid = add_host(s)
    ip = {"192.0.2.24": 15}
    f = evaluate(
        s,
        hid,
        [
            ev(
                "sshd-session",
                "pam_unix(sshd:auth): authentication failure; logname= uid=<n> euid=<n> tty=ssh ruser= "
                "rhost=<ip> user=<u>",
                n=15,
                sev="warn",
                ips=ip,
            ),
            ev(
                "sshd-session",
                "pam_sss(sshd:auth): authentication success; logname= uid=<n> euid=<n> tty=ssh ruser= "
                "rhost=<ip> user=<u>",
                n=15,
                ips=ip,
            ),
            ev(
                "sshd-session",
                "Accepted password for <u> from <ip> port <n> ssh2",
                n=15,
                ips=ip,
                sample="Accepted password for alice from 192.0.2.24 port 54144 ssh2",
            ),
            ev(
                "sudo",
                "pam_unix(sudo:auth): authentication failure; logname=<u> uid=<n> euid=<n> tty=<p> ruser=<u> "
                "rhost= user=<u>",
                n=8,
                sev="warn",
            ),
            ev(
                "sudo",
                "pam_sss(sudo:auth): authentication success; logname=<u> uid=<n>",
                n=8,
            ),
        ],
    )
    assert not [x for x in f if x["kind"] == "log"], f
    # a real failure with a directory account is still caught
    f = evaluate(
        s,
        hid,
        [
            ev(
                "sshd-session",
                "Failed password for <u> from <ip> port <n> ssh2",
                n=25,
                ips={"203.0.113.7": 25},
            )
        ],
    )
    assert [x for x in f if x["key"] == "log:ssh-auth-fail"]


def test_log_rules_can_be_switched_off(s):
    hid = add_host(s)
    evs = [
        ev("kernel", "Out of memory: Killed process <n> (java)", n=1, sev="err"),
        ev(
            "sshd",
            "Failed password for <u> from <ip> port <n> ssh2",
            n=25,
            ips={"1.2.3.4": 25},
        ),
    ]
    with dbm.session(s.db_path) as c:
        logs.store_events(c, hid, evs, time.time())
        logs.evaluate(c, hid, time.time(), disabled=("oom-kill",))
        open_keys = {
            r[0] for r in c.execute("SELECT key FROM findings WHERE status='open'")
        }
    assert "log:ssh-auth-fail" in open_keys and "log:oom-kill" not in open_keys
    assert set(logs.RULE_IDS) >= {"oom-kill", "ssh-compromise", "novel-errors", "spike"}


def test_end_of_life_release_is_flagged(s, monkeypatch):
    from vigicortex import analysis

    hid = add_host(s)
    with dbm.session(s.db_path) as c:
        c.execute(
            "UPDATE hosts SET os_codename='bullseye', os_pretty='Debian GNU/Linux 11 (bullseye)' WHERE id=?",
            (hid,),
        )
        host = c.execute("SELECT * FROM hosts WHERE id=?", (hid,)).fetchone()
        after = time.mktime(time.strptime("2026-12-04", "%Y-%m-%d"))
        analysis.sync_cve_findings(c, host, "ok", after)
        sev, title = c.execute(
            "SELECT severity, title FROM findings WHERE key='coverage:eol'"
        ).fetchone()
        assert sev == "medium" and "no more security updates since 2026-08-31" in title
        # paid extended support declared: no longer flagged
        analysis.sync_cve_findings(c, host, "ok", after, {"bullseye": "2029-06-30"})
        assert (
            c.execute(
                "SELECT status FROM findings WHERE key='coverage:eol'"
            ).fetchone()[0]
            == "resolved"
        )
        before = time.mktime(time.strptime("2026-05-01", "%Y-%m-%d"))
        analysis.sync_cve_findings(c, host, "ok", before)
        assert (
            "end on 2026-08-31"
            in c.execute(
                "SELECT title FROM findings WHERE key='coverage:eol'"
            ).fetchone()[0]
        )


def test_eol_dates_setting(monkeypatch, tmp_path):
    s = settings_with(
        monkeypatch,
        DATA_DIR=str(tmp_path),
        EOL_DATES="bullseye=2029-06-30, bad=x, jammy=2032-05-31",
    )
    assert s.eol_dates == {"bullseye": "2029-06-30", "jammy": "2032-05-31"}


def _version_report(versions, docker="ok"):
    from vigicortex.models import Collection, Container, Report

    return Report(
        containers=[Container(name=n, version=v) for n, v in versions],
        collection=Collection(docker=docker),
    )


def test_container_version_unknown_finding(s):
    from vigicortex import analysis

    hid, hid2 = add_host(s), add_host(s, "vm2")
    now = time.time()
    with dbm.session(s.db_path) as c:
        # containers exist, some without a known version -> one coverage finding (low),
        # detail carries the names and the count
        analysis.container_version_findings(
            c, hid, _version_report([("web", "1.31.2"), ("db", ""), ("cache", "")]), now
        )
        r = c.execute(
            "SELECT kind, severity, status, title, detail FROM findings "
            "WHERE key='coverage:container-version-unknown'"
        ).fetchone()
        assert (
            r["kind"] == "coverage" and r["severity"] == "low" and r["status"] == "open"
        )
        assert "2 image(s)" in r["title"]
        assert json.loads(r["detail"]) == {"containers": ["db", "cache"], "count": 2}
        # every container versioned -> resolved
        analysis.container_version_findings(
            c, hid, _version_report([("web", "1.31.2"), ("db", "2")]), now + 1
        )
        assert (
            c.execute(
                "SELECT status FROM findings WHERE key='coverage:container-version-unknown'"
            ).fetchone()[0]
            == "resolved"
        )
        # no container at all -> nothing raised
        analysis.container_version_findings(c, hid, _version_report([]), now + 2)
        assert (
            c.execute(
                "SELECT COUNT(*) FROM findings WHERE host_id=? AND key='coverage:container-version-unknown' "
                "AND status='open'",
                (hid,),
            ).fetchone()[0]
            == 0
        )
        # docker not ok -> no data, no finding (collection:docker already covers it)
        analysis.container_version_findings(
            c, hid2, _version_report([("db", "")], docker="error"), now
        )
        assert (
            c.execute(
                "SELECT 1 FROM findings WHERE host_id=? AND key='coverage:container-version-unknown'",
                (hid2,),
            ).fetchone()
            is None
        )
        # the other coverage findings are left alone by this mechanism
        fnd.upsert(c, hid, "coverage", "coverage:eol", "low", "eol", {}, now)
        analysis.container_version_findings(
            c, hid, _version_report([("db", "")]), now + 3
        )
        assert (
            c.execute(
                "SELECT status FROM findings WHERE key='coverage:eol'"
            ).fetchone()[0]
            == "open"
        )


def test_sync_cve_findings_keeps_container_version_finding(s):
    """C2: the scheduler calls sync_cve_findings with no keep set (feed rematch). The finding
    must survive: its lifecycle belongs entirely to container_version_findings."""
    from vigicortex import analysis

    hid = add_host(s)
    now = time.time()
    with dbm.session(s.db_path) as c:
        analysis.container_version_findings(c, hid, _version_report([("web", "")]), now)
        host = c.execute("SELECT * FROM hosts WHERE id=?", (hid,)).fetchone()
        analysis.sync_cve_findings(
            c, host, "ok", now + 1
        )  # scheduler signature, no keep_coverage
        assert (
            c.execute(
                "SELECT status FROM findings WHERE key='coverage:container-version-unknown'"
                " AND host_id=?",
                (hid,),
            ).fetchone()[0]
            == "open"
        )
