"""Core modules: security primitives, log rules, hygiene, notifications, transport policy."""
import ipaddress
import json
import os
import sqlite3
import stat
import time
from types import SimpleNamespace

import pytest

from vigicortex import config, db as dbm, findings as fnd, hygiene, logs, notify, scheduler, security
from vigicortex.models import LogEvent, Report, Pkg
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
        return c.execute("INSERT INTO hosts(name, token_hash, created_at) VALUES(?,?,?)",
                         (name, security.hash_secret(name), time.time())).lastrowid


def ev(src, tpl, n=1, sev="info", ips=None, sample=""):
    return LogEvent(src=src, tpl=tpl, n=n, sev=sev, ips=ips or {}, sample=sample or tpl)


# ------------------------------------------------------------------ security primitives

def test_password_hash_and_verify():
    h = security.hash_password("a long enough password")
    assert h != "a long enough password" and security.verify_password("a long enough password", h)
    assert not security.verify_password("wrong", h) and not security.verify_password("x", "garbage")


def test_tokens_codes_are_hashed_and_unique():
    a, b = security.new_token("vct"), security.new_token("vct")
    assert a != b and a.startswith("vct_") and len(a) >= 40
    c = security.new_enroll_code()
    assert security.normalize_code(c.lower().replace("-", " ")) == security.normalize_code(c)
    assert security.hash_secret(a) != a and len(security.hash_secret(a)) == 64


def test_ip_allowlist_fails_closed():
    assert security.ip_allowed("10.1.2.3", ())                       # no list configured: open
    assert security.ip_allowed("10.1.2.3", ("10.0.0.0/8",))
    assert not security.ip_allowed("192.168.1.1", ("10.0.0.0/8",))
    assert not security.ip_allowed("not-an-ip", ("10.0.0.0/8",))
    assert not security.ip_allowed("10.1.2.3", ("garbage",))         # broken config never opens the door


def test_lockout_and_ratelimit():
    lock = security.Lockout(max_fail=3, window=60, block=60)
    for _ in range(3):
        lock.fail("k")
    assert lock.remaining("k") > 0 and lock.remaining("other") == 0
    lock.ok("k")                                           # a success does not lift an active block...
    assert lock.remaining("k") > 0
    assert lock.remaining("k", now=time.time() + 120) == 0   # ...it expires on its own
    rl = security.RateLimiter(limit=2, window=60)
    assert rl.allow("a") and rl.allow("a") and not rl.allow("a") and rl.allow("b")


def test_clean_text_strips_control_and_bidi():
    t = security.clean_text("ok\x00\x1b[31m red ‮⁦ end﻿", 100)
    assert "\x1b" not in t and "‮" not in t and "⁦" not in t and "\x00" not in t and "end" in t
    assert len(security.clean_text("x" * 1000, 50)) <= 50
    assert "\n" in security.clean_text("a\nb", 20, multiline=True) and "\n" not in security.clean_text("a\nb", 20)


def test_models_reject_hostile_fields():
    with pytest.raises(Exception):
        Pkg(name="evil;rm -rf", version="1")
    with pytest.raises(Exception):
        Report(hostname="a b")
    e = LogEvent(src="s", tpl="t", ips={"999.1.1.1": 3, "1.2.3.4": 2, "::1": 1, "x": 1})
    assert e.ips == {"1.2.3.4": 2, "::1": 1}
    assert len(LogEvent(src="s", tpl="t", ips={f"10.0.0.{i}": 1 for i in range(20)}).ips) == 5


# ------------------------------------------------------------------ log rules

def evaluate(st, hid, events, now=None):
    now = now or time.time()
    with dbm.session(st.db_path) as c:
        logs.store_events(c, hid, events, now)
        logs.evaluate(c, hid, now)
        return [dict(r) for r in c.execute("SELECT kind, key, severity, title FROM findings WHERE host_id=?", (hid,))]


def test_ssh_bruteforce_thresholds(s):
    hid = add_host(s)
    f = evaluate(s, hid, [ev("sshd", "Failed password for <u> from <ip> port <n> ssh2", n=25, ips={"1.2.3.4": 25})])
    assert [(x["key"].split(":")[1], x["severity"]) for x in f if x["kind"] == "log"] == [("ssh-auth-fail", "low")]
    f = evaluate(s, hid, [ev("sshd", "Failed password for <u> from <ip> port <n> ssh2", n=400, ips={"1.2.3.4": 400})])
    assert any(x["severity"] == "high" for x in f)


def test_ssh_success_after_bruteforce_is_critical(s):
    hid = add_host(s)
    f = evaluate(s, hid, [
        ev("sshd", "Failed password for <u> from <ip> port <n> ssh2", n=80, ips={"203.0.113.7": 80}),
        ev("sshd", "Accepted password for <u> from <ip> port <n> ssh2", n=1, ips={"203.0.113.7": 1})])
    crit = [x for x in f if x["severity"] == "critical"]
    assert crit and crit[0]["key"] == "log:ssh-compromise:203.0.113.7"


def test_no_false_compromise_for_other_ip(s):
    hid = add_host(s)
    f = evaluate(s, hid, [
        ev("sshd", "Failed password for <u> from <ip> port <n> ssh2", n=80, ips={"203.0.113.7": 80}),
        ev("sshd", "Accepted publickey for <u> from <ip> port <n> ssh2", n=1, ips={"198.51.100.1": 1})])
    assert not [x for x in f if x["severity"] == "critical"]


def test_kernel_and_service_rules(s):
    hid = add_host(s)
    f = evaluate(s, hid, [
        ev("kernel", "Out of memory: Killed process <n> (java)", n=1, sev="err"),
        ev("kernel", "EXT4-fs error (device sda1): ext4_find_entry", n=1, sev="err"),
        ev("systemd", "app.service: Failed with result 'exit-code'.", n=1, sev="warn"),
        ev("sudo", "pam_unix(sudo:auth): authentication failure; logname=<u> uid=<n>", n=4, sev="warn")])
    keys = {x["key"].split(":")[1] for x in f if x["kind"] == "log"}
    assert {"oom-kill", "fs-error", "service-failed", "sudo-fail"} <= keys
    assert max(x["severity"] for x in f if "fs-error" in x["key"]) == "high"


def test_rule_ignores_wrong_source(s):
    hid = add_host(s)
    f = evaluate(s, hid, [ev("myapp", "Failed password for <u> from <ip>", n=500, ips={"1.2.3.4": 500})])
    assert not [x for x in f if "ssh-auth-fail" in x["key"]]       # a container cannot fake sshd findings


def test_row_cap_per_host(s, monkeypatch):
    monkeypatch.setattr(logs, "MAX_ROWS_PER_HOST", 50)
    hid = add_host(s)
    for i in range(10):
        with dbm.session(s.db_path) as c:
            logs.store_events(c, hid, [ev("app", f"ERROR e{j}", sev="err") for j in range(20)], time.time() + i)
    with dbm.reader(s.db_path) as c:
        assert c.execute("SELECT COUNT(*) FROM log_events WHERE host_id=?", (hid,)).fetchone()[0] <= 50


# ------------------------------------------------------------------ findings lifecycle

def test_finding_dedup_escalation_and_mute(s):
    hid = add_host(s)
    with dbm.session(s.db_path) as c:
        fid, e = fnd.upsert(c, hid, "host", "host:x", "low", "t", {}, 1000)
        assert e == "new"
        assert fnd.upsert(c, hid, "host", "host:x", "low", "t", {}, 1100) == (fid, "updated")      # dedup
        assert fnd.upsert(c, hid, "host", "host:x", "high", "t", {}, 1200) == (fid, "escalated")
        assert fnd.set_status(c, fid, "ack", "seen")
        assert fnd.upsert(c, hid, "host", "host:x", "high", "t", {}, 1300)[1] == "updated"          # acked stays acked
        assert fnd.upsert(c, hid, "host", "host:x", "critical", "t", {}, 1400)[1] == "escalated"    # but escalation reopens
        assert fnd.set_status(c, fid, "mute", "noise", until=2000)
        assert fnd.upsert(c, hid, "host", "host:x", "critical", "t", {}, 1500)[1] == "suppressed"
        assert fnd.upsert(c, hid, "host", "host:x", "critical", "t", {}, 2500)[1] == "reopened"     # mute expired
        fnd.resolve_absent(c, hid, "host", set(), 3000)
        assert c.execute("SELECT status FROM findings WHERE id=?", (fid,)).fetchone()["status"] == "resolved"
        assert fnd.upsert(c, hid, "host", "host:x", "low", "t", {}, 3100)[1] == "reopened"


# ------------------------------------------------------------------ hygiene

def test_purge_retention_and_ports_expiry(s):
    hid = add_host(s)
    now = time.time()
    with dbm.session(s.db_path) as c:
        logs.store_events(c, hid, [ev("a", "old ERROR", sev="err")], now - 30 * DAY)
        logs.store_events(c, hid, [ev("a", "new ERROR", sev="err")], now - 1 * DAY)
        fid, _ = fnd.upsert(c, hid, "ports", "ports:new", "low", "new listener", {}, now - 10 * DAY)
        old, _ = fnd.upsert(c, hid, "host", "host:old", "low", "t", {}, now - 200 * DAY)
        c.execute("UPDATE findings SET status='resolved', resolved_at=? WHERE id=?", (now - 120 * DAY, old))
        c.execute("INSERT INTO audit(ts, actor, action, detail) VALUES(?,?,?,?)", (now - 400 * DAY, "x", "old", ""))
        out = hygiene.purge(c, s, now)
    assert out["log_events"] == 1 and out["findings"] == 1 and out["audit"] == 1
    with dbm.reader(s.db_path) as c:
        assert c.execute("SELECT status FROM findings WHERE id=?", (fid,)).fetchone()["status"] == "resolved"
        assert c.execute("SELECT COUNT(*) FROM log_events").fetchone()[0] == 1


def test_backup_is_consistent_private_and_rotated(s, monkeypatch):
    add_host(s)
    base = time.time()
    paths = [hygiene.backup(s, base + i * DAY) for i in range(10)]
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
        keys = {r["key"] for r in c.execute("SELECT key FROM findings WHERE kind='hub'")}
    assert {"hub:no-notify", "hub:no-operator"} <= keys
    with dbm.session(s.db_path) as c:
        hygiene.self_checks(c, s, integrity_ok=False)
        assert c.execute("SELECT severity FROM findings WHERE key='hub:db-integrity'").fetchone()["severity"] == "critical"


def test_daily_job_runs_end_to_end(s):
    add_host(s)
    out = scheduler.run_daily(s, send=False)
    assert out["maintenance"]["integrity_ok"] and out["backup"].endswith(".db")
    with dbm.reader(s.db_path) as c:
        d = c.execute("SELECT kind, title, body FROM digests ORDER BY id DESC").fetchone()
    assert d["kind"] == "deterministic" and d["body"]


def test_cycle_flags_silent_hosts(s):
    hid = add_host(s)
    with dbm.session(s.db_path) as c:
        c.execute("UPDATE hosts SET last_seen=? WHERE id=?", (time.time() - 3 * 3600, hid))
    scheduler.run_cycle(s)
    with dbm.reader(s.db_path) as c:
        assert c.execute("SELECT 1 FROM findings WHERE host_id=? AND status='open' AND key='host:silent'",
                         (hid,)).fetchone()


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
    assert notify.dispatch_pending(st) == 0                     # channel failed: nothing marked as notified
    assert notify.dispatch_pending(st) == 1                     # retried next cycle, only >= high
    assert notify.dispatch_pending(st) == 0                     # not repeated
    assert [c["severity"] for c in calls] == ["critical", "critical"]


def test_webhook_is_signed(s, monkeypatch):
    monkeypatch.setenv("VC_WEBHOOK_URL", "https://hooks.example.org/x")
    monkeypatch.setenv("VC_WEBHOOK_SECRET", "topsecret")
    st = config.load()
    seen = {}
    monkeypatch.setattr(notify, "_post", lambda url, data, headers, timeout=15: seen.update(h=headers, d=data))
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
    check_transport(settings_with(monkeypatch, **base))                                    # loopback default: fine
    with pytest.raises(SystemExit):
        check_transport(settings_with(monkeypatch, INGEST_BIND="0.0.0.0", **base))
    with pytest.raises(SystemExit):
        check_transport(settings_with(monkeypatch, ADMIN_BIND="10.0.0.5", **base))
    check_transport(settings_with(monkeypatch, INGEST_BIND="0.0.0.0", TLS_CERT="/c", TLS_KEY="/k", **base))
    with pytest.raises(SystemExit):
        check_transport(settings_with(monkeypatch, TLS_CERT="/c", **base))                 # cert without key
    check_transport(settings_with(monkeypatch, INGEST_BIND="0.0.0.0", ALLOW_INSECURE_HTTP="1", **base))


def test_config_validation(monkeypatch, tmp_path):
    with pytest.raises(SystemExit):
        settings_with(monkeypatch, DATA_DIR=str(tmp_path), INGEST_PORT="abc")
    with pytest.raises(SystemExit):
        settings_with(monkeypatch, DATA_DIR=str(tmp_path), NOTIFY_MIN_SEVERITY="urgent")
    st = settings_with(monkeypatch, DATA_DIR=str(tmp_path))
    assert st.ingest_port != st.admin_port and st.ingest_bind == "127.0.0.1" and st.admin_bind == "127.0.0.1"


def test_web_error_flood_rules(s):
    hid = add_host(s)
    f = evaluate(s, hid, [ev("nginx", "HTTP GET status=404", n=400, sev="warn"),
                          ev("docker:shop", "HTTP POST status=503", n=250, sev="err"),
                          ev("nginx", "HTTP GET status=200", n=9999)])
    got = {x["key"]: x["severity"] for x in f if x["kind"] == "log"}
    assert got.get("log:web-4xx") == "low" and got.get("log:web-5xx") == "medium"


def test_novel_error_after_baseline(s):
    hid = add_host(s)
    now = time.time()
    with dbm.session(s.db_path) as c:
        logs.store_events(c, hid, [ev("app", "ERROR old known", sev="err")], now - 3 * DAY)
        logs.store_events(c, hid, [ev("app", "ERROR old known", sev="err")], now - 600)
        logs.store_events(c, hid, [ev("app", "ERROR brand new thing", sev="err")], now - 600)
        logs.evaluate(c, hid, now)
        row = c.execute("SELECT detail FROM findings WHERE key='log:novel-errors'").fetchone()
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
            logs.store_events(c, hid, [ev("app", "ERROR db timeout", n=10, sev="err")], now - 3600 - k * 900)
        logs.store_events(c, hid, [ev("app", "ERROR db timeout", n=200, sev="err")], now - 60)
        logs.evaluate(c, hid, now)
        assert c.execute("SELECT 1 FROM findings WHERE key LIKE 'log:spike:%' AND status='open'").fetchone()


def test_feeds_due_follows_refresh_interval(monkeypatch, tmp_path):
    st = settings_with(monkeypatch, DATA_DIR=str(tmp_path), FEED_REFRESH_HOURS="2",
                       DEBIAN_SUITES="bookworm", UBUNTU_CODENAMES="")
    st.data_dir.mkdir(exist_ok=True)
    dbm.init(st.db_path)
    assert scheduler.feeds_due(st)                                   # never fetched
    with dbm.session(st.db_path) as c:
        c.execute("INSERT INTO feed_meta(name, fetched_at, ok, detail) VALUES('debian', ?, 1, '')", (time.time(),))
    assert not scheduler.feeds_due(st)
    assert scheduler.feeds_due(st, now=time.time() + 3 * 3600)


def test_failing_feed_backs_off(monkeypatch, tmp_path):
    st = settings_with(monkeypatch, DATA_DIR=str(tmp_path), DEBIAN_SUITES="bookworm", UBUNTU_CODENAMES="")
    st.data_dir.mkdir(exist_ok=True)
    dbm.init(st.db_path)
    with dbm.session(st.db_path) as c:
        c.execute("INSERT INTO feed_meta(name, fetched_at, ok, detail) VALUES('debian', ?, 0, 'boom')", (time.time(),))
    assert not scheduler.feeds_due(st)
    assert scheduler.feeds_due(st, now=time.time() + 1900)


def test_backup_skipped_on_low_disk_raises_finding_and_digest_still_runs(s, monkeypatch):
    import shutil as _sh
    add_host(s)
    real = _sh.disk_usage
    monkeypatch.setattr(_sh, "disk_usage", lambda p: SimpleNamespace(total=1, used=1, free=1024))
    out = scheduler.run_daily(s, send=False)
    assert out["backup"] is None and not list(s.backup_dir.glob("*.db")) and not list(s.backup_dir.glob("*.tmp"))
    with dbm.reader(s.db_path) as c:
        f = c.execute("SELECT severity, status, title FROM findings WHERE key='hub:backup'").fetchone()
        assert f["severity"] == "high" and f["status"] == "open" and "not enough" in f["title"]
        assert c.execute("SELECT COUNT(*) FROM digests").fetchone()[0] == 1
    scheduler.run_cycle(s)                                   # a 15-min cycle keeps the daily verdict
    with dbm.reader(s.db_path) as c:
        assert c.execute("SELECT status FROM findings WHERE key='hub:backup'").fetchone()["status"] == "open"
    monkeypatch.setattr(_sh, "disk_usage", real)
    scheduler.run_daily(s, send=False)                       # space back: backup made, finding resolved
    with dbm.reader(s.db_path) as c:
        assert c.execute("SELECT status FROM findings WHERE key='hub:backup'").fetchone()["status"] == "resolved"
