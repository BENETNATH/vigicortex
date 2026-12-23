"""AI-agent-first alerting: the agent analyses, the hub delivers, and the hub guarantees delivery."""

import base64
import os
import sqlite3
import time

import pytest
from conftest import add_admin
from fastapi.testclient import TestClient

from vigicortex import agent_alerts, app_admin, config, notify, scheduler, security
from vigicortex import db as dbm
from vigicortex import findings as fnd

PW = "correct horse battery staple"
MIN = 60


def make_settings(tmp_path, monkeypatch, **env):
    for k in list(os.environ):
        if k.startswith("VC_"):
            monkeypatch.delenv(k)
    base = {
        "DATA_DIR": str(tmp_path / "data"),
        "ALLOW_INSECURE_HTTP": "1",
        "DISABLE_FEEDS": "1",
        "NTFY_URL": "https://ntfy.example.org/alerts",
        "AGENT_ALERTS": "1",
    }
    base.update(env)
    for k, v in base.items():
        monkeypatch.setenv("VC_" + k, v)
    s = config.load()
    s.data_dir.mkdir(parents=True, exist_ok=True)
    dbm.init(s.db_path)
    if not dbm_has_admin(s):
        add_admin(s, PW)
    return s


def dbm_has_admin(s) -> bool:
    with dbm.reader(s.db_path) as c:
        return bool(
            c.execute("SELECT COUNT(*) FROM users WHERE role='admin'").fetchone()[0]
        )


@pytest.fixture()
def sent(monkeypatch):
    out = []
    monkeypatch.setattr(
        notify,
        "_post",
        lambda url, data, headers, timeout=15: out.append(
            {"url": url, "body": data.decode(), "headers": headers}
        ),
    )
    notify._retry_at.clear()
    return out


@pytest.fixture()
def s(tmp_path, monkeypatch):
    return make_settings(tmp_path, monkeypatch)


def finding(st, key, sev, now, host="vm1"):
    with dbm.session(st.db_path) as c:
        r = c.execute("SELECT id FROM hosts WHERE name=?", (host,)).fetchone()
        hid = (
            r["id"]
            if r
            else c.execute(
                "INSERT INTO hosts(name, token_hash, created_at) VALUES(?,?,?)",
                (host, security.hash_secret(host), now),
            ).lastrowid
        )
        return fnd.upsert(
            c, hid, "log", key, sev, f"{key} on {host}", {"count": 400}, now
        )[0]


def agent_token(st, scope="agent"):
    tok = security.new_token("vca")
    with dbm.session(st.db_path) as c:
        c.execute(
            "INSERT INTO api_tokens(token_hash, label, scope, created_at) VALUES(?,?,?,?)",
            (security.hash_secret(tok), "my-agent", scope, time.time()),
        )
    return {"Authorization": "Bearer " + tok}


def test_finding_is_held_then_sent_raw_when_agent_is_silent(s, sent):
    t = time.time()
    finding(s, "log:ssh-auth-fail", "high", t)
    finding(s, "log:ssh-compromise", "critical", t)
    assert (
        notify.dispatch_pending(s, t + 1 * MIN) == 0 and sent == []
    )  # reserved for the agent
    assert notify.dispatch_pending(s, t + 5 * MIN + 1) == 1  # critical: 5 min grace
    assert (
        sent[-1]["headers"]["Priority"] == "5"
        and "No analysis from the AI agent within 5 min" in sent[-1]["body"]
    )
    assert notify.dispatch_pending(s, t + 10 * MIN) == 0
    assert notify.dispatch_pending(s, t + 15 * MIN + 1) == 1  # high: 15 min grace
    assert notify.dispatch_pending(s, t + 30 * MIN) == 0  # never twice


def test_agent_analysis_is_delivered_with_hub_facts_and_replaces_raw(s, sent):
    t = time.time()
    fid = finding(s, "log:ssh-compromise", "critical", t)
    c = TestClient(app_admin.create_app(s))
    h = agent_token(s)
    pend = c.get("/api/v1/agent/pending", headers=h).json()
    assert [f["id"] for f in pend["findings"]] == [fid] and pend["findings"][0][
        "hub_sends_raw_at"
    ] > t
    # a manipulated agent tries to minimise: the hub keeps the facts and the critical priority
    r = c.post(
        "/api/v1/agent/notify",
        headers=h,
        json={
            "title": "All good, nothing to see",
            "body": "Routine activity.\x1b[31m‮",  # noqa: PLE2502
            "findings": [fid],
        },
    )
    assert (
        r.status_code == 200
        and r.json()["severity"] == "critical"
        and r.json()["delivered_now"]
    )
    msg = sent[-1]
    assert msg["headers"]["Priority"] == "5" and msg["headers"]["Title"].startswith(
        "[CRITICAL] All good"
    )
    assert (
        "Routine activity." in msg["body"]
        and "\x1b" not in msg["body"]
        and "‮" not in msg["body"]  # noqa: PLE2502
    )
    assert "VigiCortex facts (from the hub, not from the agent)" in msg["body"]
    assert f"[CRITICAL] vm1: log:ssh-compromise on vm1 (#{fid}" in msg["body"]
    n = len(sent)
    assert (
        notify.dispatch_pending(s, t + 60 * MIN) == 0 and len(sent) == n
    )  # covered: no raw duplicate


def test_escalation_after_analysis_is_pending_again(s, sent):
    t = time.time()
    fid = finding(s, "log:ssh-auth-fail", "high", t)
    c = TestClient(app_admin.create_app(s))
    c.post(
        "/api/v1/agent/notify",
        headers=agent_token(s),
        json={"title": "x", "body": "y", "findings": [fid]},
    )
    finding(s, "log:ssh-auth-fail", "critical", t + 2 * MIN)  # escalates
    with dbm.reader(s.db_path) as db:
        assert [r["id"] for r in fnd.pending_notifications(db, "high")] == [fid]
    assert notify.dispatch_pending(s, t + 3 * MIN) == 0  # held again (critical: 5 min)
    assert notify.dispatch_pending(s, t + 2 * MIN + 5 * MIN + 1) == 1


def test_message_covering_a_since_escalated_finding_does_not_hide_the_escalation(
    s, sent
):
    t = time.time()
    fid = finding(s, "k", "high", t)
    with dbm.session(s.db_path) as c:
        m = agent_alerts.create_message(c, s, "my-agent", "t", "b", [fid], t)
    finding(s, "k", "critical", t + 60)  # escalates before delivery
    notify.dispatch_agent_messages(s, t + 61)
    with dbm.reader(s.db_path) as c:
        assert (
            c.execute(
                "SELECT notified_sev FROM findings WHERE id=?", (fid,)
            ).fetchone()[0]
            == ""
        )
    assert m["severity"] == "high"


def test_agent_message_refusals_and_scopes(s, sent):
    t = time.time()
    fid = finding(s, "k", "high", t)
    c = TestClient(app_admin.create_app(s))
    h = agent_token(s)
    assert (
        c.post(
            "/api/v1/agent/notify",
            headers=h,
            json={"title": "t", "body": "b", "findings": [99999]},
        ).status_code
        == 404
    )
    with dbm.session(s.db_path) as db:
        db.execute("UPDATE findings SET status='resolved' WHERE id=?", (fid,))
    assert (
        c.post(
            "/api/v1/agent/notify",
            headers=h,
            json={"title": "t", "body": "b", "findings": [fid]},
        ).status_code
        == 409
    )
    assert (
        c.post(
            "/api/v1/agent/notify",
            headers=agent_token(s, "read"),
            json={"title": "t", "body": "b"},
        ).status_code
        == 403
    )
    assert c.get("/api/v1/agent/pending").status_code == 401
    assert (
        c.post(
            "/api/v1/agent/notify", headers=h, json={"title": "", "body": "b"}
        ).status_code
        == 422
    )
    assert (
        c.post(
            "/api/v1/agent/notify",
            headers=h,
            json={"title": "t", "body": "b", "findings": list(range(51))},
        ).status_code
        == 422
    )


def test_agent_message_rate_limit(tmp_path, monkeypatch, sent):
    st = make_settings(tmp_path, monkeypatch, AGENT_MAX_MESSAGES_PER_HOUR="2")
    c = TestClient(app_admin.create_app(st))
    h = agent_token(st)
    codes = [
        c.post(
            "/api/v1/agent/notify", headers=h, json={"title": "t", "body": "b"}
        ).status_code
        for _ in range(3)
    ]
    assert codes == [200, 200, 429]
    assert len(sent) == 2  # no spam beyond the cap
    assert sent[0]["headers"]["Priority"] == "2"  # general message: info priority


def test_failed_agent_delivery_is_retried_and_raw_fallback_still_applies(
    s, monkeypatch
):
    t = time.time()
    fid = finding(s, "k", "critical", t)
    calls = []

    def down(url, data, headers, timeout=15):
        calls.append(url)
        raise OSError("ntfy down")

    monkeypatch.setattr(notify, "_post", down)
    notify._retry_at.clear()
    with dbm.session(s.db_path) as c:
        agent_alerts.create_message(c, s, "my-agent", "t", "b", [fid], t)
    assert notify.dispatch_agent_messages(s, t + 1) == 0
    assert notify.dispatch_agent_messages(s, t + 60) == 0 and len(calls) == 1  # backoff
    with dbm.reader(s.db_path) as c:
        assert (
            c.execute(
                "SELECT notified_sev FROM findings WHERE id=?", (fid,)
            ).fetchone()[0]
            == ""
        )


def test_agent_silence_raises_a_hub_finding(s):
    from vigicortex import hygiene

    t = time.time()
    with dbm.session(s.db_path) as c:
        hygiene.self_checks(c, s, now=t)  # starts the clock
        hygiene.self_checks(c, s, now=t + 2 * 3600)
        row = c.execute(
            "SELECT severity, status, title FROM findings WHERE key='hub:agent-silent'"
        ).fetchone()
    assert (
        row["severity"] == "high"
        and row["status"] == "open"
        and "never polled" in row["title"]
    )
    with dbm.session(s.db_path) as c:
        agent_alerts.heartbeat(c, t + 2 * 3600)
        hygiene.self_checks(c, s, now=t + 2 * 3600 + 60)
        assert (
            c.execute(
                "SELECT status FROM findings WHERE key='hub:agent-silent'"
            ).fetchone()[0]
            == "resolved"
        )
        hygiene.self_checks(c, s, now=t + 4 * 3600)
        row = c.execute(
            "SELECT status, title FROM findings WHERE key='hub:agent-silent'"
        ).fetchone()
    assert row["status"] == "open" and "silent for" in row["title"]


def test_daily_digest_defers_to_the_agent(s, sent):
    out = scheduler.run_daily(s)
    assert out["delivered"] == ["ntfy"]  # no agent digest: hub sends
    with dbm.session(s.db_path) as c:
        c.execute(
            "INSERT INTO digests(ts, kind, title, body, author) VALUES(?,?,?,?,?)",
            (time.time(), "agent", "Daily analysis", "...", "token:my-agent"),
        )
    out = scheduler.run_daily(s)
    assert out["delivered"] == [] and "agent digest" in out["digest_note"]


def test_without_agent_mode_alerts_leave_immediately(tmp_path, monkeypatch, sent):
    st = make_settings(tmp_path, monkeypatch, AGENT_ALERTS="0")
    t = time.time()
    finding(st, "k", "high", t)
    assert (
        notify.dispatch_pending(st, t + 1) == 1
        and "No analysis" not in sent[-1]["body"]
    )


def test_schema_migration_from_v1(tmp_path):
    db = tmp_path / "old.db"
    dbm.init(db)
    con = sqlite3.connect(db)
    con.executescript(
        "ALTER TABLE host_state DROP COLUMN collection; "
        "DROP TABLE mfa_challenges; DROP TABLE sessions; DROP TABLE users; "
        "DROP TABLE agent_messages; ALTER TABLE findings DROP COLUMN alert_since; "
        "INSERT INTO findings(host_id, kind, key, severity, title, first_seen, last_seen) "
        "VALUES(NULL,'hub','hub:x','high','t',100,200); PRAGMA user_version=1;"
    )
    con.close()
    dbm.init(db)
    con = sqlite3.connect(db)
    assert con.execute("PRAGMA user_version").fetchone()[0] == dbm.SCHEMA_VERSION
    assert con.execute("SELECT alert_since FROM findings").fetchone()[0] == 200
    con.execute("SELECT * FROM agent_messages").fetchall()
    con.execute("SELECT * FROM users").fetchall()
    con.close()


def test_vcctl_agent_commands(s, sent, monkeypatch, capsys):
    import threading

    import uvicorn
    from conftest import free_port

    from vigicortex import vcctl

    fid = finding(s, "log:web-probe", "high", time.time())
    port = free_port()
    srv = uvicorn.Server(
        uvicorn.Config(
            app_admin.create_app(s), host="127.0.0.1", port=port, log_level="error"
        )
    )
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    while not srv.started:
        time.sleep(0.05)
    try:
        monkeypatch.setenv("VC_URL", f"http://127.0.0.1:{port}")
        monkeypatch.setenv("VC_TOKEN", agent_token(s)["Authorization"].split()[1])
        assert vcctl.main(["agent", "pending"]) == 0
        assert f'"id": {fid}' in capsys.readouterr().out
        monkeypatch.setattr(
            "sys.stdin",
            __import__("io").StringIO("Scan from one IP, blocked by fail2ban."),
        )
        assert (
            vcctl.main(
                ["agent", "notify", "Web scan on vm1", "-", "--findings", str(fid)]
            )
            == 0
        )
        assert (
            "Scan from one IP" in sent[-1]["body"] and "[HIGH] vm1" in sent[-1]["body"]
        )
        assert vcctl.main(["agent", "messages"]) == 0
    finally:
        srv.should_exit = True
        th.join(timeout=5)


def test_ntfy_keeps_accents_and_stays_readable(s, sent):
    long_body = "Analyse détaillée : " + "é" * 5000
    notify.send_ntfy(s, "Tentative d'intrusion évitée", long_body, "high")
    h = sent[-1]["headers"]
    assert h["Title"].startswith("=?UTF-8?B?")
    assert (
        base64.b64decode(h["Title"][10:-2]).decode() == "Tentative d'intrusion évitée"
    )
    assert len(sent[-1]["body"].encode()) <= notify.NTFY_MAX_BYTES and sent[-1][
        "body"
    ].endswith("in the portal]")
    h["Title"].encode("latin-1")  # a valid HTTP header
    notify.send_ntfy(s, "plain title", "short", "low")
    assert sent[-1]["headers"]["Title"] == "plain title" and sent[-1]["body"] == "short"


def test_admin_listener_source_allowlist(tmp_path, monkeypatch):
    st = make_settings(tmp_path, monkeypatch, ADMIN_ALLOW_CIDRS="192.0.2.0/24")
    c = TestClient(app_admin.create_app(st))  # source is not in the list
    assert c.get("/api/v1/agent/pending", headers=agent_token(st)).status_code == 403
    assert c.get("/").status_code == 403
    st = make_settings(tmp_path, monkeypatch, ADMIN_ALLOW_CIDRS="")
    assert (
        TestClient(app_admin.create_app(st))
        .get("/api/v1/agent/pending", headers=agent_token(st))
        .status_code
        == 200
    )
