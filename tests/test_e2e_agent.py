"""Real agent code talking to the real ingest listener over HTTP."""

import argparse
import time

from vigicortex import db as dbm
from vigicortex.security import hash_secret, new_enroll_code, normalize_code

PKGS = [
    {
        "name": "openssl",
        "version": "3.0.11-1~deb12u1",
        "source": "openssl",
        "srcversion": "",
        "arch": "amd64",
    },
    {
        "name": "bash",
        "version": "5.2.15-2+b2",
        "source": "bash",
        "srcversion": "5.2.15-2",
        "arch": "amd64",
    },
]


def make_code(settings, label="vm1"):
    code, now = new_enroll_code(), time.time()
    with dbm.session(settings.db_path) as c:
        c.execute(
            "INSERT INTO enroll_codes(code_hash, label, created_at, expires_at) VALUES(?,?,?,?)",
            (hash_secret(normalize_code(code)), label, now, now + 600),
        )
    return code


def setup_agent(agent, monkeypatch, url, code, name="vm1"):
    monkeypatch.setattr(agent, "hostname", lambda: name)
    monkeypatch.setattr(agent, "collect_packages", lambda: list(PKGS))
    ans = agent.Hub(url).post(
        "/api/v1/enroll",
        {
            "code": code,
            "hostname": name,
            "machine": agent.machine_hash(),
            "client_version": agent.VERSION,
        },
    )
    assert ans["token"].startswith("vct_")
    with open(agent.TOKEN_PATH, "w") as f:
        f.write(ans["token"] + "\n")
    with open(agent.CONF_PATH, "w") as f:
        f.write(
            f"[hub]\nurl={url}\n[collect]\njournal=off\ndocker=off\nsyslog_files=off\n"
        )
    return ans["token"]


def brute_force_logs(*a, **k):
    ev = [
        {
            "src": "sshd",
            "tpl": "Failed password for <u> from <ip> port <n> ssh2",
            "sev": "info",
            "n": 400,
            "ips": {"203.0.113.7": 400},
            "sample": "Failed password for root from 203.0.113.7 port 1 ssh2",
            "first": time.time() - 600,
            "last": time.time(),
        },
        {
            "src": "kernel",
            "tpl": "Out of memory: Killed process <n> (java)",
            "sev": "err",
            "n": 1,
            "ips": {},
            "sample": "Out of memory",
            "first": time.time(),
            "last": time.time(),
        },
    ]
    return (
        ev,
        [
            {
                "name": "web",
                "image": "nginx",
                "state": "running",
                "status": "Up",
                "restarts": 0,
                "health": "healthy",
            }
        ],
        {"journal": {}, "files": {}, "docker": {"x": 1.0}},
    )


def run_args(**kw):
    return argparse.Namespace(**{"dry_run": False, "full": False, **kw})


def test_enroll_report_and_findings(agent, live_ingest, monkeypatch):
    url, settings = live_ingest
    setup_agent(agent, monkeypatch, url, make_code(settings))
    monkeypatch.setattr(agent, "collect_logs", brute_force_logs)
    assert agent.cmd_run(run_args()) == 0
    with dbm.reader(settings.db_path) as c:
        h = c.execute("SELECT * FROM hosts WHERE name='vm1'").fetchone()
        assert h["last_seen"] and h["client_version"] == agent.VERSION
        assert (
            c.execute(
                "SELECT COUNT(*) FROM packages WHERE host_id=?", (h["id"],)
            ).fetchone()[0]
            == 2
        )
        assert (
            c.execute(
                "SELECT COUNT(*) FROM log_events WHERE host_id=?", (h["id"],)
            ).fetchone()[0]
            == 2
        )
        keys = {
            r["key"]
            for r in c.execute("SELECT key FROM findings WHERE host_id=?", (h["id"],))
        }
    assert any(k.startswith("log:ssh-auth-fail") for k in keys), keys
    assert any(k.startswith("log:oom-kill") for k in keys), keys
    st = agent.load_state()
    assert st["last_ok"] and st["docker"] == {"x": 1.0}
    assert st["inv_hash"] == agent.inventory_hash(PKGS)


def test_second_run_skips_inventory_and_replaying_is_safe(
    agent, live_ingest, monkeypatch
):
    url, settings = live_ingest
    setup_agent(agent, monkeypatch, url, make_code(settings))
    monkeypatch.setattr(
        agent,
        "collect_logs",
        lambda *a, **k: ([], [], {"journal": {}, "files": {}, "docker": {}}),
    )
    sent = []
    orig = agent.Hub.post

    def spy(self, path, body, token="", timeout=30):
        sent.append((path, "packages" in body))
        return orig(self, path, body, token, timeout)

    monkeypatch.setattr(agent.Hub, "post", spy)
    assert agent.cmd_run(run_args()) == 0
    assert agent.cmd_run(run_args()) == 0
    assert sent == [("/api/v1/report", True), ("/api/v1/report", False)]


def test_hub_wants_inventory_resend(agent, live_ingest, monkeypatch):
    """If the hub lost the inventory it asks for it and the agent answers in the same run."""
    url, settings = live_ingest
    setup_agent(agent, monkeypatch, url, make_code(settings))
    monkeypatch.setattr(
        agent,
        "collect_logs",
        lambda *a, **k: ([], [], {"journal": {}, "files": {}, "docker": {}}),
    )
    assert agent.cmd_run(run_args()) == 0
    with dbm.session(settings.db_path) as c:
        c.execute("DELETE FROM packages")
    sent = []
    orig = agent.Hub.post
    monkeypatch.setattr(
        agent.Hub,
        "post",
        lambda self, p, b, t="", to=30: (
            sent.append("packages" in b) or orig(self, p, b, t, to)
        ),
    )
    assert agent.cmd_run(run_args()) == 0
    assert sent == [False, True]


def test_other_machine_is_rejected_and_flagged(agent, live_ingest, monkeypatch):
    url, settings = live_ingest
    setup_agent(agent, monkeypatch, url, make_code(settings))
    monkeypatch.setattr(
        agent, "machine_hash", lambda *a, **kw: "ab" * 32
    )  # token copied to another VM
    monkeypatch.setattr(
        agent,
        "collect_logs",
        lambda *a, **k: ([], [], {"journal": {}, "files": {}, "docker": {}}),
    )
    assert agent.cmd_run(run_args()) == 1
    assert "403" in agent.load_state()["last_error"]
    with dbm.reader(settings.db_path) as c:
        row = c.execute(
            "SELECT severity FROM findings WHERE key='security:token-reuse'"
        ).fetchone()
    assert row and row["severity"] == "critical"


def test_failed_report_keeps_cursors(agent, live_ingest, monkeypatch):
    url, settings = live_ingest
    setup_agent(agent, monkeypatch, url, make_code(settings))
    monkeypatch.setattr(agent, "collect_logs", brute_force_logs)
    with open(agent.TOKEN_PATH, "w") as f:
        f.write("vct_" + "x" * 40 + "\n")  # wrong token
    assert agent.cmd_run(run_args()) == 1
    st = agent.load_state()
    assert "last_ok" not in st and "docker" not in st  # nothing committed
    assert "401" in st["last_error"]


def test_dry_run_sends_nothing(agent, live_ingest, monkeypatch, capsys):
    url, settings = live_ingest
    setup_agent(agent, monkeypatch, url, make_code(settings))
    monkeypatch.setattr(agent, "collect_logs", brute_force_logs)
    assert agent.cmd_run(run_args(dry_run=True)) == 0
    out = capsys.readouterr().out
    assert '"hostname": "vm1"' in out and "<2 packages>" in out
    with dbm.reader(settings.db_path) as c:
        assert (
            c.execute("SELECT last_seen FROM hosts WHERE name='vm1'").fetchone()[
                "last_seen"
            ]
            is None
        )


def test_enroll_code_single_use_and_bound(agent, live_ingest, monkeypatch):
    url, settings = live_ingest
    code = make_code(settings, label="vm1")
    hub = agent.Hub(url)
    body = {"code": code, "hostname": "other", "machine": "", "client_version": "2"}
    try:
        hub.post("/api/v1/enroll", body)
        raise AssertionError("must be refused: code is bound to vm1")
    except agent.HubError as e:
        assert e.status == 403
    body["hostname"] = "vm1"
    assert hub.post("/api/v1/enroll", body)["token"]
    try:
        hub.post("/api/v1/enroll", body)
        raise AssertionError("single use")
    except agent.HubError as e:
        assert e.status in (403, 409)


def test_report_always_valid_against_hub_schema(agent, monkeypatch, tmp_path):
    """The real collectors on this machine must produce a report the strict schema accepts."""
    from vigicortex.models import Report

    cp = agent.load_config(str(tmp_path / "none.conf"))
    cp["collect"]["docker"] = "off"
    cp["collect"]["journal"] = "off"
    cp["collect"]["syslog_files"] = "off"
    rep, _frag = agent.build_report(cp, {})
    Report.model_validate(rep)
