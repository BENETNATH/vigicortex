"""Host-health features announced in the README that had no direct test: silent hosts, new
listening ports, unstable containers. Each goes through the real ingest endpoint."""

import os
import time

from starlette.testclient import TestClient

from vigicortex import analysis, app_ingest, config, security
from vigicortex import db as dbm


def hub(monkeypatch, tmp_path):
    for k in list(os.environ):
        if k.startswith("VC_"):
            monkeypatch.delenv(k)
    monkeypatch.setenv("VC_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("VC_DISABLE_FEEDS", "1")
    s = config.load()
    dbm.init(s.db_path)
    return s


def enroll(s, name, machine):
    code = security.new_enroll_code()
    with dbm.session(s.db_path) as c:
        c.execute(
            "INSERT INTO enroll_codes(code_hash, label, created_at, expires_at) VALUES(?,?,?,?)",
            (
                security.hash_secret(security.normalize_code(code)),
                name,
                time.time(),
                time.time() + 600,
            ),
        )
    ing = TestClient(app_ingest.create_app(s))
    tok = ing.post(
        "/api/v1/enroll", json={"code": code, "hostname": name, "machine": machine}
    ).json()["token"]

    def report(**extra):
        body = {
            "hostname": name,
            "machine": machine,
            "os": {"id": "debian", "version": "12", "codename": "bookworm"},
            **extra,
        }
        r = ing.post(
            "/api/v1/report", json=body, headers={"Authorization": "Bearer " + tok}
        )
        assert r.status_code == 200, r.text

    return report


def open_findings(s, host):
    with dbm.reader(s.db_path) as c:
        return {
            r["key"]: r["severity"]
            for r in c.execute(
                "SELECT f.key, f.severity FROM findings f JOIN hosts h ON h.id=f.host_id "
                "WHERE h.name=? AND f.status='open'",
                (host,),
            )
        }


def test_new_listening_port_after_the_baseline(monkeypatch, tmp_path):
    s = hub(monkeypatch, tmp_path)
    report = enroll(s, "web1", "1" * 64)
    sshd = {"proto": "tcp", "addr": "0.0.0.0", "port": 22, "proc": "sshd"}
    report(ports=[sshd])  # first report: the baseline
    assert not any(k.startswith("ports:") for k in open_findings(s, "web1"))
    report(
        ports=[
            sshd,
            {"proto": "tcp", "addr": "0.0.0.0", "port": 4444, "proc": "nc"},
            {"proto": "tcp", "addr": "127.0.0.1", "port": 5432, "proc": "postgres"},
        ]
    )
    f = open_findings(s, "web1")
    assert "ports:new:tcp:4444" in f  # reachable from outside: reported
    assert "ports:new:tcp:5432" not in f  # loopback only: ignored
    report(ports=[sshd])  # closed again: resolves
    assert "ports:new:tcp:4444" not in open_findings(s, "web1")


def test_unstable_and_unhealthy_containers(monkeypatch, tmp_path):
    s = hub(monkeypatch, tmp_path)
    report = enroll(s, "docker1", "2" * 64)
    report(
        containers=[
            {"name": "api", "image": "api:1", "state": "restarting", "restarts": 12},
            {
                "name": "db",
                "image": "postgres:16",
                "state": "running",
                "health": "unhealthy",
            },
            {
                "name": "web",
                "image": "nginx:1",
                "state": "running",
                "health": "healthy",
            },
        ]
    )
    keys = " ".join(open_findings(s, "docker1"))
    assert (
        "container:api" in keys
        and "container:db" in keys
        and "container:web" not in keys
    )
    report(
        containers=[
            {"name": "api", "image": "api:1", "state": "running", "health": "healthy"},
            {
                "name": "db",
                "image": "postgres:16",
                "state": "running",
                "health": "healthy",
            },
        ]
    )
    assert not any("container:" in k for k in open_findings(s, "docker1"))


def test_silent_host_is_reported_then_resolved(monkeypatch, tmp_path):
    s = hub(monkeypatch, tmp_path)
    report = enroll(s, "quiet", "3" * 64)
    report()
    now = time.time()
    with dbm.session(s.db_path) as c:
        analysis.stale_hosts(c, 45, now + 30 * 60)  # 30 min: still fine
    assert "host:silent" not in open_findings(s, "quiet")
    with dbm.session(s.db_path) as c:
        analysis.stale_hosts(c, 45, now + 60 * 60)  # 1 h without a report
    assert open_findings(s, "quiet").get("host:silent") == "medium"
    with dbm.session(s.db_path) as c:
        analysis.stale_hosts(c, 45, now + 25 * 3600)  # more than a day: high
    assert open_findings(s, "quiet").get("host:silent") == "high"
    report()  # it reports again
    with dbm.session(s.db_path) as c:
        analysis.stale_hosts(c, 45, time.time())
    assert "host:silent" not in open_findings(s, "quiet")


def test_enrollment_code_matches_short_names_on_both_sides(monkeypatch, tmp_path):
    # the agent sends `hostname -s`, but a client that sends a full name must not be refused
    # with "code for web1.example.org, machine named web1.example.org"
    s = hub(monkeypatch, tmp_path)
    ing = TestClient(app_ingest.create_app(s))
    for i, (label, sent, ok) in enumerate(
        (
            ("web1.example.org", "web1", True),
            ("web2", "web2.example.org", True),
            ("web3.example.org", "web3.example.org", True),
            ("web4", "db4", False),
        )
    ):
        code = security.new_enroll_code()
        with dbm.session(s.db_path) as c:
            c.execute(
                "INSERT INTO enroll_codes(code_hash, label, created_at, expires_at) VALUES(?,?,?,?)",
                (
                    security.hash_secret(security.normalize_code(code)),
                    label,
                    time.time(),
                    time.time() + 600,
                ),
            )
        r = ing.post(
            "/api/v1/enroll",
            json={"code": code, "hostname": sent, "machine": f"{i + 5}" * 64},
        )
        assert (r.status_code == 200) is ok, (label, sent, r.text)


def test_fleet_table_shortens_the_os_name():
    from vigicortex.app_admin import _short_os

    assert _short_os("Debian GNU/Linux 12 (bookworm)") == "Debian 12 (bookworm)"
    assert _short_os("Ubuntu 24.04.1 LTS") == "Ubuntu 24.04.1 LTS"
    assert _short_os("") == ""
