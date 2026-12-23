"""Internal-network TLS: private CA made by deploy/make-tls.sh, served by the hub, pinned by clients."""

import os
import subprocess
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
MAKE = ROOT / "deploy" / "make-tls.sh"
pytestmark = pytest.mark.skipif(
    not __import__("shutil").which("openssl"), reason="openssl needed"
)


def make(d, *args):
    return subprocess.run(
        ["bash", str(MAKE), "--dir", str(d), *args],
        check=False,
        capture_output=True,
        text=True,
        env=dict(os.environ, VC_TLS_TEST="1"),
    )


@pytest.fixture()
def tls(tmp_path):
    d = tmp_path / "tls"
    r = make(d, "--ip", "192.0.2.10")
    assert r.returncode == 0, r.stderr
    return d


def test_files_and_permissions(tls):
    modes = {p.name: oct(p.stat().st_mode & 0o777) for p in tls.iterdir()}
    assert modes == {
        "ca.key": "0o600",
        "ca.pem": "0o644",
        "hub.key": "0o640",
        "hub.pem": "0o644",
    }
    out = subprocess.run(
        ["openssl", "x509", "-in", str(tls / "hub.pem"), "-noout", "-text"],
        check=False,
        capture_output=True,
        text=True,
    ).stdout
    assert "192.0.2.10" in out and "127.0.0.1" in out and "CA:FALSE" in out


def test_refuses_to_replace_ca_and_renew_keeps_it(tls):
    ca_before = (tls / "ca.pem").read_text()
    assert make(tls, "--ip", "192.0.2.10").returncode == 1  # would break every client
    hub_before = (tls / "hub.pem").read_text()
    r = make(tls, "--ip", "192.0.2.10", "--ip", "192.0.2.20", "--renew")
    assert r.returncode == 0 and (tls / "ca.pem").read_text() == ca_before
    assert (tls / "hub.pem").read_text() != hub_before and "192.0.2.20" in r.stdout


@pytest.mark.parametrize(
    "bad",
    [
        ["--ip", "not-an-ip"],
        ["--name", "bad name!"],
        [],
        ["--ip", "192.0.2.1", "--days", "0"],
    ],
)
def test_input_validation(tmp_path, bad):
    assert make(tmp_path / "x", *bad).returncode == 2


@pytest.fixture()
def tls_hub(tls, settings, monkeypatch):
    """The real ingest app served over TLS with the generated certificate."""
    import uvicorn
    from conftest import free_port

    from vigicortex import app_ingest

    port = free_port()
    srv = uvicorn.Server(
        uvicorn.Config(
            app_ingest.create_app(settings),
            host="127.0.0.1",
            port=port,
            ssl_certfile=str(tls / "hub.pem"),
            ssl_keyfile=str(tls / "hub.key"),
            log_level="error",
        )
    )
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    yield f"https://127.0.0.1:{port}", tls
    srv.should_exit = True
    t.join(timeout=5)


def test_agent_pins_the_private_ca(agent, tls_hub, tmp_path):
    url, tls = tls_hub
    assert agent.Hub(url, str(tls / "ca.pem")).get("/healthz")["ok"] is True
    with pytest.raises(agent.HubError):
        agent.Hub(url).get("/healthz")  # system CAs do not know it
    other = tmp_path / "other"
    make(other, "--ip", "192.0.2.10")
    with pytest.raises(agent.HubError):
        agent.Hub(url, str(other / "ca.pem")).get("/healthz")  # another CA is refused


def test_preflight_over_tls_and_hint_without_ca(agent, tls_hub):
    url, tls = tls_hub
    import argparse

    a = argparse.Namespace(
        hub=url,
        ca_file=str(tls / "ca.pem"),
        docker=False,
        docker_endpoint=None,
        log=None,
    )
    res = agent.preflight(a, need_root=False)
    assert ("ok", next(m for _, m in res if m.startswith("hub reachable"))) in res
    a.ca_file = ""
    res = agent.preflight(a, need_root=False)
    assert any(lv == "fail" and "--ca-file" in m for lv, m in res)


def test_renewed_cert_still_trusted_by_clients(agent, tls_hub):
    url, tls = tls_hub
    assert (
        make(tls, "--ip", "192.0.2.10", "--renew").returncode == 0
    )  # same CA, new leaf on disk
    assert agent.Hub(url, str(tls / "ca.pem")).get("/healthz")["ok"] is True


def test_hub_flags_expiring_certificate(settings, tmp_path, monkeypatch):
    from vigicortex import config, hygiene
    from vigicortex import db as dbm

    d = tmp_path / "short"
    assert make(d, "--ip", "192.0.2.10", "--days", "3").returncode == 0
    monkeypatch.setenv("VC_TLS_CERT", str(d / "hub.pem"))
    monkeypatch.setenv("VC_TLS_KEY", str(d / "hub.key"))
    st = config.load()
    with dbm.session(st.db_path) as c:
        hygiene.self_checks(c, st)
        row = c.execute(
            "SELECT severity, title FROM findings WHERE key='hub:tls'"
        ).fetchone()
    assert (
        row["severity"] == "critical"
        and "expires in" in row["title"]
        and "--renew" in row["title"]
    )
    monkeypatch.setenv("VC_TLS_CERT", str(tmp_path / "missing.pem"))
    st = config.load()
    with dbm.session(st.db_path) as c:
        hygiene.self_checks(c, st)
        assert (
            c.execute("SELECT severity FROM findings WHERE key='hub:tls'").fetchone()[
                "severity"
            ]
            == "high"
        )
    assert (hygiene.cert_expiry(str(d / "hub.pem")) or 0.0) > time.time()


def test_portal_install_command_runs_without_curl(tls, settings, tmp_path):
    """The 'Add a host' command needs only python3: it fetches the CA (fingerprint checked), then the
    agent over TLS pinned to that CA (fingerprint checked), then installs."""
    import dataclasses
    import html
    import re
    import shutil

    import uvicorn
    from conftest import free_port
    from fastapi.testclient import TestClient

    from vigicortex import app_admin, app_ingest

    dist = tmp_path / "dist"
    dist.mkdir()
    shutil.copy(ROOT / "client" / "vc-agent", dist / "vc-agent")
    shutil.copy(tls / "ca.pem", dist / "ca.pem")
    port = free_port()
    s = dataclasses.replace(
        settings, dist_dir=dist, ingest_url=f"https://127.0.0.1:{port}"
    )
    srv = uvicorn.Server(
        uvicorn.Config(
            app_ingest.create_app(s),
            host="127.0.0.1",
            port=port,
            ssl_certfile=str(tls / "hub.pem"),
            ssl_keyfile=str(tls / "hub.key"),
            log_level="error",
        )
    )
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    try:
        import base64

        from vigicortex import accounts
        from vigicortex import db as dbm

        with dbm.session(s.db_path) as dc:
            accounts.create_user(dc, "ops", "a long enough password", "operator")
        c = TestClient(app_admin.create_app(s))
        auth = {
            "Authorization": "Basic "
            + base64.b64encode(b"ops:a long enough password").decode()
        }
        page = c.get("/enroll", headers=auth).text
        m = re.search(r'id="cmd-template">(.*?)</pre>', page, re.DOTALL)
        if m is None:
            pytest.fail("cmd-template block missing from the enroll page")
        cmd = html.unescape(m.group(1)).strip()
        assert "curl" not in cmd
        run = cmd.replace("@CODE@", "VC-AAAA-BBBB-CCCC-DDDD").replace(
            "sudo python3 vc-agent install",
            "python3 vc-agent --help >/dev/null && echo FETCHED-OK && true",
        )
        r = subprocess.run(
            ["bash", "-c", run],
            check=False,
            capture_output=True,
            text=True,
            cwd=tmp_path,
            timeout=60,
        )
        assert r.returncode == 0 and "FETCHED-OK" in r.stdout, r.stdout + r.stderr
        bad = run.replace(hashlib_of(dist / "vc-agent"), "0" * 64)
        r = subprocess.run(
            ["bash", "-c", bad],
            check=False,
            capture_output=True,
            text=True,
            cwd=tmp_path,
            timeout=60,
        )
        assert (
            "FETCHED-OK" not in r.stdout
            and "agent: wrong fingerprint, stopped" in r.stderr
        )
    finally:
        srv.should_exit = True
        t.join(timeout=5)


def hashlib_of(p):
    import hashlib

    return hashlib.sha256(p.read_bytes()).hexdigest()
