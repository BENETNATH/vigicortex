"""Regression tests: portal access behind a reverse proxy, memory bound on password checks,
listener supervision, single delivery of agent messages, vc-deploy password cleanup, lockout
memory, heartbeat, and the admin-account self-check."""

import logging
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from vigicortex import config
from vigicortex import db as dbm

ROOT = Path(__file__).resolve().parent.parent
PROXY, WS, OTHER = "10.1.0.5", "10.2.0.42", "10.3.0.7"


def settings_with(monkeypatch, **env):
    for k in list(os.environ):
        if k.startswith("VC_"):
            monkeypatch.delenv(k)
    monkeypatch.setenv("VC_DISABLE_FEEDS", "1")
    for k, v in env.items():
        monkeypatch.setenv("VC_" + k, v)
    s = config.load()
    dbm.init(s.db_path)
    return s


def admin_client(s, peer):
    from vigicortex import app_admin

    return TestClient(app_admin.create_app(s), client=(peer, 50000))


# ------------------------------------------------------------- 1. portal behind a reverse proxy --
PLAIN = {
    "ADMIN_TLS": "0",
    "ADMIN_BIND": "0.0.0.0",
    "PUBLIC_URL": "https://vc.example.org",
}


def test_plain_http_behind_proxy_filters_the_real_user_and_refuses_direct_access(
    monkeypatch, tmp_path
):
    from vigicortex import server

    s = settings_with(
        monkeypatch,
        DATA_DIR=str(tmp_path),
        TRUSTED_PROXIES=PROXY,
        ADMIN_ALLOW_CIDRS="127.0.0.1/32,10.2.0.0/16",
        **PLAIN,
    )
    server.check_transport(s)
    via = admin_client(s, PROXY)
    assert (
        via.get("/login", headers={"x-forwarded-for": WS}).status_code == 200
    )  # allowed user
    assert (
        via.get("/login", headers={"x-forwarded-for": OTHER}).status_code == 403
    )  # other user
    # the user's network can NOT bypass the proxy and talk plain HTTP to the hub
    r = admin_client(s, WS).get("/login")
    assert r.status_code == 403 and "reverse proxy" in r.json()["error"]
    assert admin_client(s, "127.0.0.1").get("/login").status_code == 200  # local tools


def test_documented_proxy_only_allow_list_works_with_trusted_proxies(
    monkeypatch, tmp_path
):
    # the configuration older docs gave (allow list = the proxy + loopback, proxy trusted) used to
    # refuse EVERY request coming through the proxy
    from vigicortex import server

    s = settings_with(
        monkeypatch,
        DATA_DIR=str(tmp_path),
        TRUSTED_PROXIES=PROXY,
        ADMIN_ALLOW_CIDRS=f"127.0.0.1/32,{PROXY}/32",
        **PLAIN,
    )
    server.check_transport(s)
    assert (
        admin_client(s, PROXY)
        .get("/login", headers={"x-forwarded-for": WS})
        .status_code
        == 200
    )
    assert admin_client(s, WS).get("/login").status_code == 403
    assert any("lists the proxy" in m for m in server.portal_exposure(s))


def test_plain_http_without_declared_proxy_keeps_the_allow_list_as_peer_filter(
    monkeypatch, tmp_path
):
    from vigicortex import server

    s = settings_with(
        monkeypatch,
        DATA_DIR=str(tmp_path),
        ADMIN_ALLOW_CIDRS=f"127.0.0.1/32,{PROXY}/32",
        **PLAIN,
    )
    server.check_transport(s)
    assert admin_client(s, PROXY).get("/login").status_code == 200
    assert admin_client(s, WS).get("/login").status_code == 403
    wide = settings_with(
        monkeypatch,
        DATA_DIR=str(tmp_path),
        ADMIN_ALLOW_CIDRS="127.0.0.1/32,10.2.0.0/16",
        **PLAIN,
    )
    assert any("plain HTTP" in m for m in server.portal_exposure(wide))


def test_plain_http_needs_a_proxy_or_a_narrow_allow_list(monkeypatch, tmp_path):
    from vigicortex import server

    with pytest.raises(SystemExit, match="VC_TRUSTED_PROXIES"):
        server.check_transport(
            settings_with(monkeypatch, DATA_DIR=str(tmp_path), **PLAIN)
        )
    server.check_transport(
        settings_with(
            monkeypatch, DATA_DIR=str(tmp_path), TRUSTED_PROXIES=PROXY, **PLAIN
        )
    )


def test_tls_portal_behind_proxy_filters_on_the_forwarded_address(
    monkeypatch, tmp_path
):
    s = settings_with(
        monkeypatch,
        DATA_DIR=str(tmp_path),
        TRUSTED_PROXIES=PROXY,
        ALLOW_INSECURE_HTTP="1",
        ADMIN_BIND="0.0.0.0",
        ADMIN_ALLOW_CIDRS="127.0.0.1/32,10.2.0.0/16",
    )
    assert (
        admin_client(s, PROXY)
        .get("/login", headers={"x-forwarded-for": WS})
        .status_code
        == 200
    )
    assert (
        admin_client(s, PROXY)
        .get("/login", headers={"x-forwarded-for": OTHER})
        .status_code
        == 403
    )
    assert (
        admin_client(s, WS).get("/login").status_code == 200
    )  # TLS: direct access stays possible


def test_proxy_without_forwarded_for_is_reported(monkeypatch, tmp_path, caplog):
    from vigicortex import web_common

    web_common._warned_no_xff.clear()
    s = settings_with(
        monkeypatch,
        DATA_DIR=str(tmp_path),
        TRUSTED_PROXIES=PROXY,
        ADMIN_ALLOW_CIDRS=f"127.0.0.1/32,{PROXY}/32",
        **PLAIN,
    )
    with caplog.at_level(logging.WARNING, logger="vigicortex.admin"):
        admin_client(s, PROXY).get("/login")
    assert "X-Forwarded-For" in caplog.text


def test_exposure_check_covers_empty_lists(monkeypatch, tmp_path):
    from vigicortex import server

    base = {
        "DATA_DIR": str(tmp_path),
        "ADMIN_BIND": "0.0.0.0",
        "TLS_CERT": "/c",
        "TLS_KEY": "/k",
    }
    assert any(
        "VC_ADMIN_ALLOW_CIDRS is empty" in m
        for m in server.portal_exposure(settings_with(monkeypatch, **base))
    )
    s = settings_with(monkeypatch, **base, ADMIN_ALLOW_CIDRS="127.0.0.1/32,10.0.0.0/8")
    assert any("VC_INGEST_ALLOW_CIDRS is empty" in m for m in server.portal_exposure(s))
    s = settings_with(
        monkeypatch,
        **base,
        ADMIN_ALLOW_CIDRS="127.0.0.1/32,10.9.0.0/16",
        INGEST_ALLOW_CIDRS="10.8.0.0/16",
    )
    assert server.portal_exposure(s) == []


# ------------------------------------------------- 2. memory of password checks stays bounded --
_MEM_PROBE = r"""
import sys, threading, resource
sys.path.insert(0, sys.argv[1])
from vigicortex import server
from vigicortex.security import hash_password, verify_password
if sys.argv[2] == "fixed":
    assert server.return_large_blocks_to_the_system()
h = hash_password("x" * 12)
base = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
threads = [threading.Thread(target=verify_password, args=("wrong", h)) for _ in range(24)]
[t.start() for t in threads]; [t.join() for t in threads]
print((resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - base) // 1024)
"""


@pytest.mark.skipif(
    not sys.platform.startswith("linux") or os.confstr("CS_GNU_LIBC_VERSION") is None,
    reason="glibc allocator behaviour",
)
def test_password_checks_from_many_threads_do_not_pile_up_memory():
    # each scrypt holds 32 MB; at most two run at once, and freed buffers go back to the system
    # (before: +500 MB for 40 sign-in attempts through the portal, above the unit's MemoryMax=512M)
    out = subprocess.run(
        [sys.executable, "-I", "-c", _MEM_PROBE, str(ROOT), "fixed"],
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    ).stdout
    assert int(out.strip()) < 150


def test_at_most_two_scrypt_at_once(monkeypatch):
    from vigicortex import security

    running, peak, lock = [0], [0], threading.Lock()
    real = security.hashlib.scrypt

    def slow(*a, **k):
        with lock:
            running[0] += 1
            peak[0] = max(peak[0], running[0])
        time.sleep(0.05)
        with lock:
            running[0] -= 1
        return real(*a, **k)

    h = security.hash_password("y" * 12)
    monkeypatch.setattr(security.hashlib, "scrypt", slow)
    ts = [
        threading.Thread(target=security.verify_password, args=("z", h))
        for _ in range(10)
    ]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert peak[0] <= 2


# ------------------------------------------------- 3. a dead ingest listener stops the process --
def test_hub_exits_when_the_ingest_port_cannot_be_bound(tmp_path):
    import socket

    busy = socket.socket()
    busy.bind(("127.0.0.1", 0))
    busy.listen()
    port = busy.getsockname()[1]
    env = {k: v for k, v in os.environ.items() if not k.startswith("VC_")}
    from conftest import free_port

    # a real free port for the portal: 0 would read as "below 1024" and fail for another reason
    # when the tests do not run as root (CI)
    env.update(
        VC_DATA_DIR=str(tmp_path),
        VC_DISABLE_FEEDS="1",
        VC_INGEST_PORT=str(port),
        VC_ADMIN_PORT=str(free_port()),
        PYTHONPATH=str(ROOT),
    )
    try:
        p = subprocess.run(
            [sys.executable, "-c", "from vigicortex import cli; cli.main(['serve'])"],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    finally:
        busy.close()
    assert p.returncode != 0  # systemd (Restart=on-failure) sees the failure
    assert "ingest listener" in p.stderr


# ------------------------------------------------ 4. one agent message is delivered once --------
def test_concurrent_dispatchers_deliver_an_agent_message_once(monkeypatch, tmp_path):
    from vigicortex import notify

    s = settings_with(
        monkeypatch, DATA_DIR=str(tmp_path), NTFY_URL="https://ntfy.example.org/t"
    )
    with dbm.session(s.db_path) as c:
        c.execute(
            "INSERT INTO agent_messages(ts, author, title, body, severity) VALUES(?,?,?,?,?)",
            (time.time(), "token:my-agent", "t", "analysis", "high"),
        )
    sent = []

    def slow_deliver(settings, title, body, severity, payload=None, errors=None):
        time.sleep(0.5)  # an SMTP / ntfy round trip
        sent.append(title)
        return ["ntfy"]

    monkeypatch.setattr(notify, "deliver", slow_deliver)
    ts = [
        threading.Thread(target=notify.dispatch_agent_messages, args=(s,))
        for _ in range(3)
    ]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(sent) == 1
    assert notify.dispatch_agent_messages(s) == 0  # delivered: nothing left
    assert len(sent) == 1


# -------------------------------------- 5. vc-deploy never leaves the password behind ------------
_DEPLOY_PROBE = r"""
import importlib.machinery, importlib.util, getpass, os, signal, sys
getpass.getpass = lambda *a, **k: "S3cret-password"
loader = importlib.machinery.SourceFileLoader("vcdeploy", sys.argv[1])
spec = importlib.util.spec_from_loader("vcdeploy", loader)
m = importlib.util.module_from_spec(spec); loader.exec_module(m)
c = m.Credentials(True)
print(c.dir, flush=True)
os.kill(os.getpid(), getattr(signal, sys.argv[2]))
"""


@pytest.mark.parametrize("sig", ["SIGHUP", "SIGTERM"])
def test_vc_deploy_removes_the_password_when_killed(sig):
    p = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            _DEPLOY_PROBE,
            str(ROOT / "client" / "vc-deploy"),
            sig,
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    d = p.stdout.strip()
    assert d and not os.path.exists(d)
    assert p.returncode == -getattr(signal, sig)  # still dies of that signal


# ------------------------------------------------ 9. spraying addresses never resets a lockout --
def test_spraying_many_addresses_does_not_unlock_the_target():
    from vigicortex.security import Lockout, RateLimiter

    lk = Lockout(max_fail=5, window=600, block=900)
    t = 1000.0
    for i in range(4):
        lk.fail("victim-ip", t + i)
    for i in range(10050):  # attacker fills the table
        lk.fail(f"spray-{i}", t + 10)
    lk.fail("victim-ip", t + 20)  # 5th failure still counts
    assert lk.remaining("victim-ip", t + 21) > 0
    rl = RateLimiter(limit=3, window=3600)
    for _ in range(3):
        assert rl.allow("busy", t)
    for i in range(20050):
        rl.allow(f"k{i}", t + 1)
    assert not rl.allow("busy", t + 2)


# ------------------------------------------------- 8. dead man's switch for the hub itself -------
def test_heartbeat_is_called_after_each_successful_cycle(monkeypatch, tmp_path):
    from vigicortex import notify, scheduler

    s = settings_with(
        monkeypatch,
        DATA_DIR=str(tmp_path),
        HEARTBEAT_URL="https://hc.example.org/ping/abc",
    )
    calls = []

    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n):
            return b"OK"

    monkeypatch.setattr(
        notify.urllib.request,
        "urlopen",
        lambda req, timeout: calls.append(req.full_url) or Resp(),
    )
    assert scheduler.run_cycle(s)["heartbeat"] is True
    assert calls == ["https://hc.example.org/ping/abc"]
    s2 = settings_with(
        monkeypatch, DATA_DIR=str(tmp_path), HEARTBEAT_URL="http://hc.example.org/ping"
    )
    assert notify.heartbeat(s2) is False and len(calls) == 1  # https only
    assert "heartbeat" not in scheduler.run_cycle(
        settings_with(monkeypatch, DATA_DIR=str(tmp_path))
    )


# ---------------------- a hub installed normally (admin account in the database) is not "locked" --
def test_no_operator_finding_follows_the_admin_accounts(monkeypatch, tmp_path):
    from vigicortex import accounts, hygiene

    s = settings_with(monkeypatch, DATA_DIR=str(tmp_path))

    def flagged():
        with dbm.session(s.db_path) as c:
            hygiene.self_checks(c, s, now=time.time())
            return c.execute(
                "SELECT 1 FROM findings WHERE key='hub:no-operator' AND status='open'"
            ).fetchone()

    assert flagged()  # nobody can sign in yet
    with dbm.session(s.db_path) as c:  # what install-hub.sh / set-password does
        accounts.create_user(c, "admin", "correct-horse-12", "admin")
    assert not flagged()  # used to stay open (and alert) on every new hub
    with dbm.session(s.db_path) as c:
        c.execute("UPDATE users SET disabled=1")
    assert flagged()


def test_proxy_network_inside_the_clients_network_is_not_reported_as_exposure(
    monkeypatch, tmp_path
):
    # HAProxy machines in the same /23 as the monitored VMs, users on other networks
    from vigicortex import server

    s = settings_with(
        monkeypatch,
        DATA_DIR=str(tmp_path),
        TRUSTED_PROXIES="10.20.0.216/29",
        INGEST_ALLOW_CIDRS="10.20.0.0/23,127.0.0.1/32",
        ADMIN_ALLOW_CIDRS="127.0.0.1/32,10.20.0.216/29,198.51.100.0/24,203.0.113.0/24",
        **PLAIN,
    )
    server.check_transport(s)
    msgs = server.portal_exposure(s)
    assert not any("overlaps" in m for m in msgs), msgs
    assert any("lists the proxies 10.20.0.216/29" in m for m in msgs)
    proxy, user, vm = "10.20.0.218", "198.51.100.15", "10.20.0.40"
    via = admin_client(s, proxy)
    assert via.get("/login", headers={"x-forwarded-for": user}).status_code == 200
    assert (
        via.get("/login", headers={"x-forwarded-for": vm}).status_code == 403
    )  # a VM, through HAProxy
    assert via.get("/login").status_code == 200  # proxy without XFF
    assert admin_client(s, vm).get("/login").status_code == 403  # a VM, directly
    assert (
        admin_client(s, user).get("/login").status_code == 403
    )  # plain HTTP, directly
    # the same networks really overlapping the clients are still reported
    s2 = settings_with(
        monkeypatch,
        DATA_DIR=str(tmp_path),
        TRUSTED_PROXIES="10.20.0.216/29",
        INGEST_ALLOW_CIDRS="10.20.0.0/23",
        ADMIN_ALLOW_CIDRS="127.0.0.1/32,10.20.0.0/24",
        **PLAIN,
    )
    assert any("overlaps" in m for m in server.portal_exposure(s2))
