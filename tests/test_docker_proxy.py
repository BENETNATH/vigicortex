"""Lot D 2026-12-08: the read-only Docker collect proxy (client/vc-docker-proxy) and
`vc-agent install --docker-proxy`. The proxy listens on loopback only and relays GET on the
agent's exact allow-list to /var/run/docker.sock, as its own system user (the sole docker-group
member); the agent itself never touches the socket."""
import argparse
import contextlib
import http.client
import http.server
import importlib.machinery
import importlib.util
import json
import os
import shutil
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def load_proxy():
    loader = importlib.machinery.SourceFileLoader("vc_docker_proxy", str(ROOT / "client" / "vc-docker-proxy"))
    spec = importlib.util.spec_from_loader("vc_docker_proxy", loader)
    if spec is None:
        pytest.fail("spec_from_loader returned no spec for vc_docker_proxy")
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def frame(stream, text):
    b = text.encode()
    return bytes([stream, 0, 0, 0]) + struct.pack(">I", len(b)) + b


class FakeDocker(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def start_fake_docker(path, bodies, requests):
    """A minimal daemon stand-in: bodies maps an exact path to response bytes; anything else 404s."""
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def address_string(self):
            return "unix"

        def do_GET(self):
            requests.append(self.path)
            body = bodies.get(self.path.split("?")[0])
            if body is None:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = FakeDocker(path, H)
    threading.Thread(target=lambda: srv.serve_forever(0.05), daemon=True).start()
    return srv


def raw_request(url, method, path, headers=None):
    host, _, port = url.split("://", 1)[1].rpartition(":")
    c = http.client.HTTPConnection(host, int(port), timeout=10)
    try:
        c.request(method, path, headers=headers or {})
        r = c.getresponse()
        return r.status, r.getheader("Allow"), r.read()
    finally:
        c.close()


@contextlib.contextmanager
def short_dir():
    """A short-lived directory: unix socket paths are capped at ~107 bytes and TMPDIR may be long."""
    d = tempfile.mkdtemp(prefix="vcdp")
    try:
        yield d
    finally:
        shutil.rmtree(d, ignore_errors=True)


@pytest.fixture()
def docker_proxy():
    """The real proxy module, serving on an ephemeral loopback port in front of a fake docker.sock."""
    mod = load_proxy()
    with short_dir() as d:
        sock = os.path.join(d, "docker.sock")
        bodies, requests = {}, []
        daemon = start_fake_docker(sock, bodies, requests)
        proxy = mod.make_server(0, sock)
        threading.Thread(target=lambda: proxy.serve_forever(0.05), daemon=True).start()

        class Stack:
            mod: object
            url: str
            bodies: dict
            requests: list
            proxy: object
        s = Stack()
        s.mod, s.url = mod, "http://127.0.0.1:%d" % proxy.server_address[1]
        s.bodies, s.requests, s.proxy = bodies, requests, proxy
        try:
            yield s
        finally:
            proxy.shutdown()
            proxy.server_close()
            daemon.shutdown()
            daemon.server_close()


# ---------------------------------------------------------------- the proxy itself

def test_agent_round_trip_through_the_proxy(agent, docker_proxy):
    """The full GET round-trip as installed: agent DockerAPI -> proxy -> fake daemon, no auth anywhere."""
    cid = "a" * 64
    d = docker_proxy
    d.bodies["/_ping"] = b"OK"
    d.bodies["/containers/json"] = json.dumps(
        [{"Id": cid, "Names": ["/web"], "Image": "nginx", "State": "running", "Status": "Up 2 hours"}]).encode()
    d.bodies["/containers/%s/json" % cid] = b'{"Config": {"Tty": false}, "RestartCount": 0}'
    d.bodies["/containers/%s/logs" % cid] = frame(1, "2026-01-01T00:00:01.5Z hello\n")
    api = agent.DockerAPI(d.url)
    assert api.get("/_ping") == b"OK"
    assert api.containers()[0]["Id"] == cid
    assert api.inspect(cid)["Config"]["Tty"] is False
    assert api.logs(cid, 1.5, 100) == frame(1, "2026-01-01T00:00:01.5Z hello\n")
    assert any(p.startswith("/containers/%s/logs?" % cid) for p in d.requests)   # query string forwarded
    status, _, body = raw_request(d.url, "GET", "/containers/json",
                                  headers={"Authorization": "Bearer bogus"})
    assert status == 200 and body                                        # zero auth, by design (loopback)


def test_only_get_is_relayed(docker_proxy):
    docker_proxy.bodies["/containers/json"] = b"[]"
    for method in ("POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
        status, allow, _ = raw_request(docker_proxy.url, method, "/containers/json")
        assert status == 405 and allow == "GET", method
    assert docker_proxy.requests == []                                   # the daemon never saw them


BAD_PATHS = ["/containers/json/../etc/passwd", "/../../etc/passwd", "/containers/json/../../x",
             "/exec/abc123def456/start", "/containers/create", "/images/json", "/info", "/version",
             "/containers/abc/start", "/v1.41/containers/../../etc/passwd", "/%2e%2e/etc/passwd",
             "/containers/%2e%2e/json", "/containers/json/", "/containers/jsonx", "/",
             "http://example.org/containers/json"]


@pytest.mark.parametrize("path", BAD_PATHS)
def test_paths_outside_the_allow_list_are_refused(docker_proxy, path):
    docker_proxy.bodies["/containers/json"] = b"[]"
    status, _, body = raw_request(docker_proxy.url, "GET", path)
    assert status == 403, path
    assert json.loads(body)["message"]
    assert docker_proxy.requests == []


def test_responses_are_bounded_like_the_agent(docker_proxy, monkeypatch):
    monkeypatch.setattr(docker_proxy.mod, "MAX_BODY", 64)
    docker_proxy.bodies["/containers/json"] = b"x" * 200
    status, _, body = raw_request(docker_proxy.url, "GET", "/containers/json")
    assert status == 200 and body == b"x" * 64                           # truncated where the agent truncates


def test_missing_daemon_socket_answers_clean_502(tmp_path):
    mod = load_proxy()
    proxy = mod.make_server(0, str(tmp_path / "gone.sock"))
    threading.Thread(target=lambda: proxy.serve_forever(0.05), daemon=True).start()
    try:
        url = "http://127.0.0.1:%d" % proxy.server_address[1]
        for _ in range(2):                                               # stays up, answers the same
            status, _, body = raw_request(url, "GET", "/containers/json")
            assert status == 502 and "docker daemon" in json.loads(body)["message"]
    finally:
        proxy.shutdown()
        proxy.server_close()


def test_busy_port_fails_clearly(capsys):
    mod = load_proxy()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        port = s.getsockname()[1]
        assert mod.main(["--port", str(port)]) == 2
        err = capsys.readouterr().err
        assert "127.0.0.1:%d" % port in err and "port" in err.lower()


def test_allow_list_is_the_agents_allow_list(agent, docker_proxy):
    assert docker_proxy.mod.DOCKER_ALLOWED.pattern == agent.DOCKER_ALLOWED.pattern


def test_proxy_unit_is_hardened(agent):
    u = agent.PROXY_SERVICE_UNIT.format(user=agent.PROXY_USER, group=agent.SERVICE_USER,
                                        path="/usr/local/lib/vigicortex/vc-docker-proxy",
                                        sock=agent.PROXY_SOCK)
    for d in ("User=vc-docker-proxy", "Group=vigicortex", "NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes",
              "CapabilityBoundingSet=\n", "MemoryMax=", "CPUQuota=", "Restart=always",
              "RestrictAddressFamilies=AF_UNIX\n", "SystemCallFilter=@system-service",
              "--listen-sock ", "RuntimeDirectory=vc-docker-proxy", "DirectoryMode=0750"):
        assert d in u, d
    # K3-audit : le proxy doit survivre au reboot — un [Install] est OBLIGATOIRE
    # (sans lui, `systemctl enable` est un no-op silencieux).
    assert "[Install]" in u and "WantedBy=multi-user.target" in u


def test_listen_sock_mode_serves_through_a_protected_unix_socket(docker_proxy, agent, tmp_path):
    """Audit K3-6a44f51 (décision 4a) : le proxy écoute aussi en AF_UNIX — les permissions du
    fichier SONT le contrôle d'accès ; le protocole relègue reste identique (200/403/405)."""
    with short_dir() as d:                                               # chemins AF_UNIX courts (~100 octets max)
        bodies = {"/_ping": b"OK"}
        daemon = start_fake_docker(os.path.join(d, "docker.sock"), bodies, [])
        sock = os.path.join(d, "proxy.sock")
        srv = docker_proxy.mod.make_server(0, os.path.join(d, "docker.sock"), listen_sock=sock)
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

        class UConn(http.client.HTTPConnection):
            def connect(self):
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(10)
                s.connect(sock)
                self.sock = s

        try:
            assert (os.stat(sock).st_mode & 0o777) == 0o660               # l'ACL, elle est dans le fichier
            c = UConn("localhost", timeout=10)
            c.request("GET", "/_ping")
            r = c.getresponse()
            assert (r.status, r.read()) == (200, b"OK")
            c.request("GET", "/etc/shadow")
            r = c.getresponse()
            assert r.status == 403                                         # hors allow-list, refus symétrique
            c.request("POST", "/_ping")
            r = c.getresponse()
            assert r.status == 405
        finally:
            srv.shutdown()
            srv.server_close()                                             # le path est retiré proprement
            daemon.shutdown()
            daemon.server_close()
    assert not os.path.exists(sock)


# ---------------------------------------------------------------- install-time validation (preflight)

def pf_args(**kw):
    base = {"hub": "", "ca_file": "", "docker": False, "docker_endpoint": None,
            "docker_proxy": False, "log": None}
    base.update(kw)
    return argparse.Namespace(**base)


def levels(res, needle):
    return [lv for lv, m in res if needle in m]


def standard_daemon(agent, tmp_path, monkeypatch):
    """A machine where --docker-proxy is acceptable: socket present, rootful, port free."""
    sock = tmp_path / "docker.sock"
    sock.write_text("")
    monkeypatch.setattr(agent, "DOCKER_SOCKET", str(sock))
    monkeypatch.setattr(agent, "_dockerd_running", lambda: "rootful")
    monkeypatch.setattr(agent, "_port_free", lambda p: True)


def test_preflight_refuses_the_proxy_without_a_standard_daemon(agent, tmp_path, monkeypatch):
    monkeypatch.setattr(agent, "DOCKER_SOCKET", str(tmp_path / "missing.sock"))
    monkeypatch.setattr(agent, "_dockerd_running", lambda: "")
    res = agent.preflight(pf_args(hub="https://127.0.0.1:1", docker_proxy=True), need_root=False)
    assert levels(res, "no standard Docker daemon") == ["fail"]


def test_preflight_refuses_the_proxy_on_rootless_docker(agent, tmp_path, monkeypatch):
    monkeypatch.setattr(agent, "DOCKER_SOCKET", str(tmp_path / "missing.sock"))
    monkeypatch.setattr(agent, "_dockerd_running", lambda: "rootless")
    res = agent.preflight(pf_args(hub="https://127.0.0.1:1", docker_proxy=True), need_root=False)
    assert levels(res, "rootless") == ["fail"]
    assert any(lv == "fail" and "journald" in m for lv, m in res)        # the refusal says what to do instead


def test_preflight_accepts_the_proxy_on_a_standard_daemon(agent, tmp_path, monkeypatch):
    standard_daemon(agent, tmp_path, monkeypatch)
    res = agent.preflight(pf_args(hub="https://127.0.0.1:1", docker_proxy=True), need_root=False)
    assert levels(res, "collect proxy") == ["ok"]


def test_preflight_fails_when_a_stale_proxy_socket_is_not_ours(agent, tmp_path, monkeypatch):
    standard_daemon(agent, tmp_path, monkeypatch)
    sock = str(tmp_path / "proxy.sock")                                    # le socket vit déjà…
    open(sock, "w").write("")
    monkeypatch.setattr(agent, "PROXY_SOCK", sock)
    monkeypatch.setattr(agent, "_unit_active", lambda u: False)            # …et l'unité n'est PAS active : stale
    res = agent.preflight(pf_args(hub="https://127.0.0.1:1", docker_proxy=True), need_root=False)
    assert levels(res, "stale socket") == ["fail"]
    monkeypatch.setattr(agent, "_unit_active", lambda u: True)             # notre propre proxy l'utilise déjà
    res = agent.preflight(pf_args(hub="https://127.0.0.1:1", docker_proxy=True), need_root=False)
    assert levels(res, "collect proxy") == ["ok"]


def test_preflight_warns_when_an_explicit_endpoint_wins_over_the_proxy(agent, tmp_path, monkeypatch):
    standard_daemon(agent, tmp_path, monkeypatch)
    res = agent.preflight(pf_args(hub="https://127.0.0.1:1", docker_proxy=True,
                                  docker_endpoint="http://127.0.0.1:23999"), need_root=False)
    assert levels(res, "wins over") == ["warn"]


# ---------------------------------------------------------------- the install itself (sandboxed)

@pytest.fixture()
def sandbox(agent, tmp_path, monkeypatch):
    """cmd_install with every system path redirected to tmp and system calls recorded,
    running from a fake checkout that carries both program files."""
    for name, rel in (("INSTALL_DIR", "lib"), ("UNIT_DIR", "units")):
        monkeypatch.setattr(agent, name, str(tmp_path / rel))
    monkeypatch.setattr(agent, "INSTALL_PATH", str(tmp_path / "lib" / "vc-agent"))
    monkeypatch.setattr(agent, "BIN_LINK", str(tmp_path / "vc-agent-link"))
    (tmp_path / "units").mkdir()
    monkeypatch.setattr(agent.os, "geteuid", lambda: 0)
    monkeypatch.setattr(agent.os, "chown", lambda *a, **k: None)
    monkeypatch.setattr(agent.shutil, "chown", lambda *a, **k: None)
    monkeypatch.setattr(agent, "grp_gid", lambda u: os.getgid())
    monkeypatch.setattr(agent, "_group_exists", lambda g: True)
    monkeypatch.setattr(agent, "_user_exists", lambda n: False)          # the proxy user is created
    monkeypatch.setattr(agent.pwd, "getpwnam",
                        lambda u: type("P", (), {"pw_uid": os.getuid(), "pw_gid": os.getgid()}))
    monkeypatch.setattr(agent, "hostname", lambda: "vm1")
    events = []
    monkeypatch.setattr(agent, "sh", lambda argv, dry, check=True: events.append(("sh", " ".join(argv))) or 0)

    def run(argv, **kw):
        events.append(("run", " ".join(argv)))
        if argv[:3] == ["systemctl", "start", "--wait"]:
            agent.save_state({"last_ok": agent.now(), "last_events": 1})
        return subprocess.CompletedProcess(argv, 1 if argv[0] == "id" else 0)
    monkeypatch.setattr(agent.subprocess, "run", run)
    monkeypatch.setattr(agent, "preflight", lambda args, need_root=True: [("ok", "all good")])
    monkeypatch.setattr(agent.Hub, "post", lambda self, path, body, token="", timeout=30: {"token": "vct_" + "A" * 30})
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    (checkout / "vc-agent").write_text("#!/usr/bin/env python3\n")
    (checkout / "vc-docker-proxy").write_text("#!/usr/bin/env python3\n# fake proxy\n")
    monkeypatch.setattr(agent.sys, "argv", [str(checkout / "vc-agent")])
    return agent, events, tmp_path


def test_install_docker_proxy_sets_everything_up(sandbox):
    agent, events, tmp_path = sandbox
    rc = agent.main(["install", "--hub", "https://hub.example.org", "--code", "VC-AAAA-BBBB-CCCC-DDDD",
                     "--docker-proxy"])
    assert rc == 0
    cmds = [c for _, c in events]
    assert any("useradd" in c and "vc-docker-proxy" in c for c in cmds)
    assert any("nologin" in c and "vc-docker-proxy" in c for c in cmds)          # no shell, no home
    assert any(c == "usermod -aG docker vc-docker-proxy" for c in cmds)
    assert any("enable --now vigicortex-docker-proxy.service" in c for c in cmds)
    unit = open(os.path.join(agent.UNIT_DIR, agent.PROXY_UNIT_NAME)).read()
    assert "User=vc-docker-proxy" in unit and "--listen-sock %s" % agent.PROXY_SOCK in unit
    assert "Group=vigicortex" in unit and "RuntimeDirectory=vc-docker-proxy" in unit
    assert "DirectoryMode=0750" in unit and "[Install]" in unit and "WantedBy=multi-user.target" in unit
    assert open(os.path.join(agent.INSTALL_DIR, "vc-docker-proxy")).read().endswith("# fake proxy\n")
    conf = open(agent.CONF_PATH).read()
    assert "docker = %s" % agent.PROXY_SOCK in conf                                 # [collect] points at it
    assert not any("docker" in c and c.endswith("vigicortex") for c in cmds)     # the agent user never joins


def test_install_keeps_an_explicit_docker_endpoint(sandbox):
    agent, events, tmp_path = sandbox
    rc = agent.main(["install", "--hub", "https://hub.example.org", "--code", "VC-AAAA-BBBB-CCCC-DDDD",
                     "--docker-proxy", "--docker-endpoint", "http://127.0.0.1:23999"])
    assert rc == 0
    conf = open(agent.CONF_PATH).read()
    assert "docker = http://127.0.0.1:23999" in conf
    assert os.path.exists(os.path.join(agent.UNIT_DIR, agent.PROXY_UNIT_NAME))   # proxy still installed


def test_reinstall_with_the_proxy_is_idempotent(sandbox, monkeypatch):
    agent, events, tmp_path = sandbox
    with open(agent.TOKEN_PATH, "w") as f:
        f.write("vct_" + "A" * 30)                                               # already enrolled: no code
    assert agent.main(["install", "--hub", "https://hub.example.org", "--docker-proxy"]) == 0
    monkeypatch.setattr(agent, "_user_exists", lambda n: True)                    # the user exists now
    events.clear()
    assert agent.main(["install", "--hub", "https://hub.example.org", "--docker-proxy"]) == 0
    cmds = [c for _, c in events]
    assert not any("useradd" in c and "vc-docker-proxy" in c for c in cmds)              # nothing recreated
    assert any("usermod -aG docker vc-docker-proxy" in c for c in cmds)           # membership re-asserted
    assert os.path.exists(os.path.join(agent.UNIT_DIR, agent.PROXY_UNIT_NAME))


def test_uninstall_removes_the_proxy_too(sandbox):
    agent, events, tmp_path = sandbox
    assert agent.main(["install", "--hub", "https://hub.example.org", "--code", "VC-AAAA-BBBB-CCCC-DDDD",
                       "--docker-proxy"]) == 0
    unit = os.path.join(agent.UNIT_DIR, agent.PROXY_UNIT_NAME)
    prog = os.path.join(agent.INSTALL_DIR, "vc-docker-proxy")
    assert os.path.exists(unit) and os.path.exists(prog)
    events.clear()
    assert agent.main(["uninstall", "--purge-user"]) == 0
    assert not os.path.exists(unit)
    assert not os.path.exists(prog)                                               # goes with INSTALL_DIR
    cmds = [c for _, c in events]
    assert any("disable --now vigicortex-docker-proxy.service" in c for c in cmds)
    assert any(c == "userdel vc-docker-proxy" for c in cmds)
