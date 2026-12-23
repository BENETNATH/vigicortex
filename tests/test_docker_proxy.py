"""The read-only Docker collect proxy (`vc-agent docker-proxy`) and `vc-agent install
--docker-proxy`. The proxy serves a unix socket only its own group (the agent user) may use and
relays GET on the agent's exact allow-list to /var/run/docker.sock, as its own system user (the
sole docker-group member); the agent itself never touches the daemon socket."""

import argparse
import contextlib
import http.client
import http.server
import json
import os
import shutil
import socket
import socketserver
import stat
import struct
import subprocess
import tempfile
import threading
import time

import pytest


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


def raw_request(agent, listen, method, path, headers=None):
    c = agent._UnixConn(listen, 10)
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
def docker_proxy(agent):
    """The real proxy, serving its unix socket in front of a fake docker.sock."""
    mod = agent
    with short_dir() as d:
        sock = os.path.join(d, "docker.sock")
        bodies, requests = {}, []
        daemon = start_fake_docker(sock, bodies, requests)
        listen = os.path.join(d, "proxy.sock")
        proxy = mod.make_proxy_server(listen, sock)
        threading.Thread(target=lambda: proxy.serve_forever(0.05), daemon=True).start()

        class Stack:
            mod: object
            url: str
            bodies: dict
            requests: list
            proxy: object

        s = Stack()
        s.mod, s.url = mod, listen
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
    """The full GET round-trip as installed: agent DockerAPI -> proxy socket -> fake daemon."""
    cid = "a" * 64
    d = docker_proxy
    d.bodies["/_ping"] = b"OK"
    d.bodies["/containers/json"] = json.dumps(
        [
            {
                "Id": cid,
                "Names": ["/web"],
                "Image": "nginx",
                "State": "running",
                "Status": "Up 2 hours",
            }
        ]
    ).encode()
    d.bodies[f"/containers/{cid}/json"] = (
        b'{"Config": {"Tty": false}, "RestartCount": 0}'
    )
    d.bodies[f"/containers/{cid}/logs"] = frame(1, "2026-01-01T00:00:01.5Z hello\n")
    api = agent.DockerAPI(d.url)
    assert api.get("/_ping") == b"OK"
    assert api.containers()[0]["Id"] == cid
    assert api.inspect(cid)["Config"]["Tty"] is False
    assert api.logs(cid, 1.5, 100) == frame(1, "2026-01-01T00:00:01.5Z hello\n")
    assert any(
        p.startswith(f"/containers/{cid}/logs?") for p in d.requests
    )  # query string forwarded
    st = os.stat(d.url)
    assert (
        stat.S_ISSOCK(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o660
    )  # owner and group only
    assert d.proxy.socket.family == socket.AF_UNIX  # no TCP port for every local user


def test_only_get_is_relayed(docker_proxy):
    docker_proxy.bodies["/containers/json"] = b"[]"
    for method in ("POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
        status, allow, _ = raw_request(
            docker_proxy.mod, docker_proxy.url, method, "/containers/json"
        )
        assert status == 405 and allow == "GET", method
    assert docker_proxy.requests == []  # the daemon never saw them


BAD_PATHS = [
    "/containers/json/../etc/passwd",
    "/../../etc/passwd",
    "/containers/json/../../x",
    "/exec/abc123def456/start",
    "/containers/create",
    "/images/json",
    "/info",
    "/version",
    "/containers/abc/start",
    "/v1.41/containers/../../etc/passwd",
    "/%2e%2e/etc/passwd",
    "/containers/%2e%2e/json",
    "/containers/json/",
    "/containers/jsonx",
    "/",
    "http://example.org/containers/json",
]


@pytest.mark.parametrize("path", BAD_PATHS)
def test_paths_outside_the_allow_list_are_refused(docker_proxy, path):
    docker_proxy.bodies["/containers/json"] = b"[]"
    status, _, body = raw_request(docker_proxy.mod, docker_proxy.url, "GET", path)
    assert status == 403, path
    assert json.loads(body)["message"]
    assert docker_proxy.requests == []


def test_responses_are_bounded_like_the_agent(docker_proxy, monkeypatch):
    monkeypatch.setattr(docker_proxy.mod, "MAX_BODY", 64)
    docker_proxy.bodies["/containers/json"] = b"x" * 200
    status, _, body = raw_request(
        docker_proxy.mod, docker_proxy.url, "GET", "/containers/json"
    )
    assert status == 200 and body == b"x" * 64  # truncated where the agent truncates


@pytest.mark.parametrize(
    "query",
    [
        "follow=1",
        "stdout=1&follow=true",
        "filters=%7B%7D",
        "size=1",
        "tail=1;follow=1",
        "since=-1",
        "stdout=yes",
    ],
)
def test_query_parameters_outside_the_allow_list_are_refused(docker_proxy, query):
    """Only what the agent sends: follow=1 would hold a thread on an endless stream."""
    cid = "a" * 64
    docker_proxy.bodies[f"/containers/{cid}/logs"] = b"x"
    status, _, body = raw_request(
        docker_proxy.mod,
        docker_proxy.url,
        "GET",
        f"/containers/{cid}/logs?{query}",
    )
    assert status == 403 and json.loads(body)["message"]
    assert docker_proxy.requests == []


def test_allowed_queries_reach_the_daemon_as_checked(docker_proxy):
    cid = "a" * 64
    docker_proxy.bodies[f"/containers/{cid}/logs"] = b"x"
    status, _, _ = raw_request(
        docker_proxy.mod,
        docker_proxy.url,
        "GET",
        f"/containers/{cid}/logs?stdout=%31&tail=all",
    )
    assert status == 200 and docker_proxy.requests == [
        f"/containers/{cid}/logs?stdout=1&tail=all"
    ]


def test_clients_are_bounded(agent, monkeypatch):
    """Each client holds a thread: past PROXY_MAX_CLIENTS the next one waits for a free slot."""
    monkeypatch.setattr(agent, "PROXY_MAX_CLIENTS", 1)
    with short_dir() as d:
        sock, listen = os.path.join(d, "docker.sock"), os.path.join(d, "proxy.sock")
        daemon = start_fake_docker(sock, {"/_ping": b"OK"}, [])
        proxy = agent.make_proxy_server(listen, sock)
        threading.Thread(target=lambda: proxy.serve_forever(0.05), daemon=True).start()
        idle = socket.socket(socket.AF_UNIX)
        try:
            idle.connect(listen)  # takes the only slot, says nothing
            time.sleep(0.2)
            done = []
            t = threading.Thread(
                target=lambda: done.append(
                    raw_request(agent, listen, "GET", "/_ping")[0]
                )
            )
            t.start()
            t.join(0.5)
            assert done == []  # queued, not served
            idle.close()
            t.join(10)
            assert done == [200]
        finally:
            idle.close()
            proxy.shutdown()
            proxy.server_close()
            daemon.shutdown()
            daemon.server_close()


def test_missing_daemon_socket_answers_clean_502(agent):
    with short_dir() as d:
        listen = os.path.join(d, "proxy.sock")
        proxy = agent.make_proxy_server(listen, os.path.join(d, "gone.sock"))
        threading.Thread(target=lambda: proxy.serve_forever(0.05), daemon=True).start()
        try:
            for _ in range(2):  # stays up, answers the same
                status, _, body = raw_request(agent, listen, "GET", "/containers/json")
                assert status == 502 and "docker daemon" in json.loads(body)["message"]
        finally:
            proxy.shutdown()
            proxy.server_close()


def test_unusable_listen_path_fails_clearly(agent, tmp_path, capsys):
    path = str(tmp_path / "missing-dir" / "proxy.sock")
    assert agent.main(["docker-proxy", "--listen", path]) == 2
    assert path in capsys.readouterr().err


def test_a_stale_socket_left_by_a_crash_is_replaced(agent):
    with short_dir() as d:
        listen = os.path.join(d, "proxy.sock")
        agent.make_proxy_server(
            listen, os.path.join(d, "docker.sock")
        ).server_close()  # file stays
        assert os.path.exists(listen)
        agent.make_proxy_server(listen, os.path.join(d, "docker.sock")).server_close()


def test_proxy_unit_is_hardened(agent):
    u = agent.PROXY_SERVICE_UNIT.format(
        user=agent.PROXY_USER, path=agent.INSTALL_PATH, listen=agent.PROXY_SOCKET
    )
    for d in (
        "User=vc-docker-proxy",
        "Group=vc-docker-proxy",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "CapabilityBoundingSet=\n",
        "MemoryMax=",
        "CPUQuota=",
        "Restart=always",
        "RestrictAddressFamilies=AF_UNIX\n",
        "SystemCallFilter=@system-service",
        "RuntimeDirectory=vigicortex-docker-proxy\n",
        "RuntimeDirectoryMode=0750\n",
        f"{agent.INSTALL_PATH} docker-proxy --listen {agent.PROXY_SOCKET}\n",
    ):
        assert d in u, d
    assert (
        os.path.dirname(agent.PROXY_SOCKET) == "/run/vigicortex-docker-proxy"
    )  # inside RuntimeDirectory


def test_proxy_unit_starts_at_boot(agent):
    """`systemctl enable` only links a unit that names a target: without [Install] the proxy runs
    until the next reboot and Docker collection then stops without a word."""
    import configparser

    cp = configparser.ConfigParser(strict=False)
    cp.read_string(agent.PROXY_SERVICE_UNIT.format(user="u", path="/p", listen="/s"))
    assert cp.get("Install", "WantedBy", fallback="") == "multi-user.target"


# ---------------------------------------------------------------- install-time validation (preflight)


def pf_args(**kw):
    base = {
        "hub": "",
        "ca_file": "",
        "docker": False,
        "docker_endpoint": None,
        "docker_proxy": False,
        "log": None,
    }
    base.update(kw)
    return argparse.Namespace(**base)


def levels(res, needle):
    return [lv for lv, m in res if needle in m]


def standard_daemon(agent, tmp_path, monkeypatch):
    """A machine where --docker-proxy is acceptable: socket present, rootful."""
    sock = tmp_path / "docker.sock"
    sock.write_text("")
    monkeypatch.setattr(agent, "DOCKER_SOCKET", str(sock))
    monkeypatch.setattr(agent, "_dockerd_running", lambda: "rootful")


def test_preflight_refuses_the_proxy_without_a_standard_daemon(
    agent, tmp_path, monkeypatch
):
    monkeypatch.setattr(agent, "DOCKER_SOCKET", str(tmp_path / "missing.sock"))
    monkeypatch.setattr(agent, "_dockerd_running", lambda: "")
    res = agent.preflight(
        pf_args(hub="https://127.0.0.1:1", docker_proxy=True), need_root=False
    )
    assert levels(res, "no standard Docker daemon") == ["fail"]


def test_preflight_refuses_the_proxy_on_rootless_docker(agent, tmp_path, monkeypatch):
    monkeypatch.setattr(agent, "DOCKER_SOCKET", str(tmp_path / "missing.sock"))
    monkeypatch.setattr(agent, "_dockerd_running", lambda: "rootless")
    res = agent.preflight(
        pf_args(hub="https://127.0.0.1:1", docker_proxy=True), need_root=False
    )
    assert levels(res, "rootless") == ["fail"]
    assert any(
        lv == "fail" and "journald" in m for lv, m in res
    )  # the refusal says what to do instead


def test_preflight_accepts_the_proxy_on_a_standard_daemon(agent, tmp_path, monkeypatch):
    standard_daemon(agent, tmp_path, monkeypatch)
    res = agent.preflight(
        pf_args(hub="https://127.0.0.1:1", docker_proxy=True), need_root=False
    )
    assert levels(res, "collect proxy") == ["ok"]


def test_preflight_fails_when_a_stale_proxy_socket_is_not_ours(
    agent, tmp_path, monkeypatch
):
    standard_daemon(agent, tmp_path, monkeypatch)
    sock = str(tmp_path / "proxy.sock")  # the socket already exists…
    with open(sock, "w") as f:
        f.write("")
    monkeypatch.setattr(agent, "PROXY_SOCKET", sock)
    monkeypatch.setattr(
        agent, "_unit_active", lambda u: False
    )  # …and the unit is NOT active: stale
    res = agent.preflight(
        pf_args(hub="https://127.0.0.1:1", docker_proxy=True), need_root=False
    )
    assert levels(res, "stale socket") == ["fail"]
    monkeypatch.setattr(
        agent, "_unit_active", lambda u: True
    )  # our own proxy already uses it
    res = agent.preflight(
        pf_args(hub="https://127.0.0.1:1", docker_proxy=True), need_root=False
    )
    assert levels(res, "collect proxy") == ["ok"]


def test_preflight_warns_when_an_explicit_endpoint_wins_over_the_proxy(
    agent, tmp_path, monkeypatch
):
    standard_daemon(agent, tmp_path, monkeypatch)
    res = agent.preflight(
        pf_args(
            hub="https://127.0.0.1:1",
            docker_proxy=True,
            docker_endpoint="http://127.0.0.1:23999",
        ),
        need_root=False,
    )
    assert levels(res, "wins over") == ["warn"]


# ---------------------------------------------------------------- the install itself (sandboxed)


@pytest.fixture()
def sandbox(agent, tmp_path, monkeypatch):
    """cmd_install with every system path redirected to tmp and system calls recorded,
    running from a fake download directory that holds only the agent, like the portal command."""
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
    monkeypatch.setattr(
        agent, "_user_exists", lambda n: False
    )  # the proxy user is created
    monkeypatch.setattr(
        agent.pwd,
        "getpwnam",
        lambda u: type("P", (), {"pw_uid": os.getuid(), "pw_gid": os.getgid()}),
    )
    monkeypatch.setattr(agent, "hostname", lambda: "vm1")
    events = []
    monkeypatch.setattr(
        agent,
        "sh",
        lambda argv, dry, check=True: events.append(("sh", " ".join(argv))) or 0,
    )

    def run(argv, **kw):
        events.append(("run", " ".join(argv)))
        if argv[:3] == ["systemctl", "start", "--wait"]:
            agent.save_state({"last_ok": agent.now(), "last_events": 1})
        return subprocess.CompletedProcess(argv, 1 if argv[0] == "id" else 0)

    monkeypatch.setattr(agent.subprocess, "run", run)
    monkeypatch.setattr(
        agent, "preflight", lambda args, need_root=True: [("ok", "all good")]
    )
    monkeypatch.setattr(
        agent.Hub,
        "post",
        lambda self, path, body, token="", timeout=30: {"token": "vct_" + "A" * 30},
    )
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    (checkout / "vc-agent").write_text("#!/usr/bin/env python3\n")
    monkeypatch.setattr(agent.sys, "argv", [str(checkout / "vc-agent")])
    return agent, events, tmp_path


def test_install_docker_proxy_sets_everything_up(sandbox):
    agent, events, _tmp_path = sandbox
    rc = agent.main(
        [
            "install",
            "--hub",
            "https://hub.example.org",
            "--code",
            "VC-AAAA-BBBB-CCCC-DDDD",
            "--docker-proxy",
        ]
    )
    assert rc == 0
    cmds = [c for _, c in events]
    assert any("useradd" in c and "vc-docker-proxy" in c for c in cmds)
    assert any(
        "nologin" in c and "vc-docker-proxy" in c for c in cmds
    )  # no shell, no home
    assert any(c == "usermod -aG docker vc-docker-proxy" for c in cmds)
    assert any(c == "systemctl enable vigicortex-docker-proxy.service" for c in cmds)
    assert any(
        c == "systemctl restart vigicortex-docker-proxy.service" for c in cmds
    )  # new program in use
    with open(os.path.join(agent.UNIT_DIR, agent.PROXY_UNIT_NAME)) as f:
        unit = f.read()
    assert "User=vc-docker-proxy" in unit
    assert (
        f"ExecStart=/usr/bin/python3 {agent.INSTALL_PATH} docker-proxy" in unit
    )  # the installed agent itself
    with open(agent.CONF_PATH) as f:
        conf = f.read()
    assert f"docker = {agent.PROXY_SOCKET}" in conf  # [collect] points at it
    agent_groups = [
        g
        for c in cmds
        if c.startswith("usermod -aG ") and c.endswith(" vigicortex")
        for g in c.split()[2].split(",")
    ]
    assert (
        "vc-docker-proxy" in agent_groups and "docker" not in agent_groups
    )  # the proxy's group, never docker


def test_install_keeps_an_explicit_docker_endpoint(sandbox):
    agent, _events, _tmp_path = sandbox
    rc = agent.main(
        [
            "install",
            "--hub",
            "https://hub.example.org",
            "--code",
            "VC-AAAA-BBBB-CCCC-DDDD",
            "--docker-proxy",
            "--docker-endpoint",
            "http://127.0.0.1:23999",
        ]
    )
    assert rc == 0
    with open(agent.CONF_PATH) as f:
        conf = f.read()
    assert "docker = http://127.0.0.1:23999" in conf
    assert os.path.exists(
        os.path.join(agent.UNIT_DIR, agent.PROXY_UNIT_NAME)
    )  # proxy still installed


def test_reinstall_with_the_proxy_is_idempotent(sandbox, monkeypatch):
    agent, events, _tmp_path = sandbox
    with open(agent.TOKEN_PATH, "w") as f:
        f.write("vct_" + "A" * 30)  # already enrolled: no code
    assert (
        agent.main(["install", "--hub", "https://hub.example.org", "--docker-proxy"])
        == 0
    )
    monkeypatch.setattr(agent, "_user_exists", lambda n: True)  # the user exists now
    events.clear()
    assert (
        agent.main(["install", "--hub", "https://hub.example.org", "--docker-proxy"])
        == 0
    )
    cmds = [c for _, c in events]
    assert not any(
        "useradd" in c and "vc-docker-proxy" in c for c in cmds
    )  # nothing recreated
    assert any(
        "usermod -aG docker vc-docker-proxy" in c for c in cmds
    )  # membership re-asserted
    assert os.path.exists(os.path.join(agent.UNIT_DIR, agent.PROXY_UNIT_NAME))


def test_uninstall_removes_the_proxy_too(sandbox):
    agent, events, _tmp_path = sandbox
    assert (
        agent.main(
            [
                "install",
                "--hub",
                "https://hub.example.org",
                "--code",
                "VC-AAAA-BBBB-CCCC-DDDD",
                "--docker-proxy",
            ]
        )
        == 0
    )
    unit = os.path.join(agent.UNIT_DIR, agent.PROXY_UNIT_NAME)
    assert os.path.exists(unit)
    events.clear()
    assert agent.main(["uninstall", "--purge-user"]) == 0
    assert not os.path.exists(unit)
    cmds = [c for _, c in events]
    assert any("disable --now vigicortex-docker-proxy.service" in c for c in cmds)
    assert any(c == "userdel vc-docker-proxy" for c in cmds)
    assert any(c == "groupdel vc-docker-proxy" for c in cmds)
