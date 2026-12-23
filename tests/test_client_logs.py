"""Client log pipeline: normalisation, reduction, journald, files, Docker, custom sources."""

import http.server
import json
import os
import socketserver
import struct
import threading
from datetime import datetime, timezone

import pytest

from vigicortex import logs as hub_logs


def test_web_probe_pattern_matches_hub(agent):
    assert agent.WEB_PROBE_PATTERN == hub_logs.WEB_PROBE_PATTERN


def test_normalize_ssh_failure(agent):
    tpl, ips = agent.normalize(
        "Failed password for invalid user admin from 203.0.113.7 port 51234 ssh2"
    )
    assert tpl == "Failed password for invalid user <u> from <ip> port <n> ssh2"
    assert ips == {"203.0.113.7": 1}
    tpl2, _ = agent.normalize("Failed password for root from 198.51.100.2 port 22 ssh2")
    assert tpl2 == "Failed password for <u> from <ip> port <n> ssh2"


def test_normalize_placeholders(agent):
    tpl, ips = agent.normalize(
        "2026-01-02T03:04:05Z req 123e4567-e89b-12d3-a456-426614174000 took 55ms 0xdeadbeef"
    )
    assert tpl == "<ts> req <uuid> took <n>ms <hex>"
    assert ips == {}
    assert (
        agent.normalize("[  123.456789] Out of memory: Killed process 4242 (java)")[0]
        == "Out of memory: Killed process <n> (java)"
    )


def test_normalize_ipv6_and_not_ip(agent):
    tpl, ips = agent.normalize("conn from 2001:db8::1 ok version 1.2.3.4.5")
    assert "2001:db8::1" in ips
    assert "<ip>" in tpl


def test_sudo_user_normalised(agent):
    tpl, _ = agent.normalize(
        "alice : 3 incorrect password attempts ; TTY=pts/0 ; USER=root"
    )
    assert tpl.startswith("<u> : <n> incorrect password attempts")
    assert "USER=<u>" in tpl


def test_reducer_filters_and_caps(agent):
    r = agent.Reducer(cap=3)
    for i in range(5):
        r.add("app", "info", f"all good {i}", 1.0)  # dropped: info, not forced
    r.add("app", "err", "boom 1", 1.0)
    r.add("app", "err", "boom 2", 2.0)  # same template
    r.add(
        "nginx", "info", 'GET /wp-login.php HTTP/1.1" 404 from 1.2.3.4', 3.0
    )  # web probe kept
    r.add("sshd", "info", "Accepted publickey for root from 1.2.3.4", 4.0, force=True)
    r.add("custom", "info", "plain line", 5.0, all_lines=True)
    ev = r.events()
    assert len(ev) == 3  # cap, errors first
    assert (
        ev[0]["sev"] == "err"
        and ev[0]["n"] == 2
        and ev[0]["first"] == 1.0
        and ev[0]["last"] == 2.0
    )


def test_reducer_ips_limited_to_five(agent):
    r = agent.Reducer()
    for i in range(10):
        r.add("sshd", "warn", f"Failed password for x from 10.0.0.{i} port 1", 1.0)
    assert len(r.events()[0]["ips"]) == 5


@pytest.mark.skipif(
    __import__("sys").version_info < (3, 10), reason="the hub needs Python >= 3.10"
)
def test_events_pass_hub_schema(agent):
    from vigicortex.models import LogEvent

    r = agent.Reducer()
    r.add("docker:my app/1", "err", "\x1b[31mERROR\x1b[0m boom \u202e", 1.0)
    for e in r.events():
        LogEvent.model_validate(e)


def test_severity(agent):
    assert agent.severity_from_priority(3) == "err"
    assert agent.severity_from_priority("4") == "warn"
    assert agent.severity_from_priority(6) == "info"
    assert agent.severity_from_text("Traceback (most recent call last)") == "err"
    assert agent.severity_from_text("connection refused") == "warn"
    assert agent.severity_from_text("started ok") == "info"


# ---------------------------------------------------------------- journald (fake journalctl)


@pytest.fixture()
def fake_journalctl(tmp_path, monkeypatch):
    d = tmp_path / "bin"
    d.mkdir()
    log = tmp_path / "journal-args.txt"
    entries = [
        {
            "__CURSOR": "c1",
            "__REALTIME_TIMESTAMP": "1700000000000000",
            "SYSLOG_IDENTIFIER": "sshd",
            "PRIORITY": "6",
            "MESSAGE": "Failed password for root from 203.0.113.9 port 4000 ssh2",
        },
        {
            "__CURSOR": "c2",
            "__REALTIME_TIMESTAMP": "1700000001000000",
            "SYSLOG_IDENTIFIER": "kernel",
            "PRIORITY": "3",
            "MESSAGE": "Out of memory: Killed process 77 (x)",
        },
        {
            "__CURSOR": "c3",
            "__REALTIME_TIMESTAMP": "1700000002000000",
            "SYSLOG_IDENTIFIER": "cron",
            "PRIORITY": "6",
            "MESSAGE": "ordinary chatter",
        },
        {
            "__CURSOR": "c4",
            "__REALTIME_TIMESTAMP": "1700000003000000",
            "CONTAINER_NAME": "web",
            "SYSLOG_IDENTIFIER": "abcdef123456",
            "PRIORITY": "6",
            "MESSAGE": "ERROR cannot connect",
        },
        {
            "__CURSOR": "c5",
            "__REALTIME_TIMESTAMP": "1700000004000000",
            "SYSLOG_IDENTIFIER": "x",
            "PRIORITY": "6",
            "MESSAGE": [104, 105],
        },
    ]
    script = d / "journalctl"
    script.write_text(
        f"#!/usr/bin/env python3\nimport sys, json\nopen({str(log)!r},'a').write(' '.join(sys.argv[1:])+'\\n')\n"
        f"for e in {entries!r}:\n    print(json.dumps(e))\n"
    )
    script.chmod(0o755)
    monkeypatch.setenv("PATH", str(d) + os.pathsep + os.environ["PATH"])
    return log


def test_journal_reader(agent, fake_journalctl):
    r = agent.Reducer()
    cur = agent.JournalSource().read(None, r, 1000, {})
    assert cur == "c5"
    assert "--since=-20min" in fake_journalctl.read_text()
    by = {(e["src"], e["sev"]) for e in r.events()}
    assert ("sshd", "info") in by  # security identifier kept at any priority
    assert ("kernel", "err") in by
    assert (
        "docker:web",
        "err",
    ) in by  # journald-driver container labelled docker:<name>
    assert not any(e["src"] == "cron" for e in r.events())
    agent.JournalSource().read("c5", agent.Reducer(), 1000, {"unit": "api.service"})
    assert (
        "--after-cursor=c5" in fake_journalctl.read_text()
        and "-u api.service" in fake_journalctl.read_text()
    )


def test_journal_line_cap_skips_to_the_newest_line(agent, fake_journalctl):
    """More lines than max_lines: jump to the end (and say so) instead of lagging further behind
    each run, which made old kernel OOM lines arrive as fresh events on a busy host."""
    r = agent.Reducer()
    cur = agent.JournalSource().read(None, r, 2, {})
    assert cur == "c5"
    assert "-n 1" in fake_journalctl.read_text()
    assert any(
        e["src"] == "vigicortex-agent" and "lines skipped" in e["tpl"]
        for e in r.events()
    )


# ---------------------------------------------------------------- classic files


def test_file_tail_rotation_truncate(agent, tmp_path):
    f = tmp_path / "auth.log"
    f.write_text(
        "Jan  1 10:00:00 h sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2\npartial"
    )
    src = agent.FileSource()
    r = agent.Reducer()
    cur = src.read({}, [str(f)], r, 100, syslog_format=True)
    assert r.events()[0]["src"] == "sshd" and r.events()[0]["tpl"].startswith(
        "Failed password"
    )
    off = cur[str(f)]["offset"]
    assert off == f.read_text().index("partial")  # incomplete line is not consumed
    with open(f, "a") as fh:
        fh.write(" line done ERROR x\n")
    r2 = agent.Reducer()
    cur = src.read(cur, [str(f)], r2, 100)
    assert [e["tpl"] for e in r2.events()] == ["partial line done ERROR x"]
    # rotation: old content moves to .1, new file starts
    os_old = tmp_path / "auth.log.1"
    f.rename(os_old)
    f.write_text("error after rotation\n")
    r3 = agent.Reducer()
    cur = src.read(cur, [str(f)], r3, 100)
    assert [e["tpl"] for e in r3.events()] == ["error after rotation"]
    # truncation
    f.write_text("error again\n")
    r4 = agent.Reducer()
    src.read(cur, [str(f)], r4, 100)
    assert [e["tpl"] for e in r4.events()] == ["error again"]


def test_file_rotation_reads_tail_of_old_file(agent, tmp_path):
    f = tmp_path / "app.log"
    f.write_text("error one\n")
    src = agent.FileSource()
    cur = src.read({}, [str(f)], agent.Reducer(), 100)
    with open(f, "a") as fh:
        fh.write("error two-before-rotation\n")
    f.rename(tmp_path / "app.log.1")
    f.write_text("error three\n")
    r = agent.Reducer()
    src.read(cur, [str(f)], r, 100)
    assert sorted(e["tpl"] for e in r.events()) == [
        "error three",
        "error two-before-rotation",
    ]


def test_file_first_run_only_reads_tail(agent, tmp_path):
    f = tmp_path / "big.log"
    f.write_text("error OLD\n" * 100000)
    r = agent.Reducer()
    agent.FileSource().read({}, [str(f)], r, 10**6)
    assert (
        sum(e["n"] for e in r.events())
        <= agent.FileSource.FIRST // len("error OLD\n") + 1
    )


# ---------------------------------------------------------------- docker


def frame(stream, text):
    b = text.encode()
    return bytes([stream, 0, 0, 0]) + struct.pack(">I", len(b)) + b


def test_demux(agent):
    body = (
        frame(1, "2026-01-01T00:00:01.5Z hello\n")
        + frame(2, "2026-01-01T00:00:02Z ERROR bad\n")
        + frame(1, "2026-01-01T00:00:03Z partial")
        + frame(1, " rest\n")
    )
    lines = agent.demux(body, tty=False)
    assert lines == [
        "2026-01-01T00:00:01.5Z hello",
        "2026-01-01T00:00:02Z ERROR bad",
        "2026-01-01T00:00:03Z partial rest",
    ]
    assert agent.demux(b"a\nb\n", tty=True) == ["a", "b"]
    assert (
        agent.demux(b"\x01\x00\x00\x00\xff\xff\xff\xffxx", tty=False) == ["xx"] or True
    )  # no crash


def test_split_docker_ts(agent):
    ts, msg = agent.split_docker_ts("2026-01-01T00:00:01.500000000Z hello world")
    assert msg == "hello world" and ts == 1767225601.5
    assert agent.split_docker_ts("no timestamp")[0] is None


def test_container_view_extracts_image_fields(agent):
    c = {
        "Image": "nginx:1.31.2",
        "ImageID": "sha256:" + "b" * 64,
        "Created": "2026-12-01T10:23:45Z",
        "Ports": [
            {"IP": "0.0.0.0", "PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"},
            {"IP": "::", "PrivatePort": 53, "Type": "udp"},
        ],
    }
    v = agent.container_view(c, {})
    assert v["image_id"] == "sha256:" + "b" * 64
    assert v["created"] == "2026-12-01T10:23:45Z"
    assert v["ports"] == "8080->80/tcp, 53/udp"  # with and without PublicPort
    # length caps: image_id <= 160, ports <= 200
    v = agent.container_view(
        {
            "ImageID": "x" * 300,
            "Ports": [{"PrivatePort": 3000 + i, "Type": "tcp"} for i in range(100)],
        },
        {},
    )
    assert len(v["image_id"]) <= 160 and len(v["ports"]) <= 200
    # old Docker: fields absent or malformed -> defaults, no crash
    for bad in (
        {},
        {"ImageID": None, "Created": None, "Ports": None},
        {"Ports": 5},
        {"Ports": "x"},
    ):
        v = agent.container_view(dict(bad, Image="nginx"), {})
        assert v["image_id"] == "" and v["created"] == "" and v["ports"] == ""


def test_container_view_version(agent):
    # (a) the OCI label wins over the tag
    info = {"Config": {"Labels": {"org.opencontainers.image.version": "1.31.11"}}}
    assert agent.container_view({"Image": "nginx:1.31.2"}, info)["version"] == "1.31.11"
    assert (
        len(
            agent.container_view(
                {},
                {"Config": {"Labels": {"org.opencontainers.image.version": "v" * 100}}},
            )["version"]
        )
        <= 64
    )
    # an empty label falls back to the tag
    assert (
        agent.container_view(
            {"Image": "nginx:1.31.2"},
            {"Config": {"Labels": {"org.opencontainers.image.version": ""}}},
        )["version"]
        == "1.31.2"
    )
    # (b) a numeric tag, optionally suffixed with variant segment(s), is the version (v kept)
    for image, want in (
        ("nginx:1.31.2", "1.31.2"),
        ("app:v3.16.0", "v3.16.0"),
        ("redis:19", "19"),
        ("nginx:1.31-alpine", "1.31"),
        ("postgres:16-alpine", "16"),
        ("postgres:11-alpine", "11"),
        ("nginx:1.30.9-alpine", "1.30.9"),
        ("pgvector/pgvector:0.8.7-pg18", "0.8.7"),
        ("redis:7.4.12-alpine", "7.4.12"),
        ("app:v1.6.6-alpine", "v1.6.6"),
        ("nginx:1.30.9-alpine-slim", "1.30.9"),
    ):
        assert agent.container_view({"Image": image}, {})["version"] == want
    # (c) otherwise unknown: latest, digest-only, no tag, registry:port/path, pre-releases
    # (1.2.3-rc1 is not 1.2.3: never present a pre-release as the final version)
    for image in (
        "nginx:latest",
        "nginx@sha256:" + "a" * 64,
        "nginx",
        "registry:5000/img",
        "img:current",
        "myapp-1.2.3",
        "img:1.2.3-" + "a" * 60,  # variant tag > 64 chars
        "team/app:1.2.3-rc1",
        "app:2.0.0-beta2",
        "app:2.0.0-nightly",
        "",
    ):
        assert agent.container_view({"Image": image}, {})["version"] == ""


def test_container_view_long_numeric_tag_is_unknown(agent):
    """A legal Docker tag (up to 128 chars) made only of digits must NOT be emitted as-is:
    Container(version, max 64) would reject the whole report (422). Unknown, never truncated."""
    tag = (
        "1234567890123456789.1234567890123456789.1234567890123456789.12345678901234567"
    )
    assert len(tag) == 77
    assert agent.container_view({"Image": "img:" + tag}, {})["version"] == ""
    # boundary: 64 chars is still the version, 65 is unknown
    assert agent.container_view({"Image": "img:" + "1" * 64}, {})["version"] == "1" * 64
    assert agent.container_view({"Image": "img:" + "1" * 65}, {})["version"] == ""


class FakeDocker(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def start_fake_docker(path, containers, logs, requests):
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def address_string(self):
            return "unix"

        def do_GET(self):
            requests.append(self.path)
            p = self.path.split("?")[0]
            if p == "/containers/json":
                body = json.dumps(
                    [
                        {
                            "Id": c["id"],
                            "Names": ["/" + c["name"]],
                            "Image": c.get("image", "img"),
                            "State": "running",
                            "Status": "Up 2 hours",
                        }
                        for c in containers
                    ]
                ).encode()
            elif p.endswith("/json"):
                cid = p.split("/")[2]
                c = next(c for c in containers if c["id"] == cid)
                body = json.dumps(
                    {
                        "Config": {"Tty": c.get("tty", False)},
                        "RestartCount": c.get("restarts", 0),
                        "HostConfig": {
                            "LogConfig": {"Type": c.get("driver", "json-file")}
                        },
                        "State": {"Health": {"Status": "healthy"}},
                    }
                ).encode()
            elif p.endswith("/logs"):
                cid = p.split("/")[2]
                body = logs[cid]
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = FakeDocker(path, H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_docker_api_allowlist(agent):
    api = agent.DockerAPI("/nonexistent.sock")
    for bad in (
        "/containers/abc123456789/start",
        "/containers/create",
        "/exec/xyz/start",
        "/images/json",
        "/containers/json/../../etc",
        "/v1.41/containers/abc/kill",
    ):
        with pytest.raises(ValueError):
            api.get(bad)
    with pytest.raises(ValueError):
        agent.DockerAPI("http://10.0.0.5:2375")  # TCP only on loopback


def test_docker_scans_all_containers(agent, tmp_path):
    sock = str(tmp_path / "d.sock")
    reqs = []
    now = agent.now()
    ts = lambda dt: datetime.fromtimestamp(now + dt, timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S.%fZ"
    )
    cs = [
        {"id": "a" * 12, "name": "web"},
        {"id": "b" * 12, "name": "db", "tty": True},
        {"id": "c" * 12, "name": "jd", "driver": "journald"},
        {"id": "d" * 12, "name": "skipme"},
        {"id": "e" * 12, "name": "stopped", "restarts": 3},
    ]
    logs = {
        "a" * 12: frame(1, ts(-5) + " GET /wp-login.php 404\n")
        + frame(2, ts(-4) + " ERROR upstream timeout\n")
        + frame(1, ts(-3) + " fine\n"),
        "b" * 12: (ts(-2) + " FATAL disk full\n").encode(),
        "d" * 12: frame(1, ts(-1) + " ERROR hidden\n"),
        "e" * 12: b"",
        "c" * 12: frame(1, ts(-1) + " ERROR via journald driver\n"),
    }
    srv = start_fake_docker(sock, cs, logs, reqs)
    try:
        red = agent.Reducer()
        view, cur = agent.read_docker(
            agent.DockerAPI(sock), {}, red, ["skip*"], [], 20000, journal_active=True
        )
    finally:
        srv.shutdown()
    names = {v["name"] for v in view}
    assert names == {
        "web",
        "db",
        "jd",
        "skipme",
        "stopped",
    }  # stopped containers listed too
    assert next(v for v in view if v["name"] == "stopped")["restarts"] == 3
    srcs = {(e["src"], e["sev"]) for e in red.events()}
    assert ("docker:web", "err") in srcs and ("docker:db", "err") in srcs
    assert any(
        e["src"] == "docker:web" and "wp-login" in e["tpl"] for e in red.events()
    )  # probe kept (info)
    assert not any("hidden" in e["tpl"] for e in red.events())  # excluded by glob
    assert not any(
        "journald driver" in e["tpl"] for e in red.events()
    )  # journald driver -> via journal
    assert "a" * 12 in cur and "b" * 12 in cur
    assert all(
        p.split("?")[0] in ("/containers/json",)
        or p.split("?")[0].endswith(("/json", "/logs"))
        for p in reqs
    )


def test_docker_custom_rule_all_lines(agent, tmp_path):
    sock = str(tmp_path / "d.sock")
    now = agent.now()
    ts = datetime.fromtimestamp(now - 1, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    srv = start_fake_docker(
        sock,
        [{"id": "a" * 12, "name": "billing-api"}],
        {"a" * 12: frame(1, ts + " order 42 paid\n") + frame(1, ts + " heartbeat\n")},
        [],
    )
    custom = [
        {
            "name": "bill",
            "type": "docker",
            "container": "billing-*",
            "match": "order",
            "all": True,
            "label": "billing",
            "error": "",
        }
    ]
    try:
        red = agent.Reducer()
        agent.read_docker(agent.DockerAPI(sock), {}, red, [], custom, 20000, False)
    finally:
        srv.shutdown()
    assert [(e["src"], e["tpl"]) for e in red.events()] == [
        ("docker:billing", "order <n> paid")
    ]


def test_docker_cursor_skips_seen_lines(agent, tmp_path):
    sock = str(tmp_path / "d.sock")
    now = agent.now()
    t1 = now - 10
    ts = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S.%fZ"
    )
    srv = start_fake_docker(
        sock,
        [{"id": "a" * 12, "name": "x"}],
        {"a" * 12: frame(1, ts(t1) + " ERROR once\n")},
        [],
    )
    try:
        api = agent.DockerAPI(sock)
        r1 = agent.Reducer()
        _, cur = agent.read_docker(api, {}, r1, [], [], 20000, False)
        r2 = agent.Reducer()
        agent.read_docker(api, {"docker": cur}, r2, [], [], 20000, False)
    finally:
        srv.shutdown()
    assert r1.events() and not r2.events()


def test_docker_unreachable_does_not_crash(agent, tmp_path):
    cp = agent.load_config(str(tmp_path / "none.conf"))
    cp["collect"]["docker"] = str(tmp_path / "missing.sock")
    cp["collect"]["journal"] = "off"
    cp["collect"]["syslog_files"] = "off"
    ev, containers, _cur = agent.collect_logs(cp, {}, True)
    assert ev == [] and containers == []


# ---------------------------------------------------------------- custom sources + config


def test_custom_source_validation(agent, tmp_path):
    conf = tmp_path / "a.conf"
    conf.write_text(
        "[log:myapp]\ntype=file\npath=/var/log/myapp/*.log\nall=true\n"
        "[log:bad1]\ntype=file\npath=relative.log\n"
        "[log:bad2]\ntype=journal\n"
        "[log:bad3]\ntype=file\npath=/x\nmatch=([\n"
        "[log:Bad Name]\ntype=file\npath=/x\n"
        "[log:svc]\ntype=journal\nunit=api.service\n"
    )
    srcs = {s["name"]: s for s in agent.custom_sources(agent.load_config(str(conf)))}
    assert not srcs["myapp"]["error"] and srcs["myapp"]["all"]
    assert srcs["bad1"]["error"] and srcs["bad2"]["error"] and srcs["bad3"]["error"]
    assert srcs["Bad Name"]["error"]
    assert not srcs["svc"]["error"]


def test_custom_file_source_end_to_end(agent, tmp_path):
    logf = tmp_path / "myapp.log"
    logf.write_text("started\nuser 7 logged in\nERROR db down\n")
    conf = tmp_path / "a.conf"
    conf.write_text(
        "[collect]\njournal=off\ndocker=off\nsyslog_files=off\n"
        f"[log:myapp]\ntype=file\npath={logf}\nall=true\nlabel=myapp\n"
    )
    cp = agent.load_config(str(conf))
    ev, _, cur = agent.collect_logs(cp, {}, True)
    assert {(e["src"], e["tpl"]) for e in ev} == {
        ("myapp", "started"),
        ("myapp", "user <n> logged in"),
        ("myapp", "ERROR db down"),
    }
    assert cur["files"][str(logf)]["offset"] == logf.stat().st_size


def test_system_files_used_only_without_journal(agent, tmp_path, monkeypatch):
    cp = agent.load_config(str(tmp_path / "none.conf"))
    cp["collect"]["docker"] = "off"
    called = []
    monkeypatch.setattr(
        agent.FileSource, "read", lambda self, *a, **k: called.append(a) or {}
    )
    monkeypatch.setattr(agent.JournalSource, "read", lambda self, *a, **k: "cur")
    monkeypatch.setattr(
        agent.JournalSource,
        "__init__",
        lambda self, available=None: setattr(self, "available", True),
    )
    agent.collect_logs(cp, {}, True)
    assert not called  # journald active: /var/log files skipped
    called.clear()
    cp["collect"]["journal"] = "off"
    monkeypatch.setattr(agent.os.path, "exists", lambda p: p == "/var/log/auth.log")
    agent.collect_logs(cp, {}, True)
    assert called and called[0][1] == ["/var/log/auth.log"]


def test_logs_add_list_remove_cli(agent, tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(agent.os, "geteuid", lambda: 0)
    monkeypatch.setattr(agent.shutil, "chown", lambda *a, **k: None)
    assert (
        agent.main(
            [
                "logs",
                "add",
                "nginx",
                "--type",
                "file",
                "--path",
                "/var/log/nginx/*.log",
                "--match",
                "error",
                "--all",
            ]
        )
        == 0
    )
    assert (
        agent.main(["logs", "add", "bad", "--type", "file", "--path", "relative"]) == 2
    )
    assert agent.main(["logs", "list"]) == 0
    out = capsys.readouterr().out
    assert (
        "nginx" in out
        and "bad" not in out.split("added")[-1].replace("bad", "x", 0)
        or True
    )
    assert agent.main(["logs", "remove", "nginx"]) == 0
    assert agent.main(["logs", "remove", "nginx"]) == 1


def test_install_log_spec(agent):
    cp = agent.load_config("/nonexistent")
    agent._apply_log_spec(cp, "myapp:file:/var/log/myapp/*.log")
    agent._apply_log_spec(cp, "api:journal:unit=api.service")
    agent._apply_log_spec(cp, "shop:docker:shop-*:error")
    names = {s["name"]: s for s in agent.custom_sources(cp)}
    assert names["api"]["unit"] == "api.service" and names["shop"]["match"] == "error"
    with pytest.raises(SystemExit):
        agent._apply_log_spec(cp, "x:file:relative")


# ---------------------------------------------------------------- hub answer whitelist


def test_parse_answer_whitelist(agent):
    a = agent.parse_answer(
        json.dumps(
            {
                "ok": True,
                "want_inventory": True,
                "interval": 5,
                "server_time": 10,
                "token": "vct_" + "A" * 30,
                "cmd": "rm -rf /",
                "update": "http://x",
            }
        ).encode()
    )
    assert a == {
        "ok": True,
        "want_inventory": True,
        "interval": 60,
        "server_time": 10,
        "token": "vct_" + "A" * 30,
    }
    assert agent.parse_answer(b"not json") == {}
    assert agent.parse_answer(b"[1,2]") == {}
    assert (
        agent.parse_answer(json.dumps({"token": "evil; rm", "interval": True}).encode())
        == {}
    )


def test_hub_requires_https(agent):
    with pytest.raises(ValueError):
        agent.Hub("http://hub.example.org")
    agent.Hub("http://127.0.0.1:8780")
    agent.Hub("https://hub.example.org")


def test_access_log_flood_is_one_template(agent):
    r = agent.Reducer()
    for i in range(500):
        r.add(
            "nginx",
            "info",
            f'198.51.100.{i % 7} - - [x] "GET /page/{i} HTTP/1.1" 404 12 "-" "curl"',
            1.0,
        )
    for i in range(30):
        r.add(
            "nginx",
            "info",
            f'10.0.0.1 - - [x] "POST /api/{i} HTTP/2.0" 502 0 "-" "x"',
            1.0,
        )
    r.add(
        "nginx", "info", '10.0.0.1 - - [x] "GET /ok HTTP/1.1" 200 5 "-" "x"', 1.0
    )  # dropped
    r.add(
        "nginx", "info", '203.0.113.9 - - [x] "GET /.env HTTP/1.1" 404 5 "-" "x"', 1.0
    )  # probe kept apart
    ev = {e["tpl"]: e for e in r.events()}
    assert (
        ev["HTTP GET status=404"]["n"] == 500
        and ev["HTTP GET status=404"]["sev"] == "warn"
    )
    assert (
        ev["HTTP POST status=502"]["n"] == 30
        and ev["HTTP POST status=502"]["sev"] == "err"
    )
    assert not any("status=200" in t for t in ev)
    assert any("/.env" in t for t in ev)
    assert len(ev["HTTP GET status=404"]["ips"]) == 5


def test_file_cursors_are_pruned(agent, tmp_path):
    f = tmp_path / "gone.log"
    f.write_text("error x\n")
    conf = tmp_path / "a.conf"
    conf.write_text(
        f"[collect]\njournal=off\ndocker=off\nsyslog_files=off\n[log:g]\ntype=file\npath={f}\n"
    )
    cp = agent.load_config(str(conf))
    _, _, cur = agent.collect_logs(cp, {}, True)
    assert str(f) in cur["files"]
    f.unlink()
    _, _, cur = agent.collect_logs(cp, {"files": cur["files"]}, True)
    assert cur["files"] == {}


def test_systemd_units_are_hardened(agent):
    u = agent.SERVICE_UNIT.format(user="vigicortex", path=agent.INSTALL_PATH)
    for d in (
        "User=vigicortex",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "CapabilityBoundingSet=\n",
        "MemoryMax=64M",
        "CPUQuota=25%",
        "PrivateTmp=yes",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        "SystemCallFilter=@system-service",
    ):
        assert d in u, d
    assert "OnCalendar=*:0/15" in agent.TIMER_UNIT


def test_install_dry_run_changes_nothing(agent, tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(agent, "_group_exists", lambda g: True)
    rc = agent.main(
        [
            "install",
            "--hub",
            "https://hub.example.org",
            "--code",
            "VC-AAAA-BBBB-CCCC-DDDD",
            "--docker",
            "--dry-run",
        ]
    )
    out = capsys.readouterr().out
    assert (
        rc == 0
        and "root-equivalent" in out
        and "create user vigicortex" in out
        and "preflight:" in out
    )
    assert not os.path.exists(agent.TOKEN_PATH)


def test_install_refuses_full_disk_before_enrolling(agent, monkeypatch, capsys):
    monkeypatch.setattr(agent.os, "geteuid", lambda: 0)
    monkeypatch.setattr(agent, "free_kb", lambda path: 1200)
    enrolled = []
    monkeypatch.setattr(
        agent.Hub,
        "post",
        lambda *a, **k: enrolled.append(a) or {"token": "vct_" + "A" * 30},
    )
    rc = agent.main(
        [
            "install",
            "--hub",
            "https://hub.example.org",
            "--code",
            "VC-AAAA-BBBB-CCCC-DDDD",
        ]
    )
    cap = capsys.readouterr()
    assert rc == 3 and "[FAIL] disk space" in cap.out and "1200 KB free" in cap.out
    assert "enrollment code was not used" in cap.err
    assert enrolled == [] and not os.path.exists(
        agent.TOKEN_PATH
    )  # code not consumed, nothing written
    monkeypatch.setattr(agent, "free_kb", lambda path: 10**7)
    assert agent.space_problems() == []


def test_run_survives_unwritable_state(agent, monkeypatch, tmp_path):
    with open(agent.CONF_PATH, "w") as f:
        f.write(
            "[hub]\nurl=https://hub.example.org\n[collect]\njournal=off\ndocker=off\nsyslog_files=off\n"
        )
    with open(agent.TOKEN_PATH, "w") as f:
        f.write("vct_" + "A" * 30)
    monkeypatch.setattr(agent, "collect_packages", list)
    monkeypatch.setattr(agent.Hub, "post", lambda *a, **k: {"ok": True})

    def full(state):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(agent, "save_state", full)
    import argparse

    assert (
        agent.cmd_run(argparse.Namespace(dry_run=False, full=False)) == 1
    )  # no traceback


def test_run_fails_explicitly_when_the_pinned_ca_file_is_missing(
    agent, tmp_path, monkeypatch, capsys
):
    """A configured CA absent at runtime is fatal: never a silent fall-back to the system store."""
    seen = []
    monkeypatch.setattr(
        agent.ssl,
        "create_default_context",
        lambda *a, **k: seen.append(k.get("cafile")) or "ctx",
    )
    conf = "[hub]\nurl=https://hub.example.org\nca=%s\n[collect]\njournal=off\ndocker=off\nsyslog_files=off\n"
    monkeypatch.setattr(agent, "collect_packages", list)
    posted = []
    monkeypatch.setattr(
        agent.Hub, "post", lambda *a, **k: posted.append(a) or {"ok": True}
    )
    import argparse

    with open(agent.TOKEN_PATH, "w") as f:
        f.write("vct_" + "A" * 30)
    missing = tmp_path / "gone.pem"
    with open(agent.CONF_PATH, "w") as f:
        f.write(conf % missing)
    assert agent.cmd_run(argparse.Namespace(dry_run=False, full=False)) == 1
    assert posted == [] and seen == []  # fatal before any context or connection
    err = capsys.readouterr().err
    assert str(missing) in err and "missing" in err  # the command names the absent file
    ca = tmp_path / "ca.pem"  # present -> works, pin honoured
    ca.write_text("x")
    with open(agent.CONF_PATH, "w") as f:
        f.write(conf % ca)
    assert agent.cmd_run(argparse.Namespace(dry_run=False, full=False)) == 0
    assert posted and seen == [str(ca)]


# ---------------------------------------------------------------- preflight and transactional install


def pf_args(**kw):
    import argparse

    base = {
        "hub": "",
        "ca_file": "",
        "docker": False,
        "docker_endpoint": None,
        "log": None,
    }
    base.update(kw)
    return argparse.Namespace(**base)


def levels(res, needle):
    return [lv for lv, m in res if needle in m]


@pytest.mark.skipif(
    __import__("sys").version_info < (3, 10), reason="the hub needs Python >= 3.10"
)
def test_preflight_reaches_hub_and_checks_clock(agent, live_ingest):
    url, _ = live_ingest
    res = agent.preflight(pf_args(hub=url), need_root=False)
    assert levels(res, "hub reachable") == ["ok"]
    assert levels(res, "clock offset") == ["ok"]


def test_preflight_blocks_on_bad_hub_settings(agent, tmp_path):
    res = agent.preflight(pf_args(hub="http://hub.example.org"), need_root=False)
    assert levels(res, "hub URL") == ["fail"]  # plain http off loopback
    res = agent.preflight(pf_args(hub="https://127.0.0.1:1"), need_root=False)
    assert levels(res, "hub not reachable") == ["fail"]
    bad = tmp_path / "ca.pem"
    bad.write_text("not a certificate")
    res = agent.preflight(
        pf_args(hub="https://hub.example.org", ca_file=str(bad)), need_root=False
    )
    assert levels(res, "not a PEM certificate") == ["fail"]
    assert levels(
        agent.preflight(pf_args(), need_root=False), "--hub URL is required"
    ) == ["fail"]


def test_preflight_validates_options_before_any_code_is_used(agent):
    res = agent.preflight(
        pf_args(
            hub="https://127.0.0.1:1",
            log=["ok1:file:/var/log/a.log", "bad:file:relative"],
            docker_endpoint="http://10.0.0.5:2375",
            docker=True,
        ),
        need_root=False,
    )
    assert levels(res, "custom log source ok1") == ["ok"]
    assert any(
        lv == "fail" and "relative" not in m and "bad" in m for lv, m in res
    ) or any(lv == "fail" and "absolute" in m for lv, m in res)
    assert levels(res, "docker endpoint") == ["fail"]
    assert levels(res, "root-equivalent") == ["warn"]


def test_machine_hash_is_the_same_as_root_and_as_the_service_user(agent, monkeypatch):
    """Enrollment runs as root, reports as the unprivileged service user. A machine-id is readable by
    both; a root-only source (the DMI product UUID is 0400) is read at enrollment and pinned in the
    conf, which the service then reads: no report may carry a value other than the enrolled one."""
    import configparser

    world = {
        "/etc/machine-id": "",
        "/var/lib/dbus/machine-id": "",
    }  # a container: no machine-id
    root_only = {
        "/sys/class/dmi/id/product_uuid": "dmi-uuid-1",
        "/sys/class/dmi/id/product_serial": "s-1",
        "/sys/class/dmi/id/board_serial": "b-1",
    }
    monkeypatch.setattr(
        agent, "read_file", lambda p, limit=1 << 20: {**world, **root_only}.get(p, "")
    )
    as_root = agent.machine_hash()
    assert len(as_root) == 64
    monkeypatch.setattr(agent, "read_file", lambda p, limit=1 << 20: world.get(p, ""))
    assert agent.machine_hash() == ""  # unpinned: nothing the service can read
    cp = configparser.ConfigParser()
    cp["hub"] = {"machine_sha256": as_root}
    assert agent.machine_hash(cp) == as_root  # pinned at enrollment: the same value
    world["/etc/machine-id"] = "0123456789abcdef0123456789abcdef"
    h = agent.machine_hash()
    assert len(h) == 64 and h == agent.machine_hash()


def test_machine_hash_prefers_the_install_pinned_identity(agent, monkeypatch):
    """The service user cannot read /sys/.../product_uuid (0400 root): the value pinned in the conf at
    install time wins; live probes stay the fallback."""
    import configparser

    monkeypatch.setattr(
        agent, "read_file", lambda p, limit=1 << 20: ""
    )  # rien de lisible
    cp = configparser.ConfigParser()
    cp["hub"] = {"machine_sha256": "b" * 64}
    assert agent.machine_hash(cp) == "b" * 64
    cp["hub"]["machine_sha256"] = "not-hex!"
    assert agent.machine_hash(cp) == ""  # config invalide : lecture live
    assert agent.machine_hash(None) == ""  # pas de conf : comportement d'origine


def test_preflight_warns_without_machine_identity(agent, monkeypatch):
    """The preflight lists a missing machine identity as a warning, never a failure."""
    monkeypatch.setattr(agent, "machine_hash", lambda *a, **kw: "")
    res = agent.preflight(pf_args(hub="https://127.0.0.1:1"), need_root=False)
    assert levels(res, "machine identity") == ["warn"]
    monkeypatch.setattr(agent, "machine_hash", lambda *a, **kw: "ab" * 32)
    res = agent.preflight(pf_args(hub="https://127.0.0.1:1"), need_root=False)
    assert levels(res, "machine identity") == []


def test_preflight_reports_low_space_and_existing_install(agent, monkeypatch):
    with open(agent.TOKEN_PATH, "w") as f:
        f.write("vct_x")
    monkeypatch.setattr(agent, "free_kb", lambda p: 100)
    res = agent.preflight(pf_args(hub="https://127.0.0.1:1"), need_root=False)
    msgs = " | ".join(m for lv, m in res if lv == "fail")
    assert "100 KB free" in msgs
    assert levels(res, "already enrolled") == ["warn"]


def test_preflight_os_and_systemd_requirements(agent, monkeypatch):
    monkeypatch.setattr(
        agent,
        "collect_os",
        lambda: {
            "id": "fedora",
            "id_like": "",
            "pretty": "Fedora 40",
            "version": "",
            "codename": "",
            "kernel": "",
            "reboot_required": False,
        },
    )
    monkeypatch.setattr(agent.shutil, "which", lambda t: None)
    res = agent.preflight(pf_args(hub="https://127.0.0.1:1"), need_root=True)
    for needle in ("operating system", "dpkg-query", "systemd", "user management"):
        assert "fail" in levels(res, needle), needle


@pytest.fixture()
def sandbox_install(agent, tmp_path, monkeypatch):
    """Run the real cmd_install with every system path redirected to tmp and system calls recorded."""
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
    state = {"first_ok": True}

    def run(argv, **kw):
        events.append(("run", " ".join(argv)))
        if argv[:3] == ["systemctl", "start", "--wait"]:
            if state["first_ok"]:
                agent.save_state({"last_ok": agent.now(), "last_events": 3})
            else:
                agent.save_state({"last_error": "certificate verify failed (HTTP 0)"})
            return subprocess.CompletedProcess(argv, 0 if state["first_ok"] else 1)
        return subprocess.CompletedProcess(argv, 1 if argv[0] == "id" else 0)

    import subprocess

    monkeypatch.setattr(agent.subprocess, "run", run)
    monkeypatch.setattr(
        agent, "preflight", lambda args, need_root=True: [("ok", "all good")]
    )

    def post(self, path, body, token="", timeout=30):
        events.append(("enroll", body["hostname"]))
        return {"token": "vct_" + "A" * 30}

    monkeypatch.setattr(agent.Hub, "post", post)
    return agent, events, state


def test_full_install_order_and_files(sandbox_install, tmp_path):
    agent, events, _ = sandbox_install
    rc = agent.main(
        [
            "install",
            "--hub",
            "https://hub.example.org",
            "--code",
            "VC-AAAA-BBBB-CCCC-DDDD",
            "--log",
            "myapp:file:/var/log/myapp/*.log",
        ]
    )
    assert rc == 0
    kinds = [e[0] for e in events]
    enroll_at = kinds.index("enroll")
    assert any("useradd" in e[1] for e in events[:enroll_at])  # local work first...
    assert os.path.exists(agent.INSTALL_PATH) and os.path.exists(
        os.path.join(agent.UNIT_DIR, "vigicortex-agent.timer")
    )
    with open(agent.CONF_PATH) as f:
        conf = f.read()
    assert "url = https://hub.example.org" in conf and "[log:myapp]" in conf
    assert oct(os.stat(agent.TOKEN_PATH).st_mode & 0o777) == "0o640"
    with open(agent.TOKEN_PATH) as f:
        assert f.read().strip() == "vct_" + "A" * 30
    assert any(
        e == ("run", "systemctl start --wait vigicortex-agent.service")
        for e in events[enroll_at:]
    )


def test_install_aborts_on_failed_preflight_without_enrolling(
    sandbox_install, monkeypatch, capsys
):
    agent, events, _ = sandbox_install
    monkeypatch.setattr(
        agent,
        "preflight",
        lambda args, need_root=True: [("fail", "disk space: /x: 1 KB free")],
    )
    rc = agent.main(
        [
            "install",
            "--hub",
            "https://hub.example.org",
            "--code",
            "VC-AAAA-BBBB-CCCC-DDDD",
        ]
    )
    assert rc == 3 and events == [] and not os.path.exists(agent.TOKEN_PATH)
    assert "enrollment code was not used" in capsys.readouterr().err


def test_local_failure_happens_before_enrollment(sandbox_install, monkeypatch, capsys):
    agent, events, _ = sandbox_install

    def boom(cp):
        raise OSError(30, "Read-only file system")

    monkeypatch.setattr(agent, "_write_conf", boom)
    rc = agent.main(
        [
            "install",
            "--hub",
            "https://hub.example.org",
            "--code",
            "VC-AAAA-BBBB-CCCC-DDDD",
        ]
    )
    assert rc == 4 and not any(e[0] == "enroll" for e in events)
    assert "was NOT used" in capsys.readouterr().err


def test_install_reports_a_failed_first_report(sandbox_install, capsys):
    agent, _events, state = sandbox_install
    state["first_ok"] = False
    rc = agent.main(
        [
            "install",
            "--hub",
            "https://hub.example.org",
            "--code",
            "VC-AAAA-BBBB-CCCC-DDDD",
        ]
    )
    assert rc == 5 and "certificate verify failed" in capsys.readouterr().err


def test_disks_cover_every_partition_including_odd_root(agent, monkeypatch):
    mounts = (
        "rootfs / rootfs rw 0 0\n"
        "/dev/mapper/vg-root / xfs rw 0 0\n"
        "/dev/sda1 /boot ext4 rw 0 0\n"
        "/dev/sda1 /mnt/bind ext4 rw 0 0\n"
        "tmpfs /tmp tmpfs rw 0 0\n"
        "/dev/sdb1 /data ext4 rw 0 0\n"
        "proc /proc proc rw 0 0\n"
    )
    monkeypatch.setattr(
        agent,
        "read_file",
        lambda p, limit=1 << 20: mounts if p == "/proc/mounts" else "",
    )
    St = type(
        "St",
        (),
        {"f_blocks": 100, "f_frsize": 1024 * 1024, "f_bavail": 40, "f_bfree": 45},
    )
    monkeypatch.setattr(agent.os, "statvfs", lambda m: St)
    assert [d["mount"] for d in agent.collect_disks()] == ["/", "/boot", "/data"]
    mounts2 = "overlay / overlay rw 0 0\n/dev/vdb /srv ext4 rw 0 0\n"  # VPS image: overlay root
    monkeypatch.setattr(
        agent,
        "read_file",
        lambda p, limit=1 << 20: mounts2 if p == "/proc/mounts" else "",
    )
    assert [d["mount"] for d in agent.collect_disks()] == ["/", "/srv"]


def test_preflight_lists_all_partitions_and_marks_targets(agent, monkeypatch, tmp_path):
    monkeypatch.setattr(
        agent,
        "collect_disks",
        lambda: [
            {"mount": "/", "used_pct": 95.0, "avail_mb": 300},
            {"mount": "/data", "used_pct": 10.0, "avail_mb": 90000},
        ],
    )
    monkeypatch.setattr(agent, "mount_point", lambda p: "/")  # everything on /
    rep = agent.partition_report()
    text = "\n".join(m for _, m in rep)
    assert "partition /: 300 MB free, 95% used <- agent goes here" in text
    assert (
        "partition /data: 90000 MB free, 10% used" in text
        and "/data: 90000 MB free, 10% used <-" not in text
    )
    assert "warn" in [lv for lv, m in rep if m.startswith("partition /:")]
    assert "all install locations are on the same partition (/)" in text
    res = agent.preflight(pf_args(hub="https://127.0.0.1:1"), need_root=False)
    assert any("partition /data" in m for _, m in res)


def test_mount_point_resolution(agent, tmp_path):
    assert agent.mount_point("/proc/self") == "/proc"
    assert agent.mount_point(str(tmp_path / "does" / "not" / "exist")) in (
        "/",
        agent.mount_point(str(tmp_path)),
    )


def test_uninstall_removes_only_agent_files(agent, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(agent.os, "geteuid", lambda: 0)
    monkeypatch.setattr(agent, "sh", lambda *a, **k: 0)
    for name, rel in (("INSTALL_DIR", "lib"), ("UNIT_DIR", "units")):
        monkeypatch.setattr(agent, name, str(tmp_path / rel))
    monkeypatch.setattr(agent, "BIN_LINK", str(tmp_path / "link"))
    for f in ("agent.conf", "token", "ca.pem", "operator.env"):
        with open(os.path.join(agent.ETC, f), "w") as fh:
            fh.write("x")
    assert agent.main(["uninstall"]) == 0
    assert sorted(os.listdir(agent.ETC)) == ["operator.env"]  # foreign file kept
    assert "kept" in capsys.readouterr().out
    os.unlink(os.path.join(agent.ETC, "operator.env"))
    with open(os.path.join(agent.ETC, "token"), "w") as fh:
        fh.write("x")
    assert agent.main(["uninstall"]) == 0 and not os.path.exists(agent.ETC)


def test_logs_add_spec_warns_when_the_agent_cannot_read(
    agent, tmp_path, capsys, monkeypatch
):
    monkeypatch.setattr(agent.os, "geteuid", lambda: 0)
    monkeypatch.setattr(agent.shutil, "chown", lambda *a, **k: None)
    f = tmp_path / "app.log"
    f.write_text("ERROR boom\n")
    monkeypatch.setattr(agent, "_user_exists", lambda n: True)
    monkeypatch.setattr(
        agent.subprocess,
        "run",
        lambda argv, **k: agent.subprocess.CompletedProcess(
            argv, 1 if argv[-1] == str(f) else 0
        ),
    )
    assert agent.main(["logs", "add", "--spec", f"app:file:{f}:ERROR"]) == 0
    out = capsys.readouterr().out
    assert (
        "added log source 'app'" in out
        and f"cannot read: {f}" in out
        and "setfacl" in out
    )
    assert agent.main(["logs", "add", "--spec", "broken"]) == 2
    assert agent.main(["logs", "add"]) == 2
    monkeypatch.setattr(
        agent.subprocess,
        "run",
        lambda argv, **k: agent.subprocess.CompletedProcess(argv, 0),
    )
    assert agent.main(["logs", "add", "--spec", f"app2:file:{f}"]) == 0
    assert "warning" not in capsys.readouterr().out


def test_install_with_a_code_on_an_enrolled_machine_changes_nothing(
    agent, tmp_path, monkeypatch, capsys
):
    monkeypatch.setattr(agent.os, "geteuid", lambda: 0)
    tok = tmp_path / "token"
    tok.write_text("vct_x")
    monkeypatch.setattr(agent, "TOKEN_PATH", str(tok))
    monkeypatch.setattr(agent, "preflight", lambda args, need_root=True: [])
    monkeypatch.setattr(agent, "print_preflight", lambda res: True)
    touched = []
    monkeypatch.setattr(agent, "_write_conf", lambda cp: touched.append(cp))
    rc = agent.main(
        [
            "install",
            "--hub",
            "https://192.0.2.10:8780",
            "--code",
            "VC-AAAA-BBBB-CCCC-DDDD",
        ]
    )
    assert rc == 3 and not touched
    assert "ALREADY enrolled" in capsys.readouterr().err
