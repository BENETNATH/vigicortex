import http.server
import importlib.machinery
import importlib.util
import json
import os
import re
import stat
import subprocess
import threading
from pathlib import Path
from typing import ClassVar

import pytest

ROOT = Path(__file__).resolve().parent.parent


def load_deploy():
    loader = importlib.machinery.SourceFileLoader(
        "vc_deploy", str(ROOT / "client" / "vc-deploy")
    )
    spec = importlib.util.spec_from_loader("vc_deploy", loader)
    if spec is None:
        pytest.fail("spec_from_loader returned no spec for vc_deploy")
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


@pytest.fixture()
def dep():
    return load_deploy()


FAKE_SSH = r"""#!/usr/bin/env python3
import os, sys, re
log = os.environ["FAKE_SSH_LOG"]
args = sys.argv[1:]
cmd = args[-1]
stdin = sys.stdin.buffer.read()
open(log, "a").write(repr({"argv": args[:-1], "cmd": cmd, "stdin_len": len(stdin),
                           "stdin_head": stdin[:40].decode("latin1")}) + "\n")
if cmd == "hostname":
    print("vm-a.example.org")
elif "mktemp -d" in cmd:
    if os.environ.get("FAKE_NO_TMP"):
        sys.stderr.write("no writable place with 2048 KB free; partitions:\n/ 0 MB free (100% used)\n/data 1 MB free (99% used)\n")
        sys.exit(1)
    print(os.environ.get("FAKE_TMP", "/tmp/vc-deploy.AbC123"))
elif cmd.startswith("umask 077; cat >"):
    open(os.path.join(os.environ["FAKE_SSH_FILES"], os.path.basename(cmd.split(">")[1].strip())), "wb").write(stdin)
elif cmd == "id -un":
    print("alice")
if "A.new" in cmd:
    # the upgrade snippet proves the version in service: report what this checkout ships
    # (FAKE_AGENT_VERSION="" simulates an agent whose status carries no version line)
    v = os.environ.get("FAKE_AGENT_VERSION", "")
    if v:
        print("vc-agent %s" % v)
    print("upgraded, last ok:    5s ago")
    sys.exit(0)
if cmd.startswith("sudo") and " preflight " in cmd:
    rc = int(os.environ.get("FAKE_PREFLIGHT_RC", os.environ.get("FAKE_SSH_RC", "0")))
    print("[ok  ] python 3.11")
    print("[warn] available memory 50 MB (agent capped at 64 MB)")
    if rc:
        print("[FAIL] disk space: /usr/local/lib/vigicortex: 900 KB free, 5120 KB needed")
    sys.exit(rc)
sys.exit(int(os.environ.get("FAKE_SSH_RC", "0")) if cmd.startswith("sudo") else 0)
"""


class AdminStub(http.server.BaseHTTPRequestHandler):
    seen: ClassVar[list] = []

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        AdminStub.seen.append((self.path, self.headers.get("Authorization"), None))
        code = 401 if self.headers.get("Authorization") == "Bearer vca_bad" else 200
        self.send_response(code)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def do_POST(self):
        n = int(self.headers["Content-Length"])
        body = json.loads(self.rfile.read(n))
        AdminStub.seen.append((self.path, self.headers.get("Authorization"), body))
        out = json.dumps({"code": "VC-AAAA-BBBB-CCCC-DDDD"}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


@pytest.fixture()
def fake_env(tmp_path, monkeypatch):
    d = tmp_path / "bin"
    d.mkdir()
    s = d / "ssh"
    s.write_text(FAKE_SSH)
    s.chmod(0o755)
    files = tmp_path / "files"
    files.mkdir()
    monkeypatch.setenv("PATH", str(d) + os.pathsep + os.environ["PATH"])
    monkeypatch.setenv("FAKE_SSH_LOG", str(tmp_path / "ssh.log"))
    monkeypatch.setenv("FAKE_SSH_FILES", str(files))
    m = re.search(
        r'^VERSION = "([^"]+)"',
        (ROOT / "client" / "vc-agent").read_text(),
        re.MULTILINE,
    )
    assert m is not None
    version = m.group(1)
    monkeypatch.setenv("FAKE_AGENT_VERSION", version)
    srv = http.server.HTTPServer(("127.0.0.1", 0), AdminStub)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    AdminStub.seen = []
    yield {
        "log": tmp_path / "ssh.log",
        "files": files,
        "admin": f"http://127.0.0.1:{srv.server_port}",
        "agent_version": version,
    }
    srv.shutdown()


def test_parse_hosts(dep, tmp_path):
    f = tmp_path / "h.txt"
    f.write_text("# comment\nalice@web1:2222\n\nweb2  # inline\n[2001:db8::1]\n")
    hs = dep.parse_hosts(["db1"], str(f))
    assert [(h["user"], h["host"], h["port"]) for h in hs] == [
        ("", "db1", ""),
        ("alice", "web1", "2222"),
        ("", "web2", ""),
        ("", "[2001:db8::1]", ""),
    ]
    for bad in ("bad host", "a;rm -rf /", "x@y@z", "$(id)"):
        with pytest.raises(SystemExit):
            dep.parse_hosts([bad])
    with pytest.raises(SystemExit):
        dep.parse_hosts([])


def test_askpass_helper(dep, monkeypatch):
    monkeypatch.setattr(dep.getpass, "getpass", lambda prompt="": "s3cret pass")
    c = dep.Credentials(True)
    d = c.dir
    assert stat.S_IMODE(os.stat(d).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(os.path.join(d, "pw")).st_mode) == 0o600
    helper = os.path.join(d, "askpass")
    assert (
        subprocess.run(
            [helper, "user@host's password: "],
            capture_output=True,
            text=True,
            check=False,
        ).stdout
        == "s3cret pass"
    )
    r = subprocess.run(
        [helper, "Are you sure you want to continue connecting (yes/no)? "],
        capture_output=True,
        check=False,
    )
    assert (
        r.returncode != 0 and r.stdout == b""
    )  # host-key questions are never answered
    assert "s3cret" not in " ".join(
        f"{k}={v}" for k, v in c.env.items()
    )  # never in the environment
    c.close()
    assert not os.path.exists(d)


def test_install_flow(dep, fake_env, monkeypatch, tmp_path):
    ca = tmp_path / "ca.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\nZm9v\n-----END CERTIFICATE-----\n")
    monkeypatch.setenv("VC_ADMIN_TOKEN", "vca_testtoken")
    monkeypatch.setattr(dep.getpass, "getpass", lambda prompt="": "pw-123")
    rc = dep.main(
        [
            "install",
            "alice@vm-a",
            "--ask-pass",
            "--hub-url",
            "https://hub.example.org",
            "--admin-url",
            fake_env["admin"],
            "--ca",
            str(ca),
            "--docker",
            "--log",
            "myapp:file:/var/log/myapp/*.log",
        ]
    )
    assert rc == 0
    assert AdminStub.seen == [
        ("/api/v1/status", "Bearer vca_testtoken", None),  # admin API checked first
        (
            "/api/v1/enroll-codes",
            "Bearer vca_testtoken",
            {"label": "vm-a", "ttl_minutes": 15},
        ),
    ]
    lines = [eval(l) for l in fake_env["log"].read_text().splitlines()]
    sudo = [l for l in lines if l["cmd"].startswith("sudo")]
    assert len(sudo) == 2 and all(x["stdin_head"] == "pw-123\n" for x in sudo)
    assert (
        " preflight " in sudo[0]["cmd"] and "--code-file" not in sudo[0]["cmd"]
    )  # preflight first, no code
    assert "myapp:file:" in sudo[0]["cmd"]  # options validated in preflight
    cmd = sudo[1]["cmd"]
    assert (
        "install --hub https://hub.example.org --ca-file /tmp/vc-deploy.AbC123/ca.pem"
        in cmd.replace("'", "")
    )
    assert "--code-file /tmp/vc-deploy.AbC123/code" in cmd.replace("'", "")
    assert "--docker" in cmd and "myapp:file:/var/log/myapp/*.log" in cmd
    assert (
        "VC-AAAA" not in cmd and "vca_" not in cmd and "pw-123" not in cmd
    )  # no secret in the command line
    assert (fake_env["files"] / "code").read_text().strip() == "VC-AAAA-BBBB-CCCC-DDDD"
    assert (fake_env["files"] / "vc-agent").read_bytes() == (
        ROOT / "client" / "vc-agent"
    ).read_bytes()
    assert any(l["cmd"].startswith("rm -rf") for l in lines)  # temp dir removed
    ssh_opts = " ".join(lines[0]["argv"])
    assert "StrictHostKeyChecking=yes" in ssh_opts  # unknown hosts refused by default


def test_install_failure_reported(dep, fake_env, monkeypatch, capsys):
    monkeypatch.setenv("VC_ADMIN_TOKEN", "vca_x")
    monkeypatch.setenv("FAKE_SSH_RC", "3")
    rc = dep.main(
        [
            "install",
            "vm-a",
            "--hub-url",
            "https://h.example.org",
            "--admin-url",
            fake_env["admin"],
        ]
    )
    assert rc == 1 and "FAILED" in capsys.readouterr().out


def test_install_needs_admin_token(dep, monkeypatch):
    monkeypatch.delenv("VC_ADMIN_TOKEN", raising=False)
    with pytest.raises(SystemExit):
        dep.main(
            [
                "install",
                "vm-a",
                "--hub-url",
                "https://h.example.org",
                "--admin-url",
                "https://a.example.org",
            ]
        )


def test_dry_run_only_runs_the_preflight(dep, fake_env, capsys):
    rc = dep.main(
        ["install", "vm-a", "--hub-url", "https://h.example.org", "--dry-run"]
    )
    out = capsys.readouterr().out
    assert rc == 0 and "DRY-RUN" in out and "preflight passed" in out
    assert AdminStub.seen == []  # no code requested
    cmds = [eval(l)["cmd"] for l in fake_env["log"].read_text().splitlines()]
    assert not any(" install " in c for c in cmds if c.startswith("sudo"))
    assert any(c.startswith("rm -rf /tmp/vc-deploy.") for c in cmds)  # temp dir removed


def test_failed_preflight_requests_no_code_and_installs_nothing(
    dep, fake_env, monkeypatch, capsys
):
    monkeypatch.setenv("VC_ADMIN_TOKEN", "vca_testtoken")
    monkeypatch.setenv("FAKE_PREFLIGHT_RC", "3")
    rc = dep.main(
        [
            "install",
            "vm-a",
            "--hub-url",
            "https://h.example.org",
            "--admin-url",
            fake_env["admin"],
        ]
    )
    out = capsys.readouterr().out
    assert rc == 1 and "FAILED preflight" in out and "900 KB free" in out
    assert [x[0] for x in AdminStub.seen] == [
        "/api/v1/status"
    ]  # no enrollment code wasted
    cmds = [eval(l)["cmd"] for l in fake_env["log"].read_text().splitlines()]
    assert not any(" install " in c for c in cmds if c.startswith("sudo"))
    assert any(c.startswith("rm -rf") for c in cmds)


def test_preflight_mode_needs_no_admin_token_and_reports_warnings(
    dep, fake_env, monkeypatch, capsys
):
    monkeypatch.delenv("VC_ADMIN_TOKEN", raising=False)
    assert dep.main(["preflight", "vm-a", "--hub-url", "https://h.example.org"]) == 0
    out = capsys.readouterr().out
    assert (
        "preflight passed (nothing changed)" in out and "[warn] available memory" in out
    )
    assert AdminStub.seen == []


def test_bad_admin_token_stops_before_any_host(dep, fake_env, monkeypatch):
    monkeypatch.setenv("VC_ADMIN_TOKEN", "vca_bad")
    with pytest.raises(SystemExit) as e:
        dep.main(
            [
                "install",
                "vm-a",
                "--hub-url",
                "https://h.example.org",
                "--admin-url",
                fake_env["admin"],
            ]
        )
    assert "bad or revoked token" in str(e.value)
    assert not fake_env["log"].exists()  # no host contacted


def test_explain_common_failures(dep):
    cp = lambda rc, out=b"", err=b"": subprocess.CompletedProcess([], rc, out, err)
    assert "python3 is not installed" in dep.explain(
        cp(127, err=b"sh: 1: python3: not found")
    )
    assert "sudo refused" in dep.explain(
        cp(1, err=b"Sorry, try again.\nsudo: 3 incorrect password attempts")
    )
    assert dep.explain(cp(5, out=b"a\nlast line\n")) == "last line"


def test_upgrade_and_check_use_sudo_and_agent(dep, fake_env, monkeypatch):
    assert dep.main(["upgrade", "vm-a"]) == 0
    assert dep.main(["check", "vm-a"]) == 0
    cmds = [eval(l)["cmd"] for l in fake_env["log"].read_text().splitlines()]
    up = next(c for c in cmds if "A.new" in c)
    assert (
        up.index("--help")
        < up.index("install -o root")
        < up.index("mv -f")
        < up.index("start --wait")
    )
    assert ".prev" in up
    assert any("runuser -u vigicortex" in c and c.endswith("check'") for c in cmds)


def test_upgrade_success_names_the_confirmed_version(dep, fake_env, capsys):
    """The success message carries the version the agent confirmed on the host."""
    assert dep.main(["upgrade", "vm-a"]) == 0
    assert (
        "upgraded, agent {}".format(fake_env["agent_version"])
        in capsys.readouterr().out
    )


def test_upgrade_fails_when_the_agent_reports_another_version(
    dep, fake_env, monkeypatch, capsys
):
    """[7] reported != shipped: the host FAILEDs, naming both versions."""
    monkeypatch.setenv("FAKE_AGENT_VERSION", "9.9.9")
    assert dep.main(["upgrade", "vm-a"]) == 1
    out = capsys.readouterr().out
    assert (
        "FAILED" in out
        and "agent reports 9.9.9, expected {}".format(fake_env["agent_version"]) in out
    )


def test_upgrade_fails_closed_without_a_version_line(
    dep, fake_env, monkeypatch, capsys
):
    """[8] no version line in the remote output: FAILED, fail-closed — never a silent pass."""
    monkeypatch.setenv("FAKE_AGENT_VERSION", "")
    assert dep.main(["upgrade", "vm-a"]) == 1
    assert "cannot verify the installed agent version" in capsys.readouterr().out


def test_upgrade_refuses_an_unparseable_agent_file_before_any_host(
    dep, fake_env, monkeypatch, tmp_path
):
    """[9] the shipped agent file carries no VERSION literal: abort before any host is touched."""
    bad = tmp_path / "vc-agent"
    bad.write_text("#!/usr/bin/env python3\n# no VERSION literal here\n")
    monkeypatch.setattr(dep, "AGENT_FILE", str(bad))
    with pytest.raises(SystemExit) as e:
        dep.main(["upgrade", "vm-a"])
    assert "VERSION" in str(e.value)
    assert not fake_env["log"].exists()  # no host contacted


def test_setup_key_and_restricted_calls(dep, fake_env, monkeypatch, tmp_path):
    monkeypatch.setattr(dep, "KEY_DIR", str(tmp_path / "keys"))
    monkeypatch.setattr(dep, "DEPLOY_KEY", str(tmp_path / "keys" / "deploy"))
    monkeypatch.setattr(dep, "SIGN_KEY", str(tmp_path / "keys" / "sign"))
    assert dep.main(["setup-key", "vm-a", "--from-ip", "198.51.100.0/24"]) == 0
    files = fake_env["files"]
    key_line = (files / "key").read_text()
    assert key_line.startswith(
        'command="/usr/local/lib/vigicortex/vc-deploy-helper",restrict,no-pty'
    )
    assert 'from="198.51.100.0/24"' in key_line and "ssh-ed25519" in key_line
    sudoers = (files / "sudoers").read_text().splitlines()
    assert sudoers == [
        f"alice ALL=(root) NOPASSWD: /usr/local/lib/vigicortex/vc-deploy-helper {v}"
        for v in ("check", "status", "run", "upgrade")
    ]
    assert (files / "signers").read_text().startswith("vigicortex ssh-ed25519 ")
    # restricted calls: key auth only, verb as the whole command
    fake_env["log"].write_text("")
    assert dep.main(["check", "vm-a", "--restricted"]) == 0
    line = eval(fake_env["log"].read_text().splitlines()[0])
    assert (
        line["cmd"] == "check"
        and "-i" in line["argv"]
        and "BatchMode=yes" in line["argv"]
    )
    assert dep.main(["upgrade", "vm-a", "--restricted"]) == 0
    up = eval(fake_env["log"].read_text().splitlines()[-1])
    assert up["cmd"] == "upgrade" and up["stdin_head"].split("\n")[0].isdigit()
    # the signature we produce verifies with ssh-keygen against the allowed_signers we install
    agent = ROOT / "client" / "vc-agent"
    sig = dep.sign_agent()
    sp, al = tmp_path / "a.sig", tmp_path / "allowed"
    sp.write_bytes(sig)
    al.write_text((files / "signers").read_text())
    with open(agent, "rb") as agent_stdin:
        ok = subprocess.run(
            [
                "ssh-keygen",
                "-Y",
                "verify",
                "-f",
                str(al),
                "-I",
                "vigicortex",
                "-n",
                "vigicortex",
                "-s",
                str(sp),
            ],
            stdin=agent_stdin,
            capture_output=True,
            check=False,
        )
    assert ok.returncode == 0, ok.stderr
    bad = subprocess.run(
        [
            "ssh-keygen",
            "-Y",
            "verify",
            "-f",
            str(al),
            "-I",
            "vigicortex",
            "-n",
            "vigicortex",
            "-s",
            str(sp),
        ],
        input=b"#!/usr/bin/env python3\nevil",
        capture_output=True,
        check=False,
    )
    assert bad.returncode != 0


def test_from_ip_is_rejected_before_any_key_or_ssh(
    dep, fake_env, monkeypatch, tmp_path
):
    """--from-ip goes inside authorized_keys from="...": only IPs / CIDR prefixes,
    a quote would inject a second key option. Rejected clearly, before any work."""
    monkeypatch.setattr(dep, "KEY_DIR", str(tmp_path / "keys"))
    monkeypatch.setattr(dep, "DEPLOY_KEY", str(tmp_path / "keys" / "deploy"))
    monkeypatch.setattr(dep, "SIGN_KEY", str(tmp_path / "keys" / "sign"))
    for bad in (
        '198.51.100.7",command="id',
        "198.51.100.1 198.51.100.2",
        "198.51.100.0/33",
        "not-an-ip",
        "198.51.100.0/24,evil",
    ):
        with pytest.raises(SystemExit) as e:
            dep.main(["setup-key", "vm-a", "--from-ip", bad])
        assert "--from-ip" in str(e.value)
    assert not (tmp_path / "keys").exists()  # no key created, no SSH attempted


def test_setup_key_accepts_ip_and_cidr_list_for_from_ip(
    dep, fake_env, monkeypatch, tmp_path
):
    monkeypatch.setattr(dep, "KEY_DIR", str(tmp_path / "keys"))
    monkeypatch.setattr(dep, "DEPLOY_KEY", str(tmp_path / "keys" / "deploy"))
    monkeypatch.setattr(dep, "SIGN_KEY", str(tmp_path / "keys" / "sign"))
    assert (
        dep.main(["setup-key", "vm-a", "--from-ip", "198.51.100.7,2001:db8::1/64"]) == 0
    )
    key_line = (fake_env["files"] / "key").read_text()
    assert 'from="198.51.100.7,2001:db8::1/64"' in key_line


def test_helper_refuses_other_verbs(tmp_path):
    env = dict(os.environ, SSH_ORIGINAL_COMMAND="bash -c 'id'")
    helper = str(ROOT / "client" / "vc-deploy-helper")
    p = subprocess.run(["python3", helper], env=env, capture_output=True, check=False)
    assert p.returncode == 126 or os.geteuid() == 0
    env["SSH_ORIGINAL_COMMAND"] = ""
    assert subprocess.run(
        ["python3", helper], env=env, capture_output=True, check=False
    ).returncode in (126, 126)


def test_temp_dir_fallback_and_full_disks(dep, fake_env, monkeypatch, capsys):
    monkeypatch.setenv(
        "FAKE_TMP", "/var/tmp/vc-deploy.XyZ789"
    )  # /tmp too small: /var/tmp chosen
    assert dep.main(["upgrade", "vm-a"]) == 0
    cmds = [eval(l)["cmd"] for l in fake_env["log"].read_text().splitlines()]
    assert any("/var/tmp/vc-deploy.XyZ789/vc-agent" in c for c in cmds)
    mk = next(c for c in cmds if "mktemp -d" in c)
    assert "/tmp /var/tmp /dev/shm" in mk and "$HOME" in mk and "$others" in mk
    monkeypatch.setenv("FAKE_NO_TMP", "1")
    assert dep.main(["upgrade", "vm-a"]) == 1
    out = capsys.readouterr().out
    assert (
        "no writable temp dir" in out
        and "/data 1 MB free" in out
        and "/ 0 MB free" in out
    )


def _run_tmp_snippet(dep, tmp_path, free, home):
    """Run the exact remote snippet with a fake `df` whose free space per mount comes from `free`."""
    calls = {}

    class R:
        def run(self, command, stdin=b"", timeout=300):
            calls["cmd"] = command
            return subprocess.CompletedProcess([], 1, b"", b"")

    try:
        dep.upload_dir(R(), {})
    except RuntimeError:
        pass
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    table = "\n".join(f"{k} {v}" for k, v in free.items())
    (bindir / "df").write_text(
        "#!/bin/sh\n"
        f"table='{table}'\n"
        'if [ -z "$2" ]; then echo "Filesystem 1024-blocks Used Available Capacity Mounted on"; '
        'echo "$table" | while read m a; do echo "dev 1 1 $a 50% $m"; done; exit 0; fi\n'
        'a=$(echo "$table" | awk -v m="$2" \'$1==m {print $2}\')\n'
        'echo "Filesystem 1024-blocks Used Available Capacity Mounted on"; echo "dev 1 1 ${a:-0} 50% $2"\n'
    )
    (bindir / "df").chmod(0o755)
    env = dict(
        os.environ, PATH=str(bindir) + os.pathsep + os.environ["PATH"], HOME=str(home)
    )
    return subprocess.run(
        ["sh", "-c", calls["cmd"]],
        capture_output=True,
        env=env,
        text=True,
        check=False,
    )


def test_remote_temp_script_really_selects_by_free_space(tmp_path):
    dep = load_deploy()
    home, big = tmp_path / "home", tmp_path / "bigdisk"
    home.mkdir()
    big.mkdir()
    # everything small except one extra partition: the snippet must find it among ALL partitions
    free = {
        "/tmp": 100,
        "/var/tmp": 100,
        "/dev/shm": 0,
        str(home): 100,
        str(big): 999999,
        "/": 50,
    }
    p = _run_tmp_snippet(dep, tmp_path, free, home)
    assert p.returncode == 0 and p.stdout.strip().startswith(
        str(big) + "/vc-deploy."
    ), p.stderr
    # everything on /, /tmp on that same root filesystem with room: /tmp is used
    p = _run_tmp_snippet(
        dep, tmp_path, {"/tmp": 5000000, "/var/tmp": 5000000, "/": 5000000}, home
    )
    assert p.returncode == 0 and p.stdout.strip().startswith("/tmp/vc-deploy.")
    import shutil

    shutil.rmtree(p.stdout.strip())
    # small tmpfs /tmp, real space on / -> /var/tmp (on /)
    p = _run_tmp_snippet(
        dep, tmp_path, {"/tmp": 10, "/var/tmp": 800000, "/": 800000}, home
    )
    assert p.returncode == 0 and p.stdout.strip().startswith("/var/tmp/vc-deploy.")
    shutil.rmtree(p.stdout.strip())
    # nothing anywhere: every partition is listed with its free space
    p = _run_tmp_snippet(dep, tmp_path, {"/tmp": 10, "/": 20, "/data": 30}, home)
    assert (
        p.returncode == 1
        and "/ 0 MB free" in p.stderr
        and "/data 0 MB free" in p.stderr
    )


def test_upgrade_script_really_is_atomic_and_verified(tmp_path):
    """Execute the exact remote upgrade snippet in a sandbox."""
    import re as _re
    import shlex

    src = (ROOT / "client" / "vc-deploy").read_text()
    m = _re.search(
        r'p = r\.sudo\(\n(.*?)% \{"d": shlex\.quote\(d\)\}\)', src, _re.DOTALL
    )
    if m is None:
        pytest.fail("atomic-upgrade snippet not found in vc-deploy")
    code = eval("(" + m.group(1).strip() + ")")
    lib, up, bindir = tmp_path / "lib", tmp_path / "up", tmp_path / "bin"
    for x in (lib, up, bindir):
        x.mkdir()
    (lib / "vc-agent").write_text("#!/usr/bin/env python3\nprint('old')\n")
    (lib / "vc-agent").chmod(0o755)
    for name, body in (
        ("install", '#!/bin/sh\nshift 6; cp "$1" "$2"; chmod 755 "$2"\n'),
        ("systemctl", '#!/bin/sh\necho "$@" >> "$SYS_LOG"\nexit ${SYS_RC:-0}\n'),
        ("runuser", '#!/bin/sh\necho "vc-agent 9.9.9"\necho "last ok:    5s ago"\n'),
    ):
        (bindir / name).write_text(body)
        (bindir / name).chmod(0o755)
    cmd = (code % {"d": shlex.quote(str(up))}).replace(
        "/usr/local/lib/vigicortex", str(lib)
    )
    env = dict(
        os.environ,
        PATH=str(bindir) + os.pathsep + os.environ["PATH"],
        SYS_LOG=str(tmp_path / "systemctl.log"),
    )
    run = lambda **e: subprocess.run(
        ["sh", "-c", cmd],
        capture_output=True,
        text=True,
        env={**env, **e},
        check=False,
    )
    (up / "vc-agent").write_text("this is not python(\n")
    r = run()
    assert (
        r.returncode == 3 and "old" in (lib / "vc-agent").read_text()
    )  # broken file never installed
    (up / "vc-agent").write_text("#!/usr/bin/env python3\nprint('new')\n")
    r = run()
    assert (
        r.returncode == 0
        and "upgraded" in r.stdout
        and "new" in (lib / "vc-agent").read_text()
    )
    assert (
        "vc-agent 9.9.9" in r.stdout
    )  # the version in service is reported, not assumed
    assert "old" in (lib / "vc-agent.prev").read_text()
    assert (
        "try-restart vigicortex-docker-proxy.service"
        in (tmp_path / "systemctl.log").read_text()
    )  # same program
    r = run(SYS_RC="1")
    assert r.returncode == 5 and "previous version kept" in r.stdout
    (lib / "vc-agent").unlink()
    assert run().returncode == 2  # not installed: refuse


def test_jump_host_and_hub_defaults(dep, fake_env, monkeypatch, tmp_path):
    env = tmp_path / "deploy.env"
    env.write_text(
        "# comment\nVC_INGEST_URL=https://192.0.2.10:8780\nVC_ADMIN_URL=https://127.0.0.1:8781\n"
        "VC_CA=/etc/vigicortex-hub/ca.pem\nVC_ADMIN_TOKEN=must-not-be-read\nVC_EVIL=$(id)\n"
    )
    for k in ("VC_INGEST_URL", "VC_ADMIN_URL", "VC_CA", "VC_ADMIN_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    dep.load_deploy_env(str(env))
    assert os.environ["VC_INGEST_URL"] == "https://192.0.2.10:8780" and os.environ[
        "VC_CA"
    ].endswith("ca.pem")
    assert (
        "VC_ADMIN_TOKEN" not in os.environ and "VC_EVIL" not in os.environ
    )  # only the 3 non-secret keys
    monkeypatch.setenv("VC_INGEST_URL", "https://explicit.example.org")
    dep.load_deploy_env(str(env))
    assert (
        os.environ["VC_INGEST_URL"] == "https://explicit.example.org"
    )  # explicit settings win
    assert dep.main(["status", "vm-a", "--jump", "alice@192.0.2.10"]) == 0
    argv = eval(fake_env["log"].read_text().splitlines()[0])["argv"]
    assert argv[argv.index("-J") + 1] == "alice@192.0.2.10"
    with pytest.raises(SystemExit):
        dep.main(["status", "vm-a", "--jump", "x;id"])


def test_on_hub_guards(dep, fake_env, monkeypatch, tmp_path, capsys):
    marker = tmp_path / "hub.env"
    marker.write_text("x")
    monkeypatch.setattr(dep, "HUB_MARKERS", (str(marker),))
    with pytest.raises(SystemExit) as e:
        dep.main(["setup-key", "vm-a"])
    assert "ON THE HUB" in str(e.value)
    monkeypatch.setenv("SSH_AUTH_SOCK", "/tmp/agent.sock")
    assert dep.main(["status", "vm-a"]) == 0
    assert "SSH agent" in capsys.readouterr().err


def test_explain_keeps_the_real_cause():
    import subprocess

    d = load_deploy()
    out = (
        b"+ useradd --system vigicortex\nuseradd: group vigicortex exists\n"
        b"vc-agent: local installation failed before enrollment: command failed: useradd\n"
        b"vc-agent: the enrollment code was NOT used; fix the problem, run `vc-agent uninstall`, then install again\n"
    )
    msg = d.explain(subprocess.CompletedProcess([], 1, out, b""))
    assert (
        "failed before enrollment: command failed: useradd" in msg and "NOT used" in msg
    )


def test_on_the_hub_codes_come_from_the_local_cli(monkeypatch):
    import subprocess

    d = load_deploy()
    calls = []

    def fake_run(argv, **kw):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, b"VC-ABCD-EFGH-IJKL-MNOP\n", b"")

    monkeypatch.setattr(d.subprocess, "run", fake_run)
    assert d.local_enroll_code("web1", 15) == "VC-ABCD-EFGH-IJKL-MNOP"
    assert (
        calls[0][:4] == ["sudo", "-n", d.HUB_CLI, "enroll-code"] and "web1" in calls[0]
    )
    monkeypatch.setattr(
        d.subprocess,
        "run",
        lambda argv, **kw: subprocess.CompletedProcess(
            argv, 1, b"", b"sudo: a password is required"
        ),
    )
    with pytest.raises(RuntimeError, match="local hub"):
        d.local_enroll_code("web1", 15)


def test_enrolled_hosts_become_targets():
    d = load_deploy()
    t = d.enrolled_targets(
        [
            {"name": "localhost", "ip": "127.0.0.1"},  # name resolves to it: by name
            {"name": "web-01", "ip": "192.0.2.7"},  # no such name here: by address
            {"name": "never", "ip": ""},  # never reported: skipped
            {"name": "bad name;rm", "ip": "192.0.2.8"},
        ],
        user="admin",
    )
    assert [(h["spec"], h["host"], h["user"]) for h in t] == [
        ("localhost", "localhost", "admin"),
        ("web-01", "192.0.2.7", "admin"),
    ]


def test_upgrade_without_hosts_uses_the_enrolled_list(monkeypatch, capsys):
    d = load_deploy()
    seen = []
    monkeypatch.setattr(d, "load_deploy_env", lambda: None)
    monkeypatch.setattr(d, "on_hub", lambda: False)
    monkeypatch.setattr(
        d,
        "enrolled_hosts",
        lambda args: [
            {"name": "web-01", "ip": "192.0.2.7"},
            {"name": "db-01", "ip": "192.0.2.8"},
        ],
    )
    monkeypatch.setattr(d, "simple_one", lambda h, c, a: seen.append(h["host"]) or True)
    assert d.main(["status"]) == 0
    assert sorted(seen) == ["192.0.2.7", "192.0.2.8"]
    assert (
        "2 enrolled host(s) from the hub (no host given: all of them)"
        in capsys.readouterr().out
    )
    with pytest.raises(SystemExit, match="new hosts"):
        d.main(["install", "--enrolled"])
    with pytest.raises(SystemExit, match="no hosts given"):
        d.main(["uninstall"])  # never "everything" by default


def test_logs_mode_adds_sources_on_the_client(monkeypatch, capsys):
    d = load_deploy()
    sent = []

    class FakeRemote:
        def __init__(self, h, creds, args, key=""):
            self.label = h["spec"]

        def sudo(self, cmd):
            sent.append(cmd)
            import subprocess

            return subprocess.CompletedProcess(
                [],
                0,
                b"added log source 'app' (takes effect at the next run)\n"
                b"--- sources now:\napp  type=file  /var/log/app/*.log\n",
                b"",
            )

    monkeypatch.setattr(d, "Remote", FakeRemote)
    monkeypatch.setattr(d, "load_deploy_env", lambda: None)
    monkeypatch.setattr(d, "on_hub", lambda: False)
    assert (
        d.main(
            [
                "logs",
                "web-01",
                "--log",
                "app:file:/var/log/app/*.log:ERROR|CRIT",
                "--remove-log",
                "old",
            ]
        )
        == 0
    )
    assert (
        "logs add --spec 'app:file:/var/log/app/*.log:ERROR|CRIT'" in sent[0]
        and "logs remove old" in sent[0]
    )
    assert "added log source 'app'" in capsys.readouterr().out
    with pytest.raises(SystemExit, match="restricted"):
        d.main(["logs", "web-01", "--restricted", "--log", "a:file:/x"])


def test_hub_itself_uses_the_host_key_known_by_name(monkeypatch):
    d = load_deploy()
    monkeypatch.setattr(
        d, "_known_host", lambda h: h == "hub-01"
    )  # accepted earlier by name only
    t = d.enrolled_targets([{"name": "hub-01", "ip": "192.0.2.10"}])
    assert t[0]["host"] == "192.0.2.10" and t[0]["alias"] == "hub-01"

    class A:
        accept_new_host_keys = False
        jump = ""

    r = d.Remote(t[0], d.Credentials(False), A())
    assert "HostKeyAlias=hub-01" in r._base()


def test_ssh_failures_are_explained_not_reported_as_disk_space():
    import subprocess

    d = load_deploy()
    p = subprocess.CompletedProcess(
        [],
        255,
        b"",
        b"No ED25519 host key is known for 192.0.2.10 and you have "
        b"requested strict checking.\r\nHost key verification failed.\r\n",
    )
    msg = d.explain(p)
    assert "host key is not known" in msg and "\r" not in msg

    class R:
        def run(self, *a, **k):
            return p

    with pytest.raises(RuntimeError, match="host key is not known"):
        d.upload_dir(R(), {"x": b"y"})


def test_this_machine_runs_locally_without_ssh():
    d = load_deploy()
    assert d.is_this_machine("127.0.0.1") and d.is_this_machine("localhost")
    assert not d.is_this_machine("192.0.2.123") and not d.is_this_machine(
        "no-such-host.invalid"
    )

    class A:
        accept_new_host_keys = False
        jump = ""

    r = d.Remote(
        {"spec": "me", "user": "", "host": "127.0.0.1", "port": ""},
        d.Credentials(False),
        A(),
    )
    assert r.local
    p = r.run("echo hello; cat", b"in")
    assert p.returncode == 0 and p.stdout == b"hello\nin"
    A.jump = "you@hub"
    assert not d.Remote(
        {"spec": "me", "user": "", "host": "127.0.0.1", "port": ""},
        d.Credentials(False),
        A(),
    ).local
