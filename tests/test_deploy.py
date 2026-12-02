import http.server
import importlib.machinery
import importlib.util
import json
import os
import stat
import subprocess
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def load_deploy():
    loader = importlib.machinery.SourceFileLoader("vc_deploy", str(ROOT / "client" / "vc-deploy"))
    spec = importlib.util.spec_from_loader("vc_deploy", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


@pytest.fixture()
def dep():
    return load_deploy()


FAKE_SSH = r'''#!/usr/bin/env python3
import os, sys, re
log = os.environ["FAKE_SSH_LOG"]
args = sys.argv[1:]
cmd = args[-1]
stdin = sys.stdin.buffer.read()
open(log, "a").write(repr({"argv": args[:-1], "cmd": cmd, "stdin_len": len(stdin),
                           "stdin_head": stdin[:40].decode("latin1")}) + "\n")
if cmd == "hostname":
    print("vm-a.example.org")
elif cmd.startswith("umask 077; mktemp -d"):
    print("/tmp/vc-deploy.AbC123")
elif cmd.startswith("umask 077; cat >"):
    open(os.path.join(os.environ["FAKE_SSH_FILES"], os.path.basename(cmd.split(">")[1].strip())), "wb").write(stdin)
elif cmd == "id -un":
    print("benoit")
sys.exit(int(os.environ.get("FAKE_SSH_RC", "0")) if cmd.startswith("sudo") else 0)
'''


class AdminStub(http.server.BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *a):
        pass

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
    srv = http.server.HTTPServer(("127.0.0.1", 0), AdminStub)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    AdminStub.seen = []
    yield {"log": tmp_path / "ssh.log", "files": files, "admin": "http://127.0.0.1:%d" % srv.server_port}
    srv.shutdown()


def test_parse_hosts(dep, tmp_path):
    f = tmp_path / "h.txt"
    f.write_text("# comment\nalice@web1:2222\n\nweb2  # inline\n[2001:db8::1]\n")
    hs = dep.parse_hosts(["db1"], str(f))
    assert [(h["user"], h["host"], h["port"]) for h in hs] == [
        ("", "db1", ""), ("alice", "web1", "2222"), ("", "web2", ""), ("", "[2001:db8::1]", "")]
    for bad in ("bad host", "a;rm -rf /", "x@y@z", "$(id)"):
        with pytest.raises(SystemExit):
            dep.parse_hosts([bad])
    with pytest.raises(SystemExit):
        dep.parse_hosts([])


def test_askpass_helper_and_cleanup(dep, monkeypatch):
    monkeypatch.setattr(dep.getpass, "getpass", lambda prompt="": "s3cret pass")
    c = dep.Credentials(True)
    d = c.dir
    assert stat.S_IMODE(os.stat(d).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(os.path.join(d, "pw")).st_mode) == 0o600
    helper = os.path.join(d, "askpass")
    assert subprocess.run([helper, "user@host's password: "], capture_output=True, text=True).stdout == "s3cret pass"
    r = subprocess.run([helper, "Are you sure you want to continue connecting (yes/no)? "], capture_output=True)
    assert r.returncode != 0 and r.stdout == b""                    # host-key questions are never answered
    assert "s3cret" not in " ".join(f"{k}={v}" for k, v in c.env.items())     # never in the environment
    c.close()
    assert not os.path.exists(d)


def test_install_flow(dep, fake_env, monkeypatch, tmp_path):
    ca = tmp_path / "ca.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\nZm9v\n-----END CERTIFICATE-----\n")
    monkeypatch.setenv("VC_ADMIN_TOKEN", "vca_testtoken")
    monkeypatch.setattr(dep.getpass, "getpass", lambda prompt="": "pw-123")
    rc = dep.main(["install", "alice@vm-a", "--ask-pass", "--hub-url", "https://hub.example.org",
                   "--admin-url", fake_env["admin"], "--ca", str(ca), "--docker",
                   "--log", "myapp:file:/var/log/myapp/*.log"])
    assert rc == 0
    assert AdminStub.seen == [("/api/v1/enroll-codes", "Bearer vca_testtoken",
                               {"label": "vm-a", "ttl_minutes": 15})]
    lines = [eval(l) for l in fake_env["log"].read_text().splitlines()]
    sudo = [l for l in lines if l["cmd"].startswith("sudo")]
    assert len(sudo) == 1 and sudo[0]["stdin_head"] == "pw-123\n"
    cmd = sudo[0]["cmd"]
    assert "install --hub https://hub.example.org --code-file /tmp/vc-deploy.AbC123/code" in cmd.replace("'", "")
    assert "--docker" in cmd and "myapp:file:/var/log/myapp/*.log" in cmd
    assert "VC-AAAA" not in cmd and "vca_" not in cmd and "pw-123" not in cmd      # no secret in the command line
    assert (fake_env["files"] / "code").read_text().strip() == "VC-AAAA-BBBB-CCCC-DDDD"
    assert (fake_env["files"] / "vc-agent").read_bytes() == (ROOT / "client" / "vc-agent").read_bytes()
    assert any(l["cmd"].startswith("rm -rf") for l in lines)                       # temp dir removed
    ssh_opts = " ".join(lines[0]["argv"])
    assert "StrictHostKeyChecking=yes" in ssh_opts                                  # unknown hosts refused by default


def test_install_failure_reported(dep, fake_env, monkeypatch, capsys):
    monkeypatch.setenv("VC_ADMIN_TOKEN", "vca_x")
    monkeypatch.setenv("FAKE_SSH_RC", "3")
    rc = dep.main(["install", "vm-a", "--hub-url", "https://h.example.org", "--admin-url", fake_env["admin"]])
    assert rc == 1 and "FAILED" in capsys.readouterr().out


def test_install_needs_admin_token(dep, monkeypatch):
    monkeypatch.delenv("VC_ADMIN_TOKEN", raising=False)
    with pytest.raises(SystemExit):
        dep.main(["install", "vm-a", "--hub-url", "https://h.example.org", "--admin-url", "https://a.example.org"])


def test_dry_run_touches_nothing(dep, fake_env, capsys):
    rc = dep.main(["install", "vm-a", "--hub-url", "https://h.example.org", "--dry-run"])
    assert rc == 0 and "DRY-RUN" in capsys.readouterr().out
    assert AdminStub.seen == []
    assert not any(l for l in fake_env["log"].read_text().splitlines() if "mktemp" in l)


def test_upgrade_and_check_use_sudo_and_agent(dep, fake_env, monkeypatch):
    assert dep.main(["upgrade", "vm-a"]) == 0
    assert dep.main(["check", "vm-a"]) == 0
    cmds = [eval(l)["cmd"] for l in fake_env["log"].read_text().splitlines()]
    assert any("install -o root -g root -m 0755" in c for c in cmds)
    assert any("runuser -u vigicortex" in c and c.endswith("check'") for c in cmds)


def test_setup_key_and_restricted_calls(dep, fake_env, monkeypatch, tmp_path):
    monkeypatch.setattr(dep, "KEY_DIR", str(tmp_path / "keys"))
    monkeypatch.setattr(dep, "DEPLOY_KEY", str(tmp_path / "keys" / "deploy"))
    monkeypatch.setattr(dep, "SIGN_KEY", str(tmp_path / "keys" / "sign"))
    assert dep.main(["setup-key", "vm-a", "--from-ip", "198.51.100.0/24"]) == 0
    files = fake_env["files"]
    key_line = (files / "key").read_text()
    assert key_line.startswith('command="/usr/local/lib/vigicortex/vc-deploy-helper",restrict,no-pty')
    assert 'from="198.51.100.0/24"' in key_line and "ssh-ed25519" in key_line
    sudoers = (files / "sudoers").read_text().splitlines()
    assert sudoers == ["benoit ALL=(root) NOPASSWD: /usr/local/lib/vigicortex/vc-deploy-helper %s" % v
                       for v in ("check", "status", "run", "upgrade")]
    assert (files / "signers").read_text().startswith("vigicortex ssh-ed25519 ")
    # restricted calls: key auth only, verb as the whole command
    fake_env["log"].write_text("")
    assert dep.main(["check", "vm-a", "--restricted"]) == 0
    line = eval(fake_env["log"].read_text().splitlines()[0])
    assert line["cmd"] == "check" and "-i" in line["argv"] and "BatchMode=yes" in line["argv"]
    assert dep.main(["upgrade", "vm-a", "--restricted"]) == 0
    up = eval(fake_env["log"].read_text().splitlines()[-1])
    assert up["cmd"] == "upgrade" and up["stdin_head"].split("\n")[0].isdigit()
    # the signature we produce verifies with ssh-keygen against the allowed_signers we install
    agent = ROOT / "client" / "vc-agent"
    sig = dep.sign_agent()
    sp, al = tmp_path / "a.sig", tmp_path / "allowed"
    sp.write_bytes(sig)
    al.write_text((files / "signers").read_text())
    ok = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(al), "-I", "vigicortex", "-n", "vigicortex",
                         "-s", str(sp)], stdin=open(agent, "rb"), capture_output=True)
    assert ok.returncode == 0, ok.stderr
    bad = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(al), "-I", "vigicortex", "-n", "vigicortex",
                          "-s", str(sp)], input=b"#!/usr/bin/env python3\nevil", capture_output=True)
    assert bad.returncode != 0


def test_helper_refuses_other_verbs(tmp_path):
    env = dict(os.environ, SSH_ORIGINAL_COMMAND="bash -c 'id'")
    helper = str(ROOT / "client" / "vc-deploy-helper")
    p = subprocess.run(["python3", helper], env=env, capture_output=True)
    assert p.returncode == 126 or os.geteuid() == 0
    env["SSH_ORIGINAL_COMMAND"] = ""
    assert subprocess.run(["python3", helper], env=env, capture_output=True).returncode in (126, 126)


def test_cleanup_v1_over_ssh_is_dry_run_unless_apply(dep, fake_env):
    assert dep.main(["cleanup-v1", "vm-a"]) == 0
    cmds = [eval(l)["cmd"] for l in fake_env["log"].read_text().splitlines()]
    run = [c for c in cmds if "cleanup-v1.sh" in c and c.startswith("sudo")]
    assert run and "--apply" not in run[0] and "--role client" in run[0]
    assert (fake_env["files"] / "cleanup-v1.sh").read_bytes() == (ROOT / "deploy" / "cleanup" / "cleanup-v1.sh").read_bytes()
    fake_env["log"].write_text("")
    assert dep.main(["cleanup-v1", "vm-a", "--apply"]) == 0
    cmds = [eval(l)["cmd"] for l in fake_env["log"].read_text().splitlines()]
    assert any("--apply --yes" in c for c in cmds if "cleanup-v1.sh" in c)
