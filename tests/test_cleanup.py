import os
import subprocess
import tarfile
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "deploy" / "cleanup" / "cleanup-v1.sh"

STUB = """#!/bin/sh
echo "$(basename $0) $*" >> "$STUB_LOG"
case "$(basename $0) $1" in
  "id -u") exit 0 ;;
esac
exit 0
"""


@pytest.fixture()
def box(tmp_path):
    root = tmp_path / "root"
    for d in (
        "opt/vigicortex/hub/data",
        "opt/vigicortex/hub/gateway",
        "opt/vigicortex/client",
        "etc/vigicortex",
        "etc/systemd/system",
        "usr/local/bin",
        "var/lib/vigicortex-alloy",
        "root",
        "usr/local/lib/vigicortex",
    ):
        (root / d).mkdir(parents=True)
    w = lambda p, t="x": (root / p).write_text(t)
    w("opt/vigicortex/hub/docker-compose.yml")
    w("opt/vigicortex/hub/data/state.db", "precious")
    w("etc/vigicortex/operator.env", "SMTP=1")
    w("etc/vigicortex/ca.crt")
    w("etc/vigicortex/alloy.hcl")
    w("etc/vigicortex/agent.conf", "VIGICORTEX_HUB=x\nTOKEN=y\n")  # v1 style
    w("etc/vigicortex/mystery.txt")
    w("root/vigicortex-hub-secrets.env", "SECRET=1")
    w("usr/local/bin/alloy")
    w("usr/local/bin/vc-genlogs")
    for u in (
        "vigicortex-collect.service",
        "vigicortex-collect.timer",
        "vigicortex-enrollment.service",
        "vigicortex-gateway-reconcile.path",
        "vigicortex-alloy.service",
        "vigicortex-agent.timer",
        "vigicortex-agent.service",
    ):  # last two are v2
        w("etc/systemd/system/" + u)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for c in ("systemctl", "docker", "userdel", "id"):
        (bindir / c).write_text(STUB)
        (bindir / c).chmod(0o755)
    log = tmp_path / "calls.log"
    log.write_text("")
    env = dict(
        os.environ,
        VC_CLEANUP_ROOT=str(root),
        STUB_LOG=str(log),
        PATH=str(bindir) + os.pathsep + os.environ["PATH"],
    )
    return root, env, log


def run(env, *args, stdin=""):
    return subprocess.run(
        ["bash", str(SCRIPT), *args],
        check=False,
        env=env,
        input=stdin,
        capture_output=True,
        text=True,
    )


def tree(root):
    return sorted(str(p.relative_to(root)) for p in root.rglob("*"))


def test_dry_run_changes_nothing(box):
    root, env, log = box
    before = tree(root)
    r = run(env)
    assert r.returncode == 0, r.stderr
    assert (
        "DRY-RUN" in r.stdout and "would:" in r.stdout and "nothing changed" in r.stdout
    )
    assert tree(root) == before
    assert (
        log.read_text().count("systemctl disable") == 0
    )  # no mutating command executed
    assert "docker compose" not in log.read_text().replace("docker compose version", "")


def test_apply_removes_v1_keeps_operator_and_v2(box):
    root, env, log = box
    r = run(env, "--apply", "--yes")
    assert r.returncode == 0, r.stdout + r.stderr
    assert not (root / "opt/vigicortex").exists()
    for gone in (
        "etc/vigicortex/ca.crt",
        "etc/vigicortex/alloy.hcl",
        "etc/vigicortex/agent.conf",
        "usr/local/bin/alloy",
        "usr/local/bin/vc-genlogs",
        "var/lib/vigicortex-alloy",
        "etc/systemd/system/vigicortex-collect.timer",
        "etc/systemd/system/vigicortex-enrollment.service",
        "etc/systemd/system/vigicortex-gateway-reconcile.path",
    ):
        assert not (root / gone).exists(), gone
    for kept in (
        "etc/vigicortex/operator.env",
        "root/vigicortex-hub-secrets.env",
        "etc/vigicortex/mystery.txt",
        "etc/systemd/system/vigicortex-agent.timer",
        "etc/systemd/system/vigicortex-agent.service",
    ):
        assert (root / kept).exists(), kept
    assert (
        "mystery.txt" in r.stdout and "operator.env" in r.stdout
    )  # reported, not deleted
    calls = log.read_text()
    assert "systemctl disable --now vigicortex-collect.timer" in calls
    assert "vigicortex-agent" not in calls  # v2 units never touched
    assert "docker compose -p vigicortex-hub" in calls and "down -v" in calls
    assert "docker volume rm vigicortex-hub_loki-data" in calls
    assert "systemctl daemon-reload" in calls
    backups = list((root / "root").glob("vigicortex-v1-backup-*.tar.gz"))
    assert len(backups) == 1 and oct(backups[0].stat().st_mode & 0o777) == "0o600"
    with tarfile.open(backups[0]) as t:
        names = t.getnames()
    assert any(n.endswith("hub/data/state.db") for n in names) and any(
        n.endswith("operator.env") for n in names
    )


def test_v2_agent_keeps_the_user_and_its_conf(box):
    root, env, log = box
    (root / "usr/local/lib/vigicortex/vc-agent").write_text("x")
    (root / "usr/local/lib/vigicortex/vc-agent").chmod(0o755)
    (root / "etc/vigicortex/agent.conf").write_text("[hub]\nurl=https://h\n")  # v2 INI
    r = run(env, "--apply", "--yes")
    assert r.returncode == 0
    assert (root / "etc/vigicortex/agent.conf").exists()
    assert "userdel" not in log.read_text()


def test_keep_data_and_no_backup(box):
    root, env, log = box
    r = run(env, "--apply", "--yes", "--keep-data", "--no-backup", "--keep-user")
    assert r.returncode == 0
    assert (root / "opt/vigicortex/hub/data/state.db").read_text() == "precious"
    assert not (root / "opt/vigicortex/hub/docker-compose.yml").exists()
    assert "down -v" not in log.read_text() and "volume rm" not in log.read_text()
    assert not list((root / "root").glob("*.tar.gz"))
    assert "userdel" not in log.read_text()


def test_confirmation_required(box):
    root, env, _log = box
    r = run(env, "--apply", stdin="no\n")
    assert r.returncode == 1 and (root / "opt/vigicortex").exists()
    r = run(env, "--apply", stdin="yes\n")
    assert r.returncode == 0 and not (root / "opt/vigicortex").exists()


def test_nothing_installed_and_bad_args(tmp_path, box):
    _, env, _ = box
    empty = tmp_path / "empty"
    empty.mkdir()
    env2 = dict(env, VC_CLEANUP_ROOT=str(empty))
    r = run(env2, "--apply", "--yes")
    assert r.returncode == 0 and "Nothing to do" in r.stdout
    assert run(env, "--role", "bogus").returncode == 2
    assert run(env, "--frobnicate").returncode == 2


def test_client_only_role_leaves_hub_alone(box):
    _root, env, log = box
    r = run(env, "--apply", "--yes", "--role", "client", "--no-backup")
    assert r.returncode == 0
    assert "docker" not in log.read_text()


# ---------------------------------------------------------------- cases seen on real v1 machines

REAL_CLIENT_FILES = [
    "agent.conf",
    "agent.conf.bak-20261125-214141",
    "alloy.hcl",
    "ca.crt",
    "client.fingerprint",
    "client-manifest.pub",
    "client-sync.state",
    "containers.fingerprint",
    "disk.fingerprint",
    "fix-loki-channel.20261125-214141.log",
    "install-alloy-shipper.20261125-220436.log",
    "log-sources.conf",
    "packages.fingerprint",
    "ports.fingerprint",
    "state.fingerprint",
]


@pytest.fixture()
def real_client(tmp_path):
    root = tmp_path / "real-client"
    for d in (
        "opt/vigicortex/client",
        "etc/vigicortex",
        "etc/systemd/system",
        "usr/local/bin",
        "root",
    ):
        (root / d).mkdir(parents=True)
    for f in REAL_CLIENT_FILES:
        (root / "etc/vigicortex" / f).write_text("x")
    (root / "etc/vigicortex/agent.conf").write_text("VIGICORTEX_HUB=https://x\n")
    (root / "etc/vigicortex/log-sources.conf").write_text(
        "journal\n/var/log/dpkg.log\nmyapp:/opt/myapp/logs/*.log\ndocker:web\n# comment\n"
    )
    for u in (
        "vigicortex-alloy.service",
        "vigicortex-collect.timer",
        "vigicortex-sync.timer",
    ):
        (root / "etc/systemd/system" / u).write_text("x")
    (root / "usr/local/bin/alloy").write_text("x")
    return root


def test_real_client_leftovers_all_removed_and_archived(box, real_client):
    _, env, _log = box
    env = dict(env, VC_CLEANUP_ROOT=str(real_client))
    dry = run(env, "--role", "client")
    assert "unknown file kept" not in dry.stdout  # every v1 file is recognised
    assert "--log dpkg-log:file:/var/log/dpkg.log" in dry.stdout
    assert "--log myapp:file:/opt/myapp/logs/*.log" in dry.stdout
    assert "collected by default" in dry.stdout and "scanned by default" in dry.stdout
    r = run(env, "--role", "client", "--apply", "--yes")
    assert r.returncode == 0, r.stdout + r.stderr
    assert not (real_client / "etc/vigicortex").exists()  # emptied, then removed
    arch = list((real_client / "root").glob("vigicortex-v1-client-config-*.tar.gz"))
    assert len(arch) == 1 and oct(arch[0].stat().st_mode & 0o777) == "0o600"
    with tarfile.open(arch[0]) as t:
        names = t.getnames()
    assert any(n.endswith("log-sources.conf") for n in names) and len(names) == len(
        REAL_CLIENT_FILES
    )


def test_client_role_on_the_v1_hub_never_touches_the_hub(box):
    """vc-deploy cleanup-v1 passes --role client; the hub VM was in hosts.txt."""
    root, env, log = box
    (root / "etc/systemd/system/vigicortex-alert.timer").write_text("x")
    (root / "etc/systemd/system/vigicortex-sync.timer").write_text("x")
    r = run(env, "--role", "client", "--apply", "--yes")
    assert r.returncode == 0, r.stdout
    assert "HUB is installed on this machine" in r.stdout
    assert (root / "opt/vigicortex/hub/data/state.db").read_text() == "precious"
    assert not (root / "opt/vigicortex/client").exists()
    for kept in (
        "vigicortex-alert.timer",
        "vigicortex-enrollment.service",
        "vigicortex-gateway-reconcile.path",
    ):
        assert (root / "etc/systemd/system" / kept).exists(), kept
    for gone in (
        "vigicortex-sync.timer",
        "vigicortex-collect.timer",
        "vigicortex-alloy.service",
    ):
        assert not (root / "etc/systemd/system" / gone).exists(), gone
    calls = log.read_text()
    assert "docker" not in calls and "userdel" not in calls
    # the hub role, run locally afterwards, then does the rest
    r = run(env, "--apply", "--yes")
    assert r.returncode == 0 and not (root / "opt/vigicortex").exists()
    assert list((root / "root").glob("vigicortex-v1-backup-*.tar.gz"))


def test_hub_notification_settings_are_mapped_and_archived(box):
    root, env, _log = box
    (root / "opt/vigicortex/hub/alert.env").write_text(
        "# synced\nEMAIL_SMTP_HOST='smtp.example.org'\nEMAIL_SMTP_PORT='465'\nEMAIL_ADDRESS='bot@example.org'\n"
        "EMAIL_PASSWORD='s3cr;et'\nVIGICORTEX_ALERT_TO='me@example.org'\nVIGICORTEX_CRITICAL_TO=''\n"
        "MATRIX_URL='https://matrix.example.org'\nMATRIX_ROOM='#a:example.org'\nNTFY_URL=''\n"
    )
    (root / "opt/vigicortex/hub/admin-secret.env").write_text("X=1\n")
    dry = run(env)
    out = dry.stdout
    assert (
        "EMAIL_SMTP_HOST -> VC_SMTP_HOST" in out
        and "VIGICORTEX_ALERT_TO -> VC_SMTP_TO" in out
    )
    assert (
        "MATRIX_URL -> VC_MATRIX_URL" in out
        and "CRITICAL_TO" not in out
        and "NTFY_URL" not in out
    )
    assert (
        "s3cr" not in out and "smtp.example.org" not in out
    )  # names only, never values
    assert run(env, "--apply", "--yes").returncode == 0
    arch = next((root / "root").glob("vigicortex-v1-backup-*.tar.gz"))
    with tarfile.open(arch) as t:
        names = t.getnames()
        assert any(n.endswith("hub/alert.env") for n in names) and any(
            n.endswith("admin-secret.env") for n in names
        )
