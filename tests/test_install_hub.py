"""install-hub.sh preflight, with a fake `df` reproducing a real hub (small /var, big /data)."""
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "deploy" / "install-hub.sh"

FAKE_DF = r'''#!/usr/bin/env python3
import json, os, sys
MOUNTS = json.loads(os.environ["FAKE_MOUNTS"])
args = sys.argv[1:]
unit_kb = "-Pk" in args
paths, skip = [], False
for a in args:
    if skip:
        skip = False
        continue
    if a == "-x":
        skip = True
        continue
    if not a.startswith("-"):
        paths.append(a)
print("Filesystem 1M-blocks Used Available Capacity Mounted on")
def line(m):
    free = MOUNTS[m] * (1024 if unit_kb else 1)
    print("/dev/x %d 1 %d 50%% %s" % (free * 2, free, m))
if paths:
    p = paths[0]
    m = max((m for m in MOUNTS if p == m or p.startswith(m.rstrip("/") + "/")), key=len)
    line(m)
else:
    for m in MOUNTS:
        line(m)
'''


def mounts(tmp_path):
    big = tmp_path / "data"          # stands for the real /data partition (must exist for the path walk)
    big.mkdir(exist_ok=True)
    return big, {"/": 3567, "/var": 893, "/home": 2820, "/tmp": 332, "/boot": 543, "/data": 42528,
                 str(big): 42000, "/home/hermes": 4258}


def run(tmp_path, *args):
    import json
    b = tmp_path / "bin"
    b.mkdir(exist_ok=True)
    (b / "df").write_text(FAKE_DF)
    (b / "df").chmod(0o755)
    env = dict(os.environ, PATH=str(b) + os.pathsep + os.environ["PATH"],
               FAKE_MOUNTS=json.dumps(mounts(tmp_path)[1]))
    return subprocess.run(["bash", str(SCRIPT), "--preflight", *args], capture_output=True, text=True, env=env)


def test_small_var_is_refused_and_a_partition_is_suggested(tmp_path):
    r = run(tmp_path, "--tls-ip", "192.0.2.10")
    assert r.returncode == 3
    assert "[FAIL] /var/lib/vigicortex: 893 MB free" in r.stdout
    assert "[hint] /data has 42528 MB free: add  --data-dir /data/vigicortex" in r.stdout
    assert "partition /var: 893 MB free" in r.stdout and "<- data" in r.stdout


def test_data_dir_on_the_big_partition_passes_the_space_check(tmp_path):
    big = mounts(tmp_path)[0]
    r = run(tmp_path, "--tls-ip", "192.0.2.10", "--data-dir", f"{big}/vigicortex")
    assert f"[ok  ] {big}/vigicortex: 42000 MB free" in r.stdout
    assert "[hint]" not in r.stdout
    assert f"partition {big}: 42000 MB free, 50% used <- data" in r.stdout


def test_hostname_given_to_tls_ip_is_refused_with_help(tmp_path):
    r = run(tmp_path, "--tls-ip", "hub-01")
    assert r.returncode == 3
    assert "[FAIL] --tls-ip 'hub-01' is not an IP address" in r.stdout
    assert "--tls-name hub-01" in r.stdout


def test_forbidden_data_dirs(tmp_path):
    for bad in ("/home/hermes/vc", "/tmp/vc", "relative/vc"):
        r = run(tmp_path, "--tls-ip", "192.0.2.10", "--data-dir", bad)
        assert r.returncode == 3 and "data directory" in r.stdout, bad


def test_options_are_remembered_and_read_without_a_shell(tmp_path, monkeypatch):
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "install.conf").write_text("# saved\nTLS_IP=192.0.2.10\nTLS_NAME=hub-01\n"
                                      "TLS_IP=$(touch /tmp/pwned-vc)\nTLS_NAME=a;b\n")
    monkeypatch.setenv("VC_TEST_ETC", str(etc))
    r = run(tmp_path)
    assert "options remembered in" in r.stdout and "--tls-ip 192.0.2.10 --tls-name hub-01" in r.stdout
    assert "pwned" not in r.stdout and not os.path.exists("/tmp/pwned-vc")
    r = run(tmp_path, "--tls-ip", "192.0.2.20")                  # explicit options win
    assert "options remembered" not in r.stdout
