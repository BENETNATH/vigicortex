"""install-hub.sh preflight, with a fake `df` reproducing a real hub (small /var, big /data)."""

import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "deploy" / "install-hub.sh"

FAKE_DF = r"""#!/usr/bin/env python3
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
"""


def mounts(tmp_path):
    big = (
        tmp_path / "data"
    )  # stands for the real /data partition (must exist for the path walk)
    big.mkdir(exist_ok=True)
    return big, {
        "/": 3500,
        "/var": 900,
        "/home": 2800,
        "/tmp": 300,
        "/boot": 500,
        "/data": 42500,
        str(big): 42000,
        "/home/user": 4258,
    }


def run(tmp_path, *args):
    import json

    b = tmp_path / "bin"
    b.mkdir(exist_ok=True)
    (b / "df").write_text(FAKE_DF)
    (b / "df").chmod(0o755)
    env = dict(
        os.environ,
        PATH=str(b) + os.pathsep + os.environ["PATH"],
        FAKE_MOUNTS=json.dumps(mounts(tmp_path)[1]),
        VC_DISABLE_FEEDS="1",
    )  # offline suite
    return subprocess.run(
        ["bash", str(SCRIPT), "--preflight", *args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def test_small_var_is_refused_and_a_partition_is_suggested(tmp_path):
    r = run(tmp_path, "--tls-ip", "192.0.2.10")
    assert r.returncode == 3
    assert "[FAIL] /var/lib/vigicortex: 900 MB free" in r.stdout
    assert (
        "[hint] /data has 42500 MB free: add  --data-dir /data/vigicortex" in r.stdout
    )
    assert "partition /var: 900 MB free" in r.stdout and "<- data" in r.stdout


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
    for bad in ("/home/user/vc", "/tmp/vc", "relative/vc"):
        r = run(tmp_path, "--tls-ip", "192.0.2.10", "--data-dir", bad)
        assert r.returncode == 3 and "data directory" in r.stdout, bad


def test_options_are_remembered_and_read_without_a_shell(tmp_path, monkeypatch):
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "install.conf").write_text(
        "# saved\nTLS_IP=192.0.2.10\nTLS_NAME=hub-01\n"
        "TLS_IP=$(touch /tmp/pwned-vc)\nTLS_NAME=a;b\n"
    )
    monkeypatch.setenv("VC_TEST_ETC", str(etc))
    r = run(tmp_path)
    assert (
        "options remembered in" in r.stdout
        and "--tls-ip 192.0.2.10 --tls-name hub-01" in r.stdout
    )
    assert "pwned" not in r.stdout and not os.path.exists("/tmp/pwned-vc")
    r = run(tmp_path, "--tls-ip", "192.0.2.20")  # explicit options win
    assert "options remembered" not in r.stdout


# ------------------------------------------------- vigicortex-update: signed release tags
# The generated wrapper is materialized and run against fake `git` / `id` on PATH; the fake git
# records every call, so a test can tell whether the checkout was ever moved.

FAKE_GIT = r"""#!/usr/bin/env python3
import os, sys
a = sys.argv[1:]
while a and a[0] in ("-c", "-C"):
    a = a[2:]
cmd = a[0] if a else ""
st = os.environ["FAKE_GIT_STATE"]
with open(os.environ["FAKE_GIT_CALLS"], "a") as f:
    f.write(" ".join(a) + "\n")
if cmd == "merge":
    open(st, "w").write("merged")
elif cmd == "rev-parse":
    moved = a[1] != "HEAD" or os.path.exists(st)
    print(os.environ["FAKE_HEAD_NEW" if moved else "FAKE_HEAD_OLD"])
elif cmd == "tag":
    print(os.environ.get("FAKE_TAGS", ""))
elif cmd == "verify-tag":
    sys.exit(int(os.environ.get("FAKE_VERIFY_RC", "0")))
elif cmd == "log":
    print(" ".join(a))
sys.exit(0)
"""
FAKE_ID = '#!/bin/sh\n[ "$1" = "-u" ] && { echo 0; exit 0; }\nexec /usr/bin/id "$@"\n'


def materialize_update_wrapper(tmp_path):
    """The exact vigicortex-update wrapper install-hub.sh writes, $SRC pointed at a stub tree."""
    text = SCRIPT.read_text()
    mark = "cat > /usr/local/bin/vigicortex-update <<UPD\n"
    start = text.index(mark) + len(mark)
    body = text[start : text.index("\nUPD\n", start)]
    src = tmp_path / "src"
    (src / "deploy").mkdir(parents=True)
    stub = src / "deploy" / "install-hub.sh"
    stub.write_text("#!/bin/sh\necho INSTALL-RAN\n")
    stub.chmod(0o755)
    w = tmp_path / "vigicortex-update"
    w.write_text(body.replace("\\$", "$").replace("$SRC", str(src)))
    w.chmod(0o755)
    return w


def run_update_wrapper(tmp_path, **env):
    """One run of the wrapper; the fake checkout state persists across runs in tmp_path."""
    w = (
        materialize_update_wrapper(tmp_path)
        if not (tmp_path / "vigicortex-update").exists()
        else tmp_path / "vigicortex-update"
    )
    b = tmp_path / "bin"
    b.mkdir(exist_ok=True)
    for name, text in (("git", FAKE_GIT), ("id", FAKE_ID)):
        (b / name).write_text(text)
        (b / name).chmod(0o755)
    calls = tmp_path / "git-calls"
    calls.write_text("")
    e = dict(os.environ)
    e.update(
        PATH=str(b) + os.pathsep + os.environ["PATH"],
        FAKE_GIT_STATE=str(tmp_path / "gitstate"),
        FAKE_GIT_CALLS=str(calls),
        FAKE_HEAD_OLD="1111111111111",
        FAKE_HEAD_NEW="2222222222222",
        FAKE_TAGS="v9.9.9",
    )
    e.update(env)
    r = subprocess.run(
        ["sh", str(w)], capture_output=True, text=True, env=e, check=False
    )
    return SimpleNamespace(
        returncode=r.returncode,
        stdout=r.stdout,
        stderr=r.stderr,
        git=calls.read_text().splitlines(),
    )


def merged(r):
    return any(c.startswith("merge ") for c in r.git)


def test_update_wrapper_config_verifies_signed_tags():
    """The generated wrapper verifies the release tag BEFORE merging, honours
    VC_REQUIRE_SIGNED_TAG (the refusal covers the no-tag case too), and keeps the --ff-only guard."""
    text = SCRIPT.read_text()
    assert "git verify-tag" in text and "VC_REQUIRE_SIGNED_TAG" in text
    assert "merge --ff-only" in text


def test_update_wrapper_proceeds_when_the_tag_verifies(tmp_path):
    r = run_update_wrapper(tmp_path, FAKE_VERIFY_RC="0", VC_REQUIRE_SIGNED_TAG="1")
    out = r.stdout + r.stderr
    assert r.returncode == 0 and "signature verified" in out and "INSTALL-RAN" in out
    assert "2222222222222" in r.stdout  # the resolved revision is logged
    verify = next(i for i, c in enumerate(r.git) if c.startswith("verify-tag"))
    move = next(i for i, c in enumerate(r.git) if c.startswith("merge "))
    assert verify < move  # checked before applied


@pytest.mark.parametrize("tags,rc", [("v9.9.9", "1"), ("", "0")])
def test_update_wrapper_refuses_an_unverified_revision_when_required(
    tmp_path, tags, rc
):
    """A bad tag or no tag at all: nothing is applied, and the next run refuses again."""
    for _ in range(2):
        r = run_update_wrapper(
            tmp_path, FAKE_TAGS=tags, FAKE_VERIFY_RC=rc, VC_REQUIRE_SIGNED_TAG="1"
        )
        out = r.stdout + r.stderr
        assert r.returncode != 0 and "REFUSING" in out and "INSTALL-RAN" not in out
        assert not merged(r) and "Already up to date" not in out


def test_update_wrapper_warns_but_proceeds_by_default(tmp_path):
    r = run_update_wrapper(tmp_path, FAKE_VERIFY_RC="1")
    out = r.stdout + r.stderr
    assert r.returncode == 0 and "WARNING" in out and "INSTALL-RAN" in out and merged(r)


def test_update_wrapper_untagged_revision_is_quiet_by_default(tmp_path):
    r = run_update_wrapper(tmp_path, FAKE_TAGS="")
    assert (
        r.returncode == 0
        and "WARNING" not in r.stderr
        and "INSTALL-RAN" in r.stdout
        and merged(r)
    )


def test_update_wrapper_refuses_a_revision_without_tag_when_required(tmp_path):
    """With VC_REQUIRE_SIGNED_TAG=1, an UNTAGGED revision must be refused
    (before: a WARNING let it through), and the local tree stays on the old commit."""
    r = run_update_wrapper(tmp_path, FAKE_TAGS="", VC_REQUIRE_SIGNED_TAG="1")
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "REFUSING" in out and "INSTALL-RAN" not in out


def test_update_wrapper_verifies_before_merging(tmp_path):
    """Verification happens before the tree moves — a refused tag
    leaves HEAD on the old revision (fetch ≠ merge)."""
    r = run_update_wrapper(tmp_path, FAKE_VERIFY_RC="1", VC_REQUIRE_SIGNED_TAG="1")
    assert r.returncode != 0
    # the shim makes `merge` write "merged": a refusal must never have reached it
    assert not merged(r)
