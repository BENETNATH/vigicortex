"""CVE engine: version ordering, streamed feed parsing, matching buckets."""

import io
import json
from pathlib import Path

import pytest

from vigicortex import db as dbm
from vigicortex.cve import feeds
from vigicortex.cve.versions import vercmp

FIX = Path(__file__).parent / "fixtures"


@pytest.mark.parametrize(
    "a,b,expect",
    [
        ("1.0", "1.0", 0),
        ("1.0", "1.1", -1),
        ("1.0~rc1", "1.0", -1),
        ("1:0.9", "2.0", 1),
        ("1.0-1", "1.0-2", -1),
        ("5.2.15-2", "4.3-9.2", 1),
        ("1.22.1-9+deb12u9", "1.22.1-9+deb12u10", -1),
        ("2.36-9+deb12u3", "2.36-9+deb12u3", 0),
        ("3.0.2-0ubuntu1.10", "3.0.2-0ubuntu1.9", 1),
        ("1.0+b1", "1.0", 1),
        ("1.0a", "1.0", 1),
        ("1.0~~", "1.0~", -1),
    ],
)
def test_vercmp(a, b, expect):
    assert vercmp(a, b) == expect
    assert vercmp(b, a) == -expect


def test_vercmp_is_a_total_order_on_samples():
    vs = ["1.0~rc1", "1.0", "1.0+b1", "1.0-1", "1.1", "1:0.1", "2.0"]
    import itertools

    for a, b, c in itertools.permutations(vs, 3):
        if vercmp(a, b) <= 0 and vercmp(b, c) <= 0:
            assert vercmp(a, c) <= 0


@pytest.mark.parametrize("chunk", [7, 64, 4096, 1 << 20])
def test_json_stream_is_chunk_size_independent(chunk):
    text = (FIX / "st_debian.json").read_text()
    want = json.loads(text)
    got = dict(feeds.iter_json_object_items(io.StringIO(text), chunk_size=chunk))
    assert got == want


@pytest.mark.parametrize(
    "bad", ['{"a": {"b": 1}', '{"a": ', "[1,2]", '{"a": {"b": 1},,}', "", "nope"]
)
def test_json_stream_rejects_malformed(bad):
    with pytest.raises(ValueError):
        list(feeds.iter_json_object_items(io.StringIO(bad), chunk_size=4))


def test_debian_feed_is_loaded_and_swapped_atomically(tmp_path):
    db = tmp_path / "x.db"
    dbm.init(db)
    with open(FIX / "st_debian.json", encoding="utf-8") as fp:
        n = feeds.load_debian_st(db, fp, ("bookworm",))
    assert n > 100
    with dbm.reader(db) as c:
        assert c.execute("SELECT COUNT(*) FROM st_entries").fetchone()[0] == n
    # a corrupted reload must not destroy the previous good data
    with pytest.raises(ValueError):
        feeds.load_debian_st(
            db, io.StringIO('{"bash": {"CVE-1-1": {"releases": '), ("bookworm",)
        )
    with dbm.reader(db) as c:
        assert c.execute("SELECT COUNT(*) FROM st_entries").fetchone()[0] == n


def test_oval_fixtures_parse(tmp_path):
    db = tmp_path / "x.db"
    dbm.init(db)
    total = sum(
        feeds.load_oval(
            db, lambda i=i: io.BytesIO((FIX / f"oval_{i}.xml").read_bytes()), "jammy"
        )
        for i in range(3)
    )
    assert total >= 12
    with dbm.reader(db) as c:
        rows = c.execute("SELECT * FROM oval_entries").fetchall()
    assert rows and all(r["codename"] == "jammy" for r in rows)


def test_feed_download_refuses_plain_http_and_big_files(tmp_path):
    with pytest.raises(ValueError):
        feeds.download("http://example.org/feed", str(tmp_path / "f"), 1000)
    with pytest.raises(ValueError):
        feeds.download("file:///etc/passwd", str(tmp_path / "f"), 1000)


SAMPLE = [
    "0",
    "1",
    "1.0",
    "1.0~rc1",
    "1.0~~",
    "1.0~",
    "1.0+b1",
    "1.0a",
    "1.0-1",
    "1.0-1~bpo12+1",
    "1.0-1+deb12u1",
    "1.0-1+deb12u10",
    "1.0-1+deb12u9",
    "1.1",
    "1.10",
    "1.9",
    "1:0.1",
    "1:1.0-1",
    "2:0.5",
    "2.0",
    "01.0",
    "1.0.0",
    "1.0.1",
    "1.0.1a",
    "1.0.1-0ubuntu1",
    "1.0.1-0ubuntu1.1",
    "1.0.1-0ubuntu2",
    "4.17.12+dfsg-0+deb12u4",
    "2.6.2+samba4.17.12+dfsg-0+deb12u4",
    "5.2.15-2",
    "5.2.15-2+b2",
    "4.3-9.2",
    "3.0.11-1~deb12u1",
    "3.0.2-0ubuntu1.10",
    "3.0.2-0ubuntu1.9",
    "2.36-9+deb12u3",
    "1.22.1-9+deb12u10",
    "9.2p1-2+deb12u3",
    "1.0-0.1",
    "1.0-0.1~",
    "1.0+dfsg-1",
    "1.0+really1.0-1",
    "1.0.orig",
    "A1",
    "a1",
    "1_0",
    "1.0:1",
]


@pytest.mark.skipif(not __import__("shutil").which("dpkg"), reason="dpkg not available")
def test_vercmp_matches_real_dpkg_on_all_pairs():
    import itertools
    import subprocess

    pairs = [
        (a, b) for a, b in itertools.product(SAMPLE, repeat=2) if "1.0:1" not in (a, b)
    ]
    bad = []
    for a, b in pairs:

        def dp(op, a=a, b=b):
            return (
                subprocess.run(
                    ["dpkg", "--compare-versions", a, op, b],
                    capture_output=True,
                    check=False,
                ).returncode
                == 0
            )

        want = -1 if dp("lt") else (0 if dp("eq") else 1)
        if vercmp(a, b) != want:
            bad.append((a, b, want, vercmp(a, b)))
    assert not bad, bad[:10]


def test_sync_refuses_when_disk_is_low_and_keeps_old_data(tmp_path, monkeypatch):
    import shutil
    from types import SimpleNamespace

    db = tmp_path / "x.db"
    dbm.init(db)
    st = SimpleNamespace(
        db_path=db,
        data_dir=tmp_path,
        debian_suites=("bookworm",),
        ubuntu_codenames=("jammy",),
        feed_debian_url="https://x.example.org/j",
        feed_oval_base="https://x.example.org/o",
    )
    fetched = []
    monkeypatch.setattr(
        shutil,
        "disk_usage",
        lambda p: SimpleNamespace(total=1, used=1, free=100 * 2**20),
    )
    out = feeds.sync_all(st, fetch=lambda *a, **k: fetched.append(a))
    assert fetched == [] and all(
        o["status"] == "error" and "100 MB free" in o["error"] for o in out
    )
    with dbm.reader(db) as c:
        assert {
            r["name"]: r["ok"] for r in c.execute("SELECT name, ok FROM feed_meta")
        } == {"debian-st": 0, "ubuntu-jammy": 0}


def test_sync_downloads_into_data_dir_not_tmp(tmp_path, monkeypatch):
    from types import SimpleNamespace

    db = tmp_path / "x.db"
    dbm.init(db)
    st = SimpleNamespace(
        db_path=db,
        data_dir=tmp_path,
        debian_suites=("bookworm",),
        ubuntu_codenames=(),
        feed_debian_url="https://x.example.org/j",
        feed_oval_base="",
    )
    (tmp_path / "feeds-tmp").mkdir()
    (tmp_path / "feeds-tmp" / "vc-feed-stale").mkdir()  # interrupted earlier sync
    seen = []

    def fetch(url, dest, max_bytes, etag=None):
        seen.append(dest)
        import shutil

        shutil.copy(FIX / "st_debian.json", dest)
        return {"status": "ok"}

    import shutil as _sh

    monkeypatch.setattr(
        _sh, "disk_usage", lambda p: SimpleNamespace(total=1, used=1, free=10 * 2**30)
    )
    out = feeds.sync_all(st, fetch=fetch)
    assert out[0]["status"] == "refreshed"
    assert seen[0].startswith(str(tmp_path / "feeds-tmp"))
    assert list((tmp_path / "feeds-tmp").iterdir()) == []  # cleaned, stale dir removed


def test_resolved_cves_are_compared_with_their_own_fix_not_with_the_repository():
    """Regression: a host one update behind got EVERY openssl CVE ever fixed (338)."""
    from vigicortex.cve.match import classify_release as cls

    inst, repo = "3.5.4-1~deb13u1", "3.5.10-1~deb13u1"
    assert (
        cls("resolved", repo, "3.5.4-1~deb13u1", inst, "1.0.1e-2") == "fixed"
    )  # fixed long ago
    assert cls("resolved", repo, None, inst, "0") == "fixed"  # never affected
    assert (
        cls("resolved", repo, None, inst, "3.5.10-1~deb13u1") == "update-available"
    )  # the real one
    assert (
        cls("resolved", None, "3.5.4-1~deb13u1", inst, "3.5.11-1")
        == "unfixable-release"
    )  # not shipped yet
    assert cls("open", repo, None, inst, None) == "unfixed"
    assert (
        cls("open", repo, None, inst, None, nodsa_reason="postponed")
        == "debian-wont-fix"
    )
    assert cls("resolved", repo, None, repo, "3.5.10-1~deb13u1") == "fixed"


def test_match_debian_counts_only_cves_newer_than_the_installed_version():
    from vigicortex.cve.match import build_scan, match_debian

    scan = build_scan(
        "debian",
        "",
        [
            {
                "name": "libssl3t64",
                "version": "3.5.4-1~deb13u1",
                "source": "openssl",
                "srcversion": "3.5.4-1~deb13u1",
            }
        ],
    )
    rec = lambda fv: {
        "trixie": {
            "status": "resolved",
            "sec": "3.5.10-1~deb13u1",
            "arc": "3.5.4-1~deb13u1",
            "fver": fv,
            "urgency": "high",
        }
    }
    st = {"openssl": {f"CVE-2014-{i:04d}": rec("1.0.1g-1") for i in range(300)}}
    st["openssl"]["CVE-2026-0001"] = rec("3.5.10-1~deb13u1")
    v = [
        x
        for x in match_debian(scan, st, "trixie")
        if x["classification"] == "update-available"
    ]
    assert [x["id"] for x in v] == ["CVE-2026-0001"] and v[0][
        "fixed"
    ] == "3.5.10-1~deb13u1"


def test_old_cves_are_not_unfixable_when_the_archive_is_ahead_of_security():
    """Regression: CVE-2002-0639 (openssh) reported 'unfixable-release' on a current host because
    the archive version was newer than the security-repository version."""
    from vigicortex.cve.match import classify_release as cls

    assert (
        cls(
            "resolved",
            "1:10.0p1-7+deb13u1",
            "1:10.0p1-7+deb13u2",
            "1:10.0p1-7+deb13u2",
            "1:3.4p1-1",
        )
        == "fixed"
    )
