"""Tests de cve_data.py — couche données ST (fetch/compact/swap/veille).

Unit tests hors réseau (fetch injecté) + un test d'intégration sur le VRAI ST
(90 Mo, SKIP si le fichier local n'est pas présent).
"""
from __future__ import annotations

import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cve_data  # noqa: E402

# ST brut minimal (2 sources, 2 suites + sid à jeter) pour les tests hors réseau.
RAW = {
    "nginx": {
        "CVE-2009-2629": {
            "releases": {
                "bookworm": {"status": "resolved", "fixed_version": "0.7.61-3",
                              "repositories": {"bookworm": "1.22.1-9+deb12u9",
                                                "bookworm-security": "1.22.1-9+deb12u10"}},
                "trixie": {"status": "resolved",
                            "repositories": {"trixie": "1.24.0-2",
                                              "trixie-security": "1.24.0-3"}},
                "sid": {"status": "open", "repositories": {}},
            }
        }
    },
    "linux": {
        "CVE-2003-1604": {
            "releases": {
                "bookworm": {"status": "resolved",
                             "repositories": {"bookworm": "6.1.176-1",
                                               "bookworm-security": "6.1.192-2"}}
            }
        }
    },
}


def test_age_absent(tmp_path):
    assert cve_data.age_s(str(tmp_path)) is None
    assert cve_data.is_fresh(str(tmp_path)) is False


def test_age_fresh_and_stale(tmp_path):
    d = str(tmp_path)
    r = cve_data.refresh(d, fetch=lambda url: RAW)
    assert r["status"] == "refreshed"
    assert cve_data.is_fresh(d) is True
    # rend le cache stale (mtime ancien)
    old = time.time() - (2 * cve_data.DEFAULT_MAX_AGE_S)
    os.utime(cve_data.st_compact_path(d), (old, old))
    age = cve_data.age_s(d)
    assert age is not None and age > cve_data.DEFAULT_MAX_AGE_S
    assert cve_data.is_fresh(d) is False
    assert cve_data.is_fresh(d, max_age_s=3 * cve_data.DEFAULT_MAX_AGE_S) is True


def test_refresh_writes_compact_and_meta(tmp_path):
    d = str(tmp_path)
    r = cve_data.refresh(d, fetch=lambda url: RAW)
    assert r["status"] == "refreshed" and r["sources"] == 2
    compact = json.load(open(cve_data.st_compact_path(d)))
    assert set(compact) == {"nginx", "linux"}
    # suites enrôlées uniquement (sid jeté)
    assert set(compact["nginx"]["CVE-2009-2629"]) == {"bookworm", "trixie"}
    assert compact["nginx"]["CVE-2009-2629"]["bookworm"]["sec"] == "1.22.1-9+deb12u10"
    assert compact["linux"]["CVE-2003-1604"]["bookworm"]["sec"] == "6.1.192-2"
    meta = json.load(open(cve_data.st_meta_path(d)))
    assert meta["suites"] == list(cve_data.DEFAULT_SUITES)
    # swap atomique : aucun .tmp résiduel
    assert not [f for f in os.listdir(cve_data._dir(d)) if f.endswith(".tmp")]


def test_refresh_fresh_no_fetch(tmp_path):
    d = str(tmp_path)
    calls = []
    cve_data.refresh(d, fetch=lambda url: (calls.append(1), RAW)[1])
    r = cve_data.refresh(d, fetch=lambda url: (calls.append(1), RAW)[1])
    assert r["status"] == "fresh"
    assert len(calls) == 1  # le 2e refresh ne re-fetch PAS


def test_refresh_error_keeps_existing_cache(tmp_path):
    d = str(tmp_path)
    cve_data.refresh(d, fetch=lambda url: RAW)
    good = cve_data.st_compact_path(d)
    # fetch cassé + cache stale → statut error, cache EXISTANT intact
    old = time.time() - 10 * cve_data.DEFAULT_MAX_AGE_S
    os.utime(good, (old, old))

    def boom(url):
        raise OSError("réseau mort")

    r = cve_data.refresh(d, fetch=boom)
    assert r["status"] == "error" and r["stale"] is True
    # non réécrit (le fetch n'a pas touché le cache) : toujours stale
    age = cve_data.age_s(d)
    assert age is not None and age > 9 * cve_data.DEFAULT_MAX_AGE_S
    assert cve_data.load_compact(d) is not None


def test_load_compact_absent(tmp_path):
    assert cve_data.load_compact(str(tmp_path)) is None


def test_integration_real_st():
    """Compacte le VRAI ST (90 Mo) : le compact est nettement plus petit,
    porte le kernel bookworm, et un paquet typique. SKIP si pas de fichier local.
    """
    import pytest
    real = os.environ.get("VIGICORTEX_TEST_ST_FILE", "")
    if not real or not os.path.exists(real):
        pytest.skip("ST local absent (VIGICORTEX_TEST_ST_FILE — test d'intégration local)")
    with open(real) as f:
        raw = json.load(f)

    import tempfile
    with tempfile.TemporaryDirectory() as d:
        t0 = time.time()
        r = cve_data.refresh(d, fetch=lambda url: raw)
        dt = time.time() - t0
        assert r["status"] == "refreshed"
        # le compact porte le kernel + nginx (bookworm)
        compact = json.load(open(cve_data.st_compact_path(d)))
        assert "linux" in compact and "nginx" in compact
        assert compact["linux"]["CVE-2003-1604"]["bookworm"]["sec"] == "6.1.192-2"
        # le compact est nettement plus petit que le ST brut (86-90 Mo)
        raw_size = os.path.getsize(real)
        compact_size = os.path.getsize(cve_data.st_compact_path(d))
        assert compact_size < raw_size * 0.5, (
            f"compact {compact_size} >= ST {raw_size} / 2 — filtrage inopérant")
        print(f"\n[integration] ST {raw_size/1e6:.1f} Mo → compact "
              f"{compact_size/1e6:.1f} Mo en {dt:.1f}s, "
              f"{r['sources']} sources")
