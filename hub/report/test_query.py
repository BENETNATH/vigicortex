"""Tests du module query — interrogation ad hoc CVE (scan local + OSV)."""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import query  # noqa: E402


def _host(tmp, host, vulns=None, packages=None, os_info=None):
    hd = os.path.join(str(tmp), "data", host)
    os.makedirs(hd, exist_ok=True)
    if vulns is not None:
        with open(os.path.join(hd, "vuls.latest.json"), "w") as f:
            json.dump({"host": host, "vulns": vulns}, f)
    if packages is not None:
        with open(os.path.join(hd, "packages.latest.json"), "w") as f:
            json.dump({"host": host, "os": os_info or {}, "packages": packages}, f)
    return hd


def test_local_match(tmp_path):
    _host(tmp_path, "lab-a", vulns=[
        {"id": "CVE-2024-1111", "cvss": 9.8, "severity": "critical",
         "package": "curl", "installed": "7.88.1-1", "fixed": "7.88.1-2",
         # audit D25 (24/11) : « unfixed » — un hôte corrigé (fixedState
         # « fixed ») ne doit plus être signalé « touché » par query
         "fixedState": "unfixed"},
    ])
    _host(tmp_path, "lab-b", vulns=[
        {"id": "CVE-2024-2222", "cvss": 5.0, "severity": "medium",
         "package": "x", "installed": "1", "fixed": None, "fixedState": "unfixed"},
    ])
    dd = os.path.join(str(tmp_path), "data")
    res = query.query(dd, "cve-2024-1111", fetch_osv_fn=lambda c: None,
                      fetch_epss_fn=lambda c: None)
    assert list(res["scan"]) == ["lab-a"]
    assert res["scan"]["lab-a"][0]["package"] == "curl"
    # pas de scan match → OSV consulté (ici mock None → unreachable)
    res2 = query.query(dd, "CVE-2024-9999", fetch_osv_fn=lambda c: None,
                       fetch_epss_fn=lambda c: None)
    assert res2["osv"] == {"unreachable_or_unknown": True}


def test_osv_fallback_crosses_inventories(tmp_path):
    # CVE absente du scan local ; OSV dit : Debian:12, curl, fix 7.88.1-10+deb12u5
    _host(tmp_path, "lab-a", vulns=[], packages=[
        {"name": "curl", "version": "7.88.1-1", "source": "curl", "srcversion": "7.88.1-1"},
    ], os_info={"id": "debian", "version": "12"})
    _host(tmp_path, "lab-b", vulns=[], packages=[
        {"name": "curl", "version": "7.88.1-10+deb12u5", "source": "curl",
         "srcversion": "7.88.1-10+deb12u5"},
    ], os_info={"id": "debian", "version": "12"})
    _host(tmp_path, "lab-c", vulns=[], packages=[
        {"name": "curl", "version": "7.88.1-1", "source": "curl", "srcversion": "7.88.1-1"},
    ], os_info={"id": "ubuntu", "version": "24.04"})  # autre release : exclu
    record = {"id": "CVE-2024-1234", "summary": "bad curl", "affected": [
        {"package": {"ecosystem": "Debian:12", "name": "curl"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "7.88.1-10+deb12u5"}]}]},
    ]}
    dd = os.path.join(str(tmp_path), "data")
    res = query.query(dd, "CVE-2024-1234", fetch_osv_fn=lambda c: record,
                      fetch_epss_fn=lambda c: None)
    m = res["osv"]["matches"]
    assert set(m) == {"lab-a", "lab-b"}
    assert m["lab-a"][0]["vulnerable"] is True
    assert m["lab-b"][0]["vulnerable"] is False  # fix déjà appliquée
    text = query.render_text(res)
    assert "lab-a" in text and "VULNÉRABLE" in text
    assert "HORS scan" in text


def test_osv_matches_by_source_name(tmp_path):
    """MOYEN-7 : OSV clé les paquets par nom SOURCE (zlib, openssl, …) mais
    l'inventaire porte le binaire installé (zlib1g, libssl3, …) — le
    croisement doit matcher sur le nom binaire OU la source, sinon 0 match
    (le collector pousse déjà source/srcversion)."""
    _host(tmp_path, "lab-a", vulns=[], packages=[
        {"name": "zlib1g", "version": "1:1.3.dfsg-1", "source": "zlib",
         "srcversion": "1:1.3.dfsg-1"},
    ], os_info={"id": "debian", "version": "12"})
    _host(tmp_path, "lab-b", vulns=[], packages=[
        {"name": "libssl3", "version": "3.0.15-1~deb12u2", "source": "openssl",
         "srcversion": "3.0.15-1~deb12u2"},
    ], os_info={"id": "debian", "version": "12"})
    record = {"id": "CVE-2024-1234", "summary": "s", "affected": [
        {"package": {"ecosystem": "Debian:12", "name": "zlib"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "1:1.3.dfsg-1.1"}]}]},
        {"package": {"ecosystem": "Debian:12", "name": "openssl"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "3.0.15-1~deb12u10"}]}]},
    ]}
    dd = os.path.join(str(tmp_path), "data")
    res = query.query(dd, "CVE-2024-1234", fetch_osv_fn=lambda c: record,
                      fetch_epss_fn=lambda c: None)
    m = res["osv"]["matches"]
    # lab-a : zlib1g (source zlib) 1:1.3.dfsg-1 < fix → vulnérable
    assert m["lab-a"][0]["package"] == "zlib"
    assert m["lab-a"][0]["installed"] == "1:1.3.dfsg-1"
    assert m["lab-a"][0]["vulnerable"] is True
    # lab-b : libssl3 (source openssl) < fix → vulnérable
    assert m["lab-b"][0]["package"] == "openssl"
    assert m["lab-b"][0]["vulnerable"] is True


def test_host_dirs_excludes_internal_dirs(tmp_path):
    """HAUT-10 : analysis/ et alerts/ (dossiers internes du hub) ne sont
    jamais des cibles de l'interrogation."""
    dd = os.path.join(str(tmp_path), "data")
    for name in ("vm-a", "alerts", "analysis", "_cve"):
        os.makedirs(os.path.join(dd, name))
    assert query._host_dirs(dd) == ["vm-a"]


def test_osv_ignores_other_ecosystems(tmp_path):
    record = {"id": "CVE-2024-1234", "affected": [
        {"package": {"ecosystem": "PyPI", "name": "requests"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "2.0"}]}]},
    ]}
    aff = query._osv_affected(record)
    assert aff == []  # hors périmètre Debian/Ubuntu : jamais de devinette


def test_no_inventory_degrades_silently(tmp_path):
    dd = os.path.join(str(tmp_path), "data")
    os.makedirs(dd, exist_ok=True)
    res = query.query(dd, "CVE-2024-1234", fetch_osv_fn=lambda c: None,
                      fetch_epss_fn=lambda c: None)
    assert res["scan"] == {}
    assert res["osv"] == {"unreachable_or_unknown": True}


def test_query_imports_urllib_parse_explicit():
    """MOYEN-7 : query.py importe `urllib.parse` EXPLICITEMENT (l'import
    implicite via urllib.request est un anti-pattern — il casse si l'import
    de urllib.request disparaît) et ne le laisse pas en import caché."""
    import inspect
    src = inspect.getsource(query)
    assert "import urllib.parse" in src


def test_epss_enrichment_best_effort(tmp_path):
    _host(tmp_path, "lab-a", vulns=[
        {"id": "CVE-2024-1111", "cvss": 9.8, "severity": "critical",
         "package": "curl", "installed": "1", "fixed": "2", "fixedState": "unfixed"},
    ])
    dd = os.path.join(str(tmp_path), "data")
    res = query.query(dd, "CVE-2024-1111", fetch_osv_fn=lambda c: None,
                      fetch_epss_fn=lambda c: {"epss": 0.44, "percentile": 0.97})
    assert res["epss"] == {"epss": 0.44, "percentile": 0.97}
    text = query.render_text(res)
    assert "EPSS" in text
