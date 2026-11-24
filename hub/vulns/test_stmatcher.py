"""Tests de stmatcher.py — matcheur natif ST Debian (le cœur de la tâche 1).

Cas couverts (fixture RÉEL testdata/st_debian.json) :
- kernel : installed < version security → update-available ; status open → unfixed ;
- résolution de version : paquet AU niveau security → fixed (PAS update-available) ;
- fix archive (pas de security) → update-available vers l'archive (a2ps) ;
- lignée samba/libldb2 : source-to-source → fixed, PAS faux positif ;
- bucket `undetermined` dédié ;
- source absente du ST → aucune vuln.
"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import stdata  # noqa: E402
import stmatcher  # noqa: E402
import detect  # noqa: E402

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "testdata", "st_debian.json")
ST = json.load(open(FIXTURE))
COMPACT = stdata.compact_st(ST, ["bookworm"])


def _scan(packages, kernel="6.1.0-54-amd64"):
    inv = {
        "host": "h",
        "os": {"name": "Debian GNU/Linux 12", "id": "debian", "version": "12",
               "kernel": kernel},
        "packages": packages,
    }
    scan = detect.build_scan_result("h", inv)
    assert scan is not None
    return scan


def _find(vulns, cid, pkg=None):
    for v in vulns:
        if v["id"] == cid and (pkg is None or v["package"] == pkg):
            return v
    raise AssertionError(f"vuln introuvable: {cid} pkg={pkg} "
                         f"(a: {sorted({v['id'] for v in vulns})})")


def test_kernel_update_available():
    """Le tueur Trivy : le kernel résolu par le ST. inst 6.1.190-1 < sec 6.1.192-2."""
    scan = _scan([{"name": "linux-image-6.1.0-54-amd64", "version": "6.1.0-54",
                   "source": "linux", "srcversion": "6.1.190-1"}])
    vulns = stmatcher.match_debian(scan, COMPACT, "bookworm")
    v = _find(vulns, "CVE-2003-1604", "linux")
    assert v["classification"] == "update-available"
    assert v["fixed"] == "6.1.192-2"
    assert v["installed"] == "6.1.190-1"


def test_kernel_open_below_security_is_update_available():
    """Lots kernel : le fix est porté par `repositories.<suite>-security` avec
    status restant `open`. Le test fiable est le vercmp (pas le status) :
    inst 6.1.190-1 < sec 6.1.192-2 → update-available (réf. vuln-data-sources)."""
    scan = _scan([{"name": "linux-image-6.1.0-54-amd64", "version": "6.1.0-54",
                   "source": "linux", "srcversion": "6.1.190-1"}])
    vulns = stmatcher.match_debian(scan, COMPACT, "bookworm")
    assert _find(vulns, "CVE-2004-0230", "linux")["classification"] == "update-available"


def test_kernel_at_security_is_fixed():
    """Le noyau est À la version de correction → fixed (PAS update-available)."""
    scan = _scan([{"name": "linux-image-6.1.0-54-amd64", "version": "6.1.192-2",
                   "source": "linux", "srcversion": "6.1.192-2"}])
    vulns = stmatcher.match_debian(scan, COMPACT, "bookworm")
    assert _find(vulns, "CVE-2003-1604", "linux")["classification"] == "fixed"


def test_kernel_linux_signed_source_matches_st_linux():
    """Cas RÉEL (le tueur Trivy) : le paquet du noyau installé a pour source
    `linux-signed-amd64`, ABSENT du ST (qui clé le noyau sous `linux`) — le
    parcours des srcPackages ne le trouve jamais → 0 CVE kernel sans le cas
    dédié. _kernel_vulns matche le noyau EN COURS contre la série ST :
    recall kernel = 100 % (test décisif du gate)."""
    scan = _scan([
        # noyau EN COURS : binaire version = package version (6.1.190-1 < sec)
        {"name": "linux-image-6.1.0-54-amd64", "version": "6.1.190-1",
         "source": "linux-signed-amd64", "srcversion": "6.1.190-1"},
        # dernier noyau installé (= security → fixed) : ne doit PAS masquer
        # le noyau en cours
        {"name": "linux-image-amd64", "version": "6.1.192-2",
         "source": "linux-signed-amd64", "srcversion": "6.1.192-2"},
    ])
    vulns = stmatcher.match_debian(scan, COMPACT, "bookworm")
    v = _find(vulns, "CVE-2003-1604", "linux-image-6.1.0-54-amd64")
    assert v["classification"] == "update-available"
    assert v["installed"] == "6.1.190-1"
    assert v["fixed"] == "6.1.192-2"
    # aucune vuln keyée sous le source linux-signed-amd64 (absent du ST) ni en
    # double sous `linux` (le parcours principal ne le trouve pas ici)
    assert not any(v["package"] == "linux-signed-amd64" for v in vulns)
    assert sum(1 for v in vulns if v["id"] == "CVE-2003-1604") == 1


def test_version_resolution_no_fp():
    """Paquet AU niveau security → fixed ; AUCUN update-available (le bug Vuls)."""
    scan = _scan([{"name": "nginx", "version": "1.22.1-9+deb12u10",
                   "source": "nginx", "srcversion": "1.22.1-9+deb12u10"}])
    vulns = stmatcher.match_debian(scan, COMPACT, "bookworm")
    assert _find(vulns, "CVE-2009-2629")["classification"] == "fixed"
    assert [v for v in vulns if v["package"] == "nginx"
            and v["classification"] == "update-available"] == []


def test_below_security_is_update_available():
    scan = _scan([{"name": "nginx", "version": "1.22.1-9+deb12u9",
                   "source": "nginx", "srcversion": "1.22.1-9+deb12u9"}])
    vulns = stmatcher.match_debian(scan, COMPACT, "bookworm")
    v = _find(vulns, "CVE-2009-2629")
    assert v["classification"] == "update-available"
    assert v["fixed"] == "1.22.1-9+deb12u10"


def test_archive_fix_update_available():
    """a2ps : resolved, archive 1:4.14-8, pas de security → fix = archive."""
    scan = _scan([{"name": "a2ps", "version": "1:4.14-1.1",
                   "source": "a2ps", "srcversion": "1:4.14-1.1"}])
    vulns = stmatcher.match_debian(scan, COMPACT, "bookworm")
    v = _find(vulns, "CVE-2001-1593")
    assert v["classification"] == "update-available"
    assert v["fixed"] == "1:4.14-8"


def test_samba_lineage_no_fp():
    """libldb2 (source samba) : le matching source-to-source évite le FP de lignée.

    Le binaire libldb2 est d'une autre lignée (2:2.6.2+…) mais le SOURCE samba
    est au niveau security (2:4.17.12+dfsg-0+deb12u4) → fixed, pas update-available.
    """
    scan = _scan([{"name": "libldb2", "version": "2:2.6.2+samba4.17.12+dfsg-0+deb12u4",
                   "source": "samba", "srcversion": "2:4.17.12+dfsg-0+deb12u4"}])
    vulns = stmatcher.match_debian(scan, COMPACT, "bookworm")
    assert _find(vulns, "CVE-2002-1318", "samba")["classification"] == "fixed"


# --- audit lot 2 : severity réelle + « open au niveau du fix » --------------

def test_severity_from_st_urgency():
    """audit HAUT-5 : la severity est dérivée de l'urgency ST (high/medium/low
    → severity ; unimportant / not yet assigned / autre → None). cvss reste
    None (source NVD séparée) — mais la severity EST réelle, donc les
    compteurs digest et le tri notify sont alimentés."""
    scan = _scan([{"name": "bash", "version": "5.2.15-2",
                   "source": "bash", "srcversion": "5.2.15-2"}])
    vulns = stmatcher.match_debian(scan, COMPACT, "bookworm")
    assert _find(vulns, "CVE-2014-6278")["severity"] == "high"
    assert _find(vulns, "CVE-2012-3410")["severity"] == "low"
    assert _find(vulns, "CVE-2008-5374")["severity"] is None
    assert _find(vulns, "CVE-2012-6711")["severity"] is None
    assert _find(vulns, "CVE-2014-6278")["cvss"] is None


def test_kernel_severity_from_st_urgency():
    """audit HAUT-5 : le lot kernel (parcours dédié _kernel_vulns, source
    linux-signed-*) porte aussi la severity issue de l'urgency."""
    scan = _scan([{"name": "linux-image-6.1.0-54-amd64", "version": "6.1.190-1",
                   "source": "linux-signed-amd64", "srcversion": "6.1.190-1"}])
    st = {"linux": {"CVE-K-SEV": {"bookworm": {
        "status": "resolved", "sec": "6.1.192-2", "arc": "6.1.176-1",
        "fver": None, "urgency": "medium", "nodsa_reason": None}}}}
    vulns = stmatcher.match_debian(scan, st, "bookworm")
    v = _find(vulns, "CVE-K-SEV")
    assert v["package"] == "linux-image-6.1.0-54-amd64"
    assert v["severity"] == "medium"


def test_open_at_fix_version_is_not_fixed():
    """audit MOYEN-6 : status `open` + installé AU niveau de la version de
    correction → Debian n'a pas émis de DSA : PAS « fixed ». nodsa_reason
    postponed/ignored → debian-wont-fix (décision explicite de ne pas
    corriger) ; sinon → unfixed."""
    scan = _scan([{"name": "libldb2", "version": "2:2.6.2+samba4.17.12+dfsg-0+deb12u4",
                   "source": "samba", "srcversion": "2:4.17.12+dfsg-0+deb12u4"}])
    vulns = stmatcher.match_debian(scan, COMPACT, "bookworm")
    assert _find(vulns, "CVE-2026-15779", "samba")["classification"] == "debian-wont-fix"
    assert _find(vulns, "CVE-2026-58218", "samba")["classification"] == "unfixed"


def test_kernel_open_at_security_is_unfixable_release():
    """audit MOYEN-6 : le lot kernel documenté (D25 — le fix est porté en
    <suite>-security, status restant `open`) : installé au niveau security →
    unfixable-release, PAS « fixed » (et PAS « update-available »).
    Le CVE résolu (test_kernel_at_security_is_fixed) reste « fixed »."""
    scan = _scan([{"name": "linux-image-6.1.0-54-amd64", "version": "6.1.192-2",
                   "source": "linux", "srcversion": "6.1.192-2"}])
    vulns = stmatcher.match_debian(scan, COMPACT, "bookworm")
    assert _find(vulns, "CVE-2004-0230", "linux")["classification"] == "unfixable-release"
    assert _find(vulns, "CVE-2003-1604", "linux")["classification"] == "fixed"


def test_undetermined_bucket():
    scan = _scan([{"name": "adplug", "version": "2.3.3+dfsg-1",
                   "source": "adplug", "srcversion": "2.3.3+dfsg-1"}])
    vulns = stmatcher.match_debian(scan, COMPACT, "bookworm")
    assert _find(vulns, "CVE-2026-110875")["classification"] == "undetermined"


def test_source_not_in_st_no_vulns():
    scan = _scan([{"name": "somepkg", "version": "1.0-1",
                   "source": "somepkg", "srcversion": "1.0-1"}])
    assert stmatcher.match_debian(scan, COMPACT, "bookworm") == []


def test_no_srcpackages():
    """Legacy payload (sans source) : pas de srcPackages → aucune vuln native."""
    inv = {"host": "h",
           "os": {"id": "debian", "version": "12", "kernel": "6.1.0-54-amd64"},
           "packages": [{"name": "bash", "version": "5.2-2"}]}
    scan = detect.build_scan_result("h", inv)
    assert scan is not None
    assert "srcPackages" not in scan
    assert stmatcher.match_debian(scan, COMPACT, "bookworm") == []


# --- match_ubuntu (OVAL, keyé par paquet BINAIRE) ---------------------------

OVAL_COMPACT = {
    "curl": {"CVE-2024-2004": {"noble": {"sec": "8.5.0-2ubuntu10.1"}}},
    "libssl3": {"CVE-2023-38545": {"noble": {"sec": "3.0.2-0ubuntu1.9"}}},
}


def _scan_ubuntu(packages, release="24.04"):
    inv = {"host": "h",
           "os": {"name": "Ubuntu", "id": "ubuntu", "version": release,
                  "kernel": "6.8.0-40-generic"},
           "packages": packages}
    scan = detect.build_scan_result("h", inv)
    assert scan is not None
    return scan


def test_ubuntu_below_fix_is_update_available():
    scan = _scan_ubuntu([{"name": "curl", "version": "8.5.0-2ubuntu10.0",
                          "arch": "amd64"}])
    v = _find(stmatcher.match_ubuntu(scan, OVAL_COMPACT, "noble"),
              "CVE-2024-2004", "curl")
    assert v["classification"] == "update-available"
    assert v["fixed"] == "8.5.0-2ubuntu10.1"


def test_ubuntu_at_fix_is_fixed():
    scan = _scan_ubuntu([{"name": "curl", "version": "8.5.0-2ubuntu10.1",
                          "arch": "amd64"}])
    v = _find(stmatcher.match_ubuntu(scan, OVAL_COMPACT, "noble"),
              "CVE-2024-2004", "curl")
    assert v["classification"] == "fixed"


def test_ubuntu_above_fix_is_fixed():
    scan = _scan_ubuntu([{"name": "curl", "version": "8.5.0-2ubuntu10.2",
                          "arch": "amd64"}])
    v = _find(stmatcher.match_ubuntu(scan, OVAL_COMPACT, "noble"),
              "CVE-2024-2004", "curl")
    assert v["classification"] == "fixed"


def test_ubuntu_wrong_codename_no_match():
    # le paquet est keyé noble ; chercher sur focal → rien.
    scan = _scan_ubuntu([{"name": "curl", "version": "8.5.0-2ubuntu10.0",
                          "arch": "amd64"}])
    assert stmatcher.match_ubuntu(scan, OVAL_COMPACT, "focal") == []


def test_ubuntu_package_not_in_oval_no_vulns():
    scan = _scan_ubuntu([{"name": "somepkg", "version": "1.0-1", "arch": "amd64"}])
    assert stmatcher.match_ubuntu(scan, OVAL_COMPACT, "noble") == []


def test_to_normalized_fixedstate_semantics():
    """Audit D25 (24/11) : fixedState en sémantique Vuls.

    « fixed » = le correctif est APPLIQUÉ (classification == fixed).
    « unfixed » = tout le reste (update-available : correctif dispo mais
    non appliqué ; unfixable-release ; unfixed …). L'ancienne version
    posait « fixed » sur update-available — l'inverse.
    """
    vulns = [
        {"id": "CVE-F", "package": "a", "classification": "fixed"},
        {"id": "CVE-UA", "package": "b", "classification": "update-available"},
        {"id": "CVE-UF", "package": "c", "classification": "unfixable-release"},
        {"id": "CVE-WF", "package": "d", "classification": "debian-wont-fix"},
        {"id": "CVE-U", "package": "e", "classification": "unfixed"},
    ]
    norm = stmatcher.to_normalized("h", vulns)
    by_id = {v["id"]: v["fixedState"] for v in norm["vulns"]}
    assert by_id == {
        "CVE-F": "fixed",
        "CVE-UA": "unfixed",
        "CVE-UF": "unfixed",
        "CVE-WF": "unfixed",
        "CVE-U": "unfixed",
    }
    # le champ de vérité (classification) est conservé tel quel
    assert all(v["classification"] for v in norm["vulns"])
