"""Unit tests for vuls_normalize — normalisation d'un ScanResult Vuls brut
(format JSON du serveur Vuls, jsonVersion 4) vers le schéma digest
{host, vulns: [{id, cvss, severity, package, installed, fixed, fixedState}]}.

Les fixtures reprennent la structure réelle du POST /vuls vérifié le
2026-11-12 (ubuntu 24.04, 4494 CVEs, cveContents multi-sources).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from vuls_normalize import normalize_vuls_scan, pick_cvss  # noqa: E402


def _scan(server="vm-test", cves=None, packages=None):
    return {
        "jsonVersion": 4,
        "serverName": server,
        "family": "ubuntu",
        "release": "24.04",
        "packages": packages or {},
        "scannedCves": cves or {},
        "errors": [],
        "warnings": [],
    }


def test_empty_input():
    assert normalize_vuls_scan(None) == {"host": None, "vulns": []}
    assert normalize_vuls_scan({}) == {"host": None, "vulns": []}
    assert normalize_vuls_scan([]) == {"host": None, "vulns": []}


def test_single_cve_single_pkg():
    scan = _scan(
        cves={
            "CVE-2024-1234": {
                "cveContents": {
                    "nvd": [{"cvss3Score": 8.1, "cvss3Severity": "High"}],
                },
                "affectedPackages": [
                    {"name": "nginx", "notFixedYet": False, "fixState": "fixed"},
                ],
            }
        },
        packages={"nginx": {"name": "nginx", "version": "1.18.0-2"}},
    )
    out = normalize_vuls_scan(scan)
    assert out["host"] == "vm-test"
    assert len(out["vulns"]) == 1
    v = out["vulns"][0]
    assert v["id"] == "CVE-2024-1234"
    assert v["cvss"] == 8.1
    assert v["severity"] == "high"  # minuscules, pas "High"
    assert v["package"] == "nginx"
    assert v["installed"] == "1.18.0-2"
    assert v["fixedState"] == "fixed"


def test_multi_pkg_cve():
    scan = _scan(
        cves={
            "CVE-2024-5678": {
                "cveContents": {"nvd": [{"cvss3Score": 7.5, "cvss3Severity": "High"}]},
                "affectedPackages": [
                    {"name": "linux-image-6.8", "notFixedYet": True, "fixState": "unfixed"},
                    {"name": "linux-headers-6.8", "notFixedYet": True, "fixState": "unfixed"},
                ],
            }
        },
    )
    out = normalize_vuls_scan(scan)
    assert len(out["vulns"]) == 2
    assert {v["package"] for v in out["vulns"]} == {"linux-image-6.8", "linux-headers-6.8"}
    assert all(v["fixedState"] == "unfixed" for v in out["vulns"])
    assert all(v["id"] == "CVE-2024-5678" for v in out["vulns"])


def test_dedupe_across_results():
    cve = {
        "cveContents": {"nvd": [{"cvss3Score": 9.0, "cvss3Severity": "Critical"}]},
        "affectedPackages": [{"name": "sudo", "notFixedYet": True, "fixState": "unfixed"}],
    }
    out = normalize_vuls_scan([_scan(server="a", cves={"CVE-1": cve}), _scan(server="a", cves={"CVE-1": cve})])
    assert len(out["vulns"]) == 1


def test_source_priority_nvd_before_others():
    scan = _scan(
        cves={
            "CVE-2024-9999": {
                "cveContents": {
                    "jvn": [{"cvss3Score": 9.9, "cvss3Severity": "Critical"}],
                    "nvd": [{"cvss2Score": 4.3, "cvss2Severity": "Medium"}],
                },
                "affectedPackages": [{"name": "curl", "notFixedYet": True, "fixState": "unfixed"}],
            }
        },
    )
    out = normalize_vuls_scan(scan)
    assert out["vulns"][0]["cvss"] == 4.3  # nvd (cvss2) avant jvn (cvss3)
    assert out["vulns"][0]["severity"] == "medium"


def test_cvss2_fallback_when_no_cvss3():
    cvss, sev = pick_cvss({"nvd": [{"cvss2Score": 5.0, "cvss2Severity": "Medium"}]})
    assert cvss == 5.0
    assert sev == "medium"  # normalisée (contrat digest)


def test_no_score_anywhere():
    scan = _scan(
        cves={
            "CVE-2013-7445": {
                "cveContents": {
                    "nvd": [{"cvss3Score": 0, "cvss2Score": 0}],
                    "euvd": [{"cvss3Score": 0, "cvss2Score": 0}],
                },
                "affectedPackages": [{"name": "linux-image", "notFixedYet": True, "fixState": "deferred"}],
            }
        },
    )
    out = normalize_vuls_scan(scan)
    assert out["vulns"][0]["cvss"] is None
    assert out["vulns"][0]["severity"] is None  # le digest dérivera de cvss → unknown
    assert out["vulns"][0]["fixedState"] == "deferred"


def test_severity_none_mapped_to_unknown():
    cvss, sev = pick_cvss({"nvd": [{"cvss3Score": 0, "cvss3Severity": "None"}]})
    # score 0 → pas de score retenu ; severity None seule → unknown
    scan = _scan(
        cves={
            "CVE-X": {
                "cveContents": {"nvd": [{"cvss3Score": 3.7, "cvss3Severity": "None"}]},
                "affectedPackages": [{"name": "pkg", "notFixedYet": True, "fixState": "unfixed"}],
            }
        },
    )
    out = normalize_vuls_scan(scan)
    assert out["vulns"][0]["severity"] == "unknown"


def test_installed_missing_from_packages():
    scan = _scan(
        cves={
            "CVE-2024-0001": {
                "cveContents": {"nvd": [{"cvss3Score": 7.0}]},
                "affectedPackages": [{"name": "ghost", "notFixedYet": True, "fixState": "unfixed"}],
            }
        },
    )
    out = normalize_vuls_scan(scan)
    assert out["vulns"][0]["installed"] is None
    assert out["vulns"][0]["fixed"] is None  # vuls2 ne fournit pas la version corrigée ici


def test_real_shaped_ubuntu():
    """Fixture miniature calquée sur la vraie réponse ubuntu 24.04 (sources
    ubuntu_api + nvd, fixState deferred sur les kernels)."""
    scan = _scan(
        server="wt-local",
        cves={
            "CVE-2026-1111": {
                "cveContents": {
                    "nvd": [{"cvss3Score": 7.8, "cvss3Severity": "High"}],
                    "ubuntu_api": [{"cvss3Score": 7.8, "cvss3Severity": "High"}],
                    "mitre": [{"cvss3Score": 7.8, "cvss3Severity": "High"}],
                },
                "affectedPackages": [
                    {"name": "linux-image-6.8.0-90-generic", "notFixedYet": True, "fixState": "deferred"},
                ],
            }
        },
        packages={
            "linux-image-6.8.0-90-generic": {"name": "linux-image-6.8.0-90-generic", "version": "6.8.0-90.91"}
        },
    )
    out = normalize_vuls_scan(scan)
    assert out["host"] == "wt-local"
    v = out["vulns"][0]
    assert v == {
        "id": "CVE-2026-1111",
        "cvss": 7.8,
        "severity": "high",
        "package": "linux-image-6.8.0-90-generic",
        "installed": "6.8.0-90.91",
        "fixed": None,
        "fixedState": "deferred",
    }


def test_vuls2_debian_fixed_in():
    """Contrat vuls2 réel (DB 15 Go) : affectedPackages = [{name, fixedIn}],
    sans fixState/notFixedYet. fixedIn alimente « fixed » ; un paquet VULNÉRABLE
    avec une fix connue → fixedState « fixed » (fix disponible, à appliquer),
    sans fix connue → « unfixed » (plus d'erreur sémantique : le paquet est
    vulnérable, « unfixed » ne veut plus dire « déjà corrigé »)."""
    scan = _scan(
        cves={
            "CVE-2023-5363": {
                "cveContents": {
                    "euvd": [{"cvss3Score": 7.5, "cvss3Severity": "High"}],
                    "debian_security_tracker": [{"cvss3Score": 0}],
                },
                "affectedPackages": [
                    {"name": "openssl", "fixedIn": "3.0.11-1~deb12u2"},
                    {"name": "libssl3", "fixedIn": "3.0.11-1~deb12u2"},
                ],
            },
            "CVE-2023-9999": {
                "cveContents": {},
                "affectedPackages": [{"name": "ghost-pkg"}],
            },
        },
        packages={
            "openssl": {"name": "openssl", "version": "3.0.11-1~deb12u1"},
            "libssl3": {"name": "libssl3", "version": "3.0.11-1~deb12u1"},
            "ghost-pkg": {"name": "ghost-pkg", "version": "1.0"},
        },
    )
    out = normalize_vuls_scan(scan)
    by_pkg = {v["package"]: v for v in out["vulns"]}
    assert by_pkg["openssl"]["fixed"] == "3.0.11-1~deb12u2"
    assert by_pkg["openssl"]["fixedState"] == "fixed"      # fix disponible
    assert by_pkg["openssl"]["severity"] == "high"
    assert by_pkg["libssl3"]["fixed"] == "3.0.11-1~deb12u2"
    # aucun fixedIn → aucune fix connue dans la DB
    assert by_pkg["ghost-pkg"]["fixed"] is None
    assert by_pkg["ghost-pkg"]["fixedState"] == "unfixed"
