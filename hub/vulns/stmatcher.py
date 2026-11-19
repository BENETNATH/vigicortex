"""Matcheur CVE natif — Debian Security Tracker (remplace le POST Vuls).

Consomme le ScanResult construit par detect.build_scan_result (srcPackages keyés
par paquet SOURCE + filtre noyau) et le dataset ST compacté (stdata.compact_st),
et produit la liste des vulns normalisées, chacune portant sa `classification`.

Champ de correction d'une suite = `repositories.<suite>-security` (version du
repo security), sinon `repositories.<suite>` (archive). `fixed_version` (amont,
souvent '0') n'est JAMAIS le champ de comparaison.

Pure stdlib ; réutilise vercmp + _lineage_conflict d'analyze.py (déjà validés
contre dpkg --compare-versions).
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "analysis"))
from analyze import vercmp, _lineage_conflict  # noqa: E402  # pyright: ignore[reportMissingImports]

# Statuts du ST qui veulent dire « Debian ne corrige pas sur cette release ».
_WONTFIX = ("wontfix", "ignored", "postponed")


def _fix(sec, arc):
    """Version de correction d'une suite : security, sinon archive."""
    return sec or arc


def classify_release(status, sec, arc, inst) -> str:
    """Classe une CVE pour une suite (la release target) → catégorie.

    Sémantique du classifieur Vuls (analyze.classify_vuln), mais depuis les
    champs STRUCTURÉS du ST, pas le fixedState string.
    """
    if status == "removed":
        return "package-removed"
    if status in _WONTFIX or (status or "").startswith("no-dsa"):
        return "debian-wont-fix"
    if status == "undetermined":
        return "undetermined"
    if status == "resolved":
        if sec and arc and vercmp(arc, sec) > 0:
            # archive devant la version security : la version security n'est pas
            # une correction pour cette CVE sur la release (cas réel containerd).
            return "unfixable-release"
        fix = _fix(sec, arc)
        if not fix:
            # resolved sans version connue = corrigé sur la release.
            return "fixed"
        if vercmp(inst, fix) < 0 and not _lineage_conflict(inst, fix):
            return "update-available"
        return "fixed"
    # open / autre : non corrigé sur la release (le fix est ailleurs ou n'existe pas).
    return "unfixed"


def match_debian(scan: dict, st: dict, suite: str) -> list[dict]:
    """scan (build_scan_result) + ST compact → liste de vulns normalisées.

    Une vuln = {id, cvss, severity, package, installed, fixed, classification}.
    cvss/severity restent None pour l'instant (source NVD séparée — suive le
    spec) : le digest les dérive ou les laisse « unknown ». `package` = le nom
    SOURCE (le matching ST est keyé par source ; le kernel = source « linux »).
    """
    vulns: list[dict] = []
    seen: set = set()
    src_pkgs = scan.get("srcPackages") or {}
    for src, entry in src_pkgs.items():
        cves = st.get(src)
        if not cves:
            continue
        inst = entry.get("version") or ""
        for cid, per in cves.items():
            r = per.get(suite)
            if not r:
                continue
            key = (cid, src)
            if key in seen:
                continue
            seen.add(key)
            status = r.get("status")
            cls = classify_release(status, r.get("sec"), r.get("arc"), inst)
            fix = _fix(r.get("sec"), r.get("arc")) if status == "resolved" else None
            vulns.append({
                "id": cid,
                "cvss": None,
                "severity": None,
                "package": src,
                "installed": inst,
                "fixed": fix,
                "classification": cls,
            })
    return vulns
