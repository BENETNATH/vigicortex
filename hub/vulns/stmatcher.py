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


def _sev_from_urgency(urgency) -> str | None:
    """audit HAUT-5 : urgency ST → severity (high/medium/low → homonyme).

    Le ST ne porte pas de CVSS : l'urgency EST le jugement Debian. Seules les
    urgencies high/medium/low sont mappées ; « unimportant », « not yet
    assigned » et tout le reste → None (jamais de sévérité inventée).
    """
    return {"high": "high", "medium": "medium", "low": "low"}.get(urgency)


def _major_minor(ver: str) -> str:
    """'6.1.192-2' → '6.1' (matcher la source ST du noyau par série)."""
    parts = (ver or "").split(".")
    return ".".join(parts[:2]) if len(parts) >= 2 else (ver or "")


def classify_release(status, sec, arc, inst, fver,
                     nodsa_reason=None, kernel=False) -> str:
    """Classe une CVE pour une suite (la release target) → catégorie.

    Sémantique alignée sur la référence sources de données (vuln-data-sources) :
    le TEST FIABLE est le vercmp contre la version de correction (security,
    sinon archive) ; le status sert aux buckets dédiés (wontfix / undetermined
    / removed) ET — audit MOYEN-6 — à l'état « open au niveau du fix » :
    un paquet installé à la version de correction avec status restant `open`
    n'a PAS de DSA → PAS « fixed ». Le lot kernel documenté (D25 — le fix est
    porté en `repositories.<suite>-security`, status restant `open`) est un
    `kernel` : il tombe en `unfixable-release` ; sinon `nodsa_reason`
    postponed/ignored → `debian-wont-fix` (décision explicite de ne pas
    corriger), → `unfixed` (pas encore de DSA).
    """
    if status == "removed":
        return "package-removed"
    if status in _WONTFIX or (status or "").startswith("no-dsa"):
        return "debian-wont-fix"
    if status == "undetermined":
        return "undetermined"
    # resolved / open / autre : le vercmp décide
    if sec and arc and vercmp(arc, sec) > 0:
        # archive devant la version security : la version security n'est pas une
        # correction pour cette CVE sur la release (pattern piège, cf. réf.).
        return "unfixable-release"
    fix = sec or arc
    if not fix:
        # pas de version sur la release : corrigé ailleurs (upstream / suite plus
        # récente) si un fixed_version amont existe, sinon nulle part.
        return "unfixable-release" if fver else "unfixed"
    if vercmp(inst, fix) < 0:
        if _lineage_conflict(inst, fix):
            return "fixed"  # la correction est déjà embarquée (autre lignée)
        return "update-available"
    # vercmp(inst, fix) >= 0 — audit MOYEN-6 : installé à la version de
    # correction SANS status resolved : pas de DSA, donc pas « fixed ».
    if status == "open":
        if kernel:
            return "unfixable-release"
        return "debian-wont-fix" if nodsa_reason in ("postponed", "ignored") \
            else "unfixed"
    return "fixed"


def to_normalized(host, vulns) -> dict:
    """vulns natives (sortie match_debian) → schéma vuls.latest.json.

    Ajoute fixedState en sémantique Vuls (compat schéma) : « fixed » = le
    correctif est APPLIQUÉ (installed ≥ fix), « unfixed » sinon. `classification`
    reste le champ de vérité (le digest / les alertes le lisent via
    analyze.classify_vuln, qui le respecte en priorité).

    Audit D25 (24/11) : la sémantique était INVERSÉE (« fixed » posé sur
    update-available) — et le fichier porte TOUS les CVE du tracker, y compris
    les classées « fixed » (historiquement le flux Vuls ne posait dans le
    digest que les CVE non corrigées : les consommateurs « risques » filtrent
    donc classification == « fixed » — digest.build_report, query.local_matches).
    """
    norm = []
    for v in vulns:
        nv = dict(v)
        nv["fixedState"] = ("fixed"
                            if v.get("classification") == "fixed"
                            else "unfixed")
        norm.append(nv)
    return {"host": host, "vulns": norm}


def _kernel_vulns(scan: dict, st: dict, suite: str, seen: set) -> list[dict]:
    """Les CVEs du noyau EN COURS.

    Le ST clé le noyau sous `linux` (mainline, la série de la suite) ou
    `linux-<maj.min>` (backport), mais le paquet installé a pour source
    `linux-signed-*` (non présent au ST) : le parcours des srcPackages ne le
    trouve jamais → zéro CVE kernel sans ce cas dédié. On matche le binaire du
    noyau en cours (linux-image-<rel>) contre la série du ST (par major.minor de
    la version de correction) et on classe par vercmp — le test fiable (cf.
    réf. sources de données), qui est aussi ce que fait le scanner Debian de
    Vuls (runningKernelSrcPacks). `seen` déduplique au cas où le lot serait
    aussi reachable par un srcPackage.
    """
    running = (scan.get("runningKernel") or {}).get("release") or ""
    if not running:
        return []
    pkgs = scan.get("packages") or {}
    kb = pkgs.get(f"linux-image-{running}")
    inst = (kb or {}).get("version") or ""
    if not inst:
        return []
    mm = _major_minor(inst)
    src = None
    for s in st:
        if s != "linux" and not s.startswith("linux-"):
            continue
        cves = st.get(s)
        if not cves:
            continue
        # la version de correction est identique pour tout le lot kernel ; un
        # sample suffit pour la reconnaître par série.
        sample_sec = next((per.get(suite, {}).get("sec")
                           for per in cves.values()
                           if per.get(suite, {}).get("sec")), None)
        if sample_sec and _major_minor(sample_sec) == mm:
            src = s
            break
    if not src:
        src = "linux"
    cves = st.get(src)
    if not cves:
        return []
    # Si la source ST du noyau est déjà un srcPackage (ex. source `linux`), le
    # parcours principal de match_debian l'a déjà émise → on ne duplique pas
    # (le cas réel est source linux-signed-* : la source ST n'est PAS un
    # srcPackage, d'où la nécessité de ce cas dédié).
    if src in (scan.get("srcPackages") or {}):
        return []
    pkg = f"linux-image-{running}"
    vulns: list[dict] = []
    for cid, per in cves.items():
        r = per.get(suite)
        if not r:
            continue
        key = (cid, pkg)
        if key in seen:
            continue
        seen.add(key)
        cls = classify_release(r.get("status"), r.get("sec"), r.get("arc"),
                               inst, r.get("fver"),
                               nodsa_reason=r.get("nodsa_reason"),
                               kernel=True)
        vulns.append({
            "id": cid,
            "cvss": None,
            "severity": _sev_from_urgency(r.get("urgency")),  # audit HAUT-5
            "package": pkg,
            "installed": inst,
            "fixed": _fix(r.get("sec"), r.get("arc")),
            "classification": cls,
        })
    return vulns


def match_debian(scan: dict, st: dict, suite: str) -> list[dict]:
    """scan (build_scan_result) + ST compact → liste de vulns normalisées.

    Une vuln = {id, cvss, severity, package, installed, fixed, classification}.
    cvss reste None (source NVD séparée) ; severity = l'urgency ST mappée
    (high/medium/low → sévérité, sinon None — audit HAUT-5) : le digest la
    lit directement ou la laisse « unknown ». `package` = le nom SOURCE (le
    matching ST est keyé par source ; le kernel = source « linux »).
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
            # le lot kernel documenté (D25) = les sources linux / linux-<maj.min>
            cls = classify_release(status, r.get("sec"), r.get("arc"), inst,
                                   r.get("fver"),
                                   nodsa_reason=r.get("nodsa_reason"),
                                   kernel=src.startswith("linux"))
            vulns.append({
                "id": cid,
                "cvss": None,
                "severity": _sev_from_urgency(r.get("urgency")),  # audit HAUT-5
                "package": src,
                "installed": inst,
                "fixed": _fix(r.get("sec"), r.get("arc")),
                "classification": cls,
            })
    vulns.extend(_kernel_vulns(scan, st, suite, seen))
    return vulns


def match_ubuntu(scan: dict, oval: dict, codename: str) -> list[dict]:
    """scan (build_scan_result) + OVAL compact (Ubuntu) → vulns normalisées.

    L'OVAL est keyé par paquet BINAIRE (le nom est dans une variable) ; on
    parcourt donc scan['packages'] (binaire → version installée), PAS
    srcPackages. Le vercmp contre la version de correction (evr 'less than')
    décide : inst < sec → update-available, inst ≥ sec → fixed. (Pas de status
    côté OVAL — la version de correction EST la donnée fiable.)
    """
    vulns: list[dict] = []
    seen: set = set()
    for name, p in (scan.get("packages") or {}).items():
        inst = (p or {}).get("version") or ""
        cves = oval.get(name)
        if not cves:
            continue
        for cve, per in cves.items():
            r = per.get(codename)
            if not r:
                continue
            sec = r.get("sec")
            if not sec:
                continue
            key = (cve, name)
            if key in seen:
                continue
            seen.add(key)
            cls = "update-available" if vercmp(inst, sec) < 0 else "fixed"
            vulns.append({
                "id": cve,
                "cvss": None,
                # audit HAUT-5 : severity du <metadata> OVAL (absente dans les
                # caches anciens → None)
                "severity": r.get("sev"),
                "package": name,
                "installed": inst,
                "fixed": sec,
                "classification": cls,
            })
    return vulns
