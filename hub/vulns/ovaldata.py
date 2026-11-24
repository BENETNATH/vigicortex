"""Données CVE Ubuntu — OVAL Canonical : fetch, parse, cache, swap, veille.

L'OVAL par codename (com.ubuntu.<codename>.usn.oval.xml.bz2, ~2 Mo bz2) porte
les vulns + leurs versions de correction, keyées par paquet BINAIRE (le nom est
dans une variable, pas inline). parse_oval_tree le transforme en
{pkg: {cve: {codename: {sec}}}} ; match_ubuntu (stmatcher) consomme ce compact
(vercmp inst vs sec).

Refresh par source : chaque codename est une source indépendante (son propre
fichier + son propre max_age ~24 h). En cas d'erreur de fetch, le cache
existant reste servi (le scan ne casse pas).

Pure stdlib (urllib, bzip2, xml). Le fetch est INJECTABLE (tests hors réseau).
"""
from __future__ import annotations

import bz2
import json
import os
import time
import urllib.request
import xml.etree.ElementTree as ET

_NS = "http://oval.mitre.org/XMLSchema/oval-definitions-5"
_BASE = ("https://security-metadata.canonical.com/oval/"
         "com.ubuntu.{codename}.usn.oval.xml.bz2")

OVAL_URLS = {
    "focal": _BASE.format(codename="focal"),
    "jammy": _BASE.format(codename="jammy"),
    "noble": _BASE.format(codename="noble"),
}
DEFAULT_CODENAMES = ("focal", "jammy", "noble")
DEFAULT_MAX_AGE_S = 24 * 3600  # 24 h — seuil de fraîcheur par codename
CVE_DIR = "_cve"
_FETCH_TIMEOUT_S = 300


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _d(path: str) -> str:
    return "{%s}%s" % (_NS, path)


def oval_path(data_dir: str, codename: str) -> str:
    return os.path.join(data_dir, CVE_DIR, f"oval_{codename}.json")


def parse_oval_tree(root, codename: str) -> dict:
    """OVAL XML (racine) → {pkg: {cve: {codename: {sec[, sev]}}}}.

    Trace : definition[reference CVE] → arborescence de critères
    (root = le premier <criteria> ENFANT DIRECT de la definition) →
    criterion(test_ref) → test → object(+variable nom) et
    state(evr operation='less than' = fix version). Le nom du paquet est
    dans une variable (var_ref) ou inline. Seule la branche « version < fix »
    est fiable ; une CVE sans version de correction est omise (pas de match
    fiable, cf. bucket undetermined côté ST).

    audit (durcissement du parseur) : l'arborescence est PARCOURUE, plus
    aplatie. La parité de négation est portée sur chaque feuille : un
    criterion (ou un sous-<criteria>) portant negate="true" inverse TOUTES
    ses feuilles — « not (version < fix) » = « déjà corrigé », qui n'est
    PAS une condition de vulnérabilité. Une feuille non négative est une
    condition valide quelle que soit la structure : sous AND elle est
    REQUISE, sous OR elle est une des voies menant à la vulnérabilité.
    Une definition sans <criteria> racine (ex. inventory/patch sans arbre)
    est omise.

    audit HAUT-5 : le `<severity value="…"/>` du `<metadata>` de la
    definition est porté en `sev` (absent si la definition n'en a pas —
    back-compatible avec les caches anciens déjà écrits {sec} seul).
    """
    def _children(tag):
        el = root.find(_d(tag))
        return list(el) if el is not None else []

    obj_by_id = {o.get("id"): o for o in _children("objects")}
    state_by_id = {s.get("id"): s for s in _children("states")}
    test_by_id = {t.get("id"): t for t in _children("tests")}
    var_by_id = {v.get("id"): v for v in _children("variables")}
    defs = _children("definitions")

    def var_vals(ref):
        # Audit (24/11) : un <constant_variable> peut porter PLUSIEURS
        # <value> (un avis USN qui touche plusieurs paquets) — tous sont
        # retournés (le next() initial ne gardait que le 1er).
        if not ref:
            return []
        v = var_by_id.get(ref)
        if v is None:
            return []
        return [(c.text or "").strip()
                for c in v if _local(c.tag) == "value" and (c.text or "").strip()]

    compact: dict = {}
    for d in defs:
        # Audit (24/11) : un avis USN regroupe souvent PLUSIEURS CVE —
        # toutes les <reference source="CVE"> sont retenues (le next()
        # initial ne gardait que la 1re, perdant les autres).
        cves = sorted({r.get("ref_id")
                       for r in d.iter()
                       if _local(r.tag) == "reference"
                       and r.get("source") == "CVE"
                       and r.get("ref_id")})
        if not cves:
            continue
        # audit HAUT-5 : <severity value="…"/> porté par le <metadata>
        # (absent sur certaines definitions → None)
        sev = None
        md = next((c for c in d if _local(c.tag) == "metadata"), None)
        if md is not None:
            se = next((c for c in md if _local(c.tag) == "severity"), None)
            if se is not None:
                sev = (se.get("value") or "").strip() or None
        # Parcours de l'arborescence des critères (AND/OR/negate — voir
        # docstring) : seules les feuilles NON négatives sont des
        # conditions de vulnérabilité candidates.
        root_c = next((c for c in d if _local(c.tag) == "criteria"), None)
        if root_c is None:
            continue
        conds: list = []

        def _walk(node, negated: bool) -> None:
            for child in node:
                tag = _local(child.tag)
                n = negated
                if (child.get("negate") or "false").lower() == "true":
                    n = not n
                if tag == "criterion":
                    # une feuille négative est une condition INVERTEE
                    # (ex. « not (version < fix) » = déjà corrigé) : omise
                    if not n:
                        conds.append(child)
                elif tag == "criteria":
                    # opérateur (AND par défaut / OR) : les deux structures
                    # conservent chaque feuille non négative (AND : requise,
                    # OR : alternative valide) — seule la négation change.
                    # n est local : la négation d'un enfant ne se propage
                    # PAS aux frères (parité par chemin racine → feuille).
                    _walk(child, n)

        _walk(root_c, False)
        for cri in conds:
            tst = test_by_id.get(cri.get("test_ref"))
            if tst is None:
                continue
            oc = next((c for c in tst if _local(c.tag) == "object"), None)
            sc = next((c for c in tst if _local(c.tag) == "state"), None)
            if oc is None or sc is None:
                continue
            obj = obj_by_id.get(oc.get("object_ref"))
            ste = state_by_id.get(sc.get("state_ref"))
            if obj is None or ste is None:
                continue
            # Nom(s) du paquet : attribut linux-package, ou <name> (attribut
            # ou variable — une variable peut LISTER PLUSIEURS paquets ;
            # audit 24/11 : var_vals remplace var_val, tous sont retenus)
            names: list = []
            for c in obj:
                if _local(c.tag) == "linux-package":
                    names = [c.get("name") or ""]
                    break
            if not names:
                for c in obj:
                    if _local(c.tag) == "name":
                        names = ([c.get("name")] if c.get("name")
                                 else var_vals(c.get("var_ref")))
                        break
            names = [n for n in names if n]
            if not names:
                continue
            sec = None
            for c in ste:
                if _local(c.tag) in ("evr", "version") and c.get("operation") in (
                        "less than", "less than or equal"):
                    sec = (c.text or "").strip() or None
            if not sec:
                continue
            entry = {"sec": sec}
            if sev is not None:
                entry["sev"] = sev
            # la même condition s'applique à tous les paquets de l'objet ET
            # à toutes les CVE de l'avis (USN multi-CVE — audit 24/11)
            for name in names:
                for cve in cves:
                    compact.setdefault(name, {}).setdefault(cve, {}).setdefault(
                        codename, entry)
    return compact


def age_s(data_dir: str, codename: str, now: float | None = None) -> float | None:
    """Âge (s) du cache OVAL d'un codename ; None s'il est absent."""
    p = oval_path(data_dir, codename)
    if not os.path.exists(p):
        return None
    now = now if now is not None else time.time()
    return max(0.0, now - os.path.getmtime(p))


def is_fresh(data_dir: str, codename: str,
             max_age_s: float = DEFAULT_MAX_AGE_S,
             now: float | None = None) -> bool:
    """True si le cache est présent et plus récent que max_age."""
    age = age_s(data_dir, codename, now)
    return age is not None and age <= max_age_s


def _atomic_write_json(path: str, obj) -> None:
    """Écrit atomique : temp + os.replace (jamais de fichier partiel)."""
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w") as f:
        json.dump(obj, f)
    os.replace(tmp, path)


def _fetch_default(codename: str, timeout_s: int = _FETCH_TIMEOUT_S):
    """Télécharge + décompresse + parse l'OVAL (défaut, réseau)."""
    req = urllib.request.Request(
        OVAL_URLS[codename], headers={"User-Agent": "vigicortex-cve/1.0"})
    with urllib.request.urlopen(req, timeout=timeout_s) as r:
        return ET.fromstring(bz2.decompress(r.read()))


def refresh(data_dir: str, codename: str, fetch=None,
            max_age_s: float = DEFAULT_MAX_AGE_S,
            now: float | None = None) -> dict:
    """Re-fetch + parse + swap si stale/absent. Retourne un statut lisible.

    - fetch : callable(codename)->racine XML ; défaut = _fetch_default.
    - Retour : {status: fresh|refreshed|error, age_s, stale, packages?, error?}.
      En cas d'erreur, le cache existant n'est PAS touché.
    """
    if codename not in OVAL_URLS:
        return {"status": "error", "stale": True,
                "error": f"codename inconnu : {codename}"}
    now = now if now is not None else time.time()
    age = age_s(data_dir, codename, now)
    stale = age is None or age > max_age_s
    if not stale:
        return {"status": "fresh", "age_s": age, "stale": False}
    try:
        fetcher = fetch or (lambda _c: _fetch_default(codename))
        root = fetcher(codename)
        compact = parse_oval_tree(root, codename)
        if not compact:
            raise ValueError("OVAL vide (aucune vuln parsée)")
        _atomic_write_json(oval_path(data_dir, codename), compact)
        return {"status": "refreshed", "age_s": 0.0, "stale": False,
                "packages": len(compact)}
    except Exception as e:  # noqa: BLE001 — on ne casse pas le scan sur un fetch
        return {"status": "error", "age_s": age, "stale": True, "error": str(e)}


def load_oval(data_dir: str, codename: str):
    """L'OVAL compact en cache (dict) ; None si absent/corrompu."""
    try:
        with open(oval_path(data_dir, codename)) as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None
