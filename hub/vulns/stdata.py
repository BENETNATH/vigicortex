"""ST (Debian Security Tracker) — chargement + compaction du dataset CVE.

Le JSON du ST (~86 Mo) est keyé : paquet SOURCE → CVE → releases → suite.
Chaque release porte { status, repositories: {<suite>, <suite>-security},
fixed_version, urgency }. Le matcheur n'a besoin que des suites enrôlées :
compact_st filtre pour réduire le cache et accélérer le matching.

Pure stdlib.
"""
from __future__ import annotations

import json

# Suites actives (Debian). bookworm (12) + trixie (13) = les cibles ; forky/sid
# (testing/unstable) ne sont pas des releases livrées.
DEFAULT_SUITES = ("bookworm", "trixie")


def load_st(path: str) -> dict:
    """Charge le JSON du ST (fichier local / cache)."""
    with open(path) as f:
        return json.load(f)


def _suite_rel(rel: dict, suite: str) -> dict:
    """{status, sec, arc, fver, urgency, nodsa_reason} pour une suite, depuis
    une entrée CVE du ST.

    sec  = repositories.<suite>-security (version du repo security — le CHAMP
           de correction ; cf. spec D25, NI fixed_version NI l'archive).
    arc  = repositories.<suite> (archive main).
    fver = fixed_version (amont, souvent '0'/None — jamais comparé).
    urgency / nodsa_reason = le jugement Debian (audit HAUT-5 / MOYEN-6) :
    la severity est dérivée de l'urgency ; nodsa_reason distingue « Debian a
    décidé de ne pas corriger » (postponed/ignored) d'un simple « pas encore
    de DSA » (None).
    """
    repos = rel.get("repositories") or {}
    return {
        "status": rel.get("status"),
        "sec": repos.get(f"{suite}-security"),
        "arc": repos.get(suite),
        "fver": rel.get("fixed_version"),
        "urgency": rel.get("urgency"),
        "nodsa_reason": rel.get("nodsa_reason"),
    }


def compact_st(st: dict, suites: tuple | list = DEFAULT_SUITES) -> dict:
    """ST → {source: {cve: {suite: {status,sec,arc,fver}}}} pour les suites.

    N'embarque QUE les suites demandées (le ST porte toutes les releases + les
    descriptions ; on jette forky/sid et le texte). Une source sans aucune des
    suites demandées est absente du résultat.
    """
    out: dict = {}
    for src, cves in st.items():
        if not isinstance(cves, dict):
            continue
        for cid, entry in cves.items():
            if not isinstance(entry, dict):
                continue
            releases = entry.get("releases") or {}
            per_suite: dict = {}
            for suite in suites:
                rel = releases.get(suite)
                if not isinstance(rel, dict):
                    continue
                per_suite[suite] = _suite_rel(rel, suite)
            if per_suite:
                out.setdefault(src, {})[cid] = per_suite
    return out
