"""Données CVE focalisées — Debian Security Tracker : fetch, cache, swap, veille.

Télécharge le JSON du ST (86-90 Mo) SI le cache est stale (âge > max_age) ou
absent, le compacte aux suites enrôlées (stdata.compact_st), et le swap atomique.
Le fichier compact est ce que le matcheur lit (stmatcher.match_debian) :
bien plus petit que le ST brut (descriptions + autres releases jetées).

Politique de fraîcheur par source : chaque source a son max_age (ici ~24 h pour
le ST). La veille (watch) lit l'âge via age_s() et alerte si stale > max_age.

Pure stdlib (urllib). Le fetch est INJECTABLE (tests hors réseau / fichier local).
"""
from __future__ import annotations

import json
import os
import time
import urllib.request

from stdata import DEFAULT_SUITES, compact_st

ST_URL = "https://security-tracker.debian.org/tracker/data/json"
DEFAULT_MAX_AGE_S = 24 * 3600  # 24 h — seuil de fraîcheur du ST (réglable)
CVE_DIR = "_cve"  # dir protégé (préfixe _ : pas un host)

_FETCH_TIMEOUT_S = 600


def _dir(data_dir: str) -> str:
    return os.path.join(data_dir, CVE_DIR)


def st_compact_path(data_dir: str) -> str:
    return os.path.join(_dir(data_dir), "st.json")


def st_meta_path(data_dir: str) -> str:
    return os.path.join(_dir(data_dir), "st.meta.json")


def _now() -> float:
    return time.time()


def age_s(data_dir: str, now: float | None = None) -> float | None:
    """Âge (s) du cache compact ; None s'il est absent."""
    p = st_compact_path(data_dir)
    if not os.path.exists(p):
        return None
    now = now if now is not None else _now()
    return max(0.0, now - os.path.getmtime(p))


def is_fresh(data_dir: str, max_age_s: float = DEFAULT_MAX_AGE_S,
             now: float | None = None) -> bool:
    """True si le cache est présent et plus récent que max_age."""
    age = age_s(data_dir, now)
    return age is not None and age <= max_age_s


def _atomic_write_json(path: str, obj) -> None:
    """Écrit atomique : temp + os.replace (jamais de fichier partiel)."""
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w") as f:
        json.dump(obj, f)
    os.replace(tmp, path)


def _fetch_default(url: str, timeout_s: int = _FETCH_TIMEOUT_S):
    """Télécharge le ST JSON (défaut, réseau). Injecté dans les tests."""
    req = urllib.request.Request(url, headers={"User-Agent": "vigicortex-cve/1.0"})
    with urllib.request.urlopen(req, timeout=timeout_s) as r:
        return json.loads(r.read().decode("utf-8"))


def refresh(data_dir: str, suites: tuple | list | None = None,
            max_age_s: float = DEFAULT_MAX_AGE_S, fetch=None,
            now: float | None = None) -> dict:
    """Re-fetch + compact + swap si stale/absent. Retourne un statut lisible.

    - fetch : callable(url)->dict (le ST brut) ; défaut = _fetch_default.
    - Retour : {status: fresh|refreshed|error, age_s, stale, sources?, error?}.
      En cas d'erreur de fetch, le cache existant n'est PAS touché (on continue
      à servir le dernier bon, même stale — le scan reste possible).
    """
    suites = tuple(suites) if suites else DEFAULT_SUITES
    now = now if now is not None else _now()
    age = age_s(data_dir, now)
    stale = age is None or age > max_age_s
    if not stale:
        return {"status": "fresh", "age_s": age, "stale": False}
    try:
        fetcher = fetch or _fetch_default
        raw = fetcher(ST_URL)
        if not isinstance(raw, dict) or not raw:
            raise ValueError("ST brut vide ou mal formé")
        compact = compact_st(raw, suites)
        _atomic_write_json(st_compact_path(data_dir), compact)
        _atomic_write_json(st_meta_path(data_dir), {
            "source_url": ST_URL,
            "suites": list(suites),
            "max_age_s": max_age_s,
            "fetched_at": now,
            "sources": len(compact),
        })
        return {"status": "refreshed", "age_s": 0.0, "stale": False,
                "sources": len(compact)}
    except Exception as e:  # noqa: BLE001 — on ne casse pas le scan sur un fetch
        return {"status": "error", "age_s": age, "stale": True, "error": str(e)}


def load_compact(data_dir: str):
    """Le ST compact en cache (dict) ; None si absent/corrompu."""
    p = st_compact_path(data_dir)
    try:
        with open(p) as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None
