"""Watchtower retention — purge des données accumulées côté hub.

Ce qui s'accumule :
- data/<host>/<type>-<ts>.json : l'historique horodaté écrit par /report
  à CHAQUE push (state, packages, os, vulns — ~100 fichiers/jour/cible,
  certains de plusieurs Mo).
- le dossier results/ du serveur Vuls : un fichier par scan exécuté.

Invariants :
- <type>.latest.json, _last_report.json, baseline.json, watchtower.db ne
  sont JAMAIS touchés.
- La purge porte sur l'horodatage DU NOM de fichier (UTC) — jamais le
  mtime (non fiable : copies, redéploiements, montage).

Deux points d'appel :
- le handler /report de l'enrollment appelle prune_host_history() à chaque
  push : garantie always-on, par cible, best effort (une erreur de
  rétention ne bloque jamais un push) ;
- le timer watchtower-retention (horaire, root) appelle le CLI de ce
  fichier sur data/ + le dossier results/ Vuls (filet de sécurité, et
  seuls moyens d'atteindre un dossier root-owned).
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import sys
import time
from datetime import datetime, timezone

# state-20261113T213000Z.json[.gz] → type + horodatage UTC
_TS_RE = re.compile(r"^(?P<type>[A-Za-z0-9._-]+)-(?P<ts>\d{8}T\d{6}Z)\.json(\.gz)?$")

# Nombre de snapshots change-only Vuls (vuls-<ts>.json) conservés par cible,
# au-delà de la purge par âge (spec D25 : borné par COMPTE, pas par durée ni
# en intégralité). Le dernier + quelques changements récents suffisent pour le
# diff/audit ; le reste est borné par le compte.
VULNS_SNAPSHOT_KEEP = 5


def compress_after_days() -> float:
    """Âge (jours) au-delà duquel l'historique horodaté est compressé en
    gzip (défaut 2 — l'inventaire dpkg se compresse ~10×). Les 48 h
    récentes restent en clair (requêtes manuelles rapides), le reste
    devient de l'arche froide à coût quasi nul. WATCHTOWER_COMPRESS_DAYS
    <= 0 désactive la compression."""
    try:
        return float(os.environ.get("WATCHTOWER_COMPRESS_DAYS", "2"))
    except ValueError:
        return 2.0


def _ts_to_epoch(ts: str) -> float | None:
    # Le 'Z' (UTC) est garanti par le regex ; strptime exige de consommer la
    # chaîne entière, on le retire donc avant le parse (%Z matcherait un nom
    # de fuseau, pas le littéral).
    try:
        dt = datetime.strptime(ts[:-1], "%Y%m%dT%H%M%S")
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc).timestamp()


def default_retention_days() -> float:
    """WATCHTOWER_RETENTION_DAYS (défaut 7, aligné sur la rétention Loki)."""
    try:
        return float(os.environ.get("WATCHTOWER_RETENTION_DAYS", "7"))
    except ValueError:
        return 7.0


def prune_vulns_snapshots(host_dir: str, keep: int = VULNS_SNAPSHOT_KEEP) -> list[str]:
    """Borne les snapshots change-only Vuls par COMPTE (les `keep` plus récents).

    Complément de prune_host_history (purge par ÂGE) : même récents, on ne garde
    que `keep` fichiers vuls-<ts>.json par cible (spec D25 : borné par COMPTE,
    pas par durée ni en intégralité). Le dernier + quelques changements
    récents suffisent pour le diff/audit. Ne touche jamais vuls.latest.json
    (jamais de -<ts>). Les .json.gz (arche froide) comptent aussi.
    """
    if not os.path.isdir(host_dir):
        return []
    snaps: list[tuple[str, str, str]] = []
    for name in os.listdir(host_dir):
        m = _TS_RE.match(name)
        if not m or m.group("type") != "vuls":
            continue
        path = os.path.join(host_dir, name)
        if not os.path.isfile(path):
            continue
        snaps.append((m.group("ts"), name, path))
    if len(snaps) <= keep:
        return []
    snaps.sort(key=lambda x: x[0], reverse=True)  # les plus récents d'abord
    deleted: list[str] = []
    for _, name, path in snaps[keep:]:
        try:
            os.remove(path)
            deleted.append(name)
        except OSError:
            pass
    return deleted


def prune_host_history(host_dir: str, retention_days: float, now: float | None = None) -> list[str]:
    """Gère le cycle de vie de l'historique d'UNE cible :
    - < 2 j (WATCHTOWER_COMPRESS_DAYS) : tel quel (requêtes manuelles) ;
    - > 2 j : compressé en gzip (~10× sur les inventaires JSON) ;
    - > fenêtre de rétention : supprimé (.json comme .json.gz).
    Ne touche jamais *.latest.json ni tout autre nom. Retourne la liste des
    fichiers supprimés (la compression est silencieuse, best effort)."""
    if not os.path.isdir(host_dir):
        return []
    now = now if now is not None else time.time()
    cutoff = now - retention_days * 86400.0
    cad = compress_after_days()
    compress_at = now - cad * 86400.0 if cad > 0 else float("-inf")
    deleted: list[str] = []
    for name in os.listdir(host_dir):
        m = _TS_RE.match(name)
        if not m:
            continue
        epoch = _ts_to_epoch(m.group("ts"))
        if epoch is None:
            continue
        path = os.path.join(host_dir, name)
        if not os.path.isfile(path):
            continue
        if epoch < cutoff:
            try:
                os.remove(path)
                deleted.append(name)
            except OSError:
                pass
        elif epoch < compress_at and not name.endswith(".gz"):
            # Arche froide : gzip atomique (tmp + rename), jamais bloquant.
            try:
                with open(path, "rb") as src:
                    with gzip.open(path + ".gz.tmp", "wb") as dst:
                        dst.write(src.read())
                os.replace(path + ".gz.tmp", path + ".gz")
                os.remove(path)
            except OSError:
                try:
                    os.remove(path + ".gz.tmp")
                except OSError:
                    pass
    deleted.extend(prune_vulns_snapshots(host_dir))
    return deleted


def prune_data_dir(data_dir: str, retention_days: float, now: float | None = None) -> dict[str, list[str]]:
    """Purge l'historique de toutes les cibles de data/.
    Retourne {host: [fichiers supprimés]}."""
    deleted: dict[str, list[str]] = {}
    if not os.path.isdir(data_dir):
        return deleted
    for name in sorted(os.listdir(data_dir)):
        if name.startswith("_"):
            continue
        host_dir = os.path.join(data_dir, name)
        if not os.path.isdir(host_dir):
            continue
        d = prune_host_history(host_dir, retention_days, now)
        if d:
            deleted[name] = d
    return deleted


def prune_vuls_results(results_dir: str, retention_days: float, now: float | None = None) -> list[str]:
    """Purge le dossier results/ du serveur Vuls (un fichier par scan).
    Le nommage est celui du serveur Vuls (RFC3339) : purge par mtime,
    seules les entrées régulières (pas de sous-dossiers)."""
    if not os.path.isdir(results_dir):
        return []
    now = now if now is not None else time.time()
    cutoff = now - retention_days * 86400.0
    deleted: list[str] = []
    for name in os.listdir(results_dir):
        path = os.path.join(results_dir, name)
        if not os.path.isfile(path):
            continue
        try:
            if os.path.getmtime(path) < cutoff:
                os.remove(path)
                deleted.append(name)
        except OSError:
            pass
    return deleted


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Watchtower retention — purge des données accumulées (data/ + vuls results)")
    ap.add_argument("--data-dir", required=True, help="dossier data/ du hub")
    ap.add_argument("--vuls-results", default=None,
                    help="dossier results/ du serveur Vuls (optionnel)")
    ap.add_argument("--retention-days", type=float, default=None,
                    help="fenêtre en jours (défaut : WATCHTOWER_RETENTION_DAYS ou 7)")
    ap.add_argument("--dry-run", action="store_true",
                    help="liste sans supprimer")
    args = ap.parse_args(argv)

    retention = args.retention_days if args.retention_days is not None else default_retention_days()
    now = time.time()

    if args.dry_run:
        # Simulation : on ne supprime rien, on énumère ce qui serait purgé.
        data_del: dict[str, list[str]] = {}
        if os.path.isdir(args.data_dir):
            cutoff = now - retention * 86400.0
            for name in sorted(os.listdir(args.data_dir)):
                if name.startswith("_"):
                    continue
                host_dir = os.path.join(args.data_dir, name)
                if not os.path.isdir(host_dir):
                    continue
                hits = []
                for fn in os.listdir(host_dir):
                    m = _TS_RE.match(fn)
                    if m:
                        ep = _ts_to_epoch(m.group("ts"))
                        if ep is not None and ep < cutoff:
                            hits.append(fn)
                if hits:
                    data_del[name] = sorted(hits)
        vuls_del: list[str] = []
        if args.vuls_results and os.path.isdir(args.vuls_results):
            cutoff = now - retention * 86400.0
            vuls_del = sorted(
                n for n in os.listdir(args.vuls_results)
                if os.path.isfile(os.path.join(args.vuls_results, n))
                and os.path.getmtime(os.path.join(args.vuls_results, n)) < cutoff
            )
    else:
        data_del = prune_data_dir(args.data_dir, retention, now)
        vuls_del = prune_vuls_results(args.vuls_results, retention, now) if args.vuls_results else []

    print(json.dumps({
        "dry_run": args.dry_run,
        "retention_days": retention,
        "data_deleted": data_del,
        "vuls_results_deleted": vuls_del,
        "total_deleted": sum(len(v) for v in data_del.values()) + len(vuls_del),
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
