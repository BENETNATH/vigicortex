#!/usr/bin/env python3
"""VigiCortex — interrogation ad hoc : « qui est touché par CVE-XXXX-YYYY ? ».

Répond à la question opérateur SANS attendre le cycle 15 min du pipeline
(collecte → detect.py → Vuls → analyse). Deux chemins, dans l'ordre :

  1. SCAN LOCAL (toujours) : les résultats du dernier scan Vuls de chaque
     cible (data/<host>/vuls.latest.json, schéma vuls_normalize). C'est la
     réponse faisant autorité — triage Debian-aware déjà appliqué en amont.

  2. FALLBACK OSV (si la CVE est absente du scan local, ou pour le croiser) :
     la DB CVE du hub (vuls-nightly) se rafraîchit ≤ 6 h — une CVE publiée ce
     matin peut y être absente. On interroge l'API OSV (api.osv.dev) pour la
     CVE précise, on extrait les paquets/versions corrigés Debian/Ubuntu, et
     on les croise avec les inventaires locaux (data/<host>/packages.latest.
     json, à jour à ≤ 15 min) via la comparaison de versions Debian
     (analyze.vercmp — policy 7.1.16). Le résultat est marqué « hors scan ».

  3. Enrichissement EPSS (best effort, jamais bloquant) : probabilité
     d'exploitation dans les 30 jours — hiérarchise la réponse.

Pure stdlib (urllib). Lecture seule sur le data-dir. Chaque hôte dégrade en
status ('no-inventory', 'unsupported-os', 'osv-unreachable') sans jamais
lever : une question mal posée ne doit pas faire échouer la commande.

Usage :
  query.py CVE-2024-1234 --data-dir /opt/vigicortex/hub/data [--json] [--no-osv]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.parse  # noqa: F401  (écosystème OSV — explicite, audit MOYEN-7)
import urllib.request
from datetime import datetime, timezone

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_HERE, "..", "analysis"))

from analyze import is_target_dir, vercmp  # noqa: E402  # prédicat cible + vercmp Debian

DEFAULT_OSV_URL = "https://api.osv.dev/v1/vulns"
DEFAULT_EPSS_URL = "https://api.first.org/data/v1/epss"
OSV_TIMEOUT_S = 15
EPSS_TIMEOUT_S = 10

# Écosystèmes OSV couverts (parc Debian/Ubuntu — D23) : autre écosystème =
# pas de croisement local (on ne devine jamais).
_DEBIAN_ECOSYSTEM = "Debian"
_UBUNTU_ECOSYSTEM = "Ubuntu"


def _read_json(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None


def _host_dirs(data_dir: str) -> list[str]:
    out = []
    for name in sorted(os.listdir(data_dir)):
        p = os.path.join(data_dir, name)
        if os.path.isdir(p) and is_target_dir(name):
            out.append(name)
    return out


# ------------------------------------------------------------- scan local ----
def local_matches(data_dir: str, cve: str) -> dict[str, list[dict]]:
    """Par hôte : les entrées du dernier scan Vuls correspondant à la CVE.

    Audit D25 (24/11) : une entrée « classification == fixed » ne compte
    PAS comme « touché » — l'hôte est corrigé (le champ de vérité du
    matcheur natif). Sans ce filtre, l'hôte serait signalé à tort et le
    fallback OSV sauté pour des CVE déjà corrigées.
    """
    out: dict[str, list[dict]] = {}
    for host in _host_dirs(data_dir):
        data = _read_json(os.path.join(data_dir, host, "vuls.latest.json"))
        vulns = (data or {}).get("vulns", []) if isinstance(data, dict) else []
        hits = []
        for v in vulns:
            if not isinstance(v, dict) or (v.get("id") or "").upper() != cve.upper():
                continue
            if v.get("classification") == "fixed":
                continue
            hits.append({
                "package": v.get("package"),
                "installed": v.get("installed"),
                "fixed": v.get("fixed"),
                "fixedState": v.get("fixedState"),
                "cvss": v.get("cvss"),
                "severity": v.get("severity"),
            })
        if hits:
            out[host] = hits
    return out


# ------------------------------------------------------------------ OSV ----
def osv_fetch(cve: str, base_url: str = DEFAULT_OSV_URL,
              timeout_s: int = OSV_TIMEOUT_S) -> dict | None:
    """Record OSV de la CVE, ou None (inconnue / injoignable — best effort)."""
    url = f"{base_url.rstrip('/')}/{cve}"
    try:
        with urllib.request.urlopen(url, timeout=timeout_s) as r:
            return json.loads(r.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, ValueError):
        return None


def _osv_affected(record: dict) -> list[dict]:
    """OSV → [{ecosystem, release, package, fixed}] pour Debian/Ubuntu.

    OSV encode l'écosystème « Debian:12 » / « Ubuntu:24.04 » et les versions
    corrigées dans ranges[].events[].fixed (type ECOSYSTEM, versions au
    format dpkg — epoch et révision inclus — comparables avec vercmp).
    """
    out = []
    for aff in record.get("affected") or []:
        pkg = (aff.get("package") or {})
        eco = pkg.get("ecosystem") or ""
        family, _, release = eco.partition(":")
        if family not in (_DEBIAN_ECOSYSTEM, _UBUNTU_ECOSYSTEM) or not release:
            continue
        fixed = None
        for rng in aff.get("ranges") or []:
            if rng.get("type") != "ECOSYSTEM":
                continue
            for ev in rng.get("events") or []:
                if ev.get("fixed"):
                    fixed = ev["fixed"]
                    break
            if fixed:
                break
        out.append({"ecosystem": eco, "family": family, "release": release.strip(),
                    "package": pkg.get("name"), "fixed": fixed})
    return out


def osv_matches(data_dir: str, affected: list[dict]) -> dict[str, list[dict]]:
    """Croisement OSV × inventaires locaux (par hôte, paquet par paquet).

    Une correspondance = même paquet, même release (Debian:12 vs os.version
    « 12 »), version installée < version corrigée (vercmp). Le nom du paquet
    OSV est un nom SOURCE (zlib, openssl, …) : le croisement matche sur le
    nom binaire OU le nom source poussé par le collecteur (audit MOYEN-7 —
    l'inventaire porte zlib1g/libssl3, pas zlib/openssl). Sans version
    corrigée connue : « affected » sans borne (à vérifier).
    """
    out: dict[str, list[dict]] = {}
    for host in _host_dirs(data_dir):
        inv = _read_json(os.path.join(data_dir, host, "packages.latest.json"))
        if not isinstance(inv, dict):
            continue
        osi = inv.get("os") or {}
        os_id = (osi.get("id") or "").lower()
        os_ver = (osi.get("version") or "").strip()
        hits = []
        for a in affected:
            if a["family"].lower() != os_id or a["release"] != os_ver:
                continue
            for p in inv.get("packages") or []:
                if not isinstance(p, dict):
                    continue
                # nom binaire (curl) OU nom source (zlib → zlib1g, audit MOYEN-7)
                if p.get("name") != a["package"] and p.get("source") != a["package"]:
                    continue
                installed = p.get("version") or ""
                entry = {"package": a["package"], "installed": installed,
                         "fixed": a["fixed"], "source": "osv"}
                if a["fixed"]:
                    try:
                        entry["vulnerable"] = vercmp(installed, a["fixed"]) < 0
                    except Exception:
                        entry["vulnerable"] = None
                else:
                    entry["vulnerable"] = None  # pas de borne : à vérifier
                hits.append(entry)
        if hits:
            out[host] = hits
    return out


# ------------------------------------------------------------------ EPSS ----
def epss_fetch(cve: str, base_url: str = DEFAULT_EPSS_URL,
               timeout_s: int = EPSS_TIMEOUT_S) -> dict | None:
    """Score EPSS (probabilité d'exploitation ≤ 30 j) — best effort."""
    url = f"{base_url.rstrip('/')}?cve={urllib.parse.quote(cve)}"
    try:
        with urllib.request.urlopen(url, timeout=timeout_s) as r:
            d = json.loads(r.read().decode("utf-8"))
        row = (d.get("data") or [{}])[0]
        return {"epss": float(row.get("epss") or 0.0),
                "percentile": float(row.get("percentile") or 0.0)}
    except (urllib.error.URLError, OSError, ValueError, IndexError, KeyError):
        return None


# ------------------------------------------------------------- assemblage ----
def query(data_dir: str, cve: str, fetch_osv_fn=None, fetch_epss_fn=None) -> dict:
    """Réponse complète à « qui est touché par <cve> ? » (dict sérialisable)."""
    fetch_osv_fn = fetch_osv_fn or osv_fetch
    fetch_epss_fn = fetch_epss_fn or epss_fetch

    result = {"cve": cve.upper(),
              "generated_at": datetime.now(timezone.utc).isoformat(),
              "scan": {}, "osv": None, "epss": None}

    result["scan"] = local_matches(data_dir, cve)

    if not result["scan"]:
        record = fetch_osv_fn(cve)
        if record:
            affected = _osv_affected(record)
            result["osv"] = {
                "id": record.get("id"),
                "summary": (record.get("summary") or "")[:300],
                "affected": affected,
                "matches": osv_matches(data_dir, affected) if affected else {},
            }
        else:
            result["osv"] = {"unreachable_or_unknown": True}

    result["epss"] = fetch_epss_fn(cve)
    return result


def render_text(result: dict) -> str:
    """Rendu FR lisible (pour l'agent / email)."""
    cve = result.get("cve", "?")
    lines = [f"VIGICORTEX — {cve}", "━" * 32]

    epss = result.get("epss")
    if epss:
        lines.append(f"EPSS : {epss['epss'] * 100:.1f} % d'exploitation ≤ 30 j "
                     f"(percentile {epss['percentile'] * 100:.0f} %)")

    scan = result.get("scan") or {}
    if scan:
        lines.append("")
        lines.append(f"Scan local (dernier Vuls) : {len(scan)} hôte(s) touché(s)")
        for host, hits in sorted(scan.items()):
            for h in hits:
                fix = f" → fix {h['fixed']}" if h.get("fixed") else " (pas de fix connue)"
                lines.append(f"  {host} : {h.get('package')} {h.get('installed') or '?'}{fix}"
                             f" [{h.get('severity') or '?'}]")
        return "\n".join(lines)

    osv = result.get("osv") or {}
    if osv.get("unreachable_or_unknown"):
        lines.append("")
        lines.append("CVE absente du dernier scan local ; OSV injoignable ou"
                     " CVE inconnue — réessayer plus tard.")
        return "\n".join(lines)

    lines.append("")
    lines.append("CVE absente du dernier scan local (DB CVE ≤ 6 h de fraîcheur)"
                 " — croisement direct OSV × inventaires (≤ 15 min) :")
    if osv.get("summary"):
        lines.append(f"  résumé : {osv['summary']}")
    matches = osv.get("matches") or {}
    if not matches:
        lines.append("  aucun hôte ne déclare de paquet affecté dans l'inventaire"
                     " — non touché a priori (sous réserve de fraîcheur).")
    else:
        for host, hits in sorted(matches.items()):
            for h in hits:
                state = "?" if h.get("vulnerable") is None else \
                        ("VULNÉRABLE" if h["vulnerable"] else "fix déjà appliquée")
                fix = f" (fix : {h['fixed']})" if h.get("fixed") else ""
                lines.append(f"  {host} : {h['package']} {h['installed']} → {state}{fix}")
    lines.append("")
    lines.append("⚠ réponse HORS scan (croisement direct) — le scan du cycle"
                 " 15 min confirmera.")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="VigiCortex — qui est touché par une CVE ? (scan local + OSV)")
    ap.add_argument("cve", help="identifiant CVE, ex. CVE-2024-1234")
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--no-osv", action="store_true",
                    help="pas de fallback OSV (scan local uniquement)")
    ap.add_argument("--json", action="store_true", help="sortie JSON (machine)")
    args = ap.parse_args(argv)

    if not os.path.isdir(args.data_dir):
        print(f"[error] data-dir introuvable : {args.data_dir}", file=sys.stderr)
        return 1
    fetch_osv = (lambda c: None) if args.no_osv else None
    result = query(args.data_dir, args.cve, fetch_osv_fn=fetch_osv)
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(render_text(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
