"""Watchtower hub — détection CVE depuis l'inventaire de paquets poussé.

Remplace l'ancien scanner vuls côté cible. La cible ne porte AUCUN scanner,
AUCUNE clé SSH : elle pousse son inventaire de paquets (type=packages,
lecture seule). Ce job (côté hub, 100 % propriétaire) fait :

  1. lit data/<host>/packages.latest.json
  2. construit le ScanResult Vuls (family, release, kernel, packages)
  3. le POSTe au serveur Vuls LOCAL (127.0.0.1, DB CVE ~15 Go) —
     la gateway n'expose plus Vuls aux cibles
  4. normalise le résultat enrichi (vuls_normalize.normalize_vuls_scan)
  5. écrit data/<host>/vuls.latest.json (schéma que le digest lit déjà)
     + un vuls-<ts>.json UNIQUEMENT si le contenu a changé (la rétention
     horaire borne le reste)

Pure stdlib (urllib) : tourne avec le venv de l'enrollment.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

# Import du normalisateur (dossier enrollment, sibling)
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "enrollment"))
from vuls_normalize import normalize_vuls_scan  # noqa: E402  # pyright: ignore[reportMissingImports]

DEFAULT_VULS_URL = "http://127.0.0.1:8791"
DEFAULT_TIMEOUT_S = 900  # un 1er run sur grand inventaire peut être long

# os-release ID (puis ID_LIKE) → famille Vuls. Volontairement conservateur :
# une famille inconnue ⇒ la cible est SANS vulns (status 'unsupported-os'),
# on ne devine jamais. Couvre debian/ubuntu (labo IGBMC) + familles courantes.
FAMILY_BY_ID = {
    "debian": "debian",
    "ubuntu": "ubuntu",
    "raspbian": "raspbian",
    "redhat": "redhat",
    "centos": "centos",
    "almalinux": "alma",
    "rocky": "rocky",
    "fedora": "fedora",
    "amazon": "amazon",
    "amzn": "amazon",
    "oracle": "oracle",
    "ol": "oracle",
    "sles": "suse.linux.enterprise.server",
    "suse": "suse.linux.enterprise.server",
    "opensuse-leap": "opensuse.leap",
    "opensuse": "opensuse",
    "alpine": "alpine",
    "gentoo": "gentoo",
    "arch": "arch",
}


def resolve_family(os_id: str | None, id_like: str | None) -> str | None:
    """Premier ID reconnu dans [ID, ID_LIKE...] → famille Vuls, sinon None."""
    cands = [os_id or ""] + [c for c in (id_like or "").split() if c]
    for c in cands:
        fam = FAMILY_BY_ID.get(c.lower())
        if fam:
            return fam
    return None


def build_scan_result(host: str, payload: dict) -> dict | None:
    """Inventaire poussé → ScanResult Vuls. None si OS non supporté."""
    osi = payload.get("os") or {}
    fam = resolve_family(osi.get("id"), osi.get("id_like"))
    if not fam:
        return None
    packages: dict[str, dict] = {}
    for p in payload.get("packages") or []:
        if not isinstance(p, dict):
            continue
        name = p.get("name")
        if not name:
            continue
        # Debian : la version dpkg contient déjà l'époque et la révision
        # (ex. « 0:1.2.3-4 ») ; le champ release Vuls reste vide.
        packages[name] = {
            "name": name,
            "version": p.get("version") or "",
            "release": "",
            "arch": "",
        }
    kernel = osi.get("kernel") or ""
    return {
        "jsonVersion": 4,
        "lang": "en",
        "serverName": host,
        "family": fam,
        "release": osi.get("version") or "",
        "container": {},
        "platform": {},
        "scannedAt": datetime.now(timezone.utc).isoformat(),
        "scanMode": "fast",
        "errors": [],
        "warnings": [],
        "scannedCves": {},
        "runningKernel": {"release": kernel, "version": kernel, "rebootRequired": False},
        "packages": packages,
    }


def post_scan(vuls_url: str, scan: dict, timeout_s: int) -> dict:
    """POST le ScanResult au serveur Vuls → résultat enrichi.
    Lève urllib.error.URLError / HTTPError si le serveur répond mal."""
    url = vuls_url.rstrip("/") + "/vuls"
    req = urllib.request.Request(
        url,
        data=json.dumps(scan).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_s) as r:
        return json.loads(r.read().decode("utf-8"))


def _read_json(path: str):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None


def detect_host(host: str, host_dir: str, vuls_url: str, timeout_s: int) -> dict:
    """Détecte une cible. Retourne un statut lisible (jamais d'exception)."""
    payload = _read_json(os.path.join(host_dir, "packages.latest.json"))
    if payload is None:
        return {"host": host, "status": "no-inventory"}
    scan = build_scan_result(host, payload)
    if scan is None:
        return {
            "host": host,
            "status": "unsupported-os",
            "os_id": (payload.get("os") or {}).get("id"),
        }
    try:
        result = post_scan(vuls_url, scan, timeout_s)
    except (urllib.error.URLError, urllib.error.HTTPError, OSError, ValueError) as e:
        return {"host": host, "status": "server-error", "error": str(e)}
    normalized = normalize_vuls_scan(result)
    latest_path = os.path.join(host_dir, "vuls.latest.json")
    existing = _read_json(latest_path)
    changed = existing != normalized
    if changed:
        # Un fichier horodaté UNIQUEMENT si le résultat a changé : la
        # rétention horaire borne le reste, et l'historique vuls ne
        # gonfle pas inutilement (les fichiers vuls sont les plus volumineux).
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        with open(os.path.join(host_dir, f"vuls-{ts}.json"), "w") as f:
            json.dump(normalized, f)
        with open(latest_path, "w") as f:
            json.dump(normalized, f)
    return {
        "host": host,
        "status": "ok",
        "vulns": len(normalized.get("vulns", [])),
        "changed": changed,
    }


def run(data_dir: str, vuls_url: str, timeout_s: int) -> list[dict]:
    results: list[dict] = []
    if not os.path.isdir(data_dir):
        return results
    for name in sorted(os.listdir(data_dir)):
        if name.startswith("_"):
            continue
        host_dir = os.path.join(data_dir, name)
        if not os.path.isdir(host_dir):
            continue
        results.append(detect_host(name, host_dir, vuls_url, timeout_s))
    return results


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Watchtower — détection CVE côté hub (inventaire poussé → serveur Vuls local)")
    ap.add_argument("--data-dir",
                    default=os.environ.get("WATCHTOWER_DATA_DIR", "/opt/watchtower/hub/data"))
    ap.add_argument("--vuls-url",
                    default=os.environ.get("WATCHTOWER_VULS_URL", DEFAULT_VULS_URL),
                    help="serveur Vuls local (défaut 127.0.0.1, jamais le réseau)")
    ap.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_S,
                    help="timeout par cible en secondes (défaut 900)")
    args = ap.parse_args(argv)

    results = run(args.data_dir, args.vuls_url, args.timeout)
    print(json.dumps({"results": results}, indent=2))
    # Échec dur seulement si le serveur Vuls est injoignable/erreur : le timer
    # relancera au tour suivant et le journal signalera le problème.
    server_errors = [r for r in results if r["status"] == "server-error"]
    return 1 if server_errors else 0


if __name__ == "__main__":
    sys.exit(main())
