"""Watchtower hub — détection CVE depuis l'inventaire de paquets poussé.

Remplace l'ancien scanner vuls côté cible. La cible ne porte AUCUN scanner,
AUCUNE clé SSH : elle pousse son inventaire de paquets (type=packages,
lecture seule, AVEC le mapping binaire→paquet source dpkg). Ce job (côté
hub, 100 % propriétaire) fait :

  1. lit data/<host>/packages.latest.json
  2. construit le ScanResult Vuls (family, release, kernel, packages +
     srcPackages — sans ce dernier, les détections Debian/Ubuntu sont
     TOUJOURS 0 car les données y sont keyées par paquet source)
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


# --- Filtrage noyau (comportement du scanner Debian de Vuls) ---------------
# Les données CVE des noyaux Debian sont keyées par le noyau EN COURS.
# Un vieux kernel installé (mais pas chargé) inonderait le rapport de CVEs
# sans incidence réelle : pour le PAQUET SOURCE du kernel, on ne garde que
# les binaires du kernel courant (linux-image-<rel>, linux-headers-<rel>).
# (Règle du scanner vuls : scanner/debian.go, runningKernelSrcPacks.)

_UBUNTU_KERNEL_FLAVORS = {
    "armadaxp", "mako", "manta", "flo", "goldfish", "joule", "raspi", "raspi2",
    "snapdragon", "allwinner", "aws", "azure", "bluefield", "dell300x", "gcp",
    "gke", "gkeop", "ibm", "iot", "laptop", "lowlatency", "kvm", "nvidia",
    "oem", "oracle", "euclid", "hwe", "riscv", "starfive", "realtime", "mtk",
}


def _rename_kernel_source(family: str, name: str) -> str:
    """Nom « normalisé » d'une source kernel (linux-signed → linux, -amd64 → …)."""
    if not name.startswith("linux-"):
        return name
    if family in ("debian", "raspbian"):
        return (name.replace("linux-signed", "linux").replace("linux-latest", "linux")
                .replace("-amd64", "").replace("-arm64", "").replace("-i386", ""))
    if family == "ubuntu":
        return name.replace("linux-signed", "linux").replace("linux-meta", "linux")
    return name


def _is_kernel_source(family: str, name: str) -> bool:
    """True si le paquet SOURCE est un noyau (règle models.IsKernelSourcePackage)."""
    if family not in ("debian", "raspbian", "ubuntu"):
        return False
    ss = _rename_kernel_source(family, name).split("-")
    if len(ss) == 1:
        return ss[0] == "linux"
    if len(ss) >= 2 and ss[0] == "linux":
        if family != "ubuntu" and ss[1] == "grsec":
            return True
        try:
            float(ss[1])
            return True
        except ValueError:
            return family == "ubuntu" and ss[1] in _UBUNTU_KERNEL_FLAVORS
    return False


def _kernel_filter(family: str, kernel: str, packages: dict, src_pkgs: dict) -> None:
    """In place : ne garde que les binaires du kernel courant pour la source
    kernel (les autres binaires kernel sortent aussi de `packages`, comme
    dans le scanner Vuls où Packages est dérivé de SrcPackages)."""
    if not kernel or not src_pkgs:
        return
    for src_name in list(src_pkgs):
        if not _is_kernel_source(family, src_name):
            continue
        keep = {f"linux-image-{kernel}", f"linux-headers-{kernel}"}
        kept = [bn for bn in src_pkgs[src_name]["binaryNames"] if bn in keep]
        for bn in src_pkgs[src_name]["binaryNames"]:
            if bn not in kept:
                packages.pop(bn, None)
        if kept:
            src_pkgs[src_name]["binaryNames"] = kept
        else:
            del src_pkgs[src_name]


def build_scan_result(host: str, payload: dict) -> dict | None:
    """Inventaire poussé → ScanResult Vuls. None si OS non supporté.

    Contrat serveur (vérifié contre vuls master + DB 15 Go en prod) :
    - `packages` : binaires installés {name, version} ;
    - `srcPackages` : mapping source → binaires {name, version, binaryNames}.
      OBLIGATOIRE pour debian/ubuntu : les données CVE Debian/Ubuntu sont
      keyées par paquet SOURCE — sans ce champ, la détection renvoie
      toujours 0 CVE (silence factice, même sur une machine vulnérable).
    - Filtre noyau : la source kernel ne porte que les binaires du kernel
      courant (règle du scanner Vuls) — les vieux kernels installés ne
      polluent pas le rapport.
    """
    osi = payload.get("os") or {}
    fam = resolve_family(osi.get("id"), osi.get("id_like"))
    if not fam:
        return None
    packages: dict[str, dict] = {}
    src_pkgs: dict[str, dict] = {}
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
        src_name = p.get("source") or ""
        src_ver = p.get("srcversion") or p.get("version") or ""
        if src_name:
            entry = src_pkgs.setdefault(
                src_name,
                {"name": src_name, "version": src_ver, "arch": "", "binaryNames": []},
            )
            if name not in entry["binaryNames"]:
                entry["binaryNames"].append(name)
    kernel = osi.get("kernel") or ""
    # Sécurité contrat : binaryNames ne doit contenir QUE des binaires
    # installés (présents dans `packages`) — un nom absent ferait échouer le
    # scan entier côté serveur (vuls2 refuse un OSPackage sans name).
    for entry in src_pkgs.values():
        entry["binaryNames"] = [bn for bn in entry["binaryNames"] if bn in packages]
    _kernel_filter(fam, kernel, packages, src_pkgs)
    scan = {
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
    if src_pkgs:
        scan["srcPackages"] = src_pkgs
    return scan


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
