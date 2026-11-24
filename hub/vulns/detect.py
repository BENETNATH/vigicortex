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
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

# Import du normalisateur (dossier enrollment, sibling)
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "enrollment"))
from vuls_normalize import normalize_vuls_scan  # noqa: E402  # pyright: ignore[reportMissingImports]
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "analysis"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "digest"))
from analyze import is_target_dir  # noqa: E402  # prédicat partagé des cibles
from digest import atomic_write_json  # noqa: E402  # écriture atomique partagée
import cve_data  # noqa: E402
import ovaldata  # noqa: E402
import stmatcher  # noqa: E402

# Release → suite/codename (cibles Debian/Ubuntu enrôlées). Maps fixes :
# Debian 12→bookworm, 13→trixie ; Ubuntu 20.04→focal, 22.04→jammy, 24.04→noble.
SUITE_BY_RELEASE = {
    "12": "bookworm",
    "13": "trixie",
    "20.04": "focal",
    "22.04": "jammy",
    "24.04": "noble",
}


def native_match(scan: dict, data_dir: str):
    """Scan → vulns natives normalisées (Debian ST + Ubuntu OVAL).

    None si la release n'est pas mappée (suite/codename inconnu) ou si le cache
    correspondant est absent (le job refresh des données doit avoir tourné).
    Debian → match_debian (ST, keyé par source) ; Ubuntu → match_ubuntu (OVAL,
    keyé par binaire).
    """
    suite = SUITE_BY_RELEASE.get(scan.get("release") or "")
    if not suite:
        return None
    family = scan.get("family") or ""
    if family == "ubuntu":
        oval = ovaldata.load_oval(data_dir, suite)  # suite = codename
        if oval is None:
            return None
        vulns = stmatcher.match_ubuntu(scan, oval, suite)
    elif family == "debian":
        st = cve_data.load_compact(data_dir)
        if st is None:
            return None
        vulns = stmatcher.match_debian(scan, st, suite)
    else:
        return None
    return stmatcher.to_normalized(scan.get("serverName"), vulns)


def _fingerprint(payload: dict) -> str:
    """Empreinte stable du payload inventaire (sha256 du JSON canonique)."""
    blob = json.dumps(payload, sort_keys=True).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


_FP_REL = "_scan.fingerprint"  # protégé (préfixe _) : non purgé


def _read_fingerprint(host_dir: str) -> str | None:
    try:
        with open(os.path.join(host_dir, _FP_REL)) as f:
            return f.read().strip()
    except OSError:
        return None


def _write_fingerprint(host_dir: str, fp: str) -> None:
    with open(os.path.join(host_dir, _FP_REL), "w") as f:
        f.write(fp + "\n")


def _write_vulns(host_dir: str, normalized: dict) -> bool:
    """Écrit vuls.latest.json + vuls-<ts>.json si le contenu a changé.
    Retourne changed (le ts n'est écrit QUE au changement : l'historique est
    borné par la rétention). Écriture atomique partagée (audit MOYEN-12) —
    jamais de fichier partiel visible par le digest/la rétention."""
    latest_path = os.path.join(host_dir, "vuls.latest.json")
    changed = _read_json(latest_path) != normalized
    if not changed:
        return False
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    atomic_write_json(os.path.join(host_dir, f"vuls-{ts}.json"), normalized)
    atomic_write_json(latest_path, normalized)
    return changed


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


def refresh_all(data_dir: str, codenames: tuple | list | None = None) -> dict:
    """Refresh les sources de données (Debian ST + OVAL par codename), par-source.

    Chaque source a son propre max_age (~24 h) et son propre cache ; une source
    en erreur de fetch garde son cache existant (stale mais servi). Retourne un
    résumé {source: statut} pour le journal (le timer de refresh l'affiche).
    """
    codenames = tuple(codenames) if codenames else ovaldata.DEFAULT_CODENAMES
    res = {"debian-st": cve_data.refresh(data_dir)}
    for cn in codenames:
        res[f"ubuntu-{cn}"] = ovaldata.refresh(data_dir, cn)
    return res


def detect_host(host: str, host_dir: str, vuls_url: str, timeout_s: int,
                engine: str = "vuls") -> dict:
    """Détecte une cible. Retourne un statut lisible (jamais d'exception).

    engine :
      - "vuls"   : Vuls → vuls.latest.json (comportement actuel, défaut).
      - "shadow" : Vuls → vuls.latest.json (référence consommée) + natif →
                   vuls-native-shadow.json (pas consommé, pour la validation).
      - "native" : natif → vuls.latest.json (cutover ; Vuls retiré).
    Le match natif est cheap (local) ; le scan-on-change saute le POST Vuls
    coûteux si l'inventaire n'a pas changé.
    """
    data_dir = os.path.dirname(os.path.abspath(host_dir))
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

    fp = _fingerprint(payload)
    native = native_match(scan, data_dir)
    latest_path = os.path.join(host_dir, "vuls.latest.json")

    if engine == "native":
        if native is None:
            return {"host": host, "status": "no-native-data",
                    "reason": "suite inconnue ou cache ST compact absent"}
        return {
            "host": host,
            "status": "ok",
            "vulns": len(native.get("vulns", [])),
            "changed": _write_vulns(host_dir, native),
            "engine": "native",
        }

    # Vuls (primary) — moteur "vuls" ou "shadow"
    reuse = (fp == _read_fingerprint(host_dir)
             and _read_json(latest_path) is not None)
    if reuse:
        normalized = _read_json(latest_path)
        changed = False
        note = "reused"
    else:
        try:
            result = post_scan(vuls_url, scan, timeout_s)
        except (urllib.error.URLError, urllib.error.HTTPError, OSError,
                ValueError) as e:
            return {"host": host, "status": "server-error", "error": str(e)}
        normalized = normalize_vuls_scan(result)
        changed = _write_vulns(host_dir, normalized)
        _write_fingerprint(host_dir, fp)
        note = "scanned"

    if engine == "shadow" and native is not None:
        # Écriture atomique (audit MOYEN-12) — le shadow est lu par l'audit
        # de validation du cutover natif.
        atomic_write_json(os.path.join(host_dir, "vuls-native-shadow.json"), native)

    nv = len(native.get("vulns", [])) if native is not None else None
    return {
        "host": host,
        "status": "ok",
        "vulns": len(normalized.get("vulns", [])),
        "changed": changed,
        "note": note,
        "native_vulns": nv,
    }


def run(data_dir: str, vuls_url: str, timeout_s: int,
        engine: str = "vuls") -> list[dict]:
    results: list[dict] = []
    if not os.path.isdir(data_dir):
        return results
    for name in sorted(os.listdir(data_dir)):
        if not is_target_dir(name):
            continue
        host_dir = os.path.join(data_dir, name)
        if not os.path.isdir(host_dir):
            continue
        results.append(detect_host(name, host_dir, vuls_url, timeout_s, engine))
    return results


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Watchtower — détection CVE côté hub "
                    "(inventaire poussé → moteur CVE : Vuls ou matcheur natif ST)")
    ap.add_argument("--data-dir",
                    default=os.environ.get("VIGICORTEX_DATA_DIR", "/opt/vigicortex/hub/data"))
    ap.add_argument("--vuls-url",
                    default=os.environ.get("VIGICORTEX_VULS_URL", DEFAULT_VULS_URL),
                    help="serveur Vuls local (défaut 127.0.0.1, jamais le réseau)")
    ap.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_S,
                    help="timeout par cible en secondes (défaut 900)")
    ap.add_argument("--engine", choices=["vuls", "shadow", "native"],
                    default=os.environ.get("VIGICORTEX_CVE_ENGINE", "vuls"),
                    help="vuls (défaut) | shadow (Vuls + natif en ombre) | "
                         "native (cutover : natif → vuls.latest.json)")
    ap.add_argument("--refresh", action="store_true",
                    help="refresh les sources de données (ST + OVAL par "
                         "codename) puis quitte — pas de détection")
    args = ap.parse_args(argv)

    if args.refresh:
        res = refresh_all(args.data_dir)
        print(json.dumps({"refresh": res}, indent=2))
        return 0

    results = run(args.data_dir, args.vuls_url, args.timeout, args.engine)
    print(json.dumps({"results": results}, indent=2))
    # Échec dur seulement si le serveur Vuls est injoignable/erreur : le timer
    # relancera au tour suivant et le journal signalera le problème.
    server_errors = [r for r in results if r["status"] == "server-error"]
    return 1 if server_errors else 0


if __name__ == "__main__":
    sys.exit(main())
