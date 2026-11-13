"""Normalisation d'un ScanResult Vuls (brut ou enrichi par le serveur Vuls)
vers le schéma consommé par le digest : {"host", "vulns": [...]}.

Le serveur Vuls détecte les CVEs côté hub : la cible pousse le ScanResult
(collecte seule, 0 CVE), le hub renvoie le résultat enrichi (scannedCves
rempli, cveContents multi-sources). L'enrollment stocke la version
normalisée dans data/<host>/vuls.latest.json ; le digest lit ce fichier.

Schéma cible (par vuln, 1 entrée = 1 CVE × 1 package) :
  {id, cvss, severity, package, installed, fixed, fixedState}
- severity : minuscules (critical/high/medium/low/unknown) ; None si aucune
  source ne la fournit → le digest la dérive du score CVSS.
- fixed : None — le moteur vuls2 ne fournit pas la version corrigée ici.
"""

# Priorité des sources cveContents : NVD d'abord (référence), puis les
# sources éditeur/vérificateurs, JVN en dernier (couverture historique).
SOURCE_PRIORITY = ("nvd", "ubuntu_api", "vulncheck", "euvd", "mitre", "redhat_api", "jvn")

_SEV_MAP = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "none": "unknown",
    "": "unknown",
}


def _as_entries(entries):
    """cveContents.<src> peut être une liste (ou un dict unique) d'entrées."""
    if isinstance(entries, dict):
        return [entries]
    if isinstance(entries, list):
        return [e for e in entries if isinstance(e, dict)]
    return []


def _norm_severity(value):
    """'High' → 'high' ; 'None'/vide → 'unknown' ; inconnu → 'unknown'."""
    if not value:
        return None
    return _SEV_MAP.get(str(value).strip().lower(), "unknown")


def pick_cvss(cve_contents):
    """Renvoie (score, severity) : premier score non-zéro (cvss3 puis cvss2)
    en parcourant les sources par priorité. (None, None) si aucun."""
    if not isinstance(cve_contents, dict):
        return None, None
    for src in SOURCE_PRIORITY:
        for e in _as_entries(cve_contents.get(src)):
            s3 = e.get("cvss3Score")
            if s3:
                return float(s3), _norm_severity(e.get("cvss3Severity"))
            s2 = e.get("cvss2Score")
            if s2:
                return float(s2), _norm_severity(e.get("cvss2Severity"))
    return None, None


def _scan_results(scan):
    if isinstance(scan, list):
        return [r for r in scan if isinstance(r, dict)]
    if isinstance(scan, dict):
        return [scan]
    return []


def normalize_vuls_scan(scan):
    """ScanResult (dict ou liste) → {"host": str|None, "vulns": [...]}."""
    results = _scan_results(scan)
    if not results:
        return {"host": None, "vulns": []}
    host = next((r.get("serverName") for r in results if r.get("serverName")), None)

    vulns = []
    seen = set()
    for r in results:
        pkgs = r.get("packages")
        if not isinstance(pkgs, dict):
            pkgs = {}
        scanned = r.get("scannedCves")
        if not isinstance(scanned, dict):
            continue
        for cid, info in scanned.items():
            if not isinstance(info, dict):
                continue
            cvss, severity = pick_cvss(info.get("cveContents"))
            for ap in _as_entries(info.get("affectedPackages")):
                name = ap.get("name")
                if not name:
                    continue
                key = (cid, name)
                if key in seen:
                    continue
                seen.add(key)
                p = pkgs.get(name)
                installed = p.get("version") if isinstance(p, dict) else None
                vulns.append(
                    {
                        "id": cid,
                        "cvss": cvss,
                        "severity": severity,
                        "package": name,
                        "installed": installed,
                        "fixed": None,
                        "fixedState": ap.get("fixState") or ("unfixed" if ap.get("notFixedYet") else "fixed"),
                    }
                )
    return {"host": host, "vulns": vulns}


def is_raw_vuls_scan(data) -> bool:
    """True si le payload ressemble à un ScanResult Vuls brut (à normaliser),
    et non déjà au schéma digest (qui a la clé 'vulns')."""
    if isinstance(data, dict):
        if "vulns" in data:
            return False
        return "scannedCves" in data or "packages" in data
    if isinstance(data, list):
        return any(
            isinstance(d, dict) and ("scannedCves" in d or "packages" in d) for d in data
        )
    return False
