"""VigiCortex analysis sensor — structured analysis of what the clients provide.

Per host under <data_dir>/<host>/:
  - vuls.latest.json      → CVE triage, Debian-aware (version comparison, not
                            raw scanner counts)
  - os.latest.json        → OS / running kernel
  - packages.latest.json  → inventory (age of last change — push is change-only)

Plus the hub's local Loki: security / attack signals from the clients' logs
(ssh brute-force, fail2ban, sudo failures, app errors, ENOSPC).

Output: <out-dir>/latest.json (structured report) + previous.json (previous
run, for diffs). Sections:
  cve:        severity counts + classification per CVE:
                   update-available  (installed < bookworm(-security) fixed)
                   fixed             (installed >= fixed)
                   unfixable-release (fix only in a newer Debian release)
                   debian-wont-fix   (Debian assessed: minor / not backported)
                   unfixed           (no fix anywhere)
                   unknown
  logs:       signals with 4h/24h counts + verdict (aucun|bruit|attention|alerte)
  freshness:  age of the pushed data (stale data is NOT a risk by itself)
  hub:        loki / enrollment / gateway readiness + freshness of the native
              CVE caches (ST + OVAL) + hub disks

Pure stdlib — runs as the `vigicortex` user under systemd (15 min timer).
Never blocks the pipeline: each section degrades to status='error' instead of
raising. Query functions are injectable for tests (no network in CI).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import time
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timezone

DEFAULT_LOKI = "http://127.0.0.1:8794"
DEFAULT_ENROLL = "https://127.0.0.1:8790"  # audit HAUT-3 : canal TLS (CA du hub)

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 9}
VERDICT_ORDER = {"aucun": 0, "bruit": 1, "attention": 2, "alerte": 3, "info": 4}

# Dossiers INTERNES du data-dir écrits par le hub (audit HAUT-10) : ce sont
# des briques du hub, JAMAIS des cibles. Prédicat partagé `is_target_dir`
# (imports via sys.path : analyze est stdlib-only en top-level, aucun cycle).
IGNORED_DIR_NAMES = ("analysis", "alerts")


def is_target_dir(name: str) -> bool:
    """True si `name` est un dossier de CIBLE du data-dir (ni un cache
    préfixé `_…`, ni un dossier interne du hub)."""
    return not name.startswith("_") and name not in IGNORED_DIR_NAMES

# Fenêtres des signaux de logs (secondes).
WINDOW_4H = 4 * 3600
WINDOW_24H = 24 * 3600

_IP_RE = re.compile(r"from (\d{1,3}(?:\.\d{1,3}){3})")
_BS_RE = re.compile(r'bookworm-security version: "([^"]+)"')
_BR_RE = re.compile(r'bookworm version: "([^"]+)"')


# --------------------------------------------------------------- versions ----
def _epoch_up_rev(v: str):
    v = v or ""
    if ":" in v:
        e, rest = v.split(":", 1)
        e = int(e) if e.isdigit() else 0
    else:
        e, rest = 0, v
    idx = rest.rfind("-")
    if idx >= 0:
        return e, rest[:idx], rest[idx + 1:]
    return e, rest, ""


def _cmp_upstream(x: str, y: str) -> int:
    """Comparaison Debian d'une partie version (upstream ou revision).

    Règles (policy 7.1.16) : les tirés numériques se comparent en valeur
    (10 > 9), les lettres en ASCII (sensibles à la casse), lettre > chiffre,
    et le tilde se trie AVANT la fin de chaîne (1.0~rc1 < 1.0).
    """
    i = j = 0
    while i < len(x) or j < len(y):
        xi = x[i] if i < len(x) else None
        yj = y[j] if j < len(y) else None
        if xi is None and yj is None:
            break
        if xi is None:
            return 1 if yj == "~" else -1
        if yj is None:
            return -1 if xi == "~" else 1
        xd, yd = xi.isdigit(), yj.isdigit()
        xa, ya = xi.isalpha(), yj.isalpha()
        if xd and yd:
            k = i
            while k < len(x) and x[k].isdigit():
                k += 1
            l = j
            while l < len(y) and y[l].isdigit():
                l += 1
            nx = x[i:k].lstrip("0") or "0"
            ny = y[j:l].lstrip("0") or "0"
            if len(nx) != len(ny):
                return -1 if len(nx) < len(ny) else 1
            if nx != ny:
                return -1 if nx < ny else 1
            i, j = k, l
        elif xa and ya:
            if xi != yj:
                return -1 if ord(xi) < ord(yj) else 1
            i += 1
            j += 1
        else:
            if xd != yd:
                return 1 if xd else -1
            if xa != ya:
                return 1 if xa else -1
            if xi != yj:
                return -1 if ord(xi) < ord(yj) else 1
            i += 1
            j += 1
    return 0


def vercmp(a: str, b: str) -> int:
    """-1 / 0 / +1 : version Debian a vs b (époch, upstream, revision)."""
    e1, u1, r1 = _epoch_up_rev(a)
    e2, u2, r2 = _epoch_up_rev(b)
    if e1 != e2:
        return -1 if e1 < e2 else 1
    c = _cmp_upstream(u1, u2)
    if c:
        return c
    return _cmp_upstream(r1, r2)


# ----------------------------------------------------------- CVE triage -----
def classify_vuln(v: dict) -> str:
    """Classe une CVE normalisée pour la release Debian courante.

    Le compteur brut du scanner est trompeur : sur bookworm, la plupart des
    CVEs sont « fixées seulement en trixie » ou jugées non-critiques par
    Debian — elles restent signalées pour toujours. Seuls les
    « update-available » sont actionnables via apt.
    """
    # Le matcheur natif (stmatcher) fournit la classification directement :
    # on la respecte (sortie native) — sinon on dérive du fixedState Vuls.
    cls = v.get("classification")
    if cls:
        return cls
    fs = v.get("fixedState") or ""
    inst = v.get("installed") or ""
    if fs == "removed":
        return "package-removed"
    if fs.startswith(("ignored:", "postponed:", "no-dsa:")):
        return "debian-wont-fix"
    if fs == "unfixed":
        return "unfixed"
    m_bs = _BS_RE.search(fs)
    m_br = _BR_RE.search(fs)
    if m_bs:
        fixed_v = m_bs.group(1)
        if m_br and vercmp(m_br.group(1), fixed_v) > 0:
            # L'archive est devant la version security (cas réel : containerd
            # 1.6.20~ds1-1+deb12u3 > +deb12u2, tracker status open) : la
            # « version » security n'est pas une version de correction pour
            # cette CVE — rien dans apt ne la corrige sur la release.
            return "unfixable-release"
        if vercmp(inst, fixed_v) < 0 and not _lineage_conflict(inst, fixed_v):
            return "update-available"
        return "fixed"
    if m_br:
        # « upstream fixed version: U, bookworm version: B » (sans
        # bookworm-security) : fix amont uniquement, tracker open sur la
        # release (vérifié 1198/1198 entrées réelles) — B est la version
        # présente dans l'archive, pas une version de correction.
        return "unfixable-release"
    fixed = v.get("fixed")
    if fixed:
        if vercmp(inst, fixed) < 0 and not _lineage_conflict(inst, fixed):
            return "update-available"
        return "fixed"
    if fs.startswith("upstream fixed"):
        return "unfixable-release"
    return "unknown"


def _lineage_conflict(inst: str, fixed: str) -> bool:
    """Le « fixed » est-il une version d'une autre lignée, déjà embarquée
    dans la version installée ?

    Cas réel observé : les CVEs samba sont mappées sur le binaire libldb2
    avec le fixedState bookworm-security « 2:4.17.12+dfsg-0+deb12u4 »
    (version du SOURCE samba), alors que le binaire installé est
    « 2:2.6.2+samba4.17.12+dfsg-0+deb12u4 » — qui porte déjà cette
    révision. vercmp dit inst < fixed (2.6… < 4.17…) : faux positif.
    """
    _, inst_up, _ = _epoch_up_rev(inst)
    _, fixed_up, _ = _epoch_up_rev(fixed)
    # Le fixed est une AUTRE lignée (fixed_up != inst_up) EMBARQUÉ dans la
    # version installée. Si fixed_up == inst_up (même paquet), ce n'est pas un
    # conflit : c'est une mise à jour normale du paquet — le vercmp décide.
    return len(fixed_up) >= 6 and fixed_up != inst_up and fixed_up in inst_up


def _read_json(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None


def _fixed_of(v: dict):
    """Version fix effective (champ structuré sinon extraite du fixedState)."""
    fs = v.get("fixedState") or ""
    m = _BS_RE.search(fs) or _BR_RE.search(fs)
    return v.get("fixed") or (m.group(1) if m else None)


def cve_section(host_dir: str) -> dict:
    """Triage CVE d'une cible (vuls.latest.json + os.latest.json)."""
    vuls = _read_json(os.path.join(host_dir, "vuls.latest.json"))
    if not isinstance(vuls, dict):
        return {"status": "no-data"}
    vulns = vuls.get("vulns", []) or []
    classes = Counter(classify_vuln(v) for v in vulns)
    sev = Counter((v.get("severity") or "unknown") for v in vulns)
    unique_cves = {v.get("id") for v in vulns if v.get("id")}
    touched = {v.get("package") for v in vulns if v.get("package")}

    up = [v for v in vulns if classify_vuln(v) == "update-available"]
    up_pkgs = Counter(v.get("package") for v in up)
    up_samples = sorted(
        ({"id": v.get("id"), "severity": v.get("severity"), "package": v.get("package"),
          "installed": v.get("installed"), "fixed": _fixed_of(v)} for v in up),
        key=lambda x: (SEV_ORDER.get(x.get("severity") or "unknown", 9), str(x.get("package") or "")),
    )[:5]

    osi = (_read_json(os.path.join(host_dir, "os.latest.json")) or {}).get("os", {})
    return {
        "status": "ok",
        "total_entries": len(vulns),
        "unique_cves": len(unique_cves),
        "packages_touched": len(touched),
        "severity_counts": dict(sev),
        "class_counts": dict(classes),
        "update_available": {"count": len(up),
                             "top_packages": dict(up_pkgs.most_common(10)),
                             "samples": up_samples},
        "os": {"id": osi.get("id"), "version": osi.get("version"),
               "kernel": osi.get("kernel"), "arch": osi.get("arch")},
    }


# ------------------------------------------------------------- freshness ----
def freshness_section(host_dir: str, now: float) -> dict:
    """Âge des derniers pushes (mtime = dernier CHANGEMENT : push change-only).

    Un âge élevé n'est pas un risque en soi (système stable = pas de
    re-push) ; c'est un contexte pour lire les CVEs (inventaire ancien =
    scanner sur un état ancien).
    """
    out = {}
    for label, name in (("os", "os.latest.json"),
                        ("packages", "packages.latest.json"),
                        ("vulns_scan", "vuls.latest.json")):
        try:
            st = os.stat(os.path.join(host_dir, name))
            out[label] = {"age_hours": round((now - st.st_mtime) / 3600, 1)}
        except OSError:
            out[label] = {"age_hours": None}
    return out


# ---------------------------------------------------------- log signals -----
# (clé, stream-matcher, pipeline de filtrage, paliers [(seuil, verdict)]
#  ascendants, sinon 'alerte')
# Le sélecteur est assemblé dans log_section : {host="<h>", <matcher>} <pipeline>
# — les matchers DOIVENT être dans les accolades (Loki v3.x rejette la forme
# nue, parse error → HTTP 400).
SIGNALS = [
    ("sshd_failed", 'job="loki.source.journal.journal"', '|= "Failed password"',
     [(0, "aucun"), (10, "bruit"), (50, "attention")]),
    ("sshd_invalid_user", 'job="loki.source.journal.journal"', '|= "Invalid user"',
     [(0, "aucun"), (10, "bruit"), (50, "attention")]),
    ("sshd_accepted", 'job="loki.source.journal.journal"', '|= "Accepted "',
     [(0, "info")]),
    ("fail2ban_ban", 'job="loki.source.journal.journal"', '|= "fail2ban" |~ "Ban "',
     [(0, "aucun"), (5, "attention")]),
    ("sudo_failure", 'job="loki.source.journal.journal"', '|~ "incorrect password attempts"',
     [(0, "aucun"), (5, "bruit")]),
    # Audit MOYEN-11 : match EXACT LogQL (`|=`) — le littéral ne contient
    # aucune classe de caractères regex : le `|~` n'apportait que du risque
    # (Loki évalue le pattern en regex) sans bénéfice.
    ("app_error", 'app!=""', '|= "Traceback (most recent call last)"',
     [(0, "aucun"), (20, "bruit"), (200, "attention")]),
    ("enospc", 'job="loki.source.journal.journal"', '|= "No space left on device"',
     [(0, "aucun")]),
]


def _verdict(count, tiers) -> str:
    for threshold, label in tiers:
        if count <= threshold:
            return label
    return "alerte"


def log_section(host: str, query_count, query_lines) -> dict:
    """Signaux sécurité/erreur d'une cible depuis Loki (4h / 24h).

    query_count(selector, window_s) → int ; query_lines(selector, limit) →
    [str] — injectables (pas de réseau dans les tests CI).
    """
    signals = []
    for key, matcher, pipeline, tiers in SIGNALS:
        base = f'{{host="{host}", {matcher}}} {pipeline}'
        try:
            c4 = int(query_count(base, WINDOW_4H) or 0)
            c24 = int(query_count(base, WINDOW_24H) or 0)
        except Exception:
            return {"status": "error", "signals": []}
        entry = {"key": key, "count_4h": c4, "count_24h": c24,
                 "verdict": _verdict(c24, tiers)}
        if key == "sshd_failed" and c24 > 0:
            try:
                lines = query_lines(base, 100) or []
                ips = Counter(m.group(1) for line in lines for m in [_IP_RE.search(line)] if m)
                entry["top_ips"] = [ip for ip, _ in ips.most_common(3)]
            except Exception:
                pass
        signals.append(entry)
    return {"status": "ok", "signals": signals}


# ------------------------------------------------------------------- hub ----
def hub_section(probe, parse_df, disk_alerts, data_dir, now) -> dict:
    """Prêts des briques du hub (sondes HTTP) + fraîcheur des caches CVE
    natifs + disques du hub.

    D22 : cette section remplace les moniteurs Kuma (retirés). La gateway
    est sondée SANS credentials : un 401 sur /loki/ready prouve qu'elle
    répond ET que l'auth basic est active (c'est l'état sain attendu).

    D25 : le serveur Vuls est retiré — la sonde 8791 est remplacée par la
    fraîcheur des caches de données (data_dir/_cve/ : st.json +
    oval_<codename>.json), peuplés par vigicortex-vulns-data-refresh (swap
    atomique : le mtime est le témoin du dernier fetch réussi) :
    - ok      : tous les caches présents, âge ≤ max_age ;
    - stale   : au moins un cache présent, âge > max_age ;
    - missing : au moins un cache absent (âge None).
    Le détail des âges (heures) est porté par vulns_data_ages.
    """
    out = {}
    for key, url, ok_codes in (("loki", "/ready", (200,)),
                               ("enrollment", "/client/manifest", (401, 200)),
                               ("gateway", "/loki/ready", (401, 200))):
        try:
            code, _detail = probe(key, url)
            out[key] = "ok" if (ok_codes is None or code in ok_codes) else f"degraded({code})"
        except Exception as e:
            out[key] = f"error({type(e).__name__})"
    vulns_data_ages = {}
    try:
        vulns_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "vulns")
        import sys as _sys
        if vulns_path not in _sys.path:
            _sys.path.insert(0, vulns_path)
        import cve_data  # noqa: E402
        import ovaldata  # noqa: E402
        ages_s = {"debian-st": cve_data.age_s(data_dir, now)}
        for cn in ovaldata.DEFAULT_CODENAMES:
            ages_s[f"ubuntu-{cn}"] = ovaldata.age_s(data_dir, cn, now)
        max_ages = {"debian-st": cve_data.DEFAULT_MAX_AGE_S,
                    **{f"ubuntu-{cn}": ovaldata.DEFAULT_MAX_AGE_S
                       for cn in ovaldata.DEFAULT_CODENAMES}}
        if any(a is None for a in ages_s.values()):
            out["vulns_data"] = "missing"
        elif any(a > max_ages[k] for k, a in ages_s.items()):
            out["vulns_data"] = "stale"
        else:
            out["vulns_data"] = "ok"
        vulns_data_ages = {k: (None if a is None else round(a / 3600, 1))
                           for k, a in ages_s.items()}
    except Exception as e:
        out["vulns_data"] = f"error({type(e).__name__})"
    try:
        df_text = subprocess.run(["df", "-P"], capture_output=True, text=True,
                                 timeout=10).stdout
        disks = parse_df(df_text)
    except Exception:
        disks = []
    return {"status": "ok", "services": out, "vulns_data_ages": vulns_data_ages,
            "disks": disks, "disk_alerts": disk_alerts(disks)}


def _default_probe(url: str):
    # MÊME canal que le collecteur des cibles (curl, CA épinglée) : Python
    # ssl exige keyCertSign sur les CA, une CA générée par openssl req -x509
    # sans addext le porte seulement depuis la rotation 27/11 — urllib
    # signalerait un faux error pendant tout l'intervalle, alors que les
    # cibles (curl) poussent normalement. Fail-closed : https sans CA
    # épinglée = échec explicite (jamais d'insecure context).
    ca = os.environ.get("VIGICORTEX_TLS_CA",
                        "/opt/vigicortex/hub/tls/vc-ca.crt")
    # Pas de -f : un 401 est un CODE À RENVOYER (état sain de la gateway),
    # pas une erreur ; sans -f, curl sort 0 sur tout HTTP et ≠0 seulement
    # sur échec transport/TLS (l'équivalent du URLError d'avant).
    args = ["curl", "-sS", "-o", os.devnull, "-w", "%{http_code}",
            "--max-time", "5"]
    if url.startswith("https://"):
        if not os.path.isfile(ca):
            raise OSError(f"CA épinglée absente ({ca}) — TLS non vérifiable")
        args += ["--cacert", ca]
    args.append(url)
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=10)
    except subprocess.TimeoutExpired as e:
        raise OSError("probe timeout") from e
    if r.returncode != 0:
        raise OSError("probe: " + (r.stderr.strip() or f"curl exit {r.returncode}"))
    code = r.stdout.strip()
    if not code.isdigit():
        raise OSError(f"probe: http_code inanalysable ({code!r})")
    return int(code), ""


# ------------------------------------------------------------ assemblage ----
def client_sync_section(host_dir: str, current_rev: str | None) -> dict:
    """Versioning de l'arbre client : le rev poussé par la cible
    (client.latest.json, copié de la ligne 1 de son client-sync.state)
    comparé au rev courant de l'arbre servie par le hub (même calcul
    qu'enroll._client_rev — fonctions pures dans client_tree.py). Drift = cible non sur l'arbre courante
    (sync cassé, rollback manuel client-lastgood, ou arbre hub modifié
    sans que le pull ait eu le temps de passer)."""
    data = _read_json(os.path.join(host_dir, "client.latest.json")) or {}
    rev = data.get("client_rev")
    if not current_rev:
        return {"rev": rev, "current": None, "status": "unknown"}
    if not rev:
        return {"rev": None, "current": current_rev, "status": "absent"}
    return {"rev": rev, "current": current_rev,
            "status": "ok" if rev == current_rev else "drift"}


def _current_client_rev() -> str | None:
    """Rev de l'arbre client servi par ce hub (mêmes fonctions pures que
    l'enrôlement : client_tree._client_tree + _client_rev). None si
    l'arbre est absent ou non calculable — la section passe alors en
    « unknown », jamais en faux ok."""
    try:
        enr = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "..", "enrollment")
        import sys as _sys
        if enr not in _sys.path:
            _sys.path.insert(0, enr)
        from client_tree import _client_rev, _client_tree  # noqa: E402
        client_dir = os.environ.get("VIGICORTEX_CLIENT_DIR",
                                    "/opt/vigicortex/client")
        if os.path.isdir(client_dir):
            return _client_rev(_client_tree(client_dir))
    except Exception:
        pass
    return None


def build_report(data_dir: str, now_ns: int, now_ts: float,
                 query_count=None, query_lines=None, probe=None) -> dict:
    hosts = {}
    current_rev = _current_client_rev()
    for name in sorted(os.listdir(data_dir)):
        if not is_target_dir(name) or not os.path.isdir(os.path.join(data_dir, name)):
            continue
        hosts[name] = {
            "cve": cve_section(os.path.join(data_dir, name)),
            "freshness": freshness_section(os.path.join(data_dir, name), now_ts),
            "logs": log_section(name, query_count, query_lines),
            "client_sync": client_sync_section(
                os.path.join(data_dir, name), current_rev),
        }
    # Import du parseur de disques du digest (même règle pseudo-FS).
    try:
        sys_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "digest")
        import sys as _sys
        if sys_path not in _sys.path:
            _sys.path.insert(0, sys_path)
        import digest  # noqa: E402
        parse_df, disk_alerts = digest.parse_df, digest.disk_alerts
    except Exception:
        parse_df = lambda _text: []
        disk_alerts = lambda _disks: []
    return {"generated_at": datetime.fromtimestamp(now_ts, timezone.utc).isoformat(),
            "hosts": hosts, "hub": hub_section(probe or _default_probe, parse_df,
                                               disk_alerts, data_dir, now_ts)}


def diff_reports(prev: dict | None, curr: dict) -> dict:
    def up_ids(rep):
        out = set()
        for h, d in (rep or {}).get("hosts", {}).items():
            for s in (d.get("cve").get("update_available", {}).get("samples", []) or []):
                out.add((h, s.get("id")))
        return out
    prev_up, curr_up = up_ids(prev), up_ids(curr)
    prev_v = {h for h, d in (prev or {}).get("hosts", {}).items()}
    curr_v = {h for h, d in curr.get("hosts", {}).items()}
    prev_verd, curr_verd = {}, {}
    for rep, store in ((prev, prev_verd), (curr, curr_verd)):
        for h, d in (rep or {}).get("hosts", {}).items():
            for s in (d.get("logs").get("signals", []) or []):
                store[(h, s.get("key"))] = s.get("verdict")
    verdict_changes = []
    for k in sorted(set(prev_verd) & set(curr_verd)):
        if prev_verd[k] != curr_verd[k]:
            verdict_changes.append({"host": k[0], "signal": k[1],
                                    "from": prev_verd[k], "to": curr_verd[k]})
    return {"new_hosts": sorted(curr_v - prev_v),
            "gone_hosts": sorted(prev_v - curr_v),
            "new_actionable_cves": sorted(curr_up - prev_up, key=str),
            "resolved_actionable_cves": sorted(prev_up - curr_up, key=str),
            "verdict_changes": verdict_changes}


def render_summary(report: dict, diff: dict | None) -> str:
    lines = [f"{len(report.get('hosts', {}))} host(s) analyzed."]
    for h, d in report.get("hosts", {}).items():
        c = d.get("cve", {})
        if c.get("status") == "no-data":
            lines.append(f"{h}: no vulns data.")
            continue
        sc = c.get("severity_counts", {})
        cc = c.get("class_counts", {})
        lines.append(
            f"{h}: cve={c.get('unique_cves')} unique "
            f"(crit={sc.get('critical', 0)} high={sc.get('high', 0)} "
            f"med={sc.get('medium', 0)} low={sc.get('low', 0)})")
        lines.append(
            f"  actionable (update dispo): {c.get('update_available', {}).get('count', 0)} "
            f"| fixed: {cc.get('fixed', 0)} | jamais sur cette release: "
            f"{cc.get('unfixable-release', 0) + cc.get('debian-wont-fix', 0) + cc.get('unfixed', 0)} "
            f"| à évaluer (undetermined): {cc.get('undetermined', 0)} "
            f"| unknown: {cc.get('unknown', 0)}")
        up_pkgs = c.get("update_available", {}).get("top_packages", {})
        if up_pkgs:
            lines.append(f"  paquets actionnables: " +
                         ", ".join(f"{p}({n})" for p, n in list(up_pkgs.items())[:5]))
        f = d.get("freshness", {})
        ages = " ".join(f"{k}={v.get('age_hours')}h" for k, v in f.items() if v)
        lines.append(f"  fraîcheur (dernier changement): {ages}")
        cs = d.get("client_sync", {})
        if cs.get("status") not in (None, "ok"):
            lines.append(
                f"  tree client: {cs.get('status')} "
                f"(cible={str(cs.get('rev'))[:12]} "
                f"hub={str(cs.get('current'))[:12]})")
        sigs = d.get("logs", {}).get("signals", [])
        non_zero = [f"{s.get('key')}={s.get('count_24h')}({s.get('verdict')})"
                    for s in sigs if s.get("count_24h")]
        lines.append(f"  signaux 24h: " + (" ".join(non_zero) if non_zero else "aucun"))
    hub = report.get("hub", {})
    lines.append("hub: " + " ".join(f"{k}={v}" for k, v in hub.get("services", {}).items()))
    if diff:
        if diff["new_hosts"]:
            lines.append(f"+{len(diff['new_hosts'])} new host(s)")
        if diff["new_actionable_cves"]:
            lines.append(f"+{len(diff['new_actionable_cves'])} new actionable CVE(s)")
        if diff["resolved_actionable_cves"]:
            lines.append(f"-{len(diff['resolved_actionable_cves'])} resolved actionable CVE(s)")
        for vc in diff["verdict_changes"]:
            lines.append(f"  signal {vc['host']}:{vc['signal']} {vc['from']} → {vc['to']}")
        if not (diff["new_hosts"] or diff["gone_hosts"] or diff["new_actionable_cves"]
                or diff["resolved_actionable_cves"] or diff["verdict_changes"]):
            lines.append("no change since last report.")
    return "\n".join(lines)


# ------------------------------------------------------------------ main ----
def _atomic_write(path: str, payload: dict) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
    os.replace(tmp, path)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("run")
    p.add_argument("--data-dir", required=True)
    p.add_argument("--out-dir", required=True)
    p.add_argument("--loki-url", default=DEFAULT_LOKI)
    p.add_argument("--enroll-url", default=DEFAULT_ENROLL)
    args = ap.parse_args(argv)

    def qcount(selector, window_s):
        end = int(time.time() * 1e9)
        q = f'count_over_time({selector}[{window_s}s])'
        url = (args.loki_url.rstrip("/") + "/loki/api/v1/query?" +
               urllib.parse.urlencode({"query": q, "time": end}))
        with urllib.request.urlopen(url, timeout=15) as r:
            d = json.loads(r.read())
        return sum(int(float(x["value"][1])) for x in d.get("data", {}).get("result", []))

    def qlines(selector, limit=100):
        end = int(time.time() * 1e9)
        start = end - WINDOW_24H * 10**9
        url = (args.loki_url.rstrip("/") + "/loki/api/v1/query_range?" +
               urllib.parse.urlencode({"query": selector, "start": start, "end": end,
                                       "limit": limit, "direction": "backward"}))
        with urllib.request.urlopen(url, timeout=15) as r:
            d = json.loads(r.read())
        out = []
        for s in d.get("data", {}).get("result", []):
            for _ts, line in s.get("values", []):
                out.append(line)
        return out

    def probe(key, url_path):
        # D24 (audit) : la gateway est en TLS — le probe https est vérifié
        # contre le CA du hub (contexte de _default_probe).
        base = {"loki": args.loki_url,
                "enrollment": args.enroll_url,
                "gateway": os.environ.get("VIGICORTEX_GATEWAY_URL",
                                          "https://127.0.0.1:8792")}[key]
        return _default_probe(base.rstrip("/") + url_path)

    now_ts = time.time()
    report = build_report(args.data_dir, int(now_ts * 1e9), now_ts,
                          query_count=qcount, query_lines=qlines, probe=probe)
    os.makedirs(args.out_dir, exist_ok=True)
    latest = os.path.join(args.out_dir, "latest.json")
    previous = os.path.join(args.out_dir, "previous.json")
    prev = _read_json(latest)
    diff = diff_reports(prev, report) if prev else None
    report["diff"] = diff
    report["summary"] = render_summary(report, diff)
    if prev is not None:
        _atomic_write(previous, prev)
    _atomic_write(latest, report)
    print(report["summary"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
