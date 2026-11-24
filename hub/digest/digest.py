"""VigiCortex digest engine (aggregation sensor).

Reads the per-host digested data (os inventory / vulns / state / disk usage —
each a `.latest.json` file under <data_dir>/<host>/) and produces:
  - a unified report (per host: inventory + risks + service state + disks,
    plus the hub's own partitions under the top-level 'hub' key),
  - a diff vs the previous report (new/gone risks, state changes, hosts,
    disk alerts on threshold crossing — not every report),
  - a human-readable summary (for the actor/Hermes to phrase alerts).

The digest is a *capteur*: it produces facts. The actor (Hermes) interprets
and alerts. Pure stdlib — runs anywhere with python3.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import socket
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone

# Prédicat partagé des dossiers de cible (audit HAUT-10) — analyze est
# stdlib-only en top-level (aucun cycle : il n'importe digest que lazy).
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "analysis"))
from analyze import is_target_dir  # noqa: E402

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 9}

# Baselines du data-dir (audit CRITIQUE-8) : deux cadences, deux baselines —
# le digest horaire et le rapport MAIL quotidien ne doivent PAS partager la
# leur (sinon le diff du mail s'annule avec le run horaire du digest).
LAST_REPORT_REL = "_last_report.json"
MAIL_LAST_REPORT_REL = "_last_mail_report.json"


def atomic_write_json(path: str, obj) -> None:
    """Écriture atomique partagée des JSON du hub (audit MOYEN-12) : temp
    nommé par pid + os.replace — un lecteur concurrent ne voit jamais un
    fichier partiel. Si le fichier cible existe, ses permissions sont
    conservées (pas de ré-initialisation 0o644 par défaut d'open())."""
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w") as f:
        json.dump(obj, f)
    if os.path.exists(path):
        try:
            os.chmod(tmp, stat.S_IMODE(os.stat(path).st_mode))
        except OSError:
            pass
    os.replace(tmp, path)

# Seuils d'alerte disque (env VIGICORTEX_DISK_*_PCT côté systemd si besoin).
DISK_WARN_PCT = 85
DISK_CRIT_PCT = 95

# --- D32 : prévision de capacité (échantillonnage horaire + pente linéaire).
CAP_DIR = "_capacity"
CAP_FILE = "samples.json"
CAP_RETENTION_S = 21 * 86400          # rétention des échantillons
CAP_MAX_POINTS = 600                  # plafond par (host, mount)
CAP_SLOPE_WINDOW_S = 14 * 86400       # fenêtre de calcul de pente
CAP_NOISE_PER_DAY = 0.05              # %/jour : en dessous = bruit, pas de tendance
CAP_ETA_WARN_DAYS = 7                 # une prévision compte comme alerte sous 7 j
_LVL_RANK = {"critical": 0, "warn": 1}

# Pseudo-filesystems exclus de la surveillance — MÊME liste que le filtre
# awk de client/vigicortex-collect.sh (garder les deux en sync) : ils ne
# grossissent pas avec le système et ne sont pas actionnables.
_PSEUDO_FS = re.compile(r"^(tmpfs|devtmpfs|udev|none|shm|overlay)$")
_LOOP_DEV = re.compile(r"^/dev/loop\d+$")


def severity_of(cvss) -> str:
    try:
        c = float(cvss)
    except (TypeError, ValueError):
        return "unknown"
    if c >= 9.0:
        return "critical"
    if c >= 7.0:
        return "high"
    if c >= 4.0:
        return "medium"
    return "low"


def _read_json(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return None


def _is_fixed(v: dict) -> bool:
    """Audit D25 (24/11) : une CVE « fixed » n'est PAS un risque.

    Le champ de vérité est `classification` (matcheur natif stmatcher,
    qui alimente vuls.latest.json depuis le cutover — engine « native ») :
    « fixed » = correctif appliqué sur la cible.

    Les entrées SANS `classification` (sortie Vuls historique) sont
    TOUTES conservées comme risques : le flux Vuls n'écrivait que les CVE
    non fixées, et son `fixedState == "fixed"` signifiait « fix disponible
    » (paquet vulnérable), PAS « corrigé ». Ne pas les exclure est le choix
    sûr : mieux vaut un risque redondant qu'un vrai risque masqué.
    """
    return v.get("classification") == "fixed"


def parse_df(df_text: str) -> list[dict]:
    """Parse l'output de `df -P` (format POSIX) → partitions réelles.

    Colonnes : Filesystem 1024-blocks Used Available Capacity Mounted on
    (le mount point est tout ce qui reste après la 5e colonne — il peut
    contenir des espaces). Les pseudo-FS et les loop sont exclus (voir
    _PSEUDO_FS / _LOOP_DEV, même liste que le collecteur côté cible).
    """
    disks: list[dict] = []
    for line in df_text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 6:
            continue
        fs = parts[0]
        if _PSEUDO_FS.match(fs) or _LOOP_DEV.match(fs):
            continue
        try:
            disks.append({
                "fs": fs,
                "mount": " ".join(parts[5:]),
                "size_kb": int(parts[1]),
                "used_kb": int(parts[2]),
                "avail_kb": int(parts[3]),
                "use_pct": int(parts[4].rstrip("%")),
            })
        except ValueError:
            continue  # ligne inattendue : ignorée, jamais bloquante
    return disks


def disk_level(use_pct, warn: int = DISK_WARN_PCT, crit: int = DISK_CRIT_PCT) -> str | None:
    """Niveau d'alerte d'une occupation : 'critical' ≥ crit, 'warn' ≥ warn,
    sinon None (seuil dépassé = alerte ; tant que sous warn, tout est bien)."""
    try:
        pct = int(use_pct)
    except (TypeError, ValueError):
        return None
    if pct >= crit:
        return "critical"
    if pct >= warn:
        return "warn"
    return None


def disk_alerts(disks: list[dict], warn: int = DISK_WARN_PCT, crit: int = DISK_CRIT_PCT) -> list[dict]:
    """Partitions au-dessus du seuil, triées du plus plein au moins plein."""
    out = []
    for d in disks or []:
        lvl = disk_level(d.get("use_pct"), warn, crit)
        if lvl:
            out.append({"fs": d.get("fs"), "mount": d.get("mount"),
                        "use_pct": d.get("use_pct"), "avail_kb": d.get("avail_kb"),
                        "level": lvl})
    return sorted(out, key=lambda a: (-(a.get("use_pct") or 0), str(a.get("mount"))))


def local_disks() -> list[dict]:
    """Disque du HUB lui-même (la station de supervision est supervisée).
    df -P local, même parse que les cibles. Ne doit jamais échouer le digest."""
    try:
        out = subprocess.run(["df", "-P"], capture_output=True, text=True, timeout=10)
        if out.returncode != 0:
            return []
        return parse_df(out.stdout)
    except Exception:
        return []


def inject_hub(report: dict, warn: int = DISK_WARN_PCT, crit: int = DISK_CRIT_PCT) -> dict:
    """Ajoute les partitions du hub dans le rapport (clé 'hub', hors 'hosts'
    : le hub n'est pas une cible push, c'est le moniteur lui-même)."""
    disks = local_disks()
    if disks:
        try:
            reboot = os.path.exists("/var/run/reboot-required")
        except OSError:
            reboot = False
        report["hub"] = {
            "name": os.environ.get("VIGICORTEX_HUB_NAME") or socket.gethostname(),
            "disks": disks,
            "disk_alerts": disk_alerts(disks, warn, crit),
            "reboot_required": reboot,
        }
    return report


def build_report(data_dir: str) -> dict:
    hosts: dict[str, dict] = {}
    for name in sorted(os.listdir(data_dir)):
        host_dir = os.path.join(data_dir, name)
        if not os.path.isdir(host_dir) or not is_target_dir(name):
            continue
        inv = _read_json(os.path.join(host_dir, "os.latest.json"))
        vuls = _read_json(os.path.join(host_dir, "vuls.latest.json"))
        state = _read_json(os.path.join(host_dir, "state.latest.json"))
        disk = _read_json(os.path.join(host_dir, "disk.latest.json"))
        metrics = _read_json(os.path.join(host_dir, "metrics.latest.json"))
        if inv is None and vuls is None and state is None and disk is None:
            continue
        disks = disk.get("disks", []) if isinstance(disk, dict) else []

        os_info = (inv or {}).get("os", {})
        inv_services = (inv or {}).get("services", [])
        containers = (inv or {}).get("containers", [])
        logs = (inv or {}).get("logs", [])

        raw_vulns = (vuls or {}).get("vulns", []) if isinstance(vuls, dict) else []
        # Audit D25 (24/11) : vuls.latest.json porte TOUS les CVE du tracker
        # (y compris les classées « fixed » par le matcheur natif). Le digest
        # ne compte que les RISQUES (non corrigés) — sinon une machine à jour
        # affichait des milliers de CVE déjà patchées et chaque CVE résolue
        # dans le tracker déclenchait « nouveaux risques ». Filtrage :
        # classification == « fixed » (sortie native) ou fixedState ==
        # « fixed » (sortie Vuls historique, sans classification).
        vulns = []
        for v in raw_vulns:
            if _is_fixed(v):
                continue
            sev = v.get("severity") or severity_of(v.get("cvss"))
            vulns.append({
                "id": v.get("id"),
                "cvss": v.get("cvss"),
                "severity": sev,
                "package": v.get("package"),
                "installed": v.get("installed"),
                "fixed": v.get("fixed"),
                "fixedState": v.get("fixedState"),
            })
        risk_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
        for v in vulns:
            risk_counts[v["severity"]] = risk_counts.get(v["severity"], 0) + 1

        state_svcs = (state or {}).get("services", []) if isinstance(state, dict) else []
        failed_units = ((state or {}).get("failed_units") or []) if isinstance(state, dict) else []
        state_map = {s.get("name"): s for s in state_svcs}
        services, seen = [], set()
        for s in inv_services:
            st = state_map.get(s, {})
            services.append({"name": s, "status": st.get("status", "unknown"),
                             "latency_ms": st.get("latency_ms")})
            seen.add(s)
        for s in state_svcs:
            if s.get("name") not in seen:
                services.append({"name": s.get("name"), "status": s.get("status"),
                                 "latency_ms": s.get("latency_ms")})

        hosts[name] = {"os": os_info, "services": services, "containers": containers,
                       "logs": logs, "vulns": vulns, "risk_counts": risk_counts,
                       "disks": disks, "disk_alerts": disk_alerts(disks),
                       "failed_units": failed_units,
                       "metrics": (metrics or {}).get("metrics") if isinstance(metrics, dict) else None}
    return {"generated_at": datetime.now(timezone.utc).isoformat(), "hosts": hosts}


def _cap_slope_per_day(points) -> float | None:
    """Pente par moindres carrés (%/jour) sur la fenêtre
    CAP_SLOPE_WINDOW_S — None si <12 points ou si la pente reste sous le
    palier de bruit (CAP_NOISE_PER_DAY) (D32)."""
    if not points:
        return None
    t_last = points[-1].get("ts", 0)
    pts = [p for p in points if t_last - p.get("ts", 0) <= CAP_SLOPE_WINDOW_S]
    if len(pts) < 12:
        return None
    t0 = pts[0].get("ts", 0)
    xs = [(p.get("ts", 0) - t0) / 86400.0 for p in pts]
    ys = [p.get("pct", 0) for p in pts]
    n = len(pts)
    mx = sum(xs) / n
    my = sum(ys) / n
    den = sum((x - mx) ** 2 for x in xs)
    if den <= 0:
        return None
    return sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / den


def capacity_etas(samples: dict) -> dict:
    """{"host|mount": [{ts, pct}, ...]} → {"host|mount": {pct, rate,
    warn_days, crit_days}} — uniquement les croissances nettes > bruit
    (D32)."""
    # Mêmes seuils que disk_level/disk_alerts (env VIGICORTEX_DISK_*_PCT —
    # jamais deux sources de seuils, audit MOYEN-13a).
    warn = _env_int("VIGICORTEX_DISK_WARN_PCT", DISK_WARN_PCT)
    crit = _env_int("VIGICORTEX_DISK_CRIT_PCT", DISK_CRIT_PCT)
    out = {}
    for key, pts in (samples or {}).items():
        slope = _cap_slope_per_day(pts)
        if slope is None or slope < CAP_NOISE_PER_DAY:
            continue
        last = pts[-1].get("pct", 0)
        out[key] = {"pct": last, "rate": round(slope, 2),
                    "warn_days": max(0.0, (warn - last) / slope),
                    "crit_days": max(0.0, (crit - last) / slope)}
    return out


def attach_capacity(report: dict, data_dir: str) -> dict:
    """Ajoute, par host ET au hub, le champ ``capacity`` : les prévisions
    (D32) issues des échantillons data/_capacity/samples.json (lecture
    seule ici ; capacity_sample() écrit le point courant)."""
    etas = capacity_etas(
        _read_json(os.path.join(data_dir, CAP_DIR, CAP_FILE)) or {})
    def attach(name, d):
        if not isinstance(d, dict):
            return
        caps = []
        for disc in d.get("disks", []) or []:
            e = etas.get(f"{name}|{disc.get('mount')}")
            if e:
                caps.append({"mount": disc.get("mount"), **e})
        d["capacity"] = caps
    for name, d in (report.get("hosts") or {}).items():
        attach(name, d)
    attach("hub", report.get("hub") or {})
    return report


def capacity_sample(data_dir: str, report: dict, now: float | None = None) -> None:
    """Échantillonnage horaire de la charge disque (D32) : append {ts, pct}
    par (host, mount) dans data/_capacity/samples.json (rétention 21 j,
    ~40 Ko max) — le dataset que capacity_etas() consultera au run suivant.
    Répertoire en 2770 (leçon D27 : UMask 027).

    Pas d'écriture si le contenu ne change pas (aucun disque à échantillonner)
    : pas de churn mtime inutile (audit MOYEN-12 — et l'écriture, quand elle
    a lieu, passe par atomic_write_json : jamais de fichier partiel)."""
    now = int(now if now is not None else time.time())
    cap_dir = os.path.join(data_dir, CAP_DIR)
    path = os.path.join(cap_dir, CAP_FILE)
    samples = _read_json(path) or {}
    before = json.dumps(samples, sort_keys=True)

    def add(host, disks):
        for d in disks or []:
            mount, pct = d.get("mount"), d.get("use_pct")
            if not mount or pct is None:
                continue
            key = f"{host}|{mount}"
            s = [x for x in samples.get(key, [])
                 if now - x.get("ts", 0) <= CAP_RETENTION_S]
            s.append({"ts": now, "pct": int(pct)})
            samples[key] = s[-CAP_MAX_POINTS:]

    for name, h in (report.get("hosts") or {}).items():
        if isinstance(h, dict):
            add(name, h.get("disks"))
    if isinstance(report.get("hub"), dict):
        add("hub", report["hub"].get("disks"))
    if json.dumps(samples, sort_keys=True) == before:
        return
    os.makedirs(cap_dir, mode=0o2770, exist_ok=True)
    try:
        os.chmod(cap_dir, 0o2770)
    except OSError:
        pass
    atomic_write_json(path, samples)


def _risk_key(host: str, v: dict):
    return (host, v.get("id"))


def _disk_state_map(report: dict | None) -> dict:
    """(host, mount) → alerte courante, hosts ET hub confondus."""
    out: dict = {}
    rep = report or {}
    for name, d in rep.get("hosts", {}).items():
        for a in d.get("disk_alerts", []):
            out[(name, a.get("mount"))] = a
    hub = rep.get("hub")
    if isinstance(hub, dict):
        for a in hub.get("disk_alerts", []):
            out[("hub", a.get("mount"))] = a
    return out


def _cap_warn_keys(rep: dict | None, thresh: float = CAP_ETA_WARN_DAYS) -> dict:
    """{"host|mount": prévision} — les monts dont la prévision atteint le
    seuil warn en moins de thresh jours (D32), cibles + hub."""
    out = {}
    def scan(name, d):
        if not isinstance(d, dict):
            return
        for c in d.get("capacity", []) or []:
            if c.get("warn_days", 1e9) < thresh:
                out[f"{name}|{c.get('mount')}"] = {"host": name, **c}
    for name, d in ((rep or {}).get("hosts") or {}).items():
        scan(name, d)
    scan("hub", (rep or {}).get("hub") or {})
    return out


def diff_reports(prev: dict | None, curr: dict) -> dict:
    prev_hosts = (prev or {}).get("hosts", {})
    curr_hosts = curr.get("hosts", {})
    new_hosts = sorted(set(curr_hosts) - set(prev_hosts))
    gone_hosts = sorted(set(prev_hosts) - set(curr_hosts))

    prev_risks = {_risk_key(h, v): v for h, d in prev_hosts.items() for v in d.get("vulns", [])}
    curr_risks = {_risk_key(h, v): v for h, d in curr_hosts.items() for v in d.get("vulns", [])}
    new_risks = [{"host": h, **v} for (h, v) in ((h, v) for h, d in curr_hosts.items() for v in d.get("vulns", []))
                 if _risk_key(h, v) not in prev_risks]
    gone_risks = [{"host": h, "id": v.get("id")} for (h, v) in ((h, v) for h, d in prev_hosts.items() for v in d.get("vulns", []))
                  if _risk_key(h, v) not in curr_risks]

    state_changes = []
    for h in sorted(set(prev_hosts) & set(curr_hosts)):
        p = {s["name"]: s.get("status") for s in prev_hosts[h].get("services", [])}
        c = {s["name"]: s.get("status") for s in curr_hosts[h].get("services", [])}
        for nm in sorted(set(p) | set(c)):
            if p.get(nm) != c.get(nm) and p.get(nm) is not None and c.get(nm) is not None:
                state_changes.append({"host": h, "service": nm, "from": p.get(nm), "to": c.get(nm)})

    crit_high = [r for r in new_risks if r.get("severity") in ("critical", "high")]

    # Disque : alerte à la FRANCHISSE (nouveau ou escalade de niveau) et
    # "levée" au retour sous le seuil — pas de rebrame horaire tant que la
    # partition reste au-dessus du seuil au même niveau.
    prev_disk = _disk_state_map(prev)
    curr_disk = _disk_state_map(curr)
    new_disk_alerts = []
    cleared_disk_alerts = []
    for key, a in curr_disk.items():
        p = prev_disk.get(key)
        if p is None or _LVL_RANK[a.get("level", "warn")] < _LVL_RANK.get(p.get("level"), 1):
            new_disk_alerts.append({"host": key[0], **a})
    for key, a in prev_disk.items():
        if key not in curr_disk:
            cleared_disk_alerts.append({"host": key[0], **a})
    _sort_disk = lambda a: ({"critical": 0, "warn": 1}.get(a.get("level"), 2), a.get("host", ""), a.get("mount", ""))
    new_disk_alerts.sort(key=_sort_disk)
    cleared_disk_alerts.sort(key=_sort_disk)

    prev_cap = _cap_warn_keys(prev)
    curr_cap = _cap_warn_keys(curr)

    # Reboot requis (D29) : basculement needs-reboot (cibles + hub), signalé
    # dans les deux sens. Le diff exige les deux côtés connus (bool) : une
    # cible sans metrics (None) ne produit pas de faux changement. Le «
    # notable » du rapport quotidien ne se déclenche QUE sur le passage à
    # requis (l'alerte de levée du notifieur santé couvre le passage retour).
    reboot_changes = []
    for h in sorted(set(prev_hosts) & set(curr_hosts)):
        pm = prev_hosts[h].get("metrics")
        cm = curr_hosts[h].get("metrics")
        p_rb = pm.get("reboot_required") if isinstance(pm, dict) else None
        c_rb = cm.get("reboot_required") if isinstance(cm, dict) else None
        if p_rb is not None and c_rb is not None and bool(p_rb) != bool(c_rb):
            reboot_changes.append({"host": h, "from": bool(p_rb), "to": bool(c_rb)})
    p_hub, c_hub = (prev or {}).get("hub"), curr.get("hub")
    if (isinstance(p_hub, dict) and isinstance(c_hub, dict)
            and p_hub.get("reboot_required") is not None
            and c_hub.get("reboot_required") is not None
            and bool(p_hub["reboot_required"]) != bool(c_hub["reboot_required"])):
        reboot_changes.append({"host": "hub",
                               "from": bool(p_hub["reboot_required"]),
                               "to": bool(c_hub["reboot_required"])})

    return {
        "new_hosts": new_hosts,
        "gone_hosts": gone_hosts,
        "new_risks": sorted(new_risks, key=lambda r: (SEV_ORDER.get(r.get("severity", "unknown"), 9), r.get("host", ""), r.get("id", ""))),
        "gone_risks": gone_risks,
        "state_changes": state_changes,
        "new_disk_alerts": new_disk_alerts,
        "cleared_disk_alerts": cleared_disk_alerts,
        "reboot_changes": reboot_changes,
        # D32 : prévisions capacité — « new » = franchissement sous le seuil
        # d'alerte (CAP_ETA_WARN_DAYS) ; « cleared » = retour au-dessus. Une
        # prévision déjà sous le seuil au run précédent n'est pas rebramée.
        "new_capacity_alerts": [curr_cap[k] for k in
                                sorted(set(curr_cap) - set(prev_cap))],
        "cleared_capacity_alerts": [prev_cap[k] for k in
                                    sorted(set(prev_cap) - set(curr_cap))],
        "new_critical_high": len(crit_high),
        "new_down": sum(1 for c in state_changes if c.get("to") == "down"),
    }


def render_summary(report: dict, diff: dict | None) -> str:
    lines = [f"{len(report.get('hosts', {}))} host(s) monitored."]
    if diff:
        if diff["new_hosts"]:
            lines.append(f"+{len(diff['new_hosts'])} new host(s): {', '.join(diff['new_hosts'])}")
        if diff["new_risks"]:
            lines.append(f"{len(diff['new_risks'])} new risk(s) ({diff['new_critical_high']} critical/high).")
            for r in diff["new_risks"][:5]:
                lines.append(f"  [{r.get('severity')}] {r.get('host')}: {r.get('id')} "
                             f"({r.get('package')} {r.get('installed')} → fix {r.get('fixed')})")
        for c in diff["state_changes"]:
            lines.append(f"  state: {c['host']}:{c['service']} {c['from']} → {c['to']}")
        for a in diff["new_disk_alerts"]:
            avail = a.get("avail_kb")
            free = f"{avail // (1024 * 1024)} GiB" if avail is not None and avail >= 1024 * 1024 else (
                f"{avail // 1024} MiB" if avail is not None else "?")
            lines.append(f"  DISK {a.get('level')}: {a.get('host')}:{a.get('mount')} at "
                         f"{a.get('use_pct')}% ({free} free)")
        for a in diff["cleared_disk_alerts"]:
            lines.append(f"  DISK ok: {a.get('host')}:{a.get('mount')} back below threshold "
                         f"(was {a.get('use_pct')}%)")
        for c in diff.get("reboot_changes", []):
            if c.get("to"):
                lines.append(f"  REBOOT {c['host']}: requis (correctifs non actifs)")
            else:
                lines.append(f"  REBOOT {c['host']}: effectué (plus requis)")
        for c in diff.get("new_capacity_alerts", []):
            lines.append(f"  CAPACITY {c.get('host')}:{c.get('mount')} → 85 % dans "
                         f"~{c.get('warn_days', 0):.0f} j ({c.get('rate')} %/j, "
                         f"95 % dans ~{c.get('crit_days', 0):.0f} j)")
        if (not diff["new_risks"] and not diff["state_changes"] and not diff["new_hosts"]
                and not diff["gone_hosts"] and not diff["new_disk_alerts"]
                and not diff["cleared_disk_alerts"] and not diff["reboot_changes"]
                and not diff.get("new_capacity_alerts")):
            lines.append("no change since last report.")
    else:
        for h, d in report.get("hosts", {}).items():
            ch = [v for v in d.get("vulns", []) if v.get("severity") in ("critical", "high")]
            if ch:
                lines.append(f"{h}: {len(ch)} critical/high risk(s) (baseline).")
            for a in d.get("disk_alerts", []):
                lines.append(f"{h}:{a.get('mount')} at {a.get('use_pct')}% "
                             f"({a.get('level')}) — disk baseline.")
    return "\n".join(lines)


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "") or default)
    except ValueError:
        return default


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_run = sub.add_parser("run", help="build report, diff vs last, print JSON, store last")
    p_run.add_argument("--data-dir", required=True)
    args = ap.parse_args(argv)
    if args.cmd == "run":
        dd = args.data_dir
        warn = _env_int("VIGICORTEX_DISK_WARN_PCT", DISK_WARN_PCT)
        crit = _env_int("VIGICORTEX_DISK_CRIT_PCT", DISK_CRIT_PCT)
        curr = inject_hub(build_report(dd), warn, crit)
        attach_capacity(curr, dd)    # D32 : prévisions depuis les échantillons
        capacity_sample(dd, curr)    # D32 : point courant (le run suivant verra)
        last_path = os.path.join(dd, LAST_REPORT_REL)
        prev = _read_json(last_path)
        diff = diff_reports(prev, curr) if prev else None
        out = {"first_run": prev is None, "report": curr, "diff": diff,
               "summary": render_summary(curr, diff)}
        print(json.dumps(out, indent=2))
        # Baseline du digest horaire (pas celle du rapport mail, audit
        # CRITIQUE-8) — écriture atomique (audit MOYEN-12).
        atomic_write_json(last_path, curr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
