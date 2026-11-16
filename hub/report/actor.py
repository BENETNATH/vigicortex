#!/usr/bin/env python3
"""Acteur rapport Watchtower — l'interface de l'Hermes du hub.

Croise le digest (inventaire + vulns + état, data-dir) avec les moniteurs
Kuma (optionnel, /metrics), et produit un rapport lisible EN FRANÇAIS,
prêt à être envoyé tel quel sur Telegram.

Le rapport ne JUGE pas : il liste les faits (nouveaux risques, services
down, disques, top risques par hôte) + une ligne bande passante seulement
si une cible a saturé le seuil. L'interprétation revient à Hermes, qui le
poste dans le groupe Rocket.Chat « Alertes-hermes ».

Usage :
  actor.py report --data-dir <dir> [--kuma-url http://127.0.0.1:8793 --kuma-key uk...]
"""
import argparse
import os
import re
import sys
import urllib.request
from datetime import datetime, timezone

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_HERE, "..", "digest"))

import digest  # noqa: E402
import push_stats  # noqa: E402

SEV_FR = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "unknown": "non-évalué"}


def kuma_down_monitors(metrics_text: str) -> list[str]:
    """Noms des moniteurs Kuma au statut DOWN (monitor_status == 0).
    1=UP, 0=DOWN, 2=PENDING — PENDING ne fait pas alerte."""
    down = []
    # Kuma >= 1.23 expose plusieurs labels par ligne (monitor_name, monitor_type,
    # monitor_url, ...) — `[^}]*` couvre les deux formats (ancien et actuel).
    for m in re.finditer(r'monitor_status\{monitor_name="([^"]+)"[^}]*\}\s+(\d+)', metrics_text):
        if m.group(2) == "0":
            down.append(m.group(1))
    return sorted(down)


def kuma_metrics(url: str, api_key: str) -> str:
    """GET /metrics de Kuma (Basic auth : user vide + clé API)."""
    import base64
    req = urllib.request.Request(
        url.rstrip("/") + "/metrics",
        headers={"Authorization": "Basic " + base64.b64encode((":" + api_key).encode()).decode()},
    )
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.read().decode()


def _disk_lines(d: dict) -> list[str]:
    """Ligne(s) espace disque : les partitions au-dessus du seuil d'abord,
    sinon le pire remplissage (fait, sans jugement — l'acteur interprète)."""
    disks = d.get("disks") or []
    if not disks:
        return []
    alerts = d.get("disk_alerts") or []
    lines = []
    if alerts:
        parts = [f"{a['mount']} {a['use_pct']}% [{a['level']}]" for a in alerts]
        lines.append(f"  disques  : ⚠ {' ; '.join(parts)}")
    else:
        worst = max(disks, key=lambda x: x.get("use_pct", 0))
        avail = worst.get("avail_kb")
        free = (f"{avail // (1024 * 1024)} GiB" if avail is not None and avail >= 1024 * 1024
                else f"{avail // 1024} MiB" if avail is not None else "?")
        lines.append(f"  disques  : OK — pire : {worst['mount']} {worst['use_pct']}% ({free} libres)")
    return lines


def _host_lines(name: str, d: dict) -> list[str]:
    lines = []
    osn = (d.get("os") or {}).get("name") or "OS inconnu"
    lines.append(f"{name} — {osn}")
    svcs = d.get("services") or []
    if svcs:
        up = sum(1 for s in svcs if s.get("status") == "up")
        down = [s["name"] for s in svcs if s.get("status") == "down"]
        unknown = [s["name"] for s in svcs if s.get("status") not in ("up", "down")]
        if down:
            lines.append(f"  services : {up}/{len(svcs)} up — DOWN : {', '.join(down)}")
        elif unknown:
            lines.append(f"  services : {up}/{len(svcs)} up — inconnu : {', '.join(unknown)}")
        else:
            lines.append(f"  services : {up}/{len(svcs)} up")
    else:
        lines.append("  services : aucun suivi")
    rc = d.get("risk_counts") or {}
    vulns = d.get("vulns") or []
    if vulns:
        parts = [f"{rc.get(k, 0)} {SEV_FR[k]}" for k in ("critical", "high", "medium", "low", "unknown") if rc.get(k, 0)]
        lines.append(f"  risques  : {len(vulns)} vulns — {', '.join(parts) if parts else '0 évaluées'}")
        top = sorted(
            (v for v in vulns if v.get("cvss") is not None),
            key=lambda v: (-float(v["cvss"]), v.get("id") or ""),
        )[:5]
        for v in top:
            lines.append(f"    {v.get('id')} ({v.get('cvss')}, {SEV_FR.get(v.get('severity'), '?')}) — "
                         f"{v.get('package')} {v.get('installed') or '?'}")
    else:
        lines.append("  risques  : aucune vuln connue")
    lines.extend(_disk_lines(d))
    return lines


def fr_report(data_dir: str, kuma_down: list[str] | None = None) -> str:
    """Rapport croisé FR (pur : ne modifie pas le data-dir ; le hub est
    ajouté via inject_hub mais rien n'est persisté ici)."""
    curr = digest.inject_hub(digest.build_report(data_dir))
    last = digest._read_json(os.path.join(data_dir, "_last_report.json"))
    diff = digest.diff_reports(last, curr) if last else None

    ts = datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M UTC")
    hosts = curr.get("hosts", {})
    lines = [f"WATCHTOWER — rapport du {ts}", "━" * 32, f"Hosts : {len(hosts)}"]

    for name in sorted(hosts):
        lines.extend(_host_lines(name, hosts[name]))

    hub = curr.get("hub")
    if hub:
        lines.append("")
        lines.append(f"Hub de supervision : {hub.get('name') or '?'} (partitions du hub)")
        lines.extend(_disk_lines(hub))

    if diff:
        nr = diff.get("new_risks") or []
        lines.append("")
        lines.append(f"Nouveaux risques depuis le dernier rapport : {len(nr)} "
                     f"({diff.get('new_critical_high', 0)} critical/high)")
        for r in nr[:10]:
            lines.append(f"  [{SEV_FR.get(r.get('severity'), '?')}] {r.get('host')}: "
                         f"{r.get('id')} — {r.get('package')} {r.get('installed') or '?'}"
                         + (f" (fix : {r.get('fixed')})" if r.get("fixed") else ""))
        for c in diff.get("state_changes") or []:
            lines.append(f"  état : {c['host']}:{c['service']} {c['from']} → {c['to']}")
        for a in diff.get("new_disk_alerts") or []:
            avail = a.get("avail_kb")
            free = (f"{avail // (1024 * 1024)} GiB" if avail is not None and avail >= 1024 * 1024
                    else f"{avail // 1024} MiB" if avail is not None else "?")
            lines.append(f"  DISQUE [{a.get('level')}] {a.get('host')}:{a.get('mount')} "
                         f"à {a.get('use_pct')}% ({free} libres)")
        for a in diff.get("cleared_disk_alerts") or []:
            lines.append(f"  DISQUE ok : {a.get('host')}:{a.get('mount')} de nouveau sous le seuil")
        if diff.get("gone_risks"):
            lines.append(f"  {len(diff['gone_risks'])} risque(s) disparu(s) (corrigés ou non remontés).")
        if not nr and not diff.get("state_changes") and not diff.get("new_hosts") \
                and not diff.get("gone_hosts") and not diff.get("gone_risks") \
                and not diff.get("new_disk_alerts") and not diff.get("cleared_disk_alerts"):
            lines.append("  aucun changement depuis le dernier rapport.")
        if diff.get("new_hosts"):
            lines.append(f"  nouveaux hosts : {', '.join(diff['new_hosts'])}")
    else:
        lines.append("")
        lines.append("Premier rapport (baseline) — les comparaisons démarrent au prochain run.")

    if kuma_down:
        lines.append("")
        lines.append(f"Alertes Kuma : {len(kuma_down)} moniteur(s) DOWN")
        for m in kuma_down:
            lines.append(f"  {m}")

    # Bande passante push (anti-saturation) : une ligne UNIQUEMENT si une
    # cible a transféré plus que le seuil sur la fenêtre du rapport —
    # télémétrie discrète sinon (le groupe RC reste des faits/alertes).
    try:
        thr = float(os.environ.get("WATCHTOWER_PUSH_THRESHOLD_MB", "10"))
        stats = push_stats.recent_push_bytes(data_dir, push_stats.DEFAULT_WINDOW_S)
        for ln in push_stats.saturation_lines(stats, thr):
            lines.append(f"  {ln}")
    except Exception:
        pass  # la télémétrie ne doit jamais invalider le rapport

    return "\n".join(lines)


def run_report(data_dir: str, kuma_down: list[str] | None = None) -> str:
    """Rapport FR + persistance de la baseline (même règle que `digest run`) :
    diff vs `_last_report.json` stocké, puis le rapport courant est re-stocké.
    Un run = un rapport, idempotent pour un cron."""
    import json
    text = fr_report(data_dir, kuma_down=kuma_down)
    # MÊME rapport que celui affiché (hub inclus) : la baseline persistée doit
    # rester comparable au prochain diff (digest timer ou acteur).
    curr = digest.inject_hub(digest.build_report(data_dir))
    with open(os.path.join(data_dir, "_last_report.json"), "w") as f:
        json.dump(curr, f)
    return text


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Acteur rapport Watchtower (FR)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("report", help="produit le rapport croisé FR")
    p.add_argument("--data-dir", required=True)
    p.add_argument("--kuma-url", default=None, help="URL Kuma (ex. http://127.0.0.1:8793)")
    p.add_argument("--kuma-key", default=None, help="clé API Kuma (auth /metrics)")
    args = ap.parse_args(argv)

    kuma_down = None
    if args.kuma_url and args.kuma_key:
        try:
            kuma_down = kuma_down_monitors(kuma_metrics(args.kuma_url, args.kuma_key))
        except Exception as e:  # Kuma indisponible ≠ rapport invalide
            print(f"[warn] Kuma injoignable : {e}", file=sys.stderr)
    print(run_report(args.data_dir, kuma_down=kuma_down))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
