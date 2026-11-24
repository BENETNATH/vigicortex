#!/usr/bin/env python3
"""Acteur rapport VigiCortex — l'interface de l'Hermes du hub.

Croise le digest (inventaire + vulns + état, data-dir) avec la santé du hub
(analyse 15 min, data/analysis/latest.json — D22 : remplace les moniteurs
Kuma, retirés), et produit un rapport lisible EN FRANÇAIS, prêt à être
envoyé tel quel par email.

Le rapport ne JUGE pas : il liste les faits (nouveaux risques, services
down, disques, top risques par hôte) + une ligne bande passante seulement
si une cible a saturé le seuil. L'interprétation revient à Hermes.

Usage :
  actor.py report --data-dir <dir>
"""
import argparse
import json
import os
import sys
from datetime import datetime, timezone

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_HERE, "..", "digest"))
sys.path.insert(0, os.path.join(_HERE, "..", "alert"))
sys.path.insert(0, os.path.join(_HERE, "..", "analysis"))

import digest  # noqa: E402
import push_stats  # noqa: E402
import pending_health  # noqa: E402  (hub/alert/pending_health.py)
from analyze import SEV_ORDER  # noqa: E402

SEV_FR = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "unknown": "non-évalué"}


def hub_health_lines(data_dir: str) -> list[str]:
    """Santé des briques du hub depuis data/analysis/latest.json (D22 :
    l'analyseur 15 min sonde loki/enrollment/gateway + fraîcheur des caches
    CVE (ST + OVAL, max_age 24 h) — Kuma retiré ; D25 : la sonde Vuls est
    remplacée par vulns_data ok/stale/missing).
    Silencieux si tout est ok ou si l'analyse est absente (jamais fatal)."""
    p = os.path.join(data_dir, "analysis", "latest.json")
    try:
        with open(p) as f:
            analysis = json.load(f)
    except (OSError, json.JSONDecodeError):
        return []
    services = ((analysis.get("hub") or {}).get("services")) or {}
    bad = sorted(f"{k} {v}" for k, v in services.items() if v != "ok")
    if not bad:
        return []
    return ["Hub de supervision : ⚠ « " + " ; ".join(bad) + " »"]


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
        # audit HAUT-5 : tri par severity réelle (urgency ST / severity OVAL) —
        # le filtre `cvss is not None` vidait le top des vulns natives, qui
        # n'ont pas de CVSS (source NVD séparée).
        top = sorted(
            vulns,
            key=lambda v: (SEV_ORDER.get(v.get("severity") or "unknown", 9),
                           v.get("id") or ""),
        )[:5]
        for v in top:
            sev = SEV_FR.get(v.get("severity"), "?")
            score = f"cvss {v['cvss']} — {sev}" if v.get("cvss") is not None else sev
            lines.append(f"    {v.get('id')} ({score}) — "
                         f"{v.get('package')} {v.get('installed') or '?'}")
    else:
        lines.append("  risques  : aucune vuln connue")
    # Unités systemd en échec (au-delà des services suivis) — signal d'oubli
    # ou d'incident, même pour un service que personne n'a mis dans la liste.
    failed = d.get("failed_units") or []
    if failed:
        lines.append(f"  unités   : ⚠ {len(failed)} en échec — {', '.join(failed[:5])}")
    # Perf (D24 : nouvelles collectes) — reboot-required d'abord : c'est la
    # question « le correctif est-il ACTIF ? » qui compte après un apt upgrade.
    m = d.get("metrics") or {}
    if m.get("reboot_required"):
        pkgs = m.get("reboot_required_pkgs")
        extra = f" ({pkgs} paquet(s))" if pkgs else ""
        lines.append(f"  noyau    : ⚠ REBOOT REQUIS{extra} — correctifs non actifs")
    if m.get("load1") is not None and m.get("mem_total_kb"):
        mem_pct = None
        if m.get("mem_avail_kb") is not None and m["mem_total_kb"]:
            mem_pct = round(100 * (1 - m["mem_avail_kb"] / m["mem_total_kb"]))
        mem_txt = f", mémo {mem_pct} %" if mem_pct is not None else ""
        lines.append(f"  charge   : {m['load1']:.2f} (1 min) / {m.get('load5', 0):.2f} (5 min){mem_txt}")
    lines.extend(_disk_lines(d))
    return lines


def fr_report(data_dir: str) -> str:
    """Rapport croisé FR (pur : ne modifie pas le data-dir ; le hub est
    ajouté via inject_hub mais rien n'est persisté ici).

    Diff contre la baseline du RAPPORT MAIL (audit CRITIQUE-8) — pas celle
    du digest horaire : l'acteur produit le rapport quotidien, et un diff
    contre la baseline horaire du digest s'annulerait (run horaire vs
    quotidien)."""
    # attach_capacity (D32) : le diff doit voir les prévisions (sinon
    # new_capacity_alerts est toujours vide — audit bloquant D29/D32).
    curr = digest.attach_capacity(
        digest.inject_hub(digest.build_report(data_dir)), data_dir)
    last = digest._read_json(os.path.join(data_dir, digest.MAIL_LAST_REPORT_REL))
    diff = digest.diff_reports(last, curr) if last else None

    ts = datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M UTC")
    hosts = curr.get("hosts", {})
    lines = [f"VIGICORTEX — rapport du {ts}", "━" * 32, f"Hosts : {len(hosts)}"]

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
        for c in diff.get("reboot_changes") or []:
            if c.get("to"):
                lines.append(f"  REBOOT {c.get('host')}: requis (correctifs non actifs)")
            else:
                lines.append(f"  REBOOT {c.get('host')}: effectué (plus requis)")
        for a in diff.get("new_capacity_alerts") or []:
            lines.append(f"  CAPACITÉ {a.get('host')}:{a.get('mount')} → 85 % dans "
                         f"~{a.get('warn_days', 0):.0f} j ({a.get('rate')} %/j, "
                         f"95 % dans ~{a.get('crit_days', 0):.0f} j)")
        if diff.get("gone_risks"):
            lines.append(f"  {len(diff['gone_risks'])} risque(s) disparu(s) (corrigés ou non remontés).")
        if not nr and not diff.get("state_changes") and not diff.get("new_hosts") \
                and not diff.get("gone_hosts") and not diff.get("gone_risks") \
                and not diff.get("new_disk_alerts") and not diff.get("cleared_disk_alerts") \
                and not diff.get("reboot_changes") and not diff.get("new_capacity_alerts"):
            lines.append("  aucun changement depuis le dernier rapport.")
        if diff.get("new_hosts"):
            lines.append(f"  nouveaux hosts : {', '.join(diff['new_hosts'])}")
    else:
        lines.append("")
        lines.append("Premier rapport (baseline) — les comparaisons démarrent au prochain run.")

    # Santé du hub (D22 : analyse 15 min — remplace les moniteurs Kuma).
    lines.extend(hub_health_lines(data_dir))

    # Santé de la chaîne d'alerte : une alerte en pending depuis > 1 h est un
    # signal en soi (SMTP/Matrix down) — le rapport devient le chien de garde
    # des alertes elles-mêmes (chemin indépendant des notifieurs).
    try:
        lines.extend(pending_health.pending_summary(data_dir))
    except Exception:
        pass  # la télémétrie ne doit jamais invalider le rapport

    # Bande passante push (anti-saturation) : une ligne UNIQUEMENT si une
    # cible a transféré plus que le seuil sur la fenêtre du rapport —
    # télémétrie discrète sinon (le groupe RC reste des faits/alertes).
    try:
        thr = float(os.environ.get("VIGICORTEX_PUSH_THRESHOLD_MB", "10"))
        stats = push_stats.recent_push_bytes(data_dir, push_stats.DEFAULT_WINDOW_S)
        for ln in push_stats.saturation_lines(stats, thr):
            lines.append(f"  {ln}")
    except Exception:
        pass  # la télémétrie ne doit jamais invalider le rapport

    return "\n".join(lines)


def run_report(data_dir: str) -> str:
    """Rapport FR + persistance de la baseline MAIL (audit CRITIQUE-8) :
    diff vs `_last_mail_report.json` stocké, puis le rapport courant est
    re-stocké. La baseline du digest horaire (`_last_report.json`) n'est
    JAMAIS touchée ici — elle appartient au digest. Un run = un rapport,
    idempotent pour un cron."""
    text = fr_report(data_dir)
    # MÊME rapport que celui affiché (hub inclus) : la baseline persistée doit
    # rester comparable au prochain diff (acteur) — prévisions incluses
    # (attach_capacity, D32), sinon le diff suivant ne verrait pas la
    # capacité (audit bloquant D29/D32).
    curr = digest.attach_capacity(
        digest.inject_hub(digest.build_report(data_dir)), data_dir)
    # Écriture atomique (audit MOYEN-12) — jamais de fichier partiel visible
    # par le digest concurrent.
    digest.atomic_write_json(
        os.path.join(data_dir, digest.MAIL_LAST_REPORT_REL), curr)
    return text


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Acteur rapport VigiCortex (FR)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("report", help="produit le rapport croisé FR")
    p.add_argument("--data-dir", required=True)
    args = ap.parse_args(argv)

    print(run_report(args.data_dir))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
