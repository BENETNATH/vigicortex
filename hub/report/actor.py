#!/usr/bin/env python3
"""Acteur rapport VigiCortex — l'interface de l'agent du hub.

Croise le digest (inventaire + vulns + état, data-dir) avec la santé du hub
(analyse 15 min, data/analysis/latest.json — D22 : remplace les moniteurs
Kuma, retirés), et produit un rapport lisible EN FRANÇAIS, prêt à être
envoyé tel quel par email.

Format focalisé à l'essentiel (factuel, bref, efficace) :
  ligne 1 — date ;
  ligne 2 — NB CIBLES, NB OK, NB À TRAITER ;
  « OK : … » — les cibles sans rien ;
  par cible à traiter — risque (HAUT / MOYEN / BAS) + ses tâches
  (reboot, disques, services down, unités en échec, vulns crit/high) ;
  puis le delta (« Nouveaux risques depuis le dernier rapport ») et la
  santé du hub (uniquement si un souci).

Risque d'une cible (règle factuelle, le plus grave l'emporte) :
  HAUT  — reboot requis (correctifs noyau inactifs) ou disque au seuil crit ;
  MOYEN — disque au seuil warn, vulns critical/high, unité en échec ;
  BAS   — service down/inconnu, vulns medium/low seulement ;
  ok    — aucune tâche.

Le rapport ne JUGE pas au-delà du niveau de risque : il liste les faits.
L'interprétation revient à l'agent.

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


def _disk_alert_lines(d: dict) -> list[str]:
    """Ligne disques : SEULEMENT les partitions au-dessus du seuil — un
    disque sain n'est pas une tâche (la ligne « OK — pire » est supprimée)."""
    alerts = d.get("disk_alerts") or []
    if not alerts:
        return []
    parts = [f"{a['mount']} {a['use_pct']}% [{a['level']}]" for a in alerts]
    return [f"  disque   : {' ; '.join(parts)}"]


def _host_finding_lines(name: str, d: dict) -> list[str]:
    """Lignes actionnables d'une cible (les tâches à faire) — liste vide =
    cible saine. Fait brut sans jugement : reboot, disques, services,
    unités en échec, vulns critical/high (top 3 par sévérité réelle —
    audit HAUT-5 : le filtre `cvss is not None` vidait le top des vulns
    natives, qui n'ont pas de CVSS)."""
    lines = []
    m = d.get("metrics") or {}
    if m.get("reboot_required"):
        pkgs = m.get("reboot_required_pkgs")
        extra = f" ({pkgs} paquet(s) noyau)" if pkgs else ""
        lines.append(f"  reboot   : REBOOT REQUIS{extra} — correctifs non actifs")
    lines.extend(_disk_alert_lines(d))
    svcs = d.get("services") or []
    if svcs:
        up = sum(1 for s in svcs if s.get("status") == "up")
        down = [s["name"] for s in svcs if s.get("status") == "down"]
        unknown = [s["name"] for s in svcs if s.get("status") not in ("up", "down")]
        if down:
            lines.append(f"  services : DOWN {', '.join(down)} ({up}/{len(svcs)} up)")
        if unknown:
            lines.append(f"  services : inconnu {', '.join(unknown)} ({up}/{len(svcs)} up)")
    failed = d.get("failed_units") or []
    if failed:
        lines.append(f"  unités   : {len(failed)} en échec — {', '.join(failed[:5])}")
    vulns = d.get("vulns") or []
    rc = d.get("risk_counts") or {}
    if rc.get("critical", 0) or rc.get("high", 0):
        parts = [f"{rc.get(k, 0)} {SEV_FR[k]}" for k in ("critical", "high", "medium", "low", "unknown") if rc.get(k, 0)]
        top = sorted(
            vulns,
            key=lambda v: (SEV_ORDER.get(v.get("severity") or "unknown", 9),
                           v.get("id") or ""),
        )[:3]
        tops = ", ".join(f"{v.get('id')} {v.get('package')}" for v in top)
        lines.append(f"  vulns    : {len(vulns)} ({', '.join(parts)}) — top : {tops}")
    return lines


def _host_risk(d: dict) -> str:
    """Risque d'une cible (règle factuelle, le plus grave l'emporte) :
    HAUT — reboot requis (correctifs noyau inactifs) ou disque au seuil crit ;
    MOYEN — disque au seuil warn, vulns critical/high, unité en échec ;
    BAS — service down/inconnu, vulns medium/low seulement ;
    ok — aucune tâche."""
    m = d.get("metrics") or {}
    alerts = d.get("disk_alerts") or []
    rc = d.get("risk_counts") or {}
    if m.get("reboot_required") or any(a.get("level") == "critical" for a in alerts):
        return "HAUT"
    if (any(a.get("level") == "warn" for a in alerts)
            or rc.get("critical", 0) or rc.get("high", 0)
            or d.get("failed_units")):
        return "MOYEN"
    if _host_finding_lines("", d):
        return "BAS"
    return "ok"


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
    risks = {n: _host_risk(h) for n, h in hosts.items()}
    ok = sorted(n for n, r in risks.items() if r == "ok")
    todo = sorted(n for n, r in risks.items() if r != "ok")

    # L'essentiel en tête : nb cibles, nb OK, puis les tâches par cible
    # avec son niveau de risque. Les cibles OK ne détaillent rien.
    lines = [f"VIGICORTEX — rapport du {ts}",
             f"Cibles : {len(hosts)} — {len(ok)} OK / {len(todo)} à traiter"]
    if ok:
        lines.append(f"OK : {', '.join(ok)}")
    for name in todo:
        osn = (hosts[name].get("os") or {}).get("name") or "OS inconnu"
        lines.append(f"{name} — {osn} — risque {risks[name]}")
        lines.extend(_host_finding_lines(name, hosts[name]))
    if todo:
        lines.append("━" * 32)

    # Hub : silencieux s'il est sain — seulement ses disques en alerte.
    hub = curr.get("hub")
    if hub and hub.get("disk_alerts"):
        lines.append("")
        lines.append(f"Hub de supervision : {hub.get('name') or '?'}")
        lines.extend(_disk_alert_lines(hub))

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


def summarize(data_dir: str) -> dict[str, str]:
    """Cible → risque ("ok" | "BAS" | "MOYEN" | "HAUT") — mêmes données que
    fr_report (digest + prévisions). Sert au sujet du rapport mail :
    l'essentiel (nb cibles / nb OK / nb à traiter) tient dans une ligne."""
    curr = digest.attach_capacity(
        digest.inject_hub(digest.build_report(data_dir)), data_dir)
    return {n: _host_risk(h) for n, h in curr.get("hosts", {}).items()}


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
