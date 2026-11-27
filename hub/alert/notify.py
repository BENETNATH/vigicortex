#!/usr/bin/env python3
"""VigiCortex — notifieur CVE direct (systemd, sans agent) — livraison gated.

Lit le dernier push vuls de chaque cible (vuls.latest.json), re-classe via
analyze.classify_vuln (la SEULE source de vérité du triage), et STAGE un
item consolidé (gate.py) — les NOUVELLES CVE « update-available » (la seule
catégorie actionnable via apt). Rien n'est envoyé ici : l'agent approuve
(`deliver`) ou écarte (`dismiss`) l'item ; filet de sécurité : un item non
révisé depuis 2 h (SLA) ou critical est envoyé automatiquement par
`sla_scan` (appelé par ce même run, même timer 15 min) avec la mention
« non révisé par l'agent (SLA) ».

Le message est CONSOLIDÉ (pas une décharge) : par cible — total, top 10 CVE
(triés par sévérité), paquets concernés avec compteurs + versions
installées/fix, commande de correction. Le triage complet existe déjà dans
l'analyse (incident 2026-11-17 : email de 1800 lignes jugé non pertinent).

État (dedup) dans <data-dir>/alerts/state.json :
  delivered : host|CVE -> {ts, via}   (rétention 7 j, purgée à l'écriture)
La section `pending` par-CVE de l'ancien design (retry canal) est ignorée
et purgée au prochain run — le retry par item vit dans gate.py.

Variables d'env : voir mail.py / matrix.py (EMAIL_*, VIGICORTEX_ALERT_TO,
MATRIX_*) + VIGICORTEX_ALERT_SLA_S (SLA du gate, défaut 7200 s).

Usage :
  notify.py run --data-dir <dir> [--dry-run]       # le timer systemd
  notify.py pending --data-dir <dir>               # usage agent : liste + corps
  notify.py deliver --data-dir <dir> --id <id>     # usage agent : approbe
  notify.py dismiss --data-dir <dir> --id <id> --reason "…"
"""
import argparse
import json
import os
import sys
from datetime import datetime, timezone

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
sys.path.insert(0, os.path.join(_HERE, "..", "analysis"))

import analyze  # noqa: E402
import gate     # noqa: E402
import mail     # noqa: E402
import matrix   # noqa: E402

SEV_ORDER = analyze.SEV_ORDER
DELIVERED_TTL_S = 7 * 24 * 3600   # rétention des alertes déjà livrées/stagiées
_TOP_N = 10                      # top CVE affichés par cible (pas l'exhaustif)

_STATE_DIRNAME = "alerts"
_STATE_FILE = "state.json"


def _now_s() -> float:
    return datetime.now(timezone.utc).timestamp()


def host_dirs(data_dir: str) -> list[str]:
    """Sous-répertoires de data-dir contenant un scan vuls (les cibles).
    Les dossiers internes du hub (alerts/, analysis/, _…) sont exclus via le
    prédicat partagé analyze.is_target_dir (audit HAUT-10)."""
    out = []
    for name in sorted(os.listdir(data_dir)):
        if not analyze.is_target_dir(name):
            continue
        p = os.path.join(data_dir, name)
        if os.path.isdir(p) and os.path.isfile(os.path.join(p, "vuls.latest.json")):
            out.append(name)
    return out


def new_actionable(data_dir: str) -> dict[str, list[dict]]:
    """Par cible : les CVE « update-available » du dernier scan (EN COMPLET,
    pas les samples plafonnés à 5 de latest.json), triées par sévérité."""
    out: dict[str, list[dict]] = {}
    for host in host_dirs(data_dir):
        data = _read_json(os.path.join(data_dir, host, "vuls.latest.json"))
        vulns = (data or {}).get("vulns", []) if isinstance(data, dict) else []
        up = []
        for v in vulns:
            if not isinstance(v, dict) or not v.get("id"):
                continue
            if analyze.classify_vuln(v) == "update-available":
                up.append({
                    "id": v.get("id"),
                    "severity": v.get("severity") or "unknown",
                    "package": v.get("package") or "?",
                    "installed": v.get("installed") or "?",
                    "fixed": analyze._fixed_of(v) or "?",
                })
        if up:
            up.sort(key=lambda x: (SEV_ORDER.get(x["severity"], 9), x["package"], x["id"]))
            out[host] = up
    return out


def build_message(hosts_cves: dict[str, list[dict]]) -> str:
    """Message CONSOLIDÉ : par cible — total, top 10 CVE (triés par
    sévérité), paquets concernés avec compteurs + versions installées/fix,
    commande de correction. JAMAIS la liste exhaustive (le triage existe
    dans l'analyse ; l'alerte est une décision, pas une décharge).
    Compression (D28) : si le top est TRONQUÉ (plus de _TOP_N CVE) et
    provient UNIQUEMENT d'un paquet (cas « une seule mise à jour », ex.
    kernel 21000+ CVE), les lignes par-CVE sont omises — la ligne paquet
    (compteur + versions inst/fix + correction) porte toute l'info."""
    ts = datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M UTC")
    total = sum(len(v) for v in hosts_cves.values())
    # L'essentiel en tête : total CVE + nb cibles concernées (le détail
    # par cible suit ; le pied de page total est supprimé — redondant).
    lines = ["VIGICORTEX — CVE actionnable (update dispo)",
             f"{ts} — {total} CVE actionnable sur {len(hosts_cves)} cible(s)", ""]
    for host, cves in sorted(hosts_cves.items()):
        lines.append(f"{host} : {len(cves)} CVE")
        top = cves[:_TOP_N]
        if not (len(cves) > _TOP_N
                and len({c["package"] for c in top}) == 1):
            lines.append(f"  top {min(_TOP_N, len(cves))} par sévérité :")
            for c in top:
                lines.append(f"    {c['id']} [{c['severity']}] {c['package']} "
                             f"{c['installed']} -> {c['fixed']}")
        pkgs: dict[str, list] = {}
        for c in cves:
            e = pkgs.setdefault(c["package"], [0, c["installed"], c["fixed"]])
            e[0] += 1
        lines.append("  paquets concernés :")
        for pkg, (n, inst, fix) in sorted(pkgs.items(), key=lambda kv: (-kv[1][0], kv[0])):
            lines.append(f"    {pkg} : {n} CVE — {inst} -> {fix}")
        lines.append("  correction : apt update && apt upgrade")
        lines.append("")
    return "\n".join(lines)


# ----------------------------------------------------------------- state ----
def state_path(data_dir: str) -> str:
    return os.path.join(data_dir, _STATE_DIRNAME, _STATE_FILE)


def load_state(data_dir: str) -> dict:
    """{"delivered": {...}} — la section `pending` par-CVE de l'ancien
    design est ignorée (remplacée par le pending par item, gate.py)."""
    p = state_path(data_dir)
    try:
        with open(p) as f:
            s = json.load(f)
        if isinstance(s, dict) and isinstance(s.get("delivered"), dict):
            return {"delivered": s["delivered"]}
    except (OSError, json.JSONDecodeError):
        pass
    return {"delivered": {}}


def purge_state(state: dict, now: float | None = None) -> dict:
    """Rétention obligatoire : rien ne s'accumule indéfiniment. La section
    `pending` (si présente dans un ancien état) est purgée."""
    now = now if now is not None else _now_s()
    state["delivered"] = {k: v for k, v in state.get("delivered", {}).items()
                          if isinstance(v, dict) and
                          now - gate.as_num(v.get("ts", now), now) <= DELIVERED_TTL_S}
    state.pop("pending", None)
    return state


def save_state(data_dir: str, state: dict) -> None:
    p = state_path(data_dir)
    gate.ensure_dir(os.path.dirname(p))
    tmp = p + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f)
    os.replace(tmp, p)


# ----------------------------------------------------------------- canaux ------
def matrix_post(text: str, subject: str = "VigiCortex") -> None:
    """Dernier recours (D33) : Matrix (D21) — tenté seulement si l'email ET
    ntfy lèvent. ntfy n'est plus dans la chaine : c'est un canal EN
    PARALLÈLE de l'email (channels.deliver_parallel). (Optionnel — absent
    des env, inactif.) Utilisé par sla_scan (filet de sécurité)."""
    from channels import matrix_post as _matrix_post
    _matrix_post(text, subject)


def smtp_send(text: str, subject: str) -> None:
    """Canal primaire : email (module mail partagé). Lève si SMTP est down /
    non configuré. Utilisé par sla_scan (filet de sécurité)."""
    mail.send(subject, text, level="warn")


def _send_direct(body: str, subject: str, send_fn, fallback_post_fn) -> str | None:
    """Envoi direct (repli « LLM indispo → mail classique »), D33 :
    email + ntfy EN PARALLÈLE, Matrix (fallback_post_fn) dernier recours.
    Pas d'item pending ici (l'alerte n'est pas stagiée) : si tous les
    canaux lèvent, renvoie None (le run suivant re-tente — dedup host|CVE).
    Renvoie via ("smtp", "ntfy", "matrix", "smtp+ntfy") ou None."""
    import channels
    via_list = channels.deliver_parallel(send_fn, body, subject,
                                         last_resort_fn=fallback_post_fn)
    return "+".join(via_list) if via_list else None


# ------------------------------------------------------------------ run ----
def run(data_dir: str, dry_run: bool = False, fallback_post_fn=None,
        smtp_send_fn=smtp_send, now: float | None = None) -> int:
    """Un run = un tour : détecter les nouvelles CVE, STAGER l'item
    consolidé (en attente de revue agent), puis sla_scan (filet de
    sécurité : items non révisés depuis > SLA ou critical → envoi
    automatique avec la mention). Les canaux (smtp_send_fn /
    fallback_post_fn = dernier recours Matrix) ne servent QUE au sla_scan
    et à l'envoi direct — l'item stagié n'est pas envoyé ici.

    Retourne 0 (y compris « rien à signaler ») ; la livraison échouée n'est
    pas une erreur de run (le gate retrye au run suivant, c'est le design)."""
    if fallback_post_fn is None:
        fallback_post_fn = matrix_post
    now = now if now is not None else _now_s()
    state = purge_state(load_state(data_dir), now)

    actionable = new_actionable(data_dir)
    already = set(state["delivered"])
    fresh: dict[str, list[dict]] = {}
    for host, cves in actionable.items():
        keep = [c for c in cves if f"{host}|{c['id']}" not in already]
        if keep:
            fresh[host] = keep

    if fresh:
        n = sum(len(v) for v in fresh.values())
        text = build_message(fresh)
        subject = f"[vigicortex] {n} CVE actionnable — {', '.join(sorted(fresh))}"
        if dry_run:
            llm = gate.agent_available(data_dir, now=now)
            print(f"[dry-run] LLM {'dispo' if llm else 'INDISPO'} "
                  f"(heartbeat {'frais' if llm else 'vieux/absent'})")
            print(f"[dry-run] item {'stagié' if llm else 'envoyé en email direct'} :")
            print(f"  sujet : {subject}")
            print(text)
            print("[dry-run] rien n'est stagié ni envoyé, état non modifié")
            return 0
        # Repli « LLM indispo → mail classique » : si l'agent n'a pas touché
        # son heartbeat depuis AGENT_WINDOW_S, il ne viendra pas juger l'item —
        # on l'envoie donc en email direct (mail classique, mention repli) au
        # lieu de le stager en attente. Le dedup n'est posé QUE si l'envoi
        # réussit : si les canaux sont down, le run suivant re-tente (jamais
        # de perte).
        if not gate.agent_available(data_dir, now=now):
            body = f"[{gate._FALLBACK_TAG}]\n\n{text}"
            via = _send_direct(body, subject, smtp_send_fn, fallback_post_fn)
            if via is not None:
                for host, cves in fresh.items():
                    for c in cves:
                        state["delivered"][f"{host}|{c['id']}"] = \
                            {"ts": now, "via": via}
                save_state(data_dir, state)
                print(f"notify: LLM indispo (heartbeat) — {n} CVE envoyées "
                      f"directement (repli mail classique, via={via})")
            else:
                print(f"notify: LLM indispo + canaux down — {n} CVE non envoyées, "
                      f"réessai au run suivant (dedup non posé)")
            # Filet de sécurité (audit S2) : le repli direct ne doit pas
            # SAUTER le scan SLA — les items déjà stagiés (disque, rapport,
            # CVE stagiés au run précédent) doivent être traités même quand
            # de nouvelles CVE partent en envoi direct. (dry_run est False
            # ici : le chemin dry-run retourne plus haut.)
            gate.sla_scan(data_dir, send_fn=smtp_send_fn,
                          fallback_post_fn=fallback_post_fn, now=now)
            return 0
        item_id = gate.stage(data_dir, kind="cve", hosts=sorted(fresh),
                             subject=subject, message=text, critical=False, now=now)
        # l'item stagié marque ses CVE delivered : pas de re-stage (dedup
        # host|CVE, rétention 7 j)
        for host, cves in fresh.items():
            for c in cves:
                state["delivered"][f"{host}|{c['id']}"] = {"ts": now, "via": "staged"}
        save_state(data_dir, state)
        print(f"notify: item {item_id} stagié ({n} CVE, {', '.join(sorted(fresh))}) "
              f"— en attente de revue agent")
    elif state["delivered"] and not dry_run:
        save_state(data_dir, state)  # purges appliquées sur un état existant

    # filet de sécurité (même timer 15 min) : sla_scan
    if not dry_run:
        gate.sla_scan(data_dir, send_fn=smtp_send_fn,
                      fallback_post_fn=fallback_post_fn, now=now)
    return 0


# ------------------------------------------------------- usage agent ----
def cmd_pending(data_dir: str) -> int:
    items = gate.list_pending(data_dir)
    if not items:
        print("aucun item en attente de revue")
        return 0
    print(f"{len(items)} item(s) en attente de revue agent :")
    for item in items:
        created = gate.as_num(item.get("created_ts"), 0.0)
        try:
            created_txt = datetime.fromtimestamp(created, timezone.utc).strftime("%d/%m/%Y %H:%M UTC")
        except (OverflowError, OSError, ValueError):
            created_txt = "n/a"
        age_h = max(0.0, (_now_s() - created) / 3600.0)
        print(f"\nitem {item['id']}")
        print(f"  kind : {item.get('kind')}   critical : "
              f"{'oui' if item.get('critical') else 'non'}")
        print(f"  créé : {created_txt} (âge {age_h:.1f} h)   tentatives : {item.get('attempts', 0)}")
        hosts = ", ".join(item.get("hosts") or [])
        print(f"  hosts : {hosts if hosts else '—'}")
        print(f"  sujet : {item.get('subject')}")
        print("  corps :")
        for line in str(item.get("message", "")).splitlines():
            print(f"    {line}")
    return 0


def cmd_deliver(data_dir: str, item_id: str) -> int:
    item = gate.find_pending(data_dir, item_id)
    if item is None:
        print(f"[error] item {item_id} introuvable dans pending/", file=sys.stderr)
        return 1
    via = gate.deliver(data_dir, item)
    if via:
        print(f"item {item_id} livré via {via} (audit : reviewed_by agent)")
        return 0
    print(f"[warn] item {item_id} : canaux down — reste pending (retry au run suivant)")
    return 1


def cmd_dismiss(data_dir: str, item_id: str, reason: str) -> int:
    item = gate.find_pending(data_dir, item_id)
    if item is None:
        print(f"[error] item {item_id} introuvable dans pending/", file=sys.stderr)
        return 1
    gate.dismiss(data_dir, item, reason)
    print(f"item {item_id} écarté (raison : {reason}) — audit enregistré")
    return 0


def cmd_heartbeat(data_dir: str) -> int:
    """L'agent (job watch) marque sa présence : le run suivant considère le
    LLM dispo (staging au lieu d'envoi direct). À appeler à CHAQUE réveil —
    c'est ce qui tient le repli « LLM indispo → mail classique » actif."""
    gate.touch_heartbeat(data_dir)
    print(f"heartbeat LLM touché ({gate.heartbeat_path(data_dir)}) — LLM dispo "
          f"pour {int(gate.AGENT_WINDOW_S // 60)} min")
    return 0


def _read_json(path: str):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Notifieur CVE — livraison gated (passage agent)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("run", help="un tour : détection + stage (+ sla_scan)")
    p.add_argument("--data-dir", required=True)
    p.add_argument("--dry-run", action="store_true",
                   help="affiche l'item qui serait stagié, ne stage rien, n'envoie rien, ne touche pas à l'état")
    p = sub.add_parser("pending", help="items en attente de revue (liste + corps)")
    p.add_argument("--data-dir", required=True)
    p = sub.add_parser("deliver", help="approuve un item : envoi + audit (reviewed_by agent)")
    p.add_argument("--data-dir", required=True)
    p.add_argument("--id", required=True)
    p = sub.add_parser("dismiss", help="écarte un item : rien n'est envoyé, audit + raison")
    p.add_argument("--data-dir", required=True)
    p.add_argument("--id", required=True)
    p.add_argument("--reason", required=True)
    p = sub.add_parser("heartbeat",
                       help="l'agent marque sa présence (repli LLM indispo → mail classique)")
    p.add_argument("--data-dir", required=True)
    args = ap.parse_args(argv)
    if not os.path.isdir(args.data_dir):
        print(f"[error] data-dir introuvable : {args.data_dir}", file=sys.stderr)
        return 1
    if args.cmd == "run":
        return run(args.data_dir, dry_run=args.dry_run)
    if args.cmd == "pending":
        return cmd_pending(args.data_dir)
    if args.cmd == "deliver":
        return cmd_deliver(args.data_dir, args.id)
    if args.cmd == "heartbeat":
        return cmd_heartbeat(args.data_dir)
    return cmd_dismiss(args.data_dir, args.id, args.reason)


if __name__ == "__main__":
    raise SystemExit(main())
