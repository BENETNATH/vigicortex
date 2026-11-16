#!/usr/bin/env python3
"""Watchtower — notifieur CVE direct (systemd, sans agent).

Lit le dernier push vuls de chaque cible (vuls.latest.json), re-classe via
analyze.classify_vuln (la SEULE source de vérité du triage), et notifie par
email (SMTP) — repli Rocket.Chat si SMTP est down/non configuré — les
NOUVELLES CVE « update-available » (la seule catégorie actionnable via apt).

État (dedup + retry) dans <data-dir>/alerts/state.json :
  delivered : host|CVE -> {ts, via}   (rétention 7 j, purgée à l'écriture)
  pending   : host|CVE -> {first, attempts} (cap 24 h, puis abandonné + log)
Une CVE n'est marquée delivered qu'après une vraie livraison (SMTP OU RC) ;
les deux canaux down => reste pending, réessayée au run suivant.

Variables d'env (EnvironmentFile de l'unité — jamais dans les logs) :
  SMTP_HOST, SMTP_PORT, SMTP_FROM, WATCHTOWER_ALERT_TO   (To, virgule-séparé)
  [SMTP_USER, SMTP_PASS]  (auth ; STARTTLS si port != 465, SMTP_SSL si 465)
  [WATCHTOWER_CRITICAL_TO]  destinataires supplémentaires pour les critiques
  Repli RC (optionnel) : ROCKETCHAT_URL, ROCKETCHAT_TOKEN, ROCKETCHAT_CHANNEL
  (TID, ex. !xxxx) — absent, le repli est inactif.

Usage :
  notify.py run --data-dir <dir> [--dry-run]
"""
import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
sys.path.insert(0, os.path.join(_HERE, "..", "analysis"))

import analyze  # noqa: E402
import mail     # noqa: E402

SEV_ORDER = analyze.SEV_ORDER
DELIVERED_TTL_S = 7 * 24 * 3600   # rétention des alertes déjà livrées
PENDING_TTL_S = 24 * 3600         # cap de retry d'une alerte non livrable

# bookworm-security version: "x.y.z-r" (mêmes regex que analyze.py, format
# Vuls : fixedState "bookworm-security version: \"5.2-5\"")
_STATE_DIRNAME = "alerts"
_STATE_FILE = "state.json"


def _now_s() -> float:
    return datetime.now(timezone.utc).timestamp()


def host_dirs(data_dir: str) -> list[str]:
    """Sous-répertoires de data-dir contenant un scan vuls (les cibles)."""
    out = []
    for name in sorted(os.listdir(data_dir)):
        p = os.path.join(data_dir, name)
        if os.path.isdir(p) and os.path.isfile(os.path.join(p, "vuls.latest.json")):
            out.append(name)
    return out


def new_actionable(data_dir: str) -> dict[str, list[dict]]:
    """Par cible : les CVE « update-available » du dernier scan (EN COMPLET,
    pas les samples plafonnés à 5 de latest.json)."""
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
    ts = datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M UTC")
    lines = ["WATCHTOWER — CVE actionnable (update dispo)",
             f"{ts} — notifié par le hub (systemd, sans agent)", ""]
    total = 0
    for host, cves in sorted(hosts_cves.items()):
        total += len(cves)
        lines.append(f"{host} : {len(cves)}")
        for c in cves:
            lines.append(f"  {c['id']} [{c['severity']}] {c['package']} "
                         f"{c['installed']} -> {c['fixed']}")
        lines.append("")
    lines.append(f"{total} CVE nouvelle(s) actionnable(s) — correction : "
                 "apt update && apt upgrade (par cible)")
    return "\n".join(lines)


# ----------------------------------------------------------------- state ----
def state_path(data_dir: str) -> str:
    return os.path.join(data_dir, _STATE_DIRNAME, _STATE_FILE)


def load_state(data_dir: str) -> dict:
    p = state_path(data_dir)
    try:
        with open(p) as f:
            s = json.load(f)
        if isinstance(s, dict):
            s.setdefault("delivered", {})
            s.setdefault("pending", {})
            return s
    except (OSError, json.JSONDecodeError):
        pass
    return {"delivered": {}, "pending": {}}


def purge_state(state: dict, now: float | None = None) -> dict:
    """Rétention obligatoire : rien ne s'accumule indéfiniment."""
    now = now if now is not None else _now_s()
    state["delivered"] = {k: v for k, v in state.get("delivered", {}).items()
                          if now - float(v.get("ts", now)) <= DELIVERED_TTL_S}
    state["pending"] = {k: v for k, v in state.get("pending", {}).items()
                        if now - float(v.get("first", now)) <= PENDING_TTL_S}
    return state


def save_state(data_dir: str, state: dict) -> None:
    p = state_path(data_dir)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    tmp = p + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f)
    os.replace(tmp, p)


# ------------------------------------------------------------- canaux ------
def rc_post(text: str) -> None:
    """Repli : POST le texte sur le canal RC. Lève si RC est down / non
    configuré / erreur API. (Optionnel — absent des env, le repli est inactif.)"""
    url = os.environ.get("ROCKETCHAT_URL", "").rstrip("/")
    token = os.environ.get("ROCKETCHAT_TOKEN", "")
    channel = os.environ.get("ROCKETCHAT_CHANNEL", "")
    if not (url and token and channel):
        raise RuntimeError("RC non configuré (ROCKETCHAT_URL/TOKEN/CHANNEL)")
    body = json.dumps({"token": token, "channel": channel, "text": text}).encode()
    req = urllib.request.Request(
        url + "/api/v1/channels.post", data=body,
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as r:
        payload = json.loads(r.read().decode())
    if not payload.get("success"):
        raise RuntimeError(f"RC API : {payload.get('error')}")


def smtp_send(text: str, subject: str) -> None:
    """Canal primaire : envoie l'alerte par email (module mail partagé).
    Lève si SMTP est down / non configuré."""
    mail.send(subject, text, level="warn")


# ------------------------------------------------------------------ run ----
def run(data_dir: str, dry_run: bool = False, rc_post_fn=rc_post,
        smtp_send_fn=smtp_send, now: float | None = None) -> int:
    """Un run = un tour : détecter les nouveaux, livrer, mettre à jour l'état.

    Livraison : SMTP d'abord (canal primaire), repli RC si SMTP échoue.
    Retourne 0 (y compris « rien à signaler ») ; 1 seulement si un run a
    échoué techniquement (lecture état, config) — pas si la livraison a
    échoué (les pending retrient au run suivant, c'est le design)."""
    now = now if now is not None else _now_s()
    state = purge_state(load_state(data_dir), now)

    actionable = new_actionable(data_dir)
    already = set(state["delivered"]) | set(state["pending"])
    fresh: dict[str, list[dict]] = {}
    for host, cves in actionable.items():
        keep = [c for c in cves if f"{host}|{c['id']}" not in already]
        if keep:
            fresh[host] = keep

    # pending existants : toujours retentés (même sans nouveaux)
    pending_keys = set(state["pending"])
    pending_cves: dict[str, list[dict]] = {}
    for host, cves in actionable.items():
        for c in cves:
            k = f"{host}|{c['id']}"
            if k in pending_keys:
                pending_cves.setdefault(host, []).append(c)

    to_send: dict[str, list[dict]] = {}
    for h, v in fresh.items():
        to_send.setdefault(h, []).extend(v)
    for h, v in pending_cves.items():
        for c in v:
            if not any(x["id"] == c["id"] for x in to_send.get(h, [])):
                to_send.setdefault(h, []).append(c)

    if not to_send:
        if not dry_run and (state["delivered"] or state["pending"]):
            save_state(data_dir, state)  # purges appliquées sur un état existant
        return 0

    text = build_message(to_send)
    subject = (f"[watchtower] {sum(len(v) for v in to_send.values())} CVE "
               f"actionnable — {', '.join(sorted(to_send))}")
    keys = [f"{h}|{c['id']}" for h, cves in to_send.items() for c in cves]

    if dry_run:
        print("[dry-run] message qui serait envoyé :")
        print(text)
        print("[dry-run] canaux non appelés, état non modifié")
        return 0

    via = None
    try:
        smtp_send_fn(text, subject)
        via = "smtp"
    except Exception as e:
        print(f"[warn] SMTP : {e}")
        try:
            rc_post_fn(text)
            via = "rc"
        except Exception as e2:
            print(f"[warn] RC (repli) : {e2}")

    if via:
        for k in keys:
            state["delivered"][k] = {"ts": now, "via": via}
            state["pending"].pop(k, None)
        print(f"notify: {len(keys)} CVE livrée(s) via {via} "
              f"({', '.join(sorted(to_send))})")
    else:
        for k in keys:
            p = state["pending"].get(k)
            first = p["first"] if p else now
            state["pending"][k] = {"first": first,
                                   "attempts": (p.get("attempts", 0) if p else 0) + 1}
        print(f"notify: {len(keys)} CVE en attente (SMTP+RC down), retry au run suivant")
    save_state(data_dir, state)
    return 0


def _read_json(path: str):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Notifieur CVE direct (systemd)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("run", help="un tour de détection + livraison")
    p.add_argument("--data-dir", required=True)
    p.add_argument("--dry-run", action="store_true",
                   help="affiche le message, n'envoie rien, ne touche pas à l'état")
    args = ap.parse_args(argv)
    if not os.path.isdir(args.data_dir):
        print(f"[error] data-dir introuvable : {args.data_dir}", file=sys.stderr)
        return 1
    return run(args.data_dir, dry_run=args.dry_run)


if __name__ == "__main__":
    raise SystemExit(main())
