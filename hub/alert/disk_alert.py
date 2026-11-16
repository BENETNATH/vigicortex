#!/usr/bin/env python3
"""Watchtower — notifieur disque par email (systemd, sans agent).

Surveille les partitions des cibles (push) ET du hub (local), et notifie par
email les NOUVELLES alertes (franchisse de seuil ou escalade warn→critical)
+ les levées (retour sous le seuil). Repli Matrix si email down (D21).

Une partition n'est re-notifiée qu'à la franchisse/escalade de niveau : tant
qu'elle reste au même niveau, pas de rebrame horaire. Les levées sont notifiées
une fois, puis retirées de l'état.

État (dedup + retry) dans <data-dir>/alerts/disk_state.json :
  delivered : host|mount -> {level, use_pct, ts}            (rétention 7 j)
  pending   : host|mount -> {level, use_pct, first, attempts} (cap 24 h, abandon)

Seuils : WATCHTOWER_DISK_WARN_PCT (défaut 85), WATCHTOWER_DISK_CRIT_PCT (95) —
MÊME liste de pseudo-FS/loop que le collecteur et le digest.
Variables email : voir mail.py (EMAIL_*, WATCHTOWER_ALERT_TO, ...) ;
repli Matrix : voir matrix.py (MATRIX_*).

Usage :
  disk_alert.py run --data-dir <dir> [--dry-run]
"""
import argparse
import json
import os
import sys
from datetime import datetime, timezone

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
sys.path.insert(0, os.path.join(_HERE, "..", "digest"))

import mail     # noqa: E402
import digest   # noqa: E402

LVL_RANK = {"critical": 0, "warn": 1}
DELIVERED_TTL_S = 7 * 24 * 3600
PENDING_TTL_S = 24 * 3600
_STATE_DIRNAME = "alerts"
_STATE_FILE = "disk_state.json"


def _now_s() -> float:
    return datetime.now(timezone.utc).timestamp()


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "") or default)
    except ValueError:
        return default


def current_alerts(data_dir: str) -> dict:
    """(host, mount) -> alerte courante (cibles + hub) au-dessus du seuil.

    Seuils WATCHTOWER_DISK_*_PCT appliqués aux cibles ET au hub (re-calcul
    cohérent, indépendamment du pré-calcul du digest)."""
    warn = _env_int("WATCHTOWER_DISK_WARN_PCT", digest.DISK_WARN_PCT)
    crit = _env_int("WATCHTOWER_DISK_CRIT_PCT", digest.DISK_CRIT_PCT)
    report = digest.inject_hub(digest.build_report(data_dir), warn, crit)
    out: dict = {}
    for name, d in report.get("hosts", {}).items():
        for a in digest.disk_alerts(d.get("disks", []), warn, crit):
            out[(name, a.get("mount"))] = a
    hub = report.get("hub")
    if isinstance(hub, dict):
        for a in digest.disk_alerts(hub.get("disks", []), warn, crit):
            out[("hub", a.get("mount"))] = a
    return out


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


def _key(host: str, mount: str) -> str:
    return f"{host}|{mount}"


def _free(avail_kb) -> str:
    if avail_kb is None:
        return "?"
    if avail_kb >= 1024 * 1024:
        return f"{avail_kb // (1024 * 1024)} GiB"
    return f"{avail_kb // 1024} MiB"


def build_message(alerts: dict, cleared: list) -> tuple[str, str]:
    """(subject, body) : alertes actuelles (nouvelles/escalade) + levées."""
    ts = datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M UTC")
    lines = ["WATCHTOWER — disques", f"{ts} — notifié par le hub (systemd)", ""]
    if alerts:
        lines.append("ALERTES (nouvelles ou escalade) :")
        for a in sorted(alerts.values(),
                        key=lambda x: (LVL_RANK.get(x.get("level"), 2),
                                       str(x.get("host")), str(x.get("mount")))):
            lines.append(f"  [{a.get('level')}] {a.get('host')}:{a.get('mount')} "
                         f"à {a.get('use_pct')}% ({_free(a.get('avail_kb'))} libres)")
        lines.append("")
    if cleared:
        lines.append("LEVÉES (revenus sous le seuil) :")
        for a in sorted(cleared, key=lambda x: (str(x.get("host")), str(x.get("mount")))):
            lines.append(f"  {a.get('host')}:{a.get('mount')} de nouveau sous le "
                         f"seuil (était {a.get('use_pct')}%)")
        lines.append("")
    n_crit = sum(1 for a in alerts.values() if a.get("level") == "critical")
    prefix = "CRITIQUE" if n_crit else "alerte(s)"
    hosts = sorted({a.get("host") for a in list(alerts.values()) + cleared})
    subject = (f"[watchtower] disque : {len(alerts)} {prefix} / "
               f"{len(cleared)} levée(s) — {', '.join(hosts)}")
    return subject, "\n".join(lines)


# ------------------------------------------------------------------ run ----
def run(data_dir: str, dry_run: bool = False, smtp_send_fn=None,
        fallback_post_fn=None, now: float | None = None) -> int:
    """Un tour : comparer l'état disque courant à l'état livré, notifier les
    changements (nouvelles/escalade + levées), retry des pending.

    Livraison : email d'abord, repli Matrix (D21). Retourne 0 (même « rien ») ;
    les échecs de livraison mettent en pending (retry au run suivant)."""
    if smtp_send_fn is None:
        smtp_send_fn = lambda text, subject: mail.send(subject, text, level="warn")
    if fallback_post_fn is None:
        from matrix import post as _matrix_post
        fallback_post_fn = _matrix_post

    now = now if now is not None else _now_s()
    state = purge_state(load_state(data_dir), now)
    delivered, pending = state["delivered"], state["pending"]

    cur_map = {_key(h, m): a for (h, m), a in current_alerts(data_dir).items()}

    # À notifier : nouveaux, escalade, ou déjà en pending et toujours actifs.
    to_alert: dict = {}
    for k, a in cur_map.items():
        rank = LVL_RANK.get(a.get("level"), 2)
        prev_del = delivered.get(k)
        is_fresh = (prev_del is None) or (
            rank < LVL_RANK.get(prev_del.get("level"), 1))
        if is_fresh or k in pending:
            a2 = dict(a)
            a2["host"] = k.rsplit("|", 1)[0]
            to_alert[k] = a2

    # Levées : suivies (delivered/pending) mais plus au-dessus du seuil.
    tracked = set(delivered) | set(pending)
    cleared = []
    for k in tracked:
        if k not in cur_map:
            host, mount = k.rsplit("|", 1)
            rec = delivered.get(k) or pending.get(k) or {}
            cleared.append({"host": host, "mount": mount,
                            "level": rec.get("level"), "use_pct": rec.get("use_pct")})

    if not to_alert and not cleared:
        if not dry_run and (delivered or pending):
            save_state(data_dir, state)  # purges appliquées sur un état existant
        return 0

    subject, text = build_message(to_alert, cleared)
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
        print(f"[warn] email : {e}")
        try:
            fallback_post_fn(text)
            via = "matrix"
        except Exception as e2:
            print(f"[warn] Matrix (repli) : {e2}")

    if via:
        for k, a in to_alert.items():
            delivered[k] = {"level": a.get("level"), "use_pct": a.get("use_pct"),
                            "ts": now}
            pending.pop(k, None)
        for k in cleared_set(tracked, cur_map):
            delivered.pop(k, None)
            pending.pop(k, None)
        print(f"disk_alert: {len(to_alert)} alerte(s) + {len(cleared)} levée(s) "
              f"livrée(s) via {via}")
    else:
        for k, a in to_alert.items():
            p = pending.get(k)
            first = p["first"] if p else now
            pending[k] = {"level": a.get("level"), "use_pct": a.get("use_pct"),
                          "first": first,
                          "attempts": (p.get("attempts", 0) if p else 0) + 1}
        # les levées restent suivies : re-notifiées au run suivant tant que
        # l'envoi échoue (elles n'ont pas encore été confirmées).
        print(f"disk_alert: {len(to_alert)} alerte(s) + {len(cleared)} levée(s) "
              f"en attente (email+Matrix down), retry au run suivant")
    save_state(data_dir, state)
    return 0


def cleared_set(tracked, cur_map) -> set:
    """Clés suivies qui ne sont plus au-dessus du seuil (à retirer de l'état
    une fois la levée livrée)."""
    return {k for k in tracked if k not in cur_map}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Notifieur disque par email (systemd)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("run", help="un tour de surveillance + livraison")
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
