#!/usr/bin/env python3
"""VigiCortex — notifieur santé (systemd, sans agent) — livraison gated.

Surveille, pour les cibles (push) ET le hub (local) :
  - les partitions (disques : 85 % warn / 95 % critical par défaut),
  - charge / mémoire / swap (load15 vs nproc, mémoire utilisée, swap),
  - reboot requis (needs-reboot : correctifs installés mais non actifs —
    ex. nouveau kernel non chargé ; warn, levé au reboot)..
Trois chemins (spec 2026-11-17-gated-delivery) :
  - seuil warn (85 %)   → item STAGIÉ (gate.py, critical: false) — l'agent
                          approuve ou écarte (filet SLA 2 h) ;
  - seuil critical (95 %) → envoi IMMÉDIAT (jamais gated — c'est l'urgence
                          qui doit passer) + trace en audit reviewed_by
                          "direct" ;
  - levées (retour sous le seuil) → envoyées directement (info, pas une
                          alerte) — comme avant.

Une alerte (partition ou métrique) n'est re-notifiée qu'à la
franchisse/escalade de niveau : tant qu'elle reste au même niveau, pas de
rebrame. Les levées sont notifiées une fois, puis retirées de l'état.

Spécificité métriques : une cible dont les metrics datent de plus d'1 h
(METRIC_MAX_AGE_S) n'est PAS évaluée — ni alerte, ni levée. Le silence d'une
cible est tranché par la ligne push: de la veille, pas par ce notifieur ;
les disques, statiques, restent évalués sur les dernières valeurs connues.

État dans <data-dir>/alerts/disk_state.json (nom conservé, inclut les
métriques) :
  delivered : host|<mount|load|mem|swap> -> {level, what, detail, ts}
              (rétention 7 j)
  pending   : idem -> {level, what, detail, first, attempts}
              — retry des ENVOIS DIRECTS (critiques/levées) dont le canal a
              échoué (cap 24 h, abandonné + log ; le pending par item des
              alertes warn vit dans gate.py).
Repli email + ntfy en parallèle (D33), Matrix dernier recours (D21).

Seuils : VIGICORTEX_DISK_WARN_PCT (défaut 85), VIGICORTEX_DISK_CRIT_PCT (95) —
MÊME liste de pseudo-FS/loop que le collecteur et le digest ; charge :
VIGICORTEX_LOAD_WARN_FACTOR (2.0) / VIGICORTEX_LOAD_CRIT_FACTOR (4.0) × nproc
appliqués à load15 ; mémoire : VIGICORTEX_MEM_WARN_PCT (90) /
VIGICORTEX_MEM_CRIT_PCT (95) ; swap : VIGICORTEX_SWAP_WARN_PCT (50) /
VIGICORTEX_SWAP_CRIT_PCT (90).
Variables email : voir mail.py (EMAIL_*, VIGICORTEX_ALERT_TO, ...) ;
repli Matrix : voir matrix.py (MATRIX_*).

Usage :
  disk_alert.py run --data-dir <dir> [--dry-run]
"""
import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
sys.path.insert(0, os.path.join(_HERE, "..", "digest"))

import gate     # noqa: E402
import mail     # noqa: E402
import digest   # noqa: E402

LVL_RANK = {"critical": 0, "warn": 1}
DELIVERED_TTL_S = 7 * 24 * 3600
PENDING_TTL_S = 24 * 3600
_STATE_DIRNAME = "alerts"
_STATE_FILE = "disk_state.json"

# --- métriques charge / mémoire / swap -----------------------------------------
LOAD_WARN_FACTOR = 2.0    # load15 ≥ 2 × nproc
LOAD_CRIT_FACTOR = 4.0    # load15 ≥ 4 × nproc
MEM_WARN_PCT = 90
MEM_CRIT_PCT = 95
SWAP_WARN_PCT = 50
SWAP_CRIT_PCT = 90
METRIC_MAX_AGE_S = 3600   # metrics > 1 h = cible muette → non évaluée
_METRIC_IDS = ("load", "mem", "swap", "reboot")


def _now_s() -> float:
    return datetime.now(timezone.utc).timestamp()


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "") or default)
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, "") or default)
    except ValueError:
        return default


def current_alerts(data_dir: str) -> dict:
    """(host, mount) -> alerte courante (cibles + hub) au-dessus du seuil.

    Seuils VIGICORTEX_DISK_*_PCT appliqués aux cibles ET au hub (re-calcul
    cohérent, indépendamment du pré-calcul du digest)."""
    warn = _env_int("VIGICORTEX_DISK_WARN_PCT", digest.DISK_WARN_PCT)
    crit = _env_int("VIGICORTEX_DISK_CRIT_PCT", digest.DISK_CRIT_PCT)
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


# ------------------------------------------------- capteur charge/mémoire ----
def _used_pct(total, avail) -> int | None:
    """Occupation % = 100 × (total - disponible) / total ; None si non
    calculable (champ absent/malformé, total nul) — jamais d'alerte sur une
    valeur fantôme."""
    try:
        t, a = int(total), int(avail)
    except (TypeError, ValueError):
        return None
    if t <= 0 or a < 0:
        return None
    if a > t:
        a = t
    return round(100 * (t - a) / t)


def _pct_level(pct, warn: int, crit: int) -> str | None:
    if pct is None:
        return None
    if pct >= crit:
        return "critical"
    if pct >= warn:
        return "warn"
    return None


def _metric_what(metric: str) -> str:
    return {"load": "charge (load15)", "mem": "mémoire", "swap": "swap",
            "reboot": "reboot requis"}.get(metric, metric)


def _metric_alerts(m: dict, warn_f: float, crit_f: float,
                   warn_mem: int, crit_mem: int,
                   warn_swap: int, crit_swap: int) -> list[dict]:
    """Alertes charge/mémoire/swap d'un payload metrics : dicts
    {metric, level, kind, what, detail} (le champ host est ajouté par
    l'appelant). nproc absent (client antérieur au champ) → la charge n'est
    pas évaluée ; mémoire et swap le sont quand même. load15 (lissé) et non
    load1 : un pic de 1 min (apt, scan) ne doit pas faire une alerte suivie
    d'une fausse levée."""
    out = []
    nproc_raw = m.get("nproc", 0)
    try:
        nproc = int(nproc_raw)
    except (TypeError, ValueError):
        nproc = 0
    load = m.get("load15")
    if nproc > 0 and isinstance(load, (int, float)) and not isinstance(load, bool):
        thr_w, thr_c = warn_f * nproc, crit_f * nproc
        if load >= thr_c:
            out.append({"metric": "load", "level": "critical", "kind": "santé",
                        "what": _metric_what("load"),
                        "detail": f"{load:.2f} ≥ seuil critique {thr_c:.2f} "
                                  f"({crit_f:g}×{nproc} cœurs)"})
        elif load >= thr_w:
            out.append({"metric": "load", "level": "warn", "kind": "santé",
                        "what": _metric_what("load"),
                        "detail": f"{load:.2f} ≥ seuil {thr_w:.2f} "
                                  f"({warn_f:g}×{nproc} cœurs)"})
    mem = _used_pct(m.get("mem_total_kb"), m.get("mem_avail_kb"))
    lvl = _pct_level(mem, warn_mem, crit_mem)
    if lvl:
        out.append({"metric": "mem", "level": lvl, "kind": "santé",
                    "what": _metric_what("mem"), "detail": f"{mem}% utilisée"})
    swap_total = m.get("swap_total_kb")
    swap = _used_pct(swap_total, m.get("swap_free_kb")) if swap_total else None
    lvl = _pct_level(swap, warn_swap, crit_swap)
    if lvl:
        out.append({"metric": "swap", "level": lvl, "kind": "santé",
                    "what": _metric_what("swap"), "detail": f"{swap}% utilisée"})
    # Reboot requis (D29) : correctifs installés mais non actifs (ex. nouveau
    # kernel non chargé). Bool strict : une valeur malformée (chaîne, null) ne
    # fait pas d'alerte. Levé automatiquement au reboot (champ False).
    if m.get("reboot_required") is True:
        pkgs = m.get("reboot_required_pkgs")
        if isinstance(pkgs, int) and not isinstance(pkgs, bool) and pkgs >= 0:
            detail = f"{pkgs} paquet(s) — correctifs non actifs"
        else:
            detail = "correctifs non actifs"
        out.append({"metric": "reboot", "level": "warn", "kind": "santé",
                    "what": _metric_what("reboot"), "detail": detail})
    return out


def local_metrics() -> dict | None:
    """Charge/mémoire/swap/reboot du HUB lui-même (la station de supervision
    est supervisée, comme ses disques). Ne doit jamais échouer."""
    try:
        loadavg = open("/proc/loadavg").read().split()
        meminfo: dict = {}
        for line in open("/proc/meminfo"):
            k, _, v = line.partition(":")
            meminfo[k.strip()] = v.strip()

        def kb(v):
            try:
                return int(v.split()[0])
            except (IndexError, ValueError):
                return None
        reboot = os.path.exists("/var/run/reboot-required")
        try:
            rb_pkgs = len(open("/var/run/reboot-required.pkgs").read().split())
        except OSError:
            rb_pkgs = None
        return {"load1": float(loadavg[0]), "load5": float(loadavg[1]),
                "load15": float(loadavg[2]),
                "mem_total_kb": kb(meminfo.get("MemTotal", "")),
                "mem_avail_kb": kb(meminfo.get("MemAvailable", "")),
                "swap_total_kb": kb(meminfo.get("SwapTotal", "")),
                "swap_free_kb": kb(meminfo.get("SwapFree", "")),
                "nproc": os.cpu_count(),
                "reboot_required": reboot,
                "reboot_required_pkgs": rb_pkgs}
    except Exception:
        return None


def metrics_alerts_map(data_dir: str) -> tuple[dict, set]:
    """(host, metric) -> alerte charge/mémoire/swap courante, cibles ET hub.

    Cibles : metrics.latest.json FRAIS (mtime ≤ METRIC_MAX_AGE_S) ; plus
    vieux → non évaluée (le silence est tranché par la ligne push: de la
    veille — pas de fausse levée, pas d'alerte sur des valeurs mortes).
    Renvoie aussi l'ensemble des hosts effectivement évalués (cibles fraîches
    + hub si local_metrics() a réussi) : la logique de levée s'y appuie."""
    warn_f = _env_float("VIGICORTEX_LOAD_WARN_FACTOR", LOAD_WARN_FACTOR)
    crit_f = _env_float("VIGICORTEX_LOAD_CRIT_FACTOR", LOAD_CRIT_FACTOR)
    warn_mem = _env_int("VIGICORTEX_MEM_WARN_PCT", MEM_WARN_PCT)
    crit_mem = _env_int("VIGICORTEX_MEM_CRIT_PCT", MEM_CRIT_PCT)
    warn_swap = _env_int("VIGICORTEX_SWAP_WARN_PCT", SWAP_WARN_PCT)
    crit_swap = _env_int("VIGICORTEX_SWAP_CRIT_PCT", SWAP_CRIT_PCT)
    out: dict = {}
    fresh: set = set()
    try:
        names = sorted(os.listdir(data_dir))
    except OSError:
        names = []
    now = time.time()
    for name in names:
        if name.startswith("_") or not os.path.isdir(os.path.join(data_dir, name)):
            continue
        p = os.path.join(data_dir, name, "metrics.latest.json")
        if not os.path.isfile(p):
            continue
        try:
            if now - os.path.getmtime(p) > METRIC_MAX_AGE_S:
                continue
        except OSError:
            continue
        fresh.add(name)  # le flux de metrics est vivant : pas de fausse levée
        try:
            with open(p) as f:
                payload = json.load(f)
        except (OSError, json.JSONDecodeError):
            continue
        m = payload.get("metrics") if isinstance(payload, dict) else None
        if not isinstance(m, dict):
            continue
        for a in _metric_alerts(m, warn_f, crit_f, warn_mem, crit_mem,
                                warn_swap, crit_swap):
            a["host"] = name
            out[(name, a["metric"])] = a
    lm = local_metrics()
    if lm is not None:
        fresh.add("hub")
        for a in _metric_alerts(lm, warn_f, crit_f, warn_mem, crit_mem,
                                warn_swap, crit_swap):
            a["host"] = "hub"
            out[("hub", a["metric"])] = a
    return out, fresh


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
                          if isinstance(v, dict) and
                          now - gate.as_num(v.get("ts", now), now) <= DELIVERED_TTL_S}
    state["pending"] = {k: v for k, v in state.get("pending", {}).items()
                        if isinstance(v, dict) and
                        now - gate.as_num(v.get("first", now), now) <= PENDING_TTL_S}
    return state


def save_state(data_dir: str, state: dict) -> None:
    p = state_path(data_dir)
    gate.ensure_dir(os.path.dirname(p))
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


def _alert_line_parts(a: dict) -> tuple[str, str]:
    """(what, detail) d'une alerte courante : disques (mont) ou métriques
    (what/detail portés par l'alerte)."""
    if a.get("mount") is not None:
        return (f"disque {a.get('mount')}",
                f"à {a.get('use_pct')}% ({_free(a.get('avail_kb'))} libres)")
    return str(a.get("what") or a.get("metric")), str(a.get("detail") or "")


def _was_from_state(rec: dict) -> str:
    """Ce que portait l'état avant levée : 'detail' courant, ou le champ
    use_pct des anciens états disque (pré-métriques)."""
    if rec.get("detail"):
        return str(rec["detail"])
    if rec.get("use_pct") is not None:
        return f"à {rec['use_pct']}%"
    return "?"


def build_message(alerts: dict, cleared: list) -> tuple[str, str]:
    """(subject, body) : alertes actuelles (nouvelles/escalade) + levées —
    disques ET métriques dans le même message."""
    ts = datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M UTC")
    lines = ["VIGICORTEX — santé (cibles + hub)",
             f"{ts} — notifié par le hub (systemd)", ""]
    if alerts:
        lines.append("ALERTES (nouvelles ou escalade) :")
        for a in sorted(alerts.values(),
                        key=lambda x: (LVL_RANK.get(x.get("level"), 2),
                                       str(x.get("host")),
                                       _alert_line_parts(x)[0])):
            what, detail = _alert_line_parts(a)
            lines.append(f"  [{a.get('level')}] {a.get('host')} : {what} — {detail}")
        lines.append("")
    if cleared:
        lines.append("LEVÉES (revenus sous le seuil) :")
        for a in sorted(cleared, key=lambda x: (str(x.get("host")), str(x.get("what")))):
            if a.get("what") == _metric_what("reboot"):
                # Le reboot n'a pas de « seuil » : la levée, c'est le reboot
                # lui-même.
                lines.append(f"  {a.get('host')} : reboot effectué — plus de "
                             f"reboot requis (était {a.get('was')})")
            else:
                lines.append(f"  {a.get('host')} : {a.get('what')} de nouveau sous le "
                             f"seuil (était {a.get('was')})")
        lines.append("")
    kinds = sorted({a.get("kind", "disque") for a in list(alerts.values()) + cleared})
    label = " + ".join(k for k in kinds if k) or "santé"
    n_crit = sum(1 for a in alerts.values() if a.get("level") == "critical")
    prefix = "CRITIQUE" if n_crit else "alerte(s)"
    hosts = sorted({a.get("host") for a in list(alerts.values()) + cleared})
    subject = (f"[vigicortex] {label} : {len(alerts)} {prefix} / "
               f"{len(cleared)} levée(s) — {', '.join(hosts)}")
    return subject, "\n".join(lines)


# ------------------------------------------------------------------ run ----
def run(data_dir: str, dry_run: bool = False, smtp_send_fn=None,
        fallback_post_fn=None, now: float | None = None) -> int:
    """Un tour (disques + charge/mémoire/swap) : comparer l'état courant à
    l'état livré, et —
      warn (disque 85 %, load 2×nproc, mémo 90 %, swap 50 %)
                 → item stagié (gate, critical: false) ;
      critical (disque 95 %, load 4×nproc, mémo 95 %, swap 90 %)
                 → envoi immédiat (jamais gated) + audit "direct" ;
      levées     → envoi direct (info, pas une alerte).
    Canaux down : les envois directs restent en pending (retry au run
    suivant, cap 24 h, abandonné + log). Retourne 0 (même « rien »)."""
    if smtp_send_fn is None:
        smtp_send_fn = lambda text, subject: mail.send(subject, text, level="warn")
    if fallback_post_fn is None:
        from channels import matrix_post as _fallback_post
        fallback_post_fn = _fallback_post

    now = now if now is not None else _now_s()
    state = load_state(data_dir)
    # abandonnés (cap 24 h) : tracés AVANT que la purge les retire
    # (jamais de perte silencieuse)
    abandoned = [k for k, m in state.get("pending", {}).items()
                 if isinstance(m, dict)
                 and now - gate.as_num(m.get("first", now), now) > PENDING_TTL_S]
    state = purge_state(state, now)
    for k in abandoned:
        print(f"[warn] disk_alert : {k} abandonné (cap 24 h sans canal)")
    delivered, pending = state["delivered"], state["pending"]

    cur_map: dict = {}
    for (h, mnt), a in current_alerts(data_dir).items():
        cur_map[_key(h, mnt)] = {**a, "kind": "disque"}
    met_map, metric_fresh = metrics_alerts_map(data_dir)
    for (h, met), a in met_map.items():
        cur_map[_key(h, met)] = a

    # À notifier : nouveaux, escalade, ou déjà en pending (canaux down).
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
    # Métriques : une cible non évaluée (metrics muets > 1 h) ne produit
    # PAS de levée — le silence est tranché par la ligne push: de la veille
    # ; une cible RETIRÉE (plus de dossier) est levée.
    # Audit (24/11) : cleared_keys collecte EXACTEMENT les clés notifiées —
    # le nettoyage d'état ne purge que celles-là. L'ancienne version purgeait
    # cleared_set(tracked, cur_map) (TOUTES les clés absentes de cur_map) :
    # si une autre levée/critique partait dans le même run, l'état de la
    # cible muette (pas notifiée) était supprimé sans notification — la
    # levée réelle, des semaines plus tard, partait sans « levée » car
    # l'alerte n'était plus suivie.
    tracked = set(delivered) | set(pending)
    cleared = []
    cleared_keys = set()
    for k in sorted(tracked):
        if k in cur_map:
            continue
        host, ident = k.rsplit("|", 1)
        if ident in _METRIC_IDS and host not in metric_fresh:
            if host != "hub" and not os.path.isdir(os.path.join(data_dir, host)):
                rec = delivered.get(k) or pending.get(k) or {}
                cleared.append({"host": host, "what": _metric_what(ident),
                                "level": rec.get("level"),
                                "was": _was_from_state(rec), "kind": "santé"})
                cleared_keys.add(k)
            continue
        rec = delivered.get(k) or pending.get(k) or {}
        cleared.append({"host": host,
                        "what": (f"disque {ident}" if ident not in _METRIC_IDS
                                 else _metric_what(ident)),
                        "level": rec.get("level"),
                        "was": _was_from_state(rec),
                        "kind": ("santé" if ident in _METRIC_IDS else "disque")})
        cleared_keys.add(k)

    if not to_alert and not cleared:
        if not dry_run and (delivered or pending):
            save_state(data_dir, state)  # purges appliquées sur un état existant
        return 0

    criticals = {k: a for k, a in to_alert.items() if a.get("level") == "critical"}
    warns = {k: a for k, a in to_alert.items() if a.get("level") == "warn"}

    if dry_run:
        if criticals or cleared:
            print("[dry-run] message qui serait envoyé direct (critique + levées) :")
            print(build_message(criticals, cleared)[1])
        if warns:
            print("[dry-run] item qui serait stagié (warn) :")
            print(build_message(warns, [])[1])
        print("[dry-run] canaux non appelés, rien n'est stagié, état non modifié")
        return 0

    # warn → item stagié (critical: false) ; le stage marque l'alerte
    # delivered (pas de re-stage tant que le niveau ne change pas).
    if warns:
        subject, text = build_message(warns, [])
        kind = ("sante" if any(a.get("metric") for a in warns.values())
                else "disk")
        item_id = gate.stage(data_dir, kind=kind,
                             hosts=sorted({a.get("host") for a in warns.values()}),
                             subject=subject, message=text, critical=False, now=now)
        for k, a in warns.items():
            what, detail = _alert_line_parts(a)
            delivered[k] = {"level": a.get("level"), "what": what,
                            "detail": detail, "ts": now}
            pending.pop(k, None)
        print(f"disk_alert : item {item_id} stagié ({len(warns)} alerte(s) warn) "
              f"— en attente de revue agent")

    # critical + levées → envoi immédiat (jamais gated) + audit "direct".
    if criticals or cleared:
        subject, text = build_message(criticals, cleared)
        import channels
        via_list = channels.deliver_parallel(
            smtp_send_fn, text, subject, last_resort_fn=fallback_post_fn)
        via = "+".join(via_list) if via_list else None
        if via:
            for k, a in criticals.items():
                what, detail = _alert_line_parts(a)
                delivered[k] = {"level": a.get("level"), "what": what,
                                "detail": detail, "ts": now}
                pending.pop(k, None)
                gate.record_delivered(data_dir, k, via, "direct", now)
            for k in cleared_keys:
                delivered.pop(k, None)
                pending.pop(k, None)
            print(f"disk_alert : {len(criticals)} alerte(s) critique(s) + {len(cleared)} levée(s) "
                  f"livrée(s) via {via} (jamais gated, audit direct)")
        else:
            for k, a in criticals.items():
                what, detail = _alert_line_parts(a)
                p = pending.get(k)
                first = p["first"] if p else now
                pending[k] = {"level": a.get("level"), "what": what,
                              "detail": detail, "first": first,
                              "attempts": (p.get("attempts", 0) if p else 0) + 1}
            # les levées restent suivies : re-notifiées au run suivant tant que
            # l'envoi échoue (elles n'ont pas encore été confirmées).
            print(f"disk_alert : {len(criticals)} alerte(s) critique(s) + {len(cleared)} levée(s) "
                  f"en attente (email+Matrix down), retry au run suivant")
    save_state(data_dir, state)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Notifieur santé (disques + charge/mémoire/swap) — livraison gated")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("run", help="un tour de surveillance + stage/envoi")
    p.add_argument("--data-dir", required=True)
    p.add_argument("--dry-run", action="store_true",
                   help="affiche les messages, ne stage rien, n'envoie rien, ne touche pas à l'état")
    args = ap.parse_args(argv)
    if not os.path.isdir(args.data_dir):
        print(f"[error] data-dir introuvable : {args.data_dir}", file=sys.stderr)
        return 1
    return run(args.data_dir, dry_run=args.dry_run)


if __name__ == "__main__":
    raise SystemExit(main())
