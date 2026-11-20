#!/usr/bin/env python3
"""Watchtower — santé de la chaîne d'alerte : alertes en attente de livraison.

Point aveugle du design best-effort : un item en pending (canaux down — le
SLA a tenté et échoué — ou revu en cours) doit être signalé par un chemin
indépendant. Ce module lit le pending PAR ITEM du gate
(alerts/pending/*.json — items cve/disk/report, livraison gated) et le
retry des envois directs (alerts/disk_state.json pending : critiques/levées
dont l'envoi immédiat a échoué, canaux down), et produit des lignes FR pour
le rapport (digest/acteur) : le rapport email quotidien devient le chien de
garde des alertes elles-mêmes.

Lecture seule, jamais d'exception (un état absent/corrompu = silence, pas
d'erreur — le rapport ne doit jamais être invalidé par la télémétrie).
"""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import gate  # noqa: E402

_ALERTS_DIR = "alerts"
_DISK_STATE_FILE = "disk_state.json"

# Seuils d'ancienneté d'une alerte en pending : > 1 h = signal (le run de
# 15 min a retenté au moins 4 fois, ou le SLA 2 h a échoué), > 24 h = cap
# atteint (alerte abandonnée au run suivant, tracée au log).
WARN_AFTER_S = 3600
CRIT_AFTER_S = 24 * 3600


def _now_s() -> float:
    return datetime.now(timezone.utc).timestamp()


def pending_entries(data_dir: str, now: float | None = None) -> list[dict]:
    """Toutes les alertes en pending, tous chemins confondus :
    [{key, notifier, first, age_s, attempts}] — triées par ancienneté."""
    now = now if now is not None else _now_s()
    out = []
    # Items pending du gate (par item : cve / disk / report).
    for item in gate.list_pending(data_dir):
        try:
            first = float(item.get("created_ts", now))
        except (TypeError, ValueError):
            first = now
        out.append({
            "key": str(item.get("id") or "?"),
            "notifier": str(item.get("kind") or "?"),
            "first": first,
            "age_s": max(0.0, now - first),
            "attempts": item.get("attempts", 0),
        })
    # Retry des envois directs (disk) : disk_state.json pending — critiques/
    # levées dont l'envoi immédiat a échoué (email+Matrix down).
    path = os.path.join(data_dir, _ALERTS_DIR, _DISK_STATE_FILE)
    try:
        with open(path) as f:
            state = json.load(f)
    except (OSError, json.JSONDecodeError):
        state = None
    if isinstance(state, dict):
        pending = state.get("pending")
        if isinstance(pending, dict):
            for key, meta in pending.items():
                if not isinstance(meta, dict):
                    continue
                try:
                    first = float(meta.get("first", now))
                except (TypeError, ValueError):
                    first = now
                out.append({
                    "key": key,
                    "notifier": "disk",
                    "first": first,
                    "age_s": max(0.0, now - first),
                    "attempts": meta.get("attempts", 0),
                })
    out.sort(key=lambda e: -e["age_s"])
    return out


def pending_summary(data_dir: str, now: float | None = None) -> list[str]:
    """Lignes FR pour le rapport : silence si tout est livré/révisé.

    > 24 h : « PERDUE » (cap de retry atteint — l'item sera abandonné au
             run suivant, tracé au log).
    > 1 h  : « en attente » (revue agent en cours, ou canaux down).
    """
    entries = pending_entries(data_dir, now)
    if not entries:
        return []
    lines = ["Alertes en attente de livraison (revue agent / chaîne d'alerte) :"]
    for e in entries:
        age_h = e["age_s"] / 3600.0
        if e["age_s"] >= CRIT_AFTER_S:
            lines.append(f"  ⚠ PERDUE ({age_h:.0f} h, cap 24 h atteint) : "
                         f"{e['key']} [{e['notifier']}]")
        elif e["age_s"] >= WARN_AFTER_S:
            lines.append(f"  en attente depuis {age_h:.1f} h "
                         f"({e['attempts']} tentative(s)) : {e['key']} [{e['notifier']}]")
    # Tout récent (< 1 h) : revue/retry normal, pas de bruit dans le rapport.
    if len(lines) == 1:
        return []
    return lines
