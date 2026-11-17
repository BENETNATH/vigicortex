#!/usr/bin/env python3
"""Watchtower — santé de la chaîne d'alerte : alertes en attente de livraison.

Point aveugle du design best-effort (D20) : si SMTP ET Matrix sont down, les
alertes restent en pending (retry au run suivant, cap 24 h) — mais RIEN ne
signale cet état par un chemin indépendant. Ce module lit les états des
notifieurs (alerts/state.json, alerts/disk_state.json) et produit des lignes
FR pour le rapport (digest/acteur) : le rapport email quotidien devient le
chien de garde des alertes elles-mêmes.

Lecture seule, jamais d'exception (un état absent/corrompu = silence, pas
d'erreur — le rapport ne doit jamais être invalidé par la télémétrie).
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone

_STATE_FILES = ("state.json", "disk_state.json")
_ALERTS_DIR = "alerts"

# Seuils d'ancienneté d'une alerte en pending : > 1 h = signal (le run de
# 15 min a retenté au moins 4 fois), > 24 h = cap atteint (alerte perdue).
WARN_AFTER_S = 3600
CRIT_AFTER_S = 24 * 3600


def _now_s() -> float:
    return datetime.now(timezone.utc).timestamp()


def pending_entries(data_dir: str, now: float | None = None) -> list[dict]:
    """Toutes les alertes en pending, tous notifieurs confondus :
    [{key, notifier, first, age_s, attempts}] — triées par ancienneté."""
    now = now if now is not None else _now_s()
    out = []
    for fname in _STATE_FILES:
        path = os.path.join(data_dir, _ALERTS_DIR, fname)
        try:
            with open(path) as f:
                state = json.load(f)
        except (OSError, json.JSONDecodeError):
            continue
        pending = state.get("pending") if isinstance(state, dict) else None
        if not isinstance(pending, dict):
            continue
        notifier = "disk" if fname.startswith("disk") else "cve"
        for key, meta in pending.items():
            if not isinstance(meta, dict):
                continue
            try:
                first = float(meta.get("first", now))
            except (TypeError, ValueError):
                first = now
            out.append({
                "key": key,
                "notifier": notifier,
                "first": first,
                "age_s": max(0.0, now - first),
                "attempts": meta.get("attempts", 0),
            })
    out.sort(key=lambda e: -e["age_s"])
    return out


def pending_summary(data_dir: str, now: float | None = None) -> list[str]:
    """Lignes FR pour le rapport : silence si tout est livré.

    > 24 h : « PERDUE » (cap de retry atteint — l'alerte a été abandonnée).
    > 1 h  : « en attente » (canaux down, retry en cours).
    """
    entries = pending_entries(data_dir, now)
    if not entries:
        return []
    lines = ["Alertes non livrées (chaîne d'alerte dégradée) :"]
    for e in entries:
        age_h = e["age_s"] / 3600.0
        if e["age_s"] >= CRIT_AFTER_S:
            lines.append(f"  ⚠ PERDUE ({age_h:.0f} h, cap 24 h atteint) : "
                         f"{e['key']} [{e['notifier']}]")
        elif e["age_s"] >= WARN_AFTER_S:
            lines.append(f"  en attente depuis {age_h:.1f} h "
                         f"({e['attempts']} tentative(s)) : {e['key']} [{e['notifier']}]")
    # Tout récent (< 1 h) : retry normal, pas de bruit dans le rapport.
    if len(lines) == 1:
        return []
    return lines
