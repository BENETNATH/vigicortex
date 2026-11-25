#!/usr/bin/env python3
"""VigiCortex — surveillance de la bande passante push (anti-saturation).

Chaque push de cible écrit un fichier horodaté ``<type>-<ts>.json`` dans
``data/<host>/`` ; la taille de ces fichiers EST le volume réellement
transféré sur le réseau local. Ce module somme ces tailles par host/type
sur une fenêtre glissante (défaut : la durée du rapport, ex. 1 h) :

- ``recent_push_bytes`` : volume récent par host (données brutes, pur) ;
- CLI : état lisible + drapeau si un host dépasse un seuil (saturation) ;
- l'acteur l'intègre dans le rapport FR (ligne « bande passante ») si le
  seuil est dépassé — sinon le groupe RC n'est pas pollué de télémétrie.

Les fichiers ``*.latest.json`` (snapshots, pas des transferts) et les
fichiers ``_`` (internes) sont exclus. Fenêtre bornée → pas d'accumulation.
"""
from __future__ import annotations

import argparse
import json
import os
import re
from datetime import datetime, timezone

_TS_RE = re.compile(r"^(?P<type>[A-Za-z0-9._-]+)-(?P<ts>\d{8}T\d{6})Z\.json$")
DEFAULT_WINDOW_S = 3600      # 1 h (fréquence du rapport digest)
DEFAULT_THRESHOLD_MB = 10.0  # > 10 Mo transférés par host en 1 h = à regarder


def _ts_to_dt(ts: str) -> datetime | None:
    try:
        return datetime.strptime(ts, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def recent_push_bytes(data_dir: str, window_s: float, now: datetime | None = None) -> dict:
    """{host: {type: {"bytes": int, "count": int, "last": "ts"}}} sur la fenêtre."""
    now = now or datetime.now(timezone.utc)
    out: dict[str, dict] = {}
    if not os.path.isdir(data_dir):
        return out
    for host in sorted(os.listdir(data_dir)):
        host_dir = os.path.join(data_dir, host)
        if not os.path.isdir(host_dir) or host.startswith("_"):
            continue
        for name in os.listdir(host_dir):
            m = _TS_RE.match(name)
            if not m:
                continue
            when = _ts_to_dt(m.group("ts") + "Z")
            if when is None or (now - when).total_seconds() > window_s:
                continue
            try:
                size = os.path.getsize(os.path.join(host_dir, name))
            except OSError:
                continue
            t = out.setdefault(host, {}).setdefault(m.group("type"), {"bytes": 0, "count": 0, "last": ""})
            t["bytes"] += size
            t["count"] += 1
            if m.group("ts") + "Z" > t["last"]:
                t["last"] = m.group("ts") + "Z"
    return out


def human_bytes(n: float) -> str:
    for unit in ("o", "Ko", "Mo", "Go", "To"):
        if n < 1024 or unit == "To":
            return f"{n:.0f} {unit}" if unit == "o" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} To"


def saturation_lines(stats: dict, threshold_mb: float) -> list[str]:
    """Lignes FR : un host par ligne SI son volume sur la fenêtre dépasse le
    seuil. Retourne [] si tout est sous le seuil (pas de poll du rapport)."""
    lines = []
    for host in sorted(stats):
        total = sum(t["bytes"] for t in stats[host].values())
        if total < threshold_mb * 1024 * 1024:
            continue
        parts = [f"{t} {human_bytes(s['bytes'])}/{s['count']}×" for t, s in sorted(stats[host].items())]
        lines.append(f"bande passante : ⚠ {host} — {human_bytes(total)} transférés "
                     f"(seuil {threshold_mb:.0f} Mo) : {' ; '.join(parts)}")
    return lines


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="VigiCortex — volume push récent par cible (anti-saturation)")
    ap.add_argument("--data-dir", default=os.environ.get("VIGICORTEX_DATA_DIR", "/opt/vigicortex/hub/data"))
    ap.add_argument("--window", type=int, default=DEFAULT_WINDOW_S, help="fenêtre glissante en secondes (défaut 3600)")
    ap.add_argument("--threshold-mb", type=float, default=DEFAULT_THRESHOLD_MB,
                    help="seuil d'alerte par host sur la fenêtre (défaut 10 Mo)")
    ap.add_argument("--json", action="store_true", help="sortie JSON brute (pour l'analyse)")
    args = ap.parse_args(argv)

    stats = recent_push_bytes(args.data_dir, args.window)
    if args.json:
        print(json.dumps({"window_s": args.window, "stats": stats}, indent=2))
        return 0
    if not stats:
        print(f"aucun push sur la fenêtre ({args.window} s) — cibles silencieuses ou données absentes")
        return 0
    for host in sorted(stats):
        total = sum(t["bytes"] for t in stats[host].values())
        flag = "⚠" if total >= args.threshold_mb * 1024 * 1024 else " "
        parts = [f"{t} {human_bytes(s['bytes'])}/{s['count']}×" for t, s in sorted(stats[host].items())]
        print(f"{flag} {host} : {human_bytes(total)} — {' ; '.join(parts)}")
    hot = saturation_lines(stats, args.threshold_mb)
    return 1 if hot else 0


if __name__ == "__main__":
    raise SystemExit(main())
