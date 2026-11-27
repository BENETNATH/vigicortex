#!/usr/bin/env bash
# VigiCortex — monitor.sh : le récap à l'écran (dashboard CLI).
#
# Le même essentiel que le rapport mail, affiché à l'instant et sans rien
# stager, plus le bloc « Système » : les briques du hub (les ok sont montrés —
# c'est un tableau de bord), l'état des alertes pending, et la fraîcheur des
# cibles (dernier push réel par cible, via les fichiers push horodatés).
#
# Lecture seule : ne modifie pas le data-dir, ne stage ni n'envoie rien.
#
# Usage (sur le hub) :
#   /opt/vigicortex/hub/monitor.sh                 # data par défaut
#   /opt/vigicortex/hub/monitor.sh --data-dir DIR  # (tests)
set -uo pipefail

DATA_DIR="/opt/vigicortex/hub/data"
if [[ "${1:-}" == "--data-dir" ]]; then
  DATA_DIR="${2:-}"
fi
[[ -n "$DATA_DIR" && -d "$DATA_DIR" ]] || { echo "[error] data-dir introuvable : ${DATA_DIR:-?}" >&2; exit 1; }

HUBDIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="${VIGICORTEX_HUB_PYTHON:-$HUBDIR/enrollment/.venv/bin/python}"

exec env HUBDIR="$HUBDIR" "$PY" - "$DATA_DIR" <<'PY'
import json, os, re, sys
from datetime import datetime, timezone

hub = os.environ["HUBDIR"]
data_dir = sys.argv[1]
for p in ("report", "digest", "alert", "analysis"):
    sys.path.insert(0, os.path.join(hub, p))

import actor  # noqa: E402

# Cœur : le même récap que le rapport mail (ligne 2 = compteurs, cibles OK
# silencieuses, tâches par cible avec risque HAUT/MOYEN/BAS, delta, santé hub,
# alertes pending, bande passante).
print(actor.fr_report(data_dir))

print()
print("Système")
print("━" * 32)

# Briques du hub (D22 : analyse 15 min) — les ok SONT montrés (dashboard).
try:
    with open(os.path.join(data_dir, "analysis", "latest.json")) as f:
        analysis = json.load(f)
    h = analysis.get("hub") or {}
    svcs = h.get("services") or {}
    bits = [f"{k} {'ok' if svcs.get(k) == 'ok' else svcs.get(k, '?')}"
            for k in ("loki", "enrollment", "gateway", "vulns_data")]
    ages = h.get("vulns_data_ages") or {}
    if ages:
        bits.append(f"CVE {max(ages.values()):.0f} h")
    gen = analysis.get("generated_at")
    if gen:
        try:
            age = datetime.now(timezone.utc) - datetime.fromisoformat(gen)
            bits.append(f"analyse {int(age.total_seconds() // 60)} min")
        except ValueError:
            pass
    print("  hub    : " + " · ".join(bits))
except Exception:
    print("  hub    : analyse absente (analyseur pas encore run ?)")

# Alertes en attente de livraison ( SMTP/ntfy/Matrix down, ou SLA en cours ).
try:
    import gate  # noqa: E402
    pend = gate.list_pending(data_dir)
    if pend:
        kinds: dict[str, int] = {}
        for it in pend:
            k = it.get("kind", "?")
            kinds[k] = kinds.get(k, 0) + 1
        txt = ", ".join(f"{n} {k}" for k, n in sorted(kinds.items()))
        print(f"  alertes: {len(pend)} pending ({txt}) — alert/notify.py pending/deliver")
except Exception:
    pass  # la télémétrie ne doit jamais casser le tableau de bord

# Fraîcheur des cibles : dernier push RÉEL par cible (chaque push écrit un
# fichier horodaté <type>-<ts>.json — le signal vrai, pas le mtime des
# snapshots change-only). Le collect tourne ~15 min : > 90 min sans push,
# la cible est à regarder.
_STALE_MIN = 90
try:
    now = datetime.now(timezone.utc)
    last: dict[str, datetime] = {}
    for host in sorted(os.listdir(data_dir)):
        hd = os.path.join(data_dir, host)
        if not os.path.isdir(hd) or host.startswith("_"):
            continue
        best = ""
        for name in os.listdir(hd):
            m = re.match(r"^[A-Za-z0-9._-]+-(\d{8}T\d{6})Z\.json$", name)
            if m and m.group(1) > best:
                best = m.group(1)
        if best:
            last[host] = datetime.strptime(best, "%Y%m%dT%H%M%S").replace(tzinfo=timezone.utc)
    if last:
        stale = {h: now - t for h, t in last.items()
                 if (now - t).total_seconds() > _STALE_MIN * 60}
        for h in sorted(stale, key=lambda x: -stale[x].total_seconds()):
            a = stale[h]
            print(f"  ⚠ {h} : dernier push il y a {a.days} j {a.seconds // 3600} h "
                  f"{a.seconds // 60 % 60} min (collect timer ?)")
        print(f"  pushs  : {len(last) - len(stale)}/{len(last)} cibles à jour (< {_STALE_MIN} min)")
    else:
        print("  pushs  : aucun push horodaté vu (data-dir neuf ?)")
except Exception:
    pass
PY
