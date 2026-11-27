#!/usr/bin/env bash
# VigiCortex — hub/test_monitor.sh : le dashboard CLI (monitor.sh).
#
# Fixtures : 2 cibles (1 saine, 1 avec des tâches), un push récent + un push
# ancien (fraîcheur), l'analyse du hub (briques + age). Le python est
# surchargeable (VIGICORTEX_HUB_PYTHON) : le code hub est stdlib-only.
set -uo pipefail
cd "$(dirname "$0")/.."

WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
PY="${VIGICORTEST_PYTHON:-python3}"
PASS=0; FAIL=0
ok()  { echo "ok   - $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL - $1"; FAIL=$((FAIL + 1)); }

DD="$WORK/data"
mkdir -p "$DD/h-clean" "$DD/h-bad" "$DD/analysis"

$PY - "$DD" <<'PY'
import json, os, sys
dd = sys.argv[1]
def w(host, name, obj):
    with open(os.path.join(dd, host, name), "w") as f:
        json.dump(obj, f)
# cible saine : service up, aucune vuln high/critical
w("h-clean", "os.latest.json", {"os": {"name": "Debian 13"},
                                "services": ["ssh"], "containers": [], "logs": []})
w("h-clean", "vuls.latest.json", {"host": "h-clean", "vulns": []})
w("h-clean", "state.latest.json", {"host": "h-clean",
                                   "services": [{"name": "ssh", "status": "up"}]})
# cible à traiter : 1 vuln high + service down → risque MOYEN
w("h-bad", "os.latest.json", {"os": {"name": "Debian 12"},
                              "services": ["ssh", "nginx"], "containers": [], "logs": []})
w("h-bad", "vuls.latest.json", {"host": "h-bad", "vulns": [
    {"id": "CVE-2026-1001", "cvss": 7.5, "severity": "high", "package": "bash",
     "installed": "5.2-2", "fixed": "5.2-5", "fixedState": "unfixed"}]})
w("h-bad", "state.latest.json", {"host": "h-bad",
                                 "services": [{"name": "ssh", "status": "up"},
                                              {"name": "nginx", "status": "down"}]})
# analyse hub : briques ok, age 8 h, générée il y a 5 min
from datetime import datetime, timezone, timedelta
gen = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
json.dump({"generated_at": gen, "hub": {"status": "ok",
          "services": {"loki": "ok", "enrollment": "ok", "gateway": "ok",
                       "vulns_data": "ok"},
          "vulns_data_ages": {"debian-st": 8.0, "ubuntu-noble": 7.5},
          "disks": []}}, open(os.path.join(dd, "analysis", "latest.json"), "w"))
PY
[[ $? -eq 0 ]] || { bad "fixtures"; echo "RESULT: monitor FAIL"; exit 1; }

# pushs : h-clean RÉCENT, h-bad ANCIEN (> 90 min → stale)
FRESH_TS="$(date -u +%Y%m%dT%H%M%SZ)"
STALE_TS="$(date -u -d "-3 hours" +%Y%m%dT%H%M%SZ)"
touch "$DD/h-clean/state-$FRESH_TS.json"
touch "$DD/h-bad/state-$STALE_TS.json"

OUT="$(VIGICORTEX_HUB_PYTHON="$PY" bash hub/monitor.sh --data-dir "$DD" 2>&1)"
RC=$?

[[ $RC -eq 0 ]] && ok "rc=0" || bad "rc=$RC ($OUT)"
grep -q "Cibles : 2 — 1 OK / 1 à traiter" <<<"$OUT" \
  && ok "compteurs (2 cibles — 1 OK / 1 à traiter)" || bad "compteurs"
grep -q "OK : h-clean" <<<"$OUT" \
  && ok "liste des cibles OK" || bad "liste OK"
grep -q "h-bad — Debian 12 — risque MOYEN" <<<"$OUT" \
  && ok "risque MOYEN sur h-bad (vuln high + service down)" || bad "risque h-bad"
grep -q "DOWN nginx" <<<"$OUT" \
  && ok "tâche service down rendue" || bad "tâche service"
! grep -q "h-clean — Debian" <<<"$OUT" \
  && ok "cible OK sans détail" || bad "cible OK détaillée"
grep -q "hub    : loki ok · enrollment ok · gateway ok · vulns_data ok" <<<"$OUT" \
  && ok "briques hub (les ok montrés)" || bad "briques hub"
grep -q "CVE 8 h" <<<"$OUT" \
  && ok "fraîcheur cache CVE" || bad "fraîcheur CVE"
grep -q "⚠ h-bad : dernier push il y a" <<<"$OUT" \
  && ok "cible stale signalée (dernier push ancien)" || bad "stale signalée"
grep -q "pushs  : 1/2 cibles à jour" <<<"$OUT" \
  && ok "fraîcheur pushs (1/2 à jour)" || bad "fraîcheur pushs"
grep -q "Premier rapport (baseline)" <<<"$OUT" \
  && ok "premier rapport (pas de baseline mail)" || bad "premier rapport"

# data-dir absent → rc=1 + message (jamais de traceback)
VIGICORTEX_HUB_PYTHON="$PY" bash hub/monitor.sh --data-dir "$WORK/rien" >/dev/null 2>&1 \
  && bad "data-dir absent (rc=0 inattendu)" || ok "data-dir absent → rc=1"

echo "==== test_monitor: $PASS passed, $FAIL failed ===="
[[ $FAIL -eq 0 ]] || exit 1
