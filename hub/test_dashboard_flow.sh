#!/usr/bin/env bash
# VigiCortex — hub/test_dashboard_flow.sh : le dashboard read-only (dashboard.py).
#
# Fixtures : 2 cibles (1 saine, 1 à traiter), un push récent + un ancien
# (stale), l'analyse du hub. La page HTML est auto-contenue (JSON embarqué) :
# le test extrait le payload et l'assert sur les mêmes règles que monitor.sh,
# plus les propriétés de la page (aucune ressource externe, aucun secret,
# refresh automatique, data-dir absent → page vide valide).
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
w("h-clean", "os.latest.json", {"os": {"name": "Debian 13"},
                                "services": ["ssh"], "containers": [], "logs": []})
w("h-clean", "vuls.latest.json", {"host": "h-clean", "vulns": []})
w("h-clean", "state.latest.json", {"host": "h-clean",
                                   "services": [{"name": "ssh", "status": "up"}]})
w("h-bad", "os.latest.json", {"os": {"name": "Debian 12"},
                              "services": ["ssh", "nginx"], "containers": [], "logs": []})
w("h-bad", "vuls.latest.json", {"host": "h-bad", "vulns": [
    {"id": "CVE-2026-1001", "cvss": 7.5, "severity": "high", "package": "bash",
     "installed": "5.2-2", "fixed": "5.2-5", "fixedState": "unfixed"}]})
w("h-bad", "state.latest.json", {"host": "h-bad",
                                 "services": [{"name": "ssh", "status": "up"},
                                              {"name": "nginx", "status": "down"}]})
from datetime import datetime, timezone, timedelta
gen = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
json.dump({"generated_at": gen, "hub": {"status": "ok",
          "services": {"loki": "ok", "enrollment": "ok", "gateway": "ok",
                       "vulns_data": "ok"},
          "vulns_data_ages": {"debian-st": 8.0, "ubuntu-noble": 7.5},
          "disks": []}}, open(os.path.join(dd, "analysis", "latest.json"), "w"))
PY
[[ $? -eq 0 ]] || { bad "fixtures"; echo "RESULT: dashboard FAIL"; exit 1; }

FRESH_TS="$(date -u +%Y%m%dT%H%M%SZ)"
STALE_TS="$(date -u -d "-2 hours -30 minutes" +%Y%m%dT%H%M%SZ)"
touch "$DD/h-clean/state-$FRESH_TS.json"
touch "$DD/h-bad/state-$STALE_TS.json"

OUT="$WORK/dash.html"
$PY hub/dashboard.py --data-dir "$DD" --out "$OUT" >/dev/null 2>&1
RC=$?
[[ $RC -eq 0 ]] && ok "rc=0" || bad "rc=$RC"
[[ -f "$OUT" ]] && ok "page générée" || bad "page absente"

# Le payload embarqué est un JSON valide et porte le récap (mêmes règles
# de risque que monitor.sh / actor.py).
DATA="$($PY - "$OUT" <<'PY'
import json, re, sys
html = open(sys.argv[1], encoding="utf-8").read()
m = re.search(r'<script id="data" type="application/json">(.*?)</script>', html, re.S)
d = json.loads(m.group(1))
print(f"{d['total']} {len(d['ok'])} {d['hosts'][0]['name']} {d['hosts'][0]['risk']}")
print(",".join(t for t in d["hosts"][0]["tasks"]))
print(d["system"]["pushes"].get("h-bad", "?") + " | " + ",".join(d["system"]["stale"]))
print(",".join(d["system"]["bits"]))
PY
)" || { bad "payload non parseable"; echo "RESULT: dashboard FAIL"; exit 1; }
echo "$DATA" | grep -q "^2 1 h-bad MOYEN$" \
  && ok "compteurs + risque (2 cibles, 1 OK, h-bad MOYEN)" || bad "compteurs/risque ($DATA)"
echo "$DATA" | grep -q "DOWN nginx" \
  && ok "tâche service down rendue" || bad "tâche DOWN nginx"
echo "$DATA" | grep -q "il y a 2 h [23][0-9] min | h-bad" \
  && ok "fraîcheur push h-bad (2 h 30 → stale)" || bad "fraîcheur/stale"
echo "$DATA" | grep -q "loki ok,enrollment ok,gateway ok,vulns_data ok,CVE 8 h,analyse [0-9]* min" \
  && ok "briques hub + age CVE + age analyse" || bad "briques hub"

# Propriétés de la page : auto-contenue, rafraîchie, aucune fuite.
grep -q '<meta http-equiv="refresh" content="900">' "$OUT" \
  && ok "auto-refresh 15 min" || bad "auto-refresh"
! grep -qE 'src="http|href="http|@import|<link' "$OUT" \
  && ok "aucune ressource externe (pas de CDN)" || bad "ressource externe"
! grep -qi 'htpasswd\|password\|vigs3cret\|VIGICORTEX_' "$OUT" \
  && ok "aucun identifiant dans la page" || bad "fuite d'identifiant"
grep -q '</html>' "$OUT" && ok "HTML complet" || bad "HTML incomplet"

# data-dir absent → rc=0 + page vide valide (« Aucune cible »), pas de traceback.
$PY hub/dashboard.py --data-dir "$WORK/rien" --out "$WORK/empty.html" >/dev/null 2>&1 \
  && grep -q "Aucune cible" "$WORK/empty.html" \
  && ok "data-dir absent → page vide (rc=0)" || bad "data-dir absent"

echo "==== test_dashboard_flow: $PASS passed, $FAIL failed ===="
[[ $FAIL -eq 0 ]] || exit 1
