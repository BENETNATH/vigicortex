#!/usr/bin/env bash
# E2E capteurs hub : Loki (push + query) + Kuma (compte, clé API, monitor http,
# heartbeat UP, /metrics, cleanup).
# ⚠ À exécuter SUR LE HUB (conteneurs loki 8794 + kuma 8793 up, venv enrollment).
# Usage : WT_KUMA_PASSWORD=<pass> test_sensors_flow.sh
#   (défaut : watchtower-flow-test — fonctionne sur une instance Kuma FRAICHE ;
#    sur une instance déjà initialisée, donner le mot de passe existant)
set -uo pipefail

HUB_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$HUB_DIR"
PY="$HUB_DIR/enrollment/.venv/bin/python"
LOKI="http://127.0.0.1:8794"
KUMA="http://127.0.0.1:8793"
KUMA_PASS="${WT_KUMA_PASSWORD:-watchtower-flow-test}"
HOST="wt-flow-$(date +%s)"
TS_NS="$(date +%s%3N)000000"  # 19 chiffres = nanosecondes (16 chiffres = µs → Loki lit 1970 → 500 no schema config)

fail() { echo "FAIL: $*" >&2; exit 1; }

# Garde : ce test utilise les conteneurs loki+kuma de PRODUCTION (venv hub,
# push/query réel) → il ne doit tourner que sur le hub en root. Sinon SKIP.
if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1 || [[ "$(id -u)" != "0" ]]; then
  echo "SKIP: test_sensors_flow — conteneurs loki/kuma + venv hub requis (à exécuter SUR LE HUB en root)"
  exit 0
fi

echo "== 1/3 Loki : push + query =="
line="[$(date -u +%Y-%m-%dT%H:%M:%SZ)] watchtower flow test $HOST"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$LOKI/loki/api/v1/push" \
  -H 'Content-Type: application/json' \
  -d "{\"streams\":[{\"stream\":{\"host\":\"$HOST\",\"app\":\"wt-flow\"},\"values\":[[\"$TS_NS\",\"$line\"]] }]}")
[ "$code" = "204" ] || fail "Loki push (http $code, attendu 204)"
sleep 2
got=$(curl -fsS "$LOKI/loki/api/v1/query_range" --get \
  --data-urlencode "query={host=\"$HOST\"}" \
  --data-urlencode "start=$(( $(date +%s%3N) - 120000 ))000000" \
  --data-urlencode "end=$(( $(date +%s%3N) ))000000" \
  --data-urlencode "limit=100" \
  | "$PY" -c 'import sys, json; print("\n".join(v[1] for s in json.load(sys.stdin)["data"]["result"] for v in s["values"]))')
echo "$got" | grep -qF "$HOST" || fail "Loki query : ligne non trouvée"
echo "OK loki : push 204 + ligne récupérée (host=$HOST)"

echo "== 2/3 Kuma : init + monitor + heartbeat + /metrics =="
out=$("$PY" - "$KUMA" "admin" "$KUMA_PASS" "wt-flow-monitor" "http://loki:3100/ready" "wt-flow-$(date +%s)" <<'PYEOF' 2>&1
import sys
import socketio

url, user, pw, mname, murl, kname = sys.argv[1:7]
sio = socketio.Client()
sio.connect(url, transports=["websocket", "polling"], wait_timeout=20)
if sio.call("needSetup", timeout=20) is True:
    sio.call("setup", (user, pw), timeout=30)
    print("compte: créé")
r = sio.call("login", {"username": user, "password": pw}, timeout=20)
if not r.get("ok"):
    sys.exit(f"login échoué: {r.get('msg')}")
state = {"keys": [], "monitors": {}}
def on_list(keys):
    state["keys"] = keys
def on_monitors(monitors):
    state["monitors"] = monitors
import time
sio.on("apiKeyList", on_list)
sio.on("monitorList", on_monitors)
sio.call("getAPIKeyList", timeout=20)
sio.call("getMonitorList", timeout=20)
time.sleep(1.5)  # les événements apiKeyList/monitorList sont asynchrones
for k in state["keys"]:  # pré-nettoyage : clés de test orphelines (runs échoués)
    if str(k.get("name", "")).startswith("wt-flow-"):
        sio.call("deleteAPIKey", int(k["id"]), timeout=20)
for m in state["monitors"].values():  # pré-nettoyage : monitors de test orphelins
    if m.get("name") == mname:
        sio.call("deleteMonitor", int(m["id"]), timeout=20)
rkey = sio.call("addAPIKey", {"name": kname, "active": True, "expires": None}, timeout=20)
if not rkey.get("ok"):
    sys.exit(f"addAPIKey: {rkey.get('msg')}")
r = sio.call("add", {"type": "http", "name": mname, "url": murl, "interval": 20,
                    "timeout": 10, "retryInterval": 30, "active": True,
                    "accepted_statuscodes": ["200"]}, timeout=20)
if not r.get("ok"):
    sys.exit(f"add monitor: {r.get('msg')}")
print(f"{rkey['key']} {rkey['keyID']} {r['monitorID']}")
sio.disconnect()
PYEOF
) || { echo "KUMA RAW: $out" >&2; fail "Kuma setup/monitor"; }
read -r API_KEY KEY_ID MON_ID <<< "$(echo "$out" | tail -1)"
echo "clé: ${API_KEY:0:8}… monitor id: $MON_ID"

status=""
for _ in $(seq 1 15); do
  sleep 4
  status=$(docker compose exec -T kuma sqlite3 /app/data/kuma.db \
    "SELECT status FROM heartbeat WHERE monitor_id=$MON_ID ORDER BY time DESC LIMIT 1;" 2>/dev/null || echo "")
  [ "$status" = "1" ] && break
done
[ "$status" = "1" ] || fail "Kuma heartbeat : pas de UP dans 60s (status=«${status:-∅}»)"

metrics=$(curl -s -H "Authorization: Basic $(printf ':%s' "$API_KEY" | base64 -w0)" "$KUMA/metrics")
echo "$metrics" | grep 'monitor_status{monitor_name="wt-flow-monitor"' | grep -q '} 1$' \
  || fail "Kuma /metrics : monitor_status ≠ 1"
echo "$metrics" | grep 'monitor_response_time{monitor_name="wt-flow-monitor"' \
  | awk '{exit ($NF + 0 < 0)}' || fail "Kuma /metrics : response_time < 0"
echo "OK kuma : heartbeat UP + /metrics (status=1, response_time ms)"

echo "== 3/3 cleanup =="
"$PY" - "$KUMA" "admin" "$KUMA_PASS" "$MON_ID" "$KEY_ID" <<'PYEOF' 2>&1 || fail "Kuma cleanup"
import sys
import socketio

url, user, pw, mon_id, key_id = sys.argv[1:6]
sio = socketio.Client()
sio.connect(url, transports=["websocket", "polling"], wait_timeout=20)
sio.call("login", {"username": user, "password": pw}, timeout=20)
r = sio.call("deleteMonitor", int(mon_id), timeout=20)
assert r.get("ok"), f"deleteMonitor: {r}"
r = sio.call("deleteAPIKey", int(key_id), timeout=20)
assert r.get("ok"), f"deleteAPIKey: {r}"
sio.disconnect()
PYEOF
mon_left=$(docker compose exec -T kuma sqlite3 /app/data/kuma.db "SELECT count(*) FROM monitor WHERE name='wt-flow-monitor';")
[ "$mon_left" = "0" ] || fail "monitor de test pas supprimé ($mon_left restant)"
echo "PASS : capteurs hub (Loki + Kuma) E2E"
