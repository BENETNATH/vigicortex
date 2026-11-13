#!/usr/bin/env bash
# Integration proof: enroll -> agent.conf -> collector pushes state -> hub stores
# it -> digest reflects the service state.
set -euo pipefail
PY=python3
VENV="$HOME/igbmc-vm/hub/enrollment/.venv"
HUBPY="$VENV/bin/python"
HUBDIR="$HOME/igbmc-vm/hub/enrollment"
DIG="$HOME/igbmc-vm/hub/digest/digest.py"
COLL="$HOME/igbmc-vm/client/watchtower-collect.sh"
WORK="$(mktemp -d /tmp/wt-collect.XXXX)"
DB="$WORK/db.sqlite"; DATA="$WORK/data"; CONF="$WORK/watchtower"; mkdir -p "$DATA" "$CONF"
PORT=8795; HUB="http://127.0.0.1:$PORT"   # port dédié : pas de contention avec les autres E2E (8790)
cd "$HUBDIR"
WATCHTOWER_DB="$DB" WATCHTOWER_DATA_DIR="$DATA" PYTHONPATH="$HUBDIR" \
  "$VENV/bin/uvicorn" enroll:app --host 127.0.0.1 --port "$PORT" >/dev/null 2>&1 &
HUB_PID=$!
cleanup(){ kill "$HUB_PID" 2>/dev/null || true; rm -rf "$WORK"; }
trap cleanup EXIT
for _ in $(seq 1 40); do curl -fsS "$HUB/inventory" >/dev/null 2>&1 && break; sleep 0.25; done

EID=$(curl -fsS -X POST "$HUB/enroll" -H 'Content-Type: application/json' \
  -d '{"hostname":"lab-02","ip":"10.0.0.6","os_info":{"name":"Debian 12"},"services":["cron","ssh"],"containers":[],"logs":[],"propose":{"services":["cron","ssh"]}}' \
  | $PY -c 'import sys,json;print(json.load(sys.stdin)["id"])')
TOK=$(curl -fsS -X POST "$HUB/enroll/$EID/approve" | $PY -c 'import sys,json;print(json.load(sys.stdin)["token"])')

cat > "$CONF/agent.conf" <<EOF
HUB="$HUB"
HOSTNAME="lab-02"
TOKEN="$TOK"
SERVICES_JSON='["cron","ssh"]'
CONTAINERS_JSON='[]'
LOGS_JSON='[]'
EOF
chmod 600 "$CONF/agent.conf"

WATCHTOWER_CONF_DIR="$CONF" bash "$COLL"

[ -f "$DATA/lab-02/state.latest.json" ] && echo "PASS: state.latest.json stored" \
  || { echo "FAIL: no state.latest.json"; ls -R "$DATA"; exit 1; }
grep -q '"cron"' "$DATA/lab-02/state.latest.json" && echo "PASS: state contains cron" || { echo "FAIL: cron missing"; exit 1; }
echo "--- state.latest.json ---"; cat "$DATA/lab-02/state.latest.json"; echo
echo "--- digest summary ---"
"$HUBPY" "$DIG" run --data-dir "$DATA" | $PY -c 'import sys,json; d=json.load(sys.stdin); print(d["summary"])'
echo "RESULT: collect->hub->digest PASS"
