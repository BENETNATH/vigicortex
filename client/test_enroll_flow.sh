#!/usr/bin/env bash
# test_enroll_flow.sh — end-to-end test of the enrollment + approval + push flow.
#
# Starts the hub, enrolls a (fake) client VM non-interactively, simulates the
# operator approving it, and verifies the client received the token and pushed
# its OS inventory to a digestible file on the hub.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HUB_DIR="$(cd "$HERE/../hub/enrollment" && pwd)"
# venv : WATCHTOWER_VENV, ou celui du repo, ou le hub de prod (/opt/watchtower)
VENV="${WATCHTOWER_VENV:-}"
if [[ -z "$VENV" ]]; then
  for c in "$HUB_DIR/.venv" /opt/watchtower/hub/enrollment/.venv "$HOME/igbmc-vm/hub/enrollment/.venv"; do
    [[ -x "$c/bin/uvicorn" ]] && { VENV="$c"; break; }
  done
fi
PY="$VENV/bin/python"
command -v curl >/dev/null || { echo "need curl" >&2; exit 1; }
[[ -x "$PY" ]] || { echo "need hub venv (python3 -m venv .venv && .venv/bin/pip install -r requirements.txt), ou WATCHTOWER_VENV=<chemin>" >&2; exit 1; }

WORK="$(mktemp -d)"
PORT="${PORT:-8797}"   # port dédié : ne pas marcher sur l'enrollment prod (8790)
HUB="http://127.0.0.1:$PORT"
DB="$WORK/hub.db"
DATA="$WORK/data"
CONF="$WORK/conf"
mkdir -p "$DATA" "$CONF"

PASS=0; FAIL=0
ok()  { echo "  PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "  FAIL: $1"; FAIL=$((FAIL+1)); }

cleanup() {
  [[ -n "${HUB_PID:-}" ]] && kill "$HUB_PID" 2>/dev/null || true
  [[ -n "${CLIENT_PID:-}" ]] && kill "$CLIENT_PID" 2>/dev/null || true
}
trap cleanup EXIT

# 1. start the hub
WATCHTOWER_DB="$DB" WATCHTOWER_DATA_DIR="$DATA" PYTHONPATH="$HUB_DIR" \
  "$VENV/bin/uvicorn" enroll:app --host 127.0.0.1 --port "$PORT" >"$WORK/hub.log" 2>&1 &
HUB_PID=$!
for _ in $(seq 1 40); do
  curl -fsS "$HUB/inventory" >/dev/null 2>&1 && break
  sleep 0.25
done
curl -fsS "$HUB/inventory" >/dev/null 2>&1 || { echo "hub did not come up (log: $(tail -5 "$WORK/hub.log" | tr '\n' ' '))" >&2; exit 1; }
echo "Hub up on $HUB"

# 2. run the client enroll script (non-interactive) in the background
WATCHTOWER_HUB="$HUB" \
WATCHTOWER_NONINTERACTIVE=1 \
WATCHTOWER_HOSTNAME="e2e-vm-01" \
WATCHTOWER_CONF_DIR="$CONF" \
WATCHTOWER_POLL_INTERVAL=1 \
bash "$HERE/watchtower-enroll.sh" >"$WORK/client.log" 2>&1 &
CLIENT_PID=$!

# 3. wait until the VM is pending, then approve (simulate the operator/Hermes)
EID=""
for _ in $(seq 1 40); do
  EID="$(curl -fsS "$HUB/pending" | "$PY" -c 'import sys,json; d=json.load(sys.stdin)["pending"]; print(d[0]["id"] if d else "")')"
  [[ -n "$EID" ]] && break
  sleep 0.25
done
[[ -n "$EID" ]] && ok "client enrolled (pending id seen)" || bad "client did not enroll"
if [[ -n "$EID" ]]; then
  curl -fsS -X POST "$HUB/enroll/$EID/approve" >/dev/null && ok "operator approved the VM"
fi

# 4. wait for the client to finish (it pushes OS inventory then exits)
wait "$CLIENT_PID" 2>/dev/null || true
grep -q "Pushed inventory" "$WORK/client.log" && ok "client pushed inventory" || bad "client did not push inventory (log: $(tail -3 "$WORK/client.log" | tr '\n' ' '))"

# 5. verify the hub side
INV="$(curl -fsS "$HUB/inventory" | "$PY" -c 'import sys,json; print([h["hostname"] for h in json.load(sys.stdin)["inventory"]])')"
[[ "$INV" == *"e2e-vm-01"* ]] && ok "inventory contains e2e-vm-01" || bad "inventory missing host (got: $INV)"
[[ -f "$DATA/e2e-vm-01/os.latest.json" ]] && ok "digestible os report stored on hub" || bad "no os report file on hub"
[[ -f "$CONF/agent.conf" ]] && ok "agent config persisted (mode $(stat -c '%a' "$CONF/agent.conf"))" || bad "no agent config"

# 6. verify a non-approved VM cannot push
curl -fsS -X POST "$HUB/enroll" -H 'Content-Type: application/json' -d '{"hostname":"rogue-vm"}' >/dev/null
ROGUE_ST="$(curl -fsS "$HUB/enroll/$(curl -fsS "$HUB/pending" | "$PY" -c 'import sys,json; print(json.load(sys.stdin)["pending"][-1]["id"])')/status")"
curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Authorization: Bearer forged' -H 'Content-Type: application/json' -d '{"type":"os","data":{}}' "$HUB/report" | grep -q 401 && ok "forged-token push rejected (401)" || bad "forged-token push NOT rejected"

echo
echo "RESULT: $PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]] || exit 1
