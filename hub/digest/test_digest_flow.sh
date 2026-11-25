#!/usr/bin/env bash
# Integration proof: enroll -> push real data (os/vuls/state) -> digest (2 runs).
set -euo pipefail
PY=python3
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
HUBDIR="$REPO/hub/enrollment"
DIG="$REPO/hub/digest/digest.py"
# venv : VIGICORTEX_VENV, repo, ou hub de prod (/opt/vigicortex)
VENV="${VIGICORTEX_VENV:-}"
if [[ -z "$VENV" ]]; then
  for c in "$HUBDIR/.venv" /opt/vigicortex/hub/enrollment/.venv "$HOME/vigicortex/hub/enrollment/.venv"; do
    [[ -x "$c/bin/uvicorn" ]] && { VENV="$c"; break; }
  done
fi
[[ -n "$VENV" ]] || { echo "venv hub introuvable — VIGICORTEX_VENV=<chemin>" >&2; exit 1; }
HUBPY="$VENV/bin/python"
WORK="$(mktemp -d "${TMPDIR:-/tmp}"/vc-digest.XXXX)"
DB="$WORK/db.sqlite"; DATA="$WORK/data"; mkdir -p "$DATA"
# Gates de l'app (spec 2026-11-23) que le flow doit servir :
#   - admin (approve) : header X-VigiCortex-Admin = VIGICORTEX_ADMIN_SECRET
#     + origine loopback (le flow est l'opérateur sur le hub — OK ici).
#   - D-S4 (/report) : IP source = IP courante de la cible. « target-01 » ne
#     résout pas en DNS (CI ni hub) → repli last-known-good : on pré-popule
#     l'état avec target-01 → 127.0.0.1 (le push part du loopback).
ADMIN_SECRET="flow-admin-$(date +%s)"
printf '{"target-01": "127.0.0.1"}\n' > "$WORK/lkg.json"
PORT=8795; HUB="http://127.0.0.1:$PORT"   # port dédié : pas sur 8791 (Vuls prod)
cd "$HUBDIR"
VIGICORTEX_DB="$DB" VIGICORTEX_DATA_DIR="$DATA" \
  VIGICORTEX_ADMIN_SECRET="$ADMIN_SECRET" VIGICORTEX_GATEWAY_STATE="$WORK/lkg.json" \
  PYTHONPATH="$HUBDIR" \
  "$VENV/bin/uvicorn" enroll:app --host 127.0.0.1 --port "$PORT" >/dev/null 2>&1 &
HUB_PID=$!
cleanup(){ kill "$HUB_PID" 2>/dev/null || true; rm -rf "$WORK"; }
trap cleanup EXIT
for _ in $(seq 1 40); do curl -fsS "$HUB/health" >/dev/null 2>&1 && break; sleep 0.25; done

EID=$(curl -fsS -X POST "$HUB/enroll" -H 'Content-Type: application/json' -d '{"hostname":"target-01","ip":"10.0.0.5","os_info":{"name":"Debian 12","kernel":"6.1","arch":"amd64","cpus":4},"services":["nginx","docker"],"containers":["nextcloud","seatable"],"logs":["journal","/var/log/nginx"],"propose":{"os":true,"vuls":true,"state":true}}' | $PY -c 'import sys,json;print(json.load(sys.stdin)["id"])')
TOK=$(curl -fsS -X POST "$HUB/enroll/$EID/approve" -H "X-VigiCortex-Admin: $ADMIN_SECRET" | $PY -c 'import sys,json;print(json.load(sys.stdin)["token"])')
H="Authorization: Bearer $TOK"
push(){ curl -fsS -X POST "$HUB/report" -H "$H" -H 'Content-Type: application/json' -d "$1" >/dev/null; }

push '{"type":"os","data":{"os":{"name":"Debian 12","kernel":"6.1","arch":"amd64","cpus":4},"services":["nginx","docker"],"containers":["nextcloud","seatable"],"logs":["journal","/var/log/nginx"]}}'
push '{"type":"vuls","data":{"host":"target-01","vulns":[{"id":"CVE-2025-1234","cvss":7.2,"package":"openssl","installed":"3.0.2","fixed":"3.0.9","fixedState":"fixed"}]}}'
push '{"type":"state","data":{"host":"target-01","services":[{"name":"nginx","status":"up","latency_ms":8},{"name":"docker","status":"up"}]}}'

echo "===== DIGEST RUN 1 (baseline) ====="
"$HUBPY" "$DIG" run --data-dir "$DATA" | $PY -c 'import sys,json; d=json.load(sys.stdin); print("first_run:",d["first_run"]); print(d["summary"])'

# change: add a critical CVE + nginx goes down
push '{"type":"vuls","data":{"host":"target-01","vulns":[{"id":"CVE-2025-1234","cvss":7.2,"package":"openssl","installed":"3.0.2","fixed":"3.0.9","fixedState":"fixed"},{"id":"CVE-2026-9999","cvss":9.8,"package":"apache2","installed":"2.4.69","fixed":"2.4.71","fixedState":"fixed"}]}}'
push '{"type":"state","data":{"host":"target-01","services":[{"name":"nginx","status":"down"},{"name":"docker","status":"up"}]}}'

echo "===== DIGEST RUN 2 (after change) ====="
"$HUBPY" "$DIG" run --data-dir "$DATA" | $PY -c 'import sys,json; d=json.load(sys.stdin); print("first_run:",d["first_run"]); print(d["summary"])'
