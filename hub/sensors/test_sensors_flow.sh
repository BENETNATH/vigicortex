#!/usr/bin/env bash
# E2E capteurs hub : Loki (push + query).
# D22 : Kuma retiré — ce test est réduit à Loki.
# ⚠ À exécuter SUR LE HUB (conteneur loki 8794 up, venv enrollment).
set -uo pipefail

HUB_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$HUB_DIR"
PY="$HUB_DIR/enrollment/.venv/bin/python"
LOKI="http://127.0.0.1:8794"
HOST="vc-flow-$(date +%s)"
TS_NS="$(date +%s%3N)000000"  # 19 chiffres = nanosecondes (16 chiffres = µs → Loki lit 1970 → 500 no schema config)

fail() { echo "FAIL: $*" >&2; exit 1; }

# Garde : ce test utilise le conteneur loki de PRODUCTION (venv hub,
# push/query réel) → il ne doit tourner que sur le hub en root. Sinon SKIP.
if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1 || [[ "$(id -u)" != "0" ]]; then
  echo "SKIP: test_sensors_flow — conteneur loki + venv hub requis (à exécuter SUR LE HUB en root)"
  exit 0
fi

echo "== 1/2 Loki : push + query =="
line="[$(date -u +%Y-%m-%dT%H:%M:%SZ)] vigicortex flow test $HOST"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$LOKI/loki/api/v1/push" \
  -H 'Content-Type: application/json' \
  -d "{\"streams\":[{\"stream\":{\"host\":\"$HOST\",\"app\":\"vc-flow\"},\"values\":[[\"$TS_NS\",\"$line\"]] }]}")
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

echo "== 2/2 santé hub (analyseur, section hub de analysis/latest.json) =="
if [ -r /opt/vigicortex/hub/data/analysis/latest.json ]; then
  "$PY" - <<'PYEOF' || fail "section hub de l'analyse illisible"
import json
with open("/opt/vigicortex/hub/data/analysis/latest.json") as f:
    a = json.load(f)
services = (a.get("hub") or {}).get("services") or {}
assert services, "section hub vide"
print("hub services :", ", ".join(f"{k}={v}" for k, v in sorted(services.items())))
PYEOF
else
  echo "SKIP : analysis/latest.json absent (analyseur pas encore run)"
fi

echo "PASS : capteurs hub (Loki) E2E"
