#!/usr/bin/env bash
# test_enroll_flow.sh — end-to-end test of the enrollment + approval + push flow.
#
# Starts the hub, enrolls a (fake) client VM non-interactively, simulates the
# operator approving it, and verifies the client received the token and pushed
# its OS inventory to a digestible file on the hub.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HUB_DIR="$(cd "$HERE/../hub/enrollment" && pwd)"
# venv : VIGICORTEX_VENV, ou celui du repo, ou le hub de prod (/opt/vigicortex)
VENV="${VIGICORTEX_VENV:-}"
if [[ -z "$VENV" ]]; then
  for c in "$HUB_DIR/.venv" /opt/vigicortex/hub/enrollment/.venv "$HOME/vigicortex/hub/enrollment/.venv"; do
    [[ -x "$c/bin/uvicorn" ]] && { VENV="$c"; break; }
  done
fi
PY="$VENV/bin/python"
command -v curl >/dev/null || { echo "need curl" >&2; exit 1; }
[[ -x "$PY" ]] || { echo "need hub venv (python3 -m venv .venv && .venv/bin/pip install -r requirements.txt), ou VIGICORTEX_VENV=<chemin>" >&2; exit 1; }

WORK="$(mktemp -d)"
PORT="${PORT:-8797}"   # port dédié : ne pas marcher sur l'enrollment prod (8790)
HUB="https://127.0.0.1:$PORT"
DB="$WORK/hub.db"
DATA="$WORK/data"
CONF="$WORK/conf"
CA="$WORK/vc-ca.crt"
mkdir -p "$DATA" "$CONF"

# --- canal TLS RÉEL (audit HAUT-3, contrat V5) : CA du hub + certificat leaf ---
# SAN IP:127.0.0.1 (le hub d'enroll n'a pas de nom résolu). Le CA est épinglé
# (jamais de -k) : toute curl du test passe --cacert.
openssl req -x509 -newkey rsa:2048 -nodes -days 3 \
  -keyout "$WORK/vc-ca.key" -out "$CA" \
  -subj '/CN=VigiCortex Test CA' >/dev/null 2>&1 || { echo "openssl indisponible" >&2; exit 1; }
openssl req -newkey rsa:2048 -nodes -keyout "$WORK/vc-hub.key" \
  -out "$WORK/vc-hub.csr" -subj '/CN=127.0.0.1' >/dev/null 2>&1
openssl x509 -req -in "$WORK/vc-hub.csr" -CA "$CA" -CAkey "$WORK/vc-ca.key" \
  -CAcreateserial -out "$WORK/vc-hub.crt" -days 3 \
  -extfile <(printf '[v3]\nsubjectAltName = IP:127.0.0.1\n') >/dev/null 2>&1

# La cible est censée avoir le CA posé par le bootstrap ($CONF_DIR/ca.crt).
# Ici on simule le bootstrap en posant le fichier avant de lancer le client.
cp "$CA" "$CONF/ca.crt"

PASS=0; FAIL=0
ok()  { echo "  PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "  FAIL: $1"; FAIL=$((FAIL+1)); }

cleanup() {
  [[ -n "${HUB_PID:-}" ]] && kill "$HUB_PID" 2>/dev/null || true
  [[ -n "${CLIENT_PID:-}" ]] && kill "$CLIENT_PID" 2>/dev/null || true
}
trap cleanup EXIT

# 1. start the hub — TLS natif uvicorn (audit HAUT-3) + secret admin (CRITIQUE-1)
# VIGICORTEX_TARGET_IP_GATING=0 : le gate IP (V3, spec 2026-11-23) est résolu
# par le DNS local — en test, le hostname factice ne résout pas et l'IP de
# test n'est pas allowlistée (fail-closed 403). Le gate est couvert par la
# suite unitaire (test_enroll.py) ; ici on teste le flux d'enrôlement.
VIGICORTEX_DB="$DB" VIGICORTEX_DATA_DIR="$DATA" \
  VIGICORTEX_ADMIN_SECRET="test-admin-secret" PYTHONPATH="$HUB_DIR" \
  VIGICORTEX_TARGET_IP_GATING=0 \
  "$VENV/bin/uvicorn" enroll:app --host 127.0.0.1 --port "$PORT" \
  --ssl-certfile "$WORK/vc-hub.crt" --ssl-keyfile "$WORK/vc-hub.key" >"$WORK/hub.log" 2>&1 &
HUB_PID=$!
for _ in $(seq 1 40); do
  curl -fsS --cacert "$CA" "$HUB/health" >/dev/null 2>&1 && break
  sleep 0.25
done
curl -fsS --cacert "$CA" "$HUB/health" >/dev/null 2>&1 || { echo "hub did not come up (log: $(tail -5 "$WORK/hub.log" | tr '\n' ' '))" >&2; exit 1; }
echo "Hub up on $HUB (TLS réel, CA épinglée)"

CA_ARGS=(-fsS --cacert "$CA")
ADMIN=(-H "X-VigiCortex-Admin: test-admin-secret")

# 1b. TLS réellement vérifié : un appel SANS CA (ni -k) doit échouer
if curl -fsS "$HUB/health" >/dev/null 2>&1; then
  echo "hub TLS non vérifiable sans CA ?! — le test est invalide" >&2; exit 1
fi
echo "TLS: sans CA épinglée, le hub est injoignable (vérification active)"

# 2a. fail-closed (HAUT-3) : un hub https SANS CA épinglée = échec explicite
#     du client (jamais de -k, jamais de repli http)
cf_out="$(VIGICORTEX_HUB="$HUB" VIGICORTEX_NONINTERACTIVE=1 \
  VIGICORTEX_HOSTNAME="cf-vm" VIGICORTEX_CONF_DIR="$WORK/noconf" \
  bash "$HERE/vigicortex-enroll.sh" 2>&1 || true)"
if grep -q "canal https sans CA épinglée" <<<"$cf_out"; then
  ok "fail-closed : https sans CA = échec explicite (enroll)"
else
  bad "fail-closed : pas d'échec explicite https sans CA ($(tail -2 <<<"$cf_out" | tr '\n' ' '))"
fi

# 2. run the client enroll script (non-interactive) in the background
VIGICORTEX_HUB="$HUB" \
VIGICORTEX_NONINTERACTIVE=1 \
VIGICORTEX_HOSTNAME="e2e-vm-01" \
VIGICORTEX_CONF_DIR="$CONF" \
VIGICORTEX_POLL_INTERVAL=1 \
bash "$HERE/vigicortex-enroll.sh" >"$WORK/client.log" 2>&1 &
CLIENT_PID=$!

# 3. wait until the VM is pending, then approve (simulate the operator/agent)
#    — /pending + /approve sont admin-only (CRITIQUE-1) : header + loopback
EID=""
for _ in $(seq 1 40); do
  EID="$(curl "${CA_ARGS[@]}" "${ADMIN[@]}" "$HUB/pending" | "$PY" -c 'import sys,json; d=json.load(sys.stdin)["pending"]; print(d[0]["id"] if d else "")')"
  [[ -n "$EID" ]] && break
  sleep 0.25
done
[[ -n "$EID" ]] && ok "client enrolled (pending id seen)" || bad "client did not enroll"
# V0 (spec 2026-11-23) : l'ip stockée = l'IP RÉELLE de connexion (127.0.0.1,
# d'où vient le client de test) — PAS le champ req.ip déclaré (hostname -I,
# spoofable ; hostname -I exclut le loopback, les deux valeurs diffèrent).
PEND_IP="$(curl "${CA_ARGS[@]}" "${ADMIN[@]}" "$HUB/pending" | "$PY" -c 'import sys,json; d=json.load(sys.stdin)["pending"]; print(d[0]["ip"] if d else "")')"
[[ "$PEND_IP" == "127.0.0.1" ]] && ok "V0 : ip stockée = IP réelle de connexion (127.0.0.1, pas le req.ip déclaré)" \
  || bad "V0 : ip stockée = '$PEND_IP' (attendu 127.0.0.1)"
if [[ -n "$EID" ]]; then
  curl "${CA_ARGS[@]}" "${ADMIN[@]}" -X POST "$HUB/enroll/$EID/approve" >/dev/null && ok "operator approved the VM"
fi

# 3b. CRITIQUE-1 : /pending sans header admin = 403 même en loopback
[[ "$(curl -s --cacert "$CA" -o /dev/null -w '%{http_code}' "$HUB/pending")" == "403" ]] \
  && ok "admin : /pending sans header = 403" \
  || bad "admin : /pending sans header n'a pas renvoyé 403"

# 4. wait for the client to finish (it pushes OS inventory then exits)
wait "$CLIENT_PID" 2>/dev/null || true
grep -q "Pushed inventory" "$WORK/client.log" && ok "client pushed inventory" || bad "client did not push inventory (log: $(tail -3 "$WORK/client.log" | tr '\n' ' '))"

# 4b. V2 (spec 2026-11-23) : l'identité log propre (vc-<hostname> + pass
#     aléatoire) est livrée via /poll et persistée dans agent.conf (600).
grep -q 'LOKI_USER="vc-e2e-vm-01"' "$CONF/agent.conf" \
  && ok "V2 : identité log dans agent.conf (LOKI_USER=vc-e2e-vm-01)" \
  || bad "V2 : LOKI_USER errant dans agent.conf ($(grep '^LOKI_USER=' "$CONF/agent.conf" 2>/dev/null || echo 'absent'))"
LOKI_P="$(sed -n 's/^LOKI_PASS=//p' "$CONF/agent.conf" | head -n1 | tr -d '"')"
[[ -n "$LOKI_P" ]] && ok "V2 : LOKI_PASS non vide dans agent.conf" || bad "V2 : LOKI_PASS vide dans agent.conf"

# 5. verify the hub side
INV="$(curl "${CA_ARGS[@]}" "${ADMIN[@]}" "$HUB/inventory" | "$PY" -c 'import sys,json; print([h["hostname"] for h in json.load(sys.stdin)["inventory"]])')"
[[ "$INV" == *"e2e-vm-01"* ]] && ok "inventory contains e2e-vm-01" || bad "inventory missing host (got: $INV)"
[[ -f "$DATA/e2e-vm-01/os.latest.json" ]] && ok "digestible os report stored on hub" || bad "no os report file on hub"
[[ -f "$CONF/agent.conf" ]] && ok "agent config persisted (mode $(stat -c '%a' "$CONF/agent.conf"))" || bad "no agent config"

# 6. verify a non-approved VM cannot push
curl "${CA_ARGS[@]}" -X POST "$HUB/enroll" -H 'Content-Type: application/json' -d '{"hostname":"rogue-vm"}' >/dev/null
ROGUE_ST="$(curl "${CA_ARGS[@]}" "${ADMIN[@]}" "$HUB/enroll/$(curl "${CA_ARGS[@]}" "${ADMIN[@]}" "$HUB/pending" | "$PY" -c 'import sys,json; print(json.load(sys.stdin)["pending"][-1]["id"])')/status")"
curl -s --cacert "$CA" -o /dev/null -w '%{http_code}' -X POST -H 'Authorization: Bearer forged' -H 'Content-Type: application/json' -d '{"type":"os","data":{}}' "$HUB/report" | grep -q 401 && ok "forged-token push rejected (401)" || bad "forged-token push NOT rejected"

echo
echo "RESULT: $PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]] || exit 1
