#!/usr/bin/env bash
# test_client_sync_flow.sh — end-to-end test of the client self-update flow.
#
# Starts the REAL hub (uvicorn enroll:app) with a test client tree, then runs
# the REAL watchtower-sync.sh against it with env overrides and verifies:
#   1. premier run : tous les fichiers installés, état écrit
#   2. second run  : "à jour" (aucun téléchargement)
#   3. évolution du hub (modif + ajout + suppression) : appliqué, lastgood =
#      l'arbre précédent
#   4. token invalide : avertissement, exit 0 (non fatal), état intact
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HUB_DIR="$(cd "$HERE/../hub/enrollment" && pwd)"
# venv : WATCHTOWER_VENV, ou celui du repo, ou le hub de prod (/opt/watchtower)
VENV="${WATCHTOWER_VENV:-}"
if [[ -z "$VENV" ]]; then
  for c in "$HUB_DIR/.venv" /opt/watchtower/hub/enrollment/.venv "$HOME/igbmc-vm/hub/enrollment/.venv" "$HOME/.venv-wt"; do
    [[ -x "$c/bin/uvicorn" ]] && { VENV="$c"; break; }
  done
fi
PY="$VENV/bin/python"
command -v curl >/dev/null || { echo "need curl" >&2; exit 1; }
[[ -x "$PY" ]] || { echo "need hub venv avec uvicorn, ou WATCHTOWER_VENV=<chemin>" >&2; exit 1; }

WORK="$(mktemp -d)"
PORT="${PORT:-8798}"   # port dédié : ne pas marcher sur l'enrollment prod (8790)
HUB="http://127.0.0.1:$PORT"
DB="$WORK/hub.db"
DATA="$WORK/data"
HUBCLIENT="$WORK/hubclient"   # l'arbre client servi par le hub
CONF="$WORK/conf"             # agent.conf + état de sync (côté cible)
CLIENT="$WORK/client"         # l'arbre client côté cible
mkdir -p "$DATA" "$CONF" "$CLIENT" "$HUBCLIENT/lib"

PASS=0; FAIL=0
ok()  { echo "  PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "  FAIL: $1"; FAIL=$((FAIL+1)); }

cleanup() {
  [[ -n "${HUB_PID:-}" ]] && kill "$HUB_PID" 2>/dev/null || true
}
trap cleanup EXIT

# --- arbre client v1 côté hub ------------------------------------------------
printf '#!/bin/sh\necho v1\n' > "$HUBCLIENT/a.sh"; chmod 755 "$HUBCLIENT/a.sh"
printf 'b\n' > "$HUBCLIENT/lib/b.txt"; chmod 644 "$HUBCLIENT/lib/b.txt"

# --- hub réel ------------------------------------------------------------------
WATCHTOWER_DB="$DB" WATCHTOWER_DATA_DIR="$DATA" WATCHTOWER_CLIENT_DIR="$HUBCLIENT" \
  PYTHONPATH="$HUB_DIR" \
  "$VENV/bin/uvicorn" enroll:app --host 127.0.0.1 --port "$PORT" >"$WORK/hub.log" 2>&1 &
HUB_PID=$!
for _ in $(seq 1 40); do
  curl -fsS "$HUB/inventory" >/dev/null 2>&1 && break
  sleep 0.25
done
curl -fsS "$HUB/inventory" >/dev/null 2>&1 || { echo "hub did not come up (log: $(tail -5 "$WORK/hub.log" | tr '\n' ' '))" >&2; exit 1; }
echo "Hub up on $HUB (client tree: $HUBCLIENT)"

# --- cible : enrôlement + token (via l'API, comme le ferait enroll.sh) ----------
EID="$(curl -fsS -X POST -H 'Content-Type: application/json' -d '{"hostname":"sync-e2e-01"}' "$HUB/enroll" | "$PY" -c 'import sys,json; print(json.load(sys.stdin)["id"])')"
TOKEN="$(curl -fsS -X POST "$HUB/enroll/$EID/approve" | "$PY" -c 'import sys,json; print(json.load(sys.stdin)["token"])')"
[[ -n "$TOKEN" ]] || { echo "approval failed" >&2; exit 1; }
printf 'HUB=%s\nTOKEN=%s\n' "$HUB" "$TOKEN" > "$CONF/agent.conf"

run_sync() {
  WATCHTOWER_CONF_DIR="$CONF" WATCHTOWER_CLIENT_DIR="$CLIENT" \
    bash "$HERE/watchtower-sync.sh" >"$WORK/sync.out" 2>&1
}

# --- 1. premier run : tout est téléchargé et installé --------------------------
if run_sync; then ok "premier run : exit 0"; else bad "premier run : exit non-zero ($(tail -2 "$WORK/sync.out" | tr '\n' ' '))"; fi
grep -q "client mis à jour" "$WORK/sync.out" && ok "premier run : « client mis à jour »" || bad "premier run : pas de log d'application ($(tail -2 "$WORK/sync.out" | tr '\n' ' '))"
[[ -f "$CLIENT/a.sh" && -f "$CLIENT/lib/b.txt" ]] && ok "fichiers installés (a.sh, lib/b.txt)" || bad "fichiers manquants côté cible"
diff -q "$HUBCLIENT/a.sh" "$CLIENT/a.sh" >/dev/null 2>&1 && diff -q "$HUBCLIENT/lib/b.txt" "$CLIENT/lib/b.txt" >/dev/null 2>&1 \
  && ok "contenus identiques au hub" || bad "contenu diffère du hub"
[[ "$(stat -c '%a' "$CLIENT/a.sh")" == "755" && "$(stat -c '%a' "$CLIENT/lib/b.txt")" == "644" ]] \
  && ok "modes du hub respectés (755/644)" || bad "modes erronés ($(stat -c '%a' "$CLIENT/a.sh")/$(stat -c '%a' "$CLIENT/lib/b.txt"))"
[[ -f "$CONF/client-sync.state" && -n "$(head -n1 "$CONF/client-sync.state")" ]] \
  && ok "état de sync écrit (rev présent)" || bad "état de sync absent"

# --- 2. second run : rien à faire -----------------------------------------------
run_sync
grep -q "client à jour" "$WORK/sync.out" && ok "second run : « client à jour » (aucun téléchargement)" || bad "second run : pas de « client à jour » ($(tail -2 "$WORK/sync.out" | tr '\n' ' '))"

# --- 3. évolution du hub : modif + ajout + suppression -------------------------
REV1="$(head -n1 "$CONF/client-sync.state")"
printf '#!/bin/sh\necho v2\n' > "$HUBCLIENT/a.sh"
printf '#!/bin/sh\necho new\n' > "$HUBCLIENT/new.sh"; chmod 755 "$HUBCLIENT/new.sh"
rm -f "$HUBCLIENT/lib/b.txt"

if run_sync; then ok "run post-changement : exit 0"; else bad "run post-changement : exit non-zero ($(tail -2 "$WORK/sync.out" | tr '\n' ' '))"; fi
[[ "$(cat "$CLIENT/a.sh")" == *v2* ]] && ok "a.sh mis à jour (v2)" || bad "a.sh pas mis à jour"
[[ -f "$CLIENT/new.sh" ]] && ok "new.sh installé" || bad "new.sh manquant"
[[ ! -e "$CLIENT/lib/b.txt" ]] && ok "lib/b.txt supprimé (sorti de l'arbre)" || bad "lib/b.txt toujours présent"
REV2="$(head -n1 "$CONF/client-sync.state")"
[[ -n "$REV1" && "$REV1" != "$REV2" ]] && ok "rev d'état avancée" || bad "rev d'état pas avancée ($REV1 -> $REV2)"
grep -q '^echo v1$' "$CONF/client-lastgood/a.sh" 2>/dev/null && ok "lastgood = arbre précédent (a.sh v1 conservé)" || bad "lastgood ne contient pas l'arbre précédent"

# --- 4. token invalide : non fatal ------------------------------------------------
printf 'HUB=%s\nTOKEN=%s\n' "$HUB" "token-invalide" > "$CONF/agent.conf"
if run_sync; then ok "token invalide : exit 0 (non fatal)"; else bad "token invalide : exit non-zero — la sync ne doit jamais casser le timer"; fi
grep -qE "injoignable|indisponible" "$WORK/sync.out" && ok "token invalide : avertissement lisible" || bad "token invalide : pas d'avertissement ($(tail -2 "$WORK/sync.out" | tr '\n' ' '))"
[[ "$(head -n1 "$CONF/client-sync.state")" == "$REV2" ]] && ok "token invalide : état de sync intact" || bad "token invalide : état de sync modifié"
# restaurer le bon token : la cible est de nouveau à jour ?
printf 'HUB=%s\nTOKEN=%s\n' "$HUB" "$TOKEN" > "$CONF/agent.conf"
run_sync
grep -q "client à jour" "$WORK/sync.out" && ok "retour au bon token : « client à jour »" || bad "retour au bon token : pas de « client à jour »"

echo
echo "RESULT: $PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]] || exit 1
