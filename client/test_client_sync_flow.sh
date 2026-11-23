#!/usr/bin/env bash
# test_client_sync_flow.sh — end-to-end test of the client self-update flow.
#
# Starts the REAL hub (uvicorn enroll:app) with a test client tree, then runs
# the REAL vigicortex-sync.sh against it with env overrides and verifies:
#   1. premier run : tous les fichiers installés, état écrit
#   2. second run  : "à jour" (aucun téléchargement)
#   3. évolution du hub (modif + ajout + suppression) : appliqué, lastgood =
#      l'arbre précédent
#   4. token invalide : avertissement, exit 0 (non fatal), état intact
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HUB_DIR="$(cd "$HERE/../hub/enrollment" && pwd)"
# venv : VIGICORTEX_VENV, ou celui du repo, ou le hub de prod (/opt/vigicortex)
VENV="${VIGICORTEX_VENV:-}"
if [[ -z "$VENV" ]]; then
  for c in "$HUB_DIR/.venv" /opt/vigicortex/hub/enrollment/.venv "$HOME/.venv-wt"; do
    [[ -x "$c/bin/uvicorn" ]] && { VENV="$c"; break; }
  done
fi
PY="$VENV/bin/python"
command -v curl >/dev/null || { echo "need curl" >&2; exit 1; }
[[ -x "$PY" ]] || { echo "need hub venv avec uvicorn, ou VIGICORTEX_VENV=<chemin>" >&2; exit 1; }

WORK="$(mktemp -d)"
PORT="${PORT:-8798}"   # port dédié : ne pas marcher sur l'enrollment prod (8790)
HUB="https://127.0.0.1:$PORT"
DB="$WORK/hub.db"
DATA="$WORK/data"
HUBCLIENT="$WORK/hubclient"   # l'arbre client servi par le hub
CONF="$WORK/conf"             # agent.conf + état de sync (côté cible)
CLIENT="$WORK/client"         # l'arbre client côté cible
CA="$WORK/vc-ca.crt"
mkdir -p "$DATA" "$CONF" "$CLIENT" "$HUBCLIENT/lib"

# --- canal TLS RÉEL (audit HAUT-3, contrat V5) : CA labo + certificat leaf ---
openssl req -x509 -newkey rsa:2048 -nodes -days 3 \
  -keyout "$WORK/vc-ca.key" -out "$CA" \
  -subj '/CN=VigiCortex Test CA' >/dev/null 2>&1 || { echo "openssl indisponible" >&2; exit 1; }
openssl req -newkey rsa:2048 -nodes -keyout "$WORK/vc-hub.key" \
  -out "$WORK/vc-hub.csr" -subj '/CN=127.0.0.1' >/dev/null 2>&1
openssl x509 -req -in "$WORK/vc-hub.csr" -CA "$CA" -CAkey "$WORK/vc-ca.key" \
  -CAcreateserial -out "$WORK/vc-hub.crt" -days 3 \
  -extfile <(printf '[v3]\nsubjectAltName = IP:127.0.0.1\n') >/dev/null 2>&1

# La cible a le CA posé par le bootstrap ($CONF_DIR/ca.crt).
cp "$CA" "$CONF/ca.crt"

# --- clé de signature du manifeste (S1/S2 — spec 2026-11-23 client-manifest-signing)
# Paire Ed25519 ÉPHÉMÈRE du tmp du test (jamais de secret réel) : le hub (uvicorn)
# signe avec la privée ; la cible a la publique épinglée (bootstrap :
# $CONF_DIR/client-manifest.pub, 600).
env -u PYTHONPATH openssl genpkey -algorithm ed25519 -out "$WORK/manifest.key" >/dev/null 2>&1 \
  || { echo "openssl Ed25519 indisponible" >&2; exit 1; }
chmod 600 "$WORK/manifest.key"
env -u PYTHONPATH openssl pkey -in "$WORK/manifest.key" -pubout -out "$WORK/manifest.pub" >/dev/null 2>&1
cp "$WORK/manifest.pub" "$CONF/client-manifest.pub"; chmod 600 "$CONF/client-manifest.pub"

# sign_json <manifeste-JSON-sans-signature> : ajoute le champ « signature »
# (Ed25519 sur le body EXACT — sérialisation déterministe rev+files, même
# contrat que le hub) en place, avec la clé éphémère du test.
sign_json() {
  local f="$1"
  "$PY" -c 'import json,sys
d = json.load(open(sys.argv[1])); d.pop("signature", None)
sys.stdout.write(json.dumps(d, sort_keys=True, separators=(",", ":")))' "$f" > "$WORK/body.sig"
  env -u PYTHONPATH openssl pkeyutl -sign -rawin -inkey "$WORK/manifest.key" \
    -in "$WORK/body.sig" -out "$WORK/sig.bin" >/dev/null 2>&1 \
    || { echo "signature openssl impossible" >&2; exit 1; }
  local s; s="$(base64 -w0 "$WORK/sig.bin")"
  "$PY" -c 'import json,sys
d = json.load(open(sys.argv[1])); d["signature"] = sys.argv[2]
json.dump(d, open(sys.argv[1], "w"))' "$f" "$s"
}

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
# TLS natif uvicorn (audit HAUT-3) + secret admin (CRITIQUE-1)
# VIGICORTEX_TARGET_IP_GATING=0 : le gate IP (V3, spec 2026-11-23) résout le
# hostname via le DNS labo — le hostname factice du test ne résout pas
# (fail-closed 403). Le gate est couvert par la suite unitaire ; ici c'est
# le flux de sync qui est testé.
VIGICORTEX_DB="$DB" VIGICORTEX_DATA_DIR="$DATA" VIGICORTEX_CLIENT_DIR="$HUBCLIENT" \
  VIGICORTEX_ADMIN_SECRET="test-admin-secret" \
  VIGICORTEX_TARGET_IP_GATING=0 \
  VIGICORTEX_CLIENT_MANIFEST_KEY="$WORK/manifest.key" \
  PYTHONPATH="$HUB_DIR" \
  "$VENV/bin/uvicorn" enroll:app --host 127.0.0.1 --port "$PORT" \
  --ssl-certfile "$WORK/vc-hub.crt" --ssl-keyfile "$WORK/vc-hub.key" >"$WORK/hub.log" 2>&1 &
HUB_PID=$!
for _ in $(seq 1 40); do
  curl -fsS --cacert "$CA" "$HUB/health" >/dev/null 2>&1 && break
  sleep 0.25
done
curl -fsS --cacert "$CA" "$HUB/health" >/dev/null 2>&1 || { echo "hub did not come up (log: $(tail -5 "$WORK/hub.log" | tr '\n' ' '))" >&2; exit 1; }
echo "Hub up on $HUB (TLS réel, CA épinglée ; client tree: $HUBCLIENT)"

# --- cible : enrôlement + token (via l'API, comme le ferait enroll.sh) ----------
EID="$(curl -fsS --cacert "$CA" -X POST -H 'Content-Type: application/json' -d '{"hostname":"sync-e2e-01"}' "$HUB/enroll" | "$PY" -c 'import sys,json; print(json.load(sys.stdin)["id"])')"
TOKEN="$(curl -fsS --cacert "$CA" -H "X-VigiCortex-Admin: test-admin-secret" -X POST "$HUB/enroll/$EID/approve" | "$PY" -c 'import sys,json; print(json.load(sys.stdin)["token"])')"
[[ -n "$TOKEN" ]] || { echo "approval failed" >&2; exit 1; }
printf 'HUB=%s\nTOKEN=%s\n' "$HUB" "$TOKEN" > "$CONF/agent.conf"

run_sync() {
  VIGICORTEX_CONF_DIR="$CONF" VIGICORTEX_CLIENT_DIR="$CLIENT" \
    bash "$HERE/vigicortex-sync.sh" >"$WORK/sync.out" 2>&1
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

# --- 5. fail-closed HAUT-3 : canal https SANS CA épinglée -------------------------
# sync ignorée (avertissement + exit 0, jamais de -k) ; le push (collect) est
# un service séparé et n'est pas bloqué par ce souci.
rm -f "$CONF/ca.crt"
if run_sync; then ok "https sans CA : sync ignorée (exit 0)"; else bad "https sans CA : exit non-zero — la sync ne doit jamais casser le timer"; fi
grep -q "canal https sans CA épinglée" "$WORK/sync.out" \
  && ok "https sans CA : avertissement explicite (fail-closed)" \
  || bad "https sans CA : pas d'avertissement explicite ($(tail -2 "$WORK/sync.out" | tr '\n' ' '))"
[[ "$(head -n1 "$CONF/client-sync.state")" == "$REV2" ]] \
  && ok "https sans CA : état de sync intact" \
  || bad "https sans CA : état de sync modifié"
# le CA revient → sync de nouveau opérationnelle
cp "$CA" "$CONF/ca.crt"
run_sync
grep -q "client à jour" "$WORK/sync.out" && ok "CA reposée : « client à jour »" || bad "CA reposée : pas de « client à jour »"

# --- finding #7 : validation du manifeste (rel + mode) côté client ------------
# Le manifeste est PUSHÉ par le hub mais le client écrit en ROOT : un manifeste
# MALVEILLANT (rel traversant / mode suid) doit être REJETÉ (exit non nul,
# rien écrit en dehors de CLIENT_DIR). Testé SANS hub, via un mock curl qui
# sert le manifeste factice — c'est la validation CÔTIÉ CLIENT qu'on couvre.
F7BIN="$WORK/f7/bin"; F7SERVED="$WORK/f7/served"; mkdir -p "$F7BIN" "$F7SERVED"
cat > "$F7BIN/curl" <<'MOCK'
#!/usr/bin/env bash
out=""; url=""; prev=""
for a in "$@"; do
  [[ "$prev" == "-o" ]] && out="$a"
  case "$a" in http*|https*) url="$a";; esac
  prev="$a"
done
case "$url" in
  *"/client/manifest") cp "$MANI" "$out" ;;
  *"/client/file")
    rel=""; prev=""
    for a in "$@"; do [[ "$prev" == "--data-urlencode" ]] && rel="${a#path=}"; prev="$a"; done
    if [[ -f "$SERVED/$rel" ]]; then cp "$SERVED/$rel" "$out"; else : > "$out"; fi
    ;;
esac
exit 0
MOCK
chmod +x "$F7BIN/curl"
OLDPATH="$PATH"; export PATH="$F7BIN:$OLDPATH"

# 7a. manifeste malveillant : rel="../../evil" + mode="4755" -> rejeté
sb="$WORK/f7a"; rm -rf "$sb"; mkdir -p "$sb/conf" "$sb/client"
printf 'HUB=http://127.0.0.1:1\nTOKEN=fake\n' > "$sb/conf/agent.conf"
cp "$WORK/manifest.pub" "$sb/conf/client-manifest.pub"
printf '{"rev":"evil1","files":{"../../evil":{"sha256":"aaa","size":3,"mode":"4755"}}}' > "$sb/manifest.json"
sign_json "$sb/manifest.json"   # signature VALIDE : le rejet doit venir de la validation rel/mode
set +e
MANI="$sb/manifest.json" SERVED="$F7SERVED" VIGICORTEX_CONF_DIR="$sb/conf" VIGICORTEX_CLIENT_DIR="$sb/client" \
  bash "$HERE/vigicortex-sync.sh" > "$sb/sync.out" 2>&1
rc7a=$?
set -e
[[ "$rc7a" -ne 0 ]] && ok "finding#7 : manifeste malveillant (rel ../../evil) REJETÉ (exit $rc7a)" \
  || bad "finding#7 : manifeste malveillant PAS rejeté (rc=0)"
grep -q "rel rejeté" "$sb/sync.out" && ok "finding#7 : avertissement « rel rejeté » lisible" \
  || bad "finding#7 : pas d'avertissement rel rejeté"
[[ -e "$WORK/evil" ]] && bad "finding#7 : fichier écrit HORS de CLIENT_DIR ($WORK/evil)" \
  || ok "finding#7 : rien écrit en dehors de CLIENT_DIR"
[[ -z "$(ls -A "$sb/client" 2>/dev/null)" ]] && ok "finding#7 : CLIENT_DIR vide (rien appliqué)" \
  || bad "finding#7 : CLIENT_DIR non vide malgré le rejet"

# 7b. manifeste malveillant : mode avec lettres (suid) -> rejeté
sb="$WORK/f7b"; rm -rf "$sb"; mkdir -p "$sb/conf" "$sb/client"
printf 'HUB=http://127.0.0.1:1\nTOKEN=fake\n' > "$sb/conf/agent.conf"
cp "$WORK/manifest.pub" "$sb/conf/client-manifest.pub"
printf '{"rev":"evil2","files":{"ok.sh":{"sha256":"bbb","size":3,"mode":"suid"}}}' > "$sb/manifest.json"
sign_json "$sb/manifest.json"   # signature VALIDE : le rejet doit venir de la validation mode
set +e
MANI="$sb/manifest.json" SERVED="$F7SERVED" VIGICORTEX_CONF_DIR="$sb/conf" VIGICORTEX_CLIENT_DIR="$sb/client" \
  bash "$HERE/vigicortex-sync.sh" > "$sb/sync.out" 2>&1
rc7b=$?
set -e
[[ "$rc7b" -ne 0 ]] && ok "finding#7 : mode avec lettres (« suid ») REJETÉ (exit $rc7b)" \
  || bad "finding#7 : mode « suid » PAS rejeté (rc=0)"
grep -q "mode rejeté" "$sb/sync.out" && ok "finding#7 : avertissement « mode rejeté » lisible" \
  || bad "finding#7 : pas d'avertissement mode rejeté"

# 7c. manifeste VALIDE : écrit (regression — la validation ne casse pas le flux)
sb="$WORK/f7c"; rm -rf "$sb"; mkdir -p "$sb/conf" "$sb/client" "$sb/served/lib"
printf 'HUB=http://127.0.0.1:1\nTOKEN=fake\n' > "$sb/conf/agent.conf"
printf '#!/bin/sh\necho ok7\n' > "$sb/served/ok.sh"; chmod 755 "$sb/served/ok.sh"
printf 'b\n' > "$sb/served/lib/b.txt"; chmod 644 "$sb/served/lib/b.txt"
sha_ok="$(sha256sum "$sb/served/ok.sh" | awk '{print $1}')"
sha_b="$(sha256sum "$sb/served/lib/b.txt" | awk '{print $1}')"
printf '{"rev":"good","files":{"ok.sh":{"sha256":"%s","size":16,"mode":"755"},"lib/b.txt":{"sha256":"%s","size":2,"mode":"644"}}}' \
  "$sha_ok" "$sha_b" > "$sb/manifest.json"
cp "$WORK/manifest.pub" "$sb/conf/client-manifest.pub"
sign_json "$sb/manifest.json"   # signature valide : le manifeste est accepté de bout en bout
set +e
MANI="$sb/manifest.json" SERVED="$sb/served" VIGICORTEX_CONF_DIR="$sb/conf" VIGICORTEX_CLIENT_DIR="$sb/client" \
  bash "$HERE/vigicortex-sync.sh" > "$sb/sync.out" 2>&1
rc7c=$?
set -e
[[ "$rc7c" -eq 0 ]] && ok "finding#7 : manifeste valide accepté (exit 0)" \
  || bad "finding#7 : manifeste valide PAS accepté (rc=$rc7c: $(tail -1 "$sb/sync.out"))"
[[ -f "$sb/client/ok.sh" && -f "$sb/client/lib/b.txt" ]] \
  && ok "finding#7 : manifeste valide écrit (ok.sh, lib/b.txt)" \
  || bad "finding#7 : manifeste valide non écrit"
[[ "$(stat -c '%a' "$sb/client/ok.sh" 2>/dev/null)" == "755" && "$(stat -c '%a' "$sb/client/lib/b.txt" 2>/dev/null)" == "644" ]] \
  && ok "finding#7 : modes valides respectés (755/644)" \
  || bad "finding#7 : modes erronés"

unset PATH; export PATH="$OLDPATH"

# --- S1/S2 : manifeste signé (spec 2026-11-23 client-manifest-signing) -------
# Le hub signe le body EXACT du manifeste (Ed25519, base64) ; la cible vérifie
# CONTRE LA PUBLIQUE ÉPINGLÉE ($CONF_DIR/client-manifest.pub, posée par le
# bootstrap) AVANT tout téléchargement. FAIL-CLOSED (contrat de non-fatalité) :
# publique absente, signature absente ou erronée -> avertissement + exit 0,
# état de sync INCHANGÉ, rien n'est appliqué ; le push collect est un service
# séparé et n'est pas bloqué. Les scénarios de mock (falsification, hub sans
# clé, cible sans clé) réutilisent le mock curl de la section finding#7.
export PATH="$F7BIN:$PATH"

sb="$WORK/sigS"; rm -rf "$sb"; mkdir -p "$sb/conf" "$sb/client" "$sb/served"
printf 'HUB=http://127.0.0.1:1\nTOKEN=fake\n' > "$sb/conf/agent.conf"
cp "$WORK/manifest.pub" "$sb/conf/client-manifest.pub"

run_sb() {  # run_sb <sortie> : run sync dans le bac à sable sigS (RC_SB = exit)
  set +e
  MANI="$sb/manifest.json" SERVED="$sb/served" VIGICORTEX_CONF_DIR="$sb/conf" \
    VIGICORTEX_CLIENT_DIR="$sb/client" bash "$HERE/vigicortex-sync.sh" > "$1" 2>&1
  RC_SB=$?
  set -e
}

# S-A. signature valide -> sync OK (manifeste signé, publique épinglée)
printf '#!/bin/sh\necho okS\n' > "$sb/served/okS.sh"; chmod 755 "$sb/served/okS.sh"
sha_s="$(sha256sum "$sb/served/okS.sh" | awk '{print $1}')"
printf '{"rev":"sigS1","files":{"okS.sh":{"sha256":"%s","size":15,"mode":"755"}}}' "$sha_s" > "$sb/manifest.json"
sign_json "$sb/manifest.json"
SIG_SA="$("$PY" -c 'import json,sys; print(json.load(open(sys.argv[1]))["signature"])' "$sb/manifest.json")"
run_sb "$sb/sync.out"
grep -q "client mis à jour" "$sb/sync.out" \
  && ok "S1/S2 : signature valide → sync OK (fichier appliqué)" \
  || bad "S1/S2 : signature valide refusée ($(tail -1 "$sb/sync.out"))"
[[ -f "$sb/client/okS.sh" ]] && ok "S1/S2 : téléchargement effectué APRÈS vérification de la signature" \
  || bad "S1/S2 : fichier non appliqué"
grep -q "signature du manifeste validée" "$sb/sync.out" \
  && ok "S1/S2 : log de validation lisible" || bad "S1/S2 : pas de log de validation ($(tail -2 "$sb/sync.out" | tr '\n' ' '))"

# S-B. manifeste FALSIFIÉ : le fichier servi est chaussé, les sha256 du
# manifeste sont RECALCULÉS COHÉRENTS (le sha256 par fichier « valide »),
# mais la signature est celle de l'original -> la signature doit refuser.
STATE_S="$(head -n1 "$sb/conf/client-sync.state")"
printf '#!/bin/sh\necho evil\n' > "$sb/served/okS.sh"
sha_evil="$(sha256sum "$sb/served/okS.sh" | awk '{print $1}')"
printf '{"rev":"sigS2","files":{"okS.sh":{"sha256":"%s","size":15,"mode":"755"}},"signature":"%s"}' \
  "$sha_evil" "$SIG_SA" > "$sb/manifest.json"
run_sb "$sb/sync.out"
[[ "$RC_SB" -eq 0 ]] && ok "S2 : manifeste falsifié → non fatal (exit 0, timer non cassé)" \
  || bad "S2 : manifeste falsifié → exit non-zero ($RC_SB) — la sync ne doit jamais casser le timer"
grep -q "signature du manifeste absente ou invalide" "$sb/sync.out" \
  && ok "S2 : avertissement signature lisible" \
  || bad "S2 : pas d'avertissement signature ($(tail -2 "$sb/sync.out" | tr '\n' ' '))"
[[ "$(head -n1 "$sb/conf/client-sync.state")" == "$STATE_S" ]] \
  && ok "S2 : état de sync intact (inchangé)" \
  || bad "S2 : état de sync modifié malgré le refus"
grep -q '^echo okS$' "$sb/client/okS.sh" 2>/dev/null \
  && ok "S2 : fichier chaussé NON appliqué (contenu original conservé)" \
  || bad "S2 : contenu falsifié appliqué côté cible"

# S-C. hub SANS clé : manifeste servi sans signature -> refus (fail-closed)
printf '{"rev":"sigS3","files":{"okS.sh":{"sha256":"%s","size":15,"mode":"755"}}}' \
  "$(sha256sum "$sb/served/okS.sh" | awk '{print $1}')" > "$sb/manifest.json"
run_sb "$sb/sync.out"
grep -q "signature du manifeste absente ou invalide" "$sb/sync.out" \
  && ok "S2 : hub sans clé (signature absente) → avertissement + refus" \
  || bad "S2 : hub sans clé pas refusé ($(tail -2 "$sb/sync.out" | tr '\n' ' '))"
[[ "$(head -n1 "$sb/conf/client-sync.state")" == "$STATE_S" ]] \
  && ok "S2 : signature absente → état de sync intact" \
  || bad "S2 : signature absente → état de sync modifié"

# S-D. cible SANS clé publique : manifeste signé mais non vérifiable -> refus
printf '{"rev":"sigS4","files":{"okS.sh":{"sha256":"%s","size":15,"mode":"755"}}}' \
  "$(sha256sum "$sb/served/okS.sh" | awk '{print $1}')" > "$sb/manifest.json"
sign_json "$sb/manifest.json"
rm -f "$sb/conf/client-manifest.pub"
run_sb "$sb/sync.out"
grep -q "clé publique du manifeste absente" "$sb/sync.out" \
  && ok "S2 : publique absente côté cible → avertissement explicite (fail-closed)" \
  || bad "S2 : publique absente pas signalée ($(tail -2 "$sb/sync.out" | tr '\n' ' '))"
[[ "$(head -n1 "$sb/conf/client-sync.state")" == "$STATE_S" ]] \
  && ok "S2 : publique absente → état de sync intact" \
  || bad "S2 : publique absente → état de sync modifié"
# la publique revient -> le sync repart (convergence)
cp "$WORK/manifest.pub" "$sb/conf/client-manifest.pub"
run_sb "$sb/sync.out"
grep -q "client mis à jour" "$sb/sync.out" \
  && ok "S2 : publique reposée → sync de nouveau opérationnelle" \
  || bad "S2 : publique reposée → sync toujours refusée ($(tail -1 "$sb/sync.out"))"

# S-E. cible SANS python3-cryptography : repli openssl pkeyutl (tranché au run
# — la voie python3 est primaire, openssl est le repli). Un python3 mock simule
# l'import impossible sur l'appel de vérification (marqueur vc-sig-verify).
SIGEBIN="$WORK/sigE/bin"; mkdir -p "$SIGEBIN"
cat > "$SIGEBIN/python3" <<'MOCKPY'
#!/usr/bin/env bash
case "$*" in
  *"vc-sig-verify"*) exit 3 ;;
esac
exec /usr/bin/python3 "$@"
MOCKPY
chmod +x "$SIGEBIN/python3"
export PATH="$SIGEBIN:$PATH"
printf '{"rev":"sigS5","files":{"okS.sh":{"sha256":"%s","size":15,"mode":"755"}}}' \
  "$(sha256sum "$sb/served/okS.sh" | awk '{print $1}')" > "$sb/manifest.json"
sign_json "$sb/manifest.json"
run_sb "$sb/sync.out"
grep -q "client mis à jour" "$sb/sync.out" \
  && ok "S2 : cible sans python3-cryptography → repli openssl OK (sync opérationnelle)" \
  || bad "S2 : repli openssl cassé ($(tail -2 "$sb/sync.out" | tr '\n' ' '))"
[[ "$(head -n1 "$sb/conf/client-sync.state")" == "sigS5" ]] \
  && ok "S2 : repli openssl → état avancé (sigS5 appliqué)" \
  || bad "S2 : repli openssl → état non avancé"

unset PATH; export PATH="$OLDPATH"

echo
echo "RESULT: $PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]] || exit 1
