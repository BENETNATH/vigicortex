#!/usr/bin/env bash
# VigiCortex — tests du flux INTERACTIF du bootstrap (token Loki demandé à la main)
#
# Couvre les 6 garanties du bootstrap « solide » :
#   A. mauvais mot de passe → HTTP 401 → 2e essai → accepté (prompt)
#   B. 3 mauvais mots de passe → abandon (die, 3 essais max)
#   C. VIGICORTEX_GW_PASS en env → sans prompt, même vérification
#   D. ni env ni terminal → die explicite (pas de blocage silencieux)
#   E. cible déjà enregistrée + réponse « n » → annulation propre
#   F. gateway 422 (la requête a atteint Loki) = credentials acceptés → le flux continue
#
# Méthode : un hub faux (Python, threaded) écoute 127.0.0.1:18790 (/inventory),
# 127.0.0.1:18792 (/loki → 204 si le bon mdp, 401 sinon) et 127.0.0.1:18793
# (/loki → 422 si le bon mdp, 401 sinon : le corps vide atteint l'upstream). Le
# bootstrap est testé TRONQUÉ juste avant le re-exec sudo (rien n'est installé,
# pas de
# système touché) : une ligne d'injection prouve que le mot de passe a été
# vérifié. La saisie « interactive » est simulée par VIGICORTEX_TTY pointant
# vers un fichier (une ligne par essai) — hook de testabilité du bootstrap,
# identique en production (défaut /dev/tty). Déterministe, sans pty, sans sudo.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BOOT="$HERE/vigicortex-bootstrap.sh"
[[ -f "$BOOT" ]] || { echo "KO - bootstrap absent : $BOOT"; exit 1; }

PASS="goodpass-123"
ENROLL_PORT=18790
GW_PORT=18792
TMP="$(mktemp -d "${TMPDIR:-/tmp}"/vc-boot-interactive.XXXXXX)"
HUB_PID=""
FAIL=0

cleanup() {
  [[ -n "$HUB_PID" ]] && kill "$HUB_PID" 2>/dev/null
  rm -rf "$TMP"
}
trap cleanup EXIT

# ---------------- hub faux (threaded, 2 ports) --------------------------------
cat > "$TMP/fakehub.py" <<'PY'
import base64
import http.server
import socketserver
import threading

GOOD = "Basic " + base64.b64encode(b"vuls:goodpass-123").decode()

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args):
        pass
    def _send(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)
    def do_GET(self):
        if self.path == "/inventory":
            self._send(200, b"[]")
        else:
            self._send(404)
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0) or 0))
        if self.path.startswith("/loki/"):
            self._send(204 if self.headers.get("Authorization") == GOOD else 401, b"{}")
        else:
            self._send(404)

class H422(H):
    # 18793 : l'auth passe (bon seed) → le corps vide {} est rejeté par
    # l'upstream comme Loki en prod (incident 26/11) : 422.
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0) or 0))
        if self.path.startswith("/loki/"):
            self._send(422 if self.headers.get("Authorization") == GOOD else 401,
                       b"at least one valid stream is required for ingestion")
        else:
            self._send(404)

class Thrd(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

for port, cls in ((18790, H), (18792, H), (18793, H422)):
    srv = Thrd(("127.0.0.1", port), cls)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
import time
print("ready", flush=True)
while True:
    time.sleep(3600)
PY

python3 "$TMP/fakehub.py" > "$TMP/hub.log" 2>&1 &
HUB_PID=$!
ok=""
for _ in $(seq 1 40); do
  if curl -fsS --max-time 1 "http://127.0.0.1:$ENROLL_PORT/inventory" >/dev/null 2>&1 \
     && curl -s -o /dev/null -w '%{http_code}' --max-time 1 \
          -X POST "http://127.0.0.1:$GW_PORT/loki/loki/api/v1/push" 2>/dev/null | grep -q 401 \
     && curl -s -o /dev/null -w '%{http_code}' --max-time 1 \
          -X POST "http://127.0.0.1:18793/loki/loki/api/v1/push" 2>/dev/null | grep -q 401; then
    ok=1; break
  fi
  sleep 0.25
done
[[ -n "$ok" ]] || { echo "KO - hub faux non prêt — abort"; cat "$TMP/hub.log"; exit 1; }

# ---------------- copie tronquée du bootstrap ---------------------------------
# S'arrête juste APRÈS la vérification du mot de passe, AVANT le re-exec sudo.
# Le préflight ET la pré-vérification gateway (gw_status) sont remappés
# https → http : le hub FAUX de ce test est un serveur Python http (le test
# cible le flux mot de passe gateway, pas le TLS — le préflight TLS réel du
# bootstrap est couvert par les flow tests /bootstrap).
# Le bootstrap LIVRÉ reste fail-closed (https + CA épinglée, jamais de -k).
TESTCOPY="$TMP/bootstrap-test.sh"
python3 - "$BOOT" "$TESTCOPY" <<'PY'
import sys
src = open(sys.argv[1]).read()
marker = "# ------- non-root : s'élever une seule fois via sudo"
assert marker in src, "marqueur non trouvé dans le bootstrap"
src = src.replace(marker, 'echo "TEST: password verified OK"; exit 0\n' + marker, 1)
# préflight https (CA épinglée) -> http du hub factice de test
old = ('if ! curl -fsS --max-time 5 --cacert "${CA_TMP}" \\\n'
       '    "https://${HUB_IP}:${ENROLL_PORT}/health" >/dev/null 2>&1; then')
assert old in src, "préflight https non trouvé (template modifié ?)"
src = src.replace(old, 'if ! curl -fsS --max-time 5 \\\n    "http://${HUB_IP}:${ENROLL_PORT}/inventory" >/dev/null 2>&1; then', 1)
# gw_status https (CA épinglée) -> http du hub factice (D24 : le bootstrap
# livré est en https ; ce test exerce le flux mdp, pas le TLS)
old_gw = ('    --cacert "${CA_TMP}" \\\n'
          "    -u \"${GW_USER}:${GW_PASS}\" -X POST -H 'Content-Type: application/json' \\\n"
          "    -d '{}' \"https://${HUB_IP}:${GW_PORT}/loki/loki/api/v1/push\" 2>/dev/null)\" || code=\"000\"")
assert old_gw in src, "gw_status https non trouvé (template modifié ?)"
src = src.replace(old_gw, (
    "    -u \"${GW_USER}:${GW_PASS}\" -X POST -H 'Content-Type: application/json' \\\n"
    "    -d '{}' \"http://${HUB_IP}:${GW_PORT}/loki/loki/api/v1/push\" 2>/dev/null)\" || code=\"000\""), 1)
open(sys.argv[2], "w").write(src)
PY
bash -n "$TESTCOPY" || { echo "KO - test-copy : syntaxe KO"; exit 1; }

# ------------------------------- vérifications --------------------------------
run() { # $1=label env...  → exécute testcopy avec VIGICORTEX_TTY pointant vers $tty
  local tty="$1"; shift
  env "$@" VIGICORTEX_CONF="$TMP/agent-absent.conf" \
      VIGICORTEX_HUB_IP=127.0.0.1 VIGICORTEX_ENROLL_PORT=$ENROLL_PORT \
      VIGICORTEX_GW_PORT=$GW_PORT VIGICORTEX_TTY="$tty" \
      bash "$TESTCOPY" 2>&1
}

check()      { if grep -q "$3" <<<"$2"; then echo "ok   - $1"; else echo "KO   - $1 (manquant: $3)"; FAIL=1; fi; }
check_absent() { if grep -q "$3" <<<"$2"; then echo "KO   - $1 (présent: $3)"; FAIL=1; else echo "ok   - $1"; fi; }

# ---------------- A. mauvais puis bon -----------------------------------------
ttyA="$TMP/ttyA"; printf 'badpass\n%s\n' "$PASS" > "$ttyA"
outA="$(run "$ttyA")"; rcA=$?
check        "A: retry après 401"    "$outA" "nouvel essai"
check        "A: accepté 2e essai"   "$outA" "mot de passe Loki accepté"
check        "A: validation OK"      "$outA" "TEST: password verified OK"
check_absent "A: pas d'abandon"      "$outA" "après 3 essais"
(( rcA == 0 )) || { echo "KO   - A: exit code $rcA"; FAIL=1; }

# ---------------- B. 3 mauvais → die ------------------------------------------
ttyB="$TMP/ttyB"; printf 'bad1\nbad2\nbad3\n' > "$ttyB"
outB="$(run "$ttyB")"; rcB=$?
check        "B: die après 3 essais" "$outB" "après 3 essais"
check_absent "B: pas de validation"  "$outB" "TEST: password verified OK"
(( rcB != 0 )) || { echo "KO   - B: exit 0 après 3 refus"; FAIL=1; }

# ---------------- C. env valide, sans prompt -----------------------------------
outC="$(env VIGICORTEX_CONF="$TMP/agent-absent.conf" \
  VIGICORTEX_HUB_IP=127.0.0.1 VIGICORTEX_ENROLL_PORT=$ENROLL_PORT \
  VIGICORTEX_GW_PORT=$GW_PORT VIGICORTEX_GW_PASS="$PASS" VIGICORTEX_TTY=/nonexistent \
  bash "$TESTCOPY" 2>&1)"; rcC=$?
check        "C: accepté sans prompt" "$outC" "mot de passe Loki accepté"
check        "C: validation OK"       "$outC" "TEST: password verified OK"
check_absent "C: pas de prompt mdp"   "$outC" "Mot de passe Loki"
(( rcC == 0 )) || { echo "KO   - C: exit code $rcC"; FAIL=1; }

# ---------------- D. sans env + sans terminal → die ----------------------------
outD="$(env VIGICORTEX_CONF="$TMP/agent-absent.conf" \
  VIGICORTEX_HUB_IP=127.0.0.1 VIGICORTEX_ENROLL_PORT=$ENROLL_PORT \
  VIGICORTEX_GW_PORT=$GW_PORT VIGICORTEX_TTY=/nonexistent \
  bash "$TESTCOPY" 2>&1)"; rcD=$?
check        "D: die sans terminal"   "$outD" "pas de terminal"
check_absent "D: pas de validation"   "$outD" "TEST: password verified OK"
(( rcD != 0 )) || { echo "KO   - D: exit 0 sans terminal"; FAIL=1; }

# ---------------- E. déjà enregistré, réponse N --------------------------------
confE="$TMP/agent.conf"; : > "$confE"
ttyE="$TMP/ttyE"; printf 'n\n' > "$ttyE"
outE="$(env VIGICORTEX_CONF="$confE" VIGICORTEX_HUB_IP=127.0.0.1 \
  VIGICORTEX_ENROLL_PORT=$ENROLL_PORT VIGICORTEX_GW_PORT=$GW_PORT \
  VIGICORTEX_TTY="$ttyE" bash "$TESTCOPY" 2>&1)"; rcE=$?
check        "E: avertissement déjà enregistrée" "$outE" "déjà enregistrée"
check        "E: annulé par l'utilisateur"       "$outE" "annulé par l'utilisateur"
check_absent "E: pas de prompt mdp"              "$outE" "Mot de passe Loki"
(( rcE != 0 )) || { echo "KO   - E: exit 0 malgré l'annulation"; FAIL=1; }

# ---------------- F. 422 : la requête a atteint Loki = accepté ------------------
# Port 18793 : auth ok, l'upstream rejette le corps vide (422, comme Loki en
# prod — incident 26/11) : credentials acceptés, le flux continue.
outF="$(env VIGICORTEX_CONF="$TMP/agent-absent.conf" \
  VIGICORTEX_HUB_IP=127.0.0.1 VIGICORTEX_ENROLL_PORT=$ENROLL_PORT \
  VIGICORTEX_GW_PORT=18793 VIGICORTEX_GW_PASS="$PASS" VIGICORTEX_TTY=/nonexistent \
  bash "$TESTCOPY" 2>&1)"; rcF=$?
check        "F: validation OK malgré 422"  "$outF" "TEST: password verified OK"
check_absent "F: pas de nouvel essai"       "$outF" "nouvel essai"
check_absent "F: pas d'abandon (3 essais)"  "$outF" "après 3 essais"
(( rcF == 0 )) || { echo "KO   - F: exit code $rcF"; FAIL=1; }

# ------------------------------- rapport ---------------------------------------
echo "==============================="
if [[ "$FAIL" == "0" ]]; then
  echo "test_bootstrap_interactive: TOUS PASSÉS (6 scénarios)"
else
  echo "test_bootstrap_interactive: ÉCHEC(s)"
fi
exit "$FAIL"
