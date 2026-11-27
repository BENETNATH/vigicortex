#!/usr/bin/env bash
# test_vc_add_target_flow.sh — flux d'acceptation S1..S18 (spec
# 2026-11-26-interactive-enrollment) pour deploy/vc-add-target.
#
# Zéro réseau réel : ssh/scp/curl (API enrollment + Loki), getent, hostname
# et id sont stubbés par des shims PATH qui rejouent une cible ; les stubs
# reçoivent leur état par env/fichiers dans un tmp du test. L'interactif est
# piloté par un pty (python3) avec saisies scriptées par pattern.
#
# Hors hub (non root — le script porte la garde id -u) : SKIP propre par
# scénario, comptés dans la sortie (pattern des flux hub-only).
# VCTEST_NO_SKIP=1 force le run sandbox hors hub : un N/N PASS hors hub est
# AUCUNE preuve du câblage réel (le réseau reste stubbé).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="$HERE/vc-add-target"
[[ -f "$SCRIPT" ]] || { echo "KO - $SCRIPT absent"; exit 1; }

NSCEN=19
pass=0; fail=0; skip=0
summary() {
  echo "==== test_vc_add_target_flow: $pass passed, $fail failed, $skip skipped ===="
  [[ "$fail" -eq 0 ]]
}
check() { if [[ "$2" == "$3" ]]; then echo "ok   - $1"; pass=$((pass+1));
  else echo "FAIL - $1 (attendu '$2', reçu '$3')"; fail=$((fail+1)); fi; }
contains() { if grep -q "$2" "$3" 2>/dev/null; then echo "ok   - $1"; pass=$((pass+1));
  else echo "FAIL - $1 (pattern '$2' absent de $3)"; fail=$((fail+1)); fi; }
not_contains() { if grep -q "$2" "$3" 2>/dev/null; then echo "FAIL - $1 (pattern '$2' présent dans $3)"; fail=$((fail+1));
  else echo "ok   - $1"; pass=$((pass+1)); fi; }
grep_count() { local c; c="$(grep -c "$2" "$1" 2>/dev/null || true)"; printf '%s' "${c:-0}"; }

if ! command -v python3 >/dev/null 2>&1; then
  for i in $(seq 1 "$NSCEN"); do echo "SKIP: S$i — pty driver (python3) absent (à exécuter SUR LE HUB)"; skip=$((skip+1)); done
  summary; exit 0
fi
if [[ "$(id -u)" -ne 0 && "${VCTEST_NO_SKIP:-0}" != "1" ]]; then
  for i in $(seq 1 "$NSCEN"); do echo "SKIP: S$i — hub-only (à exécuter SUR LE HUB en root)"; skip=$((skip+1)); done
  summary; exit 0
fi

T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
BIN="$T/bin"
mkdir -p "$BIN"

# ------------------------------ shims PATH ------------------------------
# ssh : rejoue la cible (état $VCST_DIR), loggue argv + user@host.
cat > "$BIN/ssh" <<'SSH'
#!/usr/bin/env bash
D="${VCST_DIR:-}"
[[ -n "$D" ]] || exit 1
{ printf 'SSH '; for a in "$@"; do printf ' %q' "$a"; done; printf '\n'; } >> "$D/ssh_argv.log"
args=(); i=1
while (( i <= $# )); do
  case "${!i}" in
    -o) i=$((i+2));;
    -t|-O) i=$((i+1));;
    *) args+=("${!i}"); i=$((i+1));;
  esac
done
(( ${#args[@]} )) || exit 0
userhost="${args[0]}"
[[ "$userhost" == "-O" ]] && exit 0
printf '%s\n' "$userhost" >> "$D/ssh_hosts.log"
cmd="${args[*]:1}"
case "$cmd" in
  "true")
    [[ "${VCSH_REFUSE:-0}" == "1" ]] && { echo "ssh: connect refused" >&2; exit 255; }
    ;;
  "hostname") printf '%s\n' "${VCSH_HOSTNAME:-cible-test}" ;;
  "df -k --output=target,avail"*) cat "$D/df.out" ;;
  "df -k --output=source"*) printf 'overlay\noverlay\n' ;;
  "sh -c"*) [[ "${VCSH_TOOLS_OK:-1}" == "1" ]] || exit 1 ;;
  "rm -f ~/vigicortex-bootstrap.sh") ;;
  VIGICORTEX_HUB_IP=*bash\ *vigicortex-bootstrap.sh)
    v="${cmd#VIGICORTEX_HUB_IP=}"; v="${v#\'}"
    printf 'VIGICORTEX_HUB_IP=%s\n' "${v%%\'}" >> "$D/remote_env.log"
    bash "$D/bootstrap_sim.sh"
    exit $?
    ;;
esac
exit 0
SSH
chmod +x "$BIN/ssh"

# scp : loggue argv, simule la copie (le bootstrap transitoire « arrive »).
cat > "$BIN/scp" <<'SCP'
#!/usr/bin/env bash
D="${VCST_DIR:-}"
[[ -n "$D" ]] || exit 1
{ printf 'SCP '; for a in "$@"; do printf ' %q' "$a"; done; printf '\n'; } >> "$D/scp_argv.log"
exit 0
SCP
chmod +x "$BIN/scp"

# curl : shime l'API enrollment (8790) et l'API Loki (8794) ; état par
# fichiers $VCST_DIR ; loggue méthode+chemin dans api.log. Le header admin
# passe en -H @fichier (le secret n'est JAMAIS dans l'argv) : le shim ne le
# lit pas.
cat > "$BIN/curl" <<'CURL'
#!/usr/bin/env python3
import json, os, sys, urllib.parse
d = os.environ.get("VCST_DIR")
if not d:
    sys.exit("curl stub: VCST_DIR manquant")
args = sys.argv[1:]
with open(os.path.join(d, "curl_argv.log"), "a") as f:
    f.write(" ".join(args) + "\n")
method, url, out_file, w, has_f = "GET", "", None, "", 0
data = {}
i = 0
while i < len(args):
    a = args[i]
    if a == "-X" and i + 1 < len(args):
        method = args[i + 1]; i += 2
    elif a in ("-fsS", "-fs", "-s", "-S", "-f"):
        has_f = 1 if ("f" in a) else has_f; i += 1
    elif a == "-H" and i + 1 < len(args):
        i += 2
    elif a == "--data-urlencode" and i + 1 < len(args):
        kv = args[i + 1].split("=", 1)
        data[kv[0]] = kv[1] if len(kv) > 1 else ""; i += 2
    elif a == "-o" and i + 1 < len(args):
        out_file = args[i + 1]; i += 2
    elif a == "-w" and i + 1 < len(args):
        w = args[i + 1]; i += 2
    elif a == "--cacert" and i + 1 < len(args):
        i += 2
    elif a.startswith("-"):
        i += 1
    else:
        url = a; i += 1
path = urllib.parse.urlparse(url).path
with open(os.path.join(d, "api.log"), "a") as f:
    f.write("%s %s\n" % (method, path))
def readf(name, default):
    p = os.path.join(d, name)
    return open(p, encoding="utf-8").read() if os.path.exists(p) else default
# Décision PAR ROW (l'API réelle : /poll/<id> renvoie le status de CETTE row) —
# une décision globale contaminerait la nouvelle session après
# reject+ré-enrôlement (S16).
def set_dec(eid, st):
    p = os.path.join(d, "decision.json")
    m = {}
    if os.path.exists(p):
        for ln in open(p, encoding="utf-8").read().splitlines():
            if ": " in ln:
                k, v = ln.split(": ", 1)
                m[k.strip()] = v.strip()
    m[eid] = st
    open(p, "w", encoding="utf-8").write("\n".join("%s: %s" % kv for kv in m.items()) + "\n")
def get_dec(eid):
    p = os.path.join(d, "decision.json")
    if os.path.exists(p):
        for ln in open(p, encoding="utf-8").read().splitlines():
            if ln.startswith(eid + ": "):
                return ln.split(": ", 1)[1].strip()
    return "pending"
def finish(body, code):
    if out_file:
        open(out_file, "w", encoding="utf-8").write(body)
    else:
        sys.stdout.write(body)
    if w:
        # curl interprète les échappements \n du format -w — le shim aussi
        sys.stdout.write("\n" + w.replace("%{http_code}", str(code)).replace("\\n", "\n"))
    sys.exit(22 if has_f and code >= 400 else 0)
if path == "/inventory":
    finish(readf("inventory.json", '{"inventory": []}'), 200)
if path == "/pending":
    # forme RÉELLE de l'API (enroll.py) : {"pending": [...]} — l'état tient
    # la liste de rows (la sim l'écrit nue), c'est le handler qui enveloppe.
    rows = json.loads(readf("pending.json", "[]"))
    if isinstance(rows, dict):
        rows = rows.get("pending", [])
    finish(json.dumps({"pending": rows}), 200)
if path.startswith("/enroll/") and path.endswith("/approve"):
    # décision persistée (mot brut) : le sim bootstrap (côté cible) la lit
    # pour sortir de son wait_for_approval — comme le vrai /poll.
    set_dec(path.split("/")[2], "approved")
    finish(json.dumps({"id": path.split("/")[2], "status": "approved"}), 200)
if path.startswith("/enroll/") and path.endswith("/reject"):
    # décision opérateur sur row PENDING (branche rejet [5])
    if os.environ.get("VCAPI_REJECT_409") == "1":
        finish(json.dumps({"detail": "enrollment is approved, not pending"}), 409)
    if os.environ.get("VCAPI_REJECT_FAIL") == "1":
        finish(json.dumps({"detail": "internal error"}), 500)
    set_dec(path.split("/")[2], "rejected")
    finish(json.dumps({"id": path.split("/")[2], "status": "rejected"}), 200)
if path.startswith("/enroll/") and path.endswith("/revoke"):
    # throwaway uniquement : row APPROUVÉE (chemin [6], après vérification)
    if os.environ.get("VCAPI_REVOKE_409") == "1":
        finish(json.dumps({"detail": "enrollment is approved, not pending"}), 409)
    if os.environ.get("VCAPI_REVOKE_FAIL") == "1":
        finish(json.dumps({"detail": "internal error"}), 500)
    set_dec(path.split("/")[2], "revoked")
    finish(json.dumps({"id": path.split("/")[2], "status": "revoked"}), 200)
if path.startswith("/enroll/") and path.endswith("/status"):
    # forme réelle (enroll.py) : une row approved embarque token + log_user
    # + log_pass dans le body — le shim les ajoute : c'est ce qui rend la
    # fuite de secret de la branche 409 testable.
    body = json.loads(readf("status.json", '{"id": "x", "status": "pending"}'))
    if body.get("status") == "approved":
        body.setdefault("token", "tok-LEAK-TEST-abc123")
        body.setdefault("log_user", "loguser-LEAK-TEST")
        body.setdefault("log_pass", "logpass-LEAK-TEST")
    finish(json.dumps(body), 200)
if path.startswith("/enroll/") and path.endswith("/poll"):
    # route CIBLE (l'id 128-bit est la capacité — pas d'header admin) ;
    # forme réelle (enroll.py) : pending → status seul ; approved →
    # + token + log_user + log_pass ; rejected → status.
    rows = json.loads(readf("pending.json", "[]"))
    if isinstance(rows, dict):
        rows = rows.get("pending", [])
    row = next((r for r in rows if r.get("id") == path.split("/")[2]), {})
    st = get_dec(path.split("/")[2])
    body = {"id": row.get("id", path.split("/")[2]), "hostname": row.get("hostname", ""), "status": st}
    if st == "approved":
        body["token"] = "tok-sim-abc123"
        body["log_user"] = "vc-" + str(row.get("hostname", ""))
        body["log_pass"] = "pass-sim"
    finish(json.dumps(body), 200)
if path.endswith("/label/host/values"):
    finish(readf("loki_hosts.json", '{"status":"success","data":{"values":[]}}'), 200)
if path.endswith("/query"):
    finish(readf("loki_query.json", '{"status":"success","data":{"resultType":"vector","result":[]}}'), 200)
finish("{}", 404)
CURL
chmod +x "$BIN/curl"

# getent : résolution DNS lab sandbox (dns.txt : "nom ip" par ligne).
cat > "$BIN/getent" <<'GETENT'
#!/usr/bin/env bash
if [[ "${1:-}" == "hosts" ]]; then
  ip="$(awk -v n="${2:-}" '$1 == n { print $2; exit }' "${VCST_DIR:-/dev/null}/dns.txt" 2>/dev/null)"
  if [[ -n "$ip" ]]; then printf '%s\n' "$ip $2"; exit 0; fi
  exit 2
fi
exec /usr/bin/getent "$@" 2>/dev/null || exit 3
GETENT
chmod +x "$BIN/getent"

# hostname : l'IP lab du hub (hostname -I) ; le vrai nom de la CIBLE est lu
# via le stub ssh (remote_cmd hostname).
cat > "$BIN/hostname" <<'HOSTNAME'
#!/usr/bin/env bash
if [[ "${1:-}" == "-I" ]]; then printf '10.66.0.2 10.66.0.3\n'; exit 0; fi
exec /usr/bin/hostname "$@" 2>/dev/null || exit 1
HOSTNAME
chmod +x "$BIN/hostname"

# ip : la ligne « route get 1 » → src routé (le défaut IP hub, pattern
# house — S16). Le 1er IP du shim hostname (10.66.0.2) doit rester
# incriminable : il n'est pas celui de la route.
cat > "$BIN/ip" <<'IP'
#!/usr/bin/env bash
for a in "$@"; do [[ "$a" == "route" ]] && { printf 'default via 10.99.0.1 dev eth0 src 10.66.0.9\n'; exit 0; }; done
exec /usr/bin/ip "$@" 2>/dev/null || exit 1
IP
chmod +x "$BIN/ip"

# id : le sandbox est « root sur le hub » (garde id -u du script).
cat > "$BIN/id" <<'ID'
#!/usr/bin/env bash
if [[ "${1:-}" == "-u" ]]; then echo 0; exit 0; fi
exec /usr/bin/id "$@"
ID
chmod +x "$BIN/id"

# ------------------------------ pty driver ------------------------------
# Pilote le script sur un pty : envoie chaque saisie quand le pattern
# attendu apparaît (offset courante — chaque prompt est unique dans le flux).
cat > "$T/drive.py" <<'PY'
import json, os, pty, re, select, sys, time

inputs = json.load(open(sys.argv[1], encoding="utf-8"))
script = sys.argv[2]
timeout = float(sys.argv[3]) if len(sys.argv) > 3 else 60.0
d = os.environ.get("VCST_DIR")
if not d:
    sys.exit("driver: VCST_DIR manquant")

pid, fd = pty.fork()
if pid == 0:
    os.execvpe("bash", ["bash", script], dict(os.environ))
    os._exit(127)

out = b""
search_from = 0
sent = 0
start = time.monotonic()
status = None
timed_out = False
while status is None:
    if time.monotonic() - start > timeout:
        timed_out = True
        try:
            os.kill(pid, 9)
        except ProcessLookupError:
            pass
        _, status = os.waitpid(pid, 0)
        break
    r, _, _ = select.select([fd], [], [], 0.05)
    if r:
        try:
            data = os.read(fd, 65536)
        except OSError:
            data = b""
        if data:
            out += data
    p, st = os.waitpid(pid, os.WNOHANG)
    if p == pid:
        status = st
        while True:
            r2, _, _ = select.select([fd], [], [], 0.05)
            if not r2:
                break
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
        break
    if sent < len(inputs):
        pat, line = inputs[sent]
        text = out.decode("utf-8", "replace")
        if re.search(pat, text[search_from:]):
            os.write(fd, line.encode("utf-8"))
            search_from = len(text)
            sent += 1

open(os.path.join(d, "pty.out"), "wb").write(out)
rc = -9 if timed_out else os.waitstatus_to_exitcode(status)
print("RC=%d SENT=%d/%d TIMEOUT=%d" % (rc, sent, len(inputs), int(timed_out)))
sys.exit(0)
PY

# ------------------------------ état du sandbox -------------------------
ADMIN_SECRET_TEST="adm-seCr3t-TEST-xyz"

# assert_cacert <label> <state-dir> : tout curl argv ciblant 8790 doit porter
# --cacert suivi du CA du hub (sans ça, un curl stubbé ne peut pas attraper
# le défaut de pinning CA, le shim ne fait aucun TLS).
assert_cacert() {
  local bad
  bad="$(grep '127.0.0.1:8790' "$2/curl_argv.log" 2>/dev/null | grep -cv -- "--cacert $2/tree/hub/tls/vc-ca.crt" || true)"
  check "$1" "0" "${bad:-0}"
}

state_init() { # state_init <state-dir>
  local S="$1"
  mkdir -p "$S/tree/hub/tls" "$S/tree/client"
  printf 'CA stub du hub (jamais lu : aucun TLS dans le sandbox)\n' > "$S/tree/hub/tls/vc-ca.crt"
  printf 'VIGICORTEX_ADMIN_SECRET=%s\n' "$ADMIN_SECRET_TEST" > "$S/tree/hub/admin-secret.env"
  chmod 600 "$S/tree/hub/admin-secret.env"
  printf '# bootstrap stub servi\n' > "$S/tree/client/vigicortex-bootstrap.sh"
  printf 'cible-test 192.0.2.50\n' > "$S/dns.txt"
  printf '{"inventory": []}\n' > "$S/inventory.json"
  printf '[]\n' > "$S/pending.json"
  printf '{"status":"success","data":{"values":[{"value":"cible-test"}]}}\n' > "$S/loki_hosts.json"
  printf '{"status":"success","data":{"resultType":"vector","result":[{"value":["1764000000.000","7"]}]}}\n' > "$S/loki_query.json"
  cat > "$S/df.out" <<'DF'
Target            Avail
/tmp               3000000
/var/tmp           3000000
/var               3000000
/                  3000000
/usr               3000000
/usr/local/bin     3000000
DF
  write_boot_sim "$S" happy
}

# Repli du bootstrap côté cible (rejoué par le stub ssh en session pty) :
# seed masqué (jamais échoé), questions Alloy/sources, enrôlement (la row
# pending apparaît côté hub), canary 204 + round-trip.
write_boot_sim() { # write_boot_sim <state-dir> <happy|dies>
  local S="$1" mode="$2"
  cat > "$S/bootstrap_sim.sh" <<'SIM'
#!/usr/bin/env bash
printf "[vc-bootstrap] deploiement (stub)...\n"
# echo coupé AVANT le prompt : la saisie du seed ne doit pas être échoée
# (capture pty brute = S9) ; le prompt n'est posé qu'une fois masqué.
if stty -echo 2>/dev/null; then
  printf 'seed gateway (masqué) : '
  IFS= read -r seed
  stty echo 2>/dev/null
else
  printf 'seed gateway (masqué) : '
  IFS= read -rs seed
fi
printf "\n[vc-bootstrap] seed recu (jamais relaye par l'orchestrateur)\n"
SIM
  if [[ "$mode" == "happy" ]]; then
    cat >> "$S/bootstrap_sim.sh" <<'SIM'
printf 'Installer Alloy (logs) ? [o/N] '
IFS= read -r ans; printf '\n'
printf 'sources de logs [a/N/1,3,5] : '
IFS= read -r src; printf '\n'
printf '[{"id": "pend-from-sim", "hostname": "%s", "ip": "192.0.2.50", "os_info": {"dist": "Debian 12"}}]\n' \
  "${VCSH_ENROLL_HOSTNAME:-cible-test}" > "${VCST_DIR:?}/pending.json"
printf '[vc-bootstrap] Enrolled as pend-from-sim — waiting for operator approval (timeout 30s)...\n'
# Miroir wait_for_approval : poller la décision — le flux est CONCURRENT,
# l'approbation [5] du script arrive PENDANT la session ; sans elle :
# timeout + exit 1 (comme le vrai bootstrap).
for i in $(seq 1 150); do
  if [[ -f "${VCST_DIR:?}/decision.json" ]]; then
    # décision par row : la row de CETTE session (pend-from-sim) — une
    # décision sur une autre row (ex. reject de l'ancienne, S16) ne compte pas.
    st="$(grep -m1 '^pend-from-sim: ' "${VCST_DIR:?}/decision.json" 2>/dev/null | sed 's/^pend-from-sim: //')"
    case "$st" in
      approved)
        printf '[vc-bootstrap] Approved. Token + identité log propre reçus (vc-%s).\n' "${VCSH_ENROLL_HOSTNAME:-cible-test}"
        printf '[vc-bootstrap] canary push : 204 OK\n'
        printf '[vc-bootstrap] round-trip : label host visible\n'
        exit "${VCSH_BOOT_RC:-0}" ;;
      rejected)
        printf '[vc-bootstrap:warn] Enrollment rejected by the operator.\n'
        exit 1 ;;
    esac
  fi
  sleep 0.2
done
printf '[vc-bootstrap:warn] Timed out waiting for approval (still: pending).\n'
exit 1
SIM
  else
    # enrôlement fait (row pending posée) mais la session meurt avant approval
    cat >> "$S/bootstrap_sim.sh" <<'SIM'
printf '[{"id": "pend-from-sim", "hostname": "%s", "ip": "192.0.2.50", "os_info": {"dist": "Debian 12"}}]\n' \
  "${VCSH_ENROLL_HOSTNAME:-cible-test}" > "${VCST_DIR:?}/pending.json"
printf '[vc-bootstrap] waiting for operator approval ...\n'
printf '[vc-bootstrap:error] timeout de session - abort avant approval\n'
exit 1
SIM
  fi
  chmod +x "$S/bootstrap_sim.sh"
}

# run <n> <inputs-json> → lance le script sous le pty driver ; RC_S = exit.
run() {
  local n="$1" in="$2" res
  set +e
  res="$(env PATH="$BIN:$PATH" VCST_DIR="$T/s$n" VIGICORTEX_TREE="$T/s$n/tree" \
    VIGICORTEX_POLL_TIMEOUT=30 python3 "$T/drive.py" "$in" "$SCRIPT" 60 2>&1)"
  set -e
  printf '%s\n' "$res"
  RC_S="$(printf '%s\n' "$res" | sed -n 's/^RC=//p' | cut -d' ' -f1)"
  [[ -n "${RC_S:-}" ]] || RC_S="?"
}

# ------------------------------ S1 : happy path --------------------------
state_init "$T/s1"
cat > "$T/in_s1.json" <<'IN'
[
 ["nom d'hôte ou IP", "cible-test\n"],
 ["IP lab du hub", "192.0.2.10\n"],
 ["user ssh de la cible", "op\n"],
 ["seed gateway", "seed-TEST-xyz\n"],
 ["Installer Alloy", "o\n"],
 ["sources de logs", "n\n"],
 ["approuver la demande", "o\n"],
 ["révoquer cette cible maintenant", "n\n"]
]
IN
run 1 "$T/in_s1.json"
check "S1: exit 0" "0" "$RC_S"
contains "S1: approbation + identite log vc-cible-test" "approuvé : identité log vc-cible-test générée" "$T/s1/pty.out"
contains "S1: IP hub cablee dans l'env du bootstrap stub" "VIGICORTEX_HUB_IP=192.0.2.10" "$T/s1/remote_env.log"
contains "S1: POST /approve appele" "POST /enroll/pend-from-sim/approve" "$T/s1/api.log"
contains "S1: session confirme l'approbation (token persisté)" "Approved. Token" "$T/s1/pty.out"
contains "S1: approval confirmée après approbation" "approval confirmée dans la session" "$T/s1/pty.out"
contains "S1: bilan final affiche" "bilan" "$T/s1/pty.out"
not_contains "S1: secret admin absent de la sortie pty" "$ADMIN_SECRET_TEST" "$T/s1/pty.out"
assert_cacert "S1: tout appel 8790 porte --cacert <CA hub>" "$T/s1"
check "S1: l'appel Loki (8794) ne porte aucun --cacert" "0" "$(grep '127.0.0.1:8794' "$T/s1/curl_argv.log" 2>/dev/null | grep -c -- '--cacert' || true)"

# ------------------------- S2 : nom non resolu ---------------------------
state_init "$T/s2"
: > "$T/s2/dns.txt"
cat > "$T/in_s2.json" <<'IN'
[
 ["nom d'hôte ou IP", "nope-host\n"]
]
IN
run 2 "$T/in_s2.json"
check "S2: exit 1" "1" "$RC_S"
contains "S2: message DNS" "ne se résout pas" "$T/s2/pty.out"
check "S2: zero appel API (stop avant les GET)" "0" "$(grep_count "$T/s2/api.log" '')"
check "S2: zero commande distante (avant toute ssh)" "0" "$(grep_count "$T/s2/ssh_hosts.log" '')"

# ------------------- S3 : hostname deja approuve (409) -------------------
state_init "$T/s3"
printf '{"inventory": [{"id": "appr-1", "hostname": "cible-test", "ip": "192.0.2.50", "status": "approved"}]}\n' > "$T/s3/inventory.json"
cat > "$T/in_s3.json" <<'IN'
[
 ["nom d'hôte ou IP", "cible-test\n"]
]
IN
run 3 "$T/in_s3.json"
check "S3: exit 1" "1" "$RC_S"
contains "S3: message 409 déjà approuvée" "déjà approuvée" "$T/s3/pty.out"
contains "S3: orientation vc-install-shipper" "vc-install-shipper" "$T/s3/pty.out"
check "S3: zero mutation (seuls des GET, aucun POST)" "0" "$(grep_count "$T/s3/api.log" 'POST')"

# -------------- S4 : row pending — approuver la demande existante --------
state_init "$T/s4"
printf '[{"id": "pend-id-42", "hostname": "cible-test", "ip": "192.0.2.50", "os_info": {"dist": "Debian 12"}}]\n' > "$T/s4/pending.json"
cat > "$T/in_s4.json" <<'IN'
[
 ["nom d'hôte ou IP", "cible-test\n"],
 ["demande pending existante", "o\n"],
 ["approuver la demande", "o\n"],
 ["révoquer cette cible maintenant", "n\n"]
]
IN
run 4 "$T/in_s4.json"
check "S4: exit 0" "0" "$RC_S"
contains "S4: POST /approve avec LE BON id" "POST /enroll/pend-id-42/approve" "$T/s4/api.log"
contains "S4: identite log genere" "approuvé : identité log vc-cible-test générée" "$T/s4/pty.out"
contains "S4: avertissement token orphelin (sans session vivante)" "l'approbation orpheline le token" "$T/s4/pty.out"

# -------------------- S5 : ssh injoignable (stop au [2]) -----------------
state_init "$T/s5"
export VCSH_REFUSE=1
cat > "$T/in_s5.json" <<'IN'
[
 ["nom d'hôte ou IP", "cible-test\n"],
 ["IP lab du hub", "192.0.2.10\n"],
 ["user ssh de la cible", "op\n"]
]
IN
run 5 "$T/in_s5.json"
unset VCSH_REFUSE
check "S5: exit 1" "1" "$RC_S"
contains "S5: message ssh injoignable" "injoignable par ssh" "$T/s5/pty.out"
check "S5: stop AVANT scp (aucune copie du bootstrap)" "0" "$(grep_count "$T/s5/scp_argv.log" '')"
check "S5: zero mutation hub (seuls des GET)" "0" "$(grep_count "$T/s5/api.log" 'POST')"

# ------------- S6 : /tmp et /var/tmp sous seuil, /var OK -----------------
state_init "$T/s6"
cat > "$T/s6/df.out" <<'DF'
Target            Avail
/tmp                500000
/var/tmp            400000
/var               2500000
/                  2000000
/usr               1500000
/usr/local/bin     1500000
DF
cat > "$T/in_s6.json" <<'IN'
[
 ["nom d'hôte ou IP", "cible-test\n"],
 ["IP lab du hub", "192.0.2.10\n"],
 ["user ssh de la cible", "op\n"],
 ["seed gateway", "seed-TEST-xyz\n"],
 ["Installer Alloy", "o\n"],
 ["sources de logs", "n\n"],
 ["approuver la demande", "o\n"],
 ["révoquer cette cible maintenant", "n\n"]
]
IN
run 6 "$T/in_s6.json"
check "S6: exit 0 (le flux continue)" "0" "$RC_S"
contains "S6: tableau df affiche (valide /var)" "2500000" "$T/s6/pty.out"
contains "S6: le bootstrap demandera un emplacement" "le bootstrap demandera un emplacement" "$T/s6/pty.out"
contains "S6: plus grand candidat elegible = /var" "/var" "$T/s6/pty.out"

# --------- S7 : refus d'approbation puis choix « garder » ----------------
state_init "$T/s7"
cat > "$T/in_s7.json" <<'IN'
[
 ["nom d'hôte ou IP", "cible-test\n"],
 ["IP lab du hub", "192.0.2.10\n"],
 ["user ssh de la cible", "op\n"],
 ["seed gateway", "seed-TEST-xyz\n"],
 ["Installer Alloy", "o\n"],
 ["sources de logs", "n\n"],
 ["approuver la demande", "n\n"],
 ["rejeter la demande", "n\n"]
]
IN
run 7 "$T/in_s7.json"
check "S7: exit 0" "0" "$RC_S"
check "S7: ni /approve ni /reject appelés" "0" "$(grep_count "$T/s7/api.log" 'POST')"
contains "S7: état explicite (demande conservée)" "conservée" "$T/s7/pty.out"
assert_cacert "S7: tout appel 8790 porte --cacert <CA hub>" "$T/s7"

# -------------------- S8 : IP fournie, nom lu via ssh -------------------
state_init "$T/s8"
export VCSH_HOSTNAME=unresolvable-host
cat > "$T/in_s8.json" <<'IN'
[
 ["nom d'hôte ou IP", "192.0.2.77\n"],
 ["user ssh de la cible", "op\n"]
]
IN
run 8 "$T/in_s8.json"
unset VCSH_HOSTNAME
check "S8: exit 1 (nom lu non resolu → stop dur)" "1" "$RC_S"
contains "S8: la verif DNS porte sur le nom lu" "unresolvable-host" "$T/s8/pty.out"
contains "S8: hostname lu via le canal ssh" "op@192.0.2.77" "$T/s8/ssh_hosts.log"

# ---------------------- S9 : hygiene des secrets ------------------------
state_init "$T/s9"
cat > "$T/in_s9.json" <<'IN'
[
 ["nom d'hôte ou IP", "cible-test\n"],
 ["IP lab du hub", "192.0.2.10\n"],
 ["user ssh de la cible", "op\n"],
 ["seed gateway", "seed-TEST-xyz\n"],
 ["Installer Alloy", "o\n"],
 ["sources de logs", "n\n"],
 ["approuver la demande", "o\n"],
 ["révoquer cette cible maintenant", "n\n"]
]
IN
run 9 "$T/in_s9.json"
not_contains "S9: la capture pty brute ne contient pas le secret admin" "$ADMIN_SECRET_TEST" "$T/s9/pty.out"
not_contains "S9: la capture pty brute ne contient pas le seed" "seed-TEST-xyz" "$T/s9/pty.out"
not_contains "S9: l'argv logué du stub ssh ne contient aucun secret" "$ADMIN_SECRET_TEST" "$T/s9/ssh_argv.log"
contains "S9: VIGICORTEX_HUB_IP present dans l'env du bootstrap stub" "VIGICORTEX_HUB_IP=192.0.2.10" "$T/s9/remote_env.log"

# --------------- S10 : re-run sur hostname approuve ---------------------
state_init "$T/s10"
printf '{"inventory": [{"id": "appr-1", "hostname": "cible-test", "ip": "192.0.2.50", "status": "approved"}]}\n' > "$T/s10/inventory.json"
cat > "$T/in_s10.json" <<'IN'
[
 ["nom d'hôte ou IP", "cible-test\n"]
]
IN
run 10 "$T/in_s10.json"
check "S10: exit 1 (chemin S3)" "1" "$RC_S"
check "S10: aucune mutation" "0" "$(grep_count "$T/s10/api.log" 'POST')"

# --- S11 : session morte avant approbation → token orphelin → STOP DUR ----
# La session est morte : l'approbation posée au [5] ne parviendra jamais à
# la cible — le script ne peut PAS l'annoncer comme un succès (fail-closed).
state_init "$T/s11"
write_boot_sim "$T/s11" dies
cat > "$T/in_s11.json" <<'IN'
[
 ["nom d'hôte ou IP", "cible-test\n"],
 ["IP lab du hub", "192.0.2.10\n"],
 ["user ssh de la cible", "op\n"],
 ["seed gateway", "seed-TEST-xyz\n"],
 ["approuver la demande", "o\n"]
]
IN
run 11 "$T/in_s11.json"
check "S11: exit 1 (row orpheline — pas un succès)" "1" "$RC_S"
contains "S11: stop dur explicite (session sans Approved)" "terminée sans « Approved »" "$T/s11/pty.out"
contains "S11: tranchement /status conseillé" "GET /enroll/pend-from-sim/status" "$T/s11/pty.out"
contains "S11: row pending trouvee puis approvee (avant le tranchement)" "POST /enroll/pend-from-sim/approve" "$T/s11/api.log"

# ------- S12 : rejet — reject en échec (HTTP 500) : jamais « rejetée » -----
# Une row non-rejetée annoncée rejetée = état rapporté faux (la row est
# probablement encore pending) : la branche rejet doit être stricte.
state_init "$T/s12"
export VCAPI_REJECT_FAIL=1
cat > "$T/in_s12.json" <<'IN'
[
 ["nom d'hôte ou IP", "cible-test\n"],
 ["IP lab du hub", "192.0.2.10\n"],
 ["user ssh de la cible", "op\n"],
 ["seed gateway", "seed-TEST-xyz\n"],
 ["Installer Alloy", "o\n"],
 ["sources de logs", "n\n"],
 ["approuver la demande", "n\n"],
 ["rejeter la demande", "o\n"]
]
IN
run 12 "$T/in_s12.json"
unset VCAPI_REJECT_FAIL
check "S12: exit 1 (reject en échec = stop dur, jamais un exit 0)" "1" "$RC_S"
contains "S12: POST /reject posé (pas /revoke) sur la row pending" "POST /enroll/pend-from-sim/reject" "$T/s12/api.log"
contains "S12: die strict de la branche rejet" "reject a échoué (HTTP 500)" "$T/s12/pty.out"
contains "S12: tranchement par GET /status conseillé" "trancher par GET /enroll/pend-from-sim/status" "$T/s12/pty.out"
not_contains "S12: jamais « row pending rejetée » sans 2xx" "row pending rejetée" "$T/s12/pty.out"
assert_cacert "S12: tout appel 8790 porte --cacert <CA hub>" "$T/s12"

# --------- S13 : rejet — row plus pending (reject → 409) : tranchant -------
# Le 409 est UN résultat valide : la row a été traitée entre-temps. L'état
# est tranché par GET /status et affiché réduit à id raccourci + status
# (le body réel embarque token + identités log : jamais dans la sortie),
# exit 0, jamais un stop dur.
state_init "$T/s13"
printf '{"id": "pend-from-sim", "status": "approved"}\n' > "$T/s13/status.json"
export VCAPI_REJECT_409=1
cat > "$T/in_s13.json" <<'IN'
[
 ["nom d'hôte ou IP", "cible-test\n"],
 ["IP lab du hub", "192.0.2.10\n"],
 ["user ssh de la cible", "op\n"],
 ["seed gateway", "seed-TEST-xyz\n"],
 ["Installer Alloy", "o\n"],
 ["sources de logs", "n\n"],
 ["approuver la demande", "n\n"],
 ["rejeter la demande", "o\n"]
]
IN
run 13 "$T/in_s13.json"
unset VCAPI_REJECT_409
check "S13: exit 0 (409 tranché, pas un stop dur)" "0" "$RC_S"
contains "S13: message 409 de la branche rejet" "la row n'est plus pending (reject → 409) — état tranchant" "$T/s13/pty.out"
contains "S13: tranchement GET /status affiché" "GET /enroll/pend-from-sim/status" "$T/s13/api.log"
contains "S13: état tranchant (approved) visible dans la sortie" "approved" "$T/s13/pty.out"
not_contains "S13: hygiène secret — le bearer token ne traverse pas le log" "tok-LEAK-TEST-abc123" "$T/s13/pty.out"
not_contains "S13: hygiène secret — log_user ne traverse pas le log" "loguser-LEAK-TEST" "$T/s13/pty.out"
not_contains "S13: hygiène secret — log_pass ne traverse pas le log" "logpass-LEAK-TEST" "$T/s13/pty.out"
assert_cacert "S13: tout appel 8790 porte --cacert <CA hub>" "$T/s13"

# ------ S14 : row pending existante — opérateur refuse (stop dur) ---------
# La garde du [1] doit TROUVER la row (forme réelle {"pending": [...]}) et,
# face à une réponse autre que o/r, stopper dur : jamais une 2e row pending
# créée en silence, jamais un reject muet.
state_init "$T/s14"
printf '[{"id": "pend-id-42", "hostname": "cible-test", "ip": "192.0.2.50", "os_info": {"dist": "Debian 12"}}]\n' > "$T/s14/pending.json"
cat > "$T/in_s14.json" <<'IN'
[
 ["nom d'hôte ou IP", "cible-test\n"],
 ["demande pending existante", "n\n"]
]
IN
run 14 "$T/in_s14.json"
check "S14: exit 1 (refus d'approbation de la row existante = stop dur)" "1" "$RC_S"
contains "S14: garde [1] a trouvé la row pending existante" "demande pending existante" "$T/s14/pty.out"
contains "S14: die strict (répondre o ou r)" "répondre o (approuver) ou r (rejeter + ré-enrôler)" "$T/s14/pty.out"
check "S14: zero mutation (seuls des GET, aucun POST)" "0" "$(grep_count "$T/s14/api.log" 'POST')"

# ------------------- S15 : throwaway [6] (revoke + rm) --------------------
# Le seul appel /revoke (row APPROUVÉE, après vérification [6]) : révocation
# + suppression du bootstrap transitoire sur la cible.
state_init "$T/s15"
cat > "$T/in_s15.json" <<'IN'
[
 ["nom d'hôte ou IP", "cible-test\n"],
 ["IP lab du hub", "192.0.2.10\n"],
 ["user ssh de la cible", "op\n"],
 ["seed gateway", "seed-TEST-xyz\n"],
 ["Installer Alloy", "o\n"],
 ["sources de logs", "n\n"],
 ["approuver la demande", "o\n"],
 ["révoquer cette cible maintenant", "o\n"]
]
IN
run 15 "$T/in_s15.json"
check "S15: exit 0 (throwaway)" "0" "$RC_S"
contains "S15: POST /revoke sur la row approved" "POST /enroll/pend-from-sim/revoke" "$T/s15/api.log"
contains "S15: bootstrap transitoire retiré de la cible" "rm -f.*vigicortex-bootstrap" "$T/s15/ssh_argv.log"
contains "S15: confirmation throwaway" "cible révoquée (throwaway)" "$T/s15/pty.out"
assert_cacert "S15: tout appel 8790 porte --cacert <CA hub>" "$T/s15"

# -------- S19 : row pending existante — r=rejeter puis ré-enrôler ---------
# La row existante est OBSOLÈTE (ex. rotation CA depuis son enrôlement : la
# cible pinne l'ancienne CA — l'approbation laisserait un target mort). Le
# chemin r rejette la row (2xx requis, jamais annoncé sur autre chose) puis
# poursuit le ré-enrôlement neuf : bootstrap CA courante, approbation de la
# NOUVELLE row seulement.
state_init "$T/s19"
printf '[{"id": "pend-id-42", "hostname": "cible-test", "ip": "192.0.2.50", "os_info": {"dist": "Debian 12"}}]\n' > "$T/s19/pending.json"
cat > "$T/in_s19.json" <<'IN'
[
 ["nom d'hôte ou IP", "cible-test\n"],
 ["demande pending existante", "r\n"],
 ["IP lab du hub", "192.0.2.10\n"],
 ["user ssh de la cible", "op\n"],
 ["seed gateway", "seed-TEST-xyz\n"],
 ["Installer Alloy", "o\n"],
 ["sources de logs", "n\n"],
 ["approuver la demande", "o\n"],
 ["révoquer cette cible maintenant", "n\n"]
]
IN
run 19 "$T/in_s19.json"
check "S19: exit 0 (reject + ré-enrôlement neuf)" "0" "$RC_S"
contains "S19: POST /reject posé sur la row EXISTANTE" "POST /enroll/pend-id-42/reject" "$T/s19/api.log"
contains "S19: confirmation reject dans la sortie" "demande existante rejetée (id pend-id-42)" "$T/s19/pty.out"
contains "S19: la row NOUVELLE approuvée" "POST /enroll/pend-from-sim/approve" "$T/s19/api.log"
not_contains "S19: l'ancienne row jamais approuvée" "POST /enroll/pend-id-42/approve" "$T/s19/api.log"
assert_cacert "S19: tout appel 8790 porte --cacert <CA hub>" "$T/s19"

# ------- S17 : rejet propre (2xx) — la session est informée ---------------
state_init "$T/s17"
cat > "$T/in_s17.json" <<'IN'
[
 ["nom d'hôte ou IP", "cible-test\n"],
 ["IP lab du hub", "192.0.2.10\n"],
 ["user ssh de la cible", "op\n"],
 ["seed gateway", "seed-TEST-xyz\n"],
 ["Installer Alloy", "o\n"],
 ["sources de logs", "n\n"],
 ["approuver la demande", "n\n"],
 ["rejeter la demande", "o\n"]
]
IN
run 17 "$T/in_s17.json"
check "S17: exit 0 (rejet propre)" "0" "$RC_S"
contains "S17: POST /reject posé (2xx)" "POST /enroll/pend-from-sim/reject" "$T/s17/api.log"
contains "S17: session informée du rejet (sortie bootstrap)" "Enrollment rejected by the operator" "$T/s17/pty.out"
contains "S17: état explicite" "demande rejetée (row pending rejetée)" "$T/s17/pty.out"

# ------- S18 : demande conservée (pending) — session fermée, exit 0 -------
state_init "$T/s18"
cat > "$T/in_s18.json" <<'IN'
[
 ["nom d'hôte ou IP", "cible-test\n"],
 ["IP lab du hub", "192.0.2.10\n"],
 ["user ssh de la cible", "op\n"],
 ["seed gateway", "seed-TEST-xyz\n"],
 ["Installer Alloy", "o\n"],
 ["sources de logs", "n\n"],
 ["approuver la demande", "n\n"],
 ["rejeter la demande", "n\n"]
]
IN
run 18 "$T/in_s18.json"
check "S18: exit 0 (demande conservée)" "0" "$RC_S"
contains "S18: état explicite (pending + session fermée)" "demande conservée (pending)" "$T/s18/pty.out"
not_contains "S18: aucune mutation" "POST" "$T/s18/api.log"

# --------- S16 : défaut IP hub = source de la route (S1, Entrée) ---------
state_init "$T/s16"
cat > "$T/in_s16.json" <<'IN'
[
 ["nom d'hôte ou IP", "cible-test\n"],
 ["IP lab du hub", "\n"],
 ["user ssh de la cible", "op\n"],
 ["seed gateway", "seed-TEST-xyz\n"],
 ["Installer Alloy", "o\n"],
 ["sources de logs", "n\n"],
 ["approuver la demande", "o\n"],
 ["révoquer cette cible maintenant", "n\n"]
]
IN
run 16 "$T/in_s16.json"
check "S16: exit 0" "0" "$RC_S"
contains "S16: le défaut câblé = le src routé (shim ip)" "VIGICORTEX_HUB_IP=10.66.0.9" "$T/s16/remote_env.log"
not_contains "S16: le défaut cassé (1er IP hostname -I) n'est pas câblé" "VIGICORTEX_HUB_IP=10.66.0.2" "$T/s16/remote_env.log"

summary
