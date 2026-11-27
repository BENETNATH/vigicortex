#!/usr/bin/env bash
# Preuve E2E du flux client → hub → digest, INCLUS L'ESPACE DISQUE :
#   enroll (hub local) → approval → collecteur réel (state + paquets dpkg +
#   disk df -P) → hub stocke *.latest.json → digest reflète les partitions
#   et alerte au franchissement du seuil (pas de rebrame tant que stable).
#
# Autocontenu : chemins relatifs au repo, hub de test sur un port dédié
# (8796 — pas de contention avec la prod), venv détecté (VIGICORTEX_VENV,
# ou repo, ou /opt/vigicortex).
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
HUBDIR="$REPO/hub/enrollment"
DIG="$REPO/hub/digest/digest.py"
COLL="$HERE/vigicortex-collect.sh"
PY=python3

VENV="${VIGICORTEX_VENV:-}"
if [[ -z "$VENV" ]]; then
  for c in "$HUBDIR/.venv" /opt/vigicortex/hub/enrollment/.venv "$HOME/vigicortex/hub/enrollment/.venv"; do
    [[ -x "$c/bin/uvicorn" ]] && { VENV="$c"; break; }
  done
fi
[[ -n "$VENV" ]] || { echo "venv hub introuvable — VIGICORTEX_VENV=<chemin> (python3 -m venv .venv && .venv/bin/pip install -r hub/enrollment/requirements.txt)" >&2; exit 1; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}"/vc-collect.XXXX)"
DB="$WORK/db.sqlite"; DATA="$WORK/data"; CONF="$WORK/vigicortex"
CA="$WORK/vc-ca.crt"
mkdir -p "$DATA" "$CONF"
PORT=8796; HUB="https://127.0.0.1:$PORT"   # canal TLS réel (audit HAUT-3, V5)
fail() { echo "FAIL: $1"; kill "$(cat "$WORK/hubpid")" 2>/dev/null; rm -rf "$WORK"; exit 1; }

# --- canal TLS RÉEL : CA du hub + certificat leaf SAN IP:127.0.0.1 ---
openssl req -x509 -newkey rsa:2048 -nodes -days 3 \
  -keyout "$WORK/vc-ca.key" -out "$CA" \
  -subj '/CN=VigiCortex Test CA' >/dev/null 2>&1 || fail "openssl indisponible"
openssl req -newkey rsa:2048 -nodes -keyout "$WORK/vc-hub.key" \
  -out "$WORK/vc-hub.csr" -subj '/CN=127.0.0.1' >/dev/null 2>&1
openssl x509 -req -in "$WORK/vc-hub.csr" -CA "$CA" -CAkey "$WORK/vc-ca.key" \
  -CAcreateserial -out "$WORK/vc-hub.crt" -days 3 \
  -extfile <(printf '[v3]\nsubjectAltName = IP:127.0.0.1\n') >/dev/null 2>&1
# La cible a le CA posé par le bootstrap ($CONF_DIR/ca.crt).
cp "$CA" "$CONF/ca.crt"

cd "$HUBDIR"
# VIGICORTEX_TARGET_IP_GATING=0 : le gate IP (V3, spec 2026-11-23) résout le
# hostname via le DNS local — le hostname factice du test ne résout pas
# (fail-closed 403). Le gate est couvert par la suite unitaire ; ici c'est
# le flux collect → digest qui est testé.
VIGICORTEX_DB="$DB" VIGICORTEX_DATA_DIR="$DATA" \
  VIGICORTEX_ADMIN_SECRET="test-admin-secret" PYTHONPATH="$HUBDIR" \
  VIGICORTEX_TARGET_IP_GATING=0 \
  "$VENV/bin/uvicorn" enroll:app --host 127.0.0.1 --port "$PORT" \
  --ssl-certfile "$WORK/vc-hub.crt" --ssl-keyfile "$WORK/vc-hub.key" >/dev/null 2>&1 &
echo $! > "$WORK/hubpid"
# ${FAKE_PID:-} : le port factice (finding#11, sleep 900 en arrière-plan) est tué
# à la sortie — sans ça, il retient la pipe de sortie du harnais 15 min (le test
# lui-même passe en < 2 min ; un timeout foreground < 900 s le déclarerait « en
# échec » alors qu'il est terminé).
trap 'kill "$(cat "$WORK/hubpid")" 2>/dev/null; kill ${FAKE_PID:-} 2>/dev/null; rm -rf "$WORK"' EXIT
for _ in $(seq 1 40); do curl -fsS --cacert "$CA" "$HUB/health" >/dev/null 2>&1 && break; sleep 0.25; done
curl -fsS --cacert "$CA" "$HUB/health" >/dev/null 2>&1 || fail "hub pas prêt"

EID=$(curl -fsS --cacert "$CA" -X POST "$HUB/enroll" -H 'Content-Type: application/json' \
  -d '{"hostname":"collect-e2e","ip":"10.0.0.9","os_info":{"name":"Debian 12"},"services":["ssh"],"containers":[],"logs":[],"propose":{"services":["ssh"]}}' \
  | "$PY" -c 'import sys,json;print(json.load(sys.stdin)["id"])') || fail "enroll"
TOK=$(curl -fsS --cacert "$CA" -H "X-VigiCortex-Admin: test-admin-secret" \
  -X POST "$HUB/enroll/$EID/approve" | "$PY" -c 'import sys,json;print(json.load(sys.stdin)["token"])') || fail "approve"

cat > "$CONF/agent.conf" <<EOF
HUB="$HUB"
HOSTNAME="collect-e2e"
TOKEN="$TOK"
SERVICES_JSON='["ssh"]'
EOF
chmod 600 "$CONF/agent.conf"

# fail-closed HAUT-3 : collecteur https SANS CA = échec explicite
rm -f "$CONF/ca.crt"
cf_out="$(VIGICORTEX_CONF_DIR="$CONF" bash "$COLL" 2>&1 || true)"
if grep -q "canal https sans CA épinglée" <<<"$cf_out"; then
  echo "PASS: fail-closed — collect https sans CA = échec explicite"
else
  fail "fail-closed : collect sans CA n'a pas échoué explicitement ($(tail -2 <<<"$cf_out" | tr '\n' ' '))"
fi
cp "$CA" "$CONF/ca.crt"

# finding #11 : un port ÉCOUTE factice créé par le harnais, pour que la dérive
# « ports » soit DÉTERMINISTE (le port 22 réel n'est pas garanti ouvert).
FAKE_PORT=$(( 18100 + RANDOM % 1900 ))
python3 - "$FAKE_PORT" <<'PY' &
import socket, sys, time
p = int(sys.argv[1])
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", p)); s.listen(8)
time.sleep(900)
PY
FAKE_PID=$!
sleep 0.5

VIGICORTEX_CONF_DIR="$CONF" bash "$COLL" || fail "collect"

# --- bande passante : 2e run → CHANGE-ONLY généralisé (D24) --------------------
# Rien ne doit bouger entre deux runs (state/disk/ports/containers inchangés)
# SAUF metrics (poussé à chaque run : la charge est volatile).
out2="$(VIGICORTEX_CONF_DIR="$CONF" bash "$COLL")"
grep -q "inventaire inchangé — pas de push" <<<"$out2" || fail "change-only : le 2e run a re-poussé l'inventaire"
grep -q "state: inchangé" <<<"$out2" || fail "change-only : le 2e run a re-poussé state"
grep -q "disk: inchangé" <<<"$out2" || fail "change-only : le 2e run a re-poussé disk"
grep -q "pushed metrics" <<<"$out2" || fail "2e run : metrics manquant (doit partir à chaque run)"
echo "PASS: change-only (2e run : rien de re-poussé sauf metrics)"

# --- vérifications hub --------------------------------------------------------
[ -f "$DATA/collect-e2e/state.latest.json" ] || fail "state.latest.json absent"
grep -q '"ssh"' "$DATA/collect-e2e/state.latest.json" && echo "PASS: state (ssh)"
[ -f "$DATA/collect-e2e/packages.latest.json" ] || fail "packages.latest.json absent"
NPK=$("$PY" -c "import json;print(len(json.load(open('$DATA/collect-e2e/packages.latest.json')).get('packages',[])))")
[ "$NPK" -gt 10 ] || fail "inventaire paquets vide ($NPK) — bug de parse dpkg"
echo "PASS: inventaire paquets ($NPK paquets)"
[ -f "$DATA/collect-e2e/disk.latest.json" ] || fail "disk.latest.json absent"
NDISK=$("$PY" -c "import json;print(len(json.load(open('$DATA/collect-e2e/disk.latest.json')).get('disks',[])))")
[ "$NDISK" -gt 0 ] || fail "aucune partition remontée"
echo "PASS: disk ($NDISK partition(s))"

# --- finding #11 : CONTENUS (pas seulement les clés présentes) ----------------
# metrics : au moins un échantillon factice (charge/mémoire), valeurs NUMÉRIQUES
[ -f "$DATA/collect-e2e/metrics.latest.json" ] || fail "metrics.latest.json absent"
"$PY" - "$DATA/collect-e2e/metrics.latest.json" <<'PY' || fail "finding#11 : metrics sans valeurs numériques"
import json, sys
m = json.load(open(sys.argv[1]))["metrics"]
assert isinstance(m.get("load1"), (int, float)) and m["load1"] >= 0, f"load1 non numérique: {m}"
assert isinstance(m.get("mem_total_kb"), int) and m["mem_total_kb"] > 0, f"mem_total_kb non numérique: {m}"
print(f"PASS: metrics contient un échantillon numérique (load1={m['load1']}, mem_total_kb={m['mem_total_kb']})")
PY
# ports : le port factice créé par le harnais figure bien dans la dérive
if command -v ss >/dev/null 2>&1; then
  [ -f "$DATA/collect-e2e/ports.latest.json" ] || fail "ports.latest.json absent (ss présent)"
  "$PY" - "$DATA/collect-e2e/ports.latest.json" "$FAKE_PORT" <<'PY' || fail "finding#11 : port factice absent de la dérive ports"
import json, sys
ports = [p["port"] for p in json.load(open(sys.argv[1]))["ports"]]
assert int(sys.argv[2]) in ports, f"port factice {sys.argv[2]} absent: {ports}"
print(f"PASS: ports contient le port factice du harnais ({sys.argv[2]})")
PY
else
  echo "PASS: ports : ss indisponible sur le harnais — section skip (explicite)"
fi
# containers : si l'harnais a docker+daemon, le conteneur factice ; sinon la
# liste est EXPLICITE (vide) — jamais de champ absent/ambigu.
if [ -f "$DATA/collect-e2e/containers.latest.json" ]; then
  "$PY" - "$DATA/collect-e2e/containers.latest.json" <<'PY' || fail "finding#11 : containers n'est pas une liste explicite"
import json, sys
c = json.load(open(sys.argv[1]))["containers"]
assert isinstance(c, list), f"containers n'est pas une liste: {c!r}"
print(f"PASS: containers est une liste explicite ({len(c)} conteneur(s))")
PY
else
  echo "PASS: containers : docker indisponible — section skip (liste non générée, explicite)"
fi

# --- vérifications digest -----------------------------------------------------
echo "=== digest run 1 (baseline) ==="
"$VENV/bin/python" "$DIG" run --data-dir "$DATA" | "$PY" -c '
import sys, json
d = json.load(sys.stdin)
h = d["report"]["hosts"]["collect-e2e"]
assert len(h["disks"]) > 0 and "services" in h
print("PASS: digest reflète services + disques; hub clé:", "hub" in d["report"])
' || fail "digest run 1"

# normalise la baseline : la partition forcée repasse SOUS le seuil, sinon
# le test n'est pas hermétique — sur un hub dont le / réel est déjà > 85 %,
# la baseline contiendrait déjà l'alerte et le diff du run 2 serait vide
# (constaté 24/11 : le / du hub est à 86 %).
"$PY" - "$DATA/collect-e2e/disk.latest.json" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p))
for x in d["disks"]:
    if x["mount"] == "/":
        x["use_pct"] = 50
        x["avail_kb"] = 5000000
json.dump(d, open(p, "w"))
PY
"$VENV/bin/python" "$DIG" run --data-dir "$DATA" >/dev/null || fail "digest baseline normalisée"

# force une partition à 92 % → l'alerte doit apparaître AU DIFF…
"$PY" - "$DATA/collect-e2e/disk.latest.json" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p))
for x in d["disks"]:
    if x["mount"] == "/":
        x["use_pct"] = 92
        x["avail_kb"] = 500000
json.dump(d, open(p, "w"))
PY
echo "=== digest run 2 (partition / à 92 %) ==="
"$VENV/bin/python" "$DIG" run --data-dir "$DATA" | "$PY" -c '
import sys, json
d = json.load(sys.stdin)
nda = d["diff"]["new_disk_alerts"]
assert len(nda) == 1 and nda[0]["host"] == "collect-e2e" and nda[0]["level"] == "warn", f"alerte manquante: {nda}"
assert any("DISK warn" in l for l in d["summary"].splitlines())
print("PASS: alerte disque au diff (franchissement 85 %)")
' || fail "alerte"

echo "=== digest run 3 (rien n'a bougé) ==="
"$VENV/bin/python" "$DIG" run --data-dir "$DATA" | "$PY" -c '
import sys, json
d = json.load(sys.stdin)
assert d["diff"]["new_disk_alerts"] == [], "rebrame inattendu"
assert d["diff"]["cleared_disk_alerts"] == [], "levée inattendue"
print("PASS: pas de rebrame (alerte à la franchisse, pas horaire)")
' || fail "rebrame"

# --- finding #3 : HOSTNAME absent -> défaut $(hostname), pas de crash set -u --
# L'agent.conf NE fournit PAS de HOSTNAME. On l'`unset` dans le conf pour
# simuler l'absence RÉELLE (un sous-bash re-poserait sinon sa propre variable
# HOSTNAME au startup, masquant le défaut non-assignant de la ligne `:`).
CONF3="$WORK/nohost"; mkdir -p "$CONF3"; cp "$CA" "$CONF3/ca.crt"
cat > "$CONF3/agent.conf" <<EOF
HUB="$HUB"
TOKEN="$TOK"
SERVICES_JSON='["ssh"]'
unset HOSTNAME
EOF
chmod 600 "$CONF3/agent.conf"
out3="$(VIGICORTEX_CONF_DIR="$CONF3" bash "$COLL" 2>&1 || true)"
if grep -q "variable sans liaison\|unbound variable" <<<"$out3"; then
  fail "finding#3 : HOSTNAME absent -> crash set -u non corrigé : $(grep -m1 'sans liaison\|unbound' <<<"$out3" | tr -d '\n')"
fi
grep -q "pushed metrics" <<<"$out3" \
  && echo "PASS: finding#3 : HOSTNAME absent -> run complet (défaut \$(hostname)), pas de crash" \
  || fail "finding#3 : le run avec HOSTNAME absent n'a pas atteint les pushes (crash précoce ?)"

# --- finding #4 : json_escape (collect.sh) échappe \n/\r/\t -> JSON valide ----
fn_esc="$(grep -m1 '^json_escape()' "$COLL")"
[[ -n "$fn_esc" ]] || fail "finding#4 : json_escape absent de collect.sh"
esc_ok="$(bash -c '
  set -uo pipefail
  eval "$1"
  val="$(printf "%b" "a\nb\tc\rd")"
  printf "%s" "$(json_escape "$val")"
' _ "$fn_esc" 2>&1)"
printf '{"v":"%s"}' "$esc_ok" | "$PY" -c '
import sys, json
d = json.load(sys.stdin)
assert d["v"] == "a\nb\tc\rd", f"échappement \\n/\\r/\\t KO: {d[chr(118)]!r}"
' && echo "PASS: finding#4 : json_escape (collect.sh) échappe \\n/\\r/\\t (JSON valide)" \
  || fail "finding#4 : json_escape ne produit pas un JSON valide avec \\n/\\r/\\t (reçu: $(printf '%q' "$esc_ok"))"

# --- finding #5 : push_file envoie le body via STDIN (plus de /tmp) -----------
# mock curl (dans PATH) qui vérifie que le body arrive via --data-binary @-
# (cat -) et non via un fichier temporaire ; le payload capturé doit être un
# JSON type/data valide.
(
  set -uo pipefail
  W5="$WORK/stdin"; mkdir -p "$W5/conf" "$W5/bin" "$W5/cap"
  cp "$CA" "$W5/conf/ca.crt"
  cat > "$W5/conf/agent.conf" <<EOF
HUB="http://127.0.0.1:1"
HOSTNAME="stdin-e2e"
TOKEN="tok5"
SERVICES_JSON='[]'
EOF
  chmod 600 "$W5/conf/agent.conf"
  cat > "$W5/bin/curl" <<'MOCK'
#!/usr/bin/env bash
out="$VIGICORTEST_CURL_CAPTURE"; mode="$VIGICORTEST_CURL_MODE"
prev=""
for a in "$@"; do
  if [[ "$prev" == "--data-binary" ]]; then
    case "$a" in
      @-) printf 'stdin' > "$mode"; cat > "$out" ;;
      @*) printf 'file'  > "$mode"; cp "${a#@}" "$out" ;;
    esac
  fi
  prev="$a"
done
exit 0
MOCK
  chmod +x "$W5/bin/curl"
  export VIGICORTEST_CURL_CAPTURE="$W5/cap/body.json"
  export VIGICORTEST_CURL_MODE="$W5/cap/mode"
  set +e
  PATH="$W5/bin:$PATH" VIGICORTEX_CONF_DIR="$W5/conf" bash "$COLL" >/dev/null 2>&1
  rc=$?
  set -e
  [[ "$rc" -eq 0 ]] || { echo "FAIL: finding#5 : collect rc=$rc (attendu 0)"; exit 1; }
  grep -q '^stdin$' "$W5/cap/mode" 2>/dev/null \
    || { echo "FAIL: finding#5 : push_file n'a pas envoyé le body via stdin (mode=$(cat "$W5/cap/mode" 2>/dev/null || echo '?'))"; exit 1; }
  "$PY" - "$W5/cap/body.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert "type" in d and "data" in d, f"body pas un payload type/data: {d!r}"
print("PASS: finding#5 : push_file envoie le body via stdin (--data-binary @-), JSON type/data valide")
PY
  exit 0
) || fail "finding#5 (push via stdin)"

# --- unités en échec : le NOM de l'unité, pas le point « ● » ------------------
# systemctl --failed --no-legend imprime « ● unit.service loaded failed failed
# Description » : le nom est en 2e colonne (la 1re est le point de statut).
# Avant le fix, failed_units remontait ["●"] — une tâche illisible au rapport.
(
  set -uo pipefail
  W6="$WORK/failed_units"; mkdir -p "$W6/conf" "$W6/bin" "$W6/cap"
  cp "$CA" "$W6/conf/ca.crt"
  cat > "$W6/conf/agent.conf" <<EOF
HUB="http://127.0.0.1:1"
HOSTNAME="fu-e2e"
TOKEN="tok6"
SERVICES_JSON='[]'
EOF
  chmod 600 "$W6/conf/agent.conf"
  cat > "$W6/bin/systemctl" <<'MOCK'
#!/usr/bin/env bash
if [[ "$1" == "--failed" ]]; then
  printf '● foo.service loaded failed failed Foo service\n'
  printf '● bar.timer loaded failed failed Bar timer\n'
fi
exit 0
MOCK
  cat > "$W6/bin/curl" <<'MOCK'
#!/usr/bin/env bash
body=""; prev=""
for a in "$@"; do
  if [[ "$prev" == "--data-binary" && "$a" == "@-" ]]; then body="$(cat)"; fi
  prev="$a"
done
t="$(printf '%s' "$body" | sed -n 's/.*"type":"\([^"]*\)".*/\1/p')"
[ -n "$t" ] && printf '%s' "$body" > "${VIGICORTEST_CURL_CAPDIR}/$t.json"
exit 0
MOCK
  chmod +x "$W6/bin/systemctl" "$W6/bin/curl"
  export VIGICORTEST_CURL_CAPDIR="$W6/cap"
  set +e
  PATH="$W6/bin:$PATH" VIGICORTEX_CONF_DIR="$W6/conf" bash "$COLL" >/dev/null 2>&1
  rc=$?
  set -e
  [[ "$rc" -eq 0 ]] || { echo "FAIL: failed_units : collect rc=$rc (attendu 0)"; exit 1; }
  "$PY" - "$W6/cap/state.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
fu = d["data"]["failed_units"]
assert fu == ["foo.service", "bar.timer"], f"failed_units KO (point « ● » ou ordre): {fu!r}"
PY
  echo "PASS: failed_units : le nom de l'unité remonte (pas le point « ● »)"
  exit 0
) || fail "failed_units (awk $2 de systemctl --failed)"

echo "RESULT: collect → hub → digest (state + packages + DISK + contenu metrics/ports/containers + HOSTNAME + json_escape + push-stdin) PASS"
