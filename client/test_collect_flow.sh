#!/usr/bin/env bash
# Preuve E2E du flux client → hub → digest, INCLUS L'ESPACE DISQUE :
#   enroll (hub local) → approval → collecteur réel (state + paquets dpkg +
#   disk df -P) → hub stocke *.latest.json → digest reflète les partitions
#   et alerte au franchissement du seuil (pas de rebrame tant que stable).
#
# Autocontenu : chemins relatifs au repo, hub de test sur un port dédié
# (8796 — pas de contention avec la prod), venv détecté (WATCHTOWER_VENV,
# ou repo, ou /opt/watchtower).
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
HUBDIR="$REPO/hub/enrollment"
DIG="$REPO/hub/digest/digest.py"
COLL="$HERE/watchtower-collect.sh"
PY=python3

VENV="${WATCHTOWER_VENV:-}"
if [[ -z "$VENV" ]]; then
  for c in "$HUBDIR/.venv" /opt/watchtower/hub/enrollment/.venv "$HOME/igbmc-vm/hub/enrollment/.venv"; do
    [[ -x "$c/bin/uvicorn" ]] && { VENV="$c"; break; }
  done
fi
[[ -n "$VENV" ]] || { echo "venv hub introuvable — WATCHTOWER_VENV=<chemin> (python3 -m venv .venv && .venv/bin/pip install -r hub/enrollment/requirements.txt)" >&2; exit 1; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}"/wt-collect.XXXX)"
DB="$WORK/db.sqlite"; DATA="$WORK/data"; CONF="$WORK/watchtower"
mkdir -p "$DATA" "$CONF"
PORT=8796; HUB="http://127.0.0.1:$PORT"
fail() { echo "FAIL: $1"; kill "$(cat "$WORK/hubpid")" 2>/dev/null; rm -rf "$WORK"; exit 1; }

cd "$HUBDIR"
WATCHTOWER_DB="$DB" WATCHTOWER_DATA_DIR="$DATA" PYTHONPATH="$HUBDIR" \
  "$VENV/bin/uvicorn" enroll:app --host 127.0.0.1 --port "$PORT" >/dev/null 2>&1 &
echo $! > "$WORK/hubpid"
trap 'kill "$(cat "$WORK/hubpid")" 2>/dev/null; rm -rf "$WORK"' EXIT
for _ in $(seq 1 40); do curl -fsS "$HUB/inventory" >/dev/null 2>&1 && break; sleep 0.25; done
curl -fsS "$HUB/inventory" >/dev/null 2>&1 || fail "hub pas prêt"

EID=$(curl -fsS -X POST "$HUB/enroll" -H 'Content-Type: application/json' \
  -d '{"hostname":"collect-e2e","ip":"10.0.0.9","os_info":{"name":"Debian 12"},"services":["ssh"],"containers":[],"logs":[],"propose":{"services":["ssh"]}}' \
  | "$PY" -c 'import sys,json;print(json.load(sys.stdin)["id"])') || fail "enroll"
TOK=$(curl -fsS -X POST "$HUB/enroll/$EID/approve" | "$PY" -c 'import sys,json;print(json.load(sys.stdin)["token"])') || fail "approve"

cat > "$CONF/agent.conf" <<EOF
HUB="$HUB"
HOSTNAME="collect-e2e"
TOKEN="$TOK"
SERVICES_JSON='["ssh"]'
EOF
chmod 600 "$CONF/agent.conf"

WATCHTOWER_CONF_DIR="$CONF" bash "$COLL" || fail "collect"

# --- bande passante : 2e run → CHANGE-ONLY généralisé (D24) --------------------
# Rien ne doit bouger entre deux runs (state/disk/ports/containers inchangés)
# SAUF metrics (poussé à chaque run : la charge est volatile).
out2="$(WATCHTOWER_CONF_DIR="$CONF" bash "$COLL")"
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

# --- vérifications digest -----------------------------------------------------
echo "=== digest run 1 (baseline) ==="
"$VENV/bin/python" "$DIG" run --data-dir "$DATA" | "$PY" -c '
import sys, json
d = json.load(sys.stdin)
h = d["report"]["hosts"]["collect-e2e"]
assert len(h["disks"]) > 0 and "services" in h
print("PASS: digest reflète services + disques; hub clé:", "hub" in d["report"])
' || fail "digest run 1"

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

echo "RESULT: collect → hub → digest (state + packages + DISK) PASS"
