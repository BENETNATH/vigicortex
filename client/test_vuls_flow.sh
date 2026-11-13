#!/usr/bin/env bash
# E2E — flux vulns complet : cible (collecteur réel) → serveur Vuls réel (compose)
# → hub enrollment réel (normalisation) → digest.
# Seul le binaire vuls est stubbé (il sort le scan brut fixture, comme le fait
# un vrai scan SSH-localhost côté cible : 0 CVE côté client).
set -euo pipefail
PY=python3
ROOT="$HOME/igbmc-vm"
VENV="$ROOT/hub/enrollment/.venv"
HUBPY="$VENV/bin/python"
HUBDIR="$ROOT/hub/enrollment"
DIG="$ROOT/hub/digest/digest.py"
COLL="$ROOT/client/watchtower-collect.sh"
FIXTURE="$ROOT/client/fixtures/vuls-scan-fixture.json"
WORK="$(mktemp -d /tmp/wt-vulsflow.XXXX)"
DB="$WORK/db.sqlite"; DATA="$WORK/data"; CONF="$WORK/watchtower"; mkdir -p "$DATA" "$CONF" "$WORK/bin"
E2E_PORT=8792; VULS_PORT=8791
HUB="http://127.0.0.1:$E2E_PORT"
VULS="http://127.0.0.1:$VULS_PORT"

cleanup(){
  kill "$HUB_PID" 2>/dev/null || true
  cd "$ROOT/hub" && docker compose stop vuls >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

# 1. serveur Vuls réel (serveur fait la détection, DB ~15 Go côté hub)
cd "$ROOT/hub"
docker compose up -d vuls
for _ in $(seq 1 60); do curl -fsS "$VULS/health" >/dev/null 2>&1 && break; sleep 1; done
curl -fsS "$VULS/health" >/dev/null || { echo "FAIL: vuls server /health"; exit 1; }
echo "PASS: vuls server up ($VULS)"

# 2. hub enrollment réel
cd "$HUBDIR"
WATCHTOWER_DB="$DB" WATCHTOWER_DATA_DIR="$DATA" PYTHONPATH="$HUBDIR" \
  "$VENV/bin/uvicorn" enroll:app --host 127.0.0.1 --port "$E2E_PORT" >/dev/null 2>&1 &
HUB_PID=$!
for _ in $(seq 1 40); do curl -fsS "$HUB/inventory" >/dev/null 2>&1 && break; sleep 0.25; done

# 3. enroll + approval + agent.conf (VULS_URL pointant sur le serveur Vuls)
EID=$(curl -fsS -X POST "$HUB/enroll" -H 'Content-Type: application/json' \
  -d '{"hostname":"lab-vm-09","ip":"10.0.0.9","os_info":{"name":"Ubuntu 24.04"},"services":["cron"],"containers":[],"logs":[],"propose":{"services":["cron"]}}' \
  | $PY -c 'import sys,json;print(json.load(sys.stdin)["id"])')
TOK=$(curl -fsS -X POST "$HUB/enroll/$EID/approve" | $PY -c 'import sys,json;print(json.load(sys.stdin)["token"])')
cat > "$CONF/agent.conf" <<EOF
HUB="$HUB"
HOSTNAME="lab-vm-09"
TOKEN="$TOK"
VULS_URL="$VULS"
SERVICES_JSON='["cron"]'
CONTAINERS_JSON='[]'
LOGS_JSON='[]'
EOF
chmod 600 "$CONF/agent.conf"

# 4b. config de scan vuls (ce que install_vuls pose sur une vraie cible)
mkdir -p "$CONF/vuls"
cat > "$CONF/vuls/config.toml" <<EOF
[servers.local]
  user = "petitdadm"
  host = "127.0.0.1"
  port = "22"
  keyPath = "$CONF/vuls/id_ed25519"
  scanMode = ["fast"]
EOF

# 5. binaire vuls stubbé : il "scanne" en sortant le scan brut fixture
cat > "$WORK/bin/vuls" <<'FAKE'
#!/usr/bin/env bash
outdir=""
while [ $# -gt 0 ]; do
  case "$1" in
    -results-dir) outdir="$2"; shift 2 ;;
    -config) shift 2 ;;
    *) shift ;;
  esac
done
[ -z "$outdir" ] && exit 1
mkdir -p "$outdir"
cp "$VULS_FIXTURE" "$outdir/$(date +%Y-%m-%dT%H-%M-%S%z)-local.json"
exit 0
FAKE
chmod 755 "$WORK/bin/vuls"

# 6. le collecteur réel : state + vulns (scan → POST /vuls → push)
VULS_FIXTURE="$FIXTURE" WATCHTOWER_CONF_DIR="$CONF" PATH="$WORK/bin:$PATH" bash "$COLL"

# 6. assertions
[ -f "$DATA/lab-vm-09/vuls.latest.json" ] || { echo "FAIL: no vuls.latest.json"; exit 1; }
echo "PASS: vuls.latest.json stored"
$HUBPY - "$DATA/lab-vm-09/vuls.latest.json" <<'PYC'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["host"] == "lab-vm-09", d["host"]
v = d["vulns"]
assert isinstance(v, list) and len(v) > 0, "no vulns after server enrichment"
for x in v:
    assert set(x) == {"id", "cvss", "severity", "package", "installed", "fixed", "fixedState"}, x
    assert x["severity"] in (None, "critical", "high", "medium", "low", "unknown"), x
    assert x["id"].startswith("CVE-"), x
assert any(x["cvss"] and x["cvss"] >= 7.0 for x in v), "aucune vuln haute (fixture contient du HIGH/CRITICAL)"
print(f"PASS: {len(v)} vulns normalisées (schéma digest, sévérités minuscules, haute sévérité présente)")
PYC

echo "--- digest (vulns digérées) ---"
"$HUBPY" "$DIG" run --data-dir "$DATA" > "$WORK/digest.json"
$HUBPY - "$WORK/digest.json" <<'PYC'
import json, sys
d = json.load(open(sys.argv[1]))
host = d["report"]["hosts"]["lab-vm-09"]
assert len(host["vulns"]) > 0, "digest n'a pas ingéré les vulns"
sev = host["risk_counts"]
print(f"PASS: digest ingère les vulns — {len(host['vulns'])} vulns, risk_counts={sev}")
PYC
echo "RESULT: vuls cible→hub→digest PASS"
