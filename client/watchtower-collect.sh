#!/usr/bin/env bash
# Watchtower client collector — gathers service state (+ vulns when vuls is
# installed) and pushes it to the hub. Run on demand, or schedule via cron /
# a systemd timer (it is idempotent: each run pushes the current snapshot).
#
# Push model: this host authenticates with its bearer token and POSTs; the hub
# never reaches in. Without a valid token the hub rejects the push (401).
set -euo pipefail

CONF_DIR="${WATCHTOWER_CONF_DIR:-/etc/watchtower}"
CONF="$CONF_DIR/agent.conf"
[ -r "$CONF" ] || { echo "no agent config at $CONF (run watchtower-enroll.sh first)" >&2; exit 1; }
# shellcheck disable=SC1090
source "$CONF"
: "${HUB:?HUB not set}" "${TOKEN:?TOKEN not set}" "${HOSTNAME:-$(hostname 2>/dev/null || uname -n)}"
PY="${WATCHTOWER_PY:-python3}"

json_escape() { local s=${1-}; s=${s//\\/\\\\}; s=${s//\"/\\\"}; printf '%s' "$s"; }

push() { # push <type> <data-json>  (payloads petits)
  local type="$1" data="$2"
  curl -fsS -X POST "$HUB/report" -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/json' \
    -d "$(printf '{"type":"%s","data":%s}' "$(json_escape "$type")" "$data")" >/dev/null
}

push_file() { # push_file <type> <fichier-json>  (payloads volumineux : le corps
  # passe par un fichier, jamais en argument shell — ARG_MAX)
  local type="$1" file="$2" tmp rc=0
  tmp="$(mktemp)"
  printf '{"type":"%s","data":' "$(json_escape "$type")" >"$tmp"
  cat "$file" >>"$tmp"
  printf '}' >>"$tmp"
  curl -fsS -X POST "$HUB/report" -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/json' --data-binary @"$tmp" >/dev/null || rc=$?
  rm -f "$tmp"
  return $rc
}

# --- state: check each selected service via systemctl ------------------------
state_entries=""
n=0
while IFS= read -r svc; do
  [ -z "$svc" ] && continue
  st="unknown"
  if command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet "$svc" 2>/dev/null; then st="up"; else st="down"; fi
  fi
  [ "$n" -gt 0 ] && state_entries="$state_entries,"
  state_entries="$state_entries{\"name\":\"$(json_escape "$svc")\",\"status\":\"$st\"}"
  n=$((n + 1))
done < <("$PY" -c 'import json, sys
try:
    for x in json.loads(sys.argv[1] or "[]"):
        print(x)
except Exception:
    pass' "${SERVICES_JSON:-[]}")

push "state" "$(printf '{"host":"%s","services":[%s]}' "$(json_escape "$HOSTNAME")" "$state_entries")"
echo "pushed state for $n service(s) -> $HUB"

# --- vulns: scan local, enrichissement hub, push -----------------------------
# La cible ne porte QUE le binaire vuls (collecte). La détection des CVEs se
# fait côté hub (serveur Vuls, DB 15 Go) : on POST le ScanResult brut à
# $VULS_URL/vuls, le hub renvoie le résultat enrichi, qu'on pousse à l'enrollment.
if command -v vuls >/dev/null 2>&1 && [ -n "${VULS_URL:-}" ] && [ -f "$CONF_DIR/vuls/config.toml" ]; then
  SCAN_DIR="$(mktemp -d)"
  # La gateway Vuls du hub est protégée par HTTP basic auth (credentials en
  # agent.conf, délivrés au déploiement). Sans VULS_USER → sans auth (mode local).
  vuls_auth=()
  if [ -n "${VULS_USER:-}" ]; then
    vuls_auth=(-u "$VULS_USER:$VULS_PASS")
  fi
  # Le scan vuls écrit son JSON de résultat AVANT l'étape rapport : si le
  # rapport échoue (certain builds) mais que le JSON est là, on pousse quand
  # même — la détection CVE se fait côté hub sur ce JSON.
  if vuls scan -config "$CONF_DIR/vuls/config.toml" -results-dir "$SCAN_DIR" >/dev/null 2>&1 \
      || find "$SCAN_DIR" -name '*.json' -type f -quit 2>/dev/null; then
    SCAN_JSON="$(find "$SCAN_DIR" -name '*.json' -type f -printf '%T@ %p\n' 2>/dev/null | sort -n | tail -n1 | cut -d' ' -f2-)"
    if [ -n "$SCAN_JSON" ] && [ -s "$SCAN_JSON" ] \
      && curl -fsS -m "${WATCHTOWER_VULS_TIMEOUT:-1800}" "${vuls_auth[@]}" -X POST \
           -H 'Content-Type: application/json' --data-binary @"$SCAN_JSON" \
           "$VULS_URL/vuls" -o "$SCAN_DIR/enriched.json"; then
      push_file "vuls" "$SCAN_DIR/enriched.json" \
        || echo "push vuls échoué (best effort, réessaiera au prochain run)" >&2
      echo "pushed vulns (scan + détection hub via $VULS_URL) -> $HUB"
    else
      echo "vuls scan OK mais enrichissement hub échoué (best effort, réessaiera au prochain run)" >&2
    fi
  else
    echo "vuls scan échoué (best effort, réessaiera au prochain run)" >&2
  fi
  rm -rf "$SCAN_DIR"
elif command -v vuls >/dev/null 2>&1; then
  if [ -z "${VULS_URL:-}" ]; then
    echo "vuls présent mais VULS_URL non configuré (agent.conf) : vulns non poussées"
  else
    echo "vuls présent mais $CONF_DIR/vuls/config.toml manquant (enroll avec l'option vuls) : vulns non poussées"
  fi
else
  echo "vuls non installé : state uniquement (les vulns s'activent dès que vuls est présent)"
fi
