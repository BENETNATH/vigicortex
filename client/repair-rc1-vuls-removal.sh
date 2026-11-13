#!/usr/bin/env bash
# repair-rc1-vuls-removal.sh — cible 1 (serv-ics-tools-p-01)
# Nettoie l'ancien scanner vuls (binaire, config, clé ssh, env) et installe le
# nouveau collecteur (état + inventaire paquets, aucun scanner sur la cible).
# S'exécute en utilisateur normal : chaque op racine est un sudo explicite.
set -euo pipefail
log() { printf '[repair6] %s\n' "$*"; }

# 1. binaire vuls
if [ -e /usr/local/bin/vuls ]; then
  sudo rm -f /usr/local/bin/vuls
  log "binaire vuls supprimé (/usr/local/bin/vuls)"
else
  log "aucun binaire vuls (déjà OK)"
fi

# 2. config vuls
if [ -e /etc/watchtower/vuls ]; then
  sudo rm -rf /etc/watchtower/vuls
  log "config vuls supprimée (/etc/watchtower/vuls)"
else
  log "aucun /etc/watchtower/vuls (déjà OK)"
fi

# 3. clé vuls dans authorized_keys (fichier owned par l'utilisateur — sans sudo)
AK="$HOME/.ssh/authorized_keys"
if [ -f "$AK" ] && grep -q 'watchtower-vuls' "$AK"; then
  cp "$AK" "$AK.bak-repair6"
  grep -v 'watchtower-vuls' "$AK" > "$AK.tmp" && mv "$AK.tmp" "$AK"
  chmod 600 "$AK"
  log "clé vuls retirée d'authorized_keys (backup: $AK.bak-repair6)"
else
  log "aucune clé vuls dans authorized_keys (déjà OK)"
fi

# 4. VULS_* dans agent.conf
CONF=/etc/watchtower/agent.conf
[ -r "$CONF" ] || { log "ERREUR: $CONF absent — arrêt"; exit 1; }
if grep -q '^VULS_' "$CONF"; then
  sudo sed -i '/^VULS_/d' "$CONF"
  log "lignes VULS_* purgées de agent.conf"
else
  log "agent.conf: aucune ligne VULS_* (déjà OK)"
fi

# 5. nouveau collecteur (état + inventaire paquets — aucun scanner)
CLIENT_DIR=/opt/watchtower/client
sudo mkdir -p "$CLIENT_DIR"
sudo tee "$CLIENT_DIR/watchtower-collect.sh" > /dev/null <<'WT_COLLECT_EOF'
#!/usr/bin/env bash
# Watchtower client collector — gathers service state + installed package
# inventory (dpkg) and pushes it to the hub. Run on demand, or schedule via
# cron / a systemd timer (it is idempotent: each run pushes the current
# snapshot). CVE detection happens on the HUB, never on this host.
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

# --- vulns : push de l'inventaire de paquets (détection CVE côté hub) --------
# La cible ne porte AUCUN scanner et n'ouvre AUCUNE connexion SSH : elle pousse
# la liste des paquets installés (dpkg, lecture seule, sans root) + l'OS
# courant. Côté hub, le job vulns/detect.py construit le ScanResult Vuls, le
# passe au serveur Vuls (DB CVE 15 Go, 127.0.0.1 du hub) et stocke le résultat
# enrichi (vuls.latest.json) que le digest consomme.
if command -v dpkg >/dev/null 2>&1; then
  pkgs=""; n=0
  while IFS= read -r line; do
    case "$line" in
      "ii "*)
        rest="${line#ii }"
        name="${rest%% *}"
        ver="${rest#* }"; ver="${ver%% *}"
        [ -n "$name" ] || continue
        [ "$n" -gt 0 ] && pkgs="$pkgs,"
        pkgs="$pkgs{\"name\":\"$(json_escape "$name")\",\"version\":\"$(json_escape "$ver")\"}"
        n=$((n + 1))
        ;;
    esac
  done < <(dpkg -l 2>/dev/null)
  os_pretty="unknown"; os_id="unknown"; os_ver=""; os_id_like=""
  if [ -r /etc/os-release ]; then
    . /etc/os-release
    os_pretty="${PRETTY_NAME:-unknown}"; os_id="${ID:-unknown}"; os_ver="${VERSION_ID:-}"
    os_id_like="${ID_LIKE:-}"
  fi
  push "packages" "$(printf '{"host":"%s","os":{"name":"%s","id":"%s","id_like":"%s","version":"%s","kernel":"%s","arch":"%s"},"packages":[%s]}' \
    "$(json_escape "$HOSTNAME")" "$(json_escape "$os_pretty")" "$(json_escape "$os_id")" \
    "$(json_escape "$os_id_like")" "$(json_escape "$os_ver")" "$(json_escape "$(uname -r 2>/dev/null || echo unknown)")" \
    "$(json_escape "$(uname -m 2>/dev/null || echo unknown)")" "$pkgs")"
  echo "pushed package inventory ($n package(s)) -> $HUB"
elif command -v rpm >/dev/null 2>&1; then
  echo "rpm détecté : inventaire paquets non supporté pour l'instant (dpkg attendu) — vulns non poussées"
else
  echo "dpkg absent : inventaire paquets indisponible — vulns non poussées"
fi
WT_COLLECT_EOF
sudo chmod 755 "$CLIENT_DIR/watchtower-collect.sh"
bash -n "$CLIENT_DIR/watchtower-collect.sh"
log "nouveau collecteur installé ($CLIENT_DIR/watchtower-collect.sh, syntaxe OK)"

# 6. premier run : l'inventaire paquets part vers le hub
sudo bash "$CLIENT_DIR/watchtower-collect.sh"
log "FIN — la cible pousse désormais état + inventaire (détection CVE côté hub)"
