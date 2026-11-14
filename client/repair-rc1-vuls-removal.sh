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
# inventory (dpkg) + disk usage and pushes it to the hub (systemd timer,
# 15 min). Bande passante maîtrisée :
#   - state/disk (quelques centaines de Ko au pire) : poussés chaque run ;
#   - packages (~25 Ko, quasi statiques) : poussés UNIQUEMENT si l'inventaire
#     a changé (empreinte locale $CONF_DIR/packages.fingerprint).
# Chaque section est tolérante à la panne : un échec de push n'empêche pas les
# autres (nouvelle tentative au run suivant). CVE detection: on the HUB,
# never on this host.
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

push "state" "$(printf '{"host":"%s","services":[%s]}' "$(json_escape "$HOSTNAME")" "$state_entries")" \
  || echo "warn: push state échoué — nouvelle tentative au prochain run" >&2
echo "pushed state for $n service(s) -> $HUB"

# --- vulns : push de l'inventaire de paquets (détection CVE côté hub) --------
# La cible ne porte AUCUN scanner et n'ouvre AUCUNE connexion SSH : elle pousse
# la liste des paquets installés (dpkg, lecture seule, sans root) + l'OS
# courant. Côté hub, le job vulns/detect.py construit le ScanResult Vuls, le
# passe au serveur Vuls (DB CVE 15 Go, 127.0.0.1 du hub) et stocke le résultat
# enrichi (vuls.latest.json) que le digest consomme.
if command -v dpkg >/dev/null 2>&1; then
  pkgs=""; n=0
  # dpkg-query (un seul passage), même requête que le scanner Debian de Vuls :
  #   binary:Package (peut porter :arch), Status-Abbrev (« ii »), Version,
  #   source:Package (« nom (version) »), source:Version.
  # Le mapping binaire→paquet SOURCE est obligatoire pour la détection CVE :
  # les données Debian de Vuls sont keyées par paquet source — sans lui, la
  # détection renvoie TOUJOURS 0 CVE (silence factice).
  # Quand source est vide, dpkg l'a omis car source == binaire → par défaut
  # on le prend au nom du binaire (comportement du scanner Vuls).
  while IFS=',' read -r name st ver src srcver; do
    st="${st//[[:space:]]/}"           # Status-Abbrev est padé (« ii » → « ii␣ »)
    [ "${st:1}" = "i" ] || continue    # 2e caractère du status = installé
    [ -n "$name" ] || continue
    name="${name%%:*}"                  # retire :amd64 / :i386
    src="${src%% *}"                    # « linux-signed-amd64 (6.12.111+1) » → nom seul
    [ -n "$src" ] || src="$name"
    [ -n "$srcver" ] || srcver="$ver"
    [ "$n" -gt 0 ] && pkgs="$pkgs,"
    pkgs="$pkgs{\"name\":\"$(json_escape "$name")\",\"version\":\"$(json_escape "$ver")\",\"source\":\"$(json_escape "$src")\",\"srcversion\":\"$(json_escape "$srcver")\"}"
    n=$((n + 1))
  done < <(dpkg-query -W -f '${binary:Package},${db:Status-Abbrev},${Version},${source:Package},${source:Version}\n' 2>/dev/null)
  os_pretty="unknown"; os_id="unknown"; os_ver=""; os_id_like=""
  if [ -r /etc/os-release ]; then
    . /etc/os-release
    os_pretty="${PRETTY_NAME:-unknown}"; os_id="${ID:-unknown}"; os_ver="${VERSION_ID:-}"
    os_id_like="${ID_LIKE:-}"
  fi
  PKG_JSON="$(printf '{"host":"%s","os":{"name":"%s","id":"%s","id_like":"%s","version":"%s","kernel":"%s","arch":"%s"},"packages":[%s]}' \
    "$(json_escape "$HOSTNAME")" "$(json_escape "$os_pretty")" "$(json_escape "$os_id")" \
    "$(json_escape "$os_id_like")" "$(json_escape "$os_ver")" "$(json_escape "$(uname -r 2>/dev/null || echo unknown)")" \
    "$(json_escape "$(uname -m 2>/dev/null || echo unknown)")" "$pkgs")"
  # PUSH ONLY ON CHANGE : l'inventaire (config/lib/dépendances) est quasi
  # statique — on ne le re-pousse QUE s'il a vraiment changé (installe,
  # upgrade, purge, changement de kernel/OS). Empreinte SHA-256 du payload,
  # conservée locale ($CONF_DIR) et mise à jour UNIQUEMENT après un push
  # réussi (sinon le prochain run réessaie). C'est ça qui protège le réseau
  # labo : ~25 Ko × cibles × 15 min deviennent quasi nul en régime stable.
  FP_FILE="$CONF_DIR/packages.fingerprint"
  fp="$("$PY" -c 'import hashlib, sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())' <<<"$PKG_JSON")"
  if [[ -f "$FP_FILE" ]] && [[ "$(cat "$FP_FILE" 2>/dev/null)" == "$fp" ]]; then
    echo "packages: inventaire inchangé — pas de push (change-only, $n paquets)"
  else
    tmp="$(mktemp)"
    printf '%s' "$PKG_JSON" >"$tmp"
    if push_file "packages" "$tmp"; then
      printf '%s\n' "$fp" >"$FP_FILE" 2>/dev/null || echo "warn: empreinte non sauvegardée ($FP_FILE non writable) — prochain push redoublé" >&2
      echo "pushed package inventory ($n package(s), CHANGÉ) -> $HUB"
    else
      echo "warn: push packages échoué — nouvelle tentative au prochain run" >&2
    fi
    rm -f "$tmp"
  fi
elif command -v rpm >/dev/null 2>&1; then
  echo "rpm détecté : inventaire paquets non supporté pour l'instant (dpkg attendu) — vulns non poussées"
else
  echo "dpkg absent : inventaire paquets indisponible — vulns non poussées"
fi

# --- disk : push de l'occupation des partitions (df -P, lecture seule) ------
# Le hub alerte quand une partition franchit un seuil (défaut 85/95 % —
# WATCHTOWER_DISK_WARN_PCT / WATCHTOWER_DISK_CRIT_PCT côté hub).
# df -P = format POSIX stable ; on exclut les pseudo-filesystems (tmpfs,
# devtmpfs, overlay docker, loop de snaps…) : ils ne grossissent pas avec le
# système et ne sont pas actionnables. MÊME LISTE d'exclusions que
# hub/digest/digest.py (parse_df) — garder les deux en sync.
if command -v df >/dev/null 2>&1; then
  disk_entries=""
  n=0
  while IFS=$'\t' read -r fs size_kb used_kb avail_kb pct mount; do
    [ -z "$fs" ] && continue
    [ "$n" -gt 0 ] && disk_entries="$disk_entries,"
    disk_entries="$disk_entries{\"fs\":\"$(json_escape "$fs")\",\"mount\":\"$(json_escape "$mount")\",\"size_kb\":$size_kb,\"used_kb\":$used_kb,\"avail_kb\":$avail_kb,\"use_pct\":${pct%\%}}"
    n=$((n + 1))
  done < <(df -P 2>/dev/null | awk '
    NR > 1 {
      fs = $1
      if (fs ~ /^(tmpfs|devtmpfs|udev|none|shm|overlay)$/) next
      if (fs ~ /^\/dev\/loop[0-9]+$/) next
      mount = $6; for (i = 7; i <= NF; i++) mount = mount " " $i
      printf "%s\t%s\t%s\t%s\t%s\t%s\n", fs, $2, $3, $4, $5, mount
    }')
  push "disk" "$(printf '{"host":"%s","disks":[%s]}' "$(json_escape "$HOSTNAME")" "$disk_entries")"
  echo "pushed disk usage ($n partition(s)) -> $HUB"
fi
WT_COLLECT_EOF
sudo chmod 755 "$CLIENT_DIR/watchtower-collect.sh"
bash -n "$CLIENT_DIR/watchtower-collect.sh"
log "nouveau collecteur installé ($CLIENT_DIR/watchtower-collect.sh, syntaxe OK)"

# 6. timer systemd du collecteur (toutes les 15 min — état + paquets + disques)
#    (le collecteur n'est idempotent que S'il est planifié : sans timer, la
#    cible ne pousserait que son premier snapshot et la supervision stagnerait)
sudo tee /etc/systemd/system/watchtower-collect.service > /dev/null <<'WT_SVC_EOF'
[Unit]
Description=Watchtower cible — push état + inventaire paquets + disques au hub (lecture seule)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
# Le collecteur ne fait que LIRE (dpkg -l, df, systemctl is-active) et POUSSER
# son snapshot au hub avec son bearer token. Aucun scanner, aucun accès entrant.
# root : lecture de /etc/watchtower/agent.conf (mode 600, possédé par l'user
# ayant fait l'enrollment). Le chemin doit correspondre à WATCHTOWER_CLIENT_DIR
# (défaut /opt/watchtower/client) utilisé lors du déploiement.
ExecStart=/opt/watchtower/client/watchtower-collect.sh
User=root
NoNewPrivileges=true
ProtectHome=true
WT_SVC_EOF
sudo tee /etc/systemd/system/watchtower-collect.timer > /dev/null <<'WT_TIMER_EOF'
[Unit]
Description=Watchtower cible — collecteur périodique (toutes les 15 minutes)

[Timer]
# Premier run 2 min après le boot, puis toutes les 15 min.
# Persistent=true : si la VM était éteinte au moment d'un run, un rattrapage
# a lieu au démarrage (pas de lacune de supervision silencieuse).
OnBootSec=2min
OnUnitActiveSec=15min
AccuracySec=1min
Persistent=true

[Install]
WantedBy=timers.target
WT_TIMER_EOF
sudo systemctl daemon-reload
sudo systemctl enable --now watchtower-collect.timer
log "timer watchtower-collect actif (toutes les 15 min)"

# 7. premier run : l'inventaire paquets part vers le hub
sudo bash "$CLIENT_DIR/watchtower-collect.sh"
log "FIN — la cible pousse désormais état + inventaire + disques (toutes les 15 min, détection CVE côté hub)"
