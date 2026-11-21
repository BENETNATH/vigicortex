#!/usr/bin/env bash
# Watchtower — bootstrap one-shot d'une CIBLE (modèle push, sans scanner).
# Revision client embarquée : 08b8930 (repo BENETNATH/watchtower)
#
# AUCUN GitHub / AUCUN OAuth sur la cible : le script embarque les fichiers
# client (enroll, collect, alloy) et ne télécharge que le binaire PUBLIC
# Alloy (GitHub releases, sans auth).
#
# La cible ne porte AUCUN scanner de vulnérabilités : le collecteur pousse
# l'inventaire des paquets installés (dpkg, lecture seule) ; la détection
# des CVEs se fait entièrement côté hub (serveur Vuls local, DB CVE 15 Go).
#
# Usage (cible, utilisateur normal — un seul sudo demandé) :
#   1. nano ~/watchtower-bootstrap.sh  → coller tout ce contenu → Ctrl+O, Ctrl+X
#   2. bash -n ~/watchtower-bootstrap.sh          (contrôle syntaxe du paste)
#   3. bash ~/watchtower-bootstrap.sh
#      → le script vérifie que le hub répond (8790), DEMANDE le mot de passe
#        Loki du hub (saisie MASQUÉE, jamais dans l'historique ni en argument
#        de commande), vérifie que la gateway du hub l'accepte (HTTP 401 =
#        refus, jusqu'à 3 essais), puis demande le sudo unique et déroule
#        l'installation.
# (mot de passe = WATCHTOWER_LOKI_PASS dans /root/watchtower-hub-secrets.env
#  côté hub — un seul jeu de credentials gateway)
# En variable d'env (automatisation sans terminal), WATCHTOWER_GW_PASS le
# fournit sans prompt (il est alors vérifié de la même façon).
# Variante ssh depuis le hub, sans rien copier (le prompt se fait sur le
# terminal de la session ssh, via /dev/tty) :
#   ssh <user>@<cible> 'bash -s' < /opt/watchtower/client/watchtower-bootstrap.sh
#
# Étapes (côté cible) :
#   1. déploie le client dans /opt/watchtower/client (fichiers embarqués)
#   2. enrollment NON-INTERACTIF (tout ce qui est détecté est reporté)
#   3. installe le shipper de logs Alloy (opt-out en env)
#   4. timers systemd du collecteur ET du sync client (15 min) + premier push (smoke)
# Le script bloque sur « waiting for operator approval » tant que le hub
# n'a pas approuvé la demande ; le token est ensuite délivré et persisté.
set -euo pipefail

log()  { printf '\033[1;34m[wt-bootstrap]\033[0m %s\n' "$*" >&2; }
warn() { printf '\033[1;33m[wt-bootstrap:warn]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[wt-bootstrap:error]\033[0m %s\n' "$*" >&2; exit 1; }

# --------------------------- configuration (défauts) ------------------------
HUB_IP="${WATCHTOWER_HUB_IP:-192.168.122.224}"
ENROLL_PORT="${WATCHTOWER_ENROLL_PORT:-8790}"
GW_PORT="${WATCHTOWER_GW_PORT:-8792}"
GW_USER="${WATCHTOWER_GW_USER:-vuls}"
GW_PASS="${WATCHTOWER_GW_PASS:-}"
INSTALL_ALLOY="${WATCHTOWER_INSTALL_ALLOY:-1}"
CLIENT_DIR="${WATCHTOWER_CLIENT_DIR:-/opt/watchtower/client}"
# Terminal de saisie : /dev/tty en production (la variante ssh « bash -s »
# garde son terminal), surchargeable par WATCHTOWER_TTY pour les tests.
TTY="${WATCHTOWER_TTY:-/dev/tty}"
# Emplacement de la config agent (défaut standard ; surchargeable pour tests)
CONF="${WATCHTOWER_CONF:-/etc/watchtower/agent.conf}"

command -v curl >/dev/null 2>&1 || die "curl requis"
command -v systemctl >/dev/null 2>&1 || die "systemctl requis"

# ------------------------ préflight : hub joignable -------------------------
# Échouer tôt et lisiblement plutôt que de bloquer 1 h en « waiting for
# approval » : le port enrollment doit répondre avant tout le reste.
if ! curl -fsS --max-time 5 "http://${HUB_IP}:${ENROLL_PORT}/inventory" >/dev/null 2>&1; then
  die "hub injoignable sur ${HUB_IP}:${ENROLL_PORT} — vérifier le réseau labo (et que le hub est déployé, port 8790)"
fi
log "hub joignable (${HUB_IP}:${ENROLL_PORT})"

# ------------------- préflight : cible déjà enregistrée ? -------------------
# Un re-run (doute sur l'état, réinstallation) crée une NOUVELLE demande
# d'approval au hub : à confirmer explicitement.
if [[ -e "$CONF" ]]; then
  warn "cible déjà enregistrée ($CONF présent) — le re-run demandera une nouvelle approval au hub"
  if [[ "${WATCHTOWER_FORCE:-0}" != "1" ]]; then
    if [[ -r "$TTY" ]]; then
      exec 3<"$TTY"
      printf 'Continuer quand même ? [o/N] ' >&2
      IFS= read -r ans <&3
      exec 3>&-
      [[ "${ans:-}" =~ ^[oO] ]] || die "annulé par l'utilisateur"
      log "continuation confirmée — l'installation va écraser $CONF"
    else
      die "déjà enregistrée mais pas de terminal pour confirmer — supprimer $CONF manuellement si vous voulez réinitialiser"
    fi
  fi
fi

# ------------------ mot de passe Loki du hub (interactif) -------------------
# Demandé à la main (saisie MASQUÉE sur /dev/tty — jamais dans l'historique
# shell, jamais en argument de commande). Saisi, il est passé à sudo en
# VAR=*** (env, pas un argument : invisible dans ps, non conservé).
# Il est VÉRIFIÉ auprès de la gateway avant de continuer :
#   401        = mot de passe refusé (nouvel essai, max 3)
#   000/refus  = gateway injoignable (réseau)
#   autre code = credentials acceptés (la requête arrive bien chez Loki)
ask_gw_pass() {
  printf 'Mot de passe Loki du hub (WATCHTOWER_LOKI_PASS) : ' >&2
  IFS= read -r -s GW_PASS <&3 || die "lecture du terminal impossible"
  printf '\n' >&2
}

gw_status() { # → ok | 401 | unreachable
  local code
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 \
    -u "${GW_USER}:${GW_PASS}" -X POST -H 'Content-Type: application/json' \
    -d '{}' "http://${HUB_IP}:${GW_PORT}/loki/loki/api/v1/push" 2>/dev/null)" || code="000"
  case "${code}" in
    401) echo "401" ;;
    000) echo "unreachable" ;;
    *) echo "ok" ;;
  esac
}

verify_gw_pass() {
  local status
  status="$(gw_status)"
  if [[ "${status}" == "ok" ]]; then
    log "mot de passe Loki accepté par la gateway (${HUB_IP}:${GW_PORT})"
    return 0
  fi
  if [[ "${status}" == "unreachable" ]]; then
    die "gateway Loki injoignable sur ${HUB_IP}:${GW_PORT} — vérifier le réseau labo (port 8792)"
  fi
  return 1  # 401
}

attempt=1
if [[ -z "${GW_PASS}" ]]; then
  [[ -r "$TTY" ]] || die "mot de passe gateway non fourni et pas de terminal — relancer avec WATCHTOWER_GW_PASS='...' (= WATCHTOWER_LOKI_PASS dans /root/watchtower-hub-secrets.env côté hub)"
  # fd 3 ouvert UNE fois : chaque essai avance dans le terminal sans le
  # réinitialiser (vrai sur /dev/tty, et déterministe sur un fichier en test).
  exec 3<"$TTY" || die "ouverture du terminal impossible : $TTY"
  while :; do
    ask_gw_pass
    [[ -n "${GW_PASS}" ]] || die "saisie vide — relancer"
    if verify_gw_pass; then
      break
    fi
    if (( attempt >= 3 )); then
      die "mot de passe refusé (HTTP 401) après 3 essais — vérifier WATCHTOWER_LOKI_PASS dans /root/watchtower-hub-secrets.env côté hub"
    fi
    warn "mot de passe refusé (HTTP 401) — nouvel essai ($((attempt + 1))/3)"
    attempt=$((attempt + 1))
  done
  exec 3>&-
else
  verify_gw_pass || die "WATCHTOWER_GW_PASS non accepté par la gateway (HTTP 401) — vérifier la valeur (= WATCHTOWER_LOKI_PASS dans /root/watchtower-hub-secrets.env côté hub)"
fi

# ------- non-root : s'élever une seule fois via sudo (systemd, /etc) --------
# L'utilisateur normal collant le script n'a PAS besoin d'un compte root :
# un droit sudo classique suffit. Les variables sont passées EN ARGUMENTS de
# sudo (jamais via -E, que env_reset peut ignorer) ; rien n'est affiché ni
# conservé dans l'historique.
if [[ "${EUID}" -ne 0 ]]; then
  command -v sudo >/dev/null 2>&1 || die "utilisateur courant sans sudo — donner au user un accès sudo (ou lancer en root)"
  SRC="${BASH_SOURCE[0]:-$0}"
  [[ -f "${SRC}" ]] || die "en utilisateur normal le script doit être SAUVÉ DANS UN FICHIER (pas pipé) : nano ~/watchtower-bootstrap.sh → coller → bash ~/watchtower-bootstrap.sh"
  warn "reprise sous sudo (1 seule demande de mot de passe) : ${SRC}"
  exec sudo \
    WATCHTOWER_GW_PASS="${GW_PASS}" \
    WATCHTOWER_HUB_IP="${HUB_IP}" \
    WATCHTOWER_ENROLL_PORT="${ENROLL_PORT}" \
    WATCHTOWER_GW_PORT="${GW_PORT}" \
    WATCHTOWER_GW_USER="${GW_USER}" \
    WATCHTOWER_INSTALL_ALLOY="${INSTALL_ALLOY}" \
    WATCHTOWER_CLIENT_DIR="${CLIENT_DIR}" \
    WATCHTOWER_NONINTERACTIVE="${WATCHTOWER_NONINTERACTIVE:-}" \
    bash "${SRC}" "$@"
fi

[[ "${EUID}" -eq 0 ]] || die "root requis (sudo bash $0)"

# ------------------ 1. déploiement des fichiers client ----------------------
mkdir -p "${CLIENT_DIR}/alloy"

cat > "${CLIENT_DIR}/watchtower-enroll.sh" <<'WTBOOT_ENROLL_EOF'
#!/usr/bin/env bash
# watchtower-enroll.sh — enroll this VM to the watchtower hub (push model, read-only).
#
# What it does:
#   1. Detects what is on this host: OS info, systemd services, docker containers, log sources.
#   2. Interactively lets the operator choose what this VM will report (or non-interactive = all).
#   3. Enrolls with the hub (POST /enroll) -> becomes 'pending'.
#   4. Polls the hub until the operator approves it, then fetches the bearer token.
#   5. Persists the agent config and pushes the OS inventory as the first report.
#   6. Installs the periodic collector (systemd timer, every 15 min) if root.
#
# The hub holds NO credentials toward this host. This host pushes; it is never reached.
# A VM that is not approved can push nothing (its token is never issued).
set -euo pipefail

HUB="${WATCHTOWER_HUB:?set WATCHTOWER_HUB to the hub base URL (e.g. http://hub:8080)}"
LOKI_URL="${WATCHTOWER_LOKI_URL:-}"
LOKI_USER="${WATCHTOWER_LOKI_USER:-}"
LOKI_PASS="${WATCHTOWER_LOKI_PASS:-}"
NONINTERACTIVE="${WATCHTOWER_NONINTERACTIVE:-0}"
POLL_INTERVAL="${WATCHTOWER_POLL_INTERVAL:-5}"
POLL_TIMEOUT="${WATCHTOWER_POLL_TIMEOUT:-3600}"
CONF_DIR="${WATCHTOWER_CONF_DIR:-/etc/watchtower}"
HOSTNAME_VAL="${WATCHTOWER_HOSTNAME:-$(hostname 2>/dev/null || uname -n)}"

log()  { printf '\033[1;34m[watchtower]\033[0m %s\n' "$*" >&2; }
warn() { printf '\033[1;33m[watchtower:warn]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[watchtower:error]\033[0m %s\n' "$*" >&2; exit 1; }

command -v curl >/dev/null 2>&1 || die "curl is required"

# ---------- JSON helpers (dependency-free; the hub JSON shape is ours) ----------
json_get() {  # json_get '<json>' '<key>' -> string value ("" if absent)
  sed -n 's/.*"'"$2"'"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' <<<"$1" | head -n1
}
json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"; s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"; s="${s//$'\r'/\\r}"; s="${s//$'\t'/\\t}"
  printf '%s' "$s"
}
to_json_array() {  # stdin: newline list -> JSON array of strings on stdout
  local out="" line
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    [[ -n "$out" ]] && out+=", "
    out+="\"$(json_escape "$line")\""
  done
  printf '[%s]' "$out"
}

http() {  # http <method> <path> [json-body] -> body on stdout
  local method="$1" path="$2" body="${3:-}"
  if [[ -n "$body" ]]; then
    curl -fsS -X "$method" -H 'Content-Type: application/json' -d "$body" "$HUB$path"
  else
    curl -fsS -X "$method" "$HUB$path"
  fi
}

# ---------- detection (pure: emit text/JSON, no side effects) ----------
detect_os_info() {
  local pretty="" id="" ver="" kernel arch cpus
  if [[ -r /etc/os-release ]]; then
    pretty="$(. /etc/os-release && printf '%s' "${PRETTY_NAME:-unknown}")"
    id="$(. /etc/os-release && printf '%s' "${ID:-unknown}")"
    ver="$(. /etc/os-release && printf '%s' "${VERSION_ID:-}")"
  fi
  kernel="$(uname -r 2>/dev/null || echo unknown)"
  arch="$(uname -m 2>/dev/null || echo unknown)"
  cpus="$(nproc 2>/dev/null || echo 0)"
  printf '{"name":"%s","id":"%s","version":"%s","kernel":"%s","arch":"%s","cpus":%s}' \
    "$(json_escape "$pretty")" "$(json_escape "$id")" "$(json_escape "$ver")" \
    "$(json_escape "$kernel")" "$(json_escape "$arch")" "$cpus"
}
detect_services() {
  systemctl list-units --type=service --state=running --no-legend --no-pager 2>/dev/null \
    | awk '{print $1}' | sed 's/\.service$//' || true
}
detect_containers() {
  command -v docker >/dev/null 2>&1 || return 0
  docker ps --format '{{.Names}}' 2>/dev/null || true
}
detect_log_sources() {
  {
    printf 'journal\n'
    ls -1 /var/log/*.log 2>/dev/null || true
    if command -v docker >/dev/null 2>&1; then
      docker ps --format '{{.Names}}' 2>/dev/null | sed 's|^|docker:|; s|$|\.log|' || true
    fi
  } | sort -u
}

# ---------- interactive selection ----------
choose() {  # choose '<label>' ; reads newline list on stdin -> prints selected
  local label="$1"
  local items=()
  mapfile -t items
  local n=${#items[@]}
  [[ $n -eq 0 ]] && return 0
  if [[ "$NONINTERACTIVE" == "1" || ! -t 0 ]]; then
    printf '%s\n' "${items[@]}"
    return 0
  fi
  log "Found $n $label:"
  local i
  for i in "${!items[@]}"; do printf '  %2d) %s\n' "$((i + 1))" "${items[$i]}"; done
  local read
  read -r -p "  report all [a], none [n], or numbers (e.g. 1,3,5)? [a] " read
  read="${read:-a}"
  local out=()
  if [[ "$read" == "a" || -z "$read" ]]; then
    printf '%s\n' "${items[@]}"
  elif [[ "$read" == "n" ]]; then
    :
  else
    local IFS=','
    local pick
    for pick in $read; do
      local idx=$((pick - 1))
      if (( idx >= 0 && idx < n )); then out+=("${items[$idx]}"); fi
    done
    printf '%s\n' "${out[@]}"
  fi
}

# ---------- enrollment flow ----------
enroll() {
  local payload="$1"
  local resp
  resp="$(http POST /enroll "$payload")"
  local id
  id="$(json_get "$resp" id)"
  [[ -n "$id" ]] || die "enrollment failed: no id in response: $resp"
  printf '%s' "$id"
}

wait_for_approval() {  # wait_for_approval <id> -> prints token on approval; 1 on reject/timeout
  local id="$1"
  local deadline=$(( $(date +%s) + POLL_TIMEOUT ))
  log "Enrolled as $id — waiting for operator approval (timeout ${POLL_TIMEOUT}s)..."
  while :; do
    local resp
    if ! resp="$(http GET "/enroll/${id}/status" 2>/dev/null)"; then
      sleep "$POLL_INTERVAL"; continue
    fi
    local st
    st="$(json_get "$resp" status)"
    case "$st" in
      approved)
        local tok
        tok="$(json_get "$resp" token)"
        [[ -n "$tok" ]] || die "approved but no token in: $resp"
        printf '%s' "$tok"
        return 0
        ;;
      rejected)
        warn "Enrollment rejected by the operator."
        return 1
        ;;
    esac
    if (( $(date +%s) >= deadline )); then
      warn "Timed out waiting for approval (still: ${st:-pending})."
      return 1
    fi
    sleep "$POLL_INTERVAL"
  done
}

push_report() {  # push_report <token> <type> <json-data>
  local token="$1" type="$2" data="$3"
  local body
  body="$(printf '{"type":"%s","data":%s}' "$(json_escape "$type")" "$data")"
  curl -fsS -X POST -H 'Content-Type: application/json' -H "Authorization: Bearer $token" \
    -d "$body" "$HUB/report" >/dev/null
}

# ---------- log shipper (opt-in côté cible) ----------------------------------
# Installe le binaire Grafana Alloy (releases GitHub, arch native), génère la
# config depuis les sources sélectionnées (journal + fichiers + containers
# docker), et met en place le service systemd qui pousse vers le Loki du hub.
# Le shipper ne tient aucun secret : un endpoint de push, rien d'autre.
#
# Garde espace disque : l'extraction se fait dans un tmp (zip ~300 Mo + binaire
# ~600 Mo). Sur une cible avec un /tmp petit, l'ancienne extraction (mktemp
# bare, dans /tmp) échouait en « No space left on device » et désactivait les
# logs silencieusement. On vérifie donc AVANT (seuil préliminaire), EXACTEMENT
# après le téléchargement (taille décompressée), et à la DESTINATION finale,
# et on chiffre TOUJOURS l'échec (jamais d'échec silencieux).
#   - WT_ALLOY_MIN_FREE_KB : seuil préliminaire (KB, défaut 1200000 ≈ 1.2 Go)
#   - WT_ALLOY_BIN_DEST    : destination du binaire (défaut /usr/local/bin/alloy)

# space_free_kb <dir> : KB libres du filesystem portant <dir> (un seul df ;
# df localise son header — d'où tail -n1 ; les tests stubent df par un shim
# PATH qui respecte la signature `df -k --output=avail <dir>`).
space_free_kb() {
  df -k --output=avail "$1" 2>/dev/null | tail -n1 | tr -d '[:space:]'
}

# hum_kb <kb> : nombre lisible (Ko/Mo/Go) pour les messages chiffrés.
hum_kb() {
  local kb="${1:-}"
  [[ "$kb" =~ ^[0-9]+$ ]] || { printf '? Ko'; return 0; }
  if   (( kb >= 1048576 )); then awk -v k="$kb" 'BEGIN{printf "%.2f Go", k/1048576}'
  elif (( kb >= 1024 ));  then awk -v k="$kb" 'BEGIN{printf "%.0f Mo", k/1024}'
  else                          printf '%d Ko' "$kb"; fi
}

# alloy_zip_size_kb <zip> : taille DÉCOMPRESSÉE totale en KB (somme des
# file_size des membres, via zipfile — aucun réseau).
alloy_zip_size_kb() {
  python3 -c 'import sys, zipfile
print(sum(i.file_size for i in zipfile.ZipFile(sys.argv[1]).infolist()) // 1024)' "$1"
}

# alloy_pick_tmpdir : choisit le répertoire temporaire d'extraction (liste
# EXPLICITE et déterministe /tmp puis /var/tmp — $TMPDIR hors périmètre).
# Un candidat est éligible si mktemp -d y réussit ET si l'espace libre du
# filesystem le portant est >= WT_ALLOY_MIN_FREE_KB. Aucun candidat éligible :
#   - interactif (WATCHTOWER_NONINTERACTIVE != 1 + TTY lisible) : invite
#     l'opérateur SUR LE TTY — Entrée = désactiver les logs, ou un chemin
#     absolu (max 3 essais ; le chemin doit exister + passer mktemp + le seuil) ;
#   - non-interactif : dégradé immédiat.
# Émet le tmp choisi (stdout) ; renvoie 1 (dégradé chiffré) sinon.
alloy_pick_tmpdir() {
  local min_free="${WT_ALLOY_MIN_FREE_KB:-1200000}"
  [[ "$min_free" =~ ^[0-9]+$ ]] || min_free=1200000   # garde : seuil non numérique
  local cand tmp free detail
  detail=""
  for cand in /tmp /var/tmp; do
    tmp="$(mktemp -d "$cand/wt-alloy.XXXXXX" 2>/dev/null)" || continue
    free="$(space_free_kb "$cand" 2>/dev/null)" || free=""
    detail+="$cand=$(hum_kb "$free") "
    if [[ "$free" =~ ^[0-9]+$ ]] && (( free >= min_free )); then
      printf '%s\n' "$tmp"
      return 0
    fi
    rm -rf "$tmp"
  done
  detail="${detail% }"

  if [[ "${WATCHTOWER_NONINTERACTIVE:-0}" != "1" && -r "${WATCHTOWER_TTY:-/dev/tty}" ]]; then
    warn "espace insuffisant pour l'extraction alloy [$detail ; seuil $(hum_kb "$min_free")] — un autre emplacement reste possible"
    local tty="${WATCHTOWER_TTY:-/dev/tty}"
    exec 3<"$tty" || { warn "ouverture du terminal impossible ($tty) — logs désactivés [$detail]"; return 1; }
    local try path
    for (( try=1; try<=3; try++ )); do
      tmp=""
      printf "Entrée pour désactiver les logs, ou chemin absolu d'un autre répertoire : " >&2
      IFS= read -r path <&3 || path=""
      if [[ -z "$path" ]]; then
        exec 3>&-
        warn "logs désactivés (pas d'emplacement d'extraction suffisant : $detail)"
        return 1
      fi
      if [[ -d "$path" ]]; then
        tmp="$(mktemp -d "$path/wt-alloy.XXXXXX" 2>/dev/null)" || tmp=""
      fi
      if [[ -n "$tmp" && -d "$path" ]] && free="$(space_free_kb "$path" 2>/dev/null)" \
         && [[ "$free" =~ ^[0-9]+$ ]] && (( free >= min_free )); then
        exec 3>&-
        printf '%s\n' "$tmp"
        return 0
      fi
      if [[ -n "${tmp:-}" ]]; then rm -rf "$tmp"; fi
      warn "chemin non éligible : $path (essai $try/3) [$detail]"
    done
    exec 3>&-
    warn "3 essais épuisés — logs désactivés [$detail]"
    return 1
  fi

  warn "espace insuffisant pour l'extraction alloy [$detail ; seuil $(hum_kb "$min_free")] — logs désactivés (vuls/état restent actifs)"
  return 1
}

install_alloy() {
  command -v python3 >/dev/null 2>&1 || { warn "python3 requis pour l'installation alloy (extraction zip) — logs désactivés"; return 1; }
  local arch
  case "$(uname -m)" in
    x86_64)  arch="amd64" ;;
    aarch64) arch="arm64" ;;
    *) warn "arch non supportée pour alloy : $(uname -m) — logs désactivés"; return 1 ;;
  esac
  [[ -n "$LOKI_URL" ]] || { warn "WATCHTOWER_LOKI_URL non défini — logs désactivés (vuls/état restent actifs)"; return 1; }
  local bin_dest="${WT_ALLOY_BIN_DEST:-/usr/local/bin/alloy}"

  # §1 : répertoire temporaire d'extraction (liste explicite + espace vérifié
  # AVANT ; fallback interactif). Dégradé chiffré si aucun emplacement ne passe.
  local tmp
  if ! tmp="$(alloy_pick_tmpdir)"; then
    return 1
  fi
  log "utilisation de $tmp pour l'extraction alloy"

  local url
  url="$(curl -fsS https://api.github.com/repos/grafana/alloy/releases/latest \
    | sed -n 's/.*"browser_download_url": *"\([^"]*alloy-linux-'$arch'\.zip\)".*/\1/p' | head -n1)"
  [[ -n "$url" ]] || { warn "binaire alloy ($arch) introuvable dans les releases — logs désactivés"; rm -rf "$tmp"; return 1; }

  if ! curl -fsSL "$url" -o "$tmp/alloy.zip"; then
    warn "téléchargement alloy échoué — logs désactivés"
    rm -rf "$tmp"; return 1
  fi

  # §2 : vérification EXACTE après téléchargement — la taille décompressée du
  # zip (somme des membres) + 10 % de marge doit tenir dans l'espace libre du
  # tmp. Filet contre les releases futures qui grossiraient au-delà du seuil
  # préliminaire de §1.
  local zip_kb avail needed
  zip_kb="$(alloy_zip_size_kb "$tmp/alloy.zip" 2>/dev/null)" || zip_kb=""
  avail="$(space_free_kb "$tmp" 2>/dev/null)" || avail=""
  if ! [[ "$zip_kb" =~ ^[0-9]+$ ]] || ! [[ "$avail" =~ ^[0-9]+$ ]]; then
    warn "impossible de mesurer l'espace / la taille décompressée pour alloy — logs désactivés"
    rm -rf "$tmp"; return 1
  fi
  needed=$(( zip_kb * 11 / 10 ))
  if (( avail < needed )); then
    warn "espace insuffisant pour l'extraction alloy : $(hum_kb "$avail") dispo / $(hum_kb "$needed") requis (besoin : $(hum_kb "$zip_kb") décompressé + 10 %) — logs désactivés"
    rm -rf "$tmp"; return 1
  fi

  if ! python3 -m zipfile -e "$tmp/alloy.zip" "$tmp/"; then
    warn "extraction alloy échouée — logs désactivés"
    rm -rf "$tmp"; return 1
  fi
  local bin
  bin="$(find "$tmp" -name "alloy-linux-$arch" -type f | head -n1)"
  [[ -n "$bin" ]] || bin="$(find "$tmp" -name 'alloy*' -type f | head -n1)"
  [[ -n "$bin" ]] || { warn "binaire alloy absent de l'archive — logs désactivés"; rm -rf "$tmp"; return 1; }

  # §3 : destination finale (WT_ALLOY_BIN_DEST) — l'espace libre du filesystem
  # qui porte le répertoire de destination doit tenir le binaire + 10 %.
  local bin_bytes bin_kb dest_dir dest_free needed3
  bin_bytes="$(stat -c %s "$bin" 2>/dev/null || echo 0)"; bin_bytes="${bin_bytes//[!0-9]/}"; [[ "$bin_bytes" =~ ^[0-9]+$ ]] || bin_bytes=0
  bin_kb=$(( bin_bytes / 1024 ))
  dest_dir="$(dirname "$bin_dest")"
  dest_free="$(space_free_kb "$dest_dir" 2>/dev/null)" || dest_free=""
  if ! [[ "$dest_free" =~ ^[0-9]+$ ]]; then
    warn "impossible de mesurer l'espace de la destination $bin_dest — logs désactivés"
    rm -rf "$tmp"; return 1
  fi
  needed3=$(( bin_kb * 11 / 10 ))
  if (( dest_free < needed3 )); then
    warn "espace insuffisant à la destination $bin_dest : $(hum_kb "$dest_free") dispo / $(hum_kb "$needed3") requis (binaire $(hum_kb "$bin_kb") + 10 %) — logs désactivés"
    rm -rf "$tmp"; return 1
  fi

  if ! install -m 755 "$bin" "$bin_dest"; then
    warn "installation de $bin_dest a échoué — logs désactivés"
    rm -rf "$tmp"; return 1
  fi
  rm -rf "$tmp"
  log "alloy installé : $(alloy --version 2>/dev/null | head -n1 || echo ok)"

  # Instruction : log-sources.conf (une source par ligne, éditable à la main).
  # Formats : journal | /chemin (GLOB ok) | app:/chemin | docker:<conteneur>
  # C'est le fichier à éditer pour ajouter des répertoires de logs ; le module
  # gen_alloy.py (même dossier que ce script) en régénère alloy.hcl.
  local src_dir
  src_dir="$(dirname "$(readlink -f "$0")")"
  mkdir -p "$CONF_DIR"
  {
    echo "# Watchtower — sources de logs à surveiller (une par ligne ; # = commentaire)"
    echo "#   journal            -> journal systemd"
    echo "#   /chemin            -> fichier de log (GLOB ok : /var/log/app/*.log)"
    echo "#   app:/chemin        -> idem + label Loki app=\"app\""
    echo "#   docker:<conteneur> -> logs d'un conteneur docker"
    local entry dn
    while IFS= read -r entry; do
      [[ -z "$entry" ]] && continue
      case "$entry" in
        journal)  echo "journal" ;;
        docker:*) dn="${entry#docker:}"; echo "docker:${dn%.log}" ;;
        *)        echo "$entry" ;;
      esac
    done <<<"$sel_logs"
  } > "$CONF_DIR/log-sources.conf"
  chmod 644 "$CONF_DIR/log-sources.conf"

  # Le générateur doit être présent AVANT de tenter quoi que ce soit : sans
  # lui, la redirection ci-dessous créerait un alloy.hcl vide (silencieux).
  [[ -f "$src_dir/alloy/gen_alloy.py" ]] || {
    warn "générateur alloy absent ($src_dir/alloy/gen_alloy.py) — logs désactivés"
    rm -rf "$tmp"; return 1
  }

  # Génère alloy.hcl depuis l'instruction (module gen_alloy.py)
  if ! python3 "$src_dir/alloy/gen_alloy.py" generate "$CONF_DIR/log-sources.conf" \
    --host "$HOSTNAME_VAL" --loki-url "$LOKI_URL" --loki-user "$LOKI_USER" --loki-pass "$LOKI_PASS" \
    > "$CONF_DIR/alloy.hcl"; then
    rm -f "$CONF_DIR/alloy.hcl"
    warn "génération de alloy.hcl échouée — logs désactivés"
    rm -rf "$tmp"; return 1
  fi
  log "log-sources.conf + alloy.hcl générés ($CONF_DIR/)"

  # systemd (root requis pour journal + socket docker)
  if [[ "$EUID" != "0" ]]; then
    warn "alloy installé mais service systemd non activé (root requis) — les logs ne seront pas poussés"
    return 1
  fi
  install -m 644 "$(dirname "$(readlink -f "$0")")/alloy/watchtower-alloy.service" /etc/systemd/system/watchtower-alloy.service
  systemctl daemon-reload
  systemctl enable --now watchtower-alloy
  sleep 2
  # Détail du message : dérivé de la sélection log sources (fichiers = entrées
  # ^/ ou ^app:, containers = entrées ^docker:). Sous set -u, grep ne doit pas
  # couper le run : chaque appel est gardé par « || true ».
  local log_files log_dockers
  log_files="$(grep -E '^(/|app:)' <<<"$sel_logs" || true)"
  log_dockers="$(grep -E '^docker:' <<<"$sel_logs" || true)"
  if systemctl is-active --quiet watchtower-alloy; then
    log "shipper logs actif : journal$( [[ -n "$log_files" ]] && echo " + fichiers" )$( [[ -n "$log_dockers" ]] && echo " + containers" ) -> $LOKI_URL"
  else
    warn "service watchtower-alloy pas actif : $(systemctl status watchtower-alloy --no-pager -l | tail -n2)"
    return 1
  fi
}

# ---------- collecteur périodique (timer systemd) ---------------------------
# Le collecteur (read-only sur la cible) pousse état + inventaire paquets +
# disques au hub. Les unités voyagent avec le client (même répertoire que ce
# script) ; leur installation demande root (systemd), sinon avertissement.
install_collect_timer() {
  local src_dir
  src_dir="$(dirname "$(readlink -f "$0")")"
  command -v systemctl >/dev/null 2>&1 || {
    warn "systemd absent sur cette cible — planifier le collecteur manuellement (cron */15 : $src_dir/watchtower-collect.sh)"
    return 0
  }
  if [[ "$EUID" != "0" ]]; then
    warn "timer du collecteur non installé (root requis) : sudo install -m 644 ${src_dir}/watchtower-collect.{service,timer} /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl enable --now watchtower-collect.timer"
    return 0
  fi
  install -m 644 "$src_dir/watchtower-collect.service" /etc/systemd/system/watchtower-collect.service
  install -m 644 "$src_dir/watchtower-collect.timer" /etc/systemd/system/watchtower-collect.timer
  systemctl daemon-reload
  systemctl enable --now watchtower-collect.timer
  if systemctl is-active --quiet watchtower-collect.timer; then
    log "collecteur planifié : watchtower-collect.timer (toutes les 15 min — état + paquets + disques)"
  else
    warn "timer du collecteur pas actif : $(systemctl status watchtower-collect.timer --no-pager -l | tail -n2)"
  fi
}

# ---------- mise à jour auto du client (timer systemd) ---------------------
# Le client se met à jour seul : à chaque run, la cible tire l'empreinte du
# client du hub (GET /client/manifest, token), et ne télécharge QUE les
# fichiers changés (hashes vérifiés, swap atomique, lastgood conservé).
# Un run sans changement est quasi gratuit (un manifeste de ~2 Ko).
install_sync_timer() {
  local src_dir
  src_dir="$(dirname "$(readlink -f "$0")")"
  command -v systemctl >/dev/null 2>&1 || {
    warn "systemd absent sur cette cible — planifier le sync manuellement (cron */15 : $src_dir/watchtower-sync.sh)"
    return 0
  }
  if [[ "$EUID" != "0" ]]; then
    warn "timer de sync non installé (root requis) : sudo install -m 644 ${src_dir}/watchtower-sync.{service,timer} /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl enable --now watchtower-sync.timer"
    return 0
  fi
  install -m 644 "$src_dir/watchtower-sync.service" /etc/systemd/system/watchtower-sync.service
  install -m 644 "$src_dir/watchtower-sync.timer" /etc/systemd/system/watchtower-sync.timer
  systemctl daemon-reload
  systemctl enable --now watchtower-sync.timer
  if systemctl is-active --quiet watchtower-sync.timer; then
    log "sync client planifié : watchtower-sync.timer (toutes les 15 min — mise à jour auto du client)"
  else
    warn "timer de sync pas actif : $(systemctl status watchtower-sync.timer --no-pager -l | tail -n2)"
  fi
}

# ---------- main ----------
main() {
  log "Enrolling host '$HOSTNAME_VAL' to $HUB"

  # 1. detect
  local os_info services containers logs
  os_info="$(detect_os_info)"
  log "OS: $os_info"
  mapfile -t services < <(detect_services)
  mapfile -t containers < <(detect_containers)
  mapfile -t logs < <(detect_log_sources)

  # 2. interactive selection
  local sel_services sel_containers sel_logs
  sel_services="$(choose "services" < <(printf '%s\n' "${services[@]}"))"
  sel_containers="$(choose "containers" < <(printf '%s\n' "${containers[@]}"))"
  sel_logs="$(choose "log sources" < <(printf '%s\n' "${logs[@]}"))"

  local arr_services arr_containers arr_logs
  arr_services="$(to_json_array <<<"$sel_services")"
  arr_containers="$(to_json_array <<<"$sel_containers")"
  arr_logs="$(to_json_array <<<"$sel_logs")"

  # 2b. log shipper Alloy (opt-in) : journal + fichiers + containers -> Loki hub
  local do_alloy=0
  if [[ "${WATCHTOWER_INSTALL_ALLOY:-0}" == "1" ]]; then
    do_alloy=1
  elif [[ "$NONINTERACTIVE" != "1" && -t 0 ]]; then
    read -r -p "  installer le shipper de logs (Alloy) sur cette cible ? [o/N] " ans
    [[ "${ans:-}" =~ ^[oO] ]] && do_alloy=1
  fi
  if [[ "$do_alloy" == "1" ]]; then
    install_alloy || warn "Alloy non opérationnel (les logs ne seront pas poussés par cette cible)"
  fi

  local ip
  ip="$(hostname -I 2>/dev/null | awk '{print $1}')"

  # 3. build + send enrollment
  local payload
  payload="$(printf '{"hostname":"%s","ip":"%s","os_info":%s,"services":%s,"containers":%s,"logs":%s,"propose":{"services":%s,"containers":%s,"logs":%s}}' \
    "$(json_escape "$HOSTNAME_VAL")" "$(json_escape "$ip")" "$os_info" \
    "$arr_services" "$arr_containers" "$arr_logs" \
    "$arr_services" "$arr_containers" "$arr_logs")"

  local eid
  eid="$(enroll "$payload")"

  # 4. wait for approval -> token
  local token
  token="$(wait_for_approval "$eid")" || die "not approved; nothing to do"
  log "Approved. Token received."

  # 5. persist config + push OS inventory
  mkdir -p "$CONF_DIR"
  cat > "$CONF_DIR/agent.conf" <<EOF
HUB="$HUB"
HOSTNAME="$HOSTNAME_VAL"
TOKEN="$token"
LOKI_URL="$LOKI_URL"
LOKI_USER="$LOKI_USER"
LOKI_PASS="$LOKI_PASS"
SERVICES_JSON='$arr_services'
CONTAINERS_JSON='$arr_containers'
LOGS_JSON='$arr_logs'
EOF
  chmod 600 "$CONF_DIR/agent.conf"
  log "Agent config written to $CONF_DIR/agent.conf (mode 600)"

  push_report "$token" "os" "$(printf '{"os":%s,"services":%s,"containers":%s,"logs":%s}' "$os_info" "$arr_services" "$arr_containers" "$arr_logs")"
  log "Pushed inventory (type=os: os + services + containers + logs)."

  # 6. collecteur périodique (état + paquets + disques → hub, toutes les 15 min)
  install_collect_timer

  # 7. mise à jour auto du client depuis le hub (toutes les 15 min, pull)
  install_sync_timer

  log "Done. This host now reports to $HUB."
}

main "$@"
WTBOOT_ENROLL_EOF

cat > "${CLIENT_DIR}/watchtower-collect.sh" <<'WTBOOT_COLLECT_EOF'
#!/usr/bin/env bash
# Watchtower client collector — gathers service state + installed package
# inventory (dpkg) + disk usage + perf (load/mémoire) + drift (ports,
# containers) and pushes it to the hub (systemd timer, 15 min).
# Bande passante maîtrisée — CHANGE-ONLY partout (même règle côté hub pour
# l'historique) :
#   - packages (~25 Ko) : push UNIQUEMENT si l'inventaire a changé ;
#   - state/disk/ports/containers : push UNIQUEMENT si le contenu a changé
#     (disk quantifié au % — used_kb bouge à chaque run, le % est le signal) ;
#   - metrics (load/mémoire/reboot-required, ~200 o) : poussé à CHAQUE run —
#   la charge est volatile, un change-only masquerait les pics.
# L'empreinte SHA-256 locale ($CONF_DIR/<type>.fingerprint) est mise à jour
# UNIQUEMENT après un push réussi (sinon le prochain run réessaie).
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

# push_change_only <type> <fichier-json> <fingerprint-key> <empreinte>
# Même contrat que la section packages : compare l'empreinte du payload à la
# dernière poussée ($CONF_DIR/<key>.fingerprint), pousse seulement si
# différent, et ne sauvegarde l'empreinte qu'après un push RÉUSSI.
push_change_only() {
  local type="$1" file="$2" fp_key="$3" fp="$4"
  local fp_file="$CONF_DIR/${fp_key}.fingerprint"
  if [[ -f "$fp_file" ]] && [[ "$(cat "$fp_file" 2>/dev/null)" == "$fp" ]]; then
    echo "$type: inchangé — pas de push (change-only)"
    return 0
  fi
  if push_file "$type" "$file"; then
    printf '%s\n' "$fp" >"$fp_file" 2>/dev/null \
      || echo "warn: empreinte non sauvegardée ($fp_file) — prochain push redoublé" >&2
    echo "pushed $type (CHANGÉ) -> $HUB"
  else
    echo "warn: push $type échoué — nouvelle tentative au prochain run" >&2
  fi
}

fingerprint_of() { # fingerprint_of <fichier>
  "$PY" -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"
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


# Unités systemd en échec (pas seulement les services SUIVIS : un service
# tombé que personne n'a mis dans la liste resterait invisible sinon).
failed_entries=""
nf=0
if command -v systemctl >/dev/null 2>&1; then
  while IFS= read -r unit; do
    [ -z "$unit" ] && continue
    [ "$nf" -gt 0 ] && failed_entries="$failed_entries,"
    failed_entries="$failed_entries\"$(json_escape "$unit")\""
    nf=$((nf + 1))
  done < <(systemctl --failed --no-legend 2>/dev/null | awk '{print $1}')
fi

STATE_JSON="$(printf '{"host":"%s","services":[%s],"failed_units":[%s]}' \
  "$(json_escape "$HOSTNAME")" "$state_entries" "$failed_entries")"
state_tmp="$(mktemp)"; printf '%s' "$STATE_JSON" >"$state_tmp"
push_change_only "state" "$state_tmp" "state" "$(fingerprint_of "$state_tmp")"
rm -f "$state_tmp"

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
  DISK_JSON="$(printf '{"host":"%s","disks":[%s]}' "$(json_escape "$HOSTNAME")" "$disk_entries")"
  disk_tmp="$(mktemp)"; printf '%s' "$DISK_JSON" >"$disk_tmp"
  # Empreinte QUANTIFIÉE (mount + use_pct) : used_kb/avail_kb bougent à chaque
  # run sans être actionnables — le % est le signal d'alerte, pas l'octet.
  disk_fp="$(printf '%s' "$DISK_JSON" | "$PY" -c '
import json, hashlib, sys
d = json.load(sys.stdin)
q = sorted((x["mount"], x["use_pct"]) for x in d.get("disks", []))
print(hashlib.sha256(repr(q).encode()).hexdigest())')"
  push_change_only "disk" "$disk_tmp" "disk" "$disk_fp"
  rm -f "$disk_tmp"
fi

# --- metrics : charge + mémoire + nb cœurs + reboot-required + boot (chaque run)
# ~200 octets, poussé à CHAQUE run : la charge est volatile, un change-only
# masquerait les pics. Le hub déduplique l'historique de son côté.
METRICS_JSON="?"
if [ -r /proc/loadavg ] && [ -r /proc/meminfo ]; then
  METRICS_JSON="$("$PY" - <<'MEOF'
import json
def rd(path):
    out = {}
    for line in open(path):
        k, _, v = line.partition(":")
        out[k.strip()] = v.strip()
    return out
la = open("/proc/loadavg").read().split()
mem = rd("/proc/meminfo")
swap = rd("/proc/meminfo")
def kb(v):
    try:
        return int(v.split()[0])
    except Exception:
        return None
m = {
    "load1": float(la[0]), "load5": float(la[1]), "load15": float(la[2]),
    "mem_total_kb": kb(mem.get("MemTotal", "")),
    "mem_avail_kb": kb(mem.get("MemAvailable", "")),
    "swap_total_kb": kb(swap.get("SwapTotal", "")),
    "swap_free_kb": kb(swap.get("SwapFree", "")),
}
import os, subprocess
m["nproc"] = os.cpu_count()  # nb cœurs → seuils charge côté hub (2×/4×)
try:
    m["boot_at"] = subprocess.run(["uptime", "-s"], capture_output=True,
                                  text=True, timeout=5).stdout.strip() or None
except Exception:
    m["boot_at"] = None
# Debian/Ubuntu : drapeau posé par un upgrade kernel (needrestart/unattended).
m["reboot_required"] = os.path.exists("/var/run/reboot-required")
try:
    m["reboot_required_pkgs"] = len(open("/var/run/reboot-required.pkgs").read().split())
except Exception:
    m["reboot_required_pkgs"] = None
print(json.dumps(m))
MEOF
)" && push "metrics" "$(printf '{"host":"%s","metrics":%s}' "$(json_escape "$HOSTNAME")" "$METRICS_JSON")" \
  && echo "pushed metrics -> $HUB" \
  || echo "warn: push metrics échoué — nouvelle tentative au prochain run" >&2
fi

# --- ports : dérive de configuration (change-only) ----------------------------
# Un service qui apparaît en écoute sans décision = signal d'attaque ou
# d'oubli. push UNIQUEMENT si l'ensemble des ports a changé.
if command -v ss >/dev/null 2>&1; then
  PORTS_JSON="$(ss -tlnp 2>/dev/null | awk 'NR>1 {
    n = split($4, a, ":"); port = a[n]
    if (port !~ /^[0-9]+$/) next
    proc = ""
    for (i = 5; i <= NF; i++) proc = proc " " $i
    print port "|" proc
  }' | sort -u | "$PY" -c '
import json, sys
rows = []
for line in sys.stdin:
    port, _, proc = line.strip().partition("|")
    if not port:
        continue
    rows.append({"port": int(port), "proc": proc.strip()[:120]})
print(json.dumps({"ports": rows}))')"
  if [ -n "$PORTS_JSON" ]; then
    ports_tmp="$(mktemp)"
    printf '{"host":"%s","ports":%s}' "$(json_escape "$HOSTNAME")" "$(printf '%s' "$PORTS_JSON" | "$PY" -c 'import json,sys; d=json.load(sys.stdin); print(json.dumps(d["ports"]))')" >"$ports_tmp"
    push_change_only "ports" "$ports_tmp" "ports" "$(fingerprint_of "$ports_tmp")"
    rm -f "$ports_tmp"
  fi
fi

# --- containers : inventaire docker (change-only) -----------------------------
# Les logs docker remontent déjà via Alloy ; ici c'est CE QUI TOURNE
# (image:tag) — l'entrée du futur palier Trivy (D15).
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  ct_json="$(docker ps --format '{{.Names}}	{{.Image}}	{{.Status}}' 2>/dev/null | "$PY" -c '
import json, sys
rows = []
for line in sys.stdin:
    parts = line.rstrip("\n").split("\t")
    if len(parts) == 3:
        rows.append({"name": parts[0], "image": parts[1], "status": parts[2]})
print(json.dumps({"containers": rows}))')"
  if [ -n "$ct_json" ]; then
    ct_tmp="$(mktemp)"
    printf '{"host":"%s","containers":%s}' "$(json_escape "$HOSTNAME")" "$(printf '%s' "$ct_json" | "$PY" -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["containers"]))')" >"$ct_tmp"
    push_change_only "containers" "$ct_tmp" "containers" "$(fingerprint_of "$ct_tmp")"
    rm -f "$ct_tmp"
  fi
fi
WTBOOT_COLLECT_EOF

cat > "${CLIENT_DIR}/watchtower-collect.service" <<'WTBOOT_COLLECT_SVC_EOF'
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
WTBOOT_COLLECT_SVC_EOF

cat > "${CLIENT_DIR}/watchtower-collect.timer" <<'WTBOOT_COLLECT_TIMER_EOF'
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
WTBOOT_COLLECT_TIMER_EOF

cat > "${CLIENT_DIR}/watchtower-sync.sh" <<'WTBOOT_SYNC_EOF'
#!/usr/bin/env bash
# watchtower-sync.sh — cible : mise à jour automatique du client depuis le hub.
#
# Exécuté par le timer watchtower-sync (toutes les 15 min, root) :
#   1. GET $HUB/client/manifest  (Bearer token) — rev de l'arbre + sha/size/mode
#      par fichier ;
#   2. si rev == dernier rev appliqué -> rien à faire (zéro téléchargement) ;
#   3. sinon : téléchargement CHANGE-ONLY des fichiers nouveaux/modifiés,
#      vérification sha256 fichier par fichier, snapshot de l'arbre courant
#      dans $CONF_DIR/client-lastgood (rollback manuel), installation atomique
#      (tmp + mv : le script en cours d'exécution garde son propre inode),
#      suppression des fichiers sortis de l'arbre, écriture de l'état de sync
#      UNIQUEMENT après succès.
#
# Le hub reste push-only : cette cible ne fait que TIRER (aucune connexion
# entrante, le token est requis et l'arbre client ne contient aucun secret —
# les credentials vivent dans agent.conf, par cible).
#
# Une panne (hub injoignable, hash inattendu, fichier indisponible) est
# TOUJOURS non fatale : avertissement + nouvel essai au run suivant. Le push
# de données (watchtower-collect) est un service séparé et n'est jamais
# bloqué par un souci de sync.
#
# Sandbox/test : WATCHTOWER_CONF_DIR / WATCHTOWER_CLIENT_DIR redirigent les
# chemins ; le script ne demande jamais de mot de passe.
set -uo pipefail

log()  { printf '[wt-sync] %s\n' "$*"; }
warn() { printf '[wt-sync:warn] %s\n' "$*" >&2; }

CONF_DIR="${WATCHTOWER_CONF_DIR:-/etc/watchtower}"
CLIENT_DIR="${WATCHTOWER_CLIENT_DIR:-/opt/watchtower/client}"
AGENT_CONF="$CONF_DIR/agent.conf"
STATE="$CONF_DIR/client-sync.state"
LASTGOOD="$CONF_DIR/client-lastgood"
STAGE="$CONF_DIR/client-sync-stage"

[ -r "$AGENT_CONF" ] || { warn "agent.conf absent — sync ignoré (cible enrôlée ?)"; exit 0; }
# shellcheck disable=SC1090
source "$AGENT_CONF"
: "${HUB:?HUB manquant dans $AGENT_CONF}"
: "${TOKEN:?TOKEN manquant dans $AGENT_CONF}"

# --- 1. manifeste ---------------------------------------------------------------
tmp_manifest="$(mktemp)"
trap 'rm -f "$tmp_manifest"' EXIT

fetch_manifest() {
  local i
  for i in 1 2 3; do
    curl -fsS --max-time 60 -H "Authorization: Bearer ${TOKEN}" \
      "$HUB/client/manifest" -o "$tmp_manifest" && return 0
    warn "manifeste indisponible (tentative $i/3)"; sleep $((i * 5))
  done
  return 1
}

if ! fetch_manifest; then
  warn "hub injoignable ($HUB) — nouvelle tentative au run suivant"
  exit 0
fi

manifest_rev="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["rev"])' \
  "$tmp_manifest" 2>/dev/null)" \
  || { warn "manifeste invalide (réponse du hub non conforme — le hub est-il à jour ?)"; exit 0; }

# --- 2. déjà à jour ? -------------------------------------------------------------
state_rev=""
[[ -f "$STATE" ]] && state_rev="$(head -n1 "$STATE")"
if [[ "$state_rev" == "$manifest_rev" ]]; then
  log "client à jour (rev ${manifest_rev:0:12})"
  exit 0
fi

# Hashs de l'état précédent : sha<TAB>relpath
declare -A old_hash=()
if [[ -f "$STATE" ]]; then
  while IFS=$'\t' read -r h p; do
    [[ -n "$h" && -n "$p" ]] && old_hash["$p"]="$h"
  done < <(tail -n +2 "$STATE")
fi

# Manifeste -> TSV : relpath<TAB>sha<TAB>size<TAB>mode
manifest_tsv="$(python3 - "$tmp_manifest" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
for rel, meta in sorted(d["files"].items()):
    print("%s\t%s\t%s\t%s" % (rel, meta["sha256"], meta["size"], meta["mode"]))
PY
)" || { warn "parsing du manifeste impossible"; exit 0; }
[[ -n "$manifest_tsv" ]] || { warn "manifeste vide du hub — rien à synchroniser"; exit 0; }

# --- 3. staging des fichiers nouveaux/modifiés (change-only) ---------------------
declare -A new_hash=()
rm -rf "$STAGE"; mkdir -p "$STAGE"
# résidu d'une installation interrompue (tmp + mv est atomique, mais si le
# process est mort entre cp et mv, un .install.* orphelin reste)
find "$CLIENT_DIR" -maxdepth 10 -name '.install.*' -delete 2>/dev/null || true
n_down=0
while IFS=$'\t' read -r rel sha size mode; do
  [[ -z "$rel" ]] && continue
  new_hash["$rel"]="$sha"
  # inchangé par rapport à l'état précédent ET présent -> laissé en place,
  # mais le MODE converge toujours vers celui du manifeste (filet : un mode
  # erroné côté cible se répare au run suivant sans re-téléchargement —
  # incident 17/11 : collect.sh 0644 -> systemd 203/EXEC).
  if [[ "${old_hash[$rel]:-}" == "$sha" && -f "$CLIENT_DIR/$rel" ]]; then
    chmod "$mode" "$CLIENT_DIR/$rel" 2>/dev/null || true
    continue
  fi
  dest="$STAGE/$rel"
  mkdir -p "$(dirname "$dest")"
  ok=0
  for i in 1 2 3; do
    if curl -fsS --max-time 60 -G -H "Authorization: Bearer ${TOKEN}" \
      --data-urlencode "path=$rel" "$HUB/client/file" -o "$dest" 2>/dev/null; then
      got="$(sha256sum "$dest" | awk '{print $1}')"
      [[ "$got" == "$sha" ]] && { ok=1; break; }
      warn "hash inattendu pour $rel (tentative $i/3) — re-téléchargement"
    else
      warn "téléchargement de $rel impossible (tentative $i/3)"
    fi
    rm -f "$dest"; sleep $((i * 5))
  done
  if [[ "$ok" != "1" ]]; then
    warn "abandon de la mise à jour : $rel introuvable au hash attendu (état précédent conservé)"
    rm -rf "$STAGE"
    exit 0
  fi
  n_down=$((n_down + 1))
done <<< "$manifest_tsv"

# --- 4. snapshot lastgood (arbre courant, pour rollback manuel) ------------------
if [[ -d "$LASTGOOD" ]]; then rm -rf "$LASTGOOD"; fi
mkdir -p "$LASTGOOD"
cp -a "$CLIENT_DIR/." "$LASTGOOD" 2>/dev/null || warn "snapshot lastgood impossible (non bloquant)"

# --- 5. installation atomique (tmp + rename sur le même fs) ---------------------
n_applied=0
collect_changed=0
sync_self_changed=0
while IFS=$'\t' read -r rel sha size mode; do
  [[ -z "$rel" ]] && continue
  [[ -f "$STAGE/$rel" ]] || continue
  mkdir -p "$(dirname "$CLIENT_DIR/$rel")"
  tmpf="$(mktemp "$CLIENT_DIR/.install.XXXXXX")"
  cp -p "$STAGE/$rel" "$tmpf"
  chmod "$mode" "$tmpf"
  mv -f "$tmpf" "$CLIENT_DIR/$rel"
  n_applied=$((n_applied + 1))
  [[ "$rel" == "watchtower-collect.sh" ]] && collect_changed=1
  [[ "$rel" == "watchtower-sync.sh" ]] && sync_self_changed=1
done <<< "$manifest_tsv"

# Fichiers sortis de l'arbre (présents dans l'ancien état, plus dans le manifeste)
if [[ ${#old_hash[@]} -gt 0 ]]; then
  while IFS= read -r rel; do
    [[ -z "$rel" ]] && continue
    [[ -n "${new_hash[$rel]:-}" ]] && continue
    if rm -f "$CLIENT_DIR/$rel"; then
      log "supprimé $rel (sorti de l'arbre client)"
    fi
  done < <(printf '%s\n' "${!old_hash[@]}")
fi

# --- 6. état de sync (UNIQUEMENT après un apply réussi) --------------------------
{
  echo "$manifest_rev"
  while IFS=$'\t' read -r rel sha size mode; do
    [[ -z "$rel" ]] && continue
    printf '%s\t%s\n' "$sha" "$rel"
  done <<< "$manifest_tsv"
} > "$STATE.tmp" && mv "$STATE.tmp" "$STATE"

# --- 7. redémarrage ciblé ---------------------------------------------------------
# Le collecteur tourne depuis le timer watchtower-collect ; si son script a
# changé, il repart avec la nouvelle version (le run en cours, lui, a déjà
# chargé l'ancienne — un rename ne touche pas l'inode ouvert).
if [[ "$collect_changed" == "1" ]] && command -v systemctl >/dev/null 2>&1; then
  if systemctl list-unit-files 2>/dev/null | grep -q '^watchtower-collect\.service'; then
    systemctl restart watchtower-collect 2>/dev/null \
      && log "collecteur redémarré (script mis à jour)" \
      || warn "impossible de redémarrer watchtower-collect (nouvelle version au prochain run)"
  fi
fi

rm -rf "$STAGE"
log "client mis à jour (${state_rev:0:12} -> ${manifest_rev:0:12} : $n_down téléchargé(s), $n_applied installé(s))"
[[ "$sync_self_changed" == "1" ]] && log "watchtower-sync.sh lui-même mis à jour — nouvelle version active au run suivant"
exit 0
WTBOOT_SYNC_EOF

cat > "${CLIENT_DIR}/watchtower-sync.service" <<'WTBOOT_SYNC_SVC_EOF'
[Unit]
Description=Watchtower cible — mise à jour auto du client depuis le hub (pull, hashes, swap atomique)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
# Le script TIRE l'arbre client du hub (GET /client/manifest + /client/file avec
# son bearer token) : aucune connexion entrante sur la cible, le modèle push
# (anti-propagation) reste intact. Il écrit uniquement sous /opt/watchtower/client
# et /etc/watchtower (état de sync + lastgood). Une panne de sync est toujours
# non fatale : le push de données (watchtower-collect) est un service séparé.
# root : lecture de /etc/watchtower/agent.conf (mode 600) et écriture dans
# /opt/watchtower/client.
# Filet incident 18/11 : le script a été distribué 0644 (mode faux dans le repo
# 11/14→11/17, d42c76d) — une fois 0644 côté cible, il ne peut PLUS se réparer
# lui-même (la convergence de mode vit DANS le script ; systemd renvoie
# 203/EXEC). ExecStartPre rend le script exécutable à chaque trigger du timer :
# le chicken-and-egg est clos, quel que soit l'historique du mode.
ExecStartPre=/usr/bin/chmod 0755 /opt/watchtower/client/watchtower-sync.sh
ExecStart=/opt/watchtower/client/watchtower-sync.sh
User=root
NoNewPrivileges=true
ProtectHome=true
TimeoutStartSec=300
WTBOOT_SYNC_SVC_EOF

cat > "${CLIENT_DIR}/watchtower-sync.timer" <<'WTBOOT_SYNC_TIMER_EOF'
[Unit]
Description=Watchtower cible — timer de sync client (toutes les 15 minutes)

[Timer]
# Premier run 5 min après le boot (après le premier push du collecteur),
# puis toutes les 15 min. Un run est quasi gratuit : si l'empreinte (rev) de
# l'arbre client n'a pas changé, aucun fichier n'est téléchargé.
# Persistent=true : si la VM était éteinte, un rattrapage a lieu au démarrage.
OnBootSec=5min
OnUnitActiveSec=15min
AccuracySec=1min
Persistent=true

[Install]
WantedBy=timers.target
WTBOOT_SYNC_TIMER_EOF

cat > "${CLIENT_DIR}/alloy/watchtower-alloy.hcl" <<'WTBOOT_ALLOY_HCL_EOF'
// Watchtower log shipper — Généré par watchtower-enroll.sh (ne pas éditer à la main).
// Sources : systemd journal + fichiers sélectionnés + containers docker.
// Destination : gateway du hub (HTTP basic auth) → Loki. Le hub n'a AUCUN accès vers cette machine.
// Schéma : Grafana Alloy v1.21 (labels sur les sources, external_labels sur l'écriture).

loki.source.journal "journal" {
  labels = { host = "{{HOST}}" }
  forward_to = [loki.write.hub.receiver]
}
{{FILE_BLOCK}}{{DOCKER_BLOCK}}
loki.write "hub" {
  endpoint {
    url = "{{LOKI_URL}}/loki/api/v1/push"
    basic_auth {
      username = "{{LOKI_USER}}"
      password = "{{LOKI_PASS}}"
    }
  }
  external_labels = { host = "{{HOST}}" }
}
WTBOOT_ALLOY_HCL_EOF

cat > "${CLIENT_DIR}/alloy/gen_alloy.py" <<'WTBOOT_GEN_ALLOY_EOF'
#!/usr/bin/env python3
"""gen_alloy.py — génère la config Grafana Alloy (HCL) pour Watchtower.

Usage:
  gen_alloy.py parse <conf>          -> JSON des sources de logs
  gen_alloy.py generate <conf> --host H --loki-url U \
      [--loki-user U2] [--loki-pass P] -> config HCL

Format de conf (une source par ligne ; lignes vides et '#' ignorées) :
  journal            -> systemd journal
  docker:<name>      -> service discovery docker + keep sur les noms
                        sélectionnés (les cibles viennent de
                        discovery.docker, pas de { name = "…" } : sans le
                        label __meta_docker_container_id le composant
                        saute la cible en silence — accident 2026-11-18)
  <app>:<chemin>     -> fichier(s) de log, avec label app
  <chemin>           -> fichier(s) de log, sans label
"""
import argparse
import json
import re
import sys

# Caractères spéciaux RE2 hors classe : chaque occurrence doit être échappée
# d'un backslash dans la regex. Dans la chaîne HCL2 correspondante, le
# backslash est lui-même un caractère d'échappement de chaîne : il faut donc
# le DOUBLER (\\.) pour que la regex reçoive un \. — un re.escape brut
# échoue ici (« - » -> « \- » = « unknown escape sequence » à la charge,
# accident 2026-11-18 : testé sur le binaire Alloy v1.22.0).
_RE2_SPECIAL = re.compile(r'([.+*?()\[\]{}^$\\|])')


def _hcl_regex_escape(name):
    """Échappe une chaîne pour l'usage double regex-RE2 + chaîne-HCL2."""
    return _RE2_SPECIAL.sub(lambda m: '\\\\' + m.group(1), name)


def parse_log_sources(text):
    """Parse le contenu d'un fichier de conf et retourne la liste des sources."""
    sources = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        if line == 'journal':
            sources.append({'kind': 'journal'})
        elif line.startswith('docker:'):
            name = line[len('docker:'):].strip()
            # Allowlist : le nom est interpolé dans le HCL généré (regex du
            # keep + chaînes). Tout caractère hors [A-Za-z0-9._-] (guillemet,
            # backslash, espace, …) peut casser la config — au pire rendre la
            # conf ENTIÈRE non chargeable (journal + fichiers + docker).
            # Échec explicite ici : jamais de HCL non chargeable généré.
            if not re.fullmatch(r'[A-Za-z0-9._-]+', name):
                raise ValueError(
                    'nom de conteneur docker invalide : %r '
                    '(attendu [A-Za-z0-9._-]+)' % name)
            sources.append({'kind': 'docker', 'name': name})
        elif ':' in line:
            app, path = line.split(':', 1)
            sources.append({'kind': 'file', 'path': path.strip(), 'app': app.strip()})
        else:
            sources.append({'kind': 'file', 'path': line, 'app': ''})
    return sources


def _file_block(name, paths, app):
    """Un bloc loki.source.file, + loki.process (static_labels) si label app.

    Piège HCL2 : une liste d'expressions exige une virgule APRÈS chaque
    élément, DERNIER INCLUS (contrairement au Python/JSON). Un dernier
    élément sans virgule = « missing ',' in expression list » à la charge.

    Piège schéma : loki.source.file n'accepte PAS d'attribut `labels`
    (seuls les sources journal/docker l'ont). Le label app passe par un
    loki.process interposé : stage.static_labels { values = { app = "x" } }
    (bloc étiqueté par type de stage — pas `stage = [...]`, pas `label.set`,
    qui sont des syntaxes promtail/Loki refusées par Alloy). « alloy fmt »
    ne vérifie que la SYNTAXE ; c'est « alloy validate » (ou la charge)
    qui rejette les attributs/blocs inconnus.
    """
    targets = '\n'.join('    {__path__ = "%s"},' % p for p in paths)
    if not app:
        return (
            'loki.source.file "%s" {\n'
            '  targets = [\n'
            '%s\n'
            '  ]\n'
            '  forward_to = [loki.write.hub.receiver]\n'
            '}\n' % (name, targets)
        )
    return (
        'loki.source.file "%s_src" {\n'
        '  targets = [\n'
        '%s\n'
        '  ]\n'
        '  forward_to = [loki.process.%s.receiver]\n'
        '}\n'
        '\n'
        'loki.process "%s" {\n'
        '  forward_to = [loki.write.hub.receiver]\n'
        '  stage.static_labels {\n'
        '    values = {\n'
        '      app = "%s",\n'
        '    }\n'
        '  }\n'
        '}\n' % (name, targets, name, name, app)
    )


def generate_alloy(sources, host, loki_url, loki_user, loki_pass):
    """Génère la config Alloy HCL : journal + fichiers (par app) + docker
    (discovery + keep) + write."""
    blocks = []

    if any(s['kind'] == 'journal' for s in sources):
        blocks.append(
            'loki.source.journal "journal" {\n'
            '  labels = { host = "%s" }\n'
            '  forward_to = [loki.write.hub.receiver]\n'
            '}\n' % host
        )

    files = [s for s in sources if s['kind'] == 'file']
    plain = [s for s in files if s['app'] == '']
    if plain:
        blocks.append(_file_block('files', [s['path'] for s in plain], None))

    apps = []
    for s in files:
        if s['app'] and s['app'] not in apps:
            apps.append(s['app'])
    for app in apps:
        paths = [s['path'] for s in files if s['app'] == app]
        blocks.append(_file_block(app, paths, app))

    docker = [s for s in sources if s['kind'] == 'docker']
    if docker:
        # Les cibles par simple { name = "…" } sont un no-op SILENCIEUX :
        # loki.source.docker ne reconnaît qu'une cible portant le label
        # __meta_docker_container_id (sinon ErrSkip, tailer jamais démarré —
        # accident 2026-11-18). Les cibles viennent donc de discovery.docker
        # (ses targets portent les __meta_docker_container_*), et un keep
        # unique filtre sur les noms sélectionnés (ordre de la conf, échappés
        # regex-RE2 + chaîne-HCL2 : _hcl_regex_escape).
        #
        # Piège CAPSULE (accident 2026-11-18, 2e forme) : relabel_rules est un
        # attribut CAPSULE — une RÉFÉRENCE loki.relabel.<comp>.rules, JAMAIS
        # une valeur littérale (liste d'objets). La forme littérale est
        # acceptée par « alloy fmt » ET « alloy validate », mais refusée à la
        # charge (« should be capsule, got array ») : alloy sort, et TOUS les
        # flux de la cible tombent (pas seulement docker). Seul le run réel
        # (alloy run — test hcl-parse garde 6) le detecte.
        #
        # Piège HCL2 : le bloc rule ne porte PAS de virgules de fin de ligne
        # (ce sont des attributs, pas une liste d'expressions).
        # Piège SLASH (accident 2026-11-18, 3e forme) : __meta_docker_container_name
        # porte un barre oblique PRÉFIXE — l'API Docker renvoie Name = "/nom" et le
        # composant discovery.docker ne l'ôte pas (doc officielle : « Docker
        # container names often appear with a leading slash » ; toutes les
        # configs de référence extraient le nom avec regex "/(.*)"). Un keep
        # ^(nom1|nom2)$ ne matche DONC RIEN : zéro cible, silencieux. Le
        # « /? » rend le slash optionnel — robuste avec ou sans préfixe.
        # Piège METALABEL (accident 2026-11-18, 4e forme) : la pipeline v2
        # (lokipipelinev2) de l'Alloy jette les labels __meta_* ET log_stream
        # au push — les 7 conteneurs d'une cible se retrouveraient mélangés
        # dans un seul stream {host, service_name="unknown_service"}. Une
        # règle replace copie le nom (slash ôté) dans le label PROPRE
        # container, qui survit (vérifié en prod : filename/app/host/job
        # survivent, __meta_* non).
        names = '|'.join(_hcl_regex_escape(s['name']) for s in docker)
        blocks.append(
            'discovery.docker "watchtower" {\n'
            '  host = "unix:///var/run/docker.sock"\n'
            '}\n'
            'loki.relabel "watchtower" {\n'
            '  forward_to = []\n'
            '  rule {\n'
            '    source_labels = ["__meta_docker_container_name"]\n'
            '    regex = "^/?(%s)$"\n'
            '    action = "keep"\n'
            '  }\n'
            '  rule {\n'
            '    source_labels = ["__meta_docker_container_name"]\n'
            '    target_label = "container"\n'
            '    regex = "^/?(.*)$"\n'
            '    replacement = "$1"\n'
            '    action = "replace"\n'
            '  }\n'
            '}\n'
            'loki.source.docker "containers" {\n'
            '  host = "unix:///var/run/docker.sock"\n'
            '  labels = { host = "%s" }\n'
            '  targets = discovery.docker.watchtower.targets\n'
            '  relabel_rules = loki.relabel.watchtower.rules\n'
            '  forward_to = [loki.write.hub.receiver]\n'
            '}\n' % (names, host)
        )

    blocks.append(
        'loki.write "hub" {\n'
        '  endpoint {\n'
        '    url = "%s/loki/api/v1/push"\n'
        '    basic_auth {\n'
        '      username = "%s"\n'
        '      password = "%s"\n'
        '    }\n'
        '  }\n'
        '  external_labels = { host = "%s" }\n'
        '}\n' % (loki_url, loki_user, loki_pass, host)
    )

    return '\n'.join(blocks)


def main():
    parser = argparse.ArgumentParser(
        description='Génère la config Grafana Alloy pour Watchtower.'
    )
    sub = parser.add_subparsers(dest='cmd', required=True)

    p_parse = sub.add_parser('parse', help='affiche les sources de logs en JSON')
    p_parse.add_argument('conf')

    p_gen = sub.add_parser('generate', help='génère la config Alloy HCL')
    p_gen.add_argument('conf')
    p_gen.add_argument('--host', required=True)
    p_gen.add_argument('--loki-url', required=True)
    p_gen.add_argument('--loki-user', default='')
    p_gen.add_argument('--loki-pass', default='')

    args = parser.parse_args()
    with open(args.conf, encoding='utf-8') as f:
        text = f.read()
    try:
        sources = parse_log_sources(text)
    except ValueError as e:
        sys.exit('erreur : %s' % e)

    if args.cmd == 'parse':
        print(json.dumps(sources, separators=(',', ':')))
    else:
        print(generate_alloy(sources, args.host, args.loki_url,
                             args.loki_user, args.loki_pass))


if __name__ == '__main__':
    main()
WTBOOT_GEN_ALLOY_EOF

cat > "${CLIENT_DIR}/alloy/watchtower-alloy.service" <<'WTBOOT_ALLOY_SVC_EOF'
[Unit]
Description=Watchtower log shipper (Grafana Alloy -> hub Loki, push)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
# État Alloy (positions de tail) dans un state directory systemd (créé à l'up).
StateDirectory=watchtower-alloy
ExecStart=/usr/local/bin/alloy run /etc/watchtower/alloy.hcl --storage.path /var/lib/watchtower-alloy
Restart=always
RestartSec=5
# root : lecture du journal systemd + socket docker (périmètre IGBMC, cibles approuvées)
User=root
# Le shipper ne tient aucun secret : la config pointe vers le hub Loki (push).
NoNewPrivileges=true
ProtectHome=true
ReadWritePaths=/var/log /var/lib/docker

[Install]
WantedBy=multi-user.target
WTBOOT_ALLOY_SVC_EOF

chmod +x "${CLIENT_DIR}/watchtower-enroll.sh" "${CLIENT_DIR}/watchtower-collect.sh" "${CLIENT_DIR}/watchtower-sync.sh"

# Intégrité : un paste/transport corrompu rendrait les fichiers embarqués
# inutilisables — vérifier les empreintes AVANT d'en faire quoi que ce soit.
log "vérification d'intégrité des fichiers embarqués..."
( cd "${CLIENT_DIR}" && sha256sum --check --quiet - <<WTBOOT_CHECKSUMS
03f567bea594ff634b842ec33535ccccbdfb0a7bbe7de63335c62715fbf20406  watchtower-enroll.sh
f207756facf0ab7331e96b1303bc4b373280bf2cf2fa19224b6bed9e570bbc55  watchtower-collect.sh
b9cc8189bf1704189624692ceb73f0be5cb2eade4222f84e20651ccd7bbfcf94  watchtower-collect.service
742a43dcf538aa1dded72bf60549d8d52a08f13da1c12ae5f95402217ba73068  watchtower-collect.timer
da7f9a440509a73aa0181d3954d5f0d9397049578b1d14da9fd84a556df2a892  watchtower-sync.sh
b19872af17200f1ea8eb1e3a3fc2da833fc82889ee98217561d366417ba193af  watchtower-sync.service
65ba459116748baca5e3390f981555ada996b5938c0bb44993f4d836536c27e3  watchtower-sync.timer
aad0681cbab5fe4a92d68cc7a108fb88950d10342663d62a4d5e6e4650af7123  alloy/watchtower-alloy.hcl
e44626bf712319dd0c41048947b7e1e0ff7325965f87be3c2a5a652a458822c1  alloy/gen_alloy.py
6c52bc713f7bb2319b072d279a518a17f64a20c98030755c9b53570e63770a6a  alloy/watchtower-alloy.service
WTBOOT_CHECKSUMS
) || die "fichier(s) embarqué(s) altéré(s) — le script a mal été copié/collé : recopier tout le contenu (bash -n ne suffit pas à le détecter)"
log "client déployé dans ${CLIENT_DIR} (rev 08b8930, intégrité OK)"

# ------------------ 2. enrollment -------------------------------------------
if [[ "${INSTALL_ALLOY}" == "1" ]] && ! command -v python3 >/dev/null 2>&1; then
  warn "python3 manquant : l'installation Alloy sera désactivée (apt install python3 pour l'activer)"
  INSTALL_ALLOY=0
fi

# D34 : interactivité de l'étape d'enrôlement — au lieu de forcer
# WATCHTOWER_NONINTERACTIVE=1 (ce qui rendait injoignables les branches
# interactives d'enroll.sh), propager le mode réel de l'opérateur : une valeur
# explicite (portée à travers le re-exec sudo) l'emporte ; sinon, un TTY
# lisible signifie qu'un opérateur est présent et peut répondre aux
# difficultés réelles (menus de sélection, espace d'extraction Alloy —
# prompt 3 essais). Pas de TTY (automatisation, ssh sans pty, stdin pipé)
# -> non-interactif, avec dégradations chiffrées comme avant.
export_enroll_interactivity() {
  if [[ -z "${WATCHTOWER_NONINTERACTIVE:-}" ]]; then
    if [[ -r "${WATCHTOWER_TTY:-/dev/tty}" ]]; then
      WATCHTOWER_NONINTERACTIVE=0
    else
      WATCHTOWER_NONINTERACTIVE=1
    fi
  fi
  export WATCHTOWER_NONINTERACTIVE
}
export_enroll_interactivity

export WATCHTOWER_HUB="http://${HUB_IP}:${ENROLL_PORT}"
export WATCHTOWER_LOKI_URL="http://${HUB_IP}:${GW_PORT}/loki"
export WATCHTOWER_LOKI_USER="${GW_USER}"
export WATCHTOWER_LOKI_PASS="${GW_PASS}"
export WATCHTOWER_INSTALL_ALLOY="${INSTALL_ALLOY}"
export WATCHTOWER_POLL_TIMEOUT="${WATCHTOWER_POLL_TIMEOUT:-3600}"

log "enrollment → ${WATCHTOWER_HUB} (alloy=${INSTALL_ALLOY})"
bash "${CLIENT_DIR}/watchtower-enroll.sh"

[[ -r /etc/watchtower/agent.conf ]] || die "agent.conf absent après enrollment"

# ------------------ 3. collecteur périodique (installé par enroll.sh) -------
# Le bootstrap ayant lancé enroll.sh en root, le timer est déjà en place ;
# on vérifie seulement (sinon la cible ne pousserait plus que l'inventaire
# initial — supervision morte).
systemctl is-active --quiet watchtower-collect.timer || die "timer du collecteur non actif — journalctl -u watchtower-collect.timer"

# ------------------ 4. sync client (installé par enroll.sh) ------------------
# Idem : si le timer de sync n'est pas actif, la cible dérivera du client du
# hub (le problème que la mise à jour auto est censée supprimer) — donc
# échouer franchement, pas dériver silencieusement.
systemctl is-active --quiet watchtower-sync.timer || die "timer de sync non actif — journalctl -u watchtower-sync.timer"

# ------------------ smoke : premier push immédiat ---------------------------
"${CLIENT_DIR}/watchtower-collect.sh"
log "premier push OK (token accepté par le hub)"

# ------------------ récap ----------------------------------------------------
log "CIBLE $(hostname) opérationnelle vers ${WATCHTOWER_HUB}"
log "  collecteur : systemd timer watchtower-collect (toutes les 15 min — état + inventaire paquets)"
log "  sync client : systemd timer watchtower-sync (toutes les 15 min — mise à jour auto du client depuis le hub)"
if [[ "${INSTALL_ALLOY}" == "1" ]]; then
  if systemctl is-active --quiet watchtower-alloy.service 2>/dev/null; then
    log "  alloy (logs → Loki) : actif"
  else
    warn "  alloy (logs → Loki) : non actif — journalctl -u watchtower-alloy"
  fi
fi
log "  détection CVEs : entièrement côté hub (cible sans scanner)"
log "  prochain push : ≤ 15 min (ou à la main : ${CLIENT_DIR}/watchtower-collect.sh)"
