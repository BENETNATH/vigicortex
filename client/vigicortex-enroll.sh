#!/usr/bin/env bash
# vigicortex-enroll.sh — enroll this VM to the vigicortex hub (push model, read-only).
#
# What it does:
#   1. Detects what is on this host: OS info, systemd services, docker containers, log sources.
#   2. Interactively lets the operator choose what this VM will report (or non-interactive = all).
#   3. Enrolls with the hub (POST /enroll) -> becomes 'pending'.
#   4. Polls the hub until the operator approves it, then fetches the bearer
#      token + the per-target log identity (vc-<hostname>, spec 2026-11-23).
#   5. Persists the agent config and pushes the OS inventory as the first report.
#   6. Installs the periodic collector (systemd timer, every 15 min) if root.
#
# The hub holds NO credentials toward this host. This host pushes; it is never reached.
# A VM that is not approved can push nothing (its token is never issued).
set -euo pipefail

HUB="${VIGICORTEX_HUB:?set VIGICORTEX_HUB to the hub base URL (e.g. https://hub:8790 — TLS, CA épinglée dans \$VIGICORTEX_CONF_DIR/ca.crt)}"
LOKI_URL="${VIGICORTEX_LOKI_URL:-}"
LOKI_USER="${VIGICORTEX_LOKI_USER:-}"
LOKI_PASS="${VIGICORTEX_LOKI_PASS:-}"
LOKI_CA="${VIGICORTEX_LOKI_CA:-}"
NONINTERACTIVE="${VIGICORTEX_NONINTERACTIVE:-0}"
POLL_INTERVAL="${VIGICORTEX_POLL_INTERVAL:-5}"
POLL_TIMEOUT="${VIGICORTEX_POLL_TIMEOUT:-3600}"
CONF_DIR="${VIGICORTEX_CONF_DIR:-/etc/vigicortex}"
HOSTNAME_VAL="${VIGICORTEX_HOSTNAME:-$(hostname 2>/dev/null || uname -n)}"

# D24 (audit) : canal loki en https — la CA épinglée (posée par le bootstrap
# à $CONF_DIR/ca.crt, 600) vérifie le certificat de la gateway, signé par le
# CA du hub. Canal https sans CA = jamais de -k : le champ reste vide et la
# génération Alloy ne porte pas de tls (le push échouera franchement côté
# shipper, pas un TLS non vérifié).
if [[ -z "$LOKI_CA" && "$LOKI_URL" == https://* && -f "$CONF_DIR/ca.crt" ]]; then
  LOKI_CA="$CONF_DIR/ca.crt"
fi

log()  { printf '\033[1;34m[vigicortex]\033[0m %s\n' "$*" >&2; }
warn() { printf '\033[1;33m[vigicortex:warn]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[vigicortex:error]\033[0m %s\n' "$*" >&2; exit 1; }

command -v curl >/dev/null 2>&1 || die "curl is required"

# Canal chiffré (audit HAUT-3) : le hub enrollment est en TLS ; le CA du hub
# est épinglé par le fichier posé par le bootstrap ($CONF_DIR/ca.crt, mode
# 600). FAIL-CLOSED : un hub https sans CA épinglée = échec explicite —
# jamais de TLS « -k » (non vérifié), jamais de repli http.
CA_CERT="${CONF_DIR}/ca.crt"
CA_ARGS=()
# Résout une fois l'argumentation CA des appels hub (http + push_report) :
# un hub https exige la CA épinglée ; un hub http (test local) n'en a pas.
ca_setup() {
  if [[ "$HUB" == https://* ]]; then
    [[ -f "$CA_CERT" ]] || die "canal https sans CA épinglée ($CA_CERT manquant) — le bootstrap pose ce fichier ; sans lui aucune vérification TLS n'est possible"
    CA_ARGS=(--cacert "$CA_CERT")
  fi
}
ca_setup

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
    curl -fsS "${CA_ARGS[@]}" -X "$method" -H 'Content-Type: application/json' -d "$body" "$HUB$path"
  else
    curl -fsS "${CA_ARGS[@]}" -X "$method" "$HUB$path"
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
# Socket docker : rootless (DOCKER_HOST, ou un socket /run/user/*/docker.sock)
# ou rootful (défaut). L'enrôlement tourne en root (install du service) → pas
# de DOCKER_HOST dans l'env root → le scan /run/user/*/docker.sock couvre le cas
# rootless (l'alloy root atteint ce socket — vérifié 26/11).
detect_docker_sock() {
  local base="${VIGICORTEX_RUN_USER_DIR:-/run/user}"
  if [[ -n "${DOCKER_HOST:-}" ]]; then
    printf '%s\n' "$DOCKER_HOST"
    return 0
  fi
  local s
  for s in "$base"/*/docker.sock; do
    if [[ -S "$s" ]]; then printf 'unix://%s\n' "$s"; return 0; fi
  done
  printf 'unix:///var/run/docker.sock\n'
}
detect_containers() {
  command -v docker >/dev/null 2>&1 || return 0
  local sock
  sock="$(detect_docker_sock)"
  docker -H "$sock" ps --format '{{.Names}}' 2>/dev/null || true
}
detect_log_sources() {
  local sock
  {
    printf 'journal\n'
    ls -1 /var/log/*.log 2>/dev/null || true
    if command -v docker >/dev/null 2>&1; then
      sock="$(detect_docker_sock)"
      docker -H "$sock" ps --format '{{.Names}}' 2>/dev/null | sed 's|^|docker:|; s|$|\.log|' || true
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

# Leçons :
#   1. sélection et ajout sont deux étapes distinctes — choose() sélectionne
#      (liste détectée), choose_logs() ajoute en plus (grammaire log-sources.conf) ;
#   2. le non-interactif reste byte-identique (tout, pas d'ajout) : c'est le
#      contrat que les flux et l'automatisation comptent ;
#   3. set -u + tableau vide : jamais de `printf '%s\n' "${arr[@]}"` nu quand
#      arr peut être vide — le piège latent de choose(), non répliqué ici.
# Prompts opérateur sur le terminal (VIGICORTEX_TTY, défaut /dev/tty — même
# mécanisme fd 3 que alloy_pick_tmpdir) : stdin transporte la liste détectée
# (mapfile y bloque sans EOF si c'est un tty — d'où ce canal séparé).
choose_logs() {  # reads newline list of detected log sources on stdin
                 # -> prints selected + custom on stdout, one per line
  local items=()
  mapfile -t items
  local n=${#items[@]}
  (( n == 0 )) && return 0
  local tty="${VIGICORTEX_TTY:-/dev/tty}"
  if [[ "$NONINTERACTIVE" == "1" || ! -r "$tty" ]]; then
    printf '%s\n' "${items[@]}"
    return 0
  fi
  exec 3<"$tty" || { warn "ouverture du terminal impossible ($tty) — sources détectées conservées";
                     printf '%s\n' "${items[@]}"; return 0; }
  log "Found $n log sources:"
  local i
  for i in "${!items[@]}"; do printf '  %2d) %s\n' "$((i + 1))" "${items[$i]}" >&2; done
  local read
  printf '  report all [a], none [n], or numbers (e.g. 1,3)? [a] ' >&2
  IFS= read -r read <&3 || read=""
  read="${read:-a}"
  local sel=()
  if [[ "$read" == "a" || -z "$read" ]]; then
    sel=("${items[@]}")
  elif [[ "$read" != "n" ]]; then
    local IFS=','
    local pick
    for pick in $read; do
      local idx=$((pick - 1))
      if (( idx >= 0 && idx < n )); then sel+=("${items[$idx]}"); fi
    done
  fi
  local add
  printf '  add custom log sources [/chemin (GLOB ok), <nom>:/chemin, docker:<conteneur>, journal — séparés par virgules, vide = aucun]: ' >&2
  IFS= read -r add <&3 || add=""
  exec 3>&-
  local out=()
  (( ${#sel[@]} > 0 )) && out=("${sel[@]}")
  local parts=()
  IFS=', ' read -ra parts <<<"$add"
  local entry dup s
  for entry in "${parts[@]}"; do
    [[ -n "$entry" ]] || continue
    dup=0
    if (( ${#out[@]} > 0 )); then
      for s in "${out[@]}"; do
        if [[ "$s" == "$entry" ]]; then dup=1; break; fi
      done
    fi
    (( dup == 0 )) && out+=("$entry")
  done
  if (( ${#out[@]} > 0 )); then
    printf '%s\n' "${out[@]}"
  fi
  return 0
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

wait_for_approval() {  # wait_for_approval <id> -> prints on approval :
                       #   ligne 1 = token bearer
                       #   ligne 2 = log_user (identité log propre, spec
                       #             2026-11-23 gateway-log-hardening V2)
                       #   ligne 3 = log_pass (vide si hub pré-spéc : le
                       #             shipper garde le seed partagé)
                       # 1 on reject/timeout
  local id="$1"
  local deadline=$(( $(date +%s) + POLL_TIMEOUT ))
  log "Enrolled as $id — waiting for operator approval (timeout ${POLL_TIMEOUT}s)..."
  while :; do
    local resp
    # /poll = route CIBLE (l'id 128-bit est la capacité ; /status est
    # admin-only depuis l'audit CRITIQUE-1).
    if ! resp="$(http GET "/enroll/${id}/poll" 2>/dev/null)"; then
      sleep "$POLL_INTERVAL"; continue
    fi
    local st
    st="$(json_get "$resp" status)"
    case "$st" in
      approved)
        local tok
        tok="$(json_get "$resp" token)"
        [[ -n "$tok" ]] || die "approved but no token in: $resp"
        printf '%s\n%s\n%s\n' "$tok" \
          "$(json_get "$resp" log_user)" "$(json_get "$resp" log_pass)"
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
  curl -fsS "${CA_ARGS[@]}" -X POST -H 'Content-Type: application/json' -H "Authorization: Bearer $token" \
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
#   - interactif (VIGICORTEX_NONINTERACTIVE != 1 + TTY lisible) : invite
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
    tmp="$(mktemp -d "$cand/vc-alloy.XXXXXX" 2>/dev/null)" || continue
    free="$(space_free_kb "$cand" 2>/dev/null)" || free=""
    detail+="$cand=$(hum_kb "$free") "
    if [[ "$free" =~ ^[0-9]+$ ]] && (( free >= min_free )); then
      printf '%s\n' "$tmp"
      return 0
    fi
    rm -rf "$tmp"
  done
  detail="${detail% }"

  if [[ "${VIGICORTEX_NONINTERACTIVE:-0}" != "1" && -r "${VIGICORTEX_TTY:-/dev/tty}" ]]; then
    warn "espace insuffisant pour l'extraction alloy [$detail ; seuil $(hum_kb "$min_free")] — un autre emplacement reste possible"
    local tty="${VIGICORTEX_TTY:-/dev/tty}"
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
        tmp="$(mktemp -d "$path/vc-alloy.XXXXXX" 2>/dev/null)" || tmp=""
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
  [[ -n "$LOKI_URL" ]] || { warn "VIGICORTEX_LOKI_URL non défini — logs désactivés (vuls/état restent actifs)"; return 1; }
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
  local src_dir dock_sock
  src_dir="$(dirname "$(readlink -f "$0")")"
  dock_sock="$(detect_docker_sock)"
  mkdir -p "$CONF_DIR"
  {
    echo "# VigiCortex — sources de logs à surveiller (une par ligne ; # = commentaire)"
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
    --docker-host "$dock_sock" \
    ${LOKI_CA:+--loki-ca "$LOKI_CA"} \
    > "$CONF_DIR/alloy.hcl"; then
    rm -f "$CONF_DIR/alloy.hcl"
    warn "génération de alloy.hcl échouée — logs désactivés"
    rm -rf "$tmp"; return 1
  fi
  # L'embed du pass dans le HCL (basic_auth) : jamais world-readable.
  chmod 600 "$CONF_DIR/alloy.hcl"
  log "log-sources.conf + alloy.hcl générés ($CONF_DIR/, alloy.hcl 600)"

  # systemd (root requis pour journal + socket docker)
  if [[ "$EUID" != "0" ]]; then
    warn "alloy installé mais service systemd non activé (root requis) — les logs ne seront pas poussés"
    return 1
  fi
  install -m 644 "$(dirname "$(readlink -f "$0")")/alloy/vigicortex-alloy.service" /etc/systemd/system/vigicortex-alloy.service
  systemctl daemon-reload
  systemctl enable --now vigicortex-alloy
  sleep 2
  # Détail du message : dérivé de la sélection log sources (fichiers = entrées
  # ^/ ou ^app:, containers = entrées ^docker:). Sous set -u, grep ne doit pas
  # couper le run : chaque appel est gardé par « || true ».
  local log_files log_dockers
  log_files="$(grep -E '^(/|app:)' <<<"$sel_logs" || true)"
  log_dockers="$(grep -E '^docker:' <<<"$sel_logs" || true)"
  if systemctl is-active --quiet vigicortex-alloy; then
    log "shipper logs actif : journal$( [[ -n "$log_files" ]] && echo " + fichiers" )$( [[ -n "$log_dockers" ]] && echo " + containers" ) -> $LOKI_URL"
  else
    warn "service vigicortex-alloy pas actif : $(systemctl status vigicortex-alloy --no-pager -l | tail -n2)"
    return 1
  fi
}

# ---------- identité log par cible (spec 2026-11-23 gateway-log-hardening) --
# install_alloy_identity : après approbation, le hub livre l'identité log de
# la cible (user vc-<hostname> + pass aléatoire, via /poll). Le shipper est
# installé AVANT l'approbation (flux bootstrap — il démarre avec le seed
# partagé) : on régénère alloy.hcl avec l'identité propre puis on redémarre
# le service. No-op si l'identité est absente (hub pré-spec) ou si le
# shipper n'est pas installé (pas d'alloy.hcl) : il garde le seed partagé.
install_alloy_identity() {
  [[ -n "$LOKI_USER" && -n "$LOKI_PASS" && -f "$CONF_DIR/alloy.hcl" ]] || return 0
  local src_dir dock_sock
  src_dir="$(dirname "$(readlink -f "$0")")"
  dock_sock="$(detect_docker_sock)"
  if [[ ! -f "$src_dir/alloy/gen_alloy.py" || ! -f "$CONF_DIR/log-sources.conf" ]]; then
    warn "identité log reçue mais régénération de alloy.hcl impossible (générateur ou log-sources.conf absent) — le shipper garde les credentials actuelles"
    return 1
  fi
  if ! python3 "$src_dir/alloy/gen_alloy.py" generate "$CONF_DIR/log-sources.conf" \
    --host "$HOSTNAME_VAL" --loki-url "$LOKI_URL" --loki-user "$LOKI_USER" --loki-pass "$LOKI_PASS" \
    --docker-host "$dock_sock" \
    ${LOKI_CA:+--loki-ca "$LOKI_CA"} \
    > "$CONF_DIR/alloy.hcl.new"; then
    rm -f "$CONF_DIR/alloy.hcl.new"
    warn "régénération de alloy.hcl échouée (identité log non appliquée)"
    return 1
  fi
  chmod 600 "$CONF_DIR/alloy.hcl.new"
  mv "$CONF_DIR/alloy.hcl.new" "$CONF_DIR/alloy.hcl"
  log "alloy.hcl régénéré avec l'identité log propre ($LOKI_USER, mode 600)"
  if command -v systemctl >/dev/null 2>&1 && [[ "$EUID" == "0" ]] \
     && [[ -f /etc/systemd/system/vigicortex-alloy.service ]]; then
    if systemctl restart vigicortex-alloy; then
      log "shipper redémarré (vigicortex-alloy)"
    else
      warn "redémarrage du shipper en échec : $(systemctl status vigicortex-alloy --no-pager -l 2>/dev/null | tail -n1)"
    fi
  fi
  return 0
}

# ---------- collecteur périodique (timer systemd) ---------------------------
# Le collecteur (read-only sur la cible) pousse état + inventaire paquets +
# disques au hub. Les unités voyagent avec le client (même répertoire que ce
# script) ; leur installation demande root (systemd), sinon avertissement.
install_collect_timer() {
  local src_dir
  src_dir="$(dirname "$(readlink -f "$0")")"
  command -v systemctl >/dev/null 2>&1 || {
    warn "systemd absent sur cette cible — planifier le collecteur manuellement (cron */15 : $src_dir/vigicortex-collect.sh)"
    return 0
  }
  if [[ "$EUID" != "0" ]]; then
    warn "timer du collecteur non installé (root requis) : sudo install -m 644 ${src_dir}/vigicortex-collect.{service,timer} /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl enable --now vigicortex-collect.timer"
    return 0
  fi
  install -m 644 "$src_dir/vigicortex-collect.service" /etc/systemd/system/vigicortex-collect.service
  install -m 644 "$src_dir/vigicortex-collect.timer" /etc/systemd/system/vigicortex-collect.timer
  systemctl daemon-reload
  systemctl enable --now vigicortex-collect.timer
  if systemctl is-active --quiet vigicortex-collect.timer; then
    log "collecteur planifié : vigicortex-collect.timer (toutes les 15 min — état + paquets + disques)"
  else
    warn "timer du collecteur pas actif : $(systemctl status vigicortex-collect.timer --no-pager -l | tail -n2)"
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
    warn "systemd absent sur cette cible — planifier le sync manuellement (cron */15 : $src_dir/vigicortex-sync.sh)"
    return 0
  }
  if [[ "$EUID" != "0" ]]; then
    warn "timer de sync non installé (root requis) : sudo install -m 644 ${src_dir}/vigicortex-sync.{service,timer} /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl enable --now vigicortex-sync.timer"
    return 0
  fi
  install -m 644 "$src_dir/vigicortex-sync.service" /etc/systemd/system/vigicortex-sync.service
  install -m 644 "$src_dir/vigicortex-sync.timer" /etc/systemd/system/vigicortex-sync.timer
  systemctl daemon-reload
  systemctl enable --now vigicortex-sync.timer
  if systemctl is-active --quiet vigicortex-sync.timer; then
    log "sync client planifié : vigicortex-sync.timer (toutes les 15 min — mise à jour auto du client)"
  else
    warn "timer de sync pas actif : $(systemctl status vigicortex-sync.timer --no-pager -l | tail -n2)"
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
  sel_logs="$(choose_logs < <(printf '%s\n' "${logs[@]}"))"

  local arr_services arr_containers arr_logs
  arr_services="$(to_json_array <<<"$sel_services")"
  arr_containers="$(to_json_array <<<"$sel_containers")"
  arr_logs="$(to_json_array <<<"$sel_logs")"

  # 2b. log shipper Alloy (opt-in) : journal + fichiers + containers -> Loki hub
  local do_alloy=0
  if [[ "${VIGICORTEX_INSTALL_ALLOY:-0}" == "1" ]]; then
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

  # 4. wait for approval -> token (+ identité log par cible, spec 2026-11-23)
  local approval token log_user log_pass
  approval="$(wait_for_approval "$eid")" || die "not approved; nothing to do"
  token="$(sed -n '1p' <<<"$approval")"
  log_user="$(sed -n '2p' <<<"$approval")"
  log_pass="$(sed -n '3p' <<<"$approval")"
  [[ -n "$token" ]] || die "approved but no token"
  if [[ -n "$log_user" && -n "$log_pass" ]]; then
    LOKI_USER="$log_user"
    LOKI_PASS="$log_pass"
    log "Approved. Token + identité log propre reçus ($LOKI_USER)."
  else
    log "Approved. Token received (identité log absente — le shipper garde le seed partagé du bootstrap)."
  fi

  # 5. persist config + push OS inventory
  mkdir -p "$CONF_DIR"
  cat > "$CONF_DIR/agent.conf" <<EOF
HUB="$HUB"
HOSTNAME="$HOSTNAME_VAL"
TOKEN="$token"
LOKI_URL="$LOKI_URL"
LOKI_USER="$LOKI_USER"
LOKI_PASS="$LOKI_PASS"
LOKI_CA="$LOKI_CA"
SERVICES_JSON='$arr_services'
CONTAINERS_JSON='$arr_containers'
LOGS_JSON='$arr_logs'
EOF
  chmod 600 "$CONF_DIR/agent.conf"
  log "Agent config written to $CONF_DIR/agent.conf (mode 600)"

  # 5b. Le shipper installé avant l'approbation (flux bootstrap) a démarré
  # avec le seed partagé : appliquer l'identité log propre (régénération
  # alloy.hcl + restart). Non fatal : en échec, le shipper garde le seed
  # (l'IP de la cible est allowlistée et le seed valide tant qu'elle est
  # approuvée — migration douce, spec 2026-11-23).
  install_alloy_identity || true

  push_report "$token" "os" "$(printf '{"os":%s,"services":%s,"containers":%s,"logs":%s}' "$os_info" "$arr_services" "$arr_containers" "$arr_logs")"
  log "Pushed inventory (type=os: os + services + containers + logs)."

  # 6. collecteur périodique (état + paquets + disques → hub, toutes les 15 min)
  install_collect_timer

  # 7. mise à jour auto du client depuis le hub (toutes les 15 min, pull)
  install_sync_timer

  log "Done. This host now reports to $HUB."
}

main "$@"
