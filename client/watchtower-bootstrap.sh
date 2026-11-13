#!/usr/bin/env bash
# Watchtower — bootstrap one-shot d'une CIBLE (modèle push).
# Revision client embarquée : fdc10c1 (repo BENETNATH/watchtower)
#
# AUCUN GitHub / AUCUN OAuth sur la cible : le script embarque les fichiers
# client (enroll, collect, alloy) et ne télécharge que des binaires PUBLICS
# (Vuls, Alloy — GitHub releases, sans auth).
#
# Usage (cible, utilisateur normal — un seul sudo demandé) :
#   1. nano ~/watchtower-bootstrap.sh  → coller tout ce contenu → Ctrl+O, Ctrl+X
#   2. bash -n ~/watchtower-bootstrap.sh          (contrôle syntaxe du paste)
#   3. WATCHTOWER_GW_PASS='<mot de passe gateway>' bash ~/watchtower-bootstrap.sh
# (mot de passe gateway = WATCHTOWER_LOKI_PASS, dans
#  /root/watchtower-hub-secrets.env côté hub — un seul jeu de creds)
# Variante ssh depuis le hub, sans rien copier :
#   ssh <user>@<cible> 'bash -s' < /opt/watchtower/client/watchtower-bootstrap.sh
#
# Étapes (côté cible) :
#   1. déploie le client dans /opt/watchtower/client (fichiers embarqués)
#   2. enrollment NON-INTERACTIF (tout ce qui est détecté est reporté)
#   3. installe le scanner Vuls + le shipper de logs Alloy (opt-out en env)
#   4. timer systemd du collecteur (15 min) + premier push (smoke)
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
INSTALL_VULS="${WATCHTOWER_INSTALL_VULS:-1}"
INSTALL_ALLOY="${WATCHTOWER_INSTALL_ALLOY:-1}"
CLIENT_DIR="${WATCHTOWER_CLIENT_DIR:-/opt/watchtower/client}"

command -v curl >/dev/null 2>&1 || die "curl requis"
command -v systemctl >/dev/null 2>&1 || die "systemctl requis"
[[ -n "${GW_PASS}" ]] || die "WATCHTOWER_GW_PASS manquant (mot de passe gateway — /root/watchtower-hub-secrets.env côté hub)"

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
    WATCHTOWER_INSTALL_VULS="${INSTALL_VULS}" \
    WATCHTOWER_INSTALL_ALLOY="${INSTALL_ALLOY}" \
    WATCHTOWER_CLIENT_DIR="${CLIENT_DIR}" \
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
#
# The hub holds NO credentials toward this host. This host pushes; it is never reached.
# A VM that is not approved can push nothing (its token is never issued).
set -euo pipefail

HUB="${WATCHTOWER_HUB:?set WATCHTOWER_HUB to the hub base URL (e.g. http://hub:8080)}"
VULS_URL="${WATCHTOWER_VULS_URL:-}"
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

# ---------- vuls scanner (opt-in côté cible) ----------------------------------
# Installe le binaire vuls (releases GitHub, arch native) + une config de scan
# SSH localhost (clé dédiée, non destructif sur authorized_keys/known_hosts).
# La cible ne fait que collecter ; la détection CVEs se fait côté hub.
install_vuls() {
  local arch
  case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) warn "architecture non supportée pour vuls: $(uname -m) — vulns désactivées"
       return 1 ;;
  esac
  local bin_url
  # Le nom exact de l'asset est vuls_<ver>_linux_<arch>.tar.gz — mais la
  # release contient aussi future-vuls_* et vuls-scanner_* : ancrer sur
  # /vuls (début de nom) sinon on télécharge le mauvais paquet.
  bin_url="$(curl -fsS https://api.github.com/repos/future-architect/vuls/releases/latest \
    | sed -n 's/.*"browser_download_url": *"\([^"]*linux_[^"]*\.tar\.gz\)".*/\1/p' \
    | grep -E "/(vuls_[0-9][^/]*|vuls)[._-]linux_${arch}(_[0-9.]+)?\.tar\.gz$" | head -n1)"
  if [[ -z "$bin_url" ]]; then
    warn "binaire vuls (${arch}) introuvable dans les releases GitHub — vulns désactivées"
    return 1
  fi
  local tmp
  tmp="$(mktemp -d)"
  if ! curl -fsSL "$bin_url" -o "$tmp/vuls.tar.gz" || ! tar -xzf "$tmp/vuls.tar.gz" -C "$tmp"; then
    warn "téléchargement/extraction vuls échouée — vulns désactivées"
    rm -rf "$tmp"; return 1
  fi
  local bin
  bin="$(find "$tmp" -name vuls -type f -perm -u+x 2>/dev/null | head -n1)"
  if [[ -z "$bin" ]]; then
    warn "binaire vuls absent dans l'archive — vulns désactivées"
    rm -rf "$tmp"; return 1
  fi
  install -m 755 "$bin" /usr/local/bin/vuls
  rm -rf "$tmp"

  # config de scan SSH 127.0.0.1 + clé dédiée (fast mode)
  local vdir="$CONF_DIR/vuls" user key port home_user
  # L'OPÉRATEUR qui a lancé le script (pas root : sshd autorise les comptes
  # AD, pas root — AllowGroups). SUDO_USER = l'utilisateur d'avant le sudo.
  user="${SUDO_USER:-$(whoami)}"
  home_user="$(getent passwd "${user}" | cut -d: -f6)"
  [[ -n "$home_user" ]] || home_user="${HOME}"
  port="${WATCHTOWER_SSHD_PORT:-22}"
  key="$vdir/id_ed25519"
  mkdir -p "$vdir"
  if [[ ! -f "$key" ]]; then
    ssh-keygen -t ed25519 -N '' -C "watchtower-$(hostname)" -f "$key" >/dev/null
  fi
  chmod 600 "$key"
  local pub ak="${home_user}/.ssh/authorized_keys"
  mkdir -p "${home_user}/.ssh" && chmod 700 "${home_user}/.ssh"
  pub="$(cat "$key.pub")"
  grep -qxF "$pub" "$ak" 2>/dev/null || echo "$pub" >> "$ak"
  # sshd StrictModes : modes > 600 => clé refusée ; certains sshd durcis
  # (AD) exigent en plus que le fichier soit owned par l'utilisateur, pas root
  chown "${user}" "$ak" 2>/dev/null || true
  chmod 600 "$ak"
  ssh-keyscan -p "$port" 127.0.0.1 2>/dev/null >> "${HOME}/.ssh/known_hosts" || true
  cat > "$vdir/config.toml" <<EOF
[servers.local]
  user = "$user"
  host = "127.0.0.1"
  port = "$port"
  keyPath = "$key"
  scanMode = ["fast"]
EOF
  chmod 600 "$vdir/config.toml"
  log "vuls installé + config de scan localhost prête ($vdir/config.toml)"
  return 0
}

# ---------- log shipper (opt-in côté cible) ----------------------------------
# Installe le binaire Grafana Alloy (releases GitHub, arch native), génère la
# config depuis les sources sélectionnées (journal + fichiers + containers
# docker), et met en place le service systemd qui pousse vers le Loki du hub.
# Le shipper ne tient aucun secret : un endpoint de push, rien d'autre.
install_alloy() {
  command -v python3 >/dev/null 2>&1 || { warn "python3 requis pour l'installation alloy (extraction zip) — logs désactivés"; return 1; }
  local arch
  case "$(uname -m)" in
    x86_64)  arch="amd64" ;;
    aarch64) arch="arm64" ;;
    *) warn "arch non supportée pour alloy : $(uname -m) — logs désactivés"; return 1 ;;
  esac
  [[ -n "$LOKI_URL" ]] || { warn "WATCHTOWER_LOKI_URL non défini — logs désactivés (vuls/état restent actifs)"; return 1; }
  local url
  url="$(curl -fsS https://api.github.com/repos/grafana/alloy/releases/latest \
    | sed -n 's/.*"browser_download_url": *"\([^"]*alloy-linux-'$arch'\.zip\)".*/\1/p' | head -n1)"
  [[ -n "$url" ]] || { warn "binaire alloy ($arch) introuvable dans les releases — logs désactivés"; return 1; }
  local tmp bin
  tmp="$(mktemp -d)"
  if ! curl -fsSL "$url" -o "$tmp/alloy.zip"; then
    warn "téléchargement alloy échoué — logs désactivés"
    rm -rf "$tmp"; return 1
  fi
  if ! python3 -m zipfile -e "$tmp/alloy.zip" "$tmp/"; then
    warn "extraction alloy échouée — logs désactivés"
    rm -rf "$tmp"; return 1
  fi
  bin="$(find "$tmp" -name "alloy-linux-$arch" -type f | head -n1)"
  [[ -n "$bin" ]] || bin="$(find "$tmp" -name 'alloy*' -type f | head -n1)"
  [[ -n "$bin" ]] || { warn "binaire alloy absent de l'archive — logs désactivés"; rm -rf "$tmp"; return 1; }
  install -m 755 "$bin" /usr/local/bin/alloy
  rm -rf "$tmp"
  log "alloy installé : $(alloy --version 2>/dev/null | head -n1 || echo ok)"

  # Config générée depuis la sélection (sel_logs : journal, /var/log/..., docker:<nom>.log)
  local log_files="" log_dockers=""
  local entry
  while IFS= read -r entry; do
    [[ -z "$entry" ]] && continue
    case "$entry" in
      journal) : ;;
      docker:*)
        # nom de container brut (le suffixe .log est un marqueur de détection ;
        # l'alloy attend le nom de container, sans .log)
        dn="${entry#docker:}"
        log_dockers+="${dn%.log}"$'\n'
        ;;
      *)
        log_files+="$entry"$'\n'
        ;;
    esac
  done <<<"$sel_logs"

  # Le dossier de config n'existe pas avant l'approbation (l'agent.conf est
  # écrit plus tard) : le créer ici, sinon la génération de config échoue.
  mkdir -p "$CONF_DIR"
  WT_HOST="$HOSTNAME_VAL" WT_LOKI_URL="$LOKI_URL" WT_LOKI_USER="$LOKI_USER" WT_LOKI_PASS="$LOKI_PASS" \
  WT_LOG_FILES="$log_files" WT_LOG_DOCKERS="$log_dockers" \
  python3 - "$(dirname "$(readlink -f "$0")")/alloy/watchtower-alloy.hcl" "$CONF_DIR/alloy.hcl" <<'PY'
import os, sys
tpl, out = sys.argv[1], sys.argv[2]
host = os.environ["WT_HOST"]; loki = os.environ["WT_LOKI_URL"]
lu = os.environ.get("WT_LOKI_USER", ""); lp = os.environ.get("WT_LOKI_PASS", "")
files = [l for l in os.environ.get("WT_LOG_FILES", "").splitlines() if l.strip()]
dockers = [l for l in os.environ.get("WT_LOG_DOCKERS", "").splitlines() if l.strip()]
file_block = ""
if files:
    entries = "\n".join(f'    {{__path__ = "{f}"}},' for f in files)
    file_block = (
        'loki.source.file "files" {\n'
        "  targets = [\n" + entries + "\n  ]\n"
        "  forward_to = [loki.write.hub.receiver]\n}\n"
    )
docker_block = ""
if dockers:
    # v1.22 : targets = liste d'OBJETS { name = "conteneur" } (pas de strings)
    targets = ", ".join(f'{{ name = "{d}" }}' for d in dockers)
    docker_block = (
        'loki.source.docker "containers" {\n'
        '  host = "unix:///var/run/docker.sock"\n'
        f'  labels = {{ host = "{host}" }}\n'
        f"  targets = [{targets}]\n"
        "  forward_to = [loki.write.hub.receiver]\n}\n"
    )
text = open(tpl).read()
text = text.replace("{{HOST}}\n", host + "\n").replace("{{HOST}}", host)
text = text.replace("{{LOKI_URL}}", loki)
text = text.replace("{{LOKI_USER}}", lu).replace("{{LOKI_PASS}}", lp)
text = text.replace("{{FILE_BLOCK}}\n", file_block).replace("{{FILE_BLOCK}}", file_block)
text = text.replace("{{DOCKER_BLOCK}}\n", docker_block).replace("{{DOCKER_BLOCK}}", docker_block)
open(out, "w").write(text)
PY
  log "config alloy générée ($CONF_DIR/alloy.hcl)"

  # systemd (root requis pour journal + socket docker)
  if [[ "$EUID" != "0" ]]; then
    warn "alloy installé mais service systemd non activé (root requis) — les logs ne seront pas poussés"
    return 1
  fi
  install -m 644 "$(dirname "$(readlink -f "$0")")/alloy/watchtower-alloy.service" /etc/systemd/system/watchtower-alloy.service
  systemctl daemon-reload
  systemctl enable --now watchtower-alloy
  sleep 2
  if systemctl is-active --quiet watchtower-alloy; then
    log "shipper logs actif : journal$( [[ -n "$log_files" ]] && echo " + fichiers" )$( [[ -n "$log_dockers" ]] && echo " + containers" ) -> $LOKI_URL"
  else
    warn "service watchtower-alloy pas actif : $(systemctl status watchtower-alloy --no-pager -l | tail -n2)"
    return 1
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

  # 2b. vuls scanner (opt-in) : env explicite en non-interactif, menu sinon
  local do_vuls=0 ans
  if [[ "${WATCHTOWER_INSTALL_VULS:-0}" == "1" ]]; then
    do_vuls=1
  elif [[ "$NONINTERACTIVE" != "1" && -t 0 ]]; then
    read -r -p "  installer le scanner vuls sur cette cible ? [o/N] " ans
    [[ "${ans:-}" =~ ^[oO] ]] && do_vuls=1
  fi
  if [[ "$do_vuls" == "1" ]]; then
    install_vuls || warn "vuls non installé (les vulns ne seront pas poussées par cette cible)"
  fi

  # 2c. log shipper Alloy (opt-in) : journal + fichiers + containers -> Loki hub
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
VULS_URL="$VULS_URL"
VULS_USER="${WATCHTOWER_VULS_USER:-}"
VULS_PASS="${WATCHTOWER_VULS_PASS:-}"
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
  log "Done. This host now reports to $HUB."
}

main "$@"
WTBOOT_ENROLL_EOF

cat > "${CLIENT_DIR}/watchtower-collect.sh" <<'WTBOOT_COLLECT_EOF'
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
WTBOOT_COLLECT_EOF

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

chmod +x "${CLIENT_DIR}/watchtower-enroll.sh" "${CLIENT_DIR}/watchtower-collect.sh"

# Intégrité : un paste/transport corrompu rendrait les fichiers embarqués
# inutilisables — vérifier les empreintes AVANT d'en faire quoi que ce soit.
log "vérification d'intégrité des fichiers embarqués..."
( cd "${CLIENT_DIR}" && sha256sum --check --quiet - <<WTBOOT_CHECKSUMS
976076fa34f7d1ff5ed77862b98c03eb53ad512bfe7ed0ca18d238234c86233b  watchtower-enroll.sh
b962351d8702bd0a7467a503d41c383fba0be3dccaf90429273b59519a03f91e  watchtower-collect.sh
aad0681cbab5fe4a92d68cc7a108fb88950d10342663d62a4d5e6e4650af7123  alloy/watchtower-alloy.hcl
6c52bc713f7bb2319b072d279a518a17f64a20c98030755c9b53570e63770a6a  alloy/watchtower-alloy.service
WTBOOT_CHECKSUMS
) || die "fichier(s) embarqué(s) altéré(s) — le script a mal été copié/collé : recopier tout le contenu (bash -n ne suffit pas à le détecter)"
log "client déployé dans ${CLIENT_DIR} (rev fdc10c1, intégrité OK)"

# ------------------ 2+3. enrollment (non-interactif) ------------------------
if [[ "${INSTALL_ALLOY}" == "1" ]] && ! command -v python3 >/dev/null 2>&1; then
  warn "python3 manquant : l'installation Alloy sera désactivée (apt install python3 pour l'activer)"
  INSTALL_ALLOY=0
fi

export WATCHTOWER_HUB="http://${HUB_IP}:${ENROLL_PORT}"
export WATCHTOWER_VULS_URL="http://${HUB_IP}:${GW_PORT}/vuls"
export WATCHTOWER_LOKI_URL="http://${HUB_IP}:${GW_PORT}/loki"
export WATCHTOWER_VULS_USER="${GW_USER}"
export WATCHTOWER_VULS_PASS="${GW_PASS}"
export WATCHTOWER_LOKI_USER="${GW_USER}"
export WATCHTOWER_LOKI_PASS="${GW_PASS}"
export WATCHTOWER_NONINTERACTIVE=1
export WATCHTOWER_INSTALL_VULS="${INSTALL_VULS}"
export WATCHTOWER_INSTALL_ALLOY="${INSTALL_ALLOY}"
export WATCHTOWER_POLL_TIMEOUT="${WATCHTOWER_POLL_TIMEOUT:-3600}"

log "enrollment → ${WATCHTOWER_HUB} (vuls=${INSTALL_VULS}, alloy=${INSTALL_ALLOY})"
bash "${CLIENT_DIR}/watchtower-enroll.sh"

[[ -r /etc/watchtower/agent.conf ]] || die "agent.conf absent après enrollment"

# ------------------ 4. collecteur périodique (timer systemd) ----------------
cat > /etc/systemd/system/watchtower-collect.service <<WTBOOT_TIMER_SVC
[Unit]
Description=Watchtower cible — push état + vulns au hub

[Service]
Type=oneshot
ExecStart=${CLIENT_DIR}/watchtower-collect.sh
WTBOOT_TIMER_SVC

cat > /etc/systemd/system/watchtower-collect.timer <<'WTBOOT_TIMER_TIMER'
[Unit]
Description=Watchtower cible — collecteur (15 min)

[Timer]
OnBootSec=2min
OnUnitActiveSec=15min
Persistent=true

[Install]
WantedBy=timers.target
WTBOOT_TIMER_TIMER

systemctl daemon-reload
systemctl enable --now watchtower-collect.timer
systemctl is-active --quiet watchtower-collect.timer || die "timer du collecteur non actif"

# ------------------ smoke : premier push immédiat ---------------------------
"${CLIENT_DIR}/watchtower-collect.sh"
log "premier push OK (token accepté par le hub)"

# ------------------ récap ----------------------------------------------------
log "CIBLE $(hostname) opérationnelle vers ${WATCHTOWER_HUB}"
log "  collecteur : systemd timer watchtower-collect (toutes les 15 min)"
if [[ "${INSTALL_ALLOY}" == "1" ]]; then
  if systemctl is-active --quiet watchtower-alloy.service 2>/dev/null; then
    log "  alloy (logs → Loki) : actif"
  else
    warn "  alloy (logs → Loki) : non actif — journalctl -u watchtower-alloy"
  fi
fi
log "  prochain push : ≤ 15 min (ou à la main : ${CLIENT_DIR}/watchtower-collect.sh)"
