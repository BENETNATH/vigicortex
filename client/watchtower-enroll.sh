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
