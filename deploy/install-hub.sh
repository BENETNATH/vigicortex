#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Install the VigiCortex hub on this machine (Debian/Ubuntu, Python >= 3.10). One command:
#   sudo ./deploy/install-hub.sh            install / upgrade
#   sudo ./deploy/install-hub.sh --dry-run  show what would be done
#   sudo ./deploy/install-hub.sh --preflight only check prerequisites (disk, memory, ports, systemd)
#   sudo ./deploy/install-hub.sh --tls-ip 192.0.2.10
#        internal network without DNS: creates a private CA + certificate for that address
#        (deploy/make-tls.sh), serves TLS directly on the ingest port for clients, keeps the
#        portal on 127.0.0.1 (reach it with an SSH tunnel), and writes /etc/vigicortex-hub/deploy.env
#        so vc-deploy run on this machine needs no other setting. --tls-name NAME adds a DNS name.
#   --data-dir DIR   put the database, feeds and backups on another partition (default
#                    /var/lib/vigicortex); the preflight suggests one when /var is too small.
# Re-runnable: configuration (/etc/vigicortex-hub/hub.env) and data are never overwritten. The
# options are remembered (/etc/vigicortex-hub/install.conf, data dir in hub.env): later, just
#   sudo vigicortex-update        pull this checkout and re-install with the same options
set -euo pipefail

DRY=0
PREFLIGHT_ONLY=0
TLS_IPS=()
TLS_NAMES=()
DATA_DIR_OPT=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY=1 ;;
    --preflight) PREFLIGHT_ONLY=1 ;;
    --tls-ip) TLS_IPS+=("${2:?--tls-ip needs an address}"); shift ;;
    --tls-name) TLS_NAMES+=("${2:?--tls-name needs a name}"); shift ;;
    --data-dir) DATA_DIR_OPT="${2:?--data-dir needs a directory}"; shift ;;
    -h|--help) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP=/opt/vigicortex-hub
ETC="${VC_TEST_ETC:-/etc/vigicortex-hub}"   # hub only: /etc/vigicortex belongs to the client agent
USER_NAME=vc-hub

# options of the previous run (no shell parsing: only an IP or a host name is taken from each line)
SAVED="$ETC/install.conf"
if (( ${#TLS_IPS[@]} == 0 )) && [[ -r "$SAVED" ]]; then
  while IFS='=' read -r k v || [[ -n "$k" ]]; do
    case "$k" in
      TLS_IP)   [[ "$v" =~ ^[0-9A-Fa-f:.]+$ ]] && TLS_IPS+=("$v") ;;
      TLS_NAME) [[ "$v" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]] && TLS_NAMES+=("$v") ;;
    esac
  done < "$SAVED"
  (( ${#TLS_IPS[@]} )) && echo "options remembered in $SAVED: --tls-ip ${TLS_IPS[*]}${TLS_NAMES[*]:+ --tls-name ${TLS_NAMES[*]}}"
fi

run() { echo "+ $*"; if (( ! DRY )); then "$@"; fi; }
[[ $EUID -eq 0 || $DRY -eq 1 || $PREFLIGHT_ONLY -eq 1 ]] || { echo "run as root (sudo)" >&2; exit 1; }

# ---------------------------------------------------------------- preflight (changes nothing)
FAILS=0
chk()  { if [[ "$1" == ok ]]; then echo "[ok  ] $2"; elif [[ "$1" == warn ]]; then echo "[warn] $2"; else echo "[FAIL] $2"; FAILS=$((FAILS+1)); fi; }
mnt_of()  { local p="$1"; while [[ ! -e "$p" ]]; do p="$(dirname "$p")"; done; df -P "$p" | awk 'NR==2 {print $6}'; }
free_mb() { local p="$1"; while [[ ! -e "$p" ]]; do p="$(dirname "$p")"; done; df -Pm "$p" | awk 'NR==2 {print $4}'; }

if command -v python3 >/dev/null && python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then
  chk ok "python $(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
else chk fail "Python >= 3.10 is required for the hub"; fi
python3 -c "import venv, ensurepip" 2>/dev/null && chk ok "python3-venv" || chk fail "python3-venv is missing (apt install python3-venv)"
[[ -d /run/systemd/system ]] && chk ok "systemd is the running init" || chk fail "systemd is required"
DATA_DIR="${VC_DATA_DIR:-/var/lib/vigicortex}"
envget() {   # envget KEY DEFAULT: read hub.env like systemd does (never with a shell: values may hold < > ; $)
  python3 - "$ETC/hub.env" "$1" "${2:-}" <<'PY'
import re, sys
path, key, default = sys.argv[1:4]
try:
    text = open(path, encoding="utf-8").read()
except OSError:
    print(default); sys.exit(0)
val = default
for line in text.splitlines():
    line = line.strip()
    if line.startswith("export "):
        line = line[7:].lstrip()
    k, sep, v = line.partition("=")
    if sep and k.strip() == key and not line.startswith(("#", ";")):
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
            v = v[1:-1]
        val = v
print(val or default)
PY
}
[[ -r "$ETC/hub.env" ]] && DATA_DIR="$(envget VC_DATA_DIR /var/lib/vigicortex)"
ENV_DATA_DIR="$DATA_DIR"
[[ -n "$DATA_DIR_OPT" ]] && DATA_DIR="${DATA_DIR_OPT%/}"
case "$DATA_DIR" in
  /home|/home/*|/root|/root/*|/tmp|/tmp/*|/var/tmp|/var/tmp/*|/run|/run/*|/dev/*|/proc/*|/sys/*)
    chk fail "data directory $DATA_DIR: not allowed (hidden or temporary for the hardened service); use e.g. /srv/vigicortex or /data/vigicortex" ;;
  /*[[:space:]]*) chk fail "data directory '$DATA_DIR': no spaces allowed" ;;
  /?*) ;;
  *) chk fail "data directory '$DATA_DIR' must be an absolute path" ;;
esac
if [[ -e "$DATA_DIR" && ! -d "$DATA_DIR" ]]; then chk fail "$DATA_DIR exists and is not a directory"; fi
[[ "$DATA_DIR" == /* ]] || DATA_DIR=/var/lib/vigicortex   # (already refused above) keep the space checks meaningful
if [[ -n "$DATA_DIR_OPT" && -r "$ETC/hub.env" && "$ENV_DATA_DIR" != "$DATA_DIR" ]]; then
  chk fail "$ETC/hub.env already uses VC_DATA_DIR=$ENV_DATA_DIR; move the data and edit hub.env yourself"
fi
m=$(free_mb "$APP"); (( ${m:-0} >= 300 )) && chk ok "$APP: ${m} MB free (300 MB needed for the virtualenv)"   || chk fail "$APP: ${m:-?} MB free, 300 MB needed"
m=$(free_mb "$DATA_DIR"); if (( ${m:-0} >= 2048 )); then chk ok "$DATA_DIR: ${m} MB free"
elif (( ${m:-0} >= 1024 )); then chk warn "$DATA_DIR: ${m} MB free (2 GB recommended: feeds, database, 7 backups)"
else chk fail "$DATA_DIR: ${m:-?} MB free, at least 1 GB needed (feeds, database, backups)"; fi
if (( ${m:-0} < 2048 )); then   # suggest the partition with the most room (never /home, /tmp, /boot)
  best="$(df -Pm -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs 2>/dev/null \
          | awk 'NR>1 && $6 !~ /^\/(home|tmp|boot|var\/tmp|run|snap)(\/|$)/ {print $4, $6}' | sort -rn | head -1)"
  bmb="${best%% *}"; bmnt="${best#* }"
  if [[ -n "$best" ]] && (( ${bmb:-0} >= 2048 )) && [[ "$bmnt" != "$(mnt_of "$DATA_DIR")" ]]; then
    if [[ "$bmnt" == / ]]; then sug=/srv/vigicortex; else sug="$bmnt/vigicortex"; fi
    echo "[hint] $bmnt has $bmb MB free: add  --data-dir $sug  to keep the database, feeds and backups there"
  fi
fi
# every real partition, so a full /, /var or /boot is seen before installing (the hub VM is
# often a single-partition machine where program, data and backups all land on /)
while read -r mnt avail pct; do
  used=${pct%%%}
  where=""; [[ "$(mnt_of "$APP")" == "$mnt" ]] && where=" <- program"
  [[ "$(mnt_of "$DATA_DIR")" == "$mnt" ]] && where="$where <- data"
  if (( used >= 90 )); then chk warn "partition $mnt: $((avail/1024)) MB free, $pct used$where"
  else chk ok "partition $mnt: $((avail/1024)) MB free, $pct used$where"; fi
done < <(df -Pk -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs 2>/dev/null | awk 'NR>1 {print $6, $4, $5}')
mem=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo)
(( ${mem:-0} >= 300 )) && chk ok "available memory ${mem} MB" || chk warn "available memory ${mem:-?} MB (hub capped at 512 MB, ~250 MB used)"
for port in "${VC_INGEST_PORT:-8780}" "${VC_ADMIN_PORT:-8781}"; do
  if command -v ss >/dev/null && ss -Hltn "sport = :$port" | grep -q .; then
    if systemctl is-active --quiet vigicortex-hub 2>/dev/null; then chk ok "port $port used by the running hub (upgrade)"
    else chk fail "port $port is already in use by another program"; fi
  else chk ok "port $port free"; fi
done
# the feed actually configured (a mirror may replace the Debian tracker); none when feeds are off
FEED_URL="$(envget VC_FEED_DEBIAN_URL https://security-tracker.debian.org/tracker/data/json)"
if [[ "${VC_DISABLE_FEEDS:-$(envget VC_DISABLE_FEEDS '')}" == 1 ]]; then
  chk ok "vulnerability feeds disabled (VC_DISABLE_FEEDS=1): no outbound check"
elif command -v python3 >/dev/null && python3 - "$FEED_URL" <<'PY' 2>/dev/null; then chk ok "outbound HTTPS to the vulnerability feeds"; else chk warn "cannot reach ${FEED_URL%%/tracker/*} over HTTPS (feeds will fail until fixed)"; fi
import sys, urllib.parse, urllib.request
u = urllib.parse.urlsplit(sys.argv[1])
urllib.request.urlopen(urllib.request.Request("%s://%s/" % (u.scheme, u.netloc), method="HEAD"), timeout=10).close()
PY
if (( ${#TLS_IPS[@]} )); then
  command -v openssl >/dev/null && chk ok "openssl (private TLS certificate)" || chk fail "openssl is missing (apt install openssl)"
  mine="$( (ip -o addr show 2>/dev/null || true) | awk '$3 ~ /^inet/ {split($4, x, "/"); if (x[1] !~ /^(127\.|::1|fe80)/) printf "%s ", x[1]}')"
  for a in "${TLS_IPS[@]}"; do
    if ! python3 -c 'import ipaddress,sys; ipaddress.ip_address(sys.argv[1])' "$a" 2>/dev/null; then
      res="$( (getent ahostsv4 "$a" 2>/dev/null || true) | awk 'NR==1 {print $1}')"
      chk fail "--tls-ip '$a' is not an IP address: give the address clients use${res:+ ($a resolves to $res)}${mine:+; this machine: $mine}; a name can be added with --tls-name $a"
    elif [[ " $mine " == *" $a "* ]]; then chk ok "$a is an address of this machine"
    else chk warn "$a is not configured on this machine (fine behind NAT; clients must reach it)${mine:+; this machine: $mine}"; fi
  done
fi
if (( FAILS )); then echo "preflight: FAILED ($FAILS blocking problem(s)); nothing was changed." >&2; exit 3; fi
echo "preflight: PASSED"
(( PREFLIGHT_ONLY )) && exit 0

id -u "$USER_NAME" >/dev/null 2>&1 || run useradd --system --no-create-home --home-dir /nonexistent \
  --shell /usr/sbin/nologin "$USER_NAME"
# before an upgrade: a consistent copy of the database (the new version may migrate its schema
# at start). Plain sqlite3 from the system Python: works whatever hub version is installed.
DB_FILE="$DATA_DIR/vigicortex.db"
if [[ -f "$DB_FILE" ]]; then
  echo "+ backup $DB_FILE -> $DATA_DIR/backups/pre-upgrade-<time>.db (last 3 kept)"
  if (( ! DRY )); then
    install -d -o "$USER_NAME" -g "$USER_NAME" -m 0700 "$DATA_DIR/backups"
    runuser -u "$USER_NAME" -- python3 - "$DB_FILE" "$DATA_DIR/backups" <<'PY' || { echo "pre-upgrade backup FAILED: nothing was changed" >&2; exit 4; }
import glob, os, shutil, sqlite3, sys, time
db, d = sys.argv[1], sys.argv[2]
need = 2 * os.path.getsize(db) + 64 * 1024 * 1024
if shutil.disk_usage(d).free < need:
    sys.exit("not enough free space in %s for a copy of the database (%d MB needed)" % (d, need >> 20))
dest = os.path.join(d, time.strftime("pre-upgrade-%Y%m%d-%H%M%S.db"))
src, dst = sqlite3.connect(db), sqlite3.connect(dest + ".tmp")
try:
    src.backup(dst)
finally:
    dst.close(); src.close()
os.chmod(dest + ".tmp", 0o600)
os.replace(dest + ".tmp", dest)
for old in sorted(glob.glob(os.path.join(d, "pre-upgrade-*.db")))[:-3]:
    os.unlink(old)
print("  saved", dest)
PY
  fi
fi
run install -d -m 0755 "$APP"
[[ -d "$APP/venv" ]] || run python3 -m venv "$APP/venv"
# exact, hash-checked dependency versions (deploy/requirements.lock, tested in CI), then this
# checkout itself without resolving anything else: an install never picks up an untested release
run "$APP/venv/bin/pip" install --quiet --require-hashes -r "$SRC/deploy/requirements.lock"
run "$APP/venv/bin/pip" install --quiet --no-deps --no-build-isolation --force-reinstall "$SRC"
run install -d -o root -g "$USER_NAME" -m 0755 "$ETC"   # hub.env (0640) and tls/ (0750) protect themselves
set_env() {   # set_env KEY VALUE: replace "KEY=" or "#KEY=" in hub.env, else append
  local k="$1" v="$2"
  echo "+ hub.env: $k=$v"
  (( DRY )) && return 0
  if grep -qE "^#?$k=" "$ETC/hub.env"; then
    python3 - "$ETC/hub.env" "$k" "$v" <<'PY'
import re, sys
path, key, val = sys.argv[1:4]
text = open(path).read()
text = re.sub(r"(?m)^#?%s=.*$" % re.escape(key), lambda m: "%s=%s" % (key, val), text, count=1)
open(path, "w").write(text)
PY
  else
    printf '%s=%s\n' "$k" "$v" >> "$ETC/hub.env"
  fi
}
NEW_ENV=0
if [[ ! -e "$ETC/hub.env" ]]; then
  run install -o root -g "$USER_NAME" -m 0640 "$SRC/deploy/hub.env.example" "$ETC/hub.env"
  NEW_ENV=1
fi
if [[ "$DATA_DIR" != /var/lib/vigicortex ]]; then
  [[ "$ENV_DATA_DIR" != "$DATA_DIR" ]] && set_env VC_DATA_DIR "$DATA_DIR"
  # the hardened unit only lets the hub write its StateDirectory: allow this one too
  echo "+ /etc/systemd/system/vigicortex-hub.service.d/data-dir.conf: ReadWritePaths=$DATA_DIR"
  if (( ! DRY )); then
    install -d -m 0755 /etc/systemd/system/vigicortex-hub.service.d
    printf '[Service]\nReadWritePaths=%s\n' "$DATA_DIR" > /etc/systemd/system/vigicortex-hub.service.d/data-dir.conf
    chmod 0644 /etc/systemd/system/vigicortex-hub.service.d/data-dir.conf
  fi
fi
if (( ${#TLS_IPS[@]} )); then
  TLS_DIR="$ETC/tls"
  args=()
  for a in "${TLS_IPS[@]}"; do args+=(--ip "$a"); done
  for n in "${TLS_NAMES[@]}"; do args+=(--name "$n"); done
  if [[ -f "$TLS_DIR/ca.key" ]]; then
    echo "TLS: existing private CA kept ($TLS_DIR); renew with: sudo deploy/make-tls.sh --renew ${args[*]}"
  else
    run "$SRC/deploy/make-tls.sh" --dir "$TLS_DIR" --group "$USER_NAME" "${args[@]}"
  fi
  INGEST_PORT="$(envget VC_INGEST_PORT 8780)"
  ADMIN_PORT="$(envget VC_ADMIN_PORT 8781)"
  if (( NEW_ENV )); then
    set_env VC_TLS_CERT "$TLS_DIR/hub.pem"
    set_env VC_TLS_KEY "$TLS_DIR/hub.key"
    set_env VC_INGEST_BIND 0.0.0.0
    set_env VC_ADMIN_BIND 127.0.0.1
    set_env VC_PUBLIC_URL "https://127.0.0.1:$ADMIN_PORT"
    net="$( (ip -o addr show 2>/dev/null || true) | awk -v a="${TLS_IPS[0]}" '{split($4, x, "/"); if (x[1] == a) print $4}' | head -1)"
    if [[ -n "$net" ]]; then
      cidr="$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_interface(sys.argv[1]).network)' "$net")"
      set_env VC_INGEST_ALLOW_CIDRS "$cidr"
      echo "   (only $cidr may reach the ingest port; edit VC_INGEST_ALLOW_CIDRS if clients live elsewhere)"
    fi
  else
    missing=()
    [[ -n "$(envget VC_TLS_CERT '')" ]] || missing+=("VC_TLS_CERT=$TLS_DIR/hub.pem")
    [[ -n "$(envget VC_TLS_KEY '')" ]] || missing+=("VC_TLS_KEY=$TLS_DIR/hub.key")
    [[ "$(envget VC_INGEST_BIND 127.0.0.1)" != 127.0.0.1 ]] || missing+=("VC_INGEST_BIND=0.0.0.0")
    if (( ${#missing[@]} )); then
      echo "TLS: $ETC/hub.env is kept as is, but lacks: ${missing[*]}"
    else
      echo "TLS: $ETC/hub.env kept (certificate and ingest address already set)"
    fi
  fi
  echo "+ write $ETC/deploy.env (non-secret defaults for vc-deploy on this machine)"
  if (( ! DRY )); then
    umask 022
    cat > "$ETC/deploy.env" <<DEP
# Written by install-hub.sh. Not secret: URLs and the CA clients pin. vc-deploy reads it.
VC_INGEST_URL=https://${TLS_IPS[0]}:$INGEST_PORT
VC_ADMIN_URL=$( [[ "$(envget VC_ADMIN_TLS 1)" =~ ^(0|false|no|off)$ ]] && echo http || echo https )://127.0.0.1:$ADMIN_PORT
VC_CA=$ETC/ca.pem
DEP
    install -m 0644 "$TLS_DIR/ca.pem" "$ETC/ca.pem"     # readable copy for vc-deploy (tls/ is 0750)
    chmod 0644 "$ETC/deploy.env"
  fi
  # the address machines use to reach the hub: the portal's "Add a host" command needs it
  if [[ -z "$(envget VC_INGEST_URL '')" ]]; then
    set_env VC_INGEST_URL "https://${TLS_IPS[0]}:$INGEST_PORT"
  fi
fi
# public files for the one-command install of the portal ("Add a host"): the agent of THIS
# checkout and the private CA. Root-owned, read-only for the hub; pinned by SHA-256 in the command.
run install -d -m 0755 "$APP/dist"
run install -m 0644 "$SRC/client/vc-agent" "$APP/dist/vc-agent"
if [[ -f "$ETC/tls/ca.pem" ]]; then
  run install -m 0644 "$ETC/tls/ca.pem" "$APP/dist/ca.pem"
else
  run rm -f "$APP/dist/ca.pem"     # public certificate: clients use the system CAs
fi
(( NEW_ENV )) && echo "-> review $ETC/hub.env (notifications) and restart the hub after editing it"
run install -m 0644 "$SRC/deploy/systemd/vigicortex-hub.service" /etc/systemd/system/vigicortex-hub.service
# admin wrapper: loads hub.env and always runs as the service user (files stay owned by vc-hub)
echo "+ write /usr/local/bin/vigicortex-hub (wrapper)"
if (( ! DRY )); then
  cat > /usr/local/bin/vigicortex-hub <<WRAP
#!/bin/sh
# hub.env is read by the program itself, like systemd does (no shell parsing of passwords).
if [ "\$(id -u)" = 0 ]; then exec runuser -u $USER_NAME -- env VC_ENV_FILE=$ETC/hub.env $APP/venv/bin/vigicortex-hub "\$@"; fi
exec env VC_ENV_FILE=$ETC/hub.env $APP/venv/bin/vigicortex-hub "\$@"
WRAP
  chmod 0755 /usr/local/bin/vigicortex-hub
fi
run ln -sf "$APP/venv/bin/vcctl" /usr/local/bin/vcctl
# remember the options and install the one-word updater for this checkout
echo "+ write $SAVED and /usr/local/bin/vigicortex-update"
if (( ! DRY )); then
  { echo "# written by install-hub.sh: options reused by the next run and by vigicortex-update"
    for a in "${TLS_IPS[@]}"; do echo "TLS_IP=$a"; done
    for n in "${TLS_NAMES[@]}"; do echo "TLS_NAME=$n"; done
  } > "$SAVED"
  chmod 0644 "$SAVED"
  cat > /usr/local/bin/vigicortex-update <<UPD
#!/bin/sh
# Update the VigiCortex hub: fetch $SRC, show what changed, re-run the installer with the
# remembered options (TLS address and name, data directory). --force: re-install even if nothing changed.
set -e
[ "\$(id -u)" = 0 ] || exec sudo "\$0" "\$@"
SRC='$SRC'
git() { command git -c safe.directory="\$SRC" -C "\$SRC" "\$@"; }
force=0
if [ "\${1:-}" = "--force" ]; then force=1; shift; fi
# fetch, check, and only then move the checkout: a refused revision is never applied, so the
# next run fetches it again and refuses it again
before=\$(git rev-parse HEAD)
git fetch --quiet --tags
after=\$(git rev-parse '@{upstream}')
git merge-base --is-ancestor "\$before" "\$after" || { echo "REFUSING: \$after is not a fast-forward of \$before" >&2; exit 1; }
if [ "\$before" = "\$after" ] && [ "\$force" = 0 ]; then
echo "Already up to date: \$(git log -1 --format='%h %s (%cr)' \$after). Use --force to re-install anyway."
exit 0
fi
[ "\$before" = "\$after" ] || { echo "New since the last update:"; git log --format='  %h %s' "\$before..\$after"; echo; }
echo "Resolved revision: \$(git log -1 --format='%H %s (%cr)' "\$after")"
tag=\$(git tag --points-at "\$after" | head -n1)
if [ -n "\$tag" ] && git verify-tag "\$tag" >/dev/null 2>&1; then
  echo "Release tag \$tag: signature verified"
else
  if [ -n "\$tag" ]; then why="release tag \$tag is unsigned or its signature is invalid"; else why="no release tag on this revision"; fi
  if [ "\${VC_REQUIRE_SIGNED_TAG:-}" = 1 ]; then
    echo "REFUSING to install: VC_REQUIRE_SIGNED_TAG=1 and \$why; the checkout was left at \$before" >&2
    exit 1
  fi
  [ -z "\$tag" ] || echo "WARNING: \$why" >&2
fi
git merge --ff-only --quiet "\$after"
exec "\$SRC/deploy/install-hub.sh" "\$@"
UPD
  chmod 0755 /usr/local/bin/vigicortex-update
fi
# a port below 1024 (e.g. the portal on 80 behind a proxy): grant only the right to bind it
LOWPORT=/etc/systemd/system/vigicortex-hub.service.d/low-port.conf
low_port() { local p; p="$(envget "$1" "$2")"; [[ "$p" =~ ^[0-9]+$ ]] && (( p < 1024 )); }
if [[ -r "$ETC/hub.env" ]] && { low_port VC_ADMIN_PORT 8781 || low_port VC_INGEST_PORT 8780; }; then
  echo "+ $LOWPORT: CAP_NET_BIND_SERVICE (a port below 1024 is configured)"
  if (( ! DRY )); then
    install -d -m 0755 "$(dirname "$LOWPORT")"
    printf '[Service]\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n' > "$LOWPORT"
    chmod 0644 "$LOWPORT"
  fi
else
  run rm -f "$LOWPORT"
fi
run systemctl daemon-reload

if (( ! DRY )); then
  VC_DATA_DIR="$(envget VC_DATA_DIR /var/lib/vigicortex)"
  install -d -o "$USER_NAME" -g "$USER_NAME" -m 0700 "$VC_DATA_DIR"
  runuser -u "$USER_NAME" -- env VC_DATA_DIR="$VC_DATA_DIR" "$APP/venv/bin/vigicortex-hub" init
  if ! runuser -u "$USER_NAME" -- env VC_ENV_FILE="$ETC/hub.env" "$APP/venv/bin/vigicortex-hub" has-admin; then
    echo "Create the first portal account (admin), password 12+ characters:"
    runuser -u "$USER_NAME" -- env VC_ENV_FILE="$ETC/hub.env" "$APP/venv/bin/vigicortex-hub" set-password </dev/tty
  fi
fi
run systemctl enable vigicortex-hub
# restart (not just start): on an upgrade the running hub must pick up the new code and settings
run systemctl restart vigicortex-hub
if (( ! DRY )); then
  # "active" is not enough: both listeners (clients' ingest, portal) must accept connections
  want_ports=("$(envget VC_INGEST_PORT 8780)" "$(envget VC_ADMIN_PORT 8781)")
  up=0
  for _ in $(seq 1 15); do
    sleep 1
    systemctl is-active --quiet vigicortex-hub || continue
    up=1
    for p in "${want_ports[@]}"; do
      ss -Hltn "sport = :$p" | grep -q . || { up=0; break; }
    done
    (( up )) && break
  done
  if (( up )); then echo "vigicortex-hub is running (ports ${want_ports[*]} listening)"
  else echo "vigicortex-hub did NOT start correctly (ports ${want_ports[*]}): journalctl -u vigicortex-hub -n 30 --no-pager" >&2; exit 1; fi
fi
echo
# ---------------------------------------------------------------- summary
INGEST_URL="$(envget VC_INGEST_URL '')"
PUBLIC_URL="$(envget VC_PUBLIC_URL '')"
A_PORT="$(envget VC_ADMIN_PORT 8781)"
A_SCHEME=https; [[ "$(envget VC_ADMIN_TLS 1)" =~ ^(0|false|no|off)$ ]] && A_SCHEME=http
VERSION="$("$APP/venv/bin/python" -c 'import vigicortex; print(vigicortex.__version__)' 2>/dev/null || echo '?')"
echo
echo "VigiCortex hub $VERSION is running ($( (( NEW_ENV )) && echo 'new installation' || echo 'updated; configuration and data kept'))."
echo
if [[ -n "$PUBLIC_URL" && ! "$PUBLIC_URL" =~ ^https?://(127\.0\.0\.1|localhost|\[::1\])(:|/|$) ]]; then
  echo "  Portal            $PUBLIC_URL"
else
  echo "  Portal            from your computer: ssh -L $A_PORT:127.0.0.1:$A_PORT ${SUDO_USER:-you}@${TLS_IPS[0]:-<hub>}"
  echo "                    then open $A_SCHEME://127.0.0.1:$A_PORT$([[ $A_SCHEME == https ]] && echo ' (accept the private certificate once)')"
fi
if [[ -n "$INGEST_URL" ]]; then
  echo "  Agents report to  $INGEST_URL (this port must be open from the clients)"
else
  echo "  Agents report to  (not set) internal network: re-run with --tls-ip <hub address>;"
  echo "                    public names: a reverse proxy in front (deploy/Caddyfile.example)"
fi
echo "  Documentation     portal > Documentation"
echo
echo "Commands, on this hub:"
echo "  sudo vigicortex-hub check                          configuration, listeners, channels"
echo "  sudo vigicortex-update                             update the hub from $SRC"
echo "  cd $SRC"
echo "  client/vc-deploy upgrade --ask-pass                update the agent on every enrolled host"
echo "  client/vc-deploy install HOST... --ask-pass        add machines (one machine: portal > Add a host)"
echo "  client/vc-deploy logs HOST... --ask-pass --log 'name:file:/path/*.log'   add a log source"
echo "  sudo vigicortex-hub hosts                          enrolled machines and their addresses"
echo "  journalctl -u vigicortex-hub -f                    hub logs"
