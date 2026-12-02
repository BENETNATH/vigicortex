#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Install the VigiCortex v2 hub on this machine (Debian/Ubuntu, Python >= 3.10). One command:
#   sudo ./deploy/install-hub.sh            install / upgrade
#   sudo ./deploy/install-hub.sh --dry-run  show what would be done
#   sudo ./deploy/install-hub.sh --preflight only check prerequisites (disk, memory, ports, systemd, v1 leftovers)
# Re-runnable: configuration (/etc/vigicortex/hub.env) and data are never overwritten.
set -euo pipefail

DRY=0
[[ "${1:-}" == "--dry-run" ]] && DRY=1
# --preflight: only run the checks below
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP=/opt/vigicortex-hub
ETC=/etc/vigicortex
USER_NAME=vc-hub

run() { echo "+ $*"; if (( ! DRY )); then "$@"; fi; }
[[ $EUID -eq 0 || $DRY -eq 1 || "${1:-}" == "--preflight" ]] || { echo "run as root (sudo)" >&2; exit 1; }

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
[[ -r "$ETC/hub.env" ]] && DATA_DIR="$( (set -a; . "$ETC/hub.env"; echo "${VC_DATA_DIR:-/var/lib/vigicortex}") )"
m=$(free_mb "$APP"); (( ${m:-0} >= 300 )) && chk ok "$APP: ${m} MB free (300 MB needed for the virtualenv)"   || chk fail "$APP: ${m:-?} MB free, 300 MB needed"
m=$(free_mb "$DATA_DIR"); if (( ${m:-0} >= 2048 )); then chk ok "$DATA_DIR: ${m} MB free"
elif (( ${m:-0} >= 1024 )); then chk warn "$DATA_DIR: ${m} MB free (2 GB recommended: feeds, database, 7 backups)"
else chk fail "$DATA_DIR: ${m:-?} MB free, at least 1 GB needed (feeds, database, backups)"; fi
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
[[ -d /opt/vigicortex/hub || -f /etc/systemd/system/vigicortex-enrollment.service ]] \
  && chk fail "VigiCortex v1 is still installed: run deploy/cleanup/cleanup-v1.sh first" || chk ok "no v1 leftovers"
if command -v python3 >/dev/null && python3 - <<'PY' 2>/dev/null; then chk ok "outbound HTTPS to the vulnerability feeds"; else chk warn "cannot reach security-tracker.debian.org over HTTPS (feeds will fail until fixed)"; fi
import urllib.request; urllib.request.urlopen("https://security-tracker.debian.org/tracker/", timeout=10).close()
PY
if (( FAILS )); then echo "preflight: FAILED ($FAILS blocking problem(s)); nothing was changed." >&2; exit 3; fi
echo "preflight: PASSED"
[[ "${1:-}" == "--preflight" ]] && exit 0

id -u "$USER_NAME" >/dev/null 2>&1 || run useradd --system --no-create-home --home-dir /nonexistent \
  --shell /usr/sbin/nologin "$USER_NAME"
run install -d -m 0755 "$APP"
[[ -d "$APP/venv" ]] || run python3 -m venv "$APP/venv"
run "$APP/venv/bin/pip" install --quiet --upgrade "$SRC"
run install -d -o root -g "$USER_NAME" -m 0750 "$ETC"
if [[ ! -e "$ETC/hub.env" ]]; then
  run install -o root -g "$USER_NAME" -m 0640 "$SRC/deploy/hub.env.example" "$ETC/hub.env"
  echo "-> edit $ETC/hub.env (public URL, notifications) before exposing the hub"
fi
run install -m 0644 "$SRC/deploy/systemd/vigicortex-hub.service" /etc/systemd/system/vigicortex-hub.service
# admin wrapper: loads hub.env and always runs as the service user (files stay owned by vc-hub)
echo "+ write /usr/local/bin/vigicortex-hub (wrapper)"
if (( ! DRY )); then
  cat > /usr/local/bin/vigicortex-hub <<WRAP
#!/bin/sh
set -a; . $ETC/hub.env; set +a
export VC_DATA_DIR="\${VC_DATA_DIR:-/var/lib/vigicortex}"
if [ "\$(id -u)" = 0 ]; then exec runuser -u $USER_NAME -- $APP/venv/bin/vigicortex-hub "\$@"; fi
exec $APP/venv/bin/vigicortex-hub "\$@"
WRAP
  chmod 0755 /usr/local/bin/vigicortex-hub
fi
run ln -sf "$APP/venv/bin/vcctl" /usr/local/bin/vcctl
run systemctl daemon-reload

if (( ! DRY )); then
  set -a; . "$ETC/hub.env"; set +a
  export VC_DATA_DIR="${VC_DATA_DIR:-/var/lib/vigicortex}"
  install -d -o "$USER_NAME" -g "$USER_NAME" -m 0700 "$VC_DATA_DIR"
  runuser -u "$USER_NAME" -- env VC_DATA_DIR="$VC_DATA_DIR" "$APP/venv/bin/vigicortex-hub" init
  if [[ ! -s "$VC_DATA_DIR/operator.json" ]]; then
    echo "Set the portal password now (12+ characters):"
    runuser -u "$USER_NAME" -- env VC_DATA_DIR="$VC_DATA_DIR" "$APP/venv/bin/vigicortex-hub" set-password </dev/tty
  fi
fi
run systemctl enable --now vigicortex-hub
echo
echo "Hub installed. Check:  vigicortex-hub check   |  journalctl -u vigicortex-hub -f"
echo "Next: put TLS in front (deploy/Caddyfile.example), then enroll clients with vc-deploy."
