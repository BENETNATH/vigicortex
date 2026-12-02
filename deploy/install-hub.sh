#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Install the VigiCortex v2 hub on this machine (Debian/Ubuntu, Python >= 3.10). One command:
#   sudo ./deploy/install-hub.sh            install / upgrade
#   sudo ./deploy/install-hub.sh --dry-run  show what would be done
# Re-runnable: configuration (/etc/vigicortex/hub.env) and data are never overwritten.
set -euo pipefail

DRY=0
[[ "${1:-}" == "--dry-run" ]] && DRY=1
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP=/opt/vigicortex-hub
ETC=/etc/vigicortex
USER_NAME=vc-hub

run() { echo "+ $*"; if (( ! DRY )); then "$@"; fi; }
[[ $EUID -eq 0 || $DRY -eq 1 ]] || { echo "run as root (sudo)" >&2; exit 1; }

command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 1; }
python3 - <<'PY' || { echo "Python >= 3.10 is required for the hub" >&2; exit 1; }
import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)
PY
python3 -c "import venv, ensurepip" 2>/dev/null || { echo "install python3-venv first" >&2; exit 1; }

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
