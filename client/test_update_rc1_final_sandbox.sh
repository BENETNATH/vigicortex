#!/usr/bin/env bash
# test_update_rc1_final_sandbox.sh — sandbox de update-rc1-final.sh
# (sans sudo, sans systemd, sans hub) : installe les fichiers, prend la
# branche avertissement systemd, et reste idempotent.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
mkdir -p "$W/conf" "$W/client" "$W/bin"
# faux systemctl : simule l'absence de systemd (impossible d'installer dans
# /etc en sandbox) -> le pont doit prendre la branche avertissement, exit 0
printf '#!/bin/sh\nexit 1\n' > "$W/bin/systemctl"
chmod +x "$W/bin/systemctl"

printf 'HUB=http://127.0.0.1:1\nTOKEN=dummy\nLOKI_URL=http://127.0.0.1:9999/loki\nLOKI_USER=u\nLOKI_PASS=p\n' > "$W/conf/agent.conf"

PATH="$W/bin:$PATH" WATCHTOWER_SUDO= WATCHTOWER_CONF_DIR="$W/conf" WATCHTOWER_CLIENT_DIR="$W/client" \
  bash "$HERE/update-rc1-final.sh" > "$W/out.log" 2>&1
rc=$?
echo "exit: $rc"
cat "$W/out.log"
echo "---- vérifications:"
pass=0; fail=0
chk() { if eval "$2"; then echo "ok   - $1"; pass=$((pass+1)); else echo "FAIL - $1"; fail=$((fail+1)); fi; }
chk "wt-genlogs installé"        "[ -x '$W/client/wt-genlogs' ]"
chk "gen_alloy.py installé"      "[ -f '$W/client/alloy/gen_alloy.py' ]"
chk "log-sources.conf (22 src)"  "[ \"\$(sed -e '/^#/d' -e '/^[[:space:]]*\\\$/d' '$W/conf/log-sources.conf' | wc -l)\" = 22 ]"
chk "alloy.hcl généré mode 600"  "[ \"\$(stat -c '%a' '$W/conf/alloy.hcl')\" = 600 ]"
chk "sync.sh installé"           "[ -x '$W/client/watchtower-sync.sh' ]"
chk "sync.service installé"      "[ -f '$W/client/watchtower-sync.service' ]"
chk "sync.timer installé"        "[ -f '$W/client/watchtower-sync.timer' ]"
if PATH="$W/bin:$PATH" WATCHTOWER_SUDO= WATCHTOWER_CONF_DIR="$W/conf" WATCHTOWER_CLIENT_DIR="$W/client" \
  bash "$HERE/update-rc1-final.sh" >/dev/null 2>&1; then
  echo "ok   - 2e run idempotent"; pass=$((pass+1))
else
  echo "FAIL - 2e run idempotent"; fail=$((fail+1))
fi
echo "==== sandbox update-rc1-final: $pass ok, $fail FAIL"
[[ $fail -eq 0 ]]
