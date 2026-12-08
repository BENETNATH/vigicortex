#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Remove everything VigiCortex v1 installed on a hub VM and/or a client VM, so v2 starts clean.
#
#   cleanup-v1.sh                       dry run: lists what WOULD be done (default, changes nothing)
#   cleanup-v1.sh --apply               do it (asks you to type "yes" first)
#   cleanup-v1.sh --apply --yes         do it without the question (for vc-deploy / automation)
#
# Options
#   --role hub|client|auto   what to clean (default: auto = detect from what is installed)
#   --keep-data              keep v1 hub data (/opt/vigicortex/hub/data) and the Loki Docker volume
#   --no-backup              do not archive v1 hub data and config before deleting them
#   --prune-images           also remove the grafana/loki and nginx images v1 pulled
#   --keep-user              do not delete the v1 'vigicortex' system user
#
# Never touched: /etc/vigicortex/operator.env, /root/vigicortex-hub-secrets.env (your operator
# settings and generated secrets: they are listed, never deleted), and any file this script does not
# know to be v1's. A VigiCortex v2 agent/hub installed on the same machine is left alone.
set -euo pipefail

ROOT="${VC_CLEANUP_ROOT:-}"        # test hook: prefix for every path
APPLY=0; YES=0; ROLE=auto; KEEP_DATA=0; BACKUP=1; PRUNE=0; KEEP_USER=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --apply) APPLY=1 ;;
    --yes) YES=1 ;;
    --role) ROLE="${2:-}"; shift ;;
    --keep-data) KEEP_DATA=1 ;;
    --no-backup) BACKUP=0 ;;
    --prune-images) PRUNE=1 ;;
    --keep-user) KEEP_USER=1 ;;
    -h|--help) sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done
[[ "$ROLE" =~ ^(auto|hub|client)$ ]] || { echo "--role must be hub, client or auto" >&2; exit 2; }
if [[ -z "$ROOT" && $EUID -ne 0 ]]; then echo "run as root (sudo)" >&2; exit 1; fi

OPT="$ROOT/opt/vigicortex"
ETC="$ROOT/etc/vigicortex"
UNITS="$ROOT/etc/systemd/system"
COMPOSE_PROJECT="vigicortex-hub"
V1_USER="vigicortex"
UNIT_GLOBS=("vigicortex-*.service" "vigicortex-*.timer" "vigicortex-*.path")
# v2 unit names must survive a cleanup run on a machine that already has v2:
V2_UNITS=("vigicortex-agent.service" "vigicortex-agent.timer" "vigicortex-hub.service")
# files v1 put in /etc/vigicortex (agent.conf is only v1's when it is not v2's INI); globs allowed
V1_ETC_FILES=(ca.crt alloy.hcl "alloy.hcl.*" log-sources.conf client-manifest.pub "*.fingerprint"
              client-sync.state enroll.env agent.conf.v1 "agent.conf.bak-*" "fix-loki-channel.*.log"
              "install-alloy-shipper.*.log")
# units of the v1 CLIENT; every other vigicortex-* v1 unit belongs to the v1 hub
CLIENT_UNITS=(vigicortex-alloy.service vigicortex-collect.service vigicortex-collect.timer
              vigicortex-sync.service vigicortex-sync.timer)
V1_BINS=("$ROOT/usr/local/bin/alloy" "$ROOT/usr/local/bin/vc-genlogs")
V1_STATE=("$ROOT/var/lib/vigicortex-alloy")

ACTIONS=0
say()  { printf '%s\n' "$*"; }
act()  { ACTIONS=$((ACTIONS+1)); if (( APPLY )); then say "  -> $*"; else say "  would: $*"; fi; }
run()  { act "$*"; if (( APPLY )); then "$@" || say "     (failed, continuing)"; fi; }
have() { command -v "$1" >/dev/null 2>&1; }

is_v2_unit() { local u; for u in "${V2_UNITS[@]}"; do [[ "$1" == "$u" ]] && return 0; done; return 1; }
is_client_unit() { local u; for u in "${CLIENT_UNITS[@]}"; do [[ "$1" == "$u" ]] && return 0; done; return 1; }
PLANNED=()      # files this run deletes (or would delete): never reported as "kept"

detect_roles() {
  local r=()
  [[ -d "$OPT/hub" ]] && r+=(hub)
  if [[ -d "$OPT/client" || -f "$UNITS/vigicortex-collect.timer" || -f "$UNITS/vigicortex-alloy.service" \
        || -f "$UNITS/vigicortex-sync.timer" ]]; then r+=(client); fi
  if [[ -f "$UNITS/vigicortex-enrollment.service" ]] && ! [[ " ${r[*]:-} " == *" hub "* ]]; then r+=(hub); fi
  echo "${r[*]:-}"
}

if [[ "$ROLE" == auto ]]; then ROLES="$(detect_roles)"; else ROLES="$ROLE"; fi
if [[ -z "$ROLES" ]]; then say "No VigiCortex v1 installation detected here. Nothing to do."; exit 0; fi
# A v1 HUB on this machine while only the client role is requested (e.g. `vc-deploy cleanup-v1`,
# which always passes --role client): the hub parts are left untouched, because they must be
# stopped and backed up first, which only the hub role does.
HUB_HERE=0
if [[ -d "$OPT/hub" || -f "$UNITS/vigicortex-enrollment.service" ]]; then HUB_HERE=1; fi
PROTECT_HUB=0
if (( HUB_HERE )) && [[ " $ROLES " != *" hub "* ]]; then PROTECT_HUB=1; fi

say "VigiCortex v1 cleanup — roles: $ROLES — mode: $( ((APPLY)) && echo APPLY || echo DRY-RUN )"
if (( PROTECT_HUB )); then
  say "!! a VigiCortex v1 HUB is installed on this machine: only its client parts are cleaned here."
  say "!! For the hub, run on this machine:  sudo deploy/cleanup/cleanup-v1.sh   (stops Docker, backs up data)"
fi
say

list_v1_units() {
  local g f u
  for g in "${UNIT_GLOBS[@]}"; do
    for f in "$UNITS"/$g; do
      [[ -e "$f" ]] || continue
      u="$(basename "$f")"; is_v2_unit "$u" && continue
      echo "$u"
    done
  done | sort -u
}

step_units() {
  say "[systemd] v1 units"
  local u any=0
  while read -r u; do
    [[ -n "$u" ]] || continue
    if (( PROTECT_HUB )) && ! is_client_unit "$u"; then continue; fi
    any=1
    run systemctl disable --now "$u"
    run rm -f "$UNITS/$u"
  done < <(list_v1_units)
  if (( ! any )); then say "  (none)"; else run systemctl daemon-reload; run systemctl reset-failed; fi
}

step_hub() {
  say "[hub] Docker stack and data"
  if have docker && docker compose version >/dev/null 2>&1; then
    if [[ -f "$OPT/hub/docker-compose.yml" ]]; then
      if (( KEEP_DATA )); then run docker compose -p "$COMPOSE_PROJECT" -f "$OPT/hub/docker-compose.yml" down
      else run docker compose -p "$COMPOSE_PROJECT" -f "$OPT/hub/docker-compose.yml" down -v; fi
    fi
    local c
    for c in vc-loki vc-gateway; do
      if docker inspect "$c" >/dev/null 2>&1; then run docker rm -f "$c"; fi
    done
    if (( ! KEEP_DATA )) && docker volume inspect "${COMPOSE_PROJECT}_loki-data" >/dev/null 2>&1; then
      run docker volume rm "${COMPOSE_PROJECT}_loki-data"
    fi
    if docker network inspect "${COMPOSE_PROJECT}_default" >/dev/null 2>&1; then
      run docker network rm "${COMPOSE_PROJECT}_default"
    fi
    if (( PRUNE )); then run docker image rm grafana/loki:3.4 nginx:alpine; fi
  else
    say "  (docker not available: skipped)"
  fi
  v1_notify_hint
  if (( BACKUP && ! KEEP_DATA )) && [[ -d "$OPT/hub/data" || -d "$ETC" || -n "$(ls "$OPT"/hub/*.env 2>/dev/null)" ]]; then
    local b stamp f
    stamp="$(date +%F)"
    b="$ROOT/root/vigicortex-v1-backup-$stamp.tar.gz"
    local -a what=()
    [[ -d "$OPT/hub/data" ]] && what+=("${OPT#"$ROOT"/}/hub/data")
    [[ -d "$ETC" ]] && what+=("${ETC#"$ROOT"/}")
    for f in "$OPT"/hub/*.env; do [[ -f "$f" ]] && what+=("${f#"$ROOT"/}"); done   # alert.env: your notification settings
    act "archive v1 hub data and config to $b (mode 600; delete it once v2 is validated)"
    if (( APPLY )); then
      mkdir -p "$(dirname "$b")"
      ( umask 077; tar czf "$b" -C "${ROOT:-/}" "${what[@]}" ) || { say "backup FAILED, aborting"; exit 1; }
    fi
  fi
  if (( KEEP_DATA )); then say "  keeping $OPT/hub/data (--keep-data)"; fi
  return 0
}

v1_notify_hint() {
  # v1 kept the hub's notification settings in /opt/vigicortex/hub/alert.env (synced from operator.env).
  # Print which ones are set (names only, never values) and their v2 names in hub.env.
  local f="$OPT/hub/alert.env" k v any=0
  [[ -f "$f" ]] || return 0
  say "  v1 notification settings found in ${f#"$ROOT"} (values are in the backup archive):"
  while IFS='=' read -r k v; do
    [[ "$k" =~ ^[A-Z_]+$ ]] || continue
    v="${v#\'}"; v="${v%\'}"; v="${v#\"}"; v="${v%\"}"
    [[ -n "$v" ]] || continue
    any=1
    case "$k" in
      EMAIL_SMTP_HOST) say "    $k -> VC_SMTP_HOST" ;;
      EMAIL_SMTP_PORT) say "    $k -> VC_SMTP_PORT (465 = implicit TLS, supported)" ;;
      EMAIL_ADDRESS) say "    $k -> VC_SMTP_USER (and sender, unless VC_SMTP_FROM is set)" ;;
      EMAIL_PASSWORD) say "    $k -> VC_SMTP_PASSWORD" ;;
      VIGICORTEX_ALERT_TO) say "    $k -> VC_SMTP_TO" ;;
      VIGICORTEX_CRITICAL_TO) say "    $k -> VC_SMTP_CRITICAL_TO" ;;
      MATRIX_URL|MATRIX_USER|MATRIX_PASSWORD|MATRIX_ROOM) say "    $k -> VC_$k" ;;
      NTFY_URL) say "    $k -> VC_NTFY_URL (append /<topic> from NTFY_TOPIC)" ;;
      NTFY_TOPIC) say "    $k -> part of VC_NTFY_URL" ;;
      *) say "    $k -> (no v2 equivalent, check by hand)" ;;
    esac
  done < "$f"
  if (( ! any )); then say "    (all empty)"; fi
  say "  read the values later with:  sudo tar xOzf /root/vigicortex-v1-backup-<date>.tar.gz ${f#"$ROOT"/}"
  return 0
}

step_opt() {
  say "[files] $OPT"
  if (( PROTECT_HUB )); then
    if [[ -d "$OPT/client" ]]; then run rm -rf "$OPT/client"; else say "  (no client part)"; fi
    say "  hub part kept: $OPT/hub"
    return 0
  fi
  if [[ -d "$OPT" ]]; then
    if (( KEEP_DATA )) && [[ -d "$OPT/hub/data" ]]; then
      local d
      for d in "$OPT"/* "$OPT"/.[!.]*; do
        [[ -e "$d" ]] || continue
        [[ "$d" == "$OPT/hub" ]] && continue
        run rm -rf "$d"
      done
      for d in "$OPT/hub"/* "$OPT/hub"/.[!.]*; do
        [[ -e "$d" ]] || continue
        [[ "$d" == "$OPT/hub/data" ]] && continue
        run rm -rf "$d"
      done
    else
      run rm -rf "$OPT"
    fi
  else
    say "  (absent)"
  fi
  return 0
}

v1_log_sources_hint() {
  # v1 grammar: journal | /path(glob) | app:/path | docker:<container>  ->  v2 equivalents
  local f="$ETC/log-sources.conf" line name path
  [[ -f "$f" ]] || return 0
  say "  v1 custom log sources found in ${f#"$ROOT"} (archived; to re-create them in v2):"
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%%#*}"; line="$(printf '%s' "$line" | tr -d '[:space:]')"
    [[ -n "$line" ]] || continue
    case "$line" in
      journal) say "    journal                 -> collected by default in v2" ;;
      docker:*) say "    $line -> all containers are scanned by default in v2" ;;
      /*) name="$(basename "${line%%\**}" | tr 'A-Z' 'a-z' | tr -c 'a-z0-9_-' '-' | sed 's/^[-_]*//; s/-*$//' | cut -c1-32)"
          [[ -n "$name" ]] || name=custom
          say "    $line -> --log ${name}:file:$line" ;;
      *:/*) name="${line%%:*}"; path="${line#*:}"
          name="$(printf '%s' "$name" | tr 'A-Z' 'a-z' | tr -c 'a-z0-9_-' '-' | cut -c1-32)"
          say "    $line -> --log ${name}:file:$path" ;;
      *) say "    $line -> (not understood, check by hand)" ;;
    esac
  done < "$f"
}

step_client_files() {
  say "[files] client leftovers"
  local b s f g
  for b in "${V1_BINS[@]}"; do if [[ -e "$b" ]]; then run rm -f "$b"; fi; done
  for s in "${V1_STATE[@]}"; do if [[ -e "$s" ]]; then run rm -rf "$s"; fi; done
  local -a todo=()
  # agent.conf: v1 = shell-style KEY=VALUE; v2 = INI with a [hub] section (kept)
  if [[ -f "$ETC/agent.conf" ]] && ! grep -q '^\[hub\]' "$ETC/agent.conf" 2>/dev/null; then
    todo+=("$ETC/agent.conf")
  fi
  for g in "${V1_ETC_FILES[@]}"; do
    for f in "$ETC"/$g; do if [[ -f "$f" ]]; then todo+=("$f"); fi; done
  done
  if (( ${#todo[@]} == 0 )); then say "  (no v1 files in ${ETC#"$ROOT"})"; return 0; fi
  v1_log_sources_hint
  if (( BACKUP )); then   # small, and lets you look up the v1 log sources and settings later
    local arch rel=()
    arch="$ROOT/root/vigicortex-v1-client-config-$(date +%F).tar.gz"
    for f in "${todo[@]}"; do rel+=("${f#"$ROOT"/}"); done
    act "archive the ${#todo[@]} v1 files of ${ETC#"$ROOT"} to $arch (mode 600)"
    if (( APPLY )); then
      mkdir -p "$(dirname "$arch")"
      ( umask 077; tar czf "$arch" -C "${ROOT:-/}" "${rel[@]}" ) || { say "backup FAILED, aborting"; exit 1; }
    fi
  fi
  for f in "${todo[@]}"; do PLANNED+=("$f"); run rm -f "$f"; done
  # leave an empty /etc/vigicortex behind only if something else still lives there
  if (( APPLY )) && [[ -d "$ETC" ]] && [[ -z "$(ls -A "$ETC")" ]]; then rmdir "$ETC"; fi
  return 0
}

step_user() {
  if (( KEEP_USER )); then say "[user] kept (--keep-user)"; return 0; fi
  if (( PROTECT_HUB )); then say "[user] '$V1_USER' kept for now (the v1 hub on this machine may use it)"; return 0; fi
  if [[ -x "$ROOT/usr/local/lib/vigicortex/vc-agent" ]]; then
    say "[user] '$V1_USER' kept: a v2 agent is installed and uses it"; return 0
  fi
  if id -u "$V1_USER" >/dev/null 2>&1; then
    say "[user] v1 system user"
    run userdel "$V1_USER"
  fi
}

step_report_remaining() {
  say; say "[left alone]"
  local found=0 f
  for f in "$ETC/operator.env" "$ROOT/root/vigicortex-hub-secrets.env"; do
    if [[ -e "$f" ]]; then say "  kept: ${f#"$ROOT"}  (operator settings/secrets; reuse or delete yourself)"; found=1; fi
  done
  if [[ -d "$ETC" ]]; then
    while IFS= read -r f; do
      [[ "$f" == "$ETC/operator.env" ]] && continue
      if [[ " ${PLANNED[*]:-} " == *" $f "* ]]; then continue; fi
      say "  unknown file kept: ${f#"$ROOT"}"; found=1
    done < <(find "$ETC" -maxdepth 1 -type f 2>/dev/null | sort)
  fi
  if (( ! found )); then say "  (nothing)"; fi
  return 0
}

if (( APPLY && ! YES )); then
  say "This will permanently remove the VigiCortex v1 installation described above."
  read -r -p 'Type "yes" to continue: ' ans
  [[ "$ans" == yes ]] || { say "aborted."; exit 1; }
fi

if [[ " $ROLES " == *" hub "* ]]; then step_hub; fi
step_units
if [[ " $ROLES " == *" client "* ]]; then step_client_files; fi
step_opt
step_user
step_report_remaining

say
if (( APPLY )); then say "Done ($ACTIONS actions). Next: deploy v2 (docs/MIGRATION.md)."
else say "Dry run: $ACTIONS actions listed, nothing changed. Re-run with --apply to execute."; fi
