#!/usr/bin/env bash
# Vérifie que les fichiers client EMBARQUÉS dans watchtower-bootstrap.sh
# sont identiques aux fichiers source de client/ (anti-dérive).
# À lancer après chaque modification de client/*.sh ou client/alloy/*.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
BOOT="$DIR/watchtower-bootstrap.sh"
[[ -f "$BOOT" ]] || { echo "FAIL : $BOOT absent"; exit 1; }

extract() { # extract <delim> <fichier-temporaire>
  sed -n "/<<'${1}'\$/,/^${1}\$/p" "$BOOT" | sed "1d;\$d" > "$2"
}

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
pass=0; fail=0
check() { # check <libellé> <section> <source>
  if diff -q "$3" "$TMP/section" >/dev/null 2>&1; then
    echo "ok   - $1"
    pass=$((pass + 1))
  else
    echo "FAIL - $1 (fichier embarqué ≠ $2 — régénérer watchtower-bootstrap.sh)"
    fail=$((fail + 1))
  fi
}

extract "WTBOOT_ENROLL_EOF" "$TMP/section";     check "enroll embarqué"   "watchtower-enroll.sh"   "$DIR/watchtower-enroll.sh"
extract "WTBOOT_COLLECT_EOF" "$TMP/section";    check "collect embarqué"  "watchtower-collect.sh"  "$DIR/watchtower-collect.sh"
extract "WTBOOT_ALLOY_HCL_EOF" "$TMP/section";  check "alloy hcl embarqué" "alloy/watchtower-alloy.hcl" "$DIR/alloy/watchtower-alloy.hcl"
extract "WTBOOT_GEN_ALLOY_EOF" "$TMP/section";    check "gen_alloy embarqué" "alloy/gen_alloy.py" "$DIR/alloy/gen_alloy.py"
extract "WTBOOT_ALLOY_SVC_EOF" "$TMP/section";    check "alloy svc embarqué" "alloy/watchtower-alloy.service" "$DIR/alloy/watchtower-alloy.service"
extract "WTBOOT_COLLECT_SVC_EOF" "$TMP/section";    check "collect svc embarqué" "watchtower-collect.service" "$DIR/watchtower-collect.service"
extract "WTBOOT_COLLECT_TIMER_EOF" "$TMP/section"; check "collect timer embarqué" "watchtower-collect.timer" "$DIR/watchtower-collect.timer"
extract "WTBOOT_SYNC_EOF" "$TMP/section";          check "sync embarqué"          "watchtower-sync.sh"     "$DIR/watchtower-sync.sh"
extract "WTBOOT_SYNC_SVC_EOF" "$TMP/section";      check "sync svc embarqué"      "watchtower-sync.service" "$DIR/watchtower-sync.service"
extract "WTBOOT_SYNC_TIMER_EOF" "$TMP/section";    check "sync timer embarqué"    "watchtower-sync.timer"   "$DIR/watchtower-sync.timer"

# L'empreinte de gen_alloy.py doit figurer dans le bloc de checksums (intégrité).
sed -n "/<<WTBOOT_CHECKSUMS\$/,/^WTBOOT_CHECKSUMS\$/p" "$BOOT" > "$TMP/sums"
if grep -qE '^[0-9a-f]{64}[[:space:]]+alloy/gen_alloy\.py$' "$TMP/sums"; then
  echo "ok   - checksum gen_alloy"
  pass=$((pass + 1))
else
  echo "FAIL - checksum gen_alloy (aucune ligne alloy/gen_alloy.py dans WTBOOT_CHECKSUMS)"
  fail=$((fail + 1))
fi

echo "==== test_bootstrap_embed: $pass passed, $fail failed ===="
[[ "$fail" -eq 0 ]]
