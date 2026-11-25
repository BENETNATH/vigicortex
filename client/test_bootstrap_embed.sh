#!/usr/bin/env bash
# Vérifie que les fichiers client EMBARQUÉS dans vigicortex-bootstrap.sh
# sont identiques aux fichiers source de client/ (anti-dérive).
# À lancer après chaque modification de client/*.sh ou client/alloy/*.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
BOOT="$DIR/vigicortex-bootstrap.sh"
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
    echo "FAIL - $1 (fichier embarqué ≠ $2 — régénérer vigicortex-bootstrap.sh)"
    fail=$((fail + 1))
  fi
}

extract "WTBOOT_ENROLL_EOF" "$TMP/section";     check "enroll embarqué"   "vigicortex-enroll.sh"   "$DIR/vigicortex-enroll.sh"
extract "WTBOOT_COLLECT_EOF" "$TMP/section";    check "collect embarqué"  "vigicortex-collect.sh"  "$DIR/vigicortex-collect.sh"
extract "WTBOOT_ALLOY_HCL_EOF" "$TMP/section";  check "alloy hcl embarqué" "alloy/vigicortex-alloy.hcl" "$DIR/alloy/vigicortex-alloy.hcl"
extract "WTBOOT_GEN_ALLOY_EOF" "$TMP/section";    check "gen_alloy embarqué" "alloy/gen_alloy.py" "$DIR/alloy/gen_alloy.py"
extract "WTBOOT_ALLOY_SVC_EOF" "$TMP/section";    check "alloy svc embarqué" "alloy/vigicortex-alloy.service" "$DIR/alloy/vigicortex-alloy.service"
extract "WTBOOT_COLLECT_SVC_EOF" "$TMP/section";    check "collect svc embarqué" "vigicortex-collect.service" "$DIR/vigicortex-collect.service"
extract "WTBOOT_COLLECT_TIMER_EOF" "$TMP/section"; check "collect timer embarqué" "vigicortex-collect.timer" "$DIR/vigicortex-collect.timer"
extract "WTBOOT_SYNC_EOF" "$TMP/section";          check "sync embarqué"          "vigicortex-sync.sh"     "$DIR/vigicortex-sync.sh"
extract "WTBOOT_SYNC_SVC_EOF" "$TMP/section";      check "sync svc embarqué"      "vigicortex-sync.service" "$DIR/vigicortex-sync.service"
extract "WTBOOT_SYNC_TIMER_EOF" "$TMP/section";    check "sync timer embarqué"    "vigicortex-sync.timer"   "$DIR/vigicortex-sync.timer"
# audit (24/11) : les vérifications manquantes — le bootstrap embarque aussi
# vc-genlogs (wrapper PATH + régénération alloy.hcl) et le CA du hub (bloc
# sha256-vérifié posé /etc/vigicortex/ca.crt) : une dérive des deux
# fichiers-source restait invisible jusqu'au bootstrap d'une vraie cible.
extract "WTBOOT_GENLOGS_EOF" "$TMP/section";      check "vc-genlogs embarqué"  "vc-genlogs"            "$DIR/vc-genlogs"
extract "WTBOOT_CA_EOF" "$TMP/section";           check "CA du hub embarqué"     "vigicortex-ca.crt"     "$DIR/vigicortex-ca.crt"

# S3 (spec 2026-11-23 client-manifest-signing) : la clé publique du manifeste
# est embarquée (bloc sha256-vérifié, même contrat que le CA du hub) et posée
# $CONF_DIR/client-manifest.pub (600) par le bootstrap.
extract "WTBOOT_PUB_EOF" "$TMP/section"; check "pub manifeste embarqué" "client-manifest.pub" "$DIR/client-manifest.pub"

# L'empreinte de gen_alloy.py doit figurer dans le bloc de checksums (intégrité).
sed -n "/<<WTBOOT_CHECKSUMS\$/,/^WTBOOT_CHECKSUMS\$/p" "$BOOT" > "$TMP/sums"
if grep -qE '^[0-9a-f]{64}[[:space:]]+alloy/gen_alloy\.py$' "$TMP/sums"; then
  echo "ok   - checksum gen_alloy"
  pass=$((pass + 1))
else
  echo "FAIL - checksum gen_alloy (aucune ligne alloy/gen_alloy.py dans WTBOOT_CHECKSUMS)"
  fail=$((fail + 1))
fi
# S3 : l'empreinte de la clé publique du manifeste doit figurer dans le bloc
# de checksums (intégrité du bloc embarqué, même contrat que les autres entrées).
if grep -qE '^[0-9a-f]{64}[[:space:]]+client-manifest\.pub$' "$TMP/sums"; then
  echo "ok   - checksum client-manifest.pub"
  pass=$((pass + 1))
else
  echo "FAIL - checksum client-manifest.pub (aucune ligne client-manifest.pub dans WTBOOT_CHECKSUMS)"
  fail=$((fail + 1))
fi

echo "==== test_bootstrap_embed: $pass passed, $fail failed ===="
[[ "$fail" -eq 0 ]]
