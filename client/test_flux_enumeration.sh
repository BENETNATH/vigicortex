#!/usr/bin/env bash
# test_flux_enumeration.sh — findings 6 + 12 : l'énumération des flux est
# EXACTE et cohérente entre collect.sh (ce qui est poussé) et le README
# (table « Flux de données »).
#
# Avant le fix, le README énumérait os/state/packages/disk/cve/… mais PAS
# metrics/ports/containers : trois flux réels (poussés par le collecteur,
# stockés par le hub dans data/<host>/<type>.latest.json) étaient invisibles
# dans la doc — et l'ingestion /report n'était reliée à aucun flux.
#
# Sans réseau, sans root :
#   F1  bash -n collect.sh ;
#   F2  CHAQUE type poussé par collect.sh (push / push_file /
#       push_change_only) a une ligne dans la table « Flux de données » du
#       README, qui cite son stockage <type>.latest.json ;
#   F3  le README relie ces flux au transport : POST /report (note sous la
#       table) ;
#   F4  le header de collect.sh énumère les mêmes flux + le POST /report.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COLLECT="$HERE/vigicortex-collect.sh"
README="$HERE/../README.md"
[[ -f "$COLLECT" ]] || { echo "KO - collect.sh absent"; exit 1; }
[[ -f "$README" ]]  || { echo "KO - README absent"; exit 1; }

PASS=0; FAIL=0
ok()  { echo "  ok   - $1"; PASS=$((PASS+1)); }
bad() { echo "  KO   - $1"; FAIL=$((FAIL+1)); }

# ---- F1 : syntaxe
bash -n "$COLLECT" 2>/dev/null && ok "F1: bash -n collect.sh" || bad "F1: bash -n collect.sh"

# ---- F2 : tout type poussé est dans la table du README
# L'ordre des alternatives est crucial : `push` seul échoue sur
# « push_file "…" » (suivi de `_`, pas de ` "`), donc push_file /
# push_change_only ne sont pas masqués par le préfixe push.
TYPES="$(grep -oE '(push|push_file|push_change_only) "[a-z]+"' "$COLLECT" \
  | sed -E 's/^(push|push_file|push_change_only) "([a-z]+)"/\2/' | sort -u)"
MISSING=""; MISSING_STORE=""
while read -r t; do
  [ -n "$t" ] || continue
  grep -q "^| \`$t\` |" "$README" || MISSING="$MISSING $t"
  # La ligne du type doit citer son stockage <type>.latest.json.
  if grep -q "^| \`$t\` |" "$README" \
     && ! grep "^| \`$t\` |" "$README" | grep -q "$t\.latest\.json"; then
    MISSING_STORE="$MISSING_STORE $t"
  fi
done <<<"$TYPES"
EXPECTED="$(printf '%s\n' state packages disk metrics ports containers | sort -u)"
[[ "$TYPES" == "$EXPECTED" ]] && ok "F2: types poussés = state packages disk metrics ports containers" \
  || bad "F2: types extraits inattendus : $(tr '\n' ' ' <<<"$TYPES")"
[ -z "$MISSING" ] && ok "F2: tout type poussé par collect.sh a une ligne README" \
  || bad "F2: types absents de la table README:$MISSING"
[ -z "$MISSING_STORE" ] && ok "F2: chaque ligne README cite <type>.latest.json" \
  || bad "F2: stockage .latest.json manquant:$MISSING_STORE"

# ---- F3 : le README relie les flux au POST /report
NOTE="$(sed -n '/^Tous les flux du collecteur/,+3p' "$README")"
[ -n "$NOTE" ] && ok "F3: note de transport sous la table (POST /report)" \
  || bad "F3: note de transport absente (les flux n'y sont pas reliés au /report)"
grep -q 'POST `/report`' <<<"$NOTE" && ok "F3: la note cite le POST /report" \
  || bad "F3: la note ne cite pas /report"

# ---- F4 : le header de collect.sh énumère les flux + le POST /report
HEADER="$(sed -n '1,/^set -euo pipefail/p' "$COLLECT")"
HMISS=""
for t in state packages disk metrics ports containers; do
  grep -q "$t" <<<"$HEADER" || HMISS="$HMISS $t"
done
[ -z "$HMISS" ] && ok "F4: header énumère les 6 flux (state packages disk metrics ports containers)" \
  || bad "F4: flux absents du header:$HMISS"
grep -q 'POST /report' <<<"$HEADER" && ok "F4: header cite le POST /report" \
  || bad "F4: header ne cite pas /report"

echo "==============================="
echo "test_flux_enumeration: $PASS passed, $FAIL failed"
exit "$FAIL"
