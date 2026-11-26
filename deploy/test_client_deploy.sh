#!/usr/bin/env bash
# deploy/test_client_deploy.sh — smoke test de client-deploy.sh.
# Couvre la logique pure (find_enroll_id) + les gardes/contrats clés (grep) +
# la syntaxe. Le flux ssh/pty complet se valide sur une cible réelle.
set -uo pipefail
SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/deploy/client-deploy.sh"
pass=0; fail=0
ok() { printf 'ok   %s\n' "$1"; pass=$((pass+1)); }
ko() { printf 'FAIL %s\n' "$1"; fail=$((fail+1)); }
check() { if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (attendu '$2', obtenu '$3')"; fi; }

# Sourcing : définit les fonctions sans lancer main (garde BASH_SOURCE).
source "$SCRIPT"

# --- find_enroll_id (logique pure) ---
check "find: id pour l'IP présente" \
  "def000" \
  "$(find_enroll_id '{"pending":[{"id":"abc111","ip":"1.1.1.1"},{"id":"def000","ip":"2.2.2.2"}]}' '2.2.2.2')"

check "find: vide si IP absente" \
  "" \
  "$(find_enroll_id '{"pending":[{"id":"abc111","ip":"1.1.1.1"}]}' '9.9.9.9')"

check "find: vide si pending vide" \
  "" \
  "$(find_enroll_id '{"pending":[]}' '1.1.1.1')"

# --- gardes / contrats clés ---
grep -q 'EUID'  "$SCRIPT" && ok "garde root"            || ko "garde root absente"
grep -q 'VIGICORTEX_ADMIN_SECRET' "$SCRIPT" && ok "secret admin utilisé" || ko "secret admin absent"
grep -q -- '--cacert' "$SCRIPT" && ok "curl --cacert (TLS confiance CA hub)" || ko "--cacert absent"
grep -q 'ControlMaster' "$SCRIPT" && ok "ControlMaster (1 mot de passe)" || ko "ControlMaster absent"
grep -q '127.0.0.1:8790' "$SCRIPT" && ok "origine loopback (route admin)" || ko "loopback absent"

# --- syntaxe ---
bash -n "$SCRIPT" && ok "syntaxe (bash -n)" || ko "syntaxe (bash -n) cassée"

echo
echo "client-deploy : $pass ok, $fail FAIL"
[[ "$fail" -eq 0 ]]
