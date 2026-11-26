#!/usr/bin/env bash
# deploy/test_cable_ca.sh — smoke test de cable-ca.sh.
# Couvre la logique pure (list_target_ips) + les gardes/contrats clés (grep) + la
# syntaxe. Le flux ssh complet se valide sur une cible réelle (sur le hub).
set -uo pipefail
SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/deploy/cable-ca.sh"
pass=0; fail=0
ok() { printf 'ok   %s\n' "$1"; pass=$((pass+1)); }
ko() { printf 'FAIL %s\n' "$1"; fail=$((fail+1)); }
check() { if [[ "$2" == "$3" ]]; then ok "$1"; else ko "$1 (attendu '$2', obtenu '$3')"; fi; }

source "$SCRIPT"   # définit les fonctions sans lancer main (garde BASH_SOURCE)

# --- list_target_ips (logique pure) ---
check "ips: les cibles approuvées" \
  "$(printf '1.1.1.1\n2.2.2.2')" \
  "$(list_target_ips '{"inventory":[{"hostname":"a","ip":"1.1.1.1"},{"hostname":"b","ip":"2.2.2.2"}]}')"

check "ips: vide si inventaire vide" \
  "" \
  "$(list_target_ips '{"inventory":[]}')"

check "ips: saute les rows sans ip" \
  "3.3.3.3" \
  "$(list_target_ips '{"inventory":[{"hostname":"a","ip":""},{"hostname":"b","ip":"3.3.3.3"}]}')"

# --- gardes / contrats clés ---
grep -q 'EUID' "$SCRIPT" && ok "garde root" || ko "garde root absente"
grep -q 'VIGICORTEX_ADMIN_SECRET' "$SCRIPT" && ok "secret admin utilisé" || ko "secret admin absent"
grep -q -- '--cacert' "$SCRIPT" && ok "curl --cacert (TLS confiance CA hub)" || ko "--cacert absent"
grep -q '127.0.0.1:8790' "$SCRIPT" && ok "origine loopback (route admin)" || ko "loopback absent"
grep -q '/etc/vigicortex/ca.crt' "$SCRIPT" && ok "recâblage dans /etc/vigicortex/ca.crt" || ko "chemin CA cible absent"
grep -q 'install -m 600' "$SCRIPT" && ok "install 600 (mode CA cible)" || ko "install 600 absent"
grep -q 'systemctl restart vigicortex-alloy' "$SCRIPT" && ok "restart du shipper" || ko "restart shipper absent"
grep -q 'fingerprint -sha256' "$SCRIPT" && ok "vérif fingerprint CA" || ko "vérif fp absent"
grep -q 'umask 077' "$SCRIPT" && ok "CA délivrée en /tmp (découplée du sudo)" || ko "délivrance CA en /tmp absente"
grep -q -- 'ssh -t ' "$SCRIPT" && ok "TTY (-t) pour le mot de passe sudo" || ko "-t absent (sudo sans TTY = KO)"

# --- syntaxe ---
bash -n "$SCRIPT" && ok "syntaxe (bash -n)" || ko "syntaxe (bash -n) cassée"

echo
echo "cable-ca : $pass ok, $fail FAIL"
[[ "$fail" -eq 0 ]]
