#!/usr/bin/env bash
# test_add_cible_flow.sh — finding 9 : add-cible.sh doit PIPER le bootstrap
# dans la commande ssh.
#
# Le bloc ssh « "… bash -s" » sans redirection de stdin exécutait `bash -s`
# côté cible avec un STDIN VIDE : le bootstrap (client/vigicortex-bootstrap.sh,
# fichier auto-portant) n'arrivait jamais — la cible ne faisait rien, ssh
# retournait 0, le script annonçait « OK — opérationnelle ».
#
# Sans root, sans réseau, sans cible réelle :
#   - S1 : bash -n (syntaxe) ;
#   - S2 : le bloc ssh est extrait du script et évalué dans un sous-shell
#     dont le PATH ne contient qu'un ssh factice (log du stdin + des args) :
#     le contenu du bootstrap arrive BYTE-PAR-BYTE sur le stdin distant,
#     et la commande distante porte VIGICORTEX_HUB_IP + VIGICORTEX_GW_PASS + bash -s ;
#   - S3 : le header est aligné sur la réalité post-D25 : pas de
#     VIGICORTEX_INSTALL_VULS (option morte — le Vuls a été retiré),
#     et le header mentionne l'install d'Alloy + log-sources.conf.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="$HERE/add-cible.sh"
[[ -f "$SCRIPT" ]] || { echo "KO - add-cible.sh absent : $SCRIPT"; exit 1; }

TMP="$(mktemp -d)"
BIN="$TMP/bin"
mkdir -p "$BIN"
trap 'rm -rf "$TMP"' EXIT

pass=0; fail=0
check() { # $1 = libellé, $2 = valeur attendue, $3 = valeur reçue
  if [ "$2" = "$3" ]; then echo "ok   - $1"; pass=$((pass+1)); else
    echo "FAIL - $1 (attendu $2, reçu $3)"; fail=$((fail+1)); fi
}

# ---- S1 : syntaxe
check "S1: bash -n add-cible.sh" 0 "$(bash -n "$SCRIPT" 2>&1 && echo 0 || echo 1)"

# ---- S2 : le bloc ssh pipe le bootstrap (finding 9, comportement)
# ssh factice : logue son stdin et ses arguments.
cat > "$BIN/ssh" <<'SSH'
#!/bin/sh
cat > "${SSH_STDIN_LOG:?}"
printf '%s\n' "$@" > "${SSH_ARGS_LOG:?}"
exit 0
SSH
chmod +x "$BIN/ssh"

# Bootstrap factice auto-portant (marqueur reconnaissable).
BOOT_FAKE="$TMP/vigicortex-bootstrap.sh"
printf '#!/usr/bin/env bash\necho BOOT_MARKER_XYZ_9\n' > "$BOOT_FAKE"

# Extraction À L'EXTÉRIEUR du sous-shell : le PATH restreint n'a pas de sed.
BLOCK="$(sed -n '/^if ssh /,/^fi$/p' "$SCRIPT")"
run_ssh_block() {
  # </dev/null : sans le fix, le stdin du ssh factice resterait ouvert
  # (cat y bloquerait) — avec le fix, son stdin est "$BOOT".
  # $BIN en tête du PATH : le ssh factice masque le vrai ssh, sans casser
  # la résolution de bash lui-même.
  ( export PATH="$BIN:$PATH" IP SSH_USER GW_PASS HUB_IP BOOT SSH_STDIN_LOG SSH_ARGS_LOG
    IP="192.0.2.50"; SSH_USER="root"; GW_PASS="***"; HUB_IP="192.168.122.224"
    BOOT="$BOOT_FAKE"
    SSH_STDIN_LOG="$TMP/stdin.log"; SSH_ARGS_LOG="$TMP/args.log"
    bash -c 'set -euo pipefail; eval "$1"' _ "$BLOCK" </dev/null )
}

set +e
out2="$(run_ssh_block 2>&1)"; rc2=$?
set -e

check "S2: bloc ssh extrait (non vide)" 0 "$([ -n "$BLOCK" ] && echo 0 || echo 1)"
check "S2: bloc ssh termine sans erreur" 0 "$rc2"
check "S2: le contenu du bootstrap arrive sur le stdin distant" \
  0 "$(cmp -s "$BOOT_FAKE" "$TMP/stdin.log" 2>/dev/null && echo 0 || echo 1)"
check "S2: le stdin distant contient le marqueur bootstrap" \
  1 "$(grep -c 'BOOT_MARKER_XYZ_9' "$TMP/stdin.log" 2>/dev/null)"
# La commande distante est le DERNIER argument ssh (options d'abord).
remote="$(tail -n1 "$TMP/args.log" 2>/dev/null)"
check "S2: commande distante = bash -s" 0 "$(printf '%s\n' "$remote" | grep -q "bash -s" && echo 0 || echo 1)"
check "S2: VIGICORTEX_GW_PASS transmis en env distante" 0 "$(printf '%s\n' "$remote" | grep -q "VIGICORTEX_GW_PASS='***'" && echo 0 || echo 1)"
check "S2: VIGICORTEX_HUB_IP transmis en env distante" 0 "$(printf '%s\n' "$remote" | grep -q "VIGICORTEX_HUB_IP='192.168.122.224'" && echo 0 || echo 1)"
check "S2: cible root@IP dans les args ssh" 0 "$(grep -q '^root@192\.0\.2\.50$' "$TMP/args.log" 2>/dev/null && echo 0 || echo 1)"

# ---- S3 : header aligné post-D25 (finding 9)
head -n 25 "$SCRIPT" > "$TMP/head.txt"
check "S3: plus de VIGICORTEX_INSTALL_VULS (option morte, D25)" \
  0 "$(grep -c 'VIGICORTEX_INSTALL_VULS' "$SCRIPT")"
check "S3: header mentionne l'install d'Alloy" \
  0 "$(grep -q 'Alloy' "$TMP/head.txt" && echo 0 || echo 1)"
check "S3: header mentionne log-sources.conf" \
  0 "$(grep -q 'log-sources.conf' "$TMP/head.txt" && echo 0 || echo 1)"

echo "==== test_add_cible_flow: $pass passed, $fail failed ===="
[ "$fail" -eq 0 ]
