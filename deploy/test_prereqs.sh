#!/usr/bin/env bash
# Test de la section prérequis de hub-deploy.sh (réparation apt).
#
# Le script complet est lourd (docker, systemd, réseau) : on teste la
# section prérequis extraite du script (marqueurs BEGIN/END prereqs),
# dans un sous-shell dont le PATH ne contient que les binaires "installés"
# par le apt-get factice (+ un sysbin minimal pour chmod) — comme sur une
# VM propre où seul l'apt peut faire apparaître les prérequis.
#
# Cas :
#   A — VM propre (tout manquant), root  → apt appelé, tout installé, OK
#   B — python3 présent mais pas venv    → apt appelé avec python3-venv seul
#   C — tout présent                     → apt jamais appelé
#   D — prérequis manquant, non-root     → die avec liste des manquants
set -euo pipefail

SCRIPT="$(cd "$(dirname "$0")" && pwd)/hub-deploy.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
BIN="$TMP/bin"; mkdir -p "$BIN"
SYSBIN="$TMP/sysbin"; mkdir -p "$SYSBIN"
ln -s "$(command -v chmod)" "$SYSBIN/chmod"
RESTRICTED="$BIN:$SYSBIN"
export FAKE_BIN="$BIN" APT_LOG_FILE="$TMP/apt.log"

make_stub() { # $1 = nom de commande, $2 = corps optionnel
  { echo '#!/bin/sh'; [ -n "${2:-}" ] && printf '%s\n' "$2"; echo 'exit 0'; } \
    > "$BIN/$1" && chmod +x "$BIN/$1"
}
python3_with_venv() {
  make_stub python3 '[ "${1:-}" = "-m" ] && { [ "${2:-}" = "venv" ] && exit 0 || exit 0; }'
}
python3_without_venv() {
  make_stub python3 '[ "${1:-}" = "-m" ] && [ "${2:-}" = "venv" ] && exit 1'
}
docker_stub() { make_stub docker '[ "${1:-}" = "compose" ] && [ "${2:-}" = "version" ] && exit 0'; }

apt_stub() {
  cat > "$BIN/apt-get" <<'STUB'
#!/bin/sh
echo "apt-get $*" >> "$APT_LOG_FILE"
for p in "$@"; do
  case "$p" in
    update|install|-y|-qq) continue ;;
    python3|python3-venv)
      printf '%s\n' '#!/bin/sh' '[ "$1" = "-m" ] && exit 0' 'exit 0' > "$FAKE_BIN/python3"
      chmod +x "$FAKE_BIN/python3" ;;
    docker.io|docker-compose-v2)
      printf '%s\n' '#!/bin/sh' '[ "$1" = "compose" ] && [ "$2" = "version" ] && exit 0' 'exit 0' > "$FAKE_BIN/docker"
      chmod +x "$FAKE_BIN/docker" ;;
    git|openssl|curl)
      printf '%s\n' '#!/bin/sh' 'exit 0' > "$FAKE_BIN/$p"
      chmod +x "$FAKE_BIN/$p" ;;
  esac
done
exit 0
STUB
  chmod +x "$BIN/apt-get"
}

# Extrait la section prérequis du script et l'exécute dans un sous-shell
# au PATH restreint (isole l'environnement, propage le code de sortie).
# L'extraction sed se fait AVANT l'export (sed n'existe pas dans le PATH restreint).
run_prereqs() {
  local code
  code="$(sed -n '/BEGIN prereqs/,/END prereqs/p' "$SCRIPT")"
  ( export PATH="$RESTRICTED"
    eval "$code" )
}

# Exécute une commande dans le PATH restreint, renvoie 0 (ok) / 1 (ko).
rcheck() {
  ( export PATH="$RESTRICTED"
    if $1 >/dev/null 2>&1; then echo 0; else echo 1; fi )
}

# Renvoie 0 si le log apt contient le motif, 1 sinon (log absent = 1).
apt_contains() {
  if grep -q "$1" "$APT_LOG_FILE" 2>/dev/null; then echo 0; else echo 1; fi
}

log() { :; }
die() { echo "DIE: $*" >&2; exit 1; }

pass=0; fail=0
check() { # $1 = libellé, $2 = valeur attendue, $3 = valeur reçue
  if [ "$2" = "$3" ]; then echo "ok   - $1"; pass=$((pass+1)); else
    echo "FAIL - $1 (attendu $2, reçu $3)"; fail=$((fail+1)); fi
}

# ---- Cas A : VM propre, root → réparation apt complète
export PATH="$BIN:$SYSBIN:$PATH"
apt_stub
IS_ROOT=1
set +e; run_prereqs; rc=$?; set -e
check "A: section prérequis termine sans erreur" 0 "$rc"
check "A: apt-get a été appelé" 0 "$([ -f "$APT_LOG_FILE" ] && echo 0 || echo 1)"
check "A: python3 demandé" 0 "$(apt_contains 'install -y.*python3')"
check "A: docker.io demandé" 0 "$(apt_contains 'docker\.io')"
check "A: docker-compose-v2 demandé" 0 "$(apt_contains 'docker-compose-v2')"
check "A: git demandé" 0 "$(apt_contains ' git')"
check "A: python3 présent dans PATH restreint" 0 "$(rcheck 'command -v python3')"
check "A: docker présent dans PATH restreint" 0 "$(rcheck 'command -v docker')"
check "A: docker compose OK dans PATH restreint" 0 "$(rcheck 'docker compose version')"

# ---- Cas B : python3 présent sans venv → seul python3-venv demandé
rm -rf "$BIN" "$APT_LOG_FILE"; mkdir -p "$BIN"
export PATH="$BIN:$SYSBIN:$PATH"
apt_stub
python3_without_venv
make_stub git :; make_stub openssl :; make_stub curl :; docker_stub
IS_ROOT=1
set +e; run_prereqs; rc=$?; set -e
check "B: section prérequis termine sans erreur" 0 "$rc"
check "B: python3-venv demandé" 0 "$(apt_contains 'python3-venv')"
check "B: git NON demandé (déjà présent)" 1 "$(apt_contains ' git')"
check "B: venv fonctionnel dans PATH restreint" 0 "$(rcheck 'python3 -m venv --help')"

# ---- Cas C : tout présent → apt jamais appelé
rm -rf "$BIN" "$APT_LOG_FILE"; mkdir -p "$BIN"
export PATH="$BIN:$SYSBIN:$PATH"
apt_stub
python3_with_venv
make_stub git :; make_stub openssl :; make_stub curl :; docker_stub
IS_ROOT=1
set +e; run_prereqs; rc=$?; set -e
check "C: section prérequis termine sans erreur" 0 "$rc"
check "C: apt-get jamais appelé" 0 "$([ -f "$APT_LOG_FILE" ] && echo 1 || echo 0)"

# ---- Cas D : manquant, non-root → die avec liste
rm -rf "$BIN" "$APT_LOG_FILE"; mkdir -p "$BIN"
export PATH="$BIN:$SYSBIN:$PATH"
apt_stub
make_stub git :; make_stub openssl :; make_stub curl :; docker_stub
IS_ROOT=0
set +e
out="$(run_prereqs 2>&1)"; rc=$?
set -e
check "D: die en mode non-root" 1 "$([ "$rc" -ne 0 ] && echo 1 || echo 0)"
check "D: message liste les manquants" 0 "$(printf '%s\n' "$out" | grep -q 'prérequis manquants' && echo 0 || echo 1)"

echo "==== test_prereqs: $pass passed, $fail failed ===="
[ "$fail" -eq 0 ]
