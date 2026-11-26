#!/usr/bin/env bash
# Unit test : detect_docker_sock (vigicortex-enroll.sh) — détection du socket
# docker rootless (DOCKER_HOST, ou un socket <base>/*/docker.sock) vs rootful.
# spec 2026-11-26 (support rootless docker).
#
# Le base-dir du scan est overridable (VIGICORTEX_RUN_USER_DIR) pour tester le
# cas rootless SANS root ni polluer le vrai /run : un socket unix est créé
# dans un faux base-dir.
set -euo pipefail

CLIENT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Extrait la fonction de vigicortex-enroll.sh (définition → premier « } » col 0).
eval "$(awk '/^detect_docker_sock\(\)/,/^}$/' "$CLIENT_DIR/vigicortex-enroll.sh")"
declare -f detect_docker_sock >/dev/null \
  || { echo "FAIL: detect_docker_sock non trouvée dans vigicortex-enroll.sh"; exit 1; }

pass=0; fail=0
check() { # check <desc> <attendu> <reçu>
  local desc="$1" want="$2" got="$3"
  if [[ "$got" == "$want" ]]; then
    echo "ok   $desc"; pass=$((pass + 1))
  else
    echo "FAIL $desc : attendu « $want » reçu « $got »"; fail=$((fail + 1))
  fi
}

# cas 1 : DOCKER_HOST set → renvoyé tel quel (préférence explicite, priorité au scan)
r1="$(DOCKER_HOST='unix:///run/user/9999/docker.sock' detect_docker_sock)"
check "DOCKER_HOST set → renvoyé" 'unix:///run/user/9999/docker.sock' "$r1"

# cas 2 : un socket rootless présent dans le base-dir (faux) → unix://<chemin>
mkdir -p "$WORK/fake-run/21533"
python3 - "$WORK/fake-run/21533/docker.sock" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sys.argv[1])
PY
r2="$(VIGICORTEX_RUN_USER_DIR="$WORK/fake-run" detect_docker_sock)"
check "socket <base>/N/docker.sock présent → unix://<chemin>" \
  "unix://$WORK/fake-run/21533/docker.sock" "$r2"

# cas 3 : ni DOCKER_HOST ni socket dans le base-dir → rootful par défaut
mkdir -p "$WORK/empty-run"
r3="$(VIGICORTEX_RUN_USER_DIR="$WORK/empty-run" detect_docker_sock)"
check "ni DOCKER_HOST ni socket → rootful" 'unix:///var/run/docker.sock' "$r3"

echo
echo "detect_docker_sock : $pass ok, $fail FAIL"
[[ $fail -eq 0 ]] || exit 1
