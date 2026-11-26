#!/usr/bin/env bash
# test_choose_logs.sh — tests de choose_logs() (spec 2026-11-26-choose-logs)
#
# choose_logs() doit SÉLECTIONNER (comme choose()) ET AJOUTER des sources
# custom (grammaire log-sources.conf). La liste détectée arrive sur stdin
# (flux pty de l'orchestrateur) ; les prompts opérateur vont sur le
# terminal (VIGICORTEX_TTY, défaut /dev/tty — même mécanisme que
# install_alloy dans vigicortex-enroll.sh, et celui des tests interactifs
# existants : un fichier TTY factice, une ligne par réponse).
#
# Méthode : enroll.sh sans `main "$@"` et `set -eo` -> `set -uo` (même
# extraction que test_bootstrap_interactive_propagation.sh), puis
# `choose_logs` avec stdin = la liste détectée de référence :
#   journal, /var/log/dpkg.log, docker:loki.log
#
# Scénarios (spec §Scénarios d'acceptation) :
#   C1  sélection 1,3 + custom          -> sélection puis custom
#   C2  sélection n + custom            -> custom seul
#   C3  a (Entrée) + vide               -> tout détecté
#   C4  NONINTERACTIVE=1, pas de TTY    -> tout détecté, AUCUN prompt d'ajout
#   C5  sélection n + vide              -> sortie vide
#   C6  sélection 1 + custom dédupliqué -> dédoublonné, ordre préservé
#
# Le test doit ÉCHOUER sur une choose_logs qui n'ajoute pas (discrimination)
# et sur une choose_logs absente (échec immédiat ci-dessous).
# Sans root, sans pty, sans réseau, sans secret : tout est local.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENROLL="$HERE/vigicortex-enroll.sh"
[[ -f "$ENROLL" ]] || { echo "KO - enroll absent : $ENROLL"; exit 1; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

PASS=0; FAIL=0
ok()  { echo "  ok   - $1"; PASS=$((PASS+1)); }
bad() { echo "  KO   - $1"; FAIL=$((FAIL+1)); }

# ---------- enroll.sh sans main, set -eo -> set -uo (harnais partagé) -------
python3 - "$ENROLL" "$TMP/enroll-nomain.sh" <<'PY'
import sys
src = open(sys.argv[1]).read()
out = []
for line in src.splitlines(True):
    s = line.strip()
    if s == 'main "$@"':
        continue
    if s == 'set -euo pipefail':
        out.append('set -uo pipefail\n'); continue
    out.append(line)
open(sys.argv[2], "w").writelines(out)
PY
SRC="$TMP/enroll-nomain.sh"
bash -n "$SRC" || { echo "KO - enroll-nomain : syntaxe KO"; exit 1; }

# choose_logs doit EXISTER dans le script testé, sinon le test est rouge
# (preuve de discrimination : pas de fonction -> échec immédiat).
grep -q '^choose_logs()' "$SRC" \
  || { echo "KO - choose_logs() absent de vigicortex-enroll.sh"; exit 1; }

# run <tty|-> : $1 = fichier TTY factice (réponses : ligne 1 = sélection,
# ligne 2 = custom) ou "-" pour le non-interactif (NONINTERACTIVE=1, sans
# TTY). OUT = sortie de choose_logs (stdout) ; ERR = prompts (stderr).
run() {
  local tty="$1"
  if [[ "$tty" == "-" ]]; then
    OUT="$(VIGICORTEX_HUB=http://test VIGICORTEX_NONINTERACTIVE=1 bash -c \
      'source "$0"; printf "journal\n/var/log/dpkg.log\ndocker:loki.log\n" | choose_logs' \
      "$SRC" 2>"$TMP/err")"
  else
    OUT="$(VIGICORTEX_HUB=http://test VIGICORTEX_TTY="$tty" bash -c \
      'source "$0"; printf "journal\n/var/log/dpkg.log\ndocker:loki.log\n" | choose_logs' \
      "$SRC" 2>"$TMP/err")"
  fi
  ERR="$(cat "$TMP/err")"
}

expect() { # expect <label> <sortie attendue (string newline)>
  if [[ "$OUT" == "$2" ]]; then
    ok "$1"
  else
    bad "$1 (sortie : $(printf '%s' "$OUT" | tr '\n' '|'))"
  fi
}

ALL3="journal
/var/log/dpkg.log
docker:loki.log"

# ---------- C1 : sélection 1,3 + custom -> sélection puis custom ------------
echo "C1 : sélection 1,3 puis ajout '/var/log/flask/app.log docker:web'"
T="$TMP/ttyC1"; printf '1,3\n/var/log/flask/app.log docker:web\n' > "$T"
run "$T"
expect "C1 : sélection puis custom" "journal
docker:loki.log
/var/log/flask/app.log
docker:web"
grep -q "report all \[a\]" <<<"$ERR" \
  && ok "C1 : prompt de sélection affiché" || bad "C1 : prompt de sélection absent"
grep -q "add custom log sources" <<<"$ERR" \
  && ok "C1 : prompt d'ajout affiché" || bad "C1 : prompt d'ajout absent (le test discrimine)"

# ---------- C2 : sélection n + custom -> custom seul ------------------------
echo "C2 : sélection n puis ajout 'myapp:/opt/myapp/logs/*.log'"
T="$TMP/ttyC2"; printf 'n\nmyapp:/opt/myapp/logs/*.log\n' > "$T"
run "$T"
expect "C2 : custom seul" "myapp:/opt/myapp/logs/*.log"

# ---------- C3 : a (Entrée) + vide -> tout détecté ---------------------------
echo "C3 : a (Entrée) puis ajout vide"
T="$TMP/ttyC3"; printf '\n\n' > "$T"
run "$T"
expect "C3 : tout détecté" "$ALL3"

# ---------- C4 : non-interactif, pas de TTY -> tout, sans prompt d'ajout -----
echo "C4 : NONINTERACTIVE=1 sans TTY (contrat byte-identique)"
run "-"
expect "C4 : tout détecté" "$ALL3"
case "$ERR" in
  *"add custom log sources"*) bad "C4 : prompt d'ajout affiché en non-interactif (contrat violé)" ;;
  *) ok "C4 : aucun prompt d'ajout" ;;
esac
case "$ERR" in
  *"report all"*) bad "C4 : prompt de sélection affiché en non-interactif (contrat violé)" ;;
  *) ok "C4 : aucun prompt de sélection" ;;
esac

# ---------- C5 : sélection n + vide -> sortie vide ---------------------------
echo "C5 : sélection n puis ajout vide"
T="$TMP/ttyC5"; printf 'n\n\n' > "$T"
run "$T"
expect "C5 : sortie vide" ""

# ---------- C6 : déduplication, ordre préservé -------------------------------
echo "C6 : sélection 1 puis ajout '/var/log/dpkg.log extra.log' (dédup)"
T="$TMP/ttyC6"; printf '1\n/var/log/dpkg.log extra.log\n' > "$T"
run "$T"
expect "C6 : dédupliqué, ordre préservé" "journal
/var/log/dpkg.log
extra.log"

# ---------- rapport -----------------------------------------------------------
echo "==============================="
echo "test_choose_logs: $PASS passed, $FAIL failed"
if [[ "$FAIL" == "0" ]]; then
  echo "test_choose_logs: TOUS PASSÉS (C1-C6)"
else
  echo "test_choose_logs: ÉCHEC(s)"
fi
exit "$FAIL"
