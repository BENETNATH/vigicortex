#!/usr/bin/env bash
# test_bootstrap_interactive_propagation.sh — D34 : interactivité du bootstrap
# à l'étape d'enrôlement.
#
# Le bootstrap doit PROPAGER l'interactivité réelle de l'opérateur à
# vigicortex-enroll.sh (fonction export_enroll_interactivity) : le mode
# explicite (VIGICORTEX_NONINTERACTIVE) l'emporte ; sinon TTY lisible -> 0
# (les difficultés réelles sont interrogées sur le terminal, ex. espace
# d'extraction Alloy), TTY absent -> 1 (automatisation, dégradation chiffrée).
#
# Régression couverte : avant D34, le template forçait
# VIGICORTEX_NONINTERACTIVE=1 sur toute l'étape d'enrôlement — les branches
# interactives d'enroll.sh (choose, prompt d'espace d'alloy_pick_tmpdir)
# étaient injoignables dans le flux réel : dégradation silencieuse au lieu
# du prompt, même opérateur au terminal.
#
# Sans root, sans réseau, sans ressource prod :
#   - la fonction sous test est extraite du bootstrap GÉNÉRÉ
#     (client/vigicortex-bootstrap.sh — l'artefact, pas un copier-coller) ;
#   - df / curl / alloy stubés par des shims PATH (harnais identique à
#     test_alloy_space_flow.sh) ; zip alloy SYNTHÉTIQUE (local) ;
#   - WT_ALLOY_BIN_DEST et VIGICORTEX_CONF_DIR dans un tmp du test ;
#   - le « TTY » est un fichier (VIGICORTEX_TTY) : déterministe, sans pty.
#
# Scénarios (spec §4) :
#   P1  explicite 1 + TTY lisible        -> reste 1 (C1, automatisation)
#   P2  explicite 0 + TTY non lisible    -> reste 0 (C1)
#   P3  absent + TTY lisible             -> 0  (C3, le défaut corrigé)
#   P4  absent + TTY non lisible         -> 1  (C2)
#   P5  bout-en-bout : absent + TTY factice + aucun candidat éligible
#       -> prompt affiché, chemin accepté, binaire installé + alloy.hcl
#       (preuve que la difficulté est réellement interrogée dans le flux)
#   P5b idem, réponse Entrée -> dégradation après prompt (C3)
#   P6  absent + TTY non lisible + aucun candidat -> dégradé chiffré,
#       AUCUN prompt (C2/C4, régression automatisation)
#   P7a finding 8 : le re-exec sudo (reprise racine) propage VIGICORTEX_FORCE
#       dans son env — sinon le prompt « déjà enregistrée » [o/N]
#       réapparaît une 2e fois, après le sudo (statique sur le bootstrap généré)
#   P7b finding 8 : bloc « déjà enregistrée » du bootstrap, CONF présent +
#       TTY factice répondant « o » -> VIGICORTEX_FORCE=1 exporté
#       (comportement, le re-exec ne redemandera donc pas)
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BOOT="$HERE/vigicortex-bootstrap.sh"
ENROLL="$HERE/vigicortex-enroll.sh"
[[ -f "$BOOT" ]] || { echo "KO - bootstrap absent : $BOOT"; exit 1; }
[[ -f "$ENROLL" ]] || { echo "KO - enroll absent : $ENROLL"; exit 1; }

TMP="$(mktemp -d)"
BIN="$TMP/bin"      # shims (df, curl, alloy) — prepend PATH
DEST="$TMP/dest"    # WT_ALLOY_BIN_DEST = $DEST/alloy
mkdir -p "$BIN" "$DEST"

PASS=0; FAIL=0
ok()  { echo "  ok   - $1"; PASS=$((PASS+1)); }
bad() { echo "  KO   - $1"; FAIL=$((FAIL+1)); }
has() { grep -q "$2" <<<"$1"; }

cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT

export WT_ALLOY_BIN_DEST="$DEST/alloy"

# ============================ shims (df, curl, alloy) =========================
# df shim — signature réelle : df -k --output=avail <dir> ; sortie 2 lignes.
# La valeur vient d'un map longest-prefix (WT_DF_MAP : <prefix>\t<kb>),
# sinon 999999999.
cat > "$BIN/df" <<'DF'
#!/usr/bin/env bash
dir=""
for a in "$@"; do case "$a" in -*) ;; *) dir="$a";; esac; done
map="${WT_DF_MAP:-}"
if [[ -n "$map" && -r "$map" ]]; then
  best=""; bestlen=-1
  while IFS=$'\t' read -r p v; do
    [[ -n "$p" && "$dir" == "$p"* ]] || continue
    l=${#p}
    if (( l > bestlen )); then bestlen=$l; best=$v; fi
  done < "$map"
  if [[ -n "$best" ]]; then printf 'avail\n%s\n' "$best"; exit 0; fi
fi
printf 'avail\n999999999\n'
DF
chmod +x "$BIN/df"

# curl shim — API : JSON avec browser_download_url ; -o <fichier> : copie le
# zip synthétique.
cat > "$BIN/curl" <<'CURL'
#!/usr/bin/env bash
out=""; prev=""
for a in "$@"; do
  [[ "$prev" == "-o" ]] && out="$a"
  prev="$a"
done
if [[ -n "$out" ]]; then
  cp "${WT_FAKE_ZIP:?}" "$out"; exit 0
fi
case "$(uname -m)" in
  x86_64)  arch=amd64 ;;
  aarch64) arch=arm64 ;;
  *)       arch=amd64 ;;
esac
printf '{"assets":[{"browser_download_url":"https://github.com/grafana/alloy/releases/download/v1.22.0/alloy-linux-%s.zip"}]}\n' "$arch"
CURL
chmod +x "$BIN/curl"

# alloy shim — binaire factice (alloy --version) pour l'étape post-install.
cat > "$BIN/alloy" <<'AL'
#!/usr/bin/env bash
echo "alloy version 1.22.0 (vc-shim)"
AL
chmod +x "$BIN/alloy"

export PATH="$BIN:$PATH"

export WT_FAKE_PASS="Test-pass"

# ============================ zip synthétique ================================
# ~200 Ko décompressé, membre "alloy-linux-<arch>". Aucun réseau.
ZIP="$TMP/alloy.zip"
python3 - "$ZIP" <<'PY'
import sys, zipfile
zp = sys.argv[1]
data = b"B" * (200 * 1024)
with zipfile.ZipFile(zp, "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("alloy-linux-amd64", data)
PY
export WT_FAKE_ZIP="$ZIP"

# ============================ fonctions sous test ===========================
# enroll.sh sans le `main "$@"` final, et `set -euo` -> `set -uo` (le harnais
# gère le rc ; les fonctions gèrent déjà leurs erreurs).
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
bash -n "$TMP/enroll-nomain.sh" || { echo "KO - enroll-nomain : syntaxe KO"; exit 1; }

# Arbre de source pour la résolution de $0 dans install_alloy (le générateur
# alloy/gen_alloy.py doit être visible depuis le répertoire du script).
mkdir -p "$TMP/src/alloy"
cp "$TMP/enroll-nomain.sh" "$TMP/src/vigicortex-enroll.sh"
cp "$HERE/alloy/gen_alloy.py" "$TMP/src/alloy/"

# Fonction sous test : extraite du bootstrap GÉNÉRÉ (artefact). Absence =
# D34 non appliquée -> échec immédiat (test rouge).
FN="$(sed -n '/^export_enroll_interactivity()/,/^}/p' "$BOOT")"
if [[ -z "$FN" ]]; then
  echo "KO - export_enroll_interactivity absent du bootstrap généré (D34 non appliquée)"
  echo "test_bootstrap_interactive_propagation: 0 passed, 1 failed"
  exit 1
fi
printf '%s\n' "$FN" > "$TMP/fn.sh"
bash -n "$TMP/fn.sh" || { echo "KO - fonction extraite : syntaxe KO"; exit 1; }

# prop <tty|-> [NI] : valeur exportée après export_enroll_interactivity.
prop() {
  local tty="$1" ni="${2:-}"
  if [[ "$tty" == "-" ]]; then
    if [[ -n "$ni" ]]; then
      VIGICORTEX_NONINTERACTIVE="$ni" bash -c 'source "$1"; export_enroll_interactivity; printenv VIGICORTEX_NONINTERACTIVE' _ "$TMP/fn.sh"
    else
      bash -c 'source "$1"; export_enroll_interactivity; printenv VIGICORTEX_NONINTERACTIVE' _ "$TMP/fn.sh"
    fi
  else
    if [[ -n "$ni" ]]; then
      VIGICORTEX_NONINTERACTIVE="$ni" VIGICORTEX_TTY="$tty" bash -c 'source "$1"; export_enroll_interactivity; printenv VIGICORTEX_NONINTERACTIVE' _ "$TMP/fn.sh"
    else
      VIGICORTEX_TTY="$tty" bash -c 'source "$1"; export_enroll_interactivity; printenv VIGICORTEX_NONINTERACTIVE' _ "$TMP/fn.sh"
    fi
  fi
}

TTY_OK="$TMP/ttyok"; : > "$TTY_OK"
TTY_BAD="$TMP/tty-absent-d34"

set_map() { # set_map "prefix" "kb" ... (écrit $TMP/dfmap, exporte WT_DF_MAP)
  local -a args=("$@")
  : > "$TMP/dfmap"
  local i
  for (( i=0; i<${#args[@]}; i+=2 )); do
    printf '%s\t%s\n' "${args[i]}" "${args[i+1]}" >> "$TMP/dfmap"
  done
  export WT_DF_MAP="$TMP/dfmap"
}

# run_e2e <tty|-> : bout-en-bout — source fn (du bootstrap) + fonctions
# enroll (source "$0"), propage l'interactivité, puis install_alloy.
run_e2e() {
  local tty="$1"
  OUT=""
  if [[ "$tty" == "-" ]]; then
    OUT="$( VIGICORTEX_HUB="http://test" \
    VIGICORTEX_LOKI_URL="http://test/loki" VIGICORTEX_LOKI_USER=vuls \
      VIGICORTEX_LOKI_PASS="${WT_FAKE_PASS}" \
      VIGICORTEX_CONF_DIR="$TMP/conf" \
      bash -c '
        set -uo pipefail
        source "$1"; source "$0"
        sel_logs="journal"; log_files=""; log_dockers=""
        export_enroll_interactivity
        install_alloy
      ' "$TMP/src/vigicortex-enroll.sh" "$TMP/fn.sh" 2>&1 )"
  else
    OUT="$( VIGICORTEX_TTY="$tty" \
      VIGICORTEX_HUB="http://test" \
      VIGICORTEX_LOKI_URL="http://test/loki" VIGICORTEX_LOKI_USER=vuls \
      VIGICORTEX_LOKI_PASS="${WT_FAKE_PASS}" \
      VIGICORTEX_CONF_DIR="$TMP/conf" \
      bash -c '
        set -uo pipefail
        source "$1"; source "$0"
        sel_logs="journal"; log_files=""; log_dockers=""
        export_enroll_interactivity
        install_alloy
      ' "$TMP/src/vigicortex-enroll.sh" "$TMP/fn.sh" 2>&1 )"
  fi
  RC=$?
}

# ============================ P1 : explicite 1 l'emporte ======================
echo "P1 : VIGICORTEX_NONINTERACTIVE=1 + TTY lisible -> reste 1 (C1)"
V="$(prop "$TTY_OK" 1)"
[[ "$V" == "1" ]] && ok "mode explicite 1 conservé" || bad "valeur=$V (attendu 1)"

# ============================ P2 : explicite 0 l'emporte ======================
echo "P2 : VIGICORTEX_NONINTERACTIVE=0 + TTY non lisible -> reste 0 (C1)"
V="$(prop "$TTY_BAD" 0)"
[[ "$V" == "0" ]] && ok "mode explicite 0 conservé" || bad "valeur=$V (attendu 0)"

# ============================ P3 : TTY lisible -> interactif =================
echo "P3 : mode absent + TTY lisible -> 0 (C3, défaut corrigé)"
V="$(prop "$TTY_OK")"
[[ "$V" == "0" ]] && ok "TTY lisible -> interactif (0)" || bad "valeur=$V (attendu 0)"

# ============================ P4 : pas de TTY -> non-inter ====================
echo "P4 : mode absent + TTY non lisible -> 1 (C2)"
V="$(prop "$TTY_BAD")"
[[ "$V" == "1" ]] && ok "sans TTY -> non-interactif (1)" || bad "valeur=$V (attendu 1)"

# ============================ P5 : bout-en-bout, prompt ======================
echo "P5 : bout-en-bout, aucun candidat, TTY factice -> prompt + chemin accepté"
set_map "/tmp" 102400 "/var/tmp" 102400 "$TMP" 999999999
mkdir -p "$TMP/p5dir"
T5="$TMP/ttyP5"; printf '%s\n' "$TMP/p5dir" > "$T5"
rm -rf "$DEST" "$TMP/conf"; mkdir -p "$DEST"
run_e2e "$T5"
has "$OUT" "Entrée pour désactiver les logs" && ok "prompt de difficulté affiché" \
  || bad "prompt absent ($(printf '%s\n' "$OUT" | tail -3 | tr '\n' ' '))"
has "$OUT" "utilisation de $TMP/p5dir/" && ok "chemin opérateur accepté ($TMP/p5dir/)" \
  || bad "chemin non accepté ($(printf '%s\n' "$OUT" | tail -3 | tr '\n' ' '))"
[[ -e "$DEST/alloy" ]] && ok "binaire installé (extraction dans le chemin opérateur)" \
  || bad "binaire absent de $DEST/alloy"
[[ -f "$TMP/conf/alloy.hcl" ]] && ok "alloy.hcl généré" || bad "alloy.hcl absent"
has "$(cat "$TMP/conf/log-sources.conf" 2>/dev/null || true)" "journal" \
  && ok "log-sources.conf contient journal" || bad "log-sources.conf KO"

# ============================ P5b : Entrée = dégrader ========================
echo "P5b : bout-en-bout, aucun candidat, réponse Entrée -> dégradation"
T5b="$TMP/ttyP5b"; printf '\n' > "$T5b"
rm -rf "$DEST" "$TMP/conf"; mkdir -p "$DEST"
run_e2e "$T5b"
has "$OUT" "Entrée pour désactiver les logs" && ok "prompt affiché avant dégradation" \
  || bad "prompt absent ($(printf '%s\n' "$OUT" | tail -3 | tr '\n' ' '))"
has "$OUT" "logs désactivés (pas d'emplacement d'extraction suffisant" && ok "dégradation après Entrée" \
  || bad "pas de dégradation après Entrée ($(printf '%s\n' "$OUT" | tail -3 | tr '\n' ' '))"
[[ ! -e "$DEST/alloy" ]] && ok "aucun binaire installé" || bad "binaire présent malgré l'Entrée"

# ============================ P6 : automatisation inchangée ===================
echo "P6 : sans TTY, aucun candidat -> dégradé chiffré, AUCUN prompt (C2/C4)"
set_map "/tmp" 102400 "/var/tmp" 102400 "$TMP" 999999999
rm -rf "$DEST" "$TMP/conf"; mkdir -p "$DEST"
run_e2e "-"
has "$OUT" "espace insuffisant" && ok "dégradé « espace insuffisant »" \
  || bad "pas de dégradé ($(printf '%s\n' "$OUT" | tail -3 | tr '\n' ' '))"
has "$OUT" "Entrée pour désactiver" && bad "prompt affiché sans TTY (C2 violé)" \
  || ok "aucun prompt sans TTY"
[[ ! -e "$DEST/alloy" ]] && ok "aucun binaire installé" || bad "binaire présent malgré le dégradé"

# ============================ P7a : re-exec sudo propage FORCE ===============
# finding 8 : le prompt « déjà enregistrée » [o/N] doit n'apparaître qu'une
# SEULE fois — le re-exec sudo (reprise racine) doit donc transmettre
# VIGICORTEX_FORCE dans son env (exporté à la confirmation ci-dessus).
echo "P7a : le re-exec sudo transmet VIGICORTEX_FORCE (finding 8, statique)"
REEXEC="$(awk '/^  exec sudo \\/{f=1} f{print} f && /"\$@"$/{exit}' "$BOOT")"
if [[ -z "$REEXEC" ]]; then
  bad "bloc re-exec sudo non localisé dans le bootstrap généré"
elif grep -q 'VIGICORTEX_FORCE=' <<<"$REEXEC"; then
  ok "VIGICORTEX_FORCE présent dans l'env du re-exec sudo"
else
  bad "VIGICORTEX_FORCE absent de l'env du re-exec sudo (le prompt [o/N] réapparaît après le sudo)"
fi

# ============================ P7b : confirmation -> FORCE=1 ==================
# finding 8, comportement : le bloc « déjà enregistrée » est extrait du
# bootstrap GÉNÉRÉ (artefact) et exécuté en bac à sable : CONF présent, TTY
# factice répondant « o », warn/log/die stubés. Attendu : VIGICORTEX_FORCE=1
# est EXPORTÉ (le re-exec sudo n'en demandera pas une 2e fois).
echo "P7b : confirmation [o] du re-run -> VIGICORTEX_FORCE=1 exporté (finding 8)"
CONF7="$TMP/agent.conf"; : > "$CONF7"
T7="$TMP/ttyP7"; printf 'o\n' > "$T7"
BLOCK="$(sed -n '/^if \[\[ -e "\$CONF" \]\]; then$/,/^fi$/p' "$BOOT")"
if [[ -z "$BLOCK" ]]; then
  bad "bloc « déjà enregistrée » non localisé dans le bootstrap généré"
else
  OUT7="$(bash -c '
    set -uo pipefail
    warn() { :; }; log() { :; }; die() { echo "DIE: $*"; exit 42; }
    CONF="$1" TTY="$2"
    source "$3"
    printenv VIGICORTEX_FORCE
  ' _ "$CONF7" "$T7" <(printf '%s\n' "$BLOCK") 2>/dev/null)"
  RC7=$?
  [[ "$RC7" == "0" && "$OUT7" == "1" ]] \
    && ok "VIGICORTEX_FORCE=1 exporté après confirmation [o]" \
    || bad "VIGICORTEX_FORCE non exporté (rc=$RC7, out: $(printf '%s' "$OUT7" | tr '\n' ' '))"
fi

# ============================ rapport ========================================
echo "==============================="
echo "test_bootstrap_interactive_propagation: $PASS passed, $FAIL failed"
if [[ "$FAIL" == "0" ]]; then
  echo "test_bootstrap_interactive_propagation: TOUS PASSÉS (P1-P7b)"
else
  echo "test_bootstrap_interactive_propagation: ÉCHEC(s)"
fi
exit "$FAIL"
