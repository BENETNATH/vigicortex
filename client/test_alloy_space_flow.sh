#!/usr/bin/env bash
# test_alloy_space_flow.sh — garde espace disque pour l'installation alloy.
#
# Teste install_alloy (client/watchtower-enroll.sh) : sélection du répertoire
# temporaire d'extraction (/tmp puis /var/tmp, seuil WT_ALLOY_MIN_FREE_KB),
# vérification EXACTE post-téléchargement (alloy_zip_size_kb), vérification de
# la destination finale (WT_ALLOY_BIN_DEST), messagerie chiffrée + mode
# interactif sur le TTY.
#
# Sans root, sans réseau, sans ressource prod :
#   - df et curl sont stubés par des shims PATH (seul df est mesuré ; les
#     fonctions internes du script ne sont PAS stubées — spec §5) ;
#   - le zip alloy est SYNTHÉTIQUE (local, ~200 Ko décompressé) ;
#   - WT_ALLOY_BIN_DEST pointe dans un tmp du test (jamais /usr/local/bin).
#
# Scénarios :
#   S1 : /tmp ~100 Mo, /var/tmp ~2 Go            -> choix /var/tmp (message + log)
#   S2 : /tmp et /var/tmp ~100 Mo, non-inter     -> dégradé chiffré, rc=1, pas de résidu
#   S3 : /tmp ~4 Go                              -> choix /tmp (comportement actuel)
#   S4 : zip ~200 Ko + tmp ~50 Ko                -> dégradé post-téléchargement (chiffres)
#   S5 : extraction ok + dest insuffisante       -> dégradé destination, binaire absent
#   S6 : interactif (a) /var/tmp ok -> auto-select ; (b) 3 chemins fakes -> dégradé
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENROLL="$HERE/watchtower-enroll.sh"
[[ -f "$ENROLL" ]] || { echo "KO - enroll absent : $ENROLL"; exit 1; }

TMP="$(mktemp -d)"
BIN="$TMP/bin"      # shims (df, curl, alloy) — prepends PATH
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
# df shim — respecte la signature réelle : df -k --output=avail <dir>
# Sortie en 2 lignes (header + valeur), comme df ; la valeur vient d'un map
# longest-prefix (WT_DF_MAP : <prefix>\t<kb> par ligne), sinon 999999999.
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

# curl shim — API (api.github.com) : JSON avec browser_download_url alloy-linux-<arch>.zip
#            -o <fichier> : copie le zip synthétique (le "téléchargement").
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
echo "alloy version 1.22.0 (wt-shim)"
AL
chmod +x "$BIN/alloy"

export PATH="$BIN:$PATH"

# ============================ zip synthétique ================================
# ~200 Ko décompressé, membre "alloy-linux-<arch>". Aucun réseau.
ZIP="$TMP/alloy.zip"
python3 - "$ZIP" <<'PY'
import sys, zipfile
zp = sys.argv[1]
data = b"A" * (200 * 1024)  # 200 Ko décompressé (file_size)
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

# run_alloy : réinitialise dest+conf, exécute install_alloy dans un sous-shell
# (source fraîche des fonctions), renvoie la sortie dans $OUT et le rc dans $RC.
# Les env de scénario (WT_DF_MAP, WT_ALLOY_MIN_FREE_KB, WATCHTOWER_TTY,
# WATCHTOWER_NONINTERACTIVE) doivent être exportées AVANT l'appel.
run_alloy() {
  rm -rf "$DEST" "$TMP/conf"; mkdir -p "$DEST"
  OUT="$( WATCHTOWER_HUB="http://test" WATCHTOWER_CONF_DIR="$TMP/conf" \
    WATCHTOWER_LOKI_URL="http://test/loki" \
    bash -c '
      source "$1"
      sel_logs="journal"; log_files=""; log_dockers=""
      install_alloy
    ' _ "$TMP/enroll-nomain.sh" 2>&1 )"
  RC=$?
}

# no_residue <marque-fichier> : aucun répertoire wt-alloy.* créé après la marque.
no_residue() {
  local r
  r="$(find /tmp /var/tmp -maxdepth 1 -name 'wt-alloy.*' -newer "$1" 2>/dev/null)"
  if [[ -z "$r" ]]; then ok "pas de résidu de tmp"; else bad "résidu de tmp : $r"; fi
}

set_map() { # set_map "<prefix>" "<kb>" ...  (écrit $TMP/dfmap, exporte WT_DF_MAP)
  local -a args=("$@")
  : > "$TMP/dfmap"
  local i
  for (( i=0; i<${#args[@]}; i+=2 )); do
    printf '%s\t%s\n' "${args[i]}" "${args[i+1]}" >> "$TMP/dfmap"
  done
  export WT_DF_MAP="$TMP/dfmap"
}

DEST_MAP="$DEST"   # prefix du fs de destination (pour §3)

# ============================ S1 : /var/tmp choisi ===========================
echo "S1 : /tmp ~100 Mo, /var/tmp ~2 Go -> choix /var/tmp"
set_map "/tmp" 102400 "/var/tmp" 2097152 "$DEST_MAP" 999999999
export WT_ALLOY_MIN_FREE_KB=1200000 WATCHTOWER_NONINTERACTIVE=1
unset WATCHTOWER_TTY
touch "$TMP/mS1"; run_alloy
has "$OUT" "utilisation de /var/tmp" && ok "message « utilisation de /var/tmp »" || bad "pas de « utilisation de /var/tmp » ($(tail -2 "$OUT" 2>/dev/null | tr '\n' ' '))"
[[ -e "$DEST/alloy" ]] && ok "binaire installé à la destination" || bad "binaire absent de $DEST/alloy"
no_residue "$TMP/mS1"

# ============================ S2 : dégradé non-inter =========================
echo "S2 : /tmp et /var/tmp ~100 Mo, non-interactif -> dégradé chiffré"
set_map "/tmp" 102400 "/var/tmp" 102400 "$DEST_MAP" 999999999
export WT_ALLOY_MIN_FREE_KB=1200000 WATCHTOWER_NONINTERACTIVE=1
unset WATCHTOWER_TTY
touch "$TMP/mS2"; run_alloy
has "$OUT" "espace insuffisant" && ok "message « espace insuffisant »" || bad "pas de « espace insuffisant »"
has "$OUT" "100 Mo" && ok "chiffres présents (100 Mo dispo)" || bad "chiffres absents (100 Mo)"
(( RC == 1 )) && ok "install_alloy renvoie 1" || bad "rc=$RC (attendu 1)"
[[ ! -e "$DEST/alloy" ]] && ok "aucun binaire installé" || bad "binaire présent malgré le dégradé"
no_residue "$TMP/mS2"

# ============================ S3 : /tmp (comportement actuel) =================
echo "S3 : /tmp ~4 Go -> choix /tmp (comportement actuel conservé)"
set_map "/tmp" 4194304 "/var/tmp" 2097152 "$DEST_MAP" 999999999
export WT_ALLOY_MIN_FREE_KB=1200000 WATCHTOWER_NONINTERACTIVE=1
unset WATCHTOWER_TTY
touch "$TMP/mS3"; run_alloy
has "$OUT" "utilisation de /tmp/" && ok "choix de /tmp (message loggé)" || bad "pas de « utilisation de /tmp/ »"
if has "$OUT" "utilisation de /var/tmp"; then bad "a choisi /var/tmp au lieu de /tmp"; else ok "pas de /var/tmp (premier candidat /tmp conservé)"; fi
[[ -e "$DEST/alloy" ]] && ok "binaire installé à la destination" || bad "binaire absent de $DEST/alloy"
no_residue "$TMP/mS3"

# ============================ S4 : dégradé post-téléchargement ===============
echo "S4 : zip ~200 Ko + tmp ~50 Ko -> dégradé post-téléchargement (chiffres exacts)"
set_map "/tmp" 50 "/var/tmp" 50 "$DEST_MAP" 999999999
export WT_ALLOY_MIN_FREE_KB=10 WATCHTOWER_NONINTERACTIVE=1
unset WATCHTOWER_TTY
touch "$TMP/mS4"; run_alloy
has "$OUT" "espace insuffisant" && ok "dégradé « espace insuffisant » (post-téléchargement)" || bad "pas de dégradé post-téléchargement ($(tail -2 "$OUT" 2>/dev/null | tr '\n' ' '))"
has "$OUT" "50 Ko" && ok "chiffre disponible (50 Ko)" || bad "chiffre disponible absent (50 Ko)"
has "$OUT" "220 Ko" && ok "chiffre requis (220 Ko = 200 Ko + 10%)" || bad "chiffre requis absent (220 Ko)"
(( RC == 1 )) && ok "install_alloy renvoie 1" || bad "rc=$RC (attendu 1)"
[[ ! -e "$DEST/alloy" ]] && ok "aucun binaire installé" || bad "binaire présent malgré le dégradé §2"
no_residue "$TMP/mS4"

# ============================ S5 : dégradé destination =======================
echo "S5 : extraction ok + fs de destination insuffisant -> dégradé destination"
set_map "/tmp" 500000 "/var/tmp" 500000 "$DEST_MAP" 10
export WT_ALLOY_MIN_FREE_KB=100 WATCHTOWER_NONINTERACTIVE=1
unset WATCHTOWER_TTY
touch "$TMP/mS5"; run_alloy
has "$OUT" "espace insuffisant" && ok "dégradé « espace insuffisant » (destination)" || bad "pas de dégradé destination ($(tail -2 "$OUT" 2>/dev/null | tr '\n' ' '))"
has "$OUT" "$DEST_MAP" && ok "message cite la destination ($DEST_MAP)" || bad "destination non citée dans le message"
has "$OUT" "10 Ko" && ok "chiffre disponible (10 Ko)" || bad "chiffre disponible absent (10 Ko)"
has "$OUT" "220 Ko" && ok "chiffre requis (220 Ko)" || bad "chiffre requis absent (220 Ko)"
(( RC == 1 )) && ok "install_alloy renvoie 1" || bad "rc=$RC (attendu 1)"
[[ ! -e "$DEST/alloy" ]] && ok "binaire ABSENT de la destination" || bad "binaire présent malgré le dégradé §3"
no_residue "$TMP/mS5"

# ============================ S6a : interactif, /var/tmp ok ==================
echo "S6a : interactif, /tmp insuffisant, /var/tmp ok, réponse Entrée -> /var/tmp"
set_map "/tmp" 102400 "/var/tmp" 2097152 "$DEST_MAP" 999999999
export WT_ALLOY_MIN_FREE_KB=1200000 WATCHTOWER_NONINTERACTIVE=0
ttyS6a="$TMP/ttyS6a"; printf '\n' > "$ttyS6a"; export WATCHTOWER_TTY="$ttyS6a"
touch "$TMP/mS6a"; run_alloy
has "$OUT" "utilisation de /var/tmp" && ok "choix /var/tmp (auto, même en interactif)" || bad "pas de « utilisation de /var/tmp » ($(tail -2 "$OUT" 2>/dev/null | tr '\n' ' '))"
[[ -e "$DEST/alloy" ]] && ok "binaire installé à la destination" || bad "binaire absent de $DEST/alloy"
no_residue "$TMP/mS6a"

# ============================ S6b : interactif, 3 chemins fakes ==============
echo "S6b : interactif, aucun candidat, 3 chemins factices -> dégradé après 3 essais"
set_map "/tmp" 102400 "/var/tmp" 102400 "$DEST_MAP" 999999999
export WT_ALLOY_MIN_FREE_KB=1200000 WATCHTOWER_NONINTERACTIVE=0
ttyS6b="$TMP/ttyS6b"
printf '/nonexistent-one\n/nonexistent-two\n/nonexistent-three\n' > "$ttyS6b"
export WATCHTOWER_TTY="$ttyS6b"
touch "$TMP/mS6b"; run_alloy
has "$OUT" "Entrée pour désactiver les logs" && ok "invite affichée (mode interactif)" || bad "invite manquante (pas de prompt interactif)"
has "$OUT" "non éligible" && ok "chemins factices rejetés (non éligible)" || bad "pas de « non éligible »"
has "$OUT" "3 essais" && ok "dégradé après 3 essais" || bad "pas de « 3 essais »"
(( RC == 1 )) && ok "install_alloy renvoie 1" || bad "rc=$RC (attendu 1)"
[[ ! -e "$DEST/alloy" ]] && ok "aucun binaire installé" || bad "binaire présent malgré le dégradé §1 interactif"
no_residue "$TMP/mS6b"

# ============================ rapport ========================================
echo "==============================="
echo "test_alloy_space_flow: $PASS passed, $FAIL failed"
if [[ "$FAIL" == "0" ]]; then
  echo "test_alloy_space_flow: TOUS PASSÉS (6 scénarios)"
else
  echo "test_alloy_space_flow: ÉCHEC(s)"
fi
exit "$FAIL"
