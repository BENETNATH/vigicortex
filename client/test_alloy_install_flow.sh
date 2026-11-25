#!/usr/bin/env bash
# test_alloy_install_flow.sh — spec 2026-11-25-client-shipper-installer :
# les 8 scénarios d'acceptation de vc-install-shipper, sandbox SANS ROOT.
#
# Pattern des flow tests client existants (test_alloy_space_flow.sh,
# test_flux_enumeration.sh) : sans root, sans réseau, sans ressource prod —
# shims PATH :
#   - curl    : fake serveur GitHub (le zip alloy est SERVI LOCALEMENT :
#               WT_FAKE_ZIP) + fake gateway loki (push → 204, query →
#               count métrique). Les args de curl sont journalisés
#               (WT_CURL_ARGS) — le secret ne doit jamais y apparaître.
#   - df      : layout disque par map (WT_DF_MAP) — cas réel diggy
#               (/tmp partition dédiée 387 MB).
#   - id      : renvoie 0 (la garde [0] « root » de l'installateur ; la
#               sandbox est sans root, tous les chemins sont redirigés).
#   - systemctl / journalctl : fakes (appelés journalisés : WT_SYSCTL_LOG).
# L'ARBRE CLIENT RÉEL (vc-genlogs + alloy/gen_alloy.py) est copié dans
# chaque sandbox : l'installateur est testé contre le contrat réel.
#
# Scénarios (spec §TDD) :
#   S1 install neuf   — toutes les phases, binaire en place, unité 644,
#                       log-sources créée, alloy.hcl 600, canary 204,
#                       round-trip > 0, rc 0
#   S2 idempotence    — re-run : « déjà installé », log-sources existante
#                       byte-identique, unité non réécrite, rc 0
#   S3 /tmp trop petit (diggy : 387 MB) — /var/tmp (30 GB) choisi,
#                       installation complète, rc 0
#   S4 partout trop petit — die propre (message explicite), rc non nul,
#                       aucun résidu partiel
#   S5 vc-genlogs en 644 (bit exéc perdu) — [4] réussit (invocation bash)
#   S6 vc-genlogs en échec — rc non nul, ancienne alloy.hcl conservée
#                       (contenu inchangé), message explicite
#   S7 LOKI_URL http  — die à [0], rien d'autre exécuté
#   S8 secrets        — la valeur de LOKI_PASS n'apparaît ni dans la
#                       sortie, ni en arg de processus, ni en fichier
#                       transitoire résiduel
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INST="$HERE/vc-install-shipper"
[[ -f "$INST" ]] || { echo "KO - vc-install-shipper absent : $INST"; exit 1; }
[[ -x "$INST" ]] || { echo "KO - vc-install-shipper non exécutable (livrable 100755)"; exit 1; }
bash -n "$INST" || { echo "KO - vc-install-shipper : syntaxe KO (bash -n)"; exit 1; }

TMP="$(mktemp -d)"
BIN="$TMP/bin"
mkdir -p "$BIN"

PASS=0; FAIL=0
ok()  { echo "  ok   - $1"; PASS=$((PASS+1)); }
bad() { echo "  KO   - $1"; FAIL=$((FAIL+1)); }
has() { grep -q "$2" <<<"$1"; }

cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT

# ============================ shims (PATH) ==================================

# id — la sandbox est sans root ; la garde [0] « root » est levée par le shim
# (tous les chemins de l'installateur sont redirigés dans la sandbox).
cat > "$BIN/id" <<'ID'
#!/usr/bin/env bash
echo 0
ID
chmod +x "$BIN/id"

# df — layout par map WT_DF_MAP (longest-prefix), colonnes réelles :
#   Filesystem 1024-blocks Used Available Capacity Mounted on
cat > "$BIN/df" <<'DF'
#!/usr/bin/env bash
dir=""
for a in "$@"; do case "$a" in -*) ;; *) dir="$a";; esac; done
kb=999999999
map="${WT_DF_MAP:-}"
if [[ -n "$map" && -r "$map" ]]; then
  best=""; bestlen=-1
  while IFS=$'\t' read -r p v; do
    [[ -n "$p" && "$dir" == "$p"* ]] || continue
    l=${#p}
    if (( l > bestlen )); then bestlen=$l; best=$v; fi
  done < "$map"
  [[ -n "$best" ]] && kb="$best"
fi
printf 'Filesystem\t1024-blocks\tUsed\tAvailable\tCapacity\tMounted on\n'
printf '%s\t0\t0\t%s\t0%%\t%s\n' "${dir:-/}" "$kb" "${dir:-/}"
DF
chmod +x "$BIN/df"

# curl — fake serveur GitHub (zip servi localement) + fake gateway loki
# (push → 204, query → count). Les ARGS sont journalisés (contrat « jamais
# d'arg de processus porteur du secret » — le secret est attendu dans le
# fichier -K, jamais sur la ligne de commande).
cat > "$BIN/curl" <<'CURL'
#!/usr/bin/env bash
{ printf 'curl'; for a in "$@"; do printf ' %s' "$a"; done; printf '\n'; } >> "${WT_CURL_ARGS:-/dev/null}"
kfile=""; out=""; prev=""
for a in "$@"; do
  [[ "$prev" == "-K" ]] && kfile="$a"
  [[ "$prev" == "-o" ]] && out="$a"
  prev="$a"
done
url=""
for a in "$@"; do case "$a" in http*) url="$a" ;; esac; done
case "$url" in
  *releases/download*alloy-linux-amd64.zip)
    cp "${WT_FAKE_ZIP:?WT_FAKE_ZIP non défini}" "$out"
    exit 0 ;;
  */loki/api/v1/push)
    if [[ -n "$kfile" && -f "$kfile" ]] && grep -q -- '-u ' "$kfile"; then
      printf '204'
    else
      printf '401'
    fi
    exit 0 ;;
  */loki/api/v1/query)
    printf '{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1764000000.5,"%s"]}]}}' "${WT_FAKE_COUNT:-2}"
    exit 0 ;;
esac
printf ''
exit 0
CURL
chmod +x "$BIN/curl"

# systemctl — fake fidèle (daemon-reload/enable/reload-or-restart/restart/
# start/stop = 0 ; is-active piloté par WT_SYSCTL_ACTIVE ; chaque appel
# journalisé). Fidélité clé : vigicortex-alloy.service n'a PAS de ExecReload
# → `systemctl reload vigicortex-alloy` échoue exactement comme le systemd
# réel (ce shim a d'abord détecté ce bug dans vc-install-shipper [4]).
cat > "$BIN/systemctl" <<'SC'
#!/usr/bin/env bash
{ printf 'systemctl'; for a in "$@"; do printf ' %s' "$a"; done; printf '\n'; } >> "${WT_SYSCTL_LOG:-/dev/null}"
case "${1:-}" in
  is-active)
    if [[ "${2:-}" == "--quiet" ]]; then exit "${WT_SYSCTL_ACTIVE:-0}"; fi
    if [[ "${WT_SYSCTL_ACTIVE:-0}" == "0" ]]; then echo active; else echo inactive; fi
    exit 0 ;;
  status)
    echo "● vigicortex-alloy.service — VigiCortex log shipper (fake)"
    echo "     Active: active (running) (fake)"
    exit 0 ;;
  reload)
    if [[ "${2:-}" == "vigicortex-alloy" ]]; then
      echo "Job type reload is not applicable for vigicortex-alloy.service." >&2
      exit 1
    fi
    exit 0 ;;
  reload-or-restart)
    exit 0 ;;
  *) exit 0 ;;
esac
SC
chmod +x "$BIN/systemctl"

# journalctl — 12 lignes factices (la phase [5]c affiche les 12 dernières).
cat > "$BIN/journalctl" <<'JC'
#!/usr/bin/env bash
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
  echo "Nov 25 22:10:0$i sandbox alloy[1234]: fake journal line $i"
done
JC
chmod +x "$BIN/journalctl"

export PATH="$BIN:$PATH"

# ============================ zips alloy factices ===========================
# zip « petit » : le membre alloy-linux-amd64 est un script factice (le
# binaire « installé » par l'installateur — il répond à --version).
ZIP_SMALL="$TMP/zip-small.zip"
python3 - "$ZIP_SMALL" <<'PY'
import sys, zipfile
script = b'#!/usr/bin/env bash\necho "alloy version 1.22.0 (vc-shim)"\n'
with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("alloy-linux-amd64", script)
PY

# zip « padded » (S3) : padding.bin de 400 MB → besoin d'extraction
# (~440 MB avec la marge 10 %) > 387 MB : même mathématique que le zip réel
# (172 MB) + décompressé (578 MB) — /tmp diggy doit être rejeté.
ZIP_PADDED="$TMP/zip-padded.zip"
build_padded_zip() {
  [[ -f "$ZIP_PADDED" ]] && return 0
  echo "  (construction du zip padded 400 MB…)"
  python3 - "$ZIP_PADDED" <<'PY'
import sys, zipfile
script = b'#!/usr/bin/env bash\necho "alloy version 1.22.0 (vc-shim padded)"\n'
with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("alloy-linux-amd64", script)
    z.writestr("padding.bin", b"\0" * (400 * 1024 * 1024))
PY
}

# ============================ sandbox =======================================
SB=""
SB_PASS=""
FAKE_ZIP=""

mk_sb() {
  SB="$TMP/sb"
  rm -rf "$SB"
  mkdir -p "$SB/conf" "$SB/usr/local/bin" "$SB/systemd"
  cp -a "$HERE" "$SB/client"
  rm -rf "$SB/client/__pycache__" "$SB/client/alloy/__pycache__"
  SB_PASS="vc-push-pass-sb-$RANDOM-$RANDOM"
  FAKE_ZIP="$ZIP_SMALL"
  : > "$TMP/curlargs"; : > "$TMP/sysctl.log"
}

# agent.conf enrôlé (contrat vigicortex-enroll.sh) ; $1 = LOKI_URL
agent_conf() {
  cat > "$SB/conf/agent.conf" <<EOF
HUB="https://127.0.0.1:18792"
HOSTNAME="sandbox"
TOKEN="tok-sb"
LOKI_URL="$1"
LOKI_USER="vc-sandbox"
LOKI_PASS="$SB_PASS"
LOKI_CA=""
EOF
  chmod 600 "$SB/conf/agent.conf"
}

# set_map "<prefix>" "<kb>" ... — layout df de scénario (vide = tout grand)
set_map() {
  local -a args=("$@")
  : > "$TMP/dfmap"
  local i
  for (( i=0; i<${#args[@]}; i+=2 )); do
    [[ -n "${args[i]}" ]] && printf '%s\t%s\n' "${args[i]}" "${args[i+1]}" >> "$TMP/dfmap"
  done
  export WT_DF_MAP="$TMP/dfmap"
}

run_installer() {
  OUT="$(env -u TMPDIR \
    VIGICORTEX_CONF_DIR="$SB/conf" \
    CLIENT_TREE="$SB/client" \
    VC_GENLOGS="$SB/client/vc-genlogs" \
    ALLOY_BIN="$SB/usr/local/bin/alloy" \
    SYSTEMD_DIR="$SB/systemd" \
    WT_CURL_ARGS="$TMP/curlargs" \
    WT_SYSCTL_LOG="$TMP/sysctl.log" \
    WT_DF_MAP="${WT_DF_MAP:-}" \
    WT_FAKE_ZIP="$FAKE_ZIP" \
    PATH="$BIN:$PATH" \
    bash "$INST" 2>&1)"
  RC=$?
}

# ============================ S1 : install neuf =============================
echo "S1 : install neuf — toutes les phases, canary 204, round-trip > 0, rc 0"
mk_sb
agent_conf "https://127.0.0.1:18792/loki"
set_map
run_installer
(( RC == 0 )) && ok "S1 : rc 0" || bad "S1 : rc=$RC (attendu 0) — $(tail -3 <<<"$OUT" | tr '\n' ' ')"
[[ -x "$SB/usr/local/bin/alloy" ]] && ok "S1 : binaire Alloy en place (exécutable)" \
  || bad "S1 : binaire absent de $SB/usr/local/bin/alloy"
grep -q "1.22.0" <<<"$("$SB/usr/local/bin/alloy" --version 2>/dev/null)" \
  && ok "S1 : binaire = v1.22.0" || bad "S1 : version du binaire inattendue"
unit="$SB/systemd/vigicortex-alloy.service"
[[ -f "$unit" && "$(stat -c %a "$unit")" == "644" ]] \
  && ok "S1 : unité systemd installée (644)" || bad "S1 : unité absente ou mode erroné ($unit)"
[[ -f "$SB/conf/log-sources.conf" ]] \
  && ok "S1 : log-sources.conf créée par défaut" || bad "S1 : log-sources.conf absente"
[[ -f "$SB/conf/alloy.hcl" && "$(stat -c %a "$SB/conf/alloy.hcl")" == "600" ]] \
  && ok "S1 : alloy.hcl générée (600)" || bad "S1 : alloy.hcl absente ou non 600"
grep -Eq 'push canary *: 204' <<<"$OUT" && ok "S1 : canary push 204" \
  || bad "S1 : pas de « push canary : 204 » dans la sortie"
grep -Eq 'round-trip *: [1-9][0-9]* entrée' <<<"$OUT" && ok "S1 : round-trip > 0 via la gateway" \
  || bad "S1 : round-trip absent ou nul (sortie : $(tail -5 <<<"$OUT" | tr '\n' ' '))"
dat=""
for p in 0 1 2 3 4 5; do
  grep -Eq "^\[[0-9]{2}:[0-9]{2}:[0-9]{2}\] \[$p\] " <<<"$OUT" || dat="$dat [$p]"
done
[[ -z "$dat" ]] && ok "S1 : sorties datées [HH:MM:SS] sur les 6 phases" \
  || bad "S1 : phases non datées:$dat"
grep -q 'daemon-reload' "$TMP/sysctl.log" && grep -q 'enable vigicortex-alloy' "$TMP/sysctl.log" \
  && ok "S1 : daemon-reload + enable appelés" || bad "S1 : daemon-reload/enable absents du log systemctl"

# ============================ S2 : idempotence ==============================
echo "S2 : idempotence — re-run : déjà installé, log-sources non modifiée, rc 0"
# (réutilise la sandbox S1 — cible saine issue de S1)
printf 'journal\n/var/log/dpkg.log\nmyapp:/opt/myapp/logs/*.log\n' > "$SB/conf/log-sources.conf"
LS_MD5="$(md5sum < "$SB/conf/log-sources.conf")"
UNIT_MD5="$(md5sum < "$SB/systemd/vigicortex-alloy.service")"
run_installer
(( RC == 0 )) && ok "S2 : rc 0 au re-run" || bad "S2 : rc=$RC (attendu 0) — $(tail -3 <<<"$OUT" | tr '\n' ' ')"
has "$OUT" "déjà installé" && ok "S2 : binaire « déjà installé » (pas de re-téléchargement)" \
  || bad "S2 : pas de « déjà installé » (sortie : $(tail -3 <<<"$OUT" | tr '\n' ' '))"
[[ "$(md5sum < "$SB/conf/log-sources.conf")" == "$LS_MD5" ]] \
  && ok "S2 : log-sources existante byte-identique" \
  || bad "S2 : log-sources MODIFIÉE au re-run"
has "$OUT" "non modifiée" && ok "S2 : mention « log-sources non modifiée »" \
  || bad "S2 : pas de mention « non modifiée »"
has "$OUT" "non réécrite" && ok "S2 : mention « unité non réécrite »" \
  || bad "S2 : pas de mention « non réécrite »"
[[ "$(md5sum < "$SB/systemd/vigicortex-alloy.service")" == "$UNIT_MD5" ]] \
  && ok "S2 : unité inchangée" || bad "S2 : unité modifiée au re-run"
# Régression bug [4] : l'unité n'a pas de ExecReload → le re-run doit
# utiliser reload-or-restart (un simple `reload` échoue sur systemd réel).
grep -q '^systemctl reload-or-restart' "$TMP/sysctl.log" \
  && ok "S2 : reload-or-restart utilisé (pas de simple reload, inapplicable ici)" \
  || bad "S2 : pas de reload-or-restart dans le log systemctl (re-run mué ou simple reload ?)"

# ============================ S3 : /tmp trop petit (diggy) ==================
echo "S3 : /tmp trop petit (diggy : 387 MB), /var/tmp 30 GB -> /var/tmp choisi"
build_padded_zip
mk_sb
agent_conf "https://127.0.0.1:18792/loki"
set_map "/tmp" 396288 "/var" 396288 "/var/tmp" 31457280 "/" 396288
FAKE_ZIP="$ZIP_PADDED"
run_installer
(( RC == 0 )) && ok "S3 : rc 0" || bad "S3 : rc=$RC (attendu 0) — $(tail -3 <<<"$OUT" | tr '\n' ' ')"
has "$OUT" "emplacement choisi : /var/tmp" && ok "S3 : emplacement d'extraction /var/tmp choisi" \
  || bad "S3 : /var/tmp non choisi (sortie : $(grep -E 'emplacement|extraction' <<<"$OUT" | tr '\n' ' '))"
needed="$(grep -oE 'besoin [0-9]+ KB' <<<"$OUT" | grep -oE '[0-9]+' | head -n1)"
[[ -n "$needed" && "$needed" -gt 396288 ]] \
  && ok "S3 : besoin ($needed KB) > 387 MB (le /tmp diggy est bien rejeté)" \
  || bad "S3 : besoin non > 396288 KB (=$needed) — le scénario ne rejette pas /tmp"
[[ -x "$SB/usr/local/bin/alloy" ]] && ok "S3 : installation complète (binaire en place)" \
  || bad "S3 : binaire absent malgré rc=$RC"

# ============================ S4 : partout trop petit =======================
echo "S4 : partout trop petit -> die propre, message explicite, aucun résidu"
mk_sb
agent_conf "https://127.0.0.1:18792/loki"
set_map "/tmp" 102400 "/var" 102400 "/var/tmp" 102400 "/" 102400
touch "$TMP/mS4"
run_installer
(( RC != 0 )) && ok "S4 : rc non nul ($RC)" || bad "S4 : rc=0 (die attendu)"
has "$OUT" "aucun emplacement" && ok "S4 : message explicite (« aucun emplacement… »)" \
  || bad "S4 : pas de message explicite (sortie : $(tail -3 <<<"$OUT" | tr '\n' ' '))"
[[ ! -e "$SB/usr/local/bin/alloy" ]] && ok "S4 : aucun binaire installé" \
  || bad "S4 : binaire présent malgré le die"
res="$(find /tmp /var/tmp -maxdepth 1 -name 'vc-install-shipper.*' -newer "$TMP/mS4" 2>/dev/null)"
[[ -z "$res" ]] && ok "S4 : aucun résidu partiel (tmp)" || bad "S4 : résidu : $res"

# ============================ S5 : vc-genlogs en 644 ========================
echo "S5 : vc-genlogs en 644 (bit exéc perdu) -> [4] réussit (invocation bash)"
mk_sb
agent_conf "https://127.0.0.1:18792/loki"
set_map
chmod 644 "$SB/client/vc-genlogs"
run_installer
(( RC == 0 )) && ok "S5 : rc 0 malgré vc-genlogs en 644" \
  || bad "S5 : rc=$RC (attendu 0) — $(tail -3 <<<"$OUT" | tr '\n' ' ')"
[[ -f "$SB/conf/alloy.hcl" && "$(stat -c %a "$SB/conf/alloy.hcl")" == "600" ]] \
  && ok "S5 : alloy.hcl générée (600)" || bad "S5 : alloy.hcl absente ou non 600"

# ============================ S6 : vc-genlogs en échec ======================
echo "S6 : vc-genlogs en échec -> rc non nul, ancienne alloy.hcl conservée"
mk_sb
agent_conf "https://127.0.0.1:18792/loki"
set_map
# source docker invalide (nom avec espace) -> gen_alloy.py refuse ->
# vc-genlogs rc non nul ; l'ancienne alloy.hcl (fail-safe .new + mv) doit
# survivre byte-identique.
printf 'SENTINEL-ALLOY-HCL-CONSERVEE\n' > "$SB/conf/alloy.hcl"
OLD_HCL_MD5="$(md5sum < "$SB/conf/alloy.hcl")"
printf 'docker:mauvais nom\n' > "$SB/conf/log-sources.conf"
run_installer
(( RC != 0 )) && ok "S6 : rc non nul ($RC)" || bad "S6 : rc=0 (échec attendu)"
has "$OUT" "vc-genlogs échoué" && ok "S6 : message explicite (« vc-genlogs échoué… »)" \
  || bad "S6 : pas de message explicite (sortie : $(tail -3 <<<"$OUT" | tr '\n' ' '))"
[[ "$(md5sum < "$SB/conf/alloy.hcl")" == "$OLD_HCL_MD5" ]] \
  && ok "S6 : ancienne alloy.hcl conservée (contenu inchangé)" \
  || bad "S6 : alloy.hcl MODIFIÉE par le run en échec"

# ============================ S7 : LOKI_URL http ============================
echo "S7 : LOKI_URL http -> die à [0], rien d'autre exécuté"
mk_sb
agent_conf "http://127.0.0.1:18792/loki"
set_map
run_installer
(( RC != 0 )) && ok "S7 : rc non nul ($RC)" || bad "S7 : rc=0 (die attendu à [0])"
has "$OUT" "https" && ok "S7 : message explicite (LOKI_URL non https)" \
  || bad "S7 : pas de message explicite (sortie : $(tail -3 <<<"$OUT" | tr '\n' ' '))"
side=""
[[ -e "$SB/usr/local/bin/alloy" ]] && side="$side binaire"
[[ -e "$SB/systemd/vigicortex-alloy.service" ]] && side="$side unité"
[[ -e "$SB/conf/log-sources.conf" ]] && side="$side log-sources"
[[ -e "$SB/conf/alloy.hcl" ]] && side="$side hcl"
[[ -z "$side" ]] && ok "S7 : rien d'autre exécuté (aucun effet de bord)" \
  || bad "S7 : effets de bord:$side"
! grep -q 'api/v1' "$TMP/curlargs" && [[ ! -s "$TMP/sysctl.log" ]] \
  && ok "S7 : ni appel gateway, ni appel systemctl" \
  || bad "S7 : appels post-[0] détectés (curl : $(wc -l < "$TMP/curlargs"), systemctl : $(wc -l < "$TMP/sysctl.log"))"

# ============================ S8 : secrets ==================================
echo "S8 : secrets — LOKI_PASS absent de la sortie, des args, des résidus"
mk_sb
agent_conf "https://127.0.0.1:18792/loki"
set_map
run_installer
(( RC == 0 )) || bad "S8 : prérequis — rc=$RC au run (scan sans signification)"
! grep -qF "$SB_PASS" <<<"$OUT" \
  && ok "S8 : LOKI_PASS absent de la sortie complète (scan de la capture)" \
  || bad "S8 : LOKI_PASS présent dans la SORTIE de l'installateur"
! grep -qF "$SB_PASS" "$TMP/curlargs" \
  && ok "S8 : LOKI_PASS absent des args de processus (curl journalisé)" \
  || bad "S8 : LOKI_PASS présente dans les ARGUMENTS d'un processus"
leak="$(grep -rlF "$SB_PASS" /tmp /var/tmp 2>/dev/null | grep -v "^$TMP/" || true)"
[[ -z "$leak" ]] && ok "S8 : LOKI_PASS absente des fichiers transitoires (kfile auto-supprimé)" \
  || bad "S8 : LOKI_PASS résiduelle dans : $leak"

# ============================ rapport =======================================
echo "==============================="
echo "test_alloy_install_flow: $PASS passed, $FAIL failed"
if [[ "$FAIL" == "0" ]]; then
  echo "test_alloy_install_flow: TOUS PASSÉS (8 scénarios)"
else
  echo "test_alloy_install_flow: ÉCHEC(s)"
fi
exit "$FAIL"
