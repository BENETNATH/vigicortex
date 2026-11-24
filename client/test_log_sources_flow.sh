#!/usr/bin/env bash
# test_log_sources_flow.sh — unit test du cœur log-sources :
#   gen_alloy.py parse <conf>    -> JSON des sources
#   gen_alloy.py generate <conf> -> HCL (journal + fichiers par app + docker + write)
# Rouge tant que gen_alloy.py n'est pas implémenté.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GEN="$HERE/alloy/gen_alloy.py"
PY="$(command -v python3)"

WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
PASS=0; FAIL=0
ok(){ echo "  PASS: $1"; PASS=$((PASS+1)); }
bad(){ echo "  FAIL: $1"; FAIL=$((FAIL+1)); }

[[ -f "$GEN" ]] || { echo "FAIL: gen_alloy.py absent"; exit 1; }

cat > "$WORK/conf" <<'EOF'
# commentaire
journal
/var/log/audit/audit.log
myapp:/var/log/myapp/*.log
docker:mycontainer
EOF

parsed="$("$PY" "$GEN" parse "$WORK/conf")"
echo "$parsed" | grep -q '"kind":"journal"' && ok "parse journal" || bad "parse journal"
echo "$parsed" | grep -q '"path":"/var/log/audit/audit.log"' && ok "parse file sans app" || bad "parse file sans app"
echo "$parsed" | grep -q '"app":"myapp"' && ok "parse app:chemin" || bad "parse app:chemin"
echo "$parsed" | grep -q '"name":"mycontainer"' && ok "parse docker" || bad "parse docker"
# une ligne vide et un commentaire ne doivent pas produire de source
nsrc="$("$PY" -c 'import json,sys;print(len(json.load(sys.stdin)))' <<<"$parsed")"
[[ "$nsrc" == "4" ]] && ok "parse: 4 sources (vides/# ignorés)" || bad "parse: 4 sources attendu, vu $nsrc"

hcl="$("$PY" "$GEN" generate "$WORK/conf" --host testhost --loki-url http://loki:3100)"
echo "$hcl" | grep -q 'loki.source.journal "journal"' && ok "gen journal" || bad "gen journal"
echo "$hcl" | grep -q '__path__ = "/var/log/audit/audit.log"' && ok "gen files (sans app)" || bad "gen files"
# la source app est un bloc myapp_src câblé sur loki.process "myapp"
# (stage.static_labels) — le nom du bloc n'est PAS l'app (fix 2026-11-15 :
# loki.source.file n'a pas d'attribut labels)
if echo "$hcl" | grep -q 'loki.source.file "myapp_src"' \
   && echo "$hcl" | grep -q 'forward_to = \[loki.process.myapp.receiver\]'; then
  ok "gen bloc par app (myapp → loki.process)"
else
  bad "gen bloc par app"
fi
echo "$hcl" | grep -q 'app = "myapp"' && ok "gen label app" || bad "gen label app"
echo "$hcl" | grep -q 'loki.source.docker "containers"' && ok "gen docker" || bad "gen docker"
# fix 2026-11-18 : les cibles docker viennent d'une discovery.docker
# (labels __meta_docker_container_*) + un keep sur les noms — une cible par
# simple { name = "…" } est un no-op silencieux (accident serv-pi-diggy-p-01)
echo "$hcl" | grep -q 'discovery.docker "vigicortex"' && ok "gen docker (service discovery)" || bad "gen docker (service discovery)"
echo "$hcl" | grep -q 'loki.write "hub"' && ok "gen loki.write" || bad "gen loki.write"
echo "$hcl" | grep -q 'host = "testhost"' && ok "gen external host" || bad "gen external host"

# MOYEN-4 (audit 2026-11-23) : injection HCL2. L'app devient IDENTIFIANT HCL2
# (bloc loki.process référencé loki.process.<app>.receiver) : un tiret, une
# guillemet ou un espace la rendent non référençable → échec explicite
# rc=1, jamais de HCL généré (même contrat que l'allowlist docker existante).
printf 'my-app:/var/log/x.log\n' > "$WORK/conf_hyphen"
hyphen_err=""
if "$PY" "$GEN" generate "$WORK/conf_hyphen" --host h --loki-url http://l:3100 \
    > "$WORK/gen_hyphen.hcl" 2> "$WORK/gen_hyphen.err"; then
  bad "app avec tiret : generate rc=0 (attendu rc=1)"
else
  hyphen_err="$(cat "$WORK/gen_hyphen.err")"
  if [[ -s "$WORK/gen_hyphen.hcl" ]]; then
    bad "app avec tiret : HCL généré quand même"
  elif grep -qi "invalide" <<<"$hyphen_err"; then
    ok "app avec tiret : rc=1 + message explicite (pas de HCL)"
  else
    bad "app avec tiret : rc=1 mais sans message explicite ($hyphen_err)"
  fi
fi
# guillemet dans path → échappé \" dans la chaîne HCL2
printf 'myapp:/var/log/we"ird.log\n' > "$WORK/conf_quote"
hclq="$("$PY" "$GEN" generate "$WORK/conf_quote" --host h --loki-url http://l:3100 \
  || { echo "gen échoué (path avec guillemet)"; false; })"
echo "$hclq" | grep -qF '__path__ = "/var/log/we\"ird.log"' \
  && ok "path avec guillemet : échappé \\\" dans le HCL" \
  || bad "path avec guillemet : non échappé (injection HCL2)"
# backslash dans host → échappé double \\ dans la chaîne HCL2 (les DEUX
# usages : labels des sources + external_labels)
hcls="$("$PY" "$GEN" generate "$WORK/conf" --host 'a\b' --loki-url http://l:3100 \
  || { echo "gen échoué (host avec backslash)"; false; })"
[[ "$(grep -cF 'host = "a\\b"' <<<"$hcls")" -ge 2 ]] \
  && ok "host avec backslash : échappé (labels + external_labels)" \
  || bad "host avec backslash : non échappé (injection HCL2)"

# finding #1 : le génlogs EMBARQUÉ (vc-genlogs) régénère alloy.hcl en mode 600
# — le basic_auth Loki y embarque le pass, donc jamais world-readable (idem
# install_alloy d'enroll.sh). Harnais autocontenu : conf + agent factices,
# aucun réseau.
GC="$HERE/vc-genlogs"
[[ -f "$GC" ]] || { bad "finding#1 : vc-genlogs absent"; }
VC="$WORK/vcconf"; mkdir -p "$VC"
printf 'journal\n' > "$VC/log-sources.conf"
cat > "$VC/agent.conf" <<'EOF'
HUB="http://hub:8790"
LOKI_URL="http://hub:8792/loki"
LOKI_USER="loki-user"
LOKI_PASS="loki-secret-CHANGE"
EOF
if VIGICORTEX_CONF_DIR="$VC" bash "$GC" >/dev/null 2>&1; then
  ok "finding#1 : vc-genlogs s'exécute (régénération alloy.hcl)"
else
  bad "finding#1 : vc-genlogs a échoué"
fi
[[ -f "$VC/alloy.hcl" ]] && ok "finding#1 : alloy.hcl généré" || bad "finding#1 : alloy.hcl absent"
VCMODE="$(stat -c '%a' "$VC/alloy.hcl" 2>/dev/null || echo 000)"
[[ "$VCMODE" == "600" ]] \
  && ok "finding#1 : alloy.hcl en mode 600 (pass Loki non world-readable)" \
  || bad "finding#1 : alloy.hcl en mode $VCMODE (attendu 600)"

# audit (24/11) : régénération en échec NE TRONQUE PAS l'ancienne config.
# Une syntaxe invalide dans log-sources.conf cassait gen_alloy.py APRÈS
# avoir écrasé alloy.hcl (redirection directe) — la shipper mourait en
# silence. Contrat : .new + mv après succès ; échec = config intacte + rc 1.
HCL_OK_SHA="$(sha256sum "$VC/alloy.hcl" | awk '{print $1}')"
printf 'my-app:/var/log/x.log\n' > "$VC/log-sources.conf"   # app non référençable → rc=1
GENLOGS_RC=0
VIGICORTEX_CONF_DIR="$VC" bash "$GC" >/dev/null 2>&1 || GENLOGS_RC=$?
[[ "$GENLOGS_RC" -ne 0 ]] \
  && ok "audit#genlogs : échec de régénération → rc non nul (config explicable)" \
  || bad "audit#genlogs : échec SANS rc non nul (0)"
HCL_AFTER_SHA="$(sha256sum "$VC/alloy.hcl" | awk '{print $1}')"
[[ "$HCL_AFTER_SHA" == "$HCL_OK_SHA" ]] \
  && ok "audit#genlogs : alloy.hcl INCHANGÉ après échec (ancienne config fonctionnelle conservée)" \
  || bad "audit#genlogs : alloy.hcl TRONQUÉ/modifié après échec"
LEFTOVER="$( { ls "$VC"/alloy.hcl.new.* 2>/dev/null || true; } | wc -l)"
[[ "$LEFTOVER" -eq 0 ]] \
  && ok "audit#genlogs : pas de fichier temporaire orphelin (.new.$$ nettoyé)" \
  || bad "audit#genlogs : fichier temporaire orphelin laissé derrière ($LEFTOVER)"

echo
echo "RESULT: $PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]] || exit 1
