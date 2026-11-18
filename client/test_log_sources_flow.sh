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
echo "$hcl" | grep -q 'discovery.docker "watchtower"' && ok "gen docker (service discovery)" || bad "gen docker (service discovery)"
echo "$hcl" | grep -q 'loki.write "hub"' && ok "gen loki.write" || bad "gen loki.write"
echo "$hcl" | grep -q 'host = "testhost"' && ok "gen external host" || bad "gen external host"

echo
echo "RESULT: $PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]] || exit 1
