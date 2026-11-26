#!/usr/bin/env bash
# Garde régression HCL — la config GÉNÉRÉE par gen_alloy.py doit être parsable
# par le VRAI binaire Alloy.
#
# Piège HCL2 : une liste d'expressions exige une virgule APRÈS chaque
# élément, DERNIER INCLUS (contrairement au Python/JSON). Le générateur
# l'oubliait : config refusée à la charge sur la cible 1 (2026-11-14,
# « missing ',' in expression list »). test_alloy_flow.sh écrit sa config à
# la main (avec la virgule) et exige root+docker (hub) : ce test léger
# couvre le chemin « généré → parsé » partout, CI comprise.
#
# GARDE SÉMANTIQUE (accident réel 2026-11-18, target-01) :
# « alloy fmt » et « alloy validate » ne detectent PAS le no-op sémantique
# des cibles docker par simple nom. loki.source.docker identifie une cible
# par le label __meta_docker_container_id de son map de labels : une cible
# { name = "x" } est syntaxiquement ET schématiquement légale (un nom est
# un label parmi d'autres) mais sans ce label le composant la saute en
# silence (ErrSkip, tailer jamais démarré — 7 conteneurs approuvés zéro
# flux Loki). Les cibles doivent donc venir d'une discovery.docker
# (qui porte les __meta_docker_container_*) + un keep unique sur les noms
# sélectionnés. Les assertions 1–4 ci-dessous sont LA garde sémantique.
#
# Pas de root, pas de docker : CI + poste dev. Le binaire alloy (~90 Mo) est
# mis en cache (~/.cache/vigicortex/alloy, ou VIGICORTEX_ALLOY_BIN).
set -euo pipefail

CLIENT_DIR="$(cd "$(dirname "$0")" && pwd)"
CACHE_DIR="${VIGICORTEX_ALLOY_CACHE:-$HOME/.cache/vigicortex}"
ALLOY_BIN="${VIGICORTEX_ALLOY_BIN:-$CACHE_DIR/alloy}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if [[ ! -x "$ALLOY_BIN" ]]; then
  mkdir -p "$CACHE_DIR"
  echo "[alloy-hcl] téléchargement du binaire alloy (premier run)…"
  # 4 tentatives : le 403 sur l'asset de release (objects.githubusercontent)
  # est fréquent et TRANSITOIRE sur les runners GitHub (rate-limit) — sans
  # retry, set -e tue le job au premier échec (CI rouge sans code en cause).
  url=""
  for tent in 1 2 3 4; do
    url=""
    if url="$(curl -fsS --max-time 60 https://api.github.com/repos/grafana/alloy/releases/latest \
        | sed -n 's/.*"browser_download_url": *"\([^"]*alloy-linux-amd64\.zip\)".*/\1/p' | head -n1)" \
       && [[ -n "$url" ]] \
       && curl -fsSL --max-time 600 "$url" -o "$WORK/alloy.zip"; then
      break
    fi
    if (( tent < 4 )); then
      echo "[alloy-hcl] tentative $tent échouée (403 rate-limit GitHub, transitoire) — nouvelle tentative dans $((tent*20)) s…"
      sleep $((tent*20))
    fi
  done
  [[ -n "$url" && -s "$WORK/alloy.zip" ]] || { echo "FAIL: téléchargement binaire alloy (4 tentatives — asset alloy-linux-amd64)"; exit 1; }
  python3 -m zipfile -e "$WORK/alloy.zip" "$WORK/"
  bin="$(find "$WORK" -name 'alloy-linux-amd64' -type f | head -n1)"
  [[ -n "$bin" ]] || bin="$(find "$WORK" -name 'alloy*' -type f | head -n1)"
  [[ -n "$bin" ]] || { echo "FAIL: binaire alloy absent de l'archive"; exit 1; }
  install -m 755 "$bin" "$ALLOY_BIN"
fi
echo "[alloy-hcl] $($ALLOY_BIN --version 2>&1 | head -n1)"

# 6 sources couvrant tous les blocs générés : journal, 2 fichiers simples,
# 1 fichier avec label app, 2 conteneurs docker (noms réalistes : tiret +
# point — l'échappement double regex-RE2 / chaîne-HCL2 DOIT être exercé,
# un nom « first » sans caractère spécial laisse le piège HCL2 dormant).
conf="$WORK/sources.conf"
{
  echo "journal"
  echo "/var/log/dpkg.log"
  echo "/var/log/alternatives.log"
  echo "myapp:/opt/myapp/logs/*.log"
  echo "docker:first-one"
  echo "docker:second.two"
} > "$conf"

python3 "$CLIENT_DIR/alloy/gen_alloy.py" generate "$conf" \
  --host parse-check --loki-url "http://127.0.0.1:8792" \
  --loki-user u --loki-pass p > "$WORK/gen.hcl" 2> "$WORK/gen.err" \
  || { echo "FAIL: gen_alloy.py generate a échoué"; cat "$WORK/gen.err"; exit 1; }

"$ALLOY_BIN" fmt "$WORK/gen.hcl" > "$WORK/gen.fmt" 2> "$WORK/gen.fmt.err" \
  || {
    echo "FAIL: la config Alloy générée n'est pas parsable par le vrai Alloy"
    echo "      (piège HCL2 : virgule après chaque élément de liste, dernier inclus)"
    cat "$WORK/gen.fmt.err"
    exit 1
  }

# 2e passe : validation du SCHÉMA des composants. « alloy fmt » ne checke
# que la syntaxe HCL2 ; c'est « alloy validate » (ou la charge réelle) qui
# rejette les attributs/blocs inconnus — ex. 2026-11-15 : `labels` dans
# loki.source.file, refusé (« unrecognized attribute name »), alors que
# la config était syntaxiquement correcte.
"$ALLOY_BIN" validate "$WORK/gen.hcl" > "$WORK/validate.out" 2> "$WORK/validate.err" \
  || {
    echo "FAIL: la config générée ne passe pas « alloy validate » (schéma composants)"
    echo "      (rappel : loki.source.file n'a pas d'attribut labels ; un label passe"
    echo "       par loki.process + stage.static_labels ; les stages sont des blocs"
    echo "       étiquetés stage.<type>, pas une liste stage = [...])"
    cat "$WORK/validate.out" "$WORK/validate.err"
    exit 1
  }

# 3e passe : assertions sémantiques — le no-op « cibles par simple name »
# (accident 2026-11-18) est invisible par fmt/validate, c'est ici qu'il est
# banni. L'ordre de la conf est first puis second : la regex doit refléter
# cet ordre.
gen="$WORK/gen.hcl"

# 1. bloc de service discovery docker
grep -q 'discovery.docker "vigicortex"' "$gen" \
  || { echo "FAIL: garde 1 — bloc discovery.docker \"vigicortex\" absent du HCL généré"; exit 1; }

# 2. le bloc docker puise ses cibles dans la discovery (seules les cibles
#    de la discovery portent __meta_docker_container_id)
grep -q 'targets = discovery.docker.vigicortex.targets' "$gen" \
  || { echo "FAIL: garde 2 — loki.source.docker ne tire pas ses targets de discovery.docker.vigicortex"; exit 1; }

# 3. la règle unique de keep porte action + regex des deux noms (ordre conf).
#    - n'échappe pas en regex (pas de caractère spécial RE2) ; . le fait ->
#    backslash DOUBLÉ dans la chaîne HCL2 (\\.) : -F pour comparer les
#    octets exacts, sans interprétation regex du motif lui-même.
grep -q 'action = "keep"' "$gen" \
  || { echo "FAIL: garde 3a — aucune relabel_rules avec action = \"keep\""; exit 1; }
grep -qF 'regex = "^/?(first-one|second\\.two)$"' "$gen" \
  || { echo "FAIL: garde 3b — regex du keep sans les deux noms de la conf (first-one, second.two, dans l'ordre ; point échappé \\\\., slash optionnel /?)" ; exit 1; }

# 4. ABSENCE : cibles par simple name = « … » dans le bloc docker — la forme
#    qui produisait le no-op silencieux (bannie formellement)
docker_block="$(awk '/^loki\.source\.docker "containers" \{/,/^\}/' "$gen")"
if grep -q 'name = "' <<<"$docker_block"; then
  echo "FAIL: garde 4 — cible docker par simple { name = \"…\" } détectée : no-op silencieux (utiliser discovery + keep)"
  exit 1
fi

# 5. FORME CAPSULE (accident 2026-11-18, 2e forme) : relabel_rules est une
#    RÉFÉRENCE loki.relabel.<comp>.rules, jamais une valeur littérale — la
#    forme littérale (liste d'objets) passe fmt ET validate mais échoue à la
#    charge (« should be capsule, got array ») et tue TOUS les flux de la
#    cible. Garde 6 (load) est la seule à pouvoir le detecter de bout en bout.
grep -q 'loki.relabel "vigicortex"' "$gen" \
  || { echo "FAIL: garde 5a — composant loki.relabel \"vigicortex\" absent (fournisseur du keep)"; exit 1; }
grep -q 'relabel_rules = loki.relabel.vigicortex.rules' "$gen" \
  || { echo "FAIL: garde 5b — relabel_rules n'est pas une référence capsule (lorsque littérale : no-op de charge, « should be capsule, got array »)"; exit 1; }

# 5c/5d. METALABEL (accident 2026-11-18, 4e forme) : la pipeline v2 de l'Alloy
#    jette les labels __meta_* ET log_stream au push — sans replace vers un
#    label PROPRE, tous les conteneurs d'une cible se mélangent dans un seul
#    stream {host, service_name="unknown_service"}. La règle doit copier le
#    nom (slash ôté) dans « container ».
grep -q 'target_label = "container"' "$gen" \
  || { echo "FAIL: garde 5c — pas de règle replace vers le label container (pipeline v2 : les __meta_* sont jetés au push)"; exit 1; }
grep -qF 'regex = "^/?(.*)$"' "$gen" \
  || { echo "FAIL: garde 5d — replace sans regex ^/?(.*)\$ (le slash préfixe doit être ôté)"; exit 1; }
grep -qF 'replacement = "$1"' "$gen" \
  || { echo "FAIL: garde 5e — replace sans replacement \$1"; exit 1; }

# 6. CHARGE RÉELLE : « alloy run » sous timeout court. rc=124 (timeout) =
#    la config est CHARGÉE (alloy tourne toujours = succès) ; tout autre rc =
#    échec de charge. fmt/validate ne suffisent PAS (piège capsule, ci-dessus).
#    Sans daemon docker sur la machine : la discovery échoue à RUNTIME, pas à
#    la charge — le test reste valide.
run_port=$(( 30000 + RANDOM % 20000 ))
rm -rf "$WORK/alloy-run"
run_rc=0
timeout 15 "$ALLOY_BIN" run \
  --storage.path="$WORK/alloy-run" \
  --server.http.listen-addr="127.0.0.1:${run_port}" \
  --cluster.advertise-address="127.0.0.1:${run_port}" \
  "$gen" > "$WORK/run.out" 2>&1 || run_rc=$?
if [[ "$run_rc" != "124" ]]; then
  echo "FAIL: garde 6 — le HCL généré ne se CHARGE pas (alloy run, rc=$run_rc)"
  echo "      (fmt/validate passent sur certaines formes non chargeables — cf. piège capsule)"
  tail -n 20 "$WORK/run.out"
  exit 1
fi

# ROOTLESS DOCKER (spec 2026-11-26) : --docker-host remplace le socket rootful
# dans les DEUX blocs (discovery.docker + loki.source.docker) ; le défaut
# (sans flag) reste /var/run/docker.sock (byte-identique). Le socket est une
# valeur de chaîne (échappement _hcl_str, comparaison -F = octets exacts) ;
# le hostname (labels / external_labels) est DISTINCT du socket.
rsock="unix:///run/user/21533/docker.sock"
python3 "$CLIENT_DIR/alloy/gen_alloy.py" generate "$conf" \
  --host parse-check --loki-url "http://127.0.0.1:8792" \
  --loki-user u --loki-pass p --docker-host "$rsock" > "$WORK/rootless.hcl" 2> "$WORK/rootless.err" \
  || { echo "FAIL: gen_alloy.py --docker-host a échoué"; cat "$WORK/rootless.err"; exit 1; }
[[ "$(grep -cF "host = \"$rsock\"" "$WORK/rootless.hcl")" == "2" ]] \
  || { echo "FAIL: --docker-host — le socket rootless n'est pas dans les DEUX blocs docker (discovery + source)"; exit 1; }
grep -qF 'host = "unix:///var/run/docker.sock"' "$WORK/rootless.hcl" \
  && { echo "FAIL: --docker-host — le socket rootful par défaut persiste malgré --docker-host"; exit 1; }
grep -qF "labels = { host = \"parse-check\" }" "$WORK/rootless.hcl" \
  && grep -qF 'external_labels = { host = "parse-check" }' "$WORK/rootless.hcl" \
  || { echo "FAIL: --docker-host — le hostname (labels/external) a été remplacé par le socket"; exit 1; }
# défaut (sans flag) : /var/run/docker.sock dans les 2 blocs (inchangé)
[[ "$(grep -cF 'host = "unix:///var/run/docker.sock"' "$WORK/gen.hcl")" == "2" ]] \
  || { echo "FAIL: défaut — le socket rootful n'est pas dans les 2 blocs docker (sans --docker-host)"; exit 1; }

# MOYEN-4 (audit 2026-11-23) : fixtures hostiles — guillemet + backslash dans
# path/host/loki-user/loki-pass : le HCL généré doit rester parsable ET
# validé par le VRAI Alloy (sans échappement, \" ou \x cassent le parse de
# chaîne HCL2 — injection / config non chargeable).
conf2="$WORK/sources-hostile.conf"
{
  echo 'myapp:/var/log/we"ird\log.log'
  echo '/plain/with\back.log'
} > "$conf2"

python3 "$CLIENT_DIR/alloy/gen_alloy.py" generate "$conf2" \
  --host 'h"os\x' --loki-url "http://127.0.0.1:8792" \
  --loki-user 'u"s' --loki-pass 'p"ass\x' > "$WORK/hostile.hcl" 2> "$WORK/hostile.err" \
  || { echo "FAIL: gen_alloy.py generate a échoué sur les fixtures hostiles"; cat "$WORK/hostile.err"; exit 1; }

"$ALLOY_BIN" fmt "$WORK/hostile.hcl" > "$WORK/hostile.fmt" 2> "$WORK/hostile.fmt.err" \
  || {
    echo "FAIL: HCL généré (fixtures hostiles guillemet/backslash) non parsable par Alloy"
    echo "      (échappement chaîne HCL2 manquant : backslash d'abord, puis guillemet)"
    cat "$WORK/hostile.fmt.err"
    exit 1
  }
"$ALLOY_BIN" validate "$WORK/hostile.hcl" > "$WORK/hostile.val.out" 2> "$WORK/hostile.val.err" \
  || {
    echo "FAIL: HCL généré (fixtures hostiles) ne passe pas « alloy validate »"
    cat "$WORK/hostile.val.out" "$WORK/hostile.val.err"
    exit 1
  }

# D24 (audit 24/11) : le canal https génère un bloc TLS dans le loki.write —
# le schéma loki.write d'Alloy v1.22 exige `tls_config { ca_file = … }` ;
# `tls { ca_crt/ca_path }` est REJETÉ à la validation (« unrecognized block
# name ») : c'est ce bloc qui décide si les cibles poussent en TLS du tout.
CA_FIXTURE="$WORK/vc-ca.crt"
echo "dummy-ca" > "$CA_FIXTURE"
python3 "$CLIENT_DIR/alloy/gen_alloy.py" generate "$conf" \
  --host parse-check --loki-url "https://127.0.0.1:8792/loki" \
  --loki-user u --loki-pass p --loki-ca "$CA_FIXTURE" > "$WORK/tls.hcl" 2> "$WORK/tls.err" \
  || { echo "FAIL: gen_alloy.py --loki-ca a échoué"; cat "$WORK/tls.err"; exit 1; }
"$ALLOY_BIN" validate "$WORK/tls.hcl" > "$WORK/tls.val.out" 2> "$WORK/tls.val.err" \
  || {
    echo "FAIL: HCL généré avec --loki-ca ne passe pas « alloy validate » (schéma TLS)"
    echo "      (rappel : le bloc s'appelle tls_config, l'attribut ca_file — pas tls/ca_crt)"
    cat "$WORK/tls.val.out" "$WORK/tls.val.err"
    exit 1
  }
grep -q 'tls_config' "$WORK/tls.hcl" \
  || { echo "FAIL: pas de bloc tls_config dans le HCL https"; exit 1; }
grep -qF "ca_file = \"${CA_FIXTURE}\"" "$WORK/tls.hcl" \
  || { echo "FAIL: ca_file ne pointe pas sur la CA fournie (--loki-ca)"; exit 1; }
grep -qE '^\s*tls\s*\{' "$WORK/tls.hcl" \
  && { echo "FAIL: bloc « tls » (hors schéma Alloy v1.22) présent — ca_crt/ca_path rejetés"; exit 1; }
# canal http (pas de --loki-ca) : PAS de bloc TLS (backward compatible)
grep -q 'tls_config\|ca_file' "$WORK/gen.hcl" \
  && { echo "FAIL: bloc TLS généré sur un canal http (sans --loki-ca) — inattendu"; exit 1; }

echo "PASS: HCL généré (journal + 2 fichiers + app + 2 docker) parsé, VALIDÉ (schéma) + gardes sémantiques docker (discovery + keep capsule, pas de cibles par nom) + CHARGÉ par le vrai Alloy + TLS --loki-ca (tls_config/ca_file validé, absent sur http) + fixtures hostiles (guillemet/backslash path/host/loki_*) échappées et validées"
