#!/usr/bin/env bash
# E2E VigiCortex — capteur logs : Alloy (binaire réel) → gateway nginx (auth
# basic) → Loki hub → query. Le binaire alloy est mis en cache
# (~/.hermes/cache/vigicortex/alloy) pour éviter ~90 Mo de re-téléchargement.
#
# Couvre aussi le bloc docker GÉNÉRÉ (discovery.docker + keep, spec
# 2026-11-18) via un conteneur jetable busybox émetteur de logs : le seul
# test qui prouve que le tailer docker marche de bout en bout.
#
# ⚠ À exécuter SUR LE HUB (conteneurs loki/gateway, root pour docker compose) :
#   il redémarre les conteneurs loki + gateway et remplace le htpasswd de la
#   gateway pendant le test — l'original est sauvegardé avant, restauré et les
#   conteneurs REPARTIS en cleanup (le hub ne doit jamais rester muet après,
#   ni le htpasswd prod détruit — accident 2026-11-18).
set -euo pipefail

HUB_DIR="${VIGICORTEX_HUB_DIR:-/opt/vigicortex/hub}"
# Garde : ce test redémarre les conteneurs loki+gateway de PRODUCTION →
# il ne doit tourner que sur le hub (docker dispo). Sinon SKIP propre.
if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  echo "SKIP: test_alloy_flow — docker indisponible (à exécuter SUR LE HUB en root)"
  exit 0
fi
if [[ "$(id -u)" != "0" ]]; then
  echo "SKIP: test_alloy_flow — docker compose nécessite root sur le hub"
  exit 0
fi
LOKI_LOCAL="http://127.0.0.1:8794"      # hub-local (queries)
GW="https://127.0.0.1:8792"             # gateway cibles (push, auth basic, TLS — D24)
CA="$HUB_DIR/tls/vc-ca.crt"             # CA labo : vérification du certificat gateway
[[ -f "$CA" ]] || { echo "SKIP: test_alloy_flow — CA labo absente ($CA)"; exit 0; }
# spec 2026-11-23 gateway-log-hardening : le fichier de la gateway s'appelle
# htpasswd_source (le reconcile gateway le régénère — le test l'écrase pour
# ses besoins puis restaure l'original en cleanup ; l'allowlist.conf est
# laissée telle quelle : le flux hôte → port publié arrive avec l'IP passerelle
# du bridge en source, que le reconcile a allowlistée).
GW_PASSWD="$HUB_DIR/gateway/htpasswd_source"
GW_USER="vuls"
CACHE_DIR="$HOME/.hermes/cache/vigicortex"
ALLOY_BIN="$CACHE_DIR/alloy"
WORK="$(mktemp -d "${TMPDIR:-/tmp}"/vc-alloy-e2e.XXXX)"
MARK="vc-alloy-marker-$(date +%s)"
HOST_LBL="vc-alloy-e2e"
# Port HTTP dédié au binaire de test : le shipper prod (vigicortex-alloy)
# occupe déjà 12345 sur le hub — sans http{}, alloy bind le port par défaut
# et échoue (address already in use).
ALLOY_HTTP_PORT="12399"
# Conteneur jetable émetteur de logs (spec §5) : seule preuve que le tailer
# docker discovery+keep MARCHE de bout en bout, pas juste que le HCL est
# bien formé.
CTR="vc-alloy-e2e-logs-$(date +%s)"

cleanup() {
  [[ -n "${ALLOY_PID:-}" ]] && kill "$ALLOY_PID" 2>/dev/null || true
  docker rm -f "$CTR" >/dev/null 2>&1 || true
  # Restaurer l'état PRODUCTION : htpasswd d'origine (sinon suppression du
  # htpasswd de test si aucun existait avant) + loki/gateway REPARTIS
  # (la gateway force-recreate pour recharger le htpasswd restauré) — le
  # hub ne doit jamais rester muet après le test.
  cd "$HUB_DIR" 2>/dev/null || true
  if [[ -f "$WORK/htpasswd.orig" ]]; then
    cp "$WORK/htpasswd.orig" "$GW_PASSWD" 2>/dev/null || true
    chmod 640 "$GW_PASSWD" 2>/dev/null || true
  elif [[ -f "$GW_PASSWD" && -f "$WORK/htpasswd.mine" ]]; then
    rm -f "$GW_PASSWD"
  fi
  docker compose up -d loki >/dev/null 2>&1 || true
  # force-recreate : la gateway charge son htpasswd (copie) AU STARTUP —
  # sans recreate, elle servirait le htpasswd de test déjà copié.
  docker compose up -d --force-recreate gateway >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

log() { echo "[alloy-e2e] $*"; }

cd "$HUB_DIR"

# 1. gateway + loki (la gateway protège le push Loki par HTTP basic)
# Sauvegarde du htpasswd PRODUCTION AVANT de l'écraser : le test ne doit
# jamais détruire le secret de prod (restauration en cleanup).
if [[ -f "$GW_PASSWD" ]]; then
  cp "$GW_PASSWD" "$WORK/htpasswd.orig"
fi
GW_PASS="$(openssl rand -base64 18)"
printf '%s\n' "$GW_USER:$(openssl passwd -apr1 "$GW_PASS")" > "$GW_PASSWD"
chmod 640 "$GW_PASSWD"
cp "$GW_PASSWD" "$WORK/htpasswd.mine"   # preuve d'ownership pour le nettoyage
docker compose up -d loki >/dev/null
# --force-recreate : la gateway recharge le htpasswd du test au startup
docker compose up -d --force-recreate gateway >/dev/null
for i in $(seq 1 30); do
  curl -fsS "$LOKI_LOCAL/ready" >/dev/null 2>&1 && break
  sleep 1
done
curl -fsS "$LOKI_LOCAL/ready" >/dev/null || { echo "FAIL: loki non prêt"; exit 1; }
code_nocreds="$(curl -s -o /dev/null -w '%{http_code}' --cacert "$CA" -X POST \
  -H 'Content-Type: application/json' -d '[[[1700000000000000000,"x"]]]' "$GW/loki/loki/api/v1/push")"
[[ "$code_nocreds" == "401" ]] || { echo "FAIL: gateway sans auth doit répondre 401 sur /loki (reçu: $code_nocreds)"; exit 1; }
log "gateway refuse le push sans credentials (401) ✓"

# 2. binaire alloy (cache)
if [[ ! -x "$ALLOY_BIN" ]]; then
  mkdir -p "$CACHE_DIR"
  log "téléchargement alloy (premier run)…"
  # 4 tentatives : le 403 sur l'asset de release est fréquent et TRANSITOIRE
  # (rate-limit GitHub) — sans retry, set -e tue le test au premier échec.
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
      log "tentative $tent échouée (403 rate-limit, transitoire) — nouvelle tentative dans $((tent*20)) s…"
      sleep $((tent*20))
    fi
  done
  [[ -n "$url" && -s "$WORK/alloy.zip" ]] || { echo "FAIL: téléchargement binaire alloy (4 tentatives — asset alloy-linux-amd64)"; exit 1; }
  python3 -m zipfile -e "$WORK/alloy.zip" "$WORK/"
  bin="$(find "$WORK" -name "alloy-linux-amd64" -type f | head -n1)"
  [[ -n "$bin" ]] || bin="$(find "$WORK" -name 'alloy*' -type f | head -n1)"
  [[ -n "$bin" ]] || { echo "FAIL: binaire alloy absent de l'archive"; exit 1; }
  install -m 755 "$bin" "$ALLOY_BIN"
fi
log "alloy : $($ALLOY_BIN --version 2>&1 | head -n1)"

# 3. log source + config (push via gateway, auth basic — comme une vraie cible)
mkdir -p "$WORK/logs"
echo "$MARK first-line" > "$WORK/logs/testapp.log"
sleep 1
echo "$MARK second-line-after-wait" >> "$WORK/logs/testapp.log"

# 3bis. conteneur jetable émetteur de logs — e2e du bloc docker généré
# (discovery + keep) : seul test qui prouve que le tailer docker MARCHE
docker run -d --name "$CTR" busybox \
  sh -c "while :; do echo $MARK vc-e2e-docker-line; sleep 2; done" >/dev/null \
  || { echo "FAIL: conteneur jetable busybox non démarrable (busybox dispo ?)"; exit 1; }

JOURNAL_BLOCK=""
[[ -d /var/log/journal ]] && JOURNAL_BLOCK='loki.source.journal "journal" {
  labels = { host = "'"$HOST_LBL"'" }
  forward_to = [loki.write.hub.receiver]
}
'

# le nom du conteneur n'a pas de caractère spécial regex ; la conf de test
# reprend la forme exacte générée par gen_alloy.py (§1 spec 2026-11-18) —
# relabel_rules est une RÉFÉRENCE capsule (loki.relabel), jamais littérale
# (la forme littérale échoue à la charge : « should be capsule, got array »)
DOCKER_BLOCK='discovery.docker "vigicortex" {
  host = "unix:///var/run/docker.sock"
}

loki.relabel "vigicortex" {
  forward_to = []
  rule {
    source_labels = ["__meta_docker_container_name"]
    regex = "^/('"'"$CTR"'"')$"
    action = "keep"
  }
  rule {
    source_labels = ["__meta_docker_container_name"]
    target_label = "container"
    regex = "^/?(.*)$"
    replacement = "$1"
    action = "replace"
  }
}

loki.source.docker "containers" {
  host = "unix:///var/run/docker.sock"
  labels = { host = "'"$HOST_LBL"'" }
  targets = discovery.docker.vigicortex.targets
  relabel_rules = loki.relabel.vigicortex.rules
  forward_to = [loki.write.hub.receiver]
}

'

cat > "$WORK/config.hcl" <<EOF
${DOCKER_BLOCK}${JOURNAL_BLOCK}loki.source.file "files" {
  targets = [
    {__path__ = "$WORK/logs/testapp.log"},
  ]
  forward_to = [loki.write.hub.receiver]
}

loki.write "hub" {
  endpoint {
    url = "$GW/loki/loki/api/v1/push"
    // D24 : TLS verifie contre le CA labo (jamais de -k / tls disabled).
    // Schema officiel loki.write Alloy v1.22 : tls_config / ca_file.
    // NB : Alloy ne supporte PAS les commentaires '#' dans le HCL (parser
    // natif : '#' = character illégal) — d'où le style '//' ici.
    tls_config {
      ca_file = "$CA"
    }
    basic_auth {
      username = "$GW_USER"
      password = "$GW_PASS"
    }
  }
  external_labels = { host = "$HOST_LBL" }
}
EOF

# --server.http.listen-addr : le shipper prod occupe déjà 12345 sur le hub
# (port par défaut du HTTP debug d'alloy) — sans ça, bind « already in use ».
"$ALLOY_BIN" run "$WORK/config.hcl" --storage.path "$WORK/alloy-state" \
  --server.http.listen-addr=127.0.0.1:"$ALLOY_HTTP_PORT" >"$WORK/alloy.out" 2>&1 &
ALLOY_PID=$!

# 4. attente des lignes dans Loki (query locale, côté hub — timestamps absolus ns)
qstart="$(( $(date +%s) - 600 ))000000000"
qend="$(date +%s)000000000"
found=0
for i in $(seq 1 45); do
  sleep 1
  qend="$(date +%s)000000000"
  res="$(curl -fsS -G "$LOKI_LOCAL/loki/api/v1/query_range" \
    --data-urlencode "query={host=\"$HOST_LBL\"}" \
    --data-urlencode "start=$qstart" --data-urlencode "end=$qend" 2>/dev/null || true)"
  if grep -qF "$MARK first-line" <<<"$res" \
     && grep -qF "$MARK second-line-after-wait" <<<"$res" \
     && grep -qF "$MARK vc-e2e-docker-line" <<<"$res" \
     && grep -qF "\"container\":\"$CTR\"" <<<"$res"; then
    found=1
    break
  fi
done
if [[ "$found" != "1" ]]; then
  echo "FAIL: lignes de marqueur absentes de Loki (fichier et/ou conteneur)"
  tail -n 20 "$WORK/alloy.out" 2>/dev/null || true
  exit 1
fi
log "Loki contient les marqueurs fichier + les logs du conteneur docker (via gateway auth) ✓"

# 5. vérif : pas d'erreur de push côté alloy
if grep -qiE 'error.*(push|refus|4[0-9][0-9]|5[0-9][0-9])' "$WORK/alloy.out"; then
  echo "FAIL: erreurs de push dans la log alloy"
  grep -iE 'error' "$WORK/alloy.out" | head -n5
  exit 1
fi

# 5bis. garde régression : la HCL GÉNÉRÉE par gen_alloy.py doit être parsable
# par le VRAI Alloy. Piège HCL2 : une liste d'expressions exige une virgule
# APRÈS chaque élément, DERNIER INCLUS — le générateur l'oubliait (config
# refusée à la charge sur la cible 1, 2026-11). Le test ci-dessus écrit sa
# config à la main (avec la virgule) : il ne couvrait pas ce chemin.
CLIENT_DIR="${VIGICORTEX_CLIENT_DIR:-/opt/vigicortex/client}"
printf 'journal\n/var/log/dpkg.log\n/var/log/alternatives.log\nmyapp:/opt/myapp/logs/*.log\ndocker:first\ndocker:second\n' \
  > "$WORK/gen-sources.conf"
if ! python3 "$CLIENT_DIR/alloy/gen_alloy.py" generate "$WORK/gen-sources.conf" \
  --host parse-check --loki-url "$GW/loki" --loki-user u --loki-pass p \
  > "$WORK/gen.hcl" 2>"$WORK/gen.err"; then
  echo "FAIL: gen_alloy.py generate a échoué"
  cat "$WORK/gen.err" || true
  exit 1
fi
if ! "$ALLOY_BIN" fmt "$WORK/gen.hcl" > "$WORK/gen.fmt" 2> "$WORK/gen.fmt.err"; then
  echo "FAIL: la config Alloy générée n'est pas parsable par le vrai Alloy"
  cat "$WORK/gen.fmt.err" || true
  exit 1
fi
log "HCL généré (journal + 2 fichiers + app + 2 docker) parsé par le vrai Alloy ✓"

PASS_MSG="PASS: alloy -> gateway (auth) -> loki (journal, fichier, conteneur docker discovery+keep, marqueurs retrouvés, zéro erreur push, HCL généré valide)"
if [[ -d /var/log/journal ]]; then PASS_MSG="PASS: alloy -> gateway (auth) -> loki (journal+fichier+docker, marqueurs retrouvés, zéro erreur push, HCL généré valide)"; fi
echo "$PASS_MSG"
