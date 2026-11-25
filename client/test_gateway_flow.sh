#!/usr/bin/env bash
# test_gateway_flow.sh — contrôle e2e V1/V2 (spec 2026-11-23
# gateway-log-hardening, « Condition réelle (contrôle e2e, avant commit) »)
# sur un nginx RÉEL (nginx:alpine, réseau hôte, port de test) qui protège un
# canal push avec allowlist.conf + htpasswd, le VRAI Loki du hub en upstream :
#   1. sans credentials, depuis une IP allowlistée (127.0.0.1) → 401
#   2. identité valide (vc-a), IP allowlistée → 204 + marqueur LISIBLE dans
#      Loki (127.0.0.1:8794)
#   3. mauvais mot de passe (vc-a) → 401
#   4. hash $6$ FAUTIF (vc-b) → 401 (V2(c) : un hash non conforme doit
#      refuser — si le sha512_crypt du module était non conforme, le cas 2
#      échouerait aussi : c'est l'oracle nginx, pas seulement unitaire)
#   5. identité VALIDE depuis une IP hors allowlist (le bridge docker) →
#      403 (la phase access précède le basic auth : l'injection est bloquée)
#
# ⚠ À exécuter SUR LE HUB (root, docker opérationnel) : conteneur nginx
# ÉPHÉMÈRE sur 127.0.0.1:$VIGICORTEX_GW_TEST_PORT (défaut 18792) + fichiers
# temporaires ; la gateway de prod (8792) et ses fichiers ne sont JAMAIS
# touchés. Seul contact prod : une ligne de marqueur dans le Loki (pattern
# de test_alloy_flow.sh, rétention 7 j). Sans docker opérationnel → SKIP.
set -euo pipefail

GW_TEST_PORT="${VIGICORTEX_GW_TEST_PORT:-18792}"
# Garde : ce test démarre un conteneur nginx (réseau hôte) et une ligne de
# marqueur part au vrai Loki du hub → il ne doit tourner que sur le hub en
# root. `docker info` vérifie l'ACCÈS au démon (pas seulement le client) :
# sur la machine de dev (socket non autorisé) le test SKIP proprement.
if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  echo "SKIP: test_gateway_flow — docker indisponible (à exécuter SUR LE HUB en root)"
  exit 0
fi
if [[ "$(id -u)" != "0" ]]; then
  echo "SKIP: test_gateway_flow — root requis (conteneur nginx réseau hôte + Loki prod)"
  exit 0
fi

LOKI_LOCAL="http://127.0.0.1:8794"
GW="http://127.0.0.1:$GW_TEST_PORT"
WORK="$(mktemp -d "${TMPDIR:-/tmp}"/vc-gw-flow.XXXX)"
CONF_T="$WORK/conf"
mkdir -p "$CONF_T"
CTR="vc-gw-flow-$(date +%s)"
MARK="vc-gw-flow-marker-$(date +%s)"
# Format JSON accepté par ce Loki 3.4 = protojson natif (labels/entries).
# Les formats « documentés » (stream/values) et « simple » ([{lbl},[[ts,l]]])
# sont refusés en 400 ici (vérifié empiriquement le 24/11 sur la prod).
BODY="$(printf '{"streams":[{"labels":[{"name":"__name__","value":"vc-gw-flow"}],"entries":[{"ts":"%s","line":"%s"}]}]}' \
  "$(( $(date +%s) * 1000000000 ))" "$MARK")"

cleanup() {
  docker rm -f "$CTR" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

log() { echo "[gw-flow] $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
# Diagnostic auto sur échec de démarrage/prépareté : état du conteneur,
# logs nginx, orphelins porteurs du port, proxy env (qui détournerait curl
# de 127.0.0.1) — sans ça, « non prêt » est un aveugle.
diag() {
  {
    echo "--- docker inspect $CTR : $(docker inspect "$CTR" --format 'State={{.State.Status}} ExitCode={{.State.ExitCode}}' 2>&1 || echo inspect KO)"
    echo "--- docker logs --tail 25 $CTR :"
    docker logs --tail 25 "$CTR" 2>&1 || true
    echo "--- conteneurs occupant le port $GW_TEST_PORT :"
    docker ps --filter "publish=$GW_TEST_PORT" --format '{{.Names}} {{.Status}}' 2>/dev/null || true
    echo "--- orphelins vc-gw-flow-* :"
    docker ps -a --filter "name=vc-gw-flow-" --format '{{.Names}} {{.Status}}' 2>/dev/null || true
    echo "--- proxy env (si présente, curl contourne mal 127.0.0.1) :"
    env | grep -i '^.*proxy' || echo "  (aucun)"
  } >&2
}

# --- htpasswd de test : $6$ par le module du hub (stdlib) --------------------
# Le hash de vc-a est produit par gateway_reconcile.py : si l'implémentation
# sha512_crypt était non conforme, le push « identité valide » ci-dessous
# répondrait 401 → test rouge (oracle nginx, spec V2(c)).
MODULE="$(cd "$(dirname "${BASH_SOURCE[0]}")/../hub/enrollment" && pwd)/gateway_reconcile.py"
[[ -f "$MODULE" ]] || fail "module du reconcile absent : $MODULE"
PASS_A="gw-flow-$(openssl rand -hex 8)"
HASH_A="$(python3 "$MODULE" --sha512crypt "$PASS_A" "gwflowsalt0A")"
[[ "$HASH_A" == \$6\$* ]] || fail "le module n'a pas produit un hash \$6\$ : $HASH_A"
# vc-b : corps base64 tronqué/corrompu — doit refuser (jamais d'auth
# accidentelle sur un hash malformé).
HASH_B_CORRUPT='$6$gwflowsalt0B$CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC'
# printf (pas de heredoc non quoté : le $6$ du hash serait interprété
# comme des variables de position — et casserait sous set -u).
{
  printf 'vc-a:%s\n' "$HASH_A"
  printf 'vc-b:%s\n' "$HASH_B_CORRUPT"
} > "$CONF_T/htpasswd"
# allowlist de test : loopback UNIQUEMENT (le cas 5 vient du bridge docker).
cat > "$CONF_T/allowlist.conf" <<'EOF'
allow 127.0.0.1;
deny all;
EOF
# nginx autonome (réseau hôte) : le canal /loki/ est protégé exactement comme
# la prod (allowlist en phase access AVANT le basic auth, rewrite /loki).
# listen sur TOUTES les interfaces (pas seulement 127.0.0.1) : le cas 5 vient
# du bridge docker (source 172.x) et doit JOINDRE le canal pour recevoir son
# 403 ; pendant le test (quelques secondes), le port de test est exposé au
# réseau sans secret (401/403 uniquement).
cat > "$CONF_T/nginx.conf" <<EOF
events { worker_connections 256; }
http {
    server {
        listen $GW_TEST_PORT;
        client_max_body_size 64m;
        location /loki/ {
            include /etc/vcflow/allowlist.conf;
            auth_basic "vc-flow-test";
            auth_basic_user_file /etc/vcflow/htpasswd;
            set \$up "127.0.0.1:8794";
            rewrite ^/loki/(.*)\$ /\$1 break;
            proxy_pass http://\$up;
        }
    }
}
EOF

# --- prérequis : Loki prod prêt (upstream du canal de test) ------------------
for _ in $(seq 1 60); do
  curl -fsS "$LOKI_LOCAL/ready" >/dev/null 2>&1 && break
  sleep 1
done
curl -fsS "$LOKI_LOCAL/ready" >/dev/null 2>&1 || fail "Loki (8794) non prêt"

# --- nginx éphémère (réseau hôte : les requêtes de l'hôte arrivent en 127.0.0.1)
# Nettoyage d'orphelins de runs antérieurs (un conteneur tué mid-test garde le
# port → le nouveau nginx ne peut pas le binder → « non prêt »).
orphans="$(docker ps -a --filter 'name=vc-gw-flow-' --format '{{.Names}}' 2>/dev/null || true)"
if [[ -n $orphans ]]; then
  log "nettoyage d'orphelins : $(echo $orphans | tr '\n' ' ')"
  # pas de $CTR (pas encore défini au moment du cleanup via trap)
  docker rm -f $orphans >/dev/null 2>&1 || true
fi
docker run -d --name "$CTR" --network host \
  -v "$CONF_T:/etc/vcflow:ro" nginx:alpine \
  nginx -c /etc/vcflow/nginx.conf >/dev/null \
  || { diag; fail "conteneur nginx éphémère non démarable"; }
# attente : le canal répond (401 sans creds depuis une IP allowlistée)
ready=""
for _ in $(seq 1 20); do
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 \
    -X POST -H 'Content-Type: application/json' -d "$BODY" "$GW/loki/loki/api/v1/push" 2>/dev/null || true)"
  if [[ "$code" == "401" || "$code" == "204" ]]; then ready=1; break; fi
  sleep 0.5
done
[[ -n "$ready" ]] || { diag; fail "nginx éphémère non prêt sur $GW"; }
log "nginx éphémère prêt ($GW, upstream Loki 8794)"

push() { # push <user> <pass> → code HTTP (sans credentials si vides)
  local user="$1" pass="$2"
  if [[ -n "$user" ]]; then
    curl -s -o /dev/null -w '%{http_code}' -u "$user:$pass" \
      -X POST -H 'Content-Type: application/json' -d "$BODY" "$GW/loki/loki/api/v1/push"
  else
    curl -s -o /dev/null -w '%{http_code}' \
      -X POST -H 'Content-Type: application/json' -d "$BODY" "$GW/loki/loki/api/v1/push"
  fi
}

# 1. sans credentials, IP allowlistée → 401 (basic auth intact)
c1="$(push "" "")"
[[ "$c1" == "401" ]] || fail "1 : sans credentials attendu 401 (reçu $c1)"
log "1 : sans credentials → 401 ✓"

# 2. identité valide, IP allowlistée → 204 (le $6$ du module vérifie dans le
#    VRAI nginx — oracle V2(c))
c2="$(push "vc-a" "$PASS_A")"
[[ "$c2" == "204" ]] || fail "2 : identité valide attendu 204 (reçu $c2) — le hash \$6\$ du module ne vérifie pas dans nginx ?"
log "2 : identité valide (vc-a) → 204 ✓"

# 2b. le push est LISIBLE dans Loki (upstream réel)
qstart="$(( $(date +%s) - 600 ))000000000"
found=""
for _ in $(seq 1 15); do
  sleep 1
  qend="$(date +%s)000000000"
  res="$(curl -fsS -G "$LOKI_LOCAL/loki/api/v1/query_range" \
    --data-urlencode "query={__name__=\"vc-gw-flow\"}" \
    --data-urlencode "start=$qstart" --data-urlencode "end=$qend" 2>/dev/null || true)"
  grep -qF "$MARK" <<<"$res" && { found=1; break; }
done
[[ -n "$found" ]] || fail "2b : marqueur absent de Loki (push perdu ?)"
log "2b : marqueur présent dans Loki ✓"

# 3. mauvais mot de passe (vc-a) → 401 (attribuable : pas l'identité d'autrui
#    ni un guess)
c3="$(push "vc-a" "wrong-pass-$MARK")"
[[ "$c3" == "401" ]] || fail "3 : mauvais mot de passe attendu 401 (reçu $c3)"
log "3 : mauvais mot de passe → 401 ✓"

# 4. hash $6$ fautif (vc-b) → 401 (jamais d'auth accidentelle sur un hash
#    malformé — l'oracle nginx du format sha512_crypt)
c4="$(push "vc-b" "$PASS_A")"
[[ "$c4" == "401" ]] || fail "4 : hash fautif attendu 401 (reçu $c4)"
log "4 : hash \$6\$ fautif → 401 ✓"

# 5. identité VALIDE depuis une IP hors allowlist (le bridge docker) → 403 :
#    la phase access précède le basic auth — l'injection est bloquée même
#    avec des identifiants valides (contrat V1 : « 403 même avec ident valides »).
# Le conteneur joint l'hôte par son passerelle par défaut (l'IP du hôte sur
# le bridge — source vue par nginx = l'IP du conteneur, 172.x, hors allowlist).
BRIDGE_HOST_IP="$(docker run --rm busybox sh -c 'ip route | sed -n "s/^default via \([0-9.]*\).*/\1/p"' 2>/dev/null)"
[[ -n "$BRIDGE_HOST_IP" ]] || fail "5 : IP passerelle du bridge non détectée"
OUT5="$(docker run --rm busybox sh -c "wget -O /dev/null --user 'vc-a' --password '$PASS_A' --post-data '$BODY' http://$BRIDGE_HOST_IP:$GW_TEST_PORT/loki/loki/api/v1/push 2>&1 || true" 2>/dev/null)"
grep -q ' 403 ' <<<"$OUT5" || fail "5 : IP hors allowlist attendu 403 (reçu : $(tr '\n' ' ' <<<"$OUT5"))"
log "5 : identité valide depuis $BRIDGE_HOST_IP (hors allowlist) → 403 ✓"

echo "PASS: gateway flow — nginx réel : 401 sans creds / 204+Loki identité valide / 401 mdp fautif / 401 hash \$6\$ fautif / 403 IP hors allowlist (même ident valides)"
