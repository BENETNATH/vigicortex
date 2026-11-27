#!/usr/bin/env bash
# VigiCortex — déploiement du HUB (VM dédiée).
# Idempotent : re-lançable sans risque (pull, compose up, enable systemd).
#
# Ce que le script fait :
#   1. prérequis (docker + compose, git, python3, openssl, curl) —
#      auto-installés via apt si manquants, en mode root sur Debian
#   2. utilisateur système `vigicortex`
#   3. clone/pull du repo dans /opt/vigicortex
#   4. venv enrollment + digest (requirements.txt)
#   5. credentials gateway (htpasswd aléatoire, HORS git) + secrets pour les cibles
#   6. capteurs compose : Loki, gateway nginx (D22 : Kuma retiré ; D25 : Vuls retiré)
#   7. unités systemd : enrollment (8790) + digest horaire + reconcile gateway
#      (allowlist IP + htpasswd par cible — spec 2026-11-23 gateway-log-hardening)
#   8. smoke tests de bout en bout
#
# Le HUB n'a AUCUN credential vers les cibles (modèle push, anti-propagation).
# Les secrets générés vont dans /root/vigicortex-hub-secrets.env (mode 600).
set -euo pipefail

WT_HOME="${VIGICORTEX_HOME:-/opt/vigicortex}"
REPO="${VIGICORTEX_REPO:-https://github.com/BENETNATH/vigicortex.git}"
WT_USER="vigicortex"
SECRETS_FILE="${VIGICORTEX_SECRETS:-/root/vigicortex-hub-secrets.env}"

log() { echo "[deploy] $*"; }
die() { echo "[deploy] FAIL: $*" >&2; exit 1; }

# $1=fichier, $2=clef -> valeur de la clef (1er match), sans quotes ; vide si
# absente ou fichier illisible. (Ne loggue jamais la valeur.)
val_of() {
  [[ -r "$1" ]] || { printf ''; return; }
  local line
  line="$(grep -E "^$2=" "$1" 2>/dev/null | head -n1 || true)"
  line="${line#*=}"
  line="${line%\"}"; line="${line#\"}"
  line="${line%\'}"; line="${line#\'}"
  printf '%s' "$line"
}

IS_ROOT=0
[[ "$(id -u)" == "0" ]] && IS_ROOT=1
# Mode non-root : tout sauf les étapes user-add et systemd (test / CI).
# Sur la VM cible : toujours lancer en root pour le déploiement complet.

# ---------------------------------------------------------------- 1. prérequis
# Besoins du hub : docker (+ plugin compose), git, python3 (avec venv),
# openssl, curl. Sur une VM Debian minimale, python3-venv, pip et
# git peuvent manquer : en mode root, le script installe ce qui manque
# via apt (liste fixe, aucun dépôt tiers). En mode non-root (tests/CI),
# tout doit déjà être présent.
# --- BEGIN prereqs (testé par deploy/test_prereqs.sh) ---
missing_pkgs=()
want() { case " ${missing_pkgs[*]-} " in *" $1 "*) : ;; *) missing_pkgs+=("$1");; esac; }
for c in docker git python3 openssl curl; do
  case "$c" in
    docker) command -v docker >/dev/null || want docker.io ;;
    *)      command -v "$c" >/dev/null || want "$c" ;;
  esac
done
docker compose version >/dev/null 2>&1 || { want docker.io; want docker-compose-v2; }
if command -v python3 >/dev/null && ! python3 -m venv --help >/dev/null 2>&1; then
  want python3-venv
fi
# -m venv --help passe même quand l'aprovisionnement pip est cassé (un venv
# serait alors créé SANS pip) : vérifier ensurepip explicitement.
if command -v python3 >/dev/null && ! python3 -m ensurepip --version >/dev/null 2>&1; then
  want python3-venv
  want python3-pip
fi
if [[ "${#missing_pkgs[@]}" -gt 0 ]]; then
  if [[ "$IS_ROOT" == "1" ]] && command -v apt-get >/dev/null; then
    log "prérequis manquants : ${missing_pkgs[*]} → installation (apt)"
    apt-get update -qq
    apt-get install -y -qq "${missing_pkgs[@]}"
  else
    die "prérequis manquants : ${missing_pkgs[*]} (lancer en root sur Debian, ou installer manuellement)"
  fi
fi
for c in docker git python3 openssl curl; do
  command -v "$c" >/dev/null || die "prérequis toujours manquant après installation : $c"
done
docker compose version >/dev/null 2>&1 || die "plugin docker compose toujours manquant après installation"
python3 -m venv --help >/dev/null 2>&1 || die "python3-venv toujours manquant après installation (apt install python3-venv)"
python3 -m ensurepip --version >/dev/null 2>&1 || die "ensurepip indisponible après installation (apt install python3-venv python3-pip)"
# --- END prereqs ---

# ------------------------------------------------------ 2. utilisateur système
if [[ "$IS_ROOT" == "1" ]]; then
  id -u "$WT_USER" >/dev/null 2>&1 || useradd --system --home "$WT_HOME" --shell /usr/sbin/nologin "$WT_USER"
else
  log "mode non-root : création de l'utilisateur système ignorée"
fi

# Le git doit S'EXÉCUTER COMME L'OWNER du repo : le pull/checkout réécrit
# l'arbre de travail. Exécuté comme root, l'arbre devient root-owned et les
# services systemd (User=vigicortex) ne peuvent plus y écrire (data/, .git) —
# le dépôt s'encrasse de fichiers root à chaque déploiement, les services
# cassent. Fallback : owner non commutable (pas de runuser/sudo) -> git en
# user courant.
GIT_OWNER="$(stat -c %U "$WT_HOME" 2>/dev/null || id -un)"
gitrun() {
  if [[ "$GIT_OWNER" != "$(id -un)" ]]; then
    if [[ "$(id -u)" -eq 0 ]] && command -v runuser >/dev/null 2>&1; then
      # Non-interactif : l'utilisateur système n'a pas de credentials GitHub
      # (ils sont côté opérateur/root). Un prompt bloquerait le déploiement.
      if runuser -u "$GIT_OWNER" -- env GIT_TERMINAL_PROMPT=0 git "$@"; then
        return 0
      fi
      log "WARN: git en $GIT_OWNER sans credentials — repli root + chown de l'arbre"
      git config --global --get-all safe.directory 2>/dev/null | grep -qx "$WT_HOME" \
        || git config --global --add safe.directory "$WT_HOME"
      env GIT_TERMINAL_PROMPT=0 git "$@" || return 1
      chown -R "$GIT_OWNER:$GIT_OWNER" "$WT_HOME" 2>/dev/null || true
      return 0
    elif command -v sudo >/dev/null 2>&1; then
      sudo -n -u "$GIT_OWNER" git "$@" || git "$@"
    else
      git "$@"
    fi
  else
    git "$@"
  fi
}

# ------------------------------------------------------- 3. sources du repo
# Garde anti-auto-update : le pull peut réécrire CE script (bash lit le
# fichier au fil de l'exécution). Si le contenu change, on re-execute la
# NOUVELLE version depuis le début — sinon les étapes suivantes tourneraient
# avec de l'ancien code (symptôme vu le 13/11 : smoke /vuls 404 + unités
# nouvelles non installées, alors que le pull était à jour).
SELF_SHA="$(sha256sum "$0" 2>/dev/null | awk '{print $1}')"
if [[ -d "$WT_HOME/.git" ]]; then
  # CA du hub câblée dans le tree client (étape 5 : client/vigicortex-ca.crt) +
  # clé publique du manifeste (S3 : client/client-manifest.pub) + bootstrap
  # régénéré : ces fichiers sont SALES pour git et feraient échouer un pull
  # --ff-only. On les restaure avant le pull ; l'étape 5 les recâble
  # immédiatement après (le CA et la clé privée vivent HORS git, dans
  # hub/tls/).
  # Hors réseau si déjà synchronisé (le cutover fetch+reset avant hub-deploy
  # ; un pull inutile réclamerait des credentials à l'user système).
  # Audit (24/11) : le checkout des fichiers sales (CA/pubkey/bootstrap)
  # n'a de sens QUE si un pull va vraiment se produire — il restaure les
  # fichiers câblés à l'état du repo (placeholder CA/placeholder pubkey)
  # pour un instant, même quand HEAD == origin/main (le repo est à jour,
  # rien ne doit bouger : l'étape 5 recâblerait, mais en attendant le hub
  # servirait brièvement des fichiers invalides).
  if git -c safe.directory="$WT_HOME" -C "$WT_HOME" rev-parse --verify -q refs/remotes/origin/main >/dev/null 2>&1 \
     && [[ "$(git -c safe.directory="$WT_HOME" -C "$WT_HOME" rev-parse HEAD)" == "$(git -c safe.directory="$WT_HOME" -C "$WT_HOME" rev-parse refs/remotes/origin/main)" ]]; then
    log "sources déjà à jour (HEAD == origin/main, hors réseau)"
  else
    gitrun -C "$WT_HOME" checkout -- client/vigicortex-ca.crt client/client-manifest.pub client/vigicortex-bootstrap.sh 2>/dev/null || true
    gitrun -C "$WT_HOME" pull --ff-only
  fi
else
  mkdir -p "$(dirname "$WT_HOME")"
  git clone "$REPO" "$WT_HOME"
fi
NEW_SHA="$(sha256sum "$0" 2>/dev/null | awk '{print $1}')"
if [[ -n "$SELF_SHA" && "$SELF_SHA" != "$NEW_SHA" ]]; then
  log "script modifié par le pull — relancement sur la nouvelle version"
  exec bash "$0" "$@"  # via bash : l'exec bit n'est plus garanti après un git
                       # pull (mode 644 restauré par le checkout — incident 27/11)
fi
cd "$WT_HOME/hub"
log "sources à jour : $(git -c safe.directory="$WT_HOME" -C "$WT_HOME" log --oneline -1 2>/dev/null)"

# ---------------------------------------------------------- 4. venv python
# Garde sur bin/pip (pas bin/python) : un venv créé sans pip (ensurepip en
# défaut) laisse un bin/python exécutable et ferait sauter la recréation.
if [[ ! -x enrollment/.venv/bin/pip ]]; then
  rm -rf enrollment/.venv
  python3 -m venv enrollment/.venv
fi
enrollment/.venv/bin/pip install --quiet --upgrade pip
enrollment/.venv/bin/pip install --quiet -r enrollment/requirements.txt
log "venv prêt (fastapi, uvicorn, httpx)"

# --------------------------------------------------------- 5. secrets hub
umask 077
# IP du hub sur le réseau local : l'adresse de la ROUTE PAR DÉFAUT (pas la
# bridge docker — hostname -I peut renvoyer 172.x.x.x en premier sur une VM
# docker, inatteignable depuis les cibles).
HUB_IP="$(ip -4 -o route get 1 2>/dev/null | awk '{print $7; exit}')"
[[ -n "$HUB_IP" ]] || HUB_IP="$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -vE '^127\.|^172\.(1[6-9]|2[0-9]|3[0-1])\.' | head -n1)"
[[ -n "$HUB_IP" ]] || die "IP du hub non détectée (ip route / hostname -I)"

# ---- secret admin enrollment (audit CRITIQUE-1) ---------------------------
# 600, HORS git, idempotent : sans lui les routes admin (/pending,
# /approve, …) répondent 403 (le service tourne quand même —
# EnvironmentFile=-). Rotation = régénérer ce fichier + restart.
ADMIN_ENV="$WT_HOME/hub/admin-secret.env"
if [[ -f "$ADMIN_ENV" ]]; then
  log "secret admin enrollment conservé ($ADMIN_ENV)"
else
  printf 'VIGICORTEX_ADMIN_SECRET=%s\n' "$(openssl rand -hex 32)" > "$ADMIN_ENV"
  log "secret admin enrollment généré ($ADMIN_ENV, mode 600)"
fi
chmod 600 "$ADMIN_ENV"

# ---- canal enrollment TLS (audit HAUT-3) ------------------------------------
# CA du hub + certificat serveur, idempotents, HORS git (hub/tls/). SAN = IP
# réseau + hostname du hub. Idempotent : si les clés sont là, rien n'est
# régénéré (rotation = supprimer hub/tls/ + re-déploiement + re-bootstrap des
# cibles — le CA est épinglé côté cible, il ne converge pas par le sync).
TLS_DIR="$WT_HOME/hub/tls"
HUB_HOST="$(hostname)"
# SANs requis : IP réseau + hostname du hub + LOOPBACK — les smokes et les
# outils locaux du hub connectent 127.0.0.1 (DNS:localhost ne sert à rien
# pour une adresse IP). Certificat incomplet → régénération (le CA change →
# le bootstrap est recâblé plus bas ; à faire AVANT le bootstrap des cibles).
cert_sans_ok() { # les SAN sont sur UNE ligne, séparés par «, » — exigence
  # d'entrée exacte (délimitée), sans joker regex (les points des IP).
  # L'ancienne ancre « fin de ligne » rejetait un SAN présent au milieu de la
  # ligne → condition vraie à chaque deploy → rotation CA à chaque deploy
  # (incident 27/11 : rotation silencieuse, cibles en échec TLS).
  local sans
  sans="$(openssl x509 -in "$TLS_DIR/vc-hub.crt" -noout -ext subjectAltName 2>/dev/null | sed -n '2,$p' | tr '\n' ' ')"
  [[ " $sans " == *" $1,"* || " $sans " == *" $1 "* ]]
}
# fingerprint de la CA AVANT toute régénération (détecter une rotation ci-dessous).
OLD_CA_FP=""
if [[ -f "$TLS_DIR/vc-ca.crt" ]]; then
  OLD_CA_FP="$(openssl x509 -in "$TLS_DIR/vc-ca.crt" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2)"
fi
if [[ ! -f "$TLS_DIR/vc-ca.key" || ! -f "$TLS_DIR/vc-hub.key" ]] \
   || ! cert_sans_ok "IP Address:$HUB_IP" \
   || ! cert_sans_ok "DNS:$HUB_HOST" \
   || ! cert_sans_ok "IP Address:127.0.0.1"; then
  mkdir -p "$TLS_DIR"
  openssl req -x509 -newkey rsa:4096 -nodes -days 3650 \
    -keyout "$TLS_DIR/vc-ca.key" -out "$TLS_DIR/vc-ca.crt" \
    -subj "/CN=VigiCortex Lab CA" \
    -addext "keyUsage=critical,keyCertSign" >/dev/null 2>&1
  openssl req -newkey rsa:2048 -nodes \
    -keyout "$TLS_DIR/vc-hub.key" -out "$TLS_DIR/vc-hub.csr" \
    -subj "/CN=$HUB_HOST" >/dev/null 2>&1
  openssl x509 -req -in "$TLS_DIR/vc-hub.csr" -CA "$TLS_DIR/vc-ca.crt" \
    -CAkey "$TLS_DIR/vc-ca.key" -CAcreateserial -out "$TLS_DIR/vc-hub.crt" \
    -days 825 \
    -extfile <(printf '[v3]\nsubjectAltName = IP:%s,DNS:%s,DNS:localhost,IP:127.0.0.1\n' \
      "$HUB_IP" "$HUB_HOST") \
    -extensions v3 >/dev/null 2>&1
  rm -f "$TLS_DIR/vc-hub.csr" "$TLS_DIR/vc-ca.srl"
  log "canal TLS généré : CA + certificat hub (hub/tls/, SAN $HUB_IP / $HUB_HOST / 127.0.0.1)"
fi
chmod 600 "$TLS_DIR/vc-ca.key" "$TLS_DIR/vc-hub.key"
chmod 644 "$TLS_DIR/vc-ca.crt" "$TLS_DIR/vc-hub.crt"
# Rotation CA détectée : les cibles existantes pinent l'ancienne CA (échec TLS
# silencieux — le shipper ne peut plus vérifier le cert du hub). Le recâblage
# automatique (cable-ca.sh) est fait CI-DESSOUS, après le restart de
# l'enrollment : l'inventaire (GET /inventory) est consulté en TLS vérifié
# contre la NOUVELLE CA, donc l'enrollment doit déjà servir le nouveau cert.
NEW_CA_FP="$(openssl x509 -in "$TLS_DIR/vc-ca.crt" -noout -fingerprint -sha256 | cut -d= -f2)"
if [[ -n "$OLD_CA_FP" && "$OLD_CA_FP" != "$NEW_CA_FP" ]]; then
  log "AVERTISSEMENT : ROTATION CA détectée (fp ${OLD_CA_FP} → ${NEW_CA_FP}) — les cibles existantes pinent l'ancienne CA (échec TLS)."
  log "Recâblage automatique de la nouvelle CA sur les cibles approuvées (après le restart de l'enrollment)…"
else
  log "CA stable (aucune rotation détectée)"
fi
# D24 (audit) : la gateway nginx (8792) est en TLS — certificat signé par le
# CA du hub (SAN = IP du hub + hostname + 127.0.0.1 : les cibles poussent à
# l'IP réseau, le shipper hub-as-client à 127.0.0.1). Il vit dans
# hub/gateway/tls/ (monté :ro par docker-compose sur /etc/nginx/tls) —
# jamais dans git. Sans lui, nginx est en crash-loop (BIO_new_file KO).
GW_TLS_DIR="$WT_HOME/hub/gateway/tls"
gw_sans_ok() {
  openssl x509 -in "$GW_TLS_DIR/vc-gw.crt" -noout -text 2>/dev/null | grep -q "$1[[:space:]]*$"
}
if [[ ! -f "$GW_TLS_DIR/vc-gw.key" ]] \
   || ! gw_sans_ok "IP Address:$HUB_IP" \
   || ! gw_sans_ok "DNS:$HUB_HOST" \
   || ! gw_sans_ok "IP Address:127.0.0.1"; then
  mkdir -p "$GW_TLS_DIR"
  openssl req -newkey rsa:2048 -nodes \
    -keyout "$GW_TLS_DIR/vc-gw.key" -out "$GW_TLS_DIR/vc-gw.csr" \
    -subj "/CN=$HUB_HOST" >/dev/null 2>&1 \
    || die "génération du CSR gateway échouée (openssl)"
  openssl x509 -req -in "$GW_TLS_DIR/vc-gw.csr" -CA "$TLS_DIR/vc-ca.crt" \
    -CAkey "$TLS_DIR/vc-ca.key" -CAcreateserial -out "$GW_TLS_DIR/vc-gw.crt" \
    -days 825 \
    -extfile <(printf '[v3]\nsubjectAltName = IP:%s,DNS:%s,IP:127.0.0.1\n' \
      "$HUB_IP" "$HUB_HOST") \
    -extensions v3 >/dev/null 2>&1 \
    || die "signature du certificat gateway échouée (CA du hub : $TLS_DIR)"
  rm -f "$GW_TLS_DIR/vc-gw.csr"
  log "D24 : certificat gateway généré (hub/gateway/tls/, SAN $HUB_IP / $HUB_HOST / 127.0.0.1, signé par le CA du hub)"
fi
chmod 600 "$GW_TLS_DIR/vc-gw.key"
chmod 644 "$GW_TLS_DIR/vc-gw.crt"
chown -R "$WT_USER:$WT_USER" "$GW_TLS_DIR" 2>/dev/null || true
# Dossier lisible par le groupe (l'acteur vérifie le CA sans voir les clés 600).
chmod 750 "$TLS_DIR"
# L'enrollment (User=vigicortex) lit clé + cert + clé de manifeste : un
# hub/tls root:root 700 le fait crash-loop (uvicorn ne peut pas lire la clé).
chown -R "$WT_USER:$WT_USER" "$TLS_DIR" 2>/dev/null || true
# Le bootstrap embarque le CA (bloc sha256-vérifié) : câbler le CA du hub dans
# le tree client + régénérer le bootstrap si le CA a changé. (Le repo embarque
# un PLACEHOLDER : tant que cette étape n'a pas tourné, tout TLS échoue
# proprement côté cible — fail-closed.)
CA_CHANGED=0
cmp -s "$TLS_DIR/vc-ca.crt" "$WT_HOME/client/vigicortex-ca.crt" 2>/dev/null || CA_CHANGED=1
cp "$TLS_DIR/vc-ca.crt" "$WT_HOME/client/vigicortex-ca.crt"
if [[ "$CA_CHANGED" == "1" ]]; then
  (cd "$WT_HOME" && python3 client/regen_bootstrap.py)
  log "CA du hub câblée dans le bootstrap (client/vigicortex-ca.crt + vigicortex-bootstrap.sh régénérés)"
fi

# ---- clé de signature du manifeste client (S1/S3 — spec 2026-11-23) ---------
# Clé Ed25519 DÉDIÉE (éclatée d'avec le CA TLS) : le hub signe le body exact
# de GET /client/manifest ; les cibles vérifient AVANT tout téléchargement
# contre la publique épinglée par le bootstrap (fail-closed). La privée est un
# SECRET hub : 600, HORS git (hub/tls/, cf. .gitignore), jamais dans
# $SECRETS_FILE (les cibles ne doivent jamais la voir) ni dans l'arbre client
# (les cibles ne portent que la PUBLIQUE). Idempotent : JAMAIS régénérée si
# elle existe — rotation = supprimer + re-déploiement + re-bootstrap des
# cibles (même contrat que le CA TLS : le sync ne converge PAS la clé).
mkdir -p "$TLS_DIR"
MANIFEST_KEY="$TLS_DIR/client-manifest.key"
if [[ ! -f "$MANIFEST_KEY" ]]; then
  if openssl genpkey -algorithm ed25519 -out "$MANIFEST_KEY" >/dev/null 2>&1; then
    log "clé de signature du manifeste client générée ($MANIFEST_KEY, Ed25519, 600 — idempotent)"
  else
    log "WARN: génération de la clé de signature du manifeste impossible — /client/manifest sera servi SANS signature (les cibles récentes refuseront le sync — fail-closed)"
  fi
fi
[[ -f "$MANIFEST_KEY" ]] && chmod 600 "$MANIFEST_KEY"
chown "$WT_USER:$WT_USER" "$MANIFEST_KEY" 2>/dev/null || true
if [[ ! -f "$MANIFEST_KEY" ]]; then
  log "WARN: clé de signature du manifeste absente ($MANIFEST_KEY) — /client/manifest servi SANS signature (les cibles récentes refuseront le sync — fail-closed)"
fi
# Câblage de la PUBLIQUE dans le tree client + régénération du bootstrap si la
# clé a changé (même mécanique pull-safe que le CA du hub : la publique est
# vérifiée par sha256 dans le bootstrap ; le repo embarque un PLACEHOLDER —
# clé éphémère jamais câblée, dont la privée a été jetée — qui refuse toute
# signature). Seule la partie PEM est comparée (le fichier du hub porte un
# en-tête de câblage, le placeholder un en-tête d'éphémérité).
if [[ -f "$MANIFEST_KEY" ]]; then
  PUB_TMP="$(mktemp)"
  if openssl pkey -in "$MANIFEST_KEY" -pubout -out "$PUB_TMP" >/dev/null 2>&1; then
    PUB_CHANGED=0
    if [[ -f "$WT_HOME/client/client-manifest.pub" ]]; then
      diff -q <(sed -n '/^-----BEGIN PUBLIC KEY-----/,/^-----END PUBLIC KEY-----/p' "$WT_HOME/client/client-manifest.pub") \
              "$PUB_TMP" >/dev/null 2>&1 || PUB_CHANGED=1
    else
      PUB_CHANGED=1
    fi
    if [[ "$PUB_CHANGED" == "1" ]]; then
      {
        printf '%s\n' "# VigiCortex — clé publique du manifeste client (S3 — spec 2026-11-23"
        printf '%s\n' "# client-manifest-signing). Câblée par deploy/hub-deploy.sh."
        printf '%s\n' "# Privée : hub/tls/client-manifest.key — 600, HORS git, jamais sur une cible."
        cat "$PUB_TMP"
      } > "$WT_HOME/client/client-manifest.pub"
      (cd "$WT_HOME" && python3 client/regen_bootstrap.py)
      log "clé publique du manifeste câblée dans le bootstrap (client/client-manifest.pub + vigicortex-bootstrap.sh régénérés)"
    fi
  else
    log "WARN: extraction de la clé publique du manifeste impossible — le placeholder reste câblé (toute signature sera refusée — fail-closed)"
  fi
  rm -f "$PUB_TMP"
fi
# Audit (24/11) : ce bloc tourne EN ROOT (cp du CA, écriture de la pubkey,
# regen_bootstrap.py) : l'arbre client porte alors des fichiers root:root
# (bootstrap régénéré, vigicortex-ca.crt, client-manifest.pub, __pycache__).
# L'enrollment (User=vigicortex) et les cibles (sync) doivent lire/copier
# librement l'arbre : on ramène tout à vigicortex.
chown -R "$WT_USER:$WT_USER" "$WT_HOME/client" 2>/dev/null || true

# ---- gateway (spec 2026-11-23 gateway-log-hardening, option A) -------------
# La protection du /loki est en DEUX COUCHES :
#   1. allowlist IP des cibles approuvées (résolues par le reconcile gateway,
#      systemd oneshot root + path trigger + timer 5 min) — deny all sinon ;
#   2. basic auth par cible : une entrée $6$ sha512_crypt par cible approuvée
#      (générée à l'approbation, livrée via /poll), htpasswd régénéré par le
#      reconcile.
# Le SEED partagé `vuls` (mot de passe du bootstrap) reste le gate du
# bootstrap one-shot : une cible ne connaît son identité propre qu'APRÈS
# approbation, or le bootstrap vérifie la gateway AVANT l'enrollment. Les
# cibles existantes continuent à pousser avec le seed jusqu'à leur
# re-bootstrap (migration douce, une fois).
GW_SEED="gateway/htpasswd.bootstrap"
GW_PASS=""
if [[ -f "gateway/htpasswd" && ! -f "$GW_SEED" ]]; then
  # migration (premier run post-spec) : l'ancien htpasswd partagé devient
  # le seed (ses hash restent valides — nginx les vérifie comme avant).
  cp "gateway/htpasswd" "$GW_SEED"
  log "migration gateway : htpasswd partagé → htpasswd.bootstrap (seed)"
fi
if [[ ! -f "$GW_SEED" ]]; then
  GW_PASS="$(openssl rand -base64 18)"
  SALT="$(openssl rand -base64 24 | tr -dc './0-9A-Za-z' | head -c 16)"
  # $6$ via le module du hub (pure stdlib, conformité prouvée par les tests)
  printf 'vuls:%s\n' "$(python3 "$WT_HOME/hub/enrollment/gateway_reconcile.py" \
    --sha512crypt "$GW_PASS" "$SALT")" > "$GW_SEED"
fi
chmod 600 "$GW_SEED"
GW_PASS_OLD=""
if [[ -f "$SECRETS_FILE" ]]; then
  GW_PASS_OLD="$(sed -n 's/^VIGICORTEX_LOKI_PASS=//p' "$SECRETS_FILE" | head -n1)"
fi
# Le mot de passe clair du seed n'est PAS re-dérivable du hash : il vit dans
# le fichier de secrets (conserver le plus récent).
if [[ -z "$GW_PASS" && -z "$GW_PASS_OLD" ]]; then
  die "$GW_SEED existe mais $SECRETS_FILE ne contient pas VIGICORTEX_LOKI_PASS — impossible de conserver le mot de passe gateway"
fi
GW_PASS_EFFECTIF="${GW_PASS:-$GW_PASS_OLD}"

# Fichiers gateway en état INITIAL (le reconcile les régénère ensuite) :
# l'entrypoint de la gateway les COPIE au startup et docker compose monte les
# chemins en bind — ils doivent EXISTER avant `compose up` (un bind mount sur
# un chemin absent créerait un DOSSIER et ferait échouer l'entrypoint).
# Le flux HÔTE → port publié passe par le proxy utilisateur de docker : il
# arrive dans la gateway avec pour source l'IP PASSERELLE du bridge (172.x.x.1),
# pas 127.0.0.1 — les smokes du hub doivent passer l'allowlist (les passerelles
# existent seulement après le 1er `compose up` ; sur un re-déploiement elles
# sont connues ici, sinon le reconcile de l'étape 7 les ajoute).
BRIDGE_GWS="$(docker network ls --filter driver=bridge --format '{{.Name}}' 2>/dev/null \
  | while read -r n; do docker network inspect "$n" --format '{{(index .IPAM.Config 0).Gateway}}' 2>/dev/null; done \
  | sort -u)"
if [[ ! -f "gateway/allowlist.conf" ]]; then
  {
    printf 'allow %s;\n' "$HUB_IP"
    printf 'allow 127.0.0.1;\n'
    for gw in $BRIDGE_GWS; do printf 'allow %s;\n' "$gw"; done
    printf 'deny all;\n'
  } > "gateway/allowlist.conf"
fi
if [[ ! -f "gateway/htpasswd_source" ]]; then
  cp "$GW_SEED" "gateway/htpasswd_source"
fi
if [[ ! -f "gateway/.reconcile-state.json" ]]; then
  printf '{}\n' > "gateway/.reconcile-state.json"
fi
# Trigger du reconcile (path unit) : doit EXISTER et appartenir à l'app
# non-root (vigicortex) pour que l'écriture d'approve/revoke passe sous
# ProtectSystem=strict (ReadWritePaths fichier, unité enrollment) — un
# fichier root-owned ou absent rendrait le trigger mort au vif.
if [[ ! -f "gateway/.reconcile-trigger" ]]; then
  : > "gateway/.reconcile-trigger"
fi
chown "$WT_USER:$WT_USER" "gateway/.reconcile-trigger"
chmod 600 "gateway/.reconcile-trigger"
chmod 640 "gateway/htpasswd_source"
chmod 644 "gateway/allowlist.conf" "gateway/.reconcile-state.json"
# Dashboard read-only : page statique générée AVANT compose up (un bind
# mount sur un chemin absent créerait un DOSSIER → gateway KO). Le timer
# (vigicortex-dashboard, 15 min) la maintient à jour ensuite.
python3 "$WT_HOME/hub/dashboard.py" --data-dir "$WT_HOME/hub/data" \
  || die "génération du dashboard initial échouée"
log "dashboard : page initiale posée (gateway/dashboard.html, régénérée toutes les 15 min)"

# fichier secrets consolidé (jamais dans git)
{
  echo "# VigiCortex hub — secrets (mode 600, hors git)"
  echo "# Générés par deploy/hub-deploy.sh le $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "# (D22 : plus de secrets Kuma — la santé du hub est portée par l'analyseur)"
  echo "# --- credentials à transmettre aux CIBLES à l'enrollment ---"
  echo "# (la cible ne parle qu'à l'enrollment + à la gateway /loki ;)"
  echo "#  le reste du hub est 127.0.0.1 local, jamais dans ces secrets)"
  echo "VIGICORTEX_HUB=https://$HUB_IP:8790"
  # D24 (audit) : gateway en TLS — vérifiée contre la CA épinglée côté cible
  # (/etc/vigicortex/ca.crt, posée par le bootstrap).
  echo "VIGICORTEX_LOKI_URL=https://$HUB_IP:8792/loki"
  echo "VIGICORTEX_LOKI_CA=/etc/vigicortex/ca.crt"
  echo "VIGICORTEX_LOKI_USER=vuls"
  echo "VIGICORTEX_LOKI_PASS=$GW_PASS_EFFECTIF"
} > "$SECRETS_FILE"
chmod 600 "$SECRETS_FILE"
log "secrets consolidés dans $SECRETS_FILE (mode 600)"

# --------------------------------------------------- 6. capteurs (compose)
# Cutover natif (D25) : le serveur Vuls est retiré — plus de DB CVE à provisionner
# (le job detect.py, moteur natif, lit le Security Tracker + OVAL, refreshés par
# vigicortex-vulns-data-refresh).
docker compose pull
docker compose up -d
# La gateway charge son htpasswd (copie) et sa config AU STARTUP : si le
# fichier a changé entre deux runs, il faut la relancer pour que l'auth
# suive (sinon les cibles gardent un 401 avec les nouveaux secrets).
docker compose restart gateway
log "capteurs lancés : loki(8794 local), gateway(8792 réseau)"

# attente santé Loki (1er boot lent : init tsdb + volumes)
for _ in $(seq 1 120); do
  curl -fsS http://127.0.0.1:8794/ready >/dev/null 2>&1 && break
  sleep 1
done
curl -fsS http://127.0.0.1:8794/ready >/dev/null 2>&1 || die "Loki non prêt"
log "Loki ready"

# ---------------------------------------------------------------- 7. systemd
# Synchronise la config des canaux d'alerte de l'env opérateur (VIGICORTEX_ENV_FILE) vers
# $WT_HOME/hub/alert.env — le fichier que les unités d'alerte chargent
# (EnvironmentFile), sous l'utilisateur vigicortex qui ne PEUT PAS lire
# l'env opérateur (ProtectHome + droits). L'env opérateur est la source.
#   email (primaire) : les MÊMES balises EMAIL_* que l'infra email de
#     opérateur (pas de duplication SMTP) + VIGICORTEX_*_TO (destinataires).
#   Matrix (repli, D21) : MATRIX_URL/USER/PASSWORD/ROOM.
sync_alert_env() {
  local src="${VIGICORTEX_ENV_FILE:-/etc/vigicortex/operator.env}"
  local dst="$WT_HOME/hub/alert.env"
  local k v q sq
  sq="'"
  {
    echo "# VigiCortex hub — alertes : email (EMAIL_*) + repli Matrix (MATRIX_*) — 600 vigicortex:vigicortex, hors git"
    echo "# Synchronisé par hub-deploy.sh depuis : $src"
    echo "# (mis à jour le $(date -u +%Y-%m-%dT%H:%M:%SZ)) — remplir l'env opérateur (VIGICORTEX_ENV_FILE) puis re-déployer"
    for k in EMAIL_SMTP_HOST EMAIL_SMTP_PORT EMAIL_ADDRESS EMAIL_PASSWORD \
             VIGICORTEX_ALERT_TO VIGICORTEX_CRITICAL_TO \
             MATRIX_URL MATRIX_USER MATRIX_PASSWORD MATRIX_ROOM \
             NTFY_URL NTFY_TOPIC; do
      # Valeur entre guillemets simples : alert.env est lu par les deux
      #   - systemd EnvironmentFile= (retire les quotes, zéro expansion
      #     shell — > < ; & y sont sans effet),
      #   - le smoke manuel `set -a; source alert.env` — une valeur sans
      #     quotes contenant > < ; & (ex. un mot de passe) casse le source :
      #     la variable est tronquée et le reste parsé en redirections
      #     (observé 16/11 : EMAIL_PASSWORD tronqué à 6 car, EACCES).
      # Une ' embarquée est échappée '\'' (POSIX).
      v="$(val_of "$src" "$k")"
      q="${v//$sq/$sq\\$sq$sq}"
      echo "${k}='${q}'"
    done
  } > "$dst"
  chown "$WT_USER:$WT_USER" "$dst"
  chmod 600 "$dst"
  log "alert.env synchronisé (email + Matrix) dans $dst"
}
mkdir -p "$WT_HOME/hub/data"
if [[ "$IS_ROOT" == "1" ]]; then
  sync_alert_env
  install -m 644 "$WT_HOME/deploy/systemd/vigicortex-enrollment.service" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/vigicortex-digest.service" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/vigicortex-digest.timer" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/vigicortex-vulns-detect.service" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/vigicortex-vulns-detect.timer" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/vigicortex-vulns-data-refresh.service" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/vigicortex-vulns-data-refresh.timer" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/vigicortex-retention.service" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/vigicortex-retention.timer" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/vigicortex-analyze.service" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/vigicortex-analyze.timer" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/vigicortex-alert.service" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/vigicortex-alert.timer" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/vigicortex-disk-alert.service" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/vigicortex-disk-alert.timer" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/vigicortex-report-mail.service" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/vigicortex-report-mail.timer" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/vigicortex-dashboard.service" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/vigicortex-dashboard.timer" /etc/systemd/system/
  # reconcile gateway (spec 2026-11-23 gateway-log-hardening, option A) :
  # oneshot root (CLI stdlib + chown/chmod + recopie dans le conteneur +
  # nginx -s reload), déclenché par le path unit (trigger écrit par l'app à
  # l'approve/revoke) et le timer (drift d'IP / DHCP, 5 min).
  install -m 644 "$WT_HOME/deploy/systemd/vigicortex-gateway-reconcile.service" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/vigicortex-gateway-reconcile.path" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/vigicortex-gateway-reconcile.timer" /etc/systemd/system/
  chown -R "$WT_USER:$WT_USER" "$WT_HOME/hub/data/" "$WT_HOME/hub/enrollment/.venv" "$WT_HOME/hub/tls" "$WT_HOME/hub/admin-secret.env" "$WT_HOME/hub/gateway"
  systemctl daemon-reload
  systemctl enable --now vigicortex-enrollment.service
  systemctl enable --now vigicortex-gateway-reconcile.path
  systemctl enable --now vigicortex-gateway-reconcile.timer
  systemctl enable --now vigicortex-digest.timer
  systemctl enable --now vigicortex-vulns-detect.timer
  systemctl enable --now vigicortex-vulns-data-refresh.timer
  systemctl enable --now vigicortex-retention.timer
  systemctl enable --now vigicortex-analyze.timer
  systemctl enable --now vigicortex-alert.timer
  systemctl enable --now vigicortex-disk-alert.timer
  systemctl enable --now vigicortex-report-mail.timer
  systemctl enable --now vigicortex-dashboard.timer
  # enable --now ne fait RIEN si le service tourne déjà : un deploy qui
  # change le code (hub/) ou une unité doit donc redémarrer les unités, sinon
  # l'ancien code reste en mémoire et le repo diverge du live.
  systemctl restart vigicortex-enrollment.service
  systemctl restart vigicortex-gateway-reconcile.path vigicortex-gateway-reconcile.timer
  systemctl restart vigicortex-digest.timer vigicortex-vulns-detect.timer vigicortex-retention.timer vigicortex-analyze.timer
  systemctl restart vigicortex-alert.timer vigicortex-disk-alert.timer vigicortex-report-mail.timer
  systemctl restart vigicortex-dashboard.timer
  sleep 2
  # Recâblage CA APRÈS le restart de l'enrollment (voir le commentaire de la
  # détection de rotation ci-dessus) : le GET /inventory se fait en TLS
  # vérifié contre la nouvelle CA.
  if [[ -n "$OLD_CA_FP" && "$OLD_CA_FP" != "$NEW_CA_FP" ]]; then
    log "Recâblage automatique de la nouvelle CA sur les cibles approuvées (deploy/cable-ca.sh)…"
    bash "$WT_HOME/deploy/cable-ca.sh" || log "WARN: cable-ca.sh en échec — recâbler les cibles manuellement (sudo bash deploy/cable-ca.sh)"
  fi
  # Reconcile gateway INITIAL : régénère allowlist.conf + htpasswd_source
  # depuis la DB (seed + cibles approuvées, IP résolues + passerelles docker)
  # et recharge la gateway. Ensuite : path unit (approve/revoke) + timer
  # (drift DHCP, 5 min).
  systemctl start vigicortex-gateway-reconcile.service
  log "reconcile gateway initial : allowlist + htpasswd régénérés, gateway rechargée"
else
  log "mode non-root : unités systemd non installées (enrollment/gateway-reconcile/digest/vulns-detect/retention/analyze/alert/disk-alert/report-mail)"
fi

# ---------------------------------------------------------------- 9. smoke
fail=0
if [[ "$IS_ROOT" == "1" ]]; then
  # smoke TLS réel : /health (route ouverte) vérifié CONTRE le CA du hub
  # (jamais de -k) ; /inventory sans header admin DOIT répondre 403
  # (audit CRITIQUE-1 : routes admin protégées).
  curl -fsS --cacert "$WT_HOME/hub/tls/vc-ca.crt" https://127.0.0.1:8790/health >/dev/null 2>&1 \
    && log "smoke: enrollment OK (8790, TLS vérifié contre le CA du hub)" || { log "smoke: enrollment KO (TLS)"; fail=1; }
  code_adm="$(curl -s --cacert "$WT_HOME/hub/tls/vc-ca.crt" -o /dev/null -w '%{http_code}' https://127.0.0.1:8790/inventory)"
  [[ "$code_adm" == "403" ]] && log "smoke: routes admin protégées (/inventory sans secret = 403)" \
    || { log "smoke: routes admin non protégées (reçu $code_adm)"; fail=1; }
else
  log "smoke: enrollment ignoré (mode non-root, service systemd non actif)"
fi
# D24 (audit) : la gateway est en TLS — le smoke vérifie CONTRE LE CA DU HUB
# (jamais de -k ; le certificat gateway est signé par ce CA, SAN = hostname
# du hub + IP réseau + 127.0.0.1).
code="$(curl -s -o /dev/null -w '%{http_code}' --cacert "$WT_HOME/hub/tls/vc-ca.crt" -X POST https://127.0.0.1:8792/loki/loki/api/v1/push)"
[[ "$code" == "401" ]] && log "smoke: gateway OK (401 sans creds, /loki)" || { log "smoke: gateway KO (reçu $code)"; fail=1; }
# Auth RÉELLE avec le seed (mot de passe jamais affiché) : le hash $6$ du
# seed doit vérifier dans le VRAI nginx — un sha512_crypt non conforme
# échouerait ici (401), pas seulement dans les tests unitaires. Le flux vient
# de l'hôte : il arrive dans la gateway avec l'IP passerelle du bridge en
# source (proxy utilisateur docker) — les passerelles sont dans l'allowlist
# (seed de l'étape 5 + reconcile de l'étape 7).
# Le seed $6$ vérifie dans le VRAI nginx → le push arrive au VRAI Loki.
# Format du corps (Loki 3.x, point d'entrée /loki/api/v1/push) : un OBJET
# {"streams":[{"stream":{labels},"values":[["<ts_ns>","ligne"]]}]} — le
# tableau de batches historique [ {stream,values}, ... ] est refusé en 3.x
# (400 « readObjectStart: expect { or n »). Vérifié empiriquement sur le
# binaire loki 3.4.0 (push 204 + line interrogeable via query_range) ;
# c'est aussi le format envoyé par les cibles (Alloy loki.write HTTP).
TS_NS="$(date +%s)000000000"
code_seed="$(curl -s -o /dev/null -w '%{http_code}' --cacert "$WT_HOME/hub/tls/vc-ca.crt" -u "vuls:$GW_PASS_EFFECTIF" -X POST \
  -H 'Content-Type: application/json' \
  -d "{\"streams\":[{\"stream\":{\"job\":\"vc-gateway-smoke\"},\"values\":[[\"$TS_NS\",\"gateway-smoke-ok\"]]}]}" \
  https://127.0.0.1:8792/loki/loki/api/v1/push)"
[[ "$code_seed" == "204" ]] && log "smoke: gateway auth OK (seed \$6\$ accepté, push 204)" \
  || { log "smoke: gateway auth KO (reçu $code_seed au lieu de 204)"; fail=1; }
curl -fsS http://127.0.0.1:8794/ready >/dev/null 2>&1 \
  && log "smoke: loki OK (8794 local)" || { log "smoke: loki KO"; fail=1; }
if [[ "$IS_ROOT" == "1" ]]; then
  systemctl is-active --quiet vigicortex-enrollment && log "smoke: service enrollment actif" || { log "smoke: service enrollment inactif"; fail=1; }
  systemctl is-active --quiet vigicortex-gateway-reconcile.path && log "smoke: path gateway-reconcile actif (trigger approve/revoke)" \
    || { log "smoke: path gateway-reconcile inactif"; fail=1; }
  systemctl is-active --quiet vigicortex-gateway-reconcile.timer && log "smoke: timer gateway-reconcile actif (drift IP, 5 min)" \
    || { log "smoke: timer gateway-reconcile inactif"; fail=1; }
  systemctl is-active --quiet vigicortex-digest.timer && log "smoke: timer digest actif" || { log "smoke: timer digest inactif"; fail=1; }
  systemctl is-active --quiet vigicortex-vulns-detect.timer && log "smoke: timer vulns-detect actif" || { log "smoke: timer vulns-detect inactif"; fail=1; }
  systemctl is-active --quiet vigicortex-vulns-data-refresh.timer && log "smoke: timer vulns-data-refresh actif (caches CVE, 24 h)" || { log "smoke: timer vulns-data-refresh inactif"; fail=1; }
  systemctl is-active --quiet vigicortex-retention.timer && log "smoke: timer retention actif" || { log "smoke: timer retention inactif"; fail=1; }
  systemctl is-active --quiet vigicortex-analyze.timer && log "smoke: timer analyse actif (15 min, alignée CVE)" || { log "smoke: timer analyse inactif"; fail=1; }
  systemctl is-active --quiet vigicortex-alert.timer && log "smoke: timer alert (CVE email) actif" || { log "smoke: timer alert inactif"; fail=1; }
  systemctl is-active --quiet vigicortex-disk-alert.timer && log "smoke: timer disk-alert actif" || { log "smoke: timer disk-alert inactif"; fail=1; }
  systemctl is-active --quiet vigicortex-report-mail.timer && log "smoke: timer report-mail actif" || { log "smoke: timer report-mail inactif"; fail=1; }
  systemctl is-active --quiet vigicortex-dashboard.timer && log "smoke: timer dashboard actif (HTML statique, 15 min)" || { log "smoke: timer dashboard inactif"; fail=1; }
fi

[[ "$fail" == "0" ]] || die "smoke tests en échec"

cat <<EOF
$(printf '━%.0s' $(seq 1 60))
 VigiCortex hub déployé sur $HUB_IP

 Portails (réseau local) :
   https://$HUB_IP:8790  enrollment / ingestion (TLS — CA du hub épinglée
                         côté cible ; routes admin : header
                         X-VigiCortex-Admin + loopback du hub)
   https://$HUB_IP:8792   gateway cibles — /loki, deux couches : allowlist IP
                          (cibles approuvées, résolues par le reconcile
                          gateway) + basic auth par cible (\$6\$), le tout en
                          TLS (D24 — audit : CA du hub, vérifiée côté cible)
 Local hub :
   127.0.0.1:8794 loki
 Secrets (600, hors git) :
   $SECRETS_FILE   credentials cibles (HUB https + gateway)
   $ADMIN_ENV      VIGICORTEX_ADMIN_SECRET (routes admin enrollment)
   $TLS_DIR/       CA du hub + certificat hub (rotation : supprimer,
                   re-déployer, re-bootstrap des cibles)
    $MANIFEST_KEY   clé de signature du manifeste client (Ed25519 — publique
                   câblée dans le bootstrap ; rotation = supprimer,
                   re-déployer, re-bootstrap des cibles)

 Prochaines étapes :
   1. Récupérer les secrets :  cat $SECRETS_FILE
   2. Sur chaque cible — enrôlement INTERACTIF depuis le hub (approbation
      MANUELLE de l'opérateur, jamais auto) :
        deploy/vc-add-target
      (demande la cible + l'user ssh, copie + lance le bootstrap en pty — le
       seed + le choix des sources au terminal — puis attend votre « o » ;
       « r » rejette une demande obsolète et ré-enrôle ; fallback manuel
       ci-dessous)
      Fallback manuel — le hub ne sert pas le bootstrap en https, d'où le scp :
        scp client/vigicortex-bootstrap.sh <user>@<cible>:~/vigicortex-bootstrap.sh
        ssh -t <user>@<cible> 'VIGICORTEX_HUB_IP=$HUB_IP bash ~/vigicortex-bootstrap.sh'
      → approval côté hub (secret 600, loopback) :
        source $ADMIN_ENV
        curl -fsS -H "X-VigiCortex-Admin: \$VIGICORTEX_ADMIN_SECRET" https://127.0.0.1:8790/pending
        puis POST /enroll/<id>/approve (même header)
   3. L'acteur (agent) :
        hub/enrollment/.venv/bin/python hub/report/actor.py report 
          --data-dir hub/data
      (santé du hub : section hub de l'analyse 15 min, analysis/latest.json)
   4. Rétention : timer vigicortex-retention (horaire) + purge à chaque
      push (VIGICORTEX_RETENTION_DAYS, défaut 7 j, aligné Loki).
$(printf '━%.0s' $(seq 1 60))
EOF
