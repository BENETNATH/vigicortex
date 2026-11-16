#!/usr/bin/env bash
# Watchtower — déploiement du HUB sur la VM Hermes (IGBMC, périmètre pro).
# Idempotent : re-lançable sans risque (pull, compose up, enable systemd).
#
# Ce que le script fait :
#   1. prérequis (docker + compose, git, python3, openssl, curl) —
#      auto-installés via apt si manquants, en mode root sur Debian
#   2. utilisateur système `watchtower`
#   3. clone/pull du repo dans /opt/watchtower
#   4. venv enrollment + digest (requirements.txt)
#   5. credentials gateway (htpasswd aléatoire, HORS git) + secrets pour les cibles
#   6. capteurs compose : Loki, Kuma, Vuls, gateway nginx
#   7. init Kuma (compte admin + clé API « digest », idempotent)
#   8. unités systemd : enrollment (8790) + digest horaire
#   9. smoke tests de bout en bout
#
# Le HUB n'a AUCUN credential vers les cibles (modèle push, anti-propagation).
# Les secrets générés vont dans /root/watchtower-hub-secrets.env (mode 600).
set -euo pipefail

WT_HOME="${WATCHTOWER_HOME:-/opt/watchtower}"
REPO="${WATCHTOWER_REPO:-https://github.com/BENETNATH/watchtower.git}"
WT_USER="watchtower"
SECRETS_FILE="${WATCHTOWER_SECRETS:-/root/watchtower-hub-secrets.env}"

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
# openssl, curl. Sur une VM Debian minimale (IGBMC), python3-venv, pip et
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

# ------------------------------------------------------- 3. sources du repo
# Garde anti-auto-update : le pull peut réécrire CE script (bash lit le
# fichier au fil de l'exécution). Si le contenu change, on re-execute la
# NOUVELLE version depuis le début — sinon les étapes suivantes tourneraient
# avec de l'ancien code (symptôme vu le 13/11 : smoke /vuls 404 + unités
# nouvelles non installées, alors que le pull était à jour).
SELF_SHA="$(sha256sum "$0" 2>/dev/null | awk '{print $1}')"
if [[ -d "$WT_HOME/.git" ]]; then
  git -C "$WT_HOME" pull --ff-only
else
  mkdir -p "$(dirname "$WT_HOME")"
  git clone "$REPO" "$WT_HOME"
fi
NEW_SHA="$(sha256sum "$0" 2>/dev/null | awk '{print $1}')"
if [[ -n "$SELF_SHA" && "$SELF_SHA" != "$NEW_SHA" ]]; then
  log "script modifié par le pull — relancement sur la nouvelle version"
  exec "$0" "$@"
fi
cd "$WT_HOME/hub"
log "sources à jour : $(git -C "$WT_HOME" log --oneline -1)"

# ---------------------------------------------------------- 4. venv python
# Garde sur bin/pip (pas bin/python) : un venv créé sans pip (ensurepip en
# défaut) laisse un bin/python exécutable et ferait sauter la recréation.
if [[ ! -x enrollment/.venv/bin/pip ]]; then
  rm -rf enrollment/.venv
  python3 -m venv enrollment/.venv
fi
enrollment/.venv/bin/pip install --quiet --upgrade pip
enrollment/.venv/bin/pip install --quiet -r enrollment/requirements.txt
log "venv prêt (fastapi, uvicorn, httpx, python-socketio, pytest)"

# --------------------------------------------------------- 5. secrets hub
umask 077
# IP du hub sur le réseau labo : l'adresse de la ROUTE PAR DÉFAUT (pas la
# bridge docker — hostname -I peut renvoyer 172.x.x.x en premier sur une VM
# docker, inatteignable depuis les cibles).
HUB_IP="$(ip -4 -o route get 1 2>/dev/null | awk '{print $7; exit}')"
[[ -n "$HUB_IP" ]] || HUB_IP="$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -vE '^127\.|^172\.(1[6-9]|2[0-9]|3[0-1])\.' | head -n1)"
[[ -n "$HUB_IP" ]] || die "IP du hub non détectée (ip route / hostname -I)"

# gateway (route /loki uniquement) : mot de passe aléatoire, conservé aux re-runs
if [[ -f gateway/htpasswd ]]; then
  GW_CREATED=0
else
  GW_PASS="$(openssl rand -base64 18)"
  printf '%s\n' "vuls:$(openssl passwd -apr1 "$GW_PASS")" > gateway/htpasswd
  chmod 600 gateway/htpasswd
  GW_CREATED=1
fi

# Kuma admin : mot de passe aléatoire (nécessaire à l'init idempotente)
KUMA_PASS=""
GW_PASS_OLD=""
if [[ -f "$SECRETS_FILE" ]]; then
  KUMA_PASS="$(sed -n 's/^WT_KUMA_PASSWORD=//p' "$SECRETS_FILE" | head -n1)"
  GW_PASS_OLD="$(sed -n 's/^WATCHTOWER_LOKI_PASS=//p' "$SECRETS_FILE" | head -n1)"
fi
[[ -n "$KUMA_PASS" ]] || KUMA_PASS="$(openssl rand -base64 18)"
# Si la gateway existait déjà, le mot de passe clair est dans l'ancien fichier
# de secrets (il n'est PAS re-dérivable du hash) : on le conserve.
if [[ "$GW_CREATED" == "0" && -z "$GW_PASS_OLD" ]]; then
  die "gateway/htpasswd existe mais $SECRETS_FILE ne contient pas WATCHTOWER_LOKI_PASS — impossible de conserver le mot de passe gateway"
fi
GW_PASS_EFFECTIF="${GW_PASS:-$GW_PASS_OLD}"

# fichier secrets consolidé (jamais dans git)
{
  echo "# Watchtower hub — secrets (mode 600, hors git)"
  echo "# Générés par deploy/hub-deploy.sh le $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "WT_KUMA_URL=http://127.0.0.1:8793"
  echo "WT_KUMA_USER=admin"
  echo "WT_KUMA_PASSWORD=$KUMA_PASS"
  echo "# --- credentials à transmettre aux CIBLES à l'enrollment ---"
  echo "# (la cible ne parle qu'à l'enrollment + à la gateway /loki ;"
  echo "#  le serveur Vuls reste 127.0.0.1 côté hub, jamais dans ces secrets)"
  echo "WATCHTOWER_HUB=http://$HUB_IP:8790"
  echo "WATCHTOWER_LOKI_URL=http://$HUB_IP:8792/loki"
  echo "WATCHTOWER_LOKI_USER=vuls"
  echo "WATCHTOWER_LOKI_PASS=$GW_PASS_EFFECTIF"
} > "$SECRETS_FILE"
chmod 600 "$SECRETS_FILE"
log "secrets consolidés dans $SECRETS_FILE (mode 600)"

# --------------------------------------------------- 6. capteurs (compose)
# La DB CVE Vuls (~15 Go) est sur /data (LV dédié) — jamais sur le LV root :
# le download échoue en "no space left on device" sur / (6,7 Go).
if [[ "$IS_ROOT" == "1" ]]; then
  mkdir -p /data/watchtower/vuls-data
  # config.toml REQUIS par `vuls server` (sinon crash loop au démarrage —
  # config.Load error → ExitUsageError). Idempotent : le repo est la source
  # de vérité, re-copy à chaque run.
  cp -f "$WT_HOME/hub/vulns/config.toml" /data/watchtower/vuls-data/config.toml
fi
docker compose pull
docker compose up -d
# La gateway charge son htpasswd (copie) et sa config AU STARTUP : si le
# fichier a changé entre deux runs, il faut la relancer pour que l'auth
# suive (sinon les cibles gardent un 401 avec les nouveaux secrets).
docker compose restart gateway
log "capteurs lancés : loki(8794 local), kuma(8793 local), vuls(8791 local), gateway(8792 réseau)"

# attente santé Vuls : /health répond dès que le serveur est up — le
# téléchargement de la DB CVE (~15 Go) n'a lieu qu'au PREMIER SCAN
# (job detect.py), pas au boot.
for _ in $(seq 1 60); do
  curl -fsS http://127.0.0.1:8791/health >/dev/null 2>&1 && break
  sleep 1
done
if curl -fsS http://127.0.0.1:8791/health >/dev/null 2>&1; then
  log "Vuls server healthy"
else
  log "ATTENTION: Vuls pas healthy — voir: sudo docker logs --tail 20 wt-vuls (config.toml manquant = cause historique)"
fi
# attente santé Loki (1er boot lent : init tsdb + volumes)
for _ in $(seq 1 120); do
  curl -fsS http://127.0.0.1:8794/ready >/dev/null 2>&1 && break
  sleep 1
done
curl -fsS http://127.0.0.1:8794/ready >/dev/null 2>&1 || die "Loki non prêt"
log "Loki ready"

# attente santé Kuma (le boot peut prendre ~30 s)
for _ in $(seq 1 60); do
  curl -s -o /dev/null http://127.0.0.1:8793 && break
  sleep 1
done
curl -s -o /dev/null http://127.0.0.1:8793 || die "Kuma non prêt"
log "Kuma ready"

# ---------------------------------------------------------------- 7. Kuma
WT_KUMA_PASSWORD="$KUMA_PASS" enrollment/.venv/bin/python sensors/kuma-init.py || die "init Kuma échouée"

# ---------------------------------------------------------------- 8. systemd
# Synchronise la config des canaux d'alerte de l'.env Hermes vers
# $WT_HOME/hub/alert.env — le fichier que les unités d'alerte chargent
# (EnvironmentFile), sous l'utilisateur watchtower qui ne PEUT PAS lire
# l'.env Hermes (ProtectHome + droits). L'.env Hermes est la source.
#   email (primaire) : les MÊMES balises EMAIL_* que l'infra email de
#     Hermes (pas de duplication SMTP) + WATCHTOWER_*_TO (destinataires).
#   Matrix (repli, D21) : MATRIX_URL/USER/PASSWORD/ROOM.
sync_alert_env() {
  local src="${WATCHTOWER_HERMES_ENV:-/home/hermes/.hermes/.env}"
  local dst="$WT_HOME/hub/alert.env"
  local k v q sq
  sq="'"
  {
    echo "# Watchtower hub — alertes : email (EMAIL_*) + repli Matrix (MATRIX_*) — 600 watchtower:watchtower, hors git"
    echo "# Synchronisé par hub-deploy.sh depuis : $src"
    echo "# (mis à jour le $(date -u +%Y-%m-%dT%H:%M:%SZ)) — remplir l'.env Hermes puis re-déployer"
    for k in EMAIL_SMTP_HOST EMAIL_SMTP_PORT EMAIL_ADDRESS EMAIL_PASSWORD \
             WATCHTOWER_ALERT_TO WATCHTOWER_CRITICAL_TO \
             MATRIX_URL MATRIX_USER MATRIX_PASSWORD MATRIX_ROOM; do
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
  install -m 644 "$WT_HOME/deploy/systemd/watchtower-enrollment.service" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/watchtower-digest.service" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/watchtower-digest.timer" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/watchtower-vulns-detect.service" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/watchtower-vulns-detect.timer" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/watchtower-retention.service" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/watchtower-retention.timer" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/watchtower-analyze.service" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/watchtower-analyze.timer" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/watchtower-alert.service" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/watchtower-alert.timer" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/watchtower-disk-alert.service" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/watchtower-disk-alert.timer" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/watchtower-report-mail.service" /etc/systemd/system/
  install -m 644 "$WT_HOME/deploy/systemd/watchtower-report-mail.timer" /etc/systemd/system/
  chown -R "$WT_USER:$WT_USER" "$WT_HOME/hub/data" "$WT_HOME/hub/enrollment/.venv"
  systemctl daemon-reload
  systemctl enable --now watchtower-enrollment.service
  systemctl enable --now watchtower-digest.timer
  systemctl enable --now watchtower-vulns-detect.timer
  systemctl enable --now watchtower-retention.timer
  systemctl enable --now watchtower-analyze.timer
  systemctl enable --now watchtower-alert.timer
  systemctl enable --now watchtower-disk-alert.timer
  systemctl enable --now watchtower-report-mail.timer
  # enable --now ne fait RIEN si le service tourne déjà : un deploy qui
  # change le code (hub/) ou une unité doit donc redémarrer les unités, sinon
  # l'ancien code reste en mémoire et le repo diverge du live.
  systemctl restart watchtower-enrollment.service
  systemctl restart watchtower-digest.timer watchtower-vulns-detect.timer watchtower-retention.timer watchtower-analyze.timer
  systemctl restart watchtower-alert.timer watchtower-disk-alert.timer watchtower-report-mail.timer
  sleep 2
else
  log "mode non-root : unités systemd non installées (enrollment/digest/vulns-detect/retention/analyze/alert/disk-alert/report-mail)"
fi

# ---------------------------------------------------------------- 9. smoke
fail=0
if [[ "$IS_ROOT" == "1" ]]; then
  curl -fsS http://127.0.0.1:8790/inventory >/dev/null 2>&1 \
    && log "smoke: enrollment OK (8790)" || { log "smoke: enrollment KO"; fail=1; }
else
  log "smoke: enrollment ignoré (mode non-root, service systemd non actif)"
fi
code="$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:8792/loki/loki/api/v1/push)"
[[ "$code" == "401" ]] && log "smoke: gateway OK (401 sans creds, /loki)" || { log "smoke: gateway KO (reçu $code)"; fail=1; }
curl -fsS http://127.0.0.1:8794/ready >/dev/null 2>&1 \
  && log "smoke: loki OK (8794 local)" || { log "smoke: loki KO"; fail=1; }
curl -fsS http://127.0.0.1:8793 >/dev/null 2>&1 \
  && log "smoke: kuma OK (8793 local)" || { log "smoke: kuma KO"; fail=1; }
if [[ "$IS_ROOT" == "1" ]]; then
  systemctl is-active --quiet watchtower-enrollment && log "smoke: service enrollment actif" || { log "smoke: service enrollment inactif"; fail=1; }
  systemctl is-active --quiet watchtower-digest.timer && log "smoke: timer digest actif" || { log "smoke: timer digest inactif"; fail=1; }
  systemctl is-active --quiet watchtower-vulns-detect.timer && log "smoke: timer vulns-detect actif" || { log "smoke: timer vulns-detect inactif"; fail=1; }
  systemctl is-active --quiet watchtower-retention.timer && log "smoke: timer retention actif" || { log "smoke: timer retention inactif"; fail=1; }
  systemctl is-active --quiet watchtower-alert.timer && log "smoke: timer alert (CVE email) actif" || { log "smoke: timer alert inactif"; fail=1; }
  systemctl is-active --quiet watchtower-disk-alert.timer && log "smoke: timer disk-alert actif" || { log "smoke: timer disk-alert inactif"; fail=1; }
  systemctl is-active --quiet watchtower-report-mail.timer && log "smoke: timer report-mail actif" || { log "smoke: timer report-mail inactif"; fail=1; }
fi

[[ "$fail" == "0" ]] || die "smoke tests en échec"

cat <<EOF
$(printf '━%.0s' $(seq 1 60))
 Watchtower hub déployé sur $HUB_IP

 Portails (réseau labo) :
   http://$HUB_IP:8790   enrollment / ingestion (token par cible)
   http://$HUB_IP:8792   gateway cibles (auth basic) — /loki uniquement
 Local hub :
   127.0.0.1:8793 kuma · 127.0.0.1:8794 loki · 127.0.0.1:8791 vuls

 Prochaines étapes :
   1. Récupérer les secrets :  cat $SECRETS_FILE
   2. Sur chaque cible IGBMC — mode principal, bootstrap one-shot
      (copier/coller sur la cible, un seul sudo) :
        bash client/watchtower-bootstrap.sh
      ou variante hub→cible :
        ssh <user>@<cible> 'bash -s' < client/watchtower-bootstrap.sh
      → approval côté hub :  curl http://127.0.0.1:8790/pending
        puis POST /enroll/<id>/approve
   3. L'acteur (Hermes) :
        hub/enrollment/.venv/bin/python hub/report/actor.py report \\
          --data-dir hub/data --kuma-url http://127.0.0.1:8793 \\
          --kuma-key <WT_KUMA_API_KEY>
   4. Rétention : timer watchtower-retention (horaire) + purge à chaque
      push (WATCHTOWER_RETENTION_DAYS, défaut 7 j, aligné Loki).
$(printf '━%.0s' $(seq 1 60))
EOF
