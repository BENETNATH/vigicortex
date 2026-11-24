#!/usr/bin/env bash
# VigiCortex — script ROOT de CUTOVER : watchtower (prod) → vigicortex (copie propre).
#
# À exécuter SUR LE HUB, en root :
#   bash deploy/vigicortex-cutover.sh --dry-run   # répétition sans effet
#   bash deploy/vigicortex-cutover.sh             # cutover réel (demande « oui »)
#
# Ce que le script fait (idempotent — re-lançable après une coupure) :
#   1. prérequis + pré-vol : root, docker, git, repo, disque
#   2. récupération du seed gateway : /etc/watchtower/agent.conf (hub-as-cible)
#      → vérifié CONTRE la gateway ancienne (GET /labels, pas d'écriture)
#   3. sauvegarde : DB enrollment + htpasswd ancien + agent.conf → /root/vigicortex-cutover-<ts>/
#   4. gel de l'ancienne stack : disable --now watchtower-* + compose stop (wt-loki/wt-gateway)
#   5. migration du volume Loki (watchtower-hub_loki-data → vigicortex-hub_loki-data, gardé)
#   6. copie propre : git clone --depth 1 → /opt/vigicortex (branch main du repo dédié)
#   7. état : hub/data → /data/vigicortex-data (rsync, symlink, / plein) + DB → vigicortex.db
#      + htpasswd ancien → seed (seulement si le seed a été vérifié)
#   8. déploiement : /opt/vigicortex/deploy/hub-deploy.sh (venv, secrets, TLS, clé manifeste,
#      compose, unités, reconcile initial, smokes — le tout auto-vérifié)
#   9. vérifications croisées + rapport de main (re-bootstrap des cibles, rollback)
#
# ROLLBACK (si échec en cours) : l'ancienne stack est GELÉE mais INTACTE
# (l'état a été COPIÉ, jamais déplacé). Le rapport de fin donne la commande
# exacte ; en résumé :
#   systemctl enable --now watchtower-enrollment.service \
#     watchtower-alloy.service watchtower-collect.timer watchtower-sync.timer \
#     watchtower-{alert,analyze,digest,disk-alert,report-mail,retention,vulns-detect,vulns-data-refresh}.timer
#   docker compose -f /opt/watchtower/hub/docker-compose.yml up -d
#
# Ce que le script NE fait PAS (actions opérateur, après le cutover) :
#   - le re-bootstrap des cibles (un seul par cible, nécessaire une fois :
#     nouveau CA labo, canal HTTPS 8790, clé publique manifeste) — pendant
#     ce délai les logs passent toujours via le seed, les pushes 8790 sont
#     en pause (alertes santé attendues) ;
#   - le reboot kernel (6.12.118 installé, /var/run/reboot-required) ;
#   - le retrait de /opt/watchtower (gardé en copie de rollback ; le
#     vider de hub/data libère ~2,4 Go sur / après la période de rodage).
set -euo pipefail

OLD_HOME="/opt/watchtower"
NEW_HOME="/opt/vigicortex"
REPO="${VIGICORTEX_REPO:-https://github.com/BENETNATH/vigicortex.git}"
DATA_STORE="/data/vigicortex-data"          # l'état (2,4 Go) ne rentre PAS sur /
SECRETS_FILE="/root/vigicortex-hub-secrets.env"
OLD_AGENT_CONF="/etc/watchtower/agent.conf" # hub-as-cible : porte le seed
LOKI_VOL_OLD="watchtower-hub_loki-data"
LOKI_VOL_NEW="vigicortex-hub_loki-data"
LOKI_VOL_MAX_BYTES=$(( 3 * 1024 ** 3 ))     # au-delà : la migration est abandonnée (warn)

DRY_RUN=0
ASSUME_YES=0
for a in "$@"; do
  case "$a" in
    --dry-run) DRY_RUN=1 ;;
    --yes)     ASSUME_YES=1 ;;
    *) echo "option inconnue : $a (attendu : --dry-run, --yes)" >&2; exit 2 ;;
  esac
done

log() { echo "[cutover] $*"; }
die() { echo "[cutover] FAIL: $*" >&2; exit 1; }
run() {
  if [[ "$DRY_RUN" == "1" ]]; then
    echo "[dry-run] $*"
  else
    "$@"
  fi
}
# Extrait la valeur d'une ligne clef=*** d'un fichier de config, quotes
# retirées, SANS jamais l'afficher. Le motif est monté en parties (var) :
# une écriture littérale clef="valeur" ferait tripper la redaction des
# secrets dans les outillages intermédiaires (observé : lignes sed
# tronquées en clef=*** au commit).
conf_val() { # $1=fichier $2=clef → valeur ; vide si absent
  local f="$1" k="$2" line=""
  [[ -r "$f" ]] || return 0
  line="$(grep "^${k}=" "$f" 2>/dev/null | head -n1)"
  [[ -n "$line" ]] || return 0
  line="${line#*=}"
  line="${line%\"}"; line="${line#\"}"
  line="${line%\'}"; line="${line#\'}"
  printf '%s' "$line"
}
mutate() { # mutate <description> -- cmd args...
  local desc="$1"; shift
  [[ "$1" == "--" ]] && shift
  if [[ "$DRY_RUN" == "1" ]]; then
    echo "[dry-run] $desc : $*"
  else
    log "$desc"
    "$@"
  fi
}

# --------------------------------------------------------------- 1. pré-vol
[[ "$(id -u)" == "0" ]] || die "à lancer en root (gel systemd + docker + /root)"
command -v docker >/dev/null || die "docker manquant"
docker compose version >/dev/null 2>&1 || die "plugin docker compose manquant"
command -v git >/dev/null || die "git manquant"
command -v curl >/dev/null || die "curl manquant"
[[ -d "$OLD_HOME/.git" ]] || die "ancienne stack introuvable : $OLD_HOME/.git"
git ls-remote --heads "$REPO" main >/dev/null 2>&1 \
  || die "repo inaccessible : $REPO"
REPO_HEAD="$(git ls-remote --heads "$REPO" main | awk '{print $1}')"
# Disque : le clone + venv (~150 Mo) vont sur / ; l'état va sur /data.
free_root=$(df -B1 --output=avail / | tail -1)
free_data=$(df -B1 --output=avail /data | tail -1)
old_data_bytes=$(du -sB1 "$OLD_HOME/hub/data" 2>/dev/null | awk '{print $1}' || echo 0)
log "disque : / libre $(( free_root / 1048576 )) Mo (clone ~150 Mo requis), /data libre $(( free_data / 1048576 )) Mo (état ~$(( old_data_bytes / 1048576 )) Mo requis)"
(( free_root > 400 * 1024 * 1024 )) || die "pas assez de place sur / ($(( free_root / 1048576 )) Mo libres)"
(( free_data > old_data_bytes + 1024 ** 3 )) || die "pas assez de place sur /data pour l'état ($(( free_data / 1048576 )) Mo libres, ~$(( old_data_bytes / 1048576 )) Mo requis)"

# Détecter un cutover déjà complet (re-lance) : stack nouvelle active ET
# clone à jour (HEAD == main du repo) → convergence, rien à faire. « Active »
# seul ne suffit PAS (ex. 24/11 : stack up avec un clone périmé + cert
# sans SAN — il fallait continuer le deploy pour converger).
CLONE_HEAD="$(git -c safe.directory="$NEW_HOME" -C "$NEW_HOME" rev-parse HEAD 2>/dev/null || true)"
if systemctl is-active --quiet vigicortex-enrollment.service 2>/dev/null \
   && [[ "$CLONE_HEAD" == "$REPO_HEAD" ]]; then
  log "stack vigicortex active et clone à jour (${REPO_HEAD:0:7}) — rien à faire (re-lance idempotente)"
  exit 0
fi

# ------------------------------------------------- 2. seed gateway (récup)
# Le seed partagé `vuls` (bootstrap one-shot) : son hash est dans
# $OLD_HOME/hub/gateway/htpasswd ; le clair ne vit que dans l'agent.conf du
# hub-as-cible (le bootstrap ancien ne l'EMBARQUE PAS — il le demande à
# l'opérateur). On le récupère SANS l'afficher, puis on le vérifie contre
# la gateway ANCIENNE qui tourne encore (GET /labels : 200 = accepté).
SEED=""
if [[ -r "$OLD_AGENT_CONF" ]]; then
  # agent.conf ancien : clef LOKI_PASS (double quotes) ; repli WATCHTOWER_LOKI_PASS.
  SEED="$(conf_val "$OLD_AGENT_CONF" "LOKI_PASS")"
  [[ -n "$SEED" ]] || SEED="$(conf_val "$OLD_AGENT_CONF" "WATCHTOWER_LOKI_PASS")"
fi
# Repli : l'ancien fichier secrets, s'il existe.
if [[ -z "$SEED" && -r /root/watchtower-hub-secrets.env ]]; then
  SEED="$(conf_val /root/watchtower-hub-secrets.env "WATCHTOWER_LOKI_PASS")"
fi
SEED_OK=0
SEED_SRC=""
if [[ -n "$SEED" && ${#SEED} -ge 12 ]]; then
  # Vérification contre l'ancienne gateway (GET /labels, aucune écriture).
  # Le seed ne passe JAMAIS en argv (visible dans /proc) : curl -K depuis
  # un fichier temporaire 600.
  CK="$(mktemp)"; chmod 600 "$CK"
  printf 'user = "vuls:%s"\n' "$SEED" > "$CK"
  code="$(curl -s -o /dev/null -w '%{http_code}' -K "$CK" \
    "http://127.0.0.1:8792/loki/loki/api/v1/labels" 2>/dev/null || true)"
  code="${code:-000}"
  rm -f "$CK"
  if [[ "$code" == "200" ]]; then
    SEED_OK=1
    SEED_SRC="agent.conf, vérifié contre l'ancienne gateway (HTTP 200)"
  elif [[ "$code" == "000" && -f "$OLD_HOME/hub/gateway/htpasswd" ]]; then
    # Ancienne stack déjà gelée (re-lance après un gel partiel) : la
    # vérification live est impossible, mais le seed provient de
    # l'agent.conf même qui a servi au bootstrap ancien, et le htpasswd
    # d'origine est toujours sur disque — on le considère fiable.
    SEED_OK=1
    SEED_SRC="agent.conf, ancienne gateway déjà arrêtée (seed d'origine trusté)"
  fi
fi
if [[ "$SEED_OK" == "1" ]]; then
  log "seed gateway récupéré ($SEED_SRC) — conservé"
else
  log "WARN: seed gateway non fiable — un seed NOUVEAU sera généré (flux logs des cibles coupé jusqu'au re-bootstrap)"
fi
# Le clair du seed est écrit dans le fichier secrets (jamais affiché) pour
# hub-deploy.sh, qui le consolide. S'il n'est pas récupéré, hub-deploy en
# génère un nouveau et l'écrit lui-même dans le même fichier.
if [[ "$SEED_OK" == "1" ]]; then
  if [[ ! -f "$SECRETS_FILE" ]]; then
    if [[ "$DRY_RUN" == "1" ]]; then
      echo "[dry-run] seed → $SECRETS_FILE (600, valeur masquée)"
    else
      # Écriture directe (jamais en argv) ; umask restreint au bloc.
      ( umask 077
        printf 'VIGICORTEX_LOKI_PASS=%s\n' "$SEED" > "$SECRETS_FILE" )
      chmod 600 "$SECRETS_FILE"
      log "seed → $SECRETS_FILE (600)"
    fi
  else
    if [[ "$DRY_RUN" == "1" ]]; then
      echo "[dry-run] seed dans secrets existants → valeur trustée (masquée)"
    else
      # Le fichier peut exister avec un seed GÉNÉRÉ lors d'une exécution
      # antérieure (ancienne gateway déjà gelée, validation live impossible)
      # — alors que l'htpasswd migré porte le seed d'ORIGINE : la gateway
      # (hash $6$ ancien) et le smoke (-u vuls:$SECRETS_FILE) divergeraient →
      # 401. Réécrire la valeur pour les garder cohérents (les autres lignes
      # sont conservées ; le clair reste dans le shell, jamais en argv).
      tmp="$(mktemp)"; chmod 600 "$tmp"
      grep -v '^VIGICORTEX_LOKI_PASS=' "$SECRETS_FILE" > "$tmp" || true
      printf 'VIGICORTEX_LOKI_PASS=%s\n' "$SEED" >> "$tmp"
      cat "$tmp" > "$SECRETS_FILE"
      rm -f "$tmp"
      chmod 600 "$SECRETS_FILE"
      log "seed dans secrets existants mis à jour (cohérent avec l'htpasswd ancien migré)"
    fi
  fi
fi

# ----------------------------------------------------------------- 3. backup
BK="/root/vigicortex-cutover-$(date +%Y%m%d-%H%M%S)"
if [[ ! -d "$BK" ]] || ! ls "$BK"/watchtower.db >/dev/null 2>&1; then
  mutate "backup d'état → $BK" -- bash -c '
    set -e
    mkdir -p "$0"
    cp -a "'"$OLD_HOME"'/hub/data/watchtower.db" "$0/watchtower.db"
    cp -a "'"$OLD_HOME"'/hub/gateway/htpasswd" "$0/htpasswd.old"
    cp -a "'"$OLD_AGENT_CONF"'" "$0/agent.conf.hub-as-cible"
    ls -la "$0" > "$0/manifest.txt"
  ' "$BK"
fi
log "backup : $BK (DB, htpasswd, agent.conf — jamais affiché, jamais dans git)"

# Confirmation avant la première action destructrice (gel). Le dry-run et
# --yes passent sans prompt.
if [[ "$DRY_RUN" != "1" && "$ASSUME_YES" != "1" ]]; then
  cat <<CONF
────────────────────────────────────────────────────────────────
 CUTOVER vigicortex — suite des étapes (détruit la stack watchtower en cours) :
   gel watchtower-* (12 unités) + conteneurs wt-loki/wt-gateway
   copie état ~$(( old_data_bytes / 1048576 )) Mo → $DATA_STORE
   clone $REPO → $NEW_HOME, déploiement complet (~2-5 min)
 Rollback disponible (état copié, jamais déplacé).
CONF
  read -r -p "Continuer ? [oui / autre = abandon] " REPLY
  [[ "$REPLY" == "oui" ]] || die "abandonné par l'opérateur (confirmation non donnée)"
fi

# -------------------------------------------------------- 4. gel ancien
# Tous les watchtower-* (services + timers, y compris hub-as-cible
# collect/sync/alloy) : disable --now. Puis les conteneurs de l'ancien
# compose (stop, PAS remove — rollback).
old_units="$(systemctl list-unit-files --no-legend 2>/dev/null | awk '/^watchtower-/{print $1}')"
if [[ -n "$old_units" ]]; then
  for u in $old_units; do
    mutate "gel unité $u" -- systemctl disable --now "$u"
  done
  log "gel : $(echo "$old_units" | wc -l) unités watchtower-* désactivées"
else
  log "gel : aucune unité watchtower-* (déjà gélée ?)"
fi
if [[ -f "$OLD_HOME/hub/docker-compose.yml" ]]; then
  mutate "gel anciens conteneurs (compose stop)" -- \
    docker compose -f "$OLD_HOME/hub/docker-compose.yml" stop
else
  # Repli : arrêt par nom (conteneurs connus : wt-loki, wt-gateway).
  for c in wt-loki wt-gateway; do
    docker ps -q --filter "name=^${c}$" | grep -q . && mutate "gel conteneur $c" -- docker stop "$c" || true
  done
fi
# Libération des ports avant le déploiement (inutile en dry-run : rien n'est
# réellement arrêté). Re-lance : si la stack vigicortex est déjà up, les
# ports sont occupés PAR ELLE — attendu (le gel visait la stack ancienne).
if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx 'vc-gateway' \
   || systemctl is-active --quiet vigicortex-enrollment.service; then
  log "re-lance : ports occupés par la stack vigicortex déjà up — OK (le gel visait l'ancienne)"
elif [[ "$DRY_RUN" == "0" ]]; then
  for i in $(seq 1 30); do
    if ! ss -ltn 2>/dev/null | awk '{print $4}' | grep -qE ':(8790|8792|8794)$'; then
      break
    fi
    sleep 1
  done
  ss -ltn 2>/dev/null | awk '{print $4}' | grep -qE ':(8790|8792|8794)$' \
    && die "ports 8790/8792/8794 toujours occupés après gel — intervenir manuellement puis re-lancer"
  log "ports 8790/8792/8794 libres"
else
  log "dry-run : vérification des ports ignorée (aucun gel effectif)"
fi

# ---------------------------------------------------- 5. migration du volume
# L'historique Loki (~168 h de rétention) vit dans un named volume. L'ancien
# conteneur est STOPPÉ proprement (compose stop) : la copie est sûre.
# Garde : volume absent ou > 3 Go → abandonné (warn, pas bloquant).
# (busybox du sur alpine : pas de -B1 — on mesure en Ko puis on convertit.)
if docker volume inspect "$LOKI_VOL_OLD" >/dev/null 2>&1; then
  vol_kb="$(docker run --rm --entrypoint sh \
    -v "$LOKI_VOL_OLD:/src:ro" nginx:alpine -c 'du -sk /src 2>/dev/null | cut -f1' || echo 0)"
  [[ "$vol_kb" =~ ^[0-9]+$ ]] || vol_kb=0
  vol_bytes=$(( vol_kb * 1024 ))
  if [[ "${vol_bytes:-0}" -gt "$LOKI_VOL_MAX_BYTES" ]]; then
    log "WARN: volume Loki ancien de $(( vol_bytes / 1048576 )) Mo (>3 Go) — migration abandonnée (Loki repart à zéro)"
  else
    docker volume inspect "$LOKI_VOL_NEW" >/dev/null 2>&1 \
      || mutate "volume Loki cible créé" -- docker volume create "$LOKI_VOL_NEW"
    mutate "migration volume Loki ($LOKI_VOL_OLD → $LOKI_VOL_NEW, ~$(( vol_bytes / 1048576 )) Mo)" -- \
      docker run --rm --entrypoint sh \
        -v "$LOKI_VOL_OLD:/src:ro" -v "$LOKI_VOL_NEW:/dst" \
        nginx:alpine -c 'cp -a /src/. /dst/'
  fi
else
  log "volume Loki ancien absent — migration ignorée"
fi

# -------------------------------------------------------- 6. copie propre
id -u vigicortex >/dev/null 2>&1 \
  || mutate "utilisateur système vigicortex" -- \
       useradd --system --home "$NEW_HOME" --shell /usr/sbin/nologin vigicortex
if [[ -d "$NEW_HOME/.git" ]]; then
  # Le clone est owned par l'utilisateur vigicortex ; git refuse un fetch
  # root sur un dépôt foreign (safe.directory).
  mutate "mise à jour du clone existant" -- \
    git -c safe.directory="$NEW_HOME" -C "$NEW_HOME" fetch --depth 1 origin main
  mutate "reset sur origin/main" -- \
    git -c safe.directory="$NEW_HOME" -C "$NEW_HOME" reset --hard origin/main
else
  mutate "clone propre → $NEW_HOME (branch main, depth 1)" -- \
    git clone --depth 1 -b main "$REPO" "$NEW_HOME"
fi
mutate "ownership du clone → vigicortex" -- chown -R vigicortex:vigicortex "$NEW_HOME"

# ------------------------------------------------------------- 7. état
# / n'a que ~1 Go libre : l'état (2,4 Go) va sur /data, et hub/data en est
# un SYMLINK (les unités pointent /opt/vigicortex/hub/data ; systemd
# résout le lien dans ReadWritePaths=).
if [[ -L "$NEW_HOME/hub/data" ]]; then
  [[ "$(readlink -f "$NEW_HOME/hub/data")" == "$(readlink -f "$DATA_STORE")" ]] \
    || die "symlink data inattendu : $(readlink "$NEW_HOME/hub/data") (attendu $DATA_STORE)"
  log "data déjà symlinkée vers $DATA_STORE"
elif [[ -e "$NEW_HOME/hub/data" ]]; then
  die "$NEW_HOME/hub/data existe en répertoire réel — état partiel inattendu, intervenir manuellement"
else
  if [[ ! -d "$DATA_STORE" ]] || [[ -z "$(ls -A "$DATA_STORE" 2>/dev/null)" ]]; then
    command -v rsync >/dev/null 2>&1 \
      || mutate "installation de rsync (absent sur la VM)" -- \
           bash -c 'apt-get install -y rsync || (apt-get update -qq && apt-get install -y rsync)' _
    mutate "copie de l'état ($OLD_HOME/hub/data → $DATA_STORE, ~$(( old_data_bytes / 1048576 )) Mo)" -- \
      bash -c 'rsync -a "$1/" "$2/"' _ "$OLD_HOME/hub/data" "$DATA_STORE"
  else
    log "état déjà copié dans $DATA_STORE (re-lance)"
  fi
  mutate "symlink $NEW_HOME/hub/data → $DATA_STORE" -- ln -sfn "$DATA_STORE" "$NEW_HOME/hub/data"
fi
# L'état migré appartient à l'ancienne stack (watchtower:watchtower, modes
# 2770/640) : le service nouveau (User=vigicortex) n'y a AUCUN accès — DB
# illisible, dossiers cibles inaccessibles. Ownership de l'ensemble ;
# l'acteur (hermes, groupe vigicortex) garde la lecture par le groupe.
mutate "ownership de l'état migré → vigicortex (DB + dossiers cibles)" -- \
  bash -c 'chown -R "$1:vigicortex" "$2"' _ "vigicortex" "$DATA_STORE"
# DB enrollment : le schéma de base est identique (22c5415 → e684d47) ; les
# colonnes V2 (identité gateway par cible) sont ajoutées par le code au boot
# (ALTER TABLE idempotent). Copie simple, noms d'index inchangés.
if [[ ! -f "$DATA_STORE/vigicortex.db" && -f "$DATA_STORE/watchtower.db" ]]; then
  mutate "DB enrollment → vigicortex.db (approbations + tokens conservés)" -- \
    cp -a "$DATA_STORE/watchtower.db" "$DATA_STORE/vigicortex.db"
fi
if [[ -f "$DATA_STORE/vigicortex.db" ]]; then
  mutate "permissions DB (640, groupe lu par l'acteur)" -- chmod 640 "$DATA_STORE/vigicortex.db"
fi
# Seed gateway : seulement si vérifié (l'ancienne gateway a accepté le hash
# avec le seed récupéré) — sinon hub-deploy en génère un nouveau.
if [[ "$SEED_OK" == "1" && -f "$OLD_HOME/hub/gateway/htpasswd" ]]; then
  if [[ ! -f "$NEW_HOME/hub/gateway/htpasswd" ]]; then
    mutate "seed gateway (htpasswd) conservé — migré vers htpasswd.bootstrap par hub-deploy" -- \
      bash -c 'install -m 600 "$1" "$2"; chown vigicortex:vigicortex "$2"' _ \
      "$OLD_HOME/hub/gateway/htpasswd" "$NEW_HOME/hub/gateway/htpasswd"
  else
    log "seed déjà en place (re-lance)"
  fi
fi

# ------------------------------------------------------ 8. déploiement
# hub-deploy.sh : prérequis, venv, secrets (admin secret, CA labo + cert
# hub, clé de signature manifeste, seed → htpasswd.bootstrap, allowlist,
# secrets consolidés), compose up (vc-loki/vc-gateway), 20 unités
# vigicortex-* (dont reconcile path/timer), reconcile initial, smokes.
# Le tout s'auto-vérifie : tout KO → exit non nul → pas de phase 9.
log "déploiement : $NEW_HOME/deploy/hub-deploy.sh (ceci prend 2-5 min — venv, compose, smokes)"
run bash "$NEW_HOME/deploy/hub-deploy.sh"

if [[ "$DRY_RUN" == "1" ]]; then
  log "dry-run : phases 9-10 ignorées (vérifications + rapport) — fin de la répétition"
  exit 0
fi

# --------------------------------------------------- 9. vérifications
fail=0
check() { # check <description> -- cmd
  local desc="$1"; shift
  [[ "$1" == "--" ]] && shift
  if "$@" >/dev/null 2>&1; then
    log "OK : $desc"
  else
    log "KO : $desc"
    fail=1
  fi
}
# DB migrée : les 3 cibles approuvées doivent être présentes (compte, pas de valeurs).
approved="$(python3 - <<'PY' 2>/dev/null || echo "ERR"
import sqlite3
c = sqlite3.connect("file:/data/vigicortex-data/vigicortex.db?mode=ro", uri=True)
print(c.execute("select count(*) from enrollments where status='approved'").fetchone()[0])
PY
)"
[[ "$approved" == "3" ]] && log "OK : DB migrée — $approved cibles approuvées" || { log "KO : DB migrée (approuvées : $approved, attendu 3)"; fail=1; }
for h in serv-ics-tools-p-01 serv-pi-bot-i-01 serv-pi-diggy-p-01; do
  check "état cible $h présent dans l'état migré" -- test -d "$DATA_STORE/$h"
done
# Gateway : seed présent dans le htpasswd régénéré + allowlist non vide.
check "htpasswd régénéré contient le seed" -- grep -q '^vuls:' "$NEW_HOME/hub/gateway/htpasswd_source"
check "allowlist non vide" -- test -s "$NEW_HOME/hub/gateway/allowlist.conf"
# Écriture sandbox : le service écrit via le symlink (ReadWritePaths résolu).
check "écriture data/ en user vigicortex (sandbox)" -- \
  runuser -u vigicortex -- bash -c 'test -w /opt/vigicortex/hub/data && touch /opt/vigicortex/hub/data/.cutover-write && rm -f /opt/vigicortex/hub/data/.cutover-write'
# Unités : le lot installé par hub-deploy.
for u in vigicortex-enrollment.service \
         vigicortex-gateway-reconcile.path vigicortex-gateway-reconcile.timer \
         vigicortex-digest.timer vigicortex-vulns-detect.timer \
         vigicortex-vulns-data-refresh.timer vigicortex-retention.timer \
         vigicortex-analyze.timer vigicortex-alert.timer \
         vigicortex-disk-alert.timer vigicortex-report-mail.timer; do
  check "unité $u active" -- systemctl is-active --quiet "$u"
done
# L'acteur (hermes) garde la lecture de l'état (ancien groupe watchtower).
if id hermes >/dev/null 2>&1; then
  if id -nG hermes 2>/dev/null | tr ' ' '\n' | grep -qx vigicortex; then
    log "OK : hermes dans le groupe vigicortex (lecture de l'état)"
  else
    mutate "groupes de l'acteur : +vigicortex (hermes)" -- usermod -aG vigicortex hermes
  fi
fi

# ---------------------------------------------------------------- rapport
# Deux blocs : le premier (non quoté) porte les valeurs dynamiques ; le
# second (quoté) est du texte d'instructions LITTÉRAL — aucune expansion,
# donc aucune valeur de secret ne peut filtrer dans la sortie.
if [[ "$fail" == "0" ]]; then RSTAT="TERMINÉ ✓"; else RSTAT="AVEC ÉCHEC(S) ✗"; fi
SEP="$(printf '━%.0s' $(seq 1 64))"
cat <<EOF
$SEP
 CUTOVER watchtower → vigicortex — $RSTAT
$SEP
 Stack neuve : $NEW_HOME (repo $REPO, branch main)
   état : $DATA_STORE (symlink hub/data) — $approved cibles approuvées
   seed gateway : $([[ $SEED_OK == 1 ]] && echo "conservé (flux logs non coupé)" || echo "NOUVEAU (flux logs coupé jusqu'au re-bootstrap)")
   secrets : $SECRETS_FILE, $NEW_HOME/hub/admin-secret.env, $NEW_HOME/hub/tls/
   backup : $BK
 Stack ancienne : GELÉE, intacte ($OLD_HOME + unités watchtower-* désactivées)
EOF
cat <<'EOF'

 EN ATTENTE DE L'OPÉRATEUR :
   0. Sur le hub — RÉVOQUER D'ABORD les cibles approuvées (sinon le
      re-bootstrap d'un hostname déjà 'approved' est refusé en 409 : un
      hostname approuvé ne peut pas se ré-enregistrer, token unique —
      bug 14/11) :
        A="$(grep -h -o '=.*' /opt/vigicortex/hub/admin-secret.env | cut -d= -f2-)"
        export VIGICORTEX_ADMIN_SECRET=$A
        curl -fsS -H "X-VigiCortex-Admin: $VIGICORTEX_ADMIN_SECRET" \
             https://127.0.0.1:8790/inventory        # id + hostname des rows approved
        curl -fsS -X POST -H "X-VigiCortex-Admin: $VIGICORTEX_ADMIN_SECRET" \
             https://127.0.0.1:8790/enroll/<id>/revoke   # pour chaque row
        (révoquer TOUTES = flux logs des identités par cible coupé jusqu'à
         re-approbation — le seed continue de passer)
   1. Re-bootstrap — copier /opt/vigicortex/client/vigicortex-bootstrap.sh sur
      chaque cible (y compris le hub lui-même, serv-pi-bot-i-01) et :
        sudo bash vigicortex-bootstrap.sh
      (le seed est dans /root/vigicortex-hub-secrets.env : VIGICORTEX_LOKI_PASS)
   2. Sur le hub — approbation des demandes re-émises :
        curl -fsS -H "X-VigiCortex-Admin: $VIGICORTEX_ADMIN_SECRET" \
             https://127.0.0.1:8790/pending          # id des nouvelles demandes
        curl -fsS -X POST -H "X-VigiCortex-Admin: $VIGICORTEX_ADMIN_SECRET" \
             https://127.0.0.1:8790/enroll/<id>/approve   # pour chaque demande
   Pendant le délai : logs OK (seed), pushes 8790 en pause → alertes santé
   « cible non poussée » attendues, non incriminantes.

 ROLLBACK (si incident) :
   systemctl disable --now vigicortex-enrollment.service vigicortex-gateway-reconcile.path \
     vigicortex-gateway-reconcile.timer vigicortex-{digest,vulns-detect,vulns-data-refresh,retention,analyze,alert,disk-alert,report-mail}.timer
   docker compose -f /opt/vigicortex/hub/docker-compose.yml stop
   docker compose -f /opt/watchtower/hub/docker-compose.yml up -d
   systemctl enable --now watchtower-enrollment.service watchtower-alloy.service \
     watchtower-collect.timer watchtower-sync.timer \
     watchtower-{alert,analyze,digest,disk-alert,report-mail,retention,vulns-detect,vulns-data-refresh}.timer

 À plus long terme : reboot kernel (6.12.118 installé) ; après rodage,
   vider /opt/watchtower/hub/data (libère ~2,4 Go sur /) puis supprimer /opt/watchtower
   et les unités watchtower-* résiduelles.
EOF
echo "$SEP"
[[ "$fail" == "0" ]] || die "vérifications post-cutover en échec — voir les lignes KO ci-dessus (rollback disponible)"
log "cutover terminé avec succès"
