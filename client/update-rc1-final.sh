#!/usr/bin/env bash
# update-rc1-final.sh — cible 1 (serv-ics-tools-p-01)
# DERNIER pont manuel : dernière cible enrôlée avant l'auto-update. Après
# celui-ci, les cibles se mettent à jour toutes seules (watchtower-sync).
# Pour la cible déjà enrôlée AVANT le commit a1d6295 :
#   1. installe wt-genlogs + alloy/gen_alloy.py dans $CLIENT_DIR (à jour du repo) ;
#   2. crée $CONF_DIR/log-sources.conf (sélection de l'enrôlement) SI ABSENT —
#      un fichier déjà édité reste la source de vérité ;
#   3. régénère $CONF_DIR/alloy.hcl depuis l'instruction (module gen_alloy.py) ;
#   4. recharge l'Alloy si le service existe ;
#   5. installe la mise à jour auto du client (watchtower-sync.sh + unités
#      systemd, timer 15 min) et lance le premier sync.
# S'exécute en utilisateur normal : chaque op racine est un sudo explicite.
set -euo pipefail
log() { printf '[update-rc1] %s\n' "$*"; }

# SUDO surchargeable pour les tests sandbox : WATCHTOWER_SUDO vide = sans sudo
# (forme '-' : la valeur par défaut ne s'applique qu'en l'absence de variable, pas sur une valeur vide).
SUDO="${WATCHTOWER_SUDO-sudo}"
CLIENT_DIR="${WATCHTOWER_CLIENT_DIR:-/opt/watchtower/client}"
CONF_DIR="${WATCHTOWER_CONF_DIR:-/etc/watchtower}"
AGENT_CONF="$CONF_DIR/agent.conf"
ALLOY_HCL="$CONF_DIR/alloy.hcl"

# --- 1. agent.conf présent (enrôlement fait) + params Loki ---------------------
[ -r "$AGENT_CONF" ] || { log "ERREUR : $AGENT_CONF absent ou illisible — ce n'est pas l'utilisateur de l'enrôlement ?"; exit 1; }
# shellcheck disable=SC1090
source "$AGENT_CONF"
: "${LOKI_URL:?LOKI_URL manquant dans $AGENT_CONF}"
HOSTNAME_VAL="${HOSTNAME:-$(hostname 2>/dev/null || uname -n)}"

# --- 2. wt-genlogs + gen_alloy.py (embarqués — commit a1d6295) ------------------
$SUDO mkdir -p "$CLIENT_DIR/alloy"
$SUDO tee "$CLIENT_DIR/wt-genlogs" > /dev/null <<'WT_GENLOGS_EOF'
#!/usr/bin/env bash
# wt-genlogs — régénère alloy.hcl depuis log-sources.conf + recharge l'Alloy.
#
# Pour surveiller un répertoire de logs de plus, édite $CONF_DIR/log-sources.conf
# (une source par ligne) puis relance ce script :
#   sudo wt-genlogs
#
# Formats acceptés (une par ligne, '#' = commentaire) :
#   journal            -> journal systemd
#   /var/log/app/*.log -> fichier(s), GLOB ok
#   myapp:/var/log/app/*.log  -> idem + label Loki app="myapp"
#   docker:<conteneur> -> logs d'un conteneur docker
set -euo pipefail

CONF_DIR="${WATCHTOWER_CONF_DIR:-/etc/watchtower}"
CONF="$CONF_DIR/log-sources.conf"
AGENT_CONF="$CONF_DIR/agent.conf"
ALLOY_HCL="$CONF_DIR/alloy.hcl"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GEN="$HERE/alloy/gen_alloy.py"

[[ -f "$CONF" ]] || { echo "ERREUR : instruction absente : $CONF" >&2; exit 1; }
[[ -f "$GEN"  ]] || { echo "ERREUR : module gen_alloy.py absent : $GEN" >&2; exit 1; }

# host + params Loki depuis agent.conf (écrit à l'enrôlement)
[[ -f "$AGENT_CONF" ]] && . "$AGENT_CONF"
: "${LOKI_URL:?LOKI_URL manquant — agent.conf absent ou incomplet ($AGENT_CONF)}"
HOSTNAME="${HOSTNAME:-$(hostname)}"

# régénère alloy.hcl
python3 "$GEN" generate "$CONF" \
  --host "$HOSTNAME" --loki-url "$LOKI_URL" \
  ${LOKI_USER:+--loki-user "$LOKI_USER"} ${LOKI_PASS:+--loki-pass "$LOKI_PASS"} \
  > "$ALLOY_HCL"
echo "alloy.hcl régénéré depuis $CONF -> $ALLOY_HCL"

# recharge l'Alloy (root requis)
if command -v systemctl >/dev/null 2>&1; then
  if [[ "${EUID}" -ne 0 ]]; then
    echo "NOTE : rechargement de l'Alloy requis (sudo wt-genlogs) — alloy.hcl est prêt." >&2
  else
    systemctl restart watchtower-alloy
    echo "Alloy rechargé."
  fi
fi
WT_GENLOGS_EOF
$SUDO chmod 755 "$CLIENT_DIR/wt-genlogs"
$SUDO tee "$CLIENT_DIR/alloy/gen_alloy.py" > /dev/null <<'WT_GENALLOY_EOF'
#!/usr/bin/env python3
"""gen_alloy.py — génère la config Grafana Alloy (HCL) pour Watchtower.

Usage:
  gen_alloy.py parse <conf>          -> JSON des sources de logs
  gen_alloy.py generate <conf> --host H --loki-url U \
      [--loki-user U2] [--loki-pass P] -> config HCL

Format de conf (une source par ligne ; lignes vides et '#' ignorées) :
  journal            -> systemd journal
  docker:<name>      -> logs d'un conteneur docker
  <app>:<chemin>     -> fichier(s) de log, avec label app
  <chemin>           -> fichier(s) de log, sans label
"""
import argparse
import json


def parse_log_sources(text):
    """Parse le contenu d'un fichier de conf et retourne la liste des sources."""
    sources = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        if line == 'journal':
            sources.append({'kind': 'journal'})
        elif line.startswith('docker:'):
            sources.append({'kind': 'docker', 'name': line[len('docker:'):].strip()})
        elif ':' in line:
            app, path = line.split(':', 1)
            sources.append({'kind': 'file', 'path': path.strip(), 'app': app.strip()})
        else:
            sources.append({'kind': 'file', 'path': line, 'app': ''})
    return sources


def _file_block(name, paths, app):
    """Un bloc loki.source.file : targets [+ label app] -> hub."""
    targets = ',\n'.join('    {__path__ = "%s"}' % p for p in paths)
    labels = ''
    if app:
        labels = '  labels = { app = "%s" }\n' % app
    return (
        'loki.source.file "%s" {\n'
        '  targets = [\n'
        '%s\n'
        '  ]\n'
        '%s  forward_to = [loki.write.hub.receiver]\n'
        '}\n' % (name, targets, labels)
    )


def generate_alloy(sources, host, loki_url, loki_user, loki_pass):
    """Génère la config Alloy HCL : journal + fichiers (par app) + docker + write."""
    blocks = []

    if any(s['kind'] == 'journal' for s in sources):
        blocks.append(
            'loki.source.journal "journal" {\n'
            '  labels = { host = "%s" }\n'
            '  forward_to = [loki.write.hub.receiver]\n'
            '}\n' % host
        )

    files = [s for s in sources if s['kind'] == 'file']
    plain = [s for s in files if s['app'] == '']
    if plain:
        blocks.append(_file_block('files', [s['path'] for s in plain], None))

    apps = []
    for s in files:
        if s['app'] and s['app'] not in apps:
            apps.append(s['app'])
    for app in apps:
        paths = [s['path'] for s in files if s['app'] == app]
        blocks.append(_file_block(app, paths, app))

    docker = [s for s in sources if s['kind'] == 'docker']
    if docker:
        targets = ',\n'.join('    { name = "%s" }' % s['name'] for s in docker)
        blocks.append(
            'loki.source.docker "containers" {\n'
            '  host = "unix:///var/run/docker.sock"\n'
            '  labels = { host = "%s" }\n'
            '  targets = [\n'
            '%s\n'
            '  ]\n'
            '  forward_to = [loki.write.hub.receiver]\n'
            '}\n' % (host, targets)
        )

    blocks.append(
        'loki.write "hub" {\n'
        '  endpoint {\n'
        '    url = "%s/loki/api/v1/push"\n'
        '    basic_auth {\n'
        '      username = "%s"\n'
        '      password = "%s"\n'
        '    }\n'
        '  }\n'
        '  external_labels = { host = "%s" }\n'
        '}\n' % (loki_url, loki_user, loki_pass, host)
    )

    return '\n'.join(blocks)


def main():
    parser = argparse.ArgumentParser(
        description='Génère la config Grafana Alloy pour Watchtower.'
    )
    sub = parser.add_subparsers(dest='cmd', required=True)

    p_parse = sub.add_parser('parse', help='affiche les sources de logs en JSON')
    p_parse.add_argument('conf')

    p_gen = sub.add_parser('generate', help='génère la config Alloy HCL')
    p_gen.add_argument('conf')
    p_gen.add_argument('--host', required=True)
    p_gen.add_argument('--loki-url', required=True)
    p_gen.add_argument('--loki-user', default='')
    p_gen.add_argument('--loki-pass', default='')

    args = parser.parse_args()
    with open(args.conf, encoding='utf-8') as f:
        text = f.read()
    sources = parse_log_sources(text)

    if args.cmd == 'parse':
        print(json.dumps(sources, separators=(',', ':')))
    else:
        print(generate_alloy(sources, args.host, args.loki_url,
                             args.loki_user, args.loki_pass))


if __name__ == '__main__':
    main()
WT_GENALLOY_EOF
log "wt-genlogs + gen_alloy.py installés ($CLIENT_DIR/)"

# --- 3. log-sources.conf (création uniquement — ne jamais écraser un fichier édité)
if [ -f "$CONF_DIR/log-sources.conf" ]; then
  log "log-sources.conf présent — conservé (source de vérité)"
else
  $SUDO tee "$CONF_DIR/log-sources.conf" > /dev/null <<'WT_LOGS_EOF'
# Watchtower — sources de logs à surveiller (une par ligne ; # = commentaire)
#   journal            -> journal systemd
#   /chemin            -> fichier de log (GLOB ok : /var/log/app/*.log)
#   app:/chemin        -> idem + label Loki app="app"
#   docker:<conteneur> -> logs d'un conteneur docker
#
# Cible 1 (serv-ics-tools-p-01) — sélection de l'enrôlement.
journal
/var/log/alternatives.log
/var/log/dpkg.log
/var/log/fail2ban.log
/var/log/fontconfig.log
/var/log/vmware-network.1.log
/var/log/vmware-network.2.log
/var/log/vmware-network.3.log
/var/log/vmware-network.4.log
/var/log/vmware-network.5.log
/var/log/vmware-network.6.log
/var/log/vmware-network.7.log
/var/log/vmware-network.8.log
/var/log/vmware-network.9.log
/var/log/vmware-network.log
/var/log/vmware-vmsvc-root.1.log
/var/log/vmware-vmsvc-root.2.log
/var/log/vmware-vmsvc-root.3.log
/var/log/vmware-vmsvc-root.log
/var/log/vmware-vmtoolsd-root.log
docker:wordpress_temp-db-1
docker:wordpress_temp-wordpress-1
WT_LOGS_EOF
  $SUDO chmod 644 "$CONF_DIR/log-sources.conf"
  log "log-sources.conf créée ($CONF_DIR/)"
fi

# --- 4. régénération d'alloy.hcl (racine : le fichier porte le mot de passe gateway)
$SUDO bash -c '
  python3 "$0/alloy/gen_alloy.py" generate "$1/log-sources.conf" \
    --host "$2" --loki-url "$3" \
    ${4:+--loki-user "$4"} ${5:+--loki-pass "$5"} \
    > "$1/alloy.hcl"
  chmod 600 "$1/alloy.hcl"
' "$CLIENT_DIR" "$CONF_DIR" "$HOSTNAME_VAL" "$LOKI_URL" "${LOKI_USER:-}" "${LOKI_PASS:-}"
log "alloy.hcl régénéré depuis log-sources.conf ($ALLOY_HCL, mode 600)"

# --- 4. rechargement de l'Alloy (si le service existe) ---------------------------
if systemctl list-unit-files watchtower-alloy.service 2>/dev/null | grep -q '^watchtower-alloy.service'; then
  $SUDO systemctl restart watchtower-alloy
  log "Alloy rechargé."
else
  log "service watchtower-alloy absent — pas de rechargement (alloy.hcl est prêt)"
fi

n_sources=$($SUDO sed -e '/^#/d' -e '/^[[:space:]]*$/d' "$CONF_DIR/log-sources.conf" | wc -l)
$SUDO test -s "$ALLOY_HCL"
log "$n_sources source(s) dans log-sources.conf, alloy.hcl régénéré"

# --- 5. mise à jour auto du client (watchtower-sync + unités systemd) ------------
# Embarqué depuis le repo (byte-identique) : la cible tire ensuite son client
# du hub à chaque run du timer — plus de ponts manuels après celui-ci.
$SUDO tee "$CLIENT_DIR/watchtower-sync.sh" > /dev/null <<'WT_SYNC_EOF'
#!/usr/bin/env bash
# watchtower-sync.sh — cible : mise à jour automatique du client depuis le hub.
#
# Exécuté par le timer watchtower-sync (toutes les 15 min, root) :
#   1. GET $HUB/client/manifest  (Bearer token) — rev de l'arbre + sha/size/mode
#      par fichier ;
#   2. si rev == dernier rev appliqué -> rien à faire (zéro téléchargement) ;
#   3. sinon : téléchargement CHANGE-ONLY des fichiers nouveaux/modifiés,
#      vérification sha256 fichier par fichier, snapshot de l'arbre courant
#      dans $CONF_DIR/client-lastgood (rollback manuel), installation atomique
#      (tmp + mv : le script en cours d'exécution garde son propre inode),
#      suppression des fichiers sortis de l'arbre, écriture de l'état de sync
#      UNIQUEMENT après succès.
#
# Le hub reste push-only : cette cible ne fait que TIRER (aucune connexion
# entrante, le token est requis et l'arbre client ne contient aucun secret —
# les credentials vivent dans agent.conf, par cible).
#
# Une panne (hub injoignable, hash inattendu, fichier indisponible) est
# TOUJOURS non fatale : avertissement + nouvel essai au run suivant. Le push
# de données (watchtower-collect) est un service séparé et n'est jamais
# bloqué par un souci de sync.
#
# Sandbox/test : WATCHTOWER_CONF_DIR / WATCHTOWER_CLIENT_DIR redirigent les
# chemins ; le script ne demande jamais de mot de passe.
set -uo pipefail

log()  { printf '[wt-sync] %s\n' "$*"; }
warn() { printf '[wt-sync:warn] %s\n' "$*" >&2; }

CONF_DIR="${WATCHTOWER_CONF_DIR:-/etc/watchtower}"
CLIENT_DIR="${WATCHTOWER_CLIENT_DIR:-/opt/watchtower/client}"
AGENT_CONF="$CONF_DIR/agent.conf"
STATE="$CONF_DIR/client-sync.state"
LASTGOOD="$CONF_DIR/client-lastgood"
STAGE="$CONF_DIR/client-sync-stage"

[ -r "$AGENT_CONF" ] || { warn "agent.conf absent — sync ignoré (cible enrôlée ?)"; exit 0; }
# shellcheck disable=SC1090
source "$AGENT_CONF"
: "${HUB:?HUB manquant dans $AGENT_CONF}"
: "${TOKEN:?TOKEN manquant dans $AGENT_CONF}"

# --- 1. manifeste ---------------------------------------------------------------
tmp_manifest="$(mktemp)"
trap 'rm -f "$tmp_manifest"' EXIT

fetch_manifest() {
  local i
  for i in 1 2 3; do
    curl -fsS --max-time 60 -H "Authorization: Bearer ${TOKEN}" \
      "$HUB/client/manifest" -o "$tmp_manifest" && return 0
    warn "manifeste indisponible (tentative $i/3)"; sleep $((i * 5))
  done
  return 1
}

if ! fetch_manifest; then
  warn "hub injoignable ($HUB) — nouvelle tentative au run suivant"
  exit 0
fi

manifest_rev="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["rev"])' \
  "$tmp_manifest" 2>/dev/null)" \
  || { warn "manifeste invalide (réponse du hub non conforme — le hub est-il à jour ?)"; exit 0; }

# --- 2. déjà à jour ? -------------------------------------------------------------
state_rev=""
[[ -f "$STATE" ]] && state_rev="$(head -n1 "$STATE")"
if [[ "$state_rev" == "$manifest_rev" ]]; then
  log "client à jour (rev ${manifest_rev:0:12})"
  exit 0
fi

# Hashs de l'état précédent : sha<TAB>relpath
declare -A old_hash=()
if [[ -f "$STATE" ]]; then
  while IFS=$'\t' read -r h p; do
    [[ -n "$h" && -n "$p" ]] && old_hash["$p"]="$h"
  done < <(tail -n +2 "$STATE")
fi

# Manifeste -> TSV : relpath<TAB>sha<TAB>size<TAB>mode
manifest_tsv="$(python3 - "$tmp_manifest" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
for rel, meta in sorted(d["files"].items()):
    print("%s\t%s\t%s\t%s" % (rel, meta["sha256"], meta["size"], meta["mode"]))
PY
)" || { warn "parsing du manifeste impossible"; exit 0; }
[[ -n "$manifest_tsv" ]] || { warn "manifeste vide du hub — rien à synchroniser"; exit 0; }

# --- 3. staging des fichiers nouveaux/modifiés (change-only) ---------------------
declare -A new_hash=()
rm -rf "$STAGE"; mkdir -p "$STAGE"
# résidu d'une installation interrompue (tmp + mv est atomique, mais si le
# process est mort entre cp et mv, un .install.* orphelin reste)
find "$CLIENT_DIR" -maxdepth 10 -name '.install.*' -delete 2>/dev/null || true
n_down=0
while IFS=$'\t' read -r rel sha size mode; do
  [[ -z "$rel" ]] && continue
  new_hash["$rel"]="$sha"
  # inchangé par rapport à l'état précédent ET présent -> laissé en place
  if [[ "${old_hash[$rel]:-}" == "$sha" && -f "$CLIENT_DIR/$rel" ]]; then
    continue
  fi
  dest="$STAGE/$rel"
  mkdir -p "$(dirname "$dest")"
  ok=0
  for i in 1 2 3; do
    if curl -fsS --max-time 60 -G -H "Authorization: Bearer ${TOKEN}" \
      --data-urlencode "path=$rel" "$HUB/client/file" -o "$dest" 2>/dev/null; then
      got="$(sha256sum "$dest" | awk '{print $1}')"
      [[ "$got" == "$sha" ]] && { ok=1; break; }
      warn "hash inattendu pour $rel (tentative $i/3) — re-téléchargement"
    else
      warn "téléchargement de $rel impossible (tentative $i/3)"
    fi
    rm -f "$dest"; sleep $((i * 5))
  done
  if [[ "$ok" != "1" ]]; then
    warn "abandon de la mise à jour : $rel introuvable au hash attendu (état précédent conservé)"
    rm -rf "$STAGE"
    exit 0
  fi
  n_down=$((n_down + 1))
done <<< "$manifest_tsv"

# --- 4. snapshot lastgood (arbre courant, pour rollback manuel) ------------------
if [[ -d "$LASTGOOD" ]]; then rm -rf "$LASTGOOD"; fi
mkdir -p "$LASTGOOD"
cp -a "$CLIENT_DIR/." "$LASTGOOD" 2>/dev/null || warn "snapshot lastgood impossible (non bloquant)"

# --- 5. installation atomique (tmp + rename sur le même fs) ---------------------
n_applied=0
collect_changed=0
sync_self_changed=0
while IFS=$'\t' read -r rel sha size mode; do
  [[ -z "$rel" ]] && continue
  [[ -f "$STAGE/$rel" ]] || continue
  mkdir -p "$(dirname "$CLIENT_DIR/$rel")"
  tmpf="$(mktemp "$CLIENT_DIR/.install.XXXXXX")"
  cp -p "$STAGE/$rel" "$tmpf"
  chmod "$mode" "$tmpf"
  mv -f "$tmpf" "$CLIENT_DIR/$rel"
  n_applied=$((n_applied + 1))
  [[ "$rel" == "watchtower-collect.sh" ]] && collect_changed=1
  [[ "$rel" == "watchtower-sync.sh" ]] && sync_self_changed=1
done <<< "$manifest_tsv"

# Fichiers sortis de l'arbre (présents dans l'ancien état, plus dans le manifeste)
if [[ ${#old_hash[@]} -gt 0 ]]; then
  while IFS= read -r rel; do
    [[ -z "$rel" ]] && continue
    [[ -n "${new_hash[$rel]:-}" ]] && continue
    if rm -f "$CLIENT_DIR/$rel"; then
      log "supprimé $rel (sorti de l'arbre client)"
    fi
  done < <(printf '%s\n' "${!old_hash[@]}")
fi

# --- 6. état de sync (UNIQUEMENT après un apply réussi) --------------------------
{
  echo "$manifest_rev"
  while IFS=$'\t' read -r rel sha size mode; do
    [[ -z "$rel" ]] && continue
    printf '%s\t%s\n' "$sha" "$rel"
  done <<< "$manifest_tsv"
} > "$STATE.tmp" && mv "$STATE.tmp" "$STATE"

# --- 7. redémarrage ciblé ---------------------------------------------------------
# Le collecteur tourne depuis le timer watchtower-collect ; si son script a
# changé, il repart avec la nouvelle version (le run en cours, lui, a déjà
# chargé l'ancienne — un rename ne touche pas l'inode ouvert).
if [[ "$collect_changed" == "1" ]] && command -v systemctl >/dev/null 2>&1; then
  if systemctl list-unit-files 2>/dev/null | grep -q '^watchtower-collect\.service'; then
    systemctl restart watchtower-collect 2>/dev/null \
      && log "collecteur redémarré (script mis à jour)" \
      || warn "impossible de redémarrer watchtower-collect (nouvelle version au prochain run)"
  fi
fi

rm -rf "$STAGE"
log "client mis à jour (${state_rev:0:12} -> ${manifest_rev:0:12} : $n_down téléchargé(s), $n_applied installé(s))"
[[ "$sync_self_changed" == "1" ]] && log "watchtower-sync.sh lui-même mis à jour — nouvelle version active au run suivant"
exit 0
WT_SYNC_EOF
$SUDO chmod 755 "$CLIENT_DIR/watchtower-sync.sh"
$SUDO tee "$CLIENT_DIR/watchtower-sync.service" > /dev/null <<'WT_SYNC_SVC_EOF'
[Unit]
Description=Watchtower cible — mise à jour auto du client depuis le hub (pull, hashes, swap atomique)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
# Le script TIRE l'arbre client du hub (GET /client/manifest + /client/file avec
# son bearer token) : aucune connexion entrante sur la cible, le modèle push
# (anti-propagation) reste intact. Il écrit uniquement sous /opt/watchtower/client
# et /etc/watchtower (état de sync + lastgood). Une panne de sync est toujours
# non fatale : le push de données (watchtower-collect) est un service séparé.
# root : lecture de /etc/watchtower/agent.conf (mode 600) et écriture dans
# /opt/watchtower/client.
ExecStart=/opt/watchtower/client/watchtower-sync.sh
User=root
NoNewPrivileges=true
ProtectHome=true
TimeoutStartSec=300
WT_SYNC_SVC_EOF
$SUDO tee "$CLIENT_DIR/watchtower-sync.timer" > /dev/null <<'WT_SYNC_TMR_EOF'
[Unit]
Description=Watchtower cible — timer de sync client (toutes les 15 minutes)

[Timer]
# Premier run 5 min après le boot (après le premier push du collecteur),
# puis toutes les 15 min. Un run est quasi gratuit : si l'empreinte (rev) de
# l'arbre client n'a pas changé, aucun fichier n'est téléchargé.
# Persistent=true : si la VM était éteinte, un rattrapage a lieu au démarrage.
OnBootSec=5min
OnUnitActiveSec=15min
AccuracySec=1min
Persistent=true

[Install]
WantedBy=timers.target
WT_SYNC_TMR_EOF
$SUDO chmod 644 "$CLIENT_DIR/watchtower-sync.service" "$CLIENT_DIR/watchtower-sync.timer"
if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files >/dev/null 2>&1; then
  $SUDO install -m 644 "$CLIENT_DIR/watchtower-sync.service" /etc/systemd/system/watchtower-sync.service
  $SUDO install -m 644 "$CLIENT_DIR/watchtower-sync.timer" /etc/systemd/system/watchtower-sync.timer
  $SUDO systemctl daemon-reload
  $SUDO systemctl enable --now watchtower-sync.timer
  if systemctl is-active --quiet watchtower-sync.timer; then
    log "sync client planifié : watchtower-sync.timer (toutes les 15 min — mise à jour auto du client)"
  else
    log "AVERTISSEMENT : timer de sync non actif — journalctl -u watchtower-sync.timer"
  fi
  # premier sync immédiat : aligne l'arbre client sur le hub et écrit l'état
  $SUDO bash "$CLIENT_DIR/watchtower-sync.sh"
else
  log "AVERTISSEMENT : systemd indisponible — sync non planifié (script prêt : $CLIENT_DIR/watchtower-sync.sh)"
fi
log "FIN — pont final : log-sources + mise à jour auto du client en place"
