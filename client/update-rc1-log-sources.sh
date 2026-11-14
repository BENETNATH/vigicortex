#!/usr/bin/env bash
# update-rc1-log-sources.sh — cible 1 (serv-ics-tools-p-01)
# Pont pour la cible déjà enrôlée AVANT le commit a1d6295 :
#   1. installe wt-genlogs + alloy/gen_alloy.py dans $CLIENT_DIR (à jour du repo) ;
#   2. crée $CONF_DIR/log-sources.conf (sélection de l'enrôlement) SI ABSENT —
#      un fichier déjà édité reste la source de vérité ;
#   3. régénère $CONF_DIR/alloy.hcl depuis l'instruction (module gen_alloy.py) ;
#   4. recharge l'Alloy si le service existe.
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

# --- 5. rechargement de l'Alloy (si le service existe) ---------------------------
if systemctl list-unit-files watchtower-alloy.service 2>/dev/null | grep -q '^watchtower-alloy.service'; then
  $SUDO systemctl restart watchtower-alloy
  log "Alloy rechargé."
else
  log "service watchtower-alloy absent — pas de rechargement (alloy.hcl est prêt)"
fi

n_sources=$($SUDO sed -e '/^#/d' -e '/^[[:space:]]*$/d' "$CONF_DIR/log-sources.conf" | wc -l)
$SUDO test -s "$ALLOY_HCL"
log "FIN — $n_sources source(s) dans log-sources.conf, alloy.hcl régénéré"
