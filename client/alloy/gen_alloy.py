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
    """Un bloc loki.source.file, + loki.process (static_labels) si label app.

    Piège HCL2 : une liste d'expressions exige une virgule APRÈS chaque
    élément, DERNIER INCLUS (contrairement au Python/JSON). Un dernier
    élément sans virgule = « missing ',' in expression list » à la charge.

    Piège schéma : loki.source.file n'accepte PAS d'attribut `labels`
    (seuls les sources journal/docker l'ont). Le label app passe par un
    loki.process interposé : stage.static_labels { values = { app = "x" } }
    (bloc étiqueté par type de stage — pas `stage = [...]`, pas `label.set`,
    qui sont des syntaxes promtail/Loki refusées par Alloy). « alloy fmt »
    ne vérifie que la SYNTAXE ; c'est « alloy validate » (ou la charge)
    qui rejette les attributs/blocs inconnus.
    """
    targets = '\n'.join('    {__path__ = "%s"},' % p for p in paths)
    if not app:
        return (
            'loki.source.file "%s" {\n'
            '  targets = [\n'
            '%s\n'
            '  ]\n'
            '  forward_to = [loki.write.hub.receiver]\n'
            '}\n' % (name, targets)
        )
    return (
        'loki.source.file "%s_src" {\n'
        '  targets = [\n'
        '%s\n'
        '  ]\n'
        '  forward_to = [loki.process.%s.receiver]\n'
        '}\n'
        '\n'
        'loki.process "%s" {\n'
        '  forward_to = [loki.write.hub.receiver]\n'
        '  stage.static_labels {\n'
        '    values = {\n'
        '      app = "%s",\n'
        '    }\n'
        '  }\n'
        '}\n' % (name, targets, name, name, app)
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
        # virgule après chaque élément, dernier inclus (syntaxe HCL2, voir
        # la docstring de _file_block)
        targets = '\n'.join('    { name = "%s"},' % s['name'] for s in docker)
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
