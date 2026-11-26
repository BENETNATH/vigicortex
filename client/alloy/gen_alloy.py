#!/usr/bin/env python3
"""gen_alloy.py — génère la config Grafana Alloy (HCL) pour VigiCortex.

Usage:
  gen_alloy.py parse <conf>          -> JSON des sources de logs
  gen_alloy.py generate <conf> --host H --loki-url U \
      [--loki-user U2] [--loki-pass P] -> config HCL

Format de conf (une source par ligne ; lignes vides et '#' ignorées) :
  journal            -> systemd journal
  docker:<name>      -> service discovery docker + keep sur les noms
                        sélectionnés (les cibles viennent de
                        discovery.docker, pas de { name = "…" } : sans le
                        label __meta_docker_container_id le composant
                        saute la cible en silence — accident 2026-11-18)
  <app>:<chemin>     -> fichier(s) de log, avec label app
  <chemin>           -> fichier(s) de log, sans label
"""
import argparse
import json
import re
import sys

# Caractères spéciaux RE2 hors classe : chaque occurrence doit être échappée
# d'un backslash dans la regex. Dans la chaîne HCL2 correspondante, le
# backslash est lui-même un caractère d'échappement de chaîne : il faut donc
# le DOUBLER (\\.) pour que la regex reçoive un \. — un re.escape brut
# échoue ici (« - » -> « \- » = « unknown escape sequence » à la charge,
# accident 2026-11-18 : testé sur le binaire Alloy v1.22.0).
_RE2_SPECIAL = re.compile(r'([.+*?()\[\]{}^$\\|])')


def _hcl_regex_escape(name):
    """Échappe une chaîne pour l'usage double regex-RE2 + chaîne-HCL2."""
    return _RE2_SPECIAL.sub(lambda m: '\\\\' + m.group(1), name)


def _hcl_str(value):
    """Échappe une valeur pour une chaîne littérale HCL2.

    MOYEN-4 (audit 2026-11-23) : backslash D'ABORD (\\ -> \\\\), puis
    guillemet (\" -> \\\") — dans une chaîne HCL2 le backslash est le
    caractère d'échappement : un guillemet ou un backslash non échappés
    cassent le parse (au pire injection d'attributs dans la config).
    """
    return value.replace('\\', '\\\\').replace('"', '\\"')


# MOYEN-4 (audit 2026-11-23) : l'app devient IDENTIFIANT HCL2 — le bloc
# loki.process « <app> » est référencé `loki.process.<app>.receiver` : un
# tiret, une guillemet, un espace ou un caractère accentué rendent la
# référence illégale et le HCL non loadable. Échec explicite ici (même
# contrat que l'allowlist docker ci-dessous) : jamais de HCL non
# loadable généré.
_APP_RE = re.compile(r'[A-Za-z_][A-Za-z0-9_]*\Z')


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
            name = line[len('docker:'):].strip()
            # Allowlist : le nom est interpolé dans le HCL généré (regex du
            # keep + chaînes). Tout caractère hors [A-Za-z0-9._-] (guillemet,
            # backslash, espace, …) peut casser la config — au pire rendre la
            # conf ENTIÈRE non chargeable (journal + fichiers + docker).
            # Échec explicite ici : jamais de HCL non chargeable généré.
            if not re.fullmatch(r'[A-Za-z0-9._-]+', name):
                raise ValueError(
                    'nom de conteneur docker invalide : %r '
                    '(attendu [A-Za-z0-9._-]+)' % name)
            sources.append({'kind': 'docker', 'name': name})
        elif ':' in line:
            app, path = line.split(':', 1)
            app = app.strip()
            if not _APP_RE.fullmatch(app):
                raise ValueError(
                    'app de source de log invalide : %r '
                    '(attendu identifiant HCL2 [A-Za-z_][A-Za-z0-9_]*)' % app)
            sources.append({'kind': 'file', 'path': path.strip(), 'app': app})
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
    targets = '\n'.join(
        '    {__path__ = "%s"},' % _hcl_str(p) for p in paths)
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
        '}\n' % (name, targets, name, name, _hcl_str(app))
    )


def generate_alloy(sources, host, loki_url, loki_user, loki_pass,
                   loki_ca=None, docker_host='unix:///var/run/docker.sock'):
    """Génère la config Alloy HCL : journal + fichiers (par app) + docker
    (discovery + keep) + write.

    D24 (audit) : `loki_ca` — chemin du certificat racine du hub ; fourni,
    le bloc endpoint du write porte un `tls_config { ca_file = … }` (la gateway est
    en https : les credentials basic auth ne transitent plus en clair).
    """
    blocks = []

    if any(s['kind'] == 'journal' for s in sources):
        blocks.append(
            'loki.source.journal "journal" {\n'
            '  labels = { host = "%s" }\n'
            '  forward_to = [loki.write.hub.receiver]\n'
            '}\n' % _hcl_str(host)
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
        # Les cibles par simple { name = "…" } sont un no-op SILENCIEUX :
        # loki.source.docker ne reconnaît qu'une cible portant le label
        # __meta_docker_container_id (sinon ErrSkip, tailer jamais démarré —
        # accident 2026-11-18). Les cibles viennent donc de discovery.docker
        # (ses targets portent les __meta_docker_container_*), et un keep
        # unique filtre sur les noms sélectionnés (ordre de la conf, échappés
        # regex-RE2 + chaîne-HCL2 : _hcl_regex_escape).
        #
        # Piège CAPSULE (accident 2026-11-18, 2e forme) : relabel_rules est un
        # attribut CAPSULE — une RÉFÉRENCE loki.relabel.<comp>.rules, JAMAIS
        # une valeur littérale (liste d'objets). La forme littérale est
        # acceptée par « alloy fmt » ET « alloy validate », mais refusée à la
        # charge (« should be capsule, got array ») : alloy sort, et TOUS les
        # flux de la cible tombent (pas seulement docker). Seul le run réel
        # (alloy run — test hcl-parse garde 6) le detecte.
        #
        # Piège HCL2 : le bloc rule ne porte PAS de virgules de fin de ligne
        # (ce sont des attributs, pas une liste d'expressions).
        # Piège SLASH (accident 2026-11-18, 3e forme) : __meta_docker_container_name
        # porte un barre oblique PRÉFIXE — l'API Docker renvoie Name = "/nom" et le
        # composant discovery.docker ne l'ôte pas (doc officielle : « Docker
        # container names often appear with a leading slash » ; toutes les
        # configs de référence extraient le nom avec regex "/(.*)"). Un keep
        # ^(nom1|nom2)$ ne matche DONC RIEN : zéro cible, silencieux. Le
        # « /? » rend le slash optionnel — robuste avec ou sans préfixe.
        # Piège METALABEL (accident 2026-11-18, 4e forme) : la pipeline v2
        # (lokipipelinev2) de l'Alloy jette les labels __meta_* ET log_stream
        # au push — les 7 conteneurs d'une cible se retrouveraient mélangés
        # dans un seul stream {host, service_name="unknown_service"}. Une
        # règle replace copie le nom (slash ôté) dans le label PROPRE
        # container, qui survit (vérifié en prod : filename/app/host/job
        # survivent, __meta_* non).
        names = '|'.join(_hcl_regex_escape(s['name']) for s in docker)
        # socket docker : rootless (unix:///run/user/<uid>/docker.sock) ou
        # rootful — fourni par --docker-host (défaut rootful), échappé HCL2.
        sock = _hcl_str(docker_host)
        blocks.append(
            'discovery.docker "vigicortex" {\n'
            '  host = "%s"\n'
            '}\n'
            'loki.relabel "vigicortex" {\n'
            '  forward_to = []\n'
            '  rule {\n'
            '    source_labels = ["__meta_docker_container_name"]\n'
            '    regex = "^/?(%s)$"\n'
            '    action = "keep"\n'
            '  }\n'
            '  rule {\n'
            '    source_labels = ["__meta_docker_container_name"]\n'
            '    target_label = "container"\n'
            '    regex = "^/?(.*)$"\n'
            '    replacement = "$1"\n'
            '    action = "replace"\n'
            '  }\n'
            '}\n'
            'loki.source.docker "containers" {\n'
            '  host = "%s"\n'
            '  labels = { host = "%s" }\n'
            '  targets = discovery.docker.vigicortex.targets\n'
            '  relabel_rules = loki.relabel.vigicortex.rules\n'
            '  forward_to = [loki.write.hub.receiver]\n'
            '}\n' % (sock, names, sock, _hcl_str(host))
        )

    tls_block = ''
    if loki_ca:
        # schéma officiel loki.write (Alloy v1.22) : bloc `tls_config`,
        # attribut `ca_file` (pas `tls { ca_crt }` — rejeté à la charge).
        tls_block = (
            '    tls_config {\n'
            '      ca_file = "%s"\n'
            '    }\n' % _hcl_str(loki_ca)
        )
    blocks.append(
        'loki.write "hub" {\n'
        '  endpoint {\n'
        '    url = "%s/loki/api/v1/push"\n'
        '    basic_auth {\n'
        '      username = "%s"\n'
        '      password = "%s"\n'
        '    }\n' % (_hcl_str(loki_url), _hcl_str(loki_user),
                     _hcl_str(loki_pass))
        + tls_block
        + '  }\n'
        '  external_labels = { host = "%s" }\n'
        '}\n' % _hcl_str(host)
    )

    return '\n'.join(blocks)


def main():
    parser = argparse.ArgumentParser(
        description='Génère la config Grafana Alloy pour VigiCortex.'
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
    p_gen.add_argument('--loki-ca', default=None,
                       help='chemin du certificat racine du hub '
                            '(gateway https — D24)')
    p_gen.add_argument('--docker-host', default='unix:///var/run/docker.sock',
                       help='socket docker (rootless ou rootful)')

    args = parser.parse_args()
    with open(args.conf, encoding='utf-8') as f:
        text = f.read()
    try:
        sources = parse_log_sources(text)
    except ValueError as e:
        sys.exit('erreur : %s' % e)

    if args.cmd == 'parse':
        print(json.dumps(sources, separators=(',', ':')))
    else:
        print(generate_alloy(sources, args.host, args.loki_url,
                             args.loki_user, args.loki_pass,
                             loki_ca=args.loki_ca,
                             docker_host=args.docker_host))


if __name__ == '__main__':
    main()
