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
# Pas de root, pas de docker : CI + poste dev. Le binaire alloy (~90 Mo) est
# mis en cache (~/.hermes/cache/watchtower/alloy, ou WATCHTOWER_ALLOY_BIN).
set -euo pipefail

CLIENT_DIR="$(cd "$(dirname "$0")" && pwd)"
CACHE_DIR="${WATCHTOWER_ALLOY_CACHE:-$HOME/.hermes/cache/watchtower}"
ALLOY_BIN="${WATCHTOWER_ALLOY_BIN:-$CACHE_DIR/alloy}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if [[ ! -x "$ALLOY_BIN" ]]; then
  mkdir -p "$CACHE_DIR"
  echo "[alloy-hcl] téléchargement du binaire alloy (premier run)…"
  url="$(curl -fsS https://api.github.com/repos/grafana/alloy/releases/latest \
    | sed -n 's/.*"browser_download_url": *"\([^"]*alloy-linux-amd64\.zip\)".*/\1/p' | head -n1)"
  [[ -n "$url" ]] || { echo "FAIL: asset alloy-linux-amd64 introuvable"; exit 1; }
  curl -fsSL "$url" -o "$WORK/alloy.zip"
  python3 -m zipfile -e "$WORK/alloy.zip" "$WORK/"
  bin="$(find "$WORK" -name 'alloy-linux-amd64' -type f | head -n1)"
  [[ -n "$bin" ]] || bin="$(find "$WORK" -name 'alloy*' -type f | head -n1)"
  [[ -n "$bin" ]] || { echo "FAIL: binaire alloy absent de l'archive"; exit 1; }
  install -m 755 "$bin" "$ALLOY_BIN"
fi
echo "[alloy-hcl] $($ALLOY_BIN --version 2>&1 | head -n1)"

# 6 sources couvrant tous les blocs générés : journal, 2 fichiers simples,
# 1 fichier avec label app, 2 conteneurs docker (listes multi-éléments).
conf="$WORK/sources.conf"
{
  echo "journal"
  echo "/var/log/dpkg.log"
  echo "/var/log/alternatives.log"
  echo "myapp:/opt/myapp/logs/*.log"
  echo "docker:first"
  echo "docker:second"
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

echo "PASS: HCL généré (journal + 2 fichiers + app + 2 docker) parsé et VALIDÉ (schéma) par le vrai Alloy"
