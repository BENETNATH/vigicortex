#!/usr/bin/env bash
# vigicortex-cleanup.sh — ménage one-shot sur le hub après le cutover
# watchtower → vigicortex (24/11/2026).
#
# Périmètre : leftovers du CUTOVER uniquement (backups intermédiaires,
# copie de travail des sources, conteneurs stoppés de l'ancienne stack,
# tmp d'extraction alloy). Idempotent — re-exécution sûre.
#
# LE SET DE ROLLBACK N'EST PAS TOUCHÉ (conservé jusqu'au rodage) :
#   /opt/watchtower (stack gelée + hub/data ~2,4 Go),
#   unités watchtower-* désactivées, images docker anciennes,
#   volume watchtower-hub_loki-data, /root/watchtower-hub-secrets.env,
#   le backup vigicortex-cutover-20261124-140251 (référence du rapport
#   final du cutover — les 10 backups antérieurs sont des snapshots du
#   même état gelé, redondants).
#
# Usage : sudo bash deploy/vigicortex-cleanup.sh   (root, sur le hub)
# ROOT_DIR=/other/path bash …  (test hors prod — les chemins /root
# ne sont alors que $ROOT_DIR)
set -eu

ROOT_DIR="${ROOT_DIR:-/root}"
KEEP_BACKUP="vigicortex-cutover-20261124-140251"

echo "== 1. backups de cutover intermédiaires (gardé : $KEEP_BACKUP) =="
deleted=0
for d in "$ROOT_DIR"/vigicortex-cutover-20261124-*; do
    [ -e "$d" ] || continue
    b="$(basename "$d")"
    if [ "$b" = "$KEEP_BACKUP" ]; then
        echo "  gardé : $b"
        continue
    fi
    s="$(du -sh "$d" 2>/dev/null | cut -f1)"
    echo "  supprimé : $b (${s:-?})"
    rm -rf "$d"
    deleted=$((deleted + 1))
done
echo "  backups supprimés : $deleted"

echo "== 2. copie de travail des sources du cutover =="
if [ -d "$ROOT_DIR/vigicortex-cutover-src" ]; then
    s="$(du -sh "$ROOT_DIR/vigicortex-cutover-src" 2>/dev/null | cut -f1)"
    echo "  supprimé : vigicortex-cutover-src (${s:-?})"
    rm -rf "$ROOT_DIR/vigicortex-cutover-src"
else
    echo "  absent"
fi

echo "== 3. anciens conteneurs stoppés (wt-loki, wt-gateway) =="
if command -v docker >/dev/null 2>&1; then
    for c in wt-loki wt-gateway; do
        if docker inspect "$c" >/dev/null 2>&1; then
            st="$(docker inspect -f '{{.State.Status}}' "$c")"
            if [ "$st" = "running" ]; then
                echo "  SAUTÉ : $c (en cours d'exécution — ne pas toucher)"
                continue
            fi
            echo "  supprimé : $c ($st) — le rollback les recrée via compose up"
            docker rm "$c" >/dev/null
        else
            echo "  absent : $c"
        fi
    done
else
    echo "  docker indisponible — étape sautée"
fi

echo "== 4. tmp d'extraction alloy (bootstrap) restés orphelins =="
if pgrep -f 'vigicortex-bootstrap' >/dev/null 2>&1; then
    echo "  SAUTÉ : un bootstrap est en cours (re-exécuter le ménage après)"
else
    found=0
    for t in /data/vc-alloy.* /data/wt-alloy.* /tmp/vc-alloy.* /tmp/wt-alloy.*; do
        [ -e "$t" ] || continue
        found=1
        s="$(du -sh "$t" 2>/dev/null | cut -f1)"
        echo "  supprimé : $t (${s:-?})"
        rm -rf "$t"
    done
    [ "$found" = 0 ] && echo "  aucun"
fi

echo
echo "== vérification =="
ok=1
if [ -d "$ROOT_DIR/$KEEP_BACKUP" ] || [ -f "$ROOT_DIR/$KEEP_BACKUP" ]; then
    echo "  backup $KEEP_BACKUP : OK"
else
    echo "  !!! backup $KEEP_BACKUP ABSENT"
    ok=0
fi
[ -f "$ROOT_DIR/vigicortex-hub-secrets.env" ] \
    && echo "  secrets vigicortex : OK" || { echo "  !!! secrets vigicortex ABSENTS"; ok=0; }
[ -f "$ROOT_DIR/watchtower-hub-secrets.env" ] \
    && echo "  secrets watchtower anciens : conservés (rodage)" || echo "  secrets watchtower : absents (normal si déjà nettoyés)"
if [ -d /opt/watchtower ]; then
    echo "  /opt/watchtower (rollback) : intact"
else
    echo "  !!! /opt/watchtower ABSENT"
    ok=0
fi
left="$(ls -d "$ROOT_DIR"/vigicortex-cutover-20261124-* 2>/dev/null || true)"
n="$(printf '%s\n' "$left" | grep -c . || true)"
if [ "$n" = "1" ]; then
    echo "  1 seul backup restant : OK"
else
    echo "  !!! $n backups restants (attendu : 1)"
    ok=0
fi
echo "  disque :"
df -h / /data 2>/dev/null | awk 'NR==1 || /^\// {print "    " $0}'

if [ "$ok" = 1 ]; then
    echo
    echo "[cleanup] ménage terminé — set de rollback intact"
else
    echo
    echo "[cleanup] ménage terminé AVEC ANOMALIE — relire les lignes !!! ci-dessus"
    exit 1
fi
