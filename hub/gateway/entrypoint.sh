#!/bin/sh
# Entrée gateway VigiCortex — spec 2026-11-23 gateway-log-hardening.
# Le htpasswd (une entrée $6$ sha512_crypt par cible approuvée + le seed
# partagé du bootstrap) et l'allowlist IP sont montés en lecture seule depuis
# l'hôte et RÉGÉNÉRÉS par le reconcile gateway (systemd oneshot root,
# déclenché par le trigger approve/revoke + timer 5 min). On les COPIE dans
# la couche écrivable du conteneur puis on corrige l'ownership — les fichiers
# hôte ne sont JAMAIS modifiés. Le worker nginx (uid 101) lit les copies
# 640 nginx:nginx ; personne d'autre dans le conteneur.
# FAIL-CLOSED : allowlist absente → `deny all;` (personne ne pousse).
set -e
install -m 640 -o nginx -g nginx /etc/nginx/htpasswd_source /etc/nginx/htpasswd_vuls
if [ -r /etc/nginx/allowlist_source ]; then
    install -m 640 -o nginx -g nginx /etc/nginx/allowlist_source /etc/nginx/allowlist_vigicortex.conf
else
    printf 'deny all;\n' > /etc/nginx/allowlist_vigicortex.conf
    chown nginx:nginx /etc/nginx/allowlist_vigicortex.conf
fi
exec nginx -g 'daemon off;'
