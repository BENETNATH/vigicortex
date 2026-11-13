#!/bin/sh
# Entrée gateway Watchtower : le fichier htpasswd est monté en lecture seule
# depuis l'hôte (secret, généré au déploiement). On le COPIE dans la couche
# écrivable du conteneur puis on corrige l'ownership de la copie — le fichier
# hôte n'est JAMAIS modifié (re-run du déploiement restant possible par
# l'utilisateur qui a généré le secret). Le worker nginx (uid 101) lit la
# copie 640 nginx:nginx ; personne d'autre dans le conteneur.
set -e
install -m 640 -o nginx -g nginx /etc/nginx/htpasswd_source /etc/nginx/htpasswd_vuls
exec nginx -g 'daemon off;'
