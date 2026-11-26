#!/usr/bin/env bash
# VigiCortex — ajouter une CIBLE en une commande, depuis le HUB.
#
# Usage (en root sur le hub) :
#   bash deploy/add-cible.sh <ip-cible> [user=root]
#
# Envoie le bootstrap auto-portant (client/vigicortex-bootstrap.sh) à la
# cible via ssh (pipé dans la commande : `bash -s` lit le script sur stdin)
# et l'exécute en root : déploiement du client, enrollment, install d'Alloy
# + log-sources.conf, timer du collecteur, premier push. Le mot de passe
# gateway est lu dans /root/vigicortex-hub-secrets.env (VIGICORTEX_LOKI_PASS)
# et n'est jamais affiché.
#
# Le script cible bloque sur « waiting for operator approval » : approuver
# côté hub (routes admin : https + header X-VigiCortex-Admin — secret 600
# dans /opt/vigicortex/hub/admin-secret.env, audit CRITIQUE-1) :
#   export VIGICORTEX_ADMIN_SECRET="$(sed -n 's/^VIGICORTEX_ADMIN_SECRET=//p' /opt/vigicortex/hub/admin-secret.env | head -n1)"
#   curl -fsS -H "X-VigiCortex-Admin: $VIGICORTEX_ADMIN_SECRET" https://127.0.0.1:8790/pending
#   puis POST /enroll/<id>/approve (même header).
#
# Options (env) : VIGICORTEX_INSTALL_ALLOY=0,
# VIGICORTEX_HUB_IP (si le hub n'est pas sur 192.0.2.10).
set -euo pipefail

IP="${1:?usage: add-cible.sh <ip-cible> [user]}"
SSH_USER="${2:-root}"
SECRETS="${VIGICORTEX_SECRETS:-/root/vigicortex-hub-secrets.env}"
BOOT="/opt/vigicortex/client/vigicortex-bootstrap.sh"

[[ -f "$SECRETS" ]] || { echo "[$0] secrets introuvables : $SECRETS" >&2; exit 1; }
[[ -f "$BOOT" ]] || { echo "[$0] bootstrap introuvable : $BOOT (git -C /opt/vigicortex pull)" >&2; exit 1; }

GW_PASS="$(sed -n 's/^VIGICORTEX_LOKI_PASS=//p' "$SECRETS")"
[[ -n "$GW_PASS" ]] || { echo "[$0] VIGICORTEX_LOKI_PASS vide dans $SECRETS" >&2; exit 1; }
if [[ "$GW_PASS" == *'"'* || "$GW_PASS" == *'\'* ]]; then
  echo "[$0] mot de passe gateway non compatible avec le passage ssh (guillemets/backslash) — le transmettre manuellement" >&2
  exit 1
fi

# IP du hub à câbler dans le bootstrap (le fichier servi est un placeholder
# RFC 5737, 192.0.2.10). Override : VIGICORTEX_HUB_IP. Sinon auto = première
# adresse ni link-local (169.254/16) ni loopback ni pont docker (172.17-31/12).
# shortcut : si l'auto est ambigu (plusieurs interfaces réelles), poser
# VIGICORTEX_HUB_IP explicitement.
HUB_IP="${VIGICORTEX_HUB_IP:-$(hostname -I | awk '{for(i=1;i<=NF;i++) if($i !~ /^169\.254\./ && $i !~ /^127\./ && $i !~ /^172\.(1[7-9]|2[0-9])\./) {print $i; exit}}')}"
[[ -n "$HUB_IP" ]] || { echo "[$0] IP du hub non détectée — poser VIGICORTEX_HUB_IP=<ip>" >&2; exit 1; }

echo "[$0] bootstrap → ${SSH_USER}@${IP} (hub=${HUB_IP})"
# Env prefix côté distant : le mot de passe reste dans le canal ssh chiffré,
# jamais dans l'historique du hub (non affiché, non logué).
# Le bootstrap est PIPÉ dans la commande ssh (stdin) : `bash -s` côté cible
# lit le script sur le canal ssh chiffré — rien n'est copié ni écrit
# nulle part (ni dans /tmp de la cible, ni dans l'historique du hub).
if ssh -o BatchMode=yes -o ConnectTimeout=10 "${SSH_USER}@${IP}" \
    "VIGICORTEX_HUB_IP='${HUB_IP}' VIGICORTEX_GW_PASS='***' bash -s" < "$BOOT"; then
  echo "[$0] OK — ${IP} opérationnelle (collecteur 15 min + premiers reports)"
else
  rc=$?
  echo "[$0] FAIL (rc=$rc) — vérifier ssh + ports 8790/8792 ouverts vers le hub" >&2
  exit "$rc"
fi
