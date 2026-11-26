#!/usr/bin/env python3
"""Regenerate vigicortex-bootstrap.sh from the client files in this directory.

The bootstrap is self-contained: it embeds the client files (enroll, collect,
alloy config + unit) as quoted heredocs and checks their sha256 before doing
anything. Hand-editing the embedded blocks invites drift — this script
regenerates the whole bootstrap from the source of truth (the repo client
files), so the embedded content and the checksums can never disagree.

Usage:  python3 client/regen_bootstrap.py
Output: client/vigicortex-bootstrap.sh (rewritten in place)

Run it after ANY change to the embedded client files, then re-run
test_bootstrap_embed.sh to prove the result is intact.
"""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "vigicortex-bootstrap.sh")

EMBEDDED = [
    # (relative path inside the bootstrap's client dir, template placeholder)
    ("vigicortex-enroll.sh", "{{ENROLL_EMBED}}"),
    ("vigicortex-collect.sh", "{{COLLECT_EMBED}}"),
    ("vigicortex-collect.service", "{{COLLECT_SVC_EMBED}}"),
    ("vigicortex-collect.timer", "{{COLLECT_TIMER_EMBED}}"),
    ("vigicortex-sync.sh", "{{SYNC_EMBED}}"),
    ("vigicortex-sync.service", "{{SYNC_SVC_EMBED}}"),
    ("vigicortex-sync.timer", "{{SYNC_TIMER_EMBED}}"),
    ("alloy/vigicortex-alloy.hcl", "{{ALLOY_HCL_EMBED}}"),
    ("alloy/gen_alloy.py", "{{GEN_ALLOY_EMBED}}"),
    ("alloy/vigicortex-alloy.service", "{{ALLOY_SVC_EMBED}}"),
    # audit : vc-genlogs était absent du bootstrap (il n'arrivait que plus
    # tard via le sync, et vivait hors PATH) — embarqué comme les autres,
    # + wrapper /usr/local/bin/vc-genlogs (son en-tête documente `sudo vc-genlogs`).
    ("vc-genlogs", "{{GENLOGS_EMBED}}"),
    # CA du hub (audit HAUT-3) : épinglée pour le canal enrollment TLS.
    # Le repo embarque un PLACEHOLDER : tant que le CA du hub n'est pas câblé
    # (deploy/hub-deploy.sh le copie ici + régénère ce bootstrap), tout TLS
    # échoue proprement côté cible (fail-closed).
    ("vigicortex-ca.crt", "{{CA_EMBED}}"),
    # Clé publique du manifeste client (S3 — spec 2026-11-23
    # client-manifest-signing) : le hub signe /client/manifest (Ed25519,
    # clé dédiée éclatée d'avec le CA TLS) ; sync.sh vérifie AVANT tout
    # téléchargement contre cette publique épinglée. Le repo embarque un
    # PLACEHOLDER (clé éphémère, jamais câblée — la privée a été jetée) :
    # tant que le deploy du hub n'a pas câblé la vraie publique, toute
    # signature est refusée (fail-closed).
    ("client-manifest.pub", "{{PUB_EMBED}}"),
]

TEMPLATE = r"""#!/usr/bin/env bash
# VigiCortex — bootstrap one-shot d'une CIBLE (modèle push, sans scanner).
# Revision client embarquée : {{REV}} (repo BENETNATH/vigicortex)
#
# AUCUN GitHub / AUCUN OAuth sur la cible : le script embarque les fichiers
# client (enroll, collect, alloy) et ne télécharge que le binaire PUBLIC
# Alloy (GitHub releases, sans auth).
#
# La cible ne porte AUCUN scanner de vulnérabilités : le collecteur pousse
# l'inventaire des paquets installés (dpkg, lecture seule) ; la détection
# des CVEs se fait entièrement côté hub (serveur Vuls local, DB CVE 15 Go).
#
# Usage (cible, utilisateur normal — un seul sudo demandé) :
#   1. nano ~/vigicortex-bootstrap.sh  → coller tout ce contenu → Ctrl+O, Ctrl+X
#   2. bash -n ~/vigicortex-bootstrap.sh          (contrôle syntaxe du paste)
#   3. bash ~/vigicortex-bootstrap.sh
#      → le script vérifie que le hub répond (8790, TLS — le CA du hub est
#        épinglé, jamais de -k), DEMANDE le mot de passe Loki du hub (saisie
#        MASQUÉE, jamais dans l'historique ni en argument de commande),
#        vérifie que la gateway du hub l'accepte (HTTP 401 = refus, jusqu'à
#        3 essais), puis demande le sudo unique et déroule l'installation.
# (mot de passe = VIGICORTEX_LOKI_PASS dans /root/vigicortex-hub-secrets.env
#  côté hub — un seul jeu de credentials gateway)
# En variable d'env (automatisation sans terminal), VIGICORTEX_GW_PASS le
# fournit sans prompt (il est alors vérifié de la même façon).
# Variante ssh depuis le hub, sans rien copier (le prompt se fait sur le
# terminal de la session ssh, via /dev/tty) :
#   ssh <user>@<cible> 'bash -s' < /opt/vigicortex/client/vigicortex-bootstrap.sh
#
# Étapes (côté cible) :
#   1. déploie le client dans /opt/vigicortex/client (fichiers embarqués)
#   2. enrollment NON-INTERACTIF (tout ce qui est détecté est reporté)
#   3. installe le shipper de logs Alloy (opt-out en env)
#   4. timers systemd du collecteur ET du sync client (15 min) + premier push (smoke)
# Le script bloque sur « waiting for operator approval » tant que le hub
# n'a pas approuvé la demande ; le token est ensuite délivré et persisté.
set -euo pipefail

log()  { printf '\033[1;34m[vc-bootstrap]\033[0m %s\n' "$*" >&2; }
warn() { printf '\033[1;33m[vc-bootstrap:warn]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[vc-bootstrap:error]\033[0m %s\n' "$*" >&2; exit 1; }

# --------------------------- configuration (défauts) ------------------------
HUB_IP="${VIGICORTEX_HUB_IP:-192.0.2.10}"
ENROLL_PORT="${VIGICORTEX_ENROLL_PORT:-8790}"
GW_PORT="${VIGICORTEX_GW_PORT:-8792}"
GW_USER="${VIGICORTEX_GW_USER:-vuls}"
GW_PASS="${VIGICORTEX_GW_PASS:-}"
INSTALL_ALLOY="${VIGICORTEX_INSTALL_ALLOY:-1}"
CLIENT_DIR="${VIGICORTEX_CLIENT_DIR:-/opt/vigicortex/client}"
# Terminal de saisie : /dev/tty en production (la variante ssh « bash -s »
# garde son terminal), surchargeable par VIGICORTEX_TTY pour les tests.
TTY="${VIGICORTEX_TTY:-/dev/tty}"
# Emplacement de la config agent (défaut standard ; surchargeable pour tests)
CONF="${VIGICORTEX_CONF:-/etc/vigicortex/agent.conf}"

command -v curl >/dev/null 2>&1 || die "curl requis"
command -v systemctl >/dev/null 2>&1 || die "systemctl requis"

# ------------------- épinglage CA (audit HAUT-3, canal TLS) -----------------
# Le CA du hub est EMBARQUÉ dans ce script (bloc vérifié par sha256, même
# contrat que les fichiers client). L'enrollment est en TLS (8790 https) et
# la cible vérifie le hub CONTRE CE CA — jamais de -k. Le préflight (non
# root) l'extrait d'abord dans un tmp ; le phase root le pose ensuite
# /etc/vigicortex/ca.crt (600) + dans l'arbre client. FAIL-CLOSED : CA
# altérée = échec explicite (le CA est le point d'ancrage de la confiance —
# une altération ici ouvrirait le MITM). Le repo embarque un PLACEHOLDER de
# CA : tant que le deploy du hub n'a pas câblé le CA du hub, tout TLS échoue
# proprement (rotation CA : re-déploiement hub, CA ré-embarqué au bootstrap
# régénéré + recâblage des cibles déployées — deploy/cable-ca.sh).
CA_TMP="$(mktemp)"
PUB_TMP="$(mktemp)"
trap 'rm -f "$CA_TMP" "$PUB_TMP"' EXIT

cat > "${CA_TMP}" <<'WTBOOT_CA_EOF'
{{CA_EMBED}}
WTBOOT_CA_EOF

ca_sha="$(sha256sum "${CA_TMP}" | awk '{print $1}')"
[[ "${ca_sha}" == "{{CA_SHA256}}" ]] \
  || die "certificat CA embarqué altéré (sha256 inattendu) — le script a mal été copié/collé : recopier tout le contenu"

# ------------------ épinglage clé publique manifeste (S3) -------------------
# Le hub signe le manifeste du sync (GET /client/manifest) avec une clé
# Ed25519 dédiée (éclatée d'avec le CA TLS — spec 2026-11-23
# client-manifest-signing). La signature est vérifiée par sync.sh AVANT tout
# téléchargement CONTRE CETTE PUBLIQUE — épinglée ici (bloc vérifié par
# sha256, même contrat que le CA), posée $CONF_DIR/client-manifest.pub (600).
# Le repo embarque un PLACEHOLDER (clé éphémère jamais câblée — la privée a
# été jetée) : tant que le deploy du hub n'a pas câblé la vraie publique,
# TOUTE signature est refusée (fail-closed). Rotation = régénération de la
# clé hub + re-bootstrap des cibles : le sync ne converge PAS la clé (même
# contrat que le CA TLS).
cat > "${PUB_TMP}" <<'WTBOOT_PUB_EOF'
{{PUB_EMBED}}
WTBOOT_PUB_EOF

pub_sha="$(sha256sum "${PUB_TMP}" | awk '{print $1}')"
[[ "${pub_sha}" == "{{PUB_SHA256}}" ]] \
  || die "clé publique du manifeste embarquée altérée (sha256 inattendu) — le script a mal été copié/collé : recopier tout le contenu"

# ------------------------ préflight : hub joignable -------------------------
# Échouer tôt et lisiblement plutôt que de bloquer 1 h en « waiting for
# approval » : le port enrollment (TLS) doit répondre avant tout le reste.
if ! curl -fsS --max-time 5 --cacert "${CA_TMP}" \
    "https://${HUB_IP}:${ENROLL_PORT}/health" >/dev/null 2>&1; then
  die "hub injoignable sur ${HUB_IP}:${ENROLL_PORT} (canal TLS, /health) — vérifier le réseau local, que le hub est déployé, et que le CA embarqué est celui du hub (placeholder RFC 5737 = l'IP du hub n'est pas câblée dans ce fichier — relancer avec VIGICORTEX_HUB_IP=<IP du hub>, ou via deploy/vc-add-target qui câble l'IP lui-même)"
fi
log "hub joignable (${HUB_IP}:${ENROLL_PORT}, TLS vérifié contre le CA embarqué)"

# ------------------- préflight : cible déjà enregistrée ? -------------------
# Un re-run (doute sur l'état, réinstallation) crée une NOUVELLE demande
# d'approval au hub : à confirmer explicitement.
if [[ -e "$CONF" ]]; then
  warn "cible déjà enregistrée ($CONF présent) — le re-run demandera une nouvelle approval au hub"
  if [[ "${VIGICORTEX_FORCE:-0}" != "1" ]]; then
    if [[ -r "$TTY" ]]; then
      exec 3<"$TTY"
      printf 'Continuer quand même ? [o/N] ' >&2
      IFS= read -r ans <&3
      exec 3>&-
      [[ "${ans:-}" =~ ^[oO] ]] || die "annulé par l'utilisateur"
      log "continuation confirmée — l'installation va écraser $CONF"
      # finding 8 : l'opérateur vient de confirmer LE re-run — on le marque
      # VIGICORTEX_FORCE=1 (exporté) pour que le re-exec sudo ci-dessous n'en
      # demande PAS une 2e fois (le prompt [o/N] n'apparaît qu'une seule fois).
      export VIGICORTEX_FORCE=1
    else
      die "déjà enregistrée mais pas de terminal pour confirmer — supprimer $CONF manuellement si vous voulez réinitialiser"
    fi
  fi
fi

# ------------------ mot de passe Loki du hub (interactif) -------------------
# Demandé à la main (saisie MASQUÉE sur /dev/tty — jamais dans l'historique
# shell, jamais en argument de commande). Saisi, il est passé à sudo en
# VAR=*** (env, pas un argument : invisible dans ps, non conservé).
# Il est VÉRIFIÉ auprès de la gateway avant de continuer :
#   401        = mot de passe refusé (nouvel essai, max 3)
#   000/refus  = gateway injoignable (réseau)
#   autre code = credentials acceptés (la requête arrive bien chez Loki)
ask_gw_pass() {
  printf 'Mot de passe Loki du hub (VIGICORTEX_LOKI_PASS) : ' >&2
  IFS= read -r -s GW_PASS <&3 || die "lecture du terminal impossible"
  printf '\n' >&2
}

gw_status() { # → ok | allowlist | 401 | unreachable | error:<code>
  # D24 (audit) : la gateway est en TLS — https + CA épinglée (CA_TMP,
  # vérifiée sha256 plus haut). Du HTTP clair sur un port ssl donne un 400
  # AVANT l'auth : sans cette bascule, la pré-vérification mentait.
  local code
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 \
    --cacert "${CA_TMP}" \
    -u "${GW_USER}:${GW_PASS}" -X POST -H 'Content-Type: application/json' \
    -d '{}' "https://${HUB_IP}:${GW_PORT}/loki/loki/api/v1/push" 2>/dev/null)" || code="000"
  case "${code}" in
    401) echo "401" ;;
    000) echo "unreachable" ;;
    200|204) echo "ok" ;;
    403) echo "allowlist" ;;
    *) echo "error:${code}" ;;
  esac
}

verify_gw_pass() {
  local status
  status="$(gw_status)"
  case "${status}" in
    ok)
      log "mot de passe Loki accepté par la gateway (${HUB_IP}:${GW_PORT})"
      return 0 ;;
    allowlist)
      # D-S1 : l'allowlist IP passe AVANT l'auth — une cible non approuvée
      # reçoit un 403, le mot de passe n'est pas encore testable. C'est le
      # chemin NORMAL du bootstrap d'une nouvelle cible : la gateway est
      # joignable (TLS OK), la validation du mot de passe aura lieu à
      # l'approbation (htpasswd régénéré, premier push).
      log "gateway joignable en TLS (${HUB_IP}:${GW_PORT}) — IP non encore approuvée (allowlist D-S1) : le mot de passe sera vérifié au premier push"
      return 0 ;;
    401)
      return 1 ;;
    unreachable)
      die "gateway Loki injoignable en TLS sur ${HUB_IP}:${GW_PORT} — vérifier le réseau local (port 8792) et le certificat (CA épinglée)" ;;
    *)
      # 401/403/000/2xx déjà traités ci-dessus : tout autre code (ex. le 422
      # de Loki sur le corps vide) = l'allowlist ET l'auth nginx ont passé →
      # credentials acceptés (contrat documenté au-dessus d'ask_gw_pass).
      log "pré-vérification gateway (${HUB_IP}:${GW_PORT}) : code « ${status#error:} » reçu — la requête a atteint l'upstream/Loki, credentials acceptés"
      return 0 ;;
  esac
}

attempt=1
if [[ -z "${GW_PASS}" ]]; then
  [[ -r "$TTY" ]] || die "mot de passe gateway non fourni et pas de terminal — relancer avec VIGICORTEX_GW_PASS='...' (= VIGICORTEX_LOKI_PASS dans /root/vigicortex-hub-secrets.env côté hub)"
  # fd 3 ouvert UNE fois : chaque essai avance dans le terminal sans le
  # réinitialiser (vrai sur /dev/tty, et déterministe sur un fichier en test).
  exec 3<"$TTY" || die "ouverture du terminal impossible : $TTY"
  while :; do
    ask_gw_pass
    [[ -n "${GW_PASS}" ]] || die "saisie vide — relancer"
    if verify_gw_pass; then
      break
    fi
    if (( attempt >= 3 )); then
      die "mot de passe refusé (HTTP 401) après 3 essais — vérifier VIGICORTEX_LOKI_PASS dans /root/vigicortex-hub-secrets.env côté hub"
    fi
    warn "mot de passe refusé (HTTP 401) — nouvel essai ($((attempt + 1))/3)"
    attempt=$((attempt + 1))
  done
  exec 3>&-
else
  verify_gw_pass || die "VIGICORTEX_GW_PASS non accepté par la gateway (HTTP 401) — vérifier la valeur (= VIGICORTEX_LOKI_PASS dans /root/vigicortex-hub-secrets.env côté hub)"
fi

# ------- non-root : s'élever une seule fois via sudo (systemd, /etc) --------
# L'utilisateur normal collant le script n'a PAS besoin d'un compte root :
# un droit sudo classique suffit. Les variables sont passées EN ARGUMENTS de
# sudo (jamais via -E, que env_reset peut ignorer) ; rien n'est affiché ni
# conservé dans l'historique.
if [[ "${EUID}" -ne 0 ]]; then
  command -v sudo >/dev/null 2>&1 || die "utilisateur courant sans sudo — donner au user un accès sudo (ou lancer en root)"
  SRC="${BASH_SOURCE[0]:-$0}"
  [[ -f "${SRC}" ]] || die "en utilisateur normal le script doit être SAUVÉ DANS UN FICHIER (pas pipé) : nano ~/vigicortex-bootstrap.sh → coller → bash ~/vigicortex-bootstrap.sh"
  warn "reprise sous sudo (1 seule demande de mot de passe) : ${SRC}"
  exec sudo \
    VIGICORTEX_GW_PASS="${GW_PASS}" \
    VIGICORTEX_HUB_IP="${HUB_IP}" \
    VIGICORTEX_ENROLL_PORT="${ENROLL_PORT}" \
    VIGICORTEX_GW_PORT="${GW_PORT}" \
    VIGICORTEX_GW_USER="${GW_USER}" \
    VIGICORTEX_INSTALL_ALLOY="${INSTALL_ALLOY}" \
    VIGICORTEX_CLIENT_DIR="${CLIENT_DIR}" \
    VIGICORTEX_NONINTERACTIVE="${VIGICORTEX_NONINTERACTIVE:-}" \
    VIGICORTEX_FORCE="${VIGICORTEX_FORCE:-0}" \
    bash "${SRC}" "$@"
fi

[[ "${EUID}" -eq 0 ]] || die "root requis (sudo bash $0)"

# ------------------ 1. déploiement des fichiers client ----------------------
mkdir -p "${CLIENT_DIR}/alloy"

cat > "${CLIENT_DIR}/vigicortex-enroll.sh" <<'WTBOOT_ENROLL_EOF'
{{ENROLL_EMBED}}
WTBOOT_ENROLL_EOF

cat > "${CLIENT_DIR}/vigicortex-collect.sh" <<'WTBOOT_COLLECT_EOF'
{{COLLECT_EMBED}}
WTBOOT_COLLECT_EOF

cat > "${CLIENT_DIR}/vigicortex-collect.service" <<'WTBOOT_COLLECT_SVC_EOF'
{{COLLECT_SVC_EMBED}}
WTBOOT_COLLECT_SVC_EOF

cat > "${CLIENT_DIR}/vigicortex-collect.timer" <<'WTBOOT_COLLECT_TIMER_EOF'
{{COLLECT_TIMER_EMBED}}
WTBOOT_COLLECT_TIMER_EOF

cat > "${CLIENT_DIR}/vigicortex-sync.sh" <<'WTBOOT_SYNC_EOF'
{{SYNC_EMBED}}
WTBOOT_SYNC_EOF

cat > "${CLIENT_DIR}/vigicortex-sync.service" <<'WTBOOT_SYNC_SVC_EOF'
{{SYNC_SVC_EMBED}}
WTBOOT_SYNC_SVC_EOF

cat > "${CLIENT_DIR}/vigicortex-sync.timer" <<'WTBOOT_SYNC_TIMER_EOF'
{{SYNC_TIMER_EMBED}}
WTBOOT_SYNC_TIMER_EOF

cat > "${CLIENT_DIR}/alloy/vigicortex-alloy.hcl" <<'WTBOOT_ALLOY_HCL_EOF'
{{ALLOY_HCL_EMBED}}
WTBOOT_ALLOY_HCL_EOF

cat > "${CLIENT_DIR}/alloy/gen_alloy.py" <<'WTBOOT_GEN_ALLOY_EOF'
{{GEN_ALLOY_EMBED}}
WTBOOT_GEN_ALLOY_EOF

cat > "${CLIENT_DIR}/alloy/vigicortex-alloy.service" <<'WTBOOT_ALLOY_SVC_EOF'
{{ALLOY_SVC_EMBED}}
WTBOOT_ALLOY_SVC_EOF

cat > "${CLIENT_DIR}/vc-genlogs" <<'WTBOOT_GENLOGS_EOF'
{{GENLOGS_EMBED}}
WTBOOT_GENLOGS_EOF

chmod +x "${CLIENT_DIR}/vigicortex-enroll.sh" "${CLIENT_DIR}/vigicortex-collect.sh" "${CLIENT_DIR}/vigicortex-sync.sh" "${CLIENT_DIR}/vc-genlogs"

# audit : vc-genlogs en PATH (son en-tête documente `sudo vc-genlogs`) —
# wrapper vers l'arbre client (le sync met à jour l'arbre, pas ce wrapper).
cat > "${CLIENT_DIR}/.vc-genlogs-wrapper" <<'WTBOOT_GENLOGS_WRAP_EOF'
#!/bin/sh
exec "${VIGICORTEX_CLIENT_DIR:-/opt/vigicortex/client}/vc-genlogs" "$@"
WTBOOT_GENLOGS_WRAP_EOF
install -m 755 "${CLIENT_DIR}/.vc-genlogs-wrapper" /usr/local/bin/vc-genlogs

# CA épinglée (audit HAUT-3) : posée AVANT l'enrollment — enroll/collect/sync
# piquent $CONF_DIR/ca.crt (600) et échouent explicitement si elle manque
# (fail-closed : https sans CA = jamais de -k, jamais de repli http).
CA_CONF_DIR="$(dirname "${CONF}")"
mkdir -p "${CA_CONF_DIR}"
install -m 600 "${CA_TMP}" "${CA_CONF_DIR}/ca.crt"
install -m 644 "${CA_TMP}" "${CLIENT_DIR}/vigicortex-ca.crt"
log "CA épinglée : ${CA_CONF_DIR}/ca.crt (600) — canal enrollment TLS vérifié"

# Publique du manifeste (S3) : posée AVEC le CA — $CONF_DIR (600, lue par
# sync.sh pour la vérification de signature) + arbre client (644, même
# contrat que le CA — l'arbre est checksummé ; une clé publique n'est pas un
# secret). Absente côté cible = sync fail-closed (avertissement + exit 0).
install -m 600 "${PUB_TMP}" "${CA_CONF_DIR}/client-manifest.pub"
install -m 644 "${PUB_TMP}" "${CLIENT_DIR}/client-manifest.pub"
log "publique du manifeste épinglée : ${CA_CONF_DIR}/client-manifest.pub (600) — sync vérifie la signature avant tout téléchargement"

# Intégrité : un paste/transport corrompu rendrait les fichiers embarqués
# inutilisables — vérifier les empreintes AVANT d'en faire quoi que ce soit.
log "vérification d'intégrité des fichiers embarqués..."
( cd "${CLIENT_DIR}" && sha256sum --check --quiet - <<WTBOOT_CHECKSUMS
{{CHECKSUMS}}
WTBOOT_CHECKSUMS
) || die "fichier(s) embarqué(s) altéré(s) — le script a mal été copié/collé : recopier tout le contenu (bash -n ne suffit pas à le détecter)"
log "client déployé dans ${CLIENT_DIR} (rev {{REV}}, intégrité OK)"

# ------------------ 2. enrollment -------------------------------------------
if [[ "${INSTALL_ALLOY}" == "1" ]] && ! command -v python3 >/dev/null 2>&1; then
  warn "python3 manquant : l'installation Alloy sera désactivée (apt install python3 pour l'activer)"
  INSTALL_ALLOY=0
fi

# D34 : interactivité de l'étape d'enrôlement — au lieu de forcer
# VIGICORTEX_NONINTERACTIVE=1 (ce qui rendait injoignables les branches
# interactives d'enroll.sh), propager le mode réel de l'opérateur : une valeur
# explicite (portée à travers le re-exec sudo) l'emporte ; sinon, un TTY
# lisible signifie qu'un opérateur est présent et peut répondre aux
# difficultés réelles (menus de sélection, espace d'extraction Alloy —
# prompt 3 essais). Pas de TTY (automatisation, ssh sans pty, stdin pipé)
# -> non-interactif, avec dégradations chiffrées comme avant.
export_enroll_interactivity() {
  if [[ -z "${VIGICORTEX_NONINTERACTIVE:-}" ]]; then
    if [[ -r "${VIGICORTEX_TTY:-/dev/tty}" ]]; then
      VIGICORTEX_NONINTERACTIVE=0
    else
      VIGICORTEX_NONINTERACTIVE=1
    fi
  fi
  export VIGICORTEX_NONINTERACTIVE
}
export_enroll_interactivity

# Canal enrollment en TLS (audit HAUT-3) : le CA épinglé est posé plus haut
# (${CA_CONF_DIR}/ca.crt, 600). La gateway Loki est en TLS (D24 — audit) :
# certificat signé par le CA du hub, vérifié contre la MÊME CA épinglée
# (VIGICORTEX_LOKI_CA, portée à l'enrôlement et persistée dans agent.conf).
export VIGICORTEX_HUB="https://${HUB_IP}:${ENROLL_PORT}"
export VIGICORTEX_LOKI_URL="https://${HUB_IP}:${GW_PORT}/loki"
export VIGICORTEX_LOKI_CA="${CA_CONF_DIR}/ca.crt"
export VIGICORTEX_LOKI_USER="${GW_USER}"
export VIGICORTEX_LOKI_PASS="${GW_PASS}"
export VIGICORTEX_INSTALL_ALLOY="${INSTALL_ALLOY}"
export VIGICORTEX_POLL_TIMEOUT="${VIGICORTEX_POLL_TIMEOUT:-3600}"

log "enrollment → ${VIGICORTEX_HUB} (alloy=${INSTALL_ALLOY})"
bash "${CLIENT_DIR}/vigicortex-enroll.sh"

[[ -r /etc/vigicortex/agent.conf ]] || die "agent.conf absent après enrollment"

# ------------------ 3. collecteur périodique (installé par enroll.sh) -------
# Le bootstrap ayant lancé enroll.sh en root, le timer est déjà en place ;
# on vérifie seulement (sinon la cible ne pousserait plus que l'inventaire
# initial — supervision morte).
systemctl is-active --quiet vigicortex-collect.timer || die "timer du collecteur non actif — journalctl -u vigicortex-collect.timer"

# ------------------ 4. sync client (installé par enroll.sh) ------------------
# Idem : si le timer de sync n'est pas actif, la cible dérivera du client du
# hub (le problème que la mise à jour auto est censée supprimer) — donc
# échouer franchement, pas dériver silencieusement.
systemctl is-active --quiet vigicortex-sync.timer || die "timer de sync non actif — journalctl -u vigicortex-sync.timer"

# ------------------ smoke : premier push immédiat ---------------------------
"${CLIENT_DIR}/vigicortex-collect.sh"
log "premier push OK (token accepté par le hub)"

# ------------------ récap ----------------------------------------------------
log "CIBLE $(hostname) opérationnelle vers ${VIGICORTEX_HUB}"
log "  collecteur : systemd timer vigicortex-collect (toutes les 15 min — état + inventaire paquets)"
log "  sync client : systemd timer vigicortex-sync (toutes les 15 min — mise à jour auto du client depuis le hub)"
if [[ "${INSTALL_ALLOY}" == "1" ]]; then
  if systemctl is-active --quiet vigicortex-alloy.service 2>/dev/null; then
    log "  alloy (logs → Loki) : actif"
  else
    warn "  alloy (logs → Loki) : non actif — journalctl -u vigicortex-alloy"
  fi
fi
log "  détection CVEs : entièrement côté hub (cible sans scanner)"
log "  prochain push : ≤ 15 min (ou à la main : ${CLIENT_DIR}/vigicortex-collect.sh)"
"""


def git_rev() -> str:
    try:
        out = subprocess.run(
            ["git", "-C", HERE, "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, check=True,
        )
        return out.stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "local"


def main() -> int:
    text = TEMPLATE
    checksums = []
    for rel, placeholder in EMBEDDED:
        path = os.path.join(HERE, rel)
        with open(path, "rb") as f:
            data = f.read()
        content = data.decode("utf-8")
        # L'empreinte porte sur le contenu exact déployé sur la cible.
        checksums.append(f"{hashlib.sha256(data).hexdigest()}  {rel}")
        # Le heredoc du template ajoute le '\n' final : ne pas le doubler.
        if content.endswith("\n"):
            content = content[:-1]
        text = text.replace(placeholder, content)
    with open(os.path.join(HERE, "vigicortex-ca.crt"), "rb") as f:
        ca_sha = hashlib.sha256(f.read()).hexdigest()
    text = text.replace("{{CA_SHA256}}", ca_sha)
    with open(os.path.join(HERE, "client-manifest.pub"), "rb") as f:
        pub_sha = hashlib.sha256(f.read()).hexdigest()
    text = text.replace("{{PUB_SHA256}}", pub_sha)
    text = text.replace("{{CHECKSUMS}}", "\n".join(checksums))
    text = text.replace("{{REV}}", git_rev())
    leftovers = [tok for tok in ("{{ENROLL_EMBED}}", "{{COLLECT_EMBED}}",
                                 "{{COLLECT_SVC_EMBED}}", "{{COLLECT_TIMER_EMBED}}",
                                 "{{SYNC_EMBED}}", "{{SYNC_SVC_EMBED}}", "{{SYNC_TIMER_EMBED}}",
                                 "{{ALLOY_HCL_EMBED}}", "{{GEN_ALLOY_EMBED}}", "{{ALLOY_SVC_EMBED}}",
                                 "{{CA_EMBED}}", "{{CA_SHA256}}",
                                 "{{PUB_EMBED}}", "{{PUB_SHA256}}",
                                 "{{CHECKSUMS}}", "{{REV}}") if tok in text]
    if leftovers:
        print(f"ERREUR : placeholders non substitués : {leftovers}", file=sys.stderr)
        return 1
    with open(OUT, "w") as f:
        f.write(text)
    print(f"bootstrap régénéré : {OUT} ({len(text)} octets, rev {git_rev()})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
