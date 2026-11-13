#!/usr/bin/env python3
"""Regenerate watchtower-bootstrap.sh from the client files in this directory.

The bootstrap is self-contained: it embeds the client files (enroll, collect,
alloy config + unit) as quoted heredocs and checks their sha256 before doing
anything. Hand-editing the embedded blocks invites drift — this script
regenerates the whole bootstrap from the source of truth (the repo client
files), so the embedded content and the checksums can never disagree.

Usage:  python3 client/regen_bootstrap.py
Output: client/watchtower-bootstrap.sh (rewritten in place)

Run it after ANY change to the embedded client files, then re-run
test_bootstrap_embed.sh to prove the result is intact.
"""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "watchtower-bootstrap.sh")

EMBEDDED = [
    # (relative path inside the bootstrap's client dir, template placeholder)
    ("watchtower-enroll.sh", "{{ENROLL_EMBED}}"),
    ("watchtower-collect.sh", "{{COLLECT_EMBED}}"),
    ("alloy/watchtower-alloy.hcl", "{{ALLOY_HCL_EMBED}}"),
    ("alloy/watchtower-alloy.service", "{{ALLOY_SVC_EMBED}}"),
]

TEMPLATE = r"""#!/usr/bin/env bash
# Watchtower — bootstrap one-shot d'une CIBLE (modèle push, sans scanner).
# Revision client embarquée : {{REV}} (repo BENETNATH/watchtower)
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
#   1. nano ~/watchtower-bootstrap.sh  → coller tout ce contenu → Ctrl+O, Ctrl+X
#   2. bash -n ~/watchtower-bootstrap.sh          (contrôle syntaxe du paste)
#   3. WATCHTOWER_GW_PASS='<mot de passe gateway>' bash ~/watchtower-bootstrap.sh
# (mot de passe gateway = WATCHTOWER_LOKI_PASS, dans
#  /root/watchtower-hub-secrets.env côté hub — un seul jeu de creds)
# Variante ssh depuis le hub, sans rien copier :
#   ssh <user>@<cible> 'bash -s' < /opt/watchtower/client/watchtower-bootstrap.sh
#
# Étapes (côté cible) :
#   1. déploie le client dans /opt/watchtower/client (fichiers embarqués)
#   2. enrollment NON-INTERACTIF (tout ce qui est détecté est reporté)
#   3. installe le shipper de logs Alloy (opt-out en env)
#   4. timer systemd du collecteur (15 min) + premier push (smoke)
# Le script bloque sur « waiting for operator approval » tant que le hub
# n'a pas approuvé la demande ; le token est ensuite délivré et persisté.
set -euo pipefail

log()  { printf '\033[1;34m[wt-bootstrap]\033[0m %s\n' "$*" >&2; }
warn() { printf '\033[1;33m[wt-bootstrap:warn]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[wt-bootstrap:error]\033[0m %s\n' "$*" >&2; exit 1; }

# --------------------------- configuration (défauts) ------------------------
HUB_IP="${WATCHTOWER_HUB_IP:-192.168.122.224}"
ENROLL_PORT="${WATCHTOWER_ENROLL_PORT:-8790}"
GW_PORT="${WATCHTOWER_GW_PORT:-8792}"
GW_USER="${WATCHTOWER_GW_USER:-vuls}"
GW_PASS="${WATCHTOWER_GW_PASS:-}"
INSTALL_ALLOY="${WATCHTOWER_INSTALL_ALLOY:-1}"
CLIENT_DIR="${WATCHTOWER_CLIENT_DIR:-/opt/watchtower/client}"

command -v curl >/dev/null 2>&1 || die "curl requis"
command -v systemctl >/dev/null 2>&1 || die "systemctl requis"
[[ -n "${GW_PASS}" ]] || die "WATCHTOWER_GW_PASS manquant (mot de passe gateway — /root/watchtower-hub-secrets.env côté hub)"

# ------- non-root : s'élever une seule fois via sudo (systemd, /etc) --------
# L'utilisateur normal collant le script n'a PAS besoin d'un compte root :
# un droit sudo classique suffit. Les variables sont passées EN ARGUMENTS de
# sudo (jamais via -E, que env_reset peut ignorer) ; rien n'est affiché ni
# conservé dans l'historique.
if [[ "${EUID}" -ne 0 ]]; then
  command -v sudo >/dev/null 2>&1 || die "utilisateur courant sans sudo — donner au user un accès sudo (ou lancer en root)"
  SRC="${BASH_SOURCE[0]:-$0}"
  [[ -f "${SRC}" ]] || die "en utilisateur normal le script doit être SAUVÉ DANS UN FICHIER (pas pipé) : nano ~/watchtower-bootstrap.sh → coller → bash ~/watchtower-bootstrap.sh"
  warn "reprise sous sudo (1 seule demande de mot de passe) : ${SRC}"
  exec sudo \
    WATCHTOWER_GW_PASS="${GW_PASS}" \
    WATCHTOWER_HUB_IP="${HUB_IP}" \
    WATCHTOWER_ENROLL_PORT="${ENROLL_PORT}" \
    WATCHTOWER_GW_PORT="${GW_PORT}" \
    WATCHTOWER_GW_USER="${GW_USER}" \
    WATCHTOWER_INSTALL_ALLOY="${INSTALL_ALLOY}" \
    WATCHTOWER_CLIENT_DIR="${CLIENT_DIR}" \
    bash "${SRC}" "$@"
fi

[[ "${EUID}" -eq 0 ]] || die "root requis (sudo bash $0)"

# ------------------ 1. déploiement des fichiers client ----------------------
mkdir -p "${CLIENT_DIR}/alloy"

cat > "${CLIENT_DIR}/watchtower-enroll.sh" <<'WTBOOT_ENROLL_EOF'
{{ENROLL_EMBED}}
WTBOOT_ENROLL_EOF

cat > "${CLIENT_DIR}/watchtower-collect.sh" <<'WTBOOT_COLLECT_EOF'
{{COLLECT_EMBED}}
WTBOOT_COLLECT_EOF

cat > "${CLIENT_DIR}/alloy/watchtower-alloy.hcl" <<'WTBOOT_ALLOY_HCL_EOF'
{{ALLOY_HCL_EMBED}}
WTBOOT_ALLOY_HCL_EOF

cat > "${CLIENT_DIR}/alloy/watchtower-alloy.service" <<'WTBOOT_ALLOY_SVC_EOF'
{{ALLOY_SVC_EMBED}}
WTBOOT_ALLOY_SVC_EOF

chmod +x "${CLIENT_DIR}/watchtower-enroll.sh" "${CLIENT_DIR}/watchtower-collect.sh"

# Intégrité : un paste/transport corrompu rendrait les fichiers embarqués
# inutilisables — vérifier les empreintes AVANT d'en faire quoi que ce soit.
log "vérification d'intégrité des fichiers embarqués..."
( cd "${CLIENT_DIR}" && sha256sum --check --quiet - <<WTBOOT_CHECKSUMS
{{CHECKSUMS}}
WTBOOT_CHECKSUMS
) || die "fichier(s) embarqué(s) altéré(s) — le script a mal été copié/collé : recopier tout le contenu (bash -n ne suffit pas à le détecter)"
log "client déployé dans ${CLIENT_DIR} (rev {{REV}}, intégrité OK)"

# ------------------ 2. enrollment (non-interactif) --------------------------
if [[ "${INSTALL_ALLOY}" == "1" ]] && ! command -v python3 >/dev/null 2>&1; then
  warn "python3 manquant : l'installation Alloy sera désactivée (apt install python3 pour l'activer)"
  INSTALL_ALLOY=0
fi

export WATCHTOWER_HUB="http://${HUB_IP}:${ENROLL_PORT}"
export WATCHTOWER_LOKI_URL="http://${HUB_IP}:${GW_PORT}/loki"
export WATCHTOWER_LOKI_USER="${GW_USER}"
export WATCHTOWER_LOKI_PASS="${GW_PASS}"
export WATCHTOWER_NONINTERACTIVE=1
export WATCHTOWER_INSTALL_ALLOY="${INSTALL_ALLOY}"
export WATCHTOWER_POLL_TIMEOUT="${WATCHTOWER_POLL_TIMEOUT:-3600}"

log "enrollment → ${WATCHTOWER_HUB} (alloy=${INSTALL_ALLOY})"
bash "${CLIENT_DIR}/watchtower-enroll.sh"

[[ -r /etc/watchtower/agent.conf ]] || die "agent.conf absent après enrollment"

# ------------------ 3. collecteur périodique (timer systemd) ----------------
cat > /etc/systemd/system/watchtower-collect.service <<WTBOOT_TIMER_SVC
[Unit]
Description=Watchtower cible — push état + inventaire paquets au hub

[Service]
Type=oneshot
ExecStart=${CLIENT_DIR}/watchtower-collect.sh
WTBOOT_TIMER_SVC

cat > /etc/systemd/system/watchtower-collect.timer <<'WTBOOT_TIMER_TIMER'
[Unit]
Description=Watchtower cible — collecteur (15 min)

[Timer]
OnBootSec=2min
OnUnitActiveSec=15min
Persistent=true

[Install]
WantedBy=timers.target
WTBOOT_TIMER_TIMER

systemctl daemon-reload
systemctl enable --now watchtower-collect.timer
systemctl is-active --quiet watchtower-collect.timer || die "timer du collecteur non actif"

# ------------------ smoke : premier push immédiat ---------------------------
"${CLIENT_DIR}/watchtower-collect.sh"
log "premier push OK (token accepté par le hub)"

# ------------------ récap ----------------------------------------------------
log "CIBLE $(hostname) opérationnelle vers ${WATCHTOWER_HUB}"
log "  collecteur : systemd timer watchtower-collect (toutes les 15 min — état + inventaire paquets)"
if [[ "${INSTALL_ALLOY}" == "1" ]]; then
  if systemctl is-active --quiet watchtower-alloy.service 2>/dev/null; then
    log "  alloy (logs → Loki) : actif"
  else
    warn "  alloy (logs → Loki) : non actif — journalctl -u watchtower-alloy"
  fi
fi
log "  détection CVEs : entièrement côté hub (cible sans scanner)"
log "  prochain push : ≤ 15 min (ou à la main : ${CLIENT_DIR}/watchtower-collect.sh)"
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
    text = text.replace("{{CHECKSUMS}}", "\n".join(checksums))
    text = text.replace("{{REV}}", git_rev())
    leftovers = [tok for tok in ("{{ENROLL_EMBED}}", "{{COLLECT_EMBED}}",
                                 "{{ALLOY_HCL_EMBED}}", "{{ALLOY_SVC_EMBED}}",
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
