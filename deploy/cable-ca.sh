#!/usr/bin/env bash
# deploy/cable-ca.sh — recâbler le CA du hub sur les cibles après une rotation CA.
#
# Le CA est épinglé côté cible en /etc/vigicortex/ca.crt (600) ; l'identité log est
# basic-auth (user/pass, pas de cert signé par le CA) → recâbler le CA + redémarrer
# le shipper suffit, SANS re-bootstrap.
#
# Usage (sur le hub, root) :
#   export SSH_USER=<compte ssh des cibles>   # requis — jamais par défaut
#   deploy/cable-ca.sh            # toutes les cibles approuvées (GET /inventory)
#   deploy/cable-ca.sh IP [...]   # les cibles données (IP ou nom)
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CA="$ROOT/hub/tls/vc-ca.crt"
ADMIN_ENV="$ROOT/hub/admin-secret.env"
ENROLL="https://127.0.0.1:8790"
SSH_USER="${SSH_USER:-}"

log() { printf '[cable-ca] %s\n' "$*"; }
die() { printf '[cable-ca] FAIL: %s\n' "$*"; exit 1; }

# Logique pure : les IP des cibles approuvées (JSON de GET /inventory), une par
# ligne. Séparable pour le test (aucune I/O réseau).
list_target_ips() {
  python3 -c '
import json, sys
for r in json.loads(sys.argv[1]).get("inventory", []):
    ip = r.get("ip") or ""
    if ip:
        print(ip)
' "$1" 2>/dev/null || true
}

# Recâbler UNE cible : 2 ssh DÉCOUPLÉS — le CA voyage sur le stdin, le mot de
# passe sudo sur le TTY ; les deux ne peuvent pas partager un même canal (un
# `ssh -t` unique ferait du stdin le TTY, et le CA ne passerait plus).
#   1) CA → /tmp de l'user (pas de sudo, stdin = le CA, pas de TTY requis) ;
#   2) UN seul sudo (`sh -c` : install 600 + restart + vérif fp), EN TTY (-t) :
#      si le sudo demande un mot de passe, c'est 1 prompt au max (le CA est déjà
#      posé dans ${tmp}).
# Renvoie le code de retour ; la sortie (prompt sudo si requis + fp +
# RESTART_OK) va au terminal — main() juge sur le code de retour, car
# la CAPTURER (out=$(...)) masquerait le prompt sudo.
cable_one() {
  local target="$1" ca="$2" user="$3"
  local tmp="/tmp/.vc-ca.$$.in"
  local opts="-o BatchMode=no -o ConnectTimeout=15"
  if ! ssh $opts "${user}@${target}" "umask 077; cat > ${tmp}" < "$ca"; then
    echo "SSH_FAIL (${target})"
    return 1
  fi
  ssh -t $opts "${user}@${target}" \
    "sudo sh -c 'install -m 600 ${tmp} /etc/vigicortex/ca.crt \
     && systemctl restart vigicortex-alloy \
     && FP=\$(openssl x509 -in /etc/vigicortex/ca.crt -noout -fingerprint -sha256 | cut -d= -f2) \
     && rm -f ${tmp} \
     && echo \"CA_FP=\$FP RESTART_OK\"'" 2>&1
}

main() {
  [[ "${EUID}" -eq 0 ]] || die "root requis (ce script tourne sur le hub)"
  [[ -f "$CA" ]] || die "CA du hub absente : $CA"
  [[ -f "$ADMIN_ENV" ]] || die "secret admin absent : $ADMIN_ENV"
  command -v ssh openssl curl python3 >/dev/null 2>&1 || die "ssh/openssl/curl/python3 requis"
  [[ -n "$SSH_USER" ]] || die "SSH_USER vide — export SSH_USER=<compte ssh des cibles>"
  source "$ADMIN_ENV" 2>/dev/null || true
  [[ -n "${VIGICORTEX_ADMIN_SECRET:-}" ]] || die "secret admin vide (source $ADMIN_ENV)"

  local hub_fp
  hub_fp="$(openssl x509 -in "$CA" -noout -fingerprint -sha256 | cut -d= -f2)"
  [[ -n "$hub_fp" ]] || die "fingerprint CA illisible"
  log "CA du hub fp=$hub_fp"

  local targets=("$@")
  if [[ ${#targets[@]} -eq 0 ]]; then
    local inv
    inv="$(curl -fsS --cacert "$CA" -H "X-VigiCortex-Admin: $VIGICORTEX_ADMIN_SECRET" "$ENROLL/inventory" 2>/dev/null || true)"
    mapfile -t targets < <(list_target_ips "$inv")
    log "cibles (inventaire) : ${targets[*]:-aucune}"
  fi
  [[ ${#targets[@]} -gt 0 ]] || die "aucune cible (inventaire vide ? donne les IP en argument)"

  log "NOTE : si le sudo d'une cible demande un mot de passe, tape-le au prompt (1 par cible à sudo protégé)."
  local ok=0 ko=0 t
  for t in "${targets[@]}"; do
    log "→ $t : recâblage CA + restart shipper (fp + RESTART_OK s'affichent au terminal)…"
    if cable_one "$t" "$CA" "$SSH_USER"; then
      log "   OK : CA recâblée + shipper redémarré"
      ok=$((ok+1))
    else
      log "   KO : recâblage en échec (voir la sortie ci-dessus)"
      ko=$((ko+1))
    fi
  done
  log "résumé : $ok OK / $ko KO"
  [[ $ko -eq 0 ]] || exit 1
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  main "$@"
fi
