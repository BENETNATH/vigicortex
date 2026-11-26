#!/usr/bin/env bash
# deploy/client-deploy.sh — enrôler une cible depuis le hub, en UNE commande
# interactive.
#
#   1. demande la cible (IP/nom) + l'utilisateur ssh,
#   2. vérifie la connectivité (1 connexion ssh, réutilisée ensuite — 1 mot de passe),
#   3. copie + lance le bootstrap (pty : le seed et le choix des sources se
#      saisissent au terminal),
#   4. DÉCOUVRE la demande d'enrôlement créée (GET /pending sur 127.0.0.1) et
#      l'APPROUVE seul (POST /enroll/<id>/approve) — plus de 2e connexion au hub.
#
# Tourne sur le hub (root). Les routes admin exigent le secret X-VigiCortex-Admin
# ET l'origine loopback : le script connecte donc 127.0.0.1:8790 avec le CA du hub.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ADMIN_ENV="$ROOT/hub/admin-secret.env"
CA="$ROOT/hub/tls/vc-ca.crt"
BOOT="$ROOT/client/vigicortex-bootstrap.sh"
ENROLL="https://127.0.0.1:8790"

log() { printf '[client-deploy] %s\n' "$*" >&2; }
die() { printf '[client-deploy] FAIL: %s\n' "$*" >&2; exit 1; }

# L'id d'enrôlement (JSON de GET /pending) dont l'ip == l'IP cible. Vide sinon.
# Logique pure : séparable pour le test (aucune I/O réseau).
find_enroll_id() {
  python3 -c '
import json, sys
rows = json.loads(sys.argv[1]).get("pending", [])
for r in rows:
    if r.get("ip") == sys.argv[2]:
        print(r["id"])
        break
' "$1" "$2" 2>/dev/null || true
}

# Approbateur en arrière-plan : sonde /pending, approuve la row de l'IP cible.
# Ne lit JAMAIS le terminal (curl + fichier de statut seulement) → aucun conflit
# de pty avec le bootstrap au premier plan.
approve_poller() {
  local target_ip="$1" secret="$2" cacert="$3" url="$4" status_file="$5"
  local deadline=$(( $(date +%s) + 3600 ))
  while (( $(date +%s) < deadline )); do
    local pending id
    pending="$(curl -fsS --cacert "$cacert" -H "X-VigiCortex-Admin: $secret" "$url/pending" 2>/dev/null)" \
      || { sleep 3; continue; }
    id="$(find_enroll_id "$pending" "$target_ip")"
    if [[ -n "$id" ]] && \
       curl -fsS -X POST --cacert "$cacert" -H "X-VigiCortex-Admin: $secret" \
         "$url/enroll/$id/approve" >/dev/null 2>&1; then
      printf 'approved %s\n' "$id" > "$status_file"
      return 0
    fi
    sleep 3
  done
  printf 'timeout\n' > "$status_file"
  return 1
}

main() {
  # [0] gardes
  [[ "${EUID}" -eq 0 ]] || die "root requis (ce script tourne sur le hub)"
  [[ -f "$BOOT" ]]      || die "bootstrap absent : $BOOT"
  [[ -f "$ADMIN_ENV" ]] || die "secret admin absent : $ADMIN_ENV"
  [[ -f "$CA" ]]        || die "CA du hub absente : $CA"
  command -v ssh scp curl python3 >/dev/null 2>&1 || die "ssh/scp/curl/python3 requis"

  # [1] champs interactifs
  printf "\nEnrôlement d'une cible depuis le hub\n"
  local target ssh_user hub_ip
  read -rp "Cible (IP ou nom) : " target
  [[ -n "$target" ]] || die "cible requise"
  read -rp "Utilisateur ssh [petitdadm] : " ssh_user
  ssh_user="${ssh_user:-petitdadm}"
  hub_ip="$(ip -4 -o route get 1 2>/dev/null | awk '{print $7; exit}')"
  [[ -n "$hub_ip" ]] || hub_ip="$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -vE '^127\.|^169\.254\.' | head -n1)"
  [[ -n "$hub_ip" ]] || die "IP du hub non détectée"
  local hub_ip_c
  read -rp "IP du hub [$hub_ip] (Entrée = OK) : " hub_ip_c
  [[ -n "$hub_ip_c" ]] && hub_ip="$hub_ip_c"

  # [2] connectivité : 1 ssh (établit le ControlMaster + capture l'IP cible)
  local ssh_opts="-o ControlMaster=auto -o ControlPath=/tmp/vc-cd-%r@%h:%p -o ControlPersist=300 -o StrictHostKeyChecking=accept-new"
  log "connexion ssh à ${ssh_user}@${target} (1 mot de passe, réutilisé ensuite)…"
  local target_ip
  target_ip="$(ssh $ssh_opts -o BatchMode=no -o ConnectTimeout=15 "${ssh_user}@${target}" 'hostname -I' 2>/dev/null | tr ' ' '\n' | grep -vE '^127\.|^169\.254\.' | head -n1)"
  [[ -n "$target_ip" ]] || die "connexion ssh échouée (vérifie l'utilisateur / le réseau)"
  log "cible ${target} → IP ${target_ip}"

  # [3] secret admin (loopback + header) + garde « déjà enrôlé »
  local VIGICORTEX_ADMIN_SECRET
  source "$ADMIN_ENV"
  [[ -n "$VIGICORTEX_ADMIN_SECRET" ]] || die "secret admin vide"
  local inv
  inv="$(curl -fsS --cacert "$CA" -H "X-VigiCortex-Admin: $VIGICORTEX_ADMIN_SECRET" "$ENROLL/inventory" 2>/dev/null || true)"
  if printf '%s' "$inv" | grep -q "$target_ip"; then
    die "${target} (${target_ip}) semble déjà être dans l'inventaire — revoquer d'abord si tu veux la ré-enrôler"
  fi

  # [4] copie du bootstrap (réutilise le ControlMaster — plus de mot de passe)
  scp $ssh_opts "$BOOT" "${ssh_user}@${target}:~/vigicortex-bootstrap.sh" \
    || die "copie du bootstrap échouée (scp)"

  # [5] auto-approbation en arrière-plan
  local status_file approve_pid
  status_file="$(mktemp)"
  approve_poller "$target_ip" "$VIGICORTEX_ADMIN_SECRET" "$CA" "$ENROLL" "$status_file" &
  approve_pid=$!
  log "auto-approbation en surveillance (découvrira l'enrôlement de ${target_ip} et l'approuvera)"

  # [6] bootstrap (pty) : le seed + le choix des sources se saisissent ici
  log "démarrage du bootstrap sur ${target} — réponds au seed puis aux sources (Entrée = toutes)…"
  local boot_rc=0
  ssh $ssh_opts -t "${ssh_user}@${target}" "VIGICORTEX_HUB_IP=${hub_ip} bash ~/vigicortex-bootstrap.sh" || boot_rc=$?

  # [7] fin : attendre l'approbateur + fermer le ControlMaster
  wait "$approve_pid" || true
  local approve_status
  approve_status="$(cat "$status_file" 2>/dev/null || echo 'aucun')"
  rm -f "$status_file"
  ssh $ssh_opts -O exit "${ssh_user}@${target}" 2>/dev/null || true

  # [8] résultat
  (( boot_rc == 0 )) || die "bootstrap rc=${boot_rc} (auto-approbation : $approve_status)"
  [[ "$approve_status" == approved* ]] && log "auto-approbation : $approve_status" \
    || log "note : approbateur non confirmé ($approve_status) — le bootstrap est pourtant terminé (approuvé ailleurs ?)"
  local inv2
  inv2="$(curl -fsS --cacert "$CA" -H "X-VigiCortex-Admin: $VIGICORTEX_ADMIN_SECRET" "$ENROLL/inventory" 2>/dev/null || true)"
  if printf '%s' "$inv2" | grep -q "$target_ip"; then
    log "OK : ${target} (${target_ip}) est dans l'inventaire — premier push en cours"
  else
    log "WARN : ${target} pas encore visible dans l'inventaire (le premier push peut prendre quelques secondes)"
  fi
  log "fait. (revoquable : POST /enroll/<id>/revoke, même header, loopback)"
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  main "$@"
fi
