#!/usr/bin/env bash
# VigiCortex — bootstrap one-shot d'une CIBLE (modèle push, sans scanner).
# Revision client embarquée : b2f8562 (repo BENETNATH/vigicortex)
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
-----BEGIN CERTIFICATE-----
MIIFyjCCA7KgAwIBAgIUR05VxGtTvbTeQdDiO5xWy5OhnRwwDQYJKoZIhvcNAQEL
BQAwfTE5MDcGA1UEAwwwVmlnaUNvcnRleCBQTEFDRUhPTERFUiBDQSAobm90IHdp
cmVkIHRvIGFueSBodWIpMUAwPgYDVQQKDDdWaWdpQ29ydGV4IGxhYiAtIHRvIGJl
IHJlcGxhY2VkIGJ5IGRlcGxveS9odWItZGVwbG95LnNoMB4XDTI2MTEyMzEyMTQ1
N1oXDTM2MTEyMDEyMTQ1N1owfTE5MDcGA1UEAwwwVmlnaUNvcnRleCBQTEFDRUhP
TERFUiBDQSAobm90IHdpcmVkIHRvIGFueSBodWIpMUAwPgYDVQQKDDdWaWdpQ29y
dGV4IGxhYiAtIHRvIGJlIHJlcGxhY2VkIGJ5IGRlcGxveS9odWItZGVwbG95LnNo
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAw2BAdYPE/gIRBLR4iWH2
WzcqAIhNxeM8aLlp+GERqdc5KkFAbglKjfm0IRw9PT5ZCA44OIFYCT0y8v27s81q
vks+hTP7ir96UgDCI2Y88Lgca57eeRVB5dm7G55DmbVYduw3ZD2A0uGZiRzvs31A
IiyeepZDRfZqgIfFqztnMz45kkkqmn8Fy8e6THS9zU5VppHxZp6r7/BfTrZooOnD
qMYg3M2n8faQ/4YsdyeVRKvJdkpu6ZMteT8j+qMeuaM/aZrKYQySIR7G62V7pGrh
DgcVclUdFrcPdfcx0FWHniVxwu9AogVTf+GGQVwPoLWFkQLQd2+kN2RDsA219Ats
pgXztIWHtp08S/uqk1auBJg7ZioRcwu6UGQsBCdhLzTEpPGM/gXzG/Z0KjboEgZS
OZIol/5Ky9esCrfJmzG5QgWndgKJkT+RALG3jKVpeoCovQxV6TCeCnEjOikexXJw
J9JuaREkx747zcG6um4Fs8pdBARqTXZF0cNtj39d3BsQ3UItFF5u2n+D5BbRvSj1
CbZ2GjZJy8XXoBFfgjZCNpBtVZuJEjFlkij53KqOrMmq57dQAq2EFuax9WK2ZvVe
RYXt89f6R7OLmfds7NzTKmElIepAJ9Uiu5kdy3XTgbS+mraKfw/rifBSSMbF0qxx
y5JKD89v1+BBjhS3xPq2pC0CAwEAAaNCMEAwDwYDVR0TAQH/BAUwAwEB/zAOBgNV
HQ8BAf8EBAMCAQYwHQYDVR0OBBYEFNtxai3xOXxBaRwxtCZAfKJ8/ZnhMA0GCSqG
SIb3DQEBCwUAA4ICAQA3kMexSdR/GhHiUe9aBwgEFK+GH28nPjOAxUeYtpO97g3x
TmrIs87KxJE2RsO/q5AXhEsYL3cI665SYXAu8ZSoNpKzSfXKQaNZb6o2hsjV9OdC
RgXxmkAGFlSzYFEkb79hTjnQgOQr3t3mdHc/UpbiVloX7RjjE64TJ0nidNP9CV4g
oMvIWlpm/HhsLGJ27Fer9oWMiDzK0BNy5bQh695hpgSws9n1PDj19JcDoRFN7r6G
6K7TdVgkmKzNMzur5Bu8VRxbuODXmqVNXYPrTu3j1CZrZK1lWOgLAYWUqRoPsO/3
pDicMumPGtMALhHWnKcBWKpS7aa9Sn31TRVxuGn+OtpuFyBPE6T3mbKGbMbUVAVX
P6JJ7lBSTncBXwMSNJQIOVg2Ajzh+JeNoTmgNvsiFpf4wuUks27o8A3UymAOPPQ0
M7t3fysVK4gDB2e03Gxlp3m+R8lCFSanKzogT0Jy+VT3Z6wCCu0x2MxH/1Bc+hDp
meddtSYESrqg2HzAuoR+Emnjr6doFMNyCFnodZmTOTag7L7z5Qv1IazrvHgoN6/e
DG2hUm9xhbiOWTMP1UQ6vSJcHitZrVCYfRdPhL6aC/Npy1LShzWFGqel2o1xbx4l
CcU9jhf3SR5XsGa1ckIeZnsihYJelgVhLE06++apc5/96qevz95e5Gfd1s1rAA==
-----END CERTIFICATE-----
WTBOOT_CA_EOF

ca_sha="$(sha256sum "${CA_TMP}" | awk '{print $1}')"
[[ "${ca_sha}" == "3054e6319df40c75ac10162bfe17789d5e17be6b96be2f58ea1e2e619ce518e6" ]] \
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
# VigiCortex — PLACEHOLDER de la clé publique du manifeste client (S3,
# spec 2026-11-23 client-manifest-signing).
# CLÉ ÉPHÉMÈRE : la paire a été générée pour ce fichier puis la
# privée JETÉE (elle n'existe ni dans git ni sur la machine) — cette
# clé n'est câblée à AUCUN hub : toute signature réelle est REFUSÉE
# (fail-closed, même pattern que le CA du hub « not wired to any hub »).
# deploy/hub-deploy.sh câble ici la vraie publique du hub (Ed25519,
# privée : hub/tls/client-manifest.key — 600, HORS git) et régénère le
# bootstrap. Rotation = régénération de la clé + re-bootstrap des cibles
# (le sync ne converge PAS la clé — même contrat que le CA TLS).
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAVJMcZdvzdbwy0nXoxGHzY8v6vQzTmiRBJotw8IA7lFQ=
-----END PUBLIC KEY-----
WTBOOT_PUB_EOF

pub_sha="$(sha256sum "${PUB_TMP}" | awk '{print $1}')"
[[ "${pub_sha}" == "2b0348d7c49b09cf9eeb922e9215c579f211babb08b4935bdbacd5f3a1aaad1d" ]] \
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
#!/usr/bin/env bash
# vigicortex-enroll.sh — enroll this VM to the vigicortex hub (push model, read-only).
#
# What it does:
#   1. Detects what is on this host: OS info, systemd services, docker containers, log sources.
#   2. Interactively lets the operator choose what this VM will report (or non-interactive = all).
#   3. Enrolls with the hub (POST /enroll) -> becomes 'pending'.
#   4. Polls the hub until the operator approves it, then fetches the bearer
#      token + the per-target log identity (vc-<hostname>, spec 2026-11-23).
#   5. Persists the agent config and pushes the OS inventory as the first report.
#   6. Installs the periodic collector (systemd timer, every 15 min) if root.
#
# The hub holds NO credentials toward this host. This host pushes; it is never reached.
# A VM that is not approved can push nothing (its token is never issued).
set -euo pipefail

HUB="${VIGICORTEX_HUB:?set VIGICORTEX_HUB to the hub base URL (e.g. https://hub:8790 — TLS, CA épinglée dans \$VIGICORTEX_CONF_DIR/ca.crt)}"
LOKI_URL="${VIGICORTEX_LOKI_URL:-}"
LOKI_USER="${VIGICORTEX_LOKI_USER:-}"
LOKI_PASS="${VIGICORTEX_LOKI_PASS:-}"
LOKI_CA="${VIGICORTEX_LOKI_CA:-}"
NONINTERACTIVE="${VIGICORTEX_NONINTERACTIVE:-0}"
POLL_INTERVAL="${VIGICORTEX_POLL_INTERVAL:-5}"
POLL_TIMEOUT="${VIGICORTEX_POLL_TIMEOUT:-3600}"
CONF_DIR="${VIGICORTEX_CONF_DIR:-/etc/vigicortex}"
HOSTNAME_VAL="${VIGICORTEX_HOSTNAME:-$(hostname 2>/dev/null || uname -n)}"

# D24 (audit) : canal loki en https — la CA épinglée (posée par le bootstrap
# à $CONF_DIR/ca.crt, 600) vérifie le certificat de la gateway, signé par le
# CA du hub. Canal https sans CA = jamais de -k : le champ reste vide et la
# génération Alloy ne porte pas de tls (le push échouera franchement côté
# shipper, pas un TLS non vérifié).
if [[ -z "$LOKI_CA" && "$LOKI_URL" == https://* && -f "$CONF_DIR/ca.crt" ]]; then
  LOKI_CA="$CONF_DIR/ca.crt"
fi

log()  { printf '\033[1;34m[vigicortex]\033[0m %s\n' "$*" >&2; }
warn() { printf '\033[1;33m[vigicortex:warn]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[vigicortex:error]\033[0m %s\n' "$*" >&2; exit 1; }

command -v curl >/dev/null 2>&1 || die "curl is required"

# Canal chiffré (audit HAUT-3) : le hub enrollment est en TLS ; le CA du hub
# est épinglé par le fichier posé par le bootstrap ($CONF_DIR/ca.crt, mode
# 600). FAIL-CLOSED : un hub https sans CA épinglée = échec explicite —
# jamais de TLS « -k » (non vérifié), jamais de repli http.
CA_CERT="${CONF_DIR}/ca.crt"
CA_ARGS=()
# Résout une fois l'argumentation CA des appels hub (http + push_report) :
# un hub https exige la CA épinglée ; un hub http (test local) n'en a pas.
ca_setup() {
  if [[ "$HUB" == https://* ]]; then
    [[ -f "$CA_CERT" ]] || die "canal https sans CA épinglée ($CA_CERT manquant) — le bootstrap pose ce fichier ; sans lui aucune vérification TLS n'est possible"
    CA_ARGS=(--cacert "$CA_CERT")
  fi
}
ca_setup

# ---------- JSON helpers (dependency-free; the hub JSON shape is ours) ----------
json_get() {  # json_get '<json>' '<key>' -> string value ("" if absent)
  sed -n 's/.*"'"$2"'"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' <<<"$1" | head -n1
}
json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"; s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"; s="${s//$'\r'/\\r}"; s="${s//$'\t'/\\t}"
  printf '%s' "$s"
}
to_json_array() {  # stdin: newline list -> JSON array of strings on stdout
  local out="" line
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    [[ -n "$out" ]] && out+=", "
    out+="\"$(json_escape "$line")\""
  done
  printf '[%s]' "$out"
}

http() {  # http <method> <path> [json-body] -> body on stdout
  local method="$1" path="$2" body="${3:-}"
  if [[ -n "$body" ]]; then
    curl -fsS "${CA_ARGS[@]}" -X "$method" -H 'Content-Type: application/json' -d "$body" "$HUB$path"
  else
    curl -fsS "${CA_ARGS[@]}" -X "$method" "$HUB$path"
  fi
}

# ---------- detection (pure: emit text/JSON, no side effects) ----------
detect_os_info() {
  local pretty="" id="" ver="" kernel arch cpus
  if [[ -r /etc/os-release ]]; then
    pretty="$(. /etc/os-release && printf '%s' "${PRETTY_NAME:-unknown}")"
    id="$(. /etc/os-release && printf '%s' "${ID:-unknown}")"
    ver="$(. /etc/os-release && printf '%s' "${VERSION_ID:-}")"
  fi
  kernel="$(uname -r 2>/dev/null || echo unknown)"
  arch="$(uname -m 2>/dev/null || echo unknown)"
  cpus="$(nproc 2>/dev/null || echo 0)"
  printf '{"name":"%s","id":"%s","version":"%s","kernel":"%s","arch":"%s","cpus":%s}' \
    "$(json_escape "$pretty")" "$(json_escape "$id")" "$(json_escape "$ver")" \
    "$(json_escape "$kernel")" "$(json_escape "$arch")" "$cpus"
}
detect_services() {
  systemctl list-units --type=service --state=running --no-legend --no-pager 2>/dev/null \
    | awk '{print $1}' | sed 's/\.service$//' || true
}
# Socket docker : rootless (DOCKER_HOST, ou un socket /run/user/*/docker.sock)
# ou rootful (défaut). L'enrôlement tourne en root (install du service) → pas
# de DOCKER_HOST dans l'env root → le scan /run/user/*/docker.sock couvre le cas
# rootless (l'alloy root atteint ce socket — vérifié 26/11).
detect_docker_sock() {
  local base="${VIGICORTEX_RUN_USER_DIR:-/run/user}"
  if [[ -n "${DOCKER_HOST:-}" ]]; then
    printf '%s\n' "$DOCKER_HOST"
    return 0
  fi
  local s
  for s in "$base"/*/docker.sock; do
    if [[ -S "$s" ]]; then printf 'unix://%s\n' "$s"; return 0; fi
  done
  printf 'unix:///var/run/docker.sock\n'
}
detect_containers() {
  command -v docker >/dev/null 2>&1 || return 0
  local sock
  sock="$(detect_docker_sock)"
  docker -H "$sock" ps --format '{{.Names}}' 2>/dev/null || true
}
detect_log_sources() {
  local sock
  {
    printf 'journal\n'
    ls -1 /var/log/*.log 2>/dev/null || true
    if command -v docker >/dev/null 2>&1; then
      sock="$(detect_docker_sock)"
      docker -H "$sock" ps --format '{{.Names}}' 2>/dev/null | sed 's|^|docker:|; s|$|\.log|' || true
    fi
  } | sort -u
}

# ---------- interactive selection ----------
choose() {  # choose '<label>' ; reads newline list on stdin -> prints selected
  local label="$1"
  local items=()
  mapfile -t items
  local n=${#items[@]}
  [[ $n -eq 0 ]] && return 0
  if [[ "$NONINTERACTIVE" == "1" || ! -t 0 ]]; then
    printf '%s\n' "${items[@]}"
    return 0
  fi
  log "Found $n $label:"
  local i
  for i in "${!items[@]}"; do printf '  %2d) %s\n' "$((i + 1))" "${items[$i]}"; done
  local read
  read -r -p "  report all [a], none [n], or numbers (e.g. 1,3,5)? [a] " read
  read="${read:-a}"
  local out=()
  if [[ "$read" == "a" || -z "$read" ]]; then
    printf '%s\n' "${items[@]}"
  elif [[ "$read" == "n" ]]; then
    :
  else
    local IFS=','
    local pick
    for pick in $read; do
      local idx=$((pick - 1))
      if (( idx >= 0 && idx < n )); then out+=("${items[$idx]}"); fi
    done
    printf '%s\n' "${out[@]}"
  fi
}

# Leçons :
#   1. sélection et ajout sont deux étapes distinctes — choose() sélectionne
#      (liste détectée), choose_logs() ajoute en plus (grammaire log-sources.conf) ;
#   2. le non-interactif reste byte-identique (tout, pas d'ajout) : c'est le
#      contrat que les flux et l'automatisation comptent ;
#   3. set -u + tableau vide : jamais de `printf '%s\n' "${arr[@]}"` nu quand
#      arr peut être vide — le piège latent de choose(), non répliqué ici.
# Prompts opérateur sur le terminal (VIGICORTEX_TTY, défaut /dev/tty — même
# mécanisme fd 3 que alloy_pick_tmpdir) : stdin transporte la liste détectée
# (mapfile y bloque sans EOF si c'est un tty — d'où ce canal séparé).
choose_logs() {  # reads newline list of detected log sources on stdin
                 # -> prints selected + custom on stdout, one per line
  local items=()
  mapfile -t items
  local n=${#items[@]}
  (( n == 0 )) && return 0
  local tty="${VIGICORTEX_TTY:-/dev/tty}"
  if [[ "$NONINTERACTIVE" == "1" || ! -r "$tty" ]]; then
    printf '%s\n' "${items[@]}"
    return 0
  fi
  exec 3<"$tty" || { warn "ouverture du terminal impossible ($tty) — sources détectées conservées";
                     printf '%s\n' "${items[@]}"; return 0; }
  log "Found $n log sources:"
  local i
  for i in "${!items[@]}"; do printf '  %2d) %s\n' "$((i + 1))" "${items[$i]}" >&2; done
  local read
  printf '  report all [a], none [n], or numbers (e.g. 1,3)? [a] ' >&2
  IFS= read -r read <&3 || read=""
  read="${read:-a}"
  local sel=()
  if [[ "$read" == "a" || -z "$read" ]]; then
    sel=("${items[@]}")
  elif [[ "$read" != "n" ]]; then
    local IFS=','
    local pick
    for pick in $read; do
      local idx=$((pick - 1))
      if (( idx >= 0 && idx < n )); then sel+=("${items[$idx]}"); fi
    done
  fi
  local add
  printf '  add custom log sources [/chemin (GLOB ok), <nom>:/chemin, docker:<conteneur>, journal — séparés par virgules, vide = aucun]: ' >&2
  IFS= read -r add <&3 || add=""
  exec 3>&-
  local out=()
  (( ${#sel[@]} > 0 )) && out=("${sel[@]}")
  local parts=()
  IFS=', ' read -ra parts <<<"$add"
  local entry dup s
  for entry in "${parts[@]}"; do
    [[ -n "$entry" ]] || continue
    dup=0
    if (( ${#out[@]} > 0 )); then
      for s in "${out[@]}"; do
        if [[ "$s" == "$entry" ]]; then dup=1; break; fi
      done
    fi
    (( dup == 0 )) && out+=("$entry")
  done
  if (( ${#out[@]} > 0 )); then
    printf '%s\n' "${out[@]}"
  fi
  return 0
}

# ---------- enrollment flow ----------
enroll() {
  local payload="$1"
  local resp
  resp="$(http POST /enroll "$payload")"
  local id
  id="$(json_get "$resp" id)"
  [[ -n "$id" ]] || die "enrollment failed: no id in response: $resp"
  printf '%s' "$id"
}

wait_for_approval() {  # wait_for_approval <id> -> prints on approval :
                       #   ligne 1 = token bearer
                       #   ligne 2 = log_user (identité log propre, spec
                       #             2026-11-23 gateway-log-hardening V2)
                       #   ligne 3 = log_pass (vide si hub pré-spéc : le
                       #             shipper garde le seed partagé)
                       # 1 on reject/timeout
  local id="$1"
  local deadline=$(( $(date +%s) + POLL_TIMEOUT ))
  log "Enrolled as $id — waiting for operator approval (timeout ${POLL_TIMEOUT}s)..."
  while :; do
    local resp
    # /poll = route CIBLE (l'id 128-bit est la capacité ; /status est
    # admin-only depuis l'audit CRITIQUE-1).
    if ! resp="$(http GET "/enroll/${id}/poll" 2>/dev/null)"; then
      sleep "$POLL_INTERVAL"; continue
    fi
    local st
    st="$(json_get "$resp" status)"
    case "$st" in
      approved)
        local tok
        tok="$(json_get "$resp" token)"
        [[ -n "$tok" ]] || die "approved but no token in: $resp"
        printf '%s\n%s\n%s\n' "$tok" \
          "$(json_get "$resp" log_user)" "$(json_get "$resp" log_pass)"
        return 0
        ;;
      rejected)
        warn "Enrollment rejected by the operator."
        return 1
        ;;
    esac
    if (( $(date +%s) >= deadline )); then
      warn "Timed out waiting for approval (still: ${st:-pending})."
      return 1
    fi
    sleep "$POLL_INTERVAL"
  done
}

push_report() {  # push_report <token> <type> <json-data>
  local token="$1" type="$2" data="$3"
  local body
  body="$(printf '{"type":"%s","data":%s}' "$(json_escape "$type")" "$data")"
  curl -fsS "${CA_ARGS[@]}" -X POST -H 'Content-Type: application/json' -H "Authorization: Bearer $token" \
    -d "$body" "$HUB/report" >/dev/null
}

# ---------- log shipper (opt-in côté cible) ----------------------------------
# Installe le binaire Grafana Alloy (releases GitHub, arch native), génère la
# config depuis les sources sélectionnées (journal + fichiers + containers
# docker), et met en place le service systemd qui pousse vers le Loki du hub.
# Le shipper ne tient aucun secret : un endpoint de push, rien d'autre.
#
# Garde espace disque : l'extraction se fait dans un tmp (zip ~300 Mo + binaire
# ~600 Mo). Sur une cible avec un /tmp petit, l'ancienne extraction (mktemp
# bare, dans /tmp) échouait en « No space left on device » et désactivait les
# logs silencieusement. On vérifie donc AVANT (seuil préliminaire), EXACTEMENT
# après le téléchargement (taille décompressée), et à la DESTINATION finale,
# et on chiffre TOUJOURS l'échec (jamais d'échec silencieux).
#   - WT_ALLOY_MIN_FREE_KB : seuil préliminaire (KB, défaut 1200000 ≈ 1.2 Go)
#   - WT_ALLOY_BIN_DEST    : destination du binaire (défaut /usr/local/bin/alloy)

# space_free_kb <dir> : KB libres du filesystem portant <dir> (un seul df ;
# df localise son header — d'où tail -n1 ; les tests stubent df par un shim
# PATH qui respecte la signature `df -k --output=avail <dir>`).
space_free_kb() {
  df -k --output=avail "$1" 2>/dev/null | tail -n1 | tr -d '[:space:]'
}

# hum_kb <kb> : nombre lisible (Ko/Mo/Go) pour les messages chiffrés.
hum_kb() {
  local kb="${1:-}"
  [[ "$kb" =~ ^[0-9]+$ ]] || { printf '? Ko'; return 0; }
  if   (( kb >= 1048576 )); then awk -v k="$kb" 'BEGIN{printf "%.2f Go", k/1048576}'
  elif (( kb >= 1024 ));  then awk -v k="$kb" 'BEGIN{printf "%.0f Mo", k/1024}'
  else                          printf '%d Ko' "$kb"; fi
}

# alloy_zip_size_kb <zip> : taille DÉCOMPRESSÉE totale en KB (somme des
# file_size des membres, via zipfile — aucun réseau).
alloy_zip_size_kb() {
  python3 -c 'import sys, zipfile
print(sum(i.file_size for i in zipfile.ZipFile(sys.argv[1]).infolist()) // 1024)' "$1"
}

# alloy_pick_tmpdir : choisit le répertoire temporaire d'extraction (liste
# EXPLICITE et déterministe /tmp puis /var/tmp — $TMPDIR hors périmètre).
# Un candidat est éligible si mktemp -d y réussit ET si l'espace libre du
# filesystem le portant est >= WT_ALLOY_MIN_FREE_KB. Aucun candidat éligible :
#   - interactif (VIGICORTEX_NONINTERACTIVE != 1 + TTY lisible) : invite
#     l'opérateur SUR LE TTY — Entrée = désactiver les logs, ou un chemin
#     absolu (max 3 essais ; le chemin doit exister + passer mktemp + le seuil) ;
#   - non-interactif : dégradé immédiat.
# Émet le tmp choisi (stdout) ; renvoie 1 (dégradé chiffré) sinon.
alloy_pick_tmpdir() {
  local min_free="${WT_ALLOY_MIN_FREE_KB:-1200000}"
  [[ "$min_free" =~ ^[0-9]+$ ]] || min_free=1200000   # garde : seuil non numérique
  local cand tmp free detail
  detail=""
  for cand in /tmp /var/tmp; do
    tmp="$(mktemp -d "$cand/vc-alloy.XXXXXX" 2>/dev/null)" || continue
    free="$(space_free_kb "$cand" 2>/dev/null)" || free=""
    detail+="$cand=$(hum_kb "$free") "
    if [[ "$free" =~ ^[0-9]+$ ]] && (( free >= min_free )); then
      printf '%s\n' "$tmp"
      return 0
    fi
    rm -rf "$tmp"
  done
  detail="${detail% }"

  if [[ "${VIGICORTEX_NONINTERACTIVE:-0}" != "1" && -r "${VIGICORTEX_TTY:-/dev/tty}" ]]; then
    warn "espace insuffisant pour l'extraction alloy [$detail ; seuil $(hum_kb "$min_free")] — un autre emplacement reste possible"
    local tty="${VIGICORTEX_TTY:-/dev/tty}"
    exec 3<"$tty" || { warn "ouverture du terminal impossible ($tty) — logs désactivés [$detail]"; return 1; }
    local try path
    for (( try=1; try<=3; try++ )); do
      tmp=""
      printf "Entrée pour désactiver les logs, ou chemin absolu d'un autre répertoire : " >&2
      IFS= read -r path <&3 || path=""
      if [[ -z "$path" ]]; then
        exec 3>&-
        warn "logs désactivés (pas d'emplacement d'extraction suffisant : $detail)"
        return 1
      fi
      if [[ -d "$path" ]]; then
        tmp="$(mktemp -d "$path/vc-alloy.XXXXXX" 2>/dev/null)" || tmp=""
      fi
      if [[ -n "$tmp" && -d "$path" ]] && free="$(space_free_kb "$path" 2>/dev/null)" \
         && [[ "$free" =~ ^[0-9]+$ ]] && (( free >= min_free )); then
        exec 3>&-
        printf '%s\n' "$tmp"
        return 0
      fi
      if [[ -n "${tmp:-}" ]]; then rm -rf "$tmp"; fi
      warn "chemin non éligible : $path (essai $try/3) [$detail]"
    done
    exec 3>&-
    warn "3 essais épuisés — logs désactivés [$detail]"
    return 1
  fi

  warn "espace insuffisant pour l'extraction alloy [$detail ; seuil $(hum_kb "$min_free")] — logs désactivés (vuls/état restent actifs)"
  return 1
}

install_alloy() {
  command -v python3 >/dev/null 2>&1 || { warn "python3 requis pour l'installation alloy (extraction zip) — logs désactivés"; return 1; }
  local arch
  case "$(uname -m)" in
    x86_64)  arch="amd64" ;;
    aarch64) arch="arm64" ;;
    *) warn "arch non supportée pour alloy : $(uname -m) — logs désactivés"; return 1 ;;
  esac
  [[ -n "$LOKI_URL" ]] || { warn "VIGICORTEX_LOKI_URL non défini — logs désactivés (vuls/état restent actifs)"; return 1; }
  local bin_dest="${WT_ALLOY_BIN_DEST:-/usr/local/bin/alloy}"

  # §1 : répertoire temporaire d'extraction (liste explicite + espace vérifié
  # AVANT ; fallback interactif). Dégradé chiffré si aucun emplacement ne passe.
  local tmp
  if ! tmp="$(alloy_pick_tmpdir)"; then
    return 1
  fi
  log "utilisation de $tmp pour l'extraction alloy"

  local url
  url="$(curl -fsS https://api.github.com/repos/grafana/alloy/releases/latest \
    | sed -n 's/.*"browser_download_url": *"\([^"]*alloy-linux-'$arch'\.zip\)".*/\1/p' | head -n1)"
  [[ -n "$url" ]] || { warn "binaire alloy ($arch) introuvable dans les releases — logs désactivés"; rm -rf "$tmp"; return 1; }

  if ! curl -fsSL "$url" -o "$tmp/alloy.zip"; then
    warn "téléchargement alloy échoué — logs désactivés"
    rm -rf "$tmp"; return 1
  fi

  # §2 : vérification EXACTE après téléchargement — la taille décompressée du
  # zip (somme des membres) + 10 % de marge doit tenir dans l'espace libre du
  # tmp. Filet contre les releases futures qui grossiraient au-delà du seuil
  # préliminaire de §1.
  local zip_kb avail needed
  zip_kb="$(alloy_zip_size_kb "$tmp/alloy.zip" 2>/dev/null)" || zip_kb=""
  avail="$(space_free_kb "$tmp" 2>/dev/null)" || avail=""
  if ! [[ "$zip_kb" =~ ^[0-9]+$ ]] || ! [[ "$avail" =~ ^[0-9]+$ ]]; then
    warn "impossible de mesurer l'espace / la taille décompressée pour alloy — logs désactivés"
    rm -rf "$tmp"; return 1
  fi
  needed=$(( zip_kb * 11 / 10 ))
  if (( avail < needed )); then
    warn "espace insuffisant pour l'extraction alloy : $(hum_kb "$avail") dispo / $(hum_kb "$needed") requis (besoin : $(hum_kb "$zip_kb") décompressé + 10 %) — logs désactivés"
    rm -rf "$tmp"; return 1
  fi

  if ! python3 -m zipfile -e "$tmp/alloy.zip" "$tmp/"; then
    warn "extraction alloy échouée — logs désactivés"
    rm -rf "$tmp"; return 1
  fi
  local bin
  bin="$(find "$tmp" -name "alloy-linux-$arch" -type f | head -n1)"
  [[ -n "$bin" ]] || bin="$(find "$tmp" -name 'alloy*' -type f | head -n1)"
  [[ -n "$bin" ]] || { warn "binaire alloy absent de l'archive — logs désactivés"; rm -rf "$tmp"; return 1; }

  # §3 : destination finale (WT_ALLOY_BIN_DEST) — l'espace libre du filesystem
  # qui porte le répertoire de destination doit tenir le binaire + 10 %.
  local bin_bytes bin_kb dest_dir dest_free needed3
  bin_bytes="$(stat -c %s "$bin" 2>/dev/null || echo 0)"; bin_bytes="${bin_bytes//[!0-9]/}"; [[ "$bin_bytes" =~ ^[0-9]+$ ]] || bin_bytes=0
  bin_kb=$(( bin_bytes / 1024 ))
  dest_dir="$(dirname "$bin_dest")"
  dest_free="$(space_free_kb "$dest_dir" 2>/dev/null)" || dest_free=""
  if ! [[ "$dest_free" =~ ^[0-9]+$ ]]; then
    warn "impossible de mesurer l'espace de la destination $bin_dest — logs désactivés"
    rm -rf "$tmp"; return 1
  fi
  needed3=$(( bin_kb * 11 / 10 ))
  if (( dest_free < needed3 )); then
    warn "espace insuffisant à la destination $bin_dest : $(hum_kb "$dest_free") dispo / $(hum_kb "$needed3") requis (binaire $(hum_kb "$bin_kb") + 10 %) — logs désactivés"
    rm -rf "$tmp"; return 1
  fi

  if ! install -m 755 "$bin" "$bin_dest"; then
    warn "installation de $bin_dest a échoué — logs désactivés"
    rm -rf "$tmp"; return 1
  fi
  rm -rf "$tmp"
  log "alloy installé : $(alloy --version 2>/dev/null | head -n1 || echo ok)"

  # Instruction : log-sources.conf (une source par ligne, éditable à la main).
  # Formats : journal | /chemin (GLOB ok) | app:/chemin | docker:<conteneur>
  # C'est le fichier à éditer pour ajouter des répertoires de logs ; le module
  # gen_alloy.py (même dossier que ce script) en régénère alloy.hcl.
  local src_dir dock_sock
  src_dir="$(dirname "$(readlink -f "$0")")"
  dock_sock="$(detect_docker_sock)"
  mkdir -p "$CONF_DIR"
  {
    echo "# VigiCortex — sources de logs à surveiller (une par ligne ; # = commentaire)"
    echo "#   journal            -> journal systemd"
    echo "#   /chemin            -> fichier de log (GLOB ok : /var/log/app/*.log)"
    echo "#   app:/chemin        -> idem + label Loki app=\"app\""
    echo "#   docker:<conteneur> -> logs d'un conteneur docker"
    local entry dn
    while IFS= read -r entry; do
      [[ -z "$entry" ]] && continue
      case "$entry" in
        journal)  echo "journal" ;;
        docker:*) dn="${entry#docker:}"; echo "docker:${dn%.log}" ;;
        *)        echo "$entry" ;;
      esac
    done <<<"$sel_logs"
  } > "$CONF_DIR/log-sources.conf"
  chmod 644 "$CONF_DIR/log-sources.conf"

  # Le générateur doit être présent AVANT de tenter quoi que ce soit : sans
  # lui, la redirection ci-dessous créerait un alloy.hcl vide (silencieux).
  [[ -f "$src_dir/alloy/gen_alloy.py" ]] || {
    warn "générateur alloy absent ($src_dir/alloy/gen_alloy.py) — logs désactivés"
    rm -rf "$tmp"; return 1
  }

  # Génère alloy.hcl depuis l'instruction (module gen_alloy.py)
  if ! python3 "$src_dir/alloy/gen_alloy.py" generate "$CONF_DIR/log-sources.conf" \
    --host "$HOSTNAME_VAL" --loki-url "$LOKI_URL" --loki-user "$LOKI_USER" --loki-pass "$LOKI_PASS" \
    --docker-host "$dock_sock" \
    ${LOKI_CA:+--loki-ca "$LOKI_CA"} \
    > "$CONF_DIR/alloy.hcl"; then
    rm -f "$CONF_DIR/alloy.hcl"
    warn "génération de alloy.hcl échouée — logs désactivés"
    rm -rf "$tmp"; return 1
  fi
  # L'embed du pass dans le HCL (basic_auth) : jamais world-readable.
  chmod 600 "$CONF_DIR/alloy.hcl"
  log "log-sources.conf + alloy.hcl générés ($CONF_DIR/, alloy.hcl 600)"

  # systemd (root requis pour journal + socket docker)
  if [[ "$EUID" != "0" ]]; then
    warn "alloy installé mais service systemd non activé (root requis) — les logs ne seront pas poussés"
    return 1
  fi
  install -m 644 "$(dirname "$(readlink -f "$0")")/alloy/vigicortex-alloy.service" /etc/systemd/system/vigicortex-alloy.service
  systemctl daemon-reload
  systemctl enable --now vigicortex-alloy
  sleep 2
  # Détail du message : dérivé de la sélection log sources (fichiers = entrées
  # ^/ ou ^app:, containers = entrées ^docker:). Sous set -u, grep ne doit pas
  # couper le run : chaque appel est gardé par « || true ».
  local log_files log_dockers
  log_files="$(grep -E '^(/|app:)' <<<"$sel_logs" || true)"
  log_dockers="$(grep -E '^docker:' <<<"$sel_logs" || true)"
  if systemctl is-active --quiet vigicortex-alloy; then
    log "shipper logs actif : journal$( [[ -n "$log_files" ]] && echo " + fichiers" )$( [[ -n "$log_dockers" ]] && echo " + containers" ) -> $LOKI_URL"
  else
    warn "service vigicortex-alloy pas actif : $(systemctl status vigicortex-alloy --no-pager -l | tail -n2)"
    return 1
  fi
}

# ---------- identité log par cible (spec 2026-11-23 gateway-log-hardening) --
# install_alloy_identity : après approbation, le hub livre l'identité log de
# la cible (user vc-<hostname> + pass aléatoire, via /poll). Le shipper est
# installé AVANT l'approbation (flux bootstrap — il démarre avec le seed
# partagé) : on régénère alloy.hcl avec l'identité propre puis on redémarre
# le service. No-op si l'identité est absente (hub pré-spec) ou si le
# shipper n'est pas installé (pas d'alloy.hcl) : il garde le seed partagé.
install_alloy_identity() {
  [[ -n "$LOKI_USER" && -n "$LOKI_PASS" && -f "$CONF_DIR/alloy.hcl" ]] || return 0
  local src_dir dock_sock
  src_dir="$(dirname "$(readlink -f "$0")")"
  dock_sock="$(detect_docker_sock)"
  if [[ ! -f "$src_dir/alloy/gen_alloy.py" || ! -f "$CONF_DIR/log-sources.conf" ]]; then
    warn "identité log reçue mais régénération de alloy.hcl impossible (générateur ou log-sources.conf absent) — le shipper garde les credentials actuelles"
    return 1
  fi
  if ! python3 "$src_dir/alloy/gen_alloy.py" generate "$CONF_DIR/log-sources.conf" \
    --host "$HOSTNAME_VAL" --loki-url "$LOKI_URL" --loki-user "$LOKI_USER" --loki-pass "$LOKI_PASS" \
    --docker-host "$dock_sock" \
    ${LOKI_CA:+--loki-ca "$LOKI_CA"} \
    > "$CONF_DIR/alloy.hcl.new"; then
    rm -f "$CONF_DIR/alloy.hcl.new"
    warn "régénération de alloy.hcl échouée (identité log non appliquée)"
    return 1
  fi
  chmod 600 "$CONF_DIR/alloy.hcl.new"
  mv "$CONF_DIR/alloy.hcl.new" "$CONF_DIR/alloy.hcl"
  log "alloy.hcl régénéré avec l'identité log propre ($LOKI_USER, mode 600)"
  if command -v systemctl >/dev/null 2>&1 && [[ "$EUID" == "0" ]] \
     && [[ -f /etc/systemd/system/vigicortex-alloy.service ]]; then
    if systemctl restart vigicortex-alloy; then
      log "shipper redémarré (vigicortex-alloy)"
    else
      warn "redémarrage du shipper en échec : $(systemctl status vigicortex-alloy --no-pager -l 2>/dev/null | tail -n1)"
    fi
  fi
  return 0
}

# ---------- collecteur périodique (timer systemd) ---------------------------
# Le collecteur (read-only sur la cible) pousse état + inventaire paquets +
# disques au hub. Les unités voyagent avec le client (même répertoire que ce
# script) ; leur installation demande root (systemd), sinon avertissement.
install_collect_timer() {
  local src_dir
  src_dir="$(dirname "$(readlink -f "$0")")"
  command -v systemctl >/dev/null 2>&1 || {
    warn "systemd absent sur cette cible — planifier le collecteur manuellement (cron */15 : $src_dir/vigicortex-collect.sh)"
    return 0
  }
  if [[ "$EUID" != "0" ]]; then
    warn "timer du collecteur non installé (root requis) : sudo install -m 644 ${src_dir}/vigicortex-collect.{service,timer} /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl enable --now vigicortex-collect.timer"
    return 0
  fi
  install -m 644 "$src_dir/vigicortex-collect.service" /etc/systemd/system/vigicortex-collect.service
  install -m 644 "$src_dir/vigicortex-collect.timer" /etc/systemd/system/vigicortex-collect.timer
  systemctl daemon-reload
  systemctl enable --now vigicortex-collect.timer
  if systemctl is-active --quiet vigicortex-collect.timer; then
    log "collecteur planifié : vigicortex-collect.timer (toutes les 15 min — état + paquets + disques)"
  else
    warn "timer du collecteur pas actif : $(systemctl status vigicortex-collect.timer --no-pager -l | tail -n2)"
  fi
}

# ---------- mise à jour auto du client (timer systemd) ---------------------
# Le client se met à jour seul : à chaque run, la cible tire l'empreinte du
# client du hub (GET /client/manifest, token), et ne télécharge QUE les
# fichiers changés (hashes vérifiés, swap atomique, lastgood conservé).
# Un run sans changement est quasi gratuit (un manifeste de ~2 Ko).
install_sync_timer() {
  local src_dir
  src_dir="$(dirname "$(readlink -f "$0")")"
  command -v systemctl >/dev/null 2>&1 || {
    warn "systemd absent sur cette cible — planifier le sync manuellement (cron */15 : $src_dir/vigicortex-sync.sh)"
    return 0
  }
  if [[ "$EUID" != "0" ]]; then
    warn "timer de sync non installé (root requis) : sudo install -m 644 ${src_dir}/vigicortex-sync.{service,timer} /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl enable --now vigicortex-sync.timer"
    return 0
  fi
  install -m 644 "$src_dir/vigicortex-sync.service" /etc/systemd/system/vigicortex-sync.service
  install -m 644 "$src_dir/vigicortex-sync.timer" /etc/systemd/system/vigicortex-sync.timer
  systemctl daemon-reload
  systemctl enable --now vigicortex-sync.timer
  if systemctl is-active --quiet vigicortex-sync.timer; then
    log "sync client planifié : vigicortex-sync.timer (toutes les 15 min — mise à jour auto du client)"
  else
    warn "timer de sync pas actif : $(systemctl status vigicortex-sync.timer --no-pager -l | tail -n2)"
  fi
}

# ---------- main ----------
main() {
  log "Enrolling host '$HOSTNAME_VAL' to $HUB"

  # 1. detect
  local os_info services containers logs
  os_info="$(detect_os_info)"
  log "OS: $os_info"
  mapfile -t services < <(detect_services)
  mapfile -t containers < <(detect_containers)
  mapfile -t logs < <(detect_log_sources)

  # 2. interactive selection
  local sel_services sel_containers sel_logs
  sel_services="$(choose "services" < <(printf '%s\n' "${services[@]}"))"
  sel_containers="$(choose "containers" < <(printf '%s\n' "${containers[@]}"))"
  sel_logs="$(choose_logs < <(printf '%s\n' "${logs[@]}"))"

  local arr_services arr_containers arr_logs
  arr_services="$(to_json_array <<<"$sel_services")"
  arr_containers="$(to_json_array <<<"$sel_containers")"
  arr_logs="$(to_json_array <<<"$sel_logs")"

  # 2b. log shipper Alloy (opt-in) : journal + fichiers + containers -> Loki hub
  local do_alloy=0
  if [[ "${VIGICORTEX_INSTALL_ALLOY:-0}" == "1" ]]; then
    do_alloy=1
  elif [[ "$NONINTERACTIVE" != "1" && -t 0 ]]; then
    read -r -p "  installer le shipper de logs (Alloy) sur cette cible ? [o/N] " ans
    [[ "${ans:-}" =~ ^[oO] ]] && do_alloy=1
  fi
  if [[ "$do_alloy" == "1" ]]; then
    install_alloy || warn "Alloy non opérationnel (les logs ne seront pas poussés par cette cible)"
  fi

  local ip
  ip="$(hostname -I 2>/dev/null | awk '{print $1}')"

  # 3. build + send enrollment
  local payload
  payload="$(printf '{"hostname":"%s","ip":"%s","os_info":%s,"services":%s,"containers":%s,"logs":%s,"propose":{"services":%s,"containers":%s,"logs":%s}}' \
    "$(json_escape "$HOSTNAME_VAL")" "$(json_escape "$ip")" "$os_info" \
    "$arr_services" "$arr_containers" "$arr_logs" \
    "$arr_services" "$arr_containers" "$arr_logs")"

  local eid
  eid="$(enroll "$payload")"

  # 4. wait for approval -> token (+ identité log par cible, spec 2026-11-23)
  local approval token log_user log_pass
  approval="$(wait_for_approval "$eid")" || die "not approved; nothing to do"
  token="$(sed -n '1p' <<<"$approval")"
  log_user="$(sed -n '2p' <<<"$approval")"
  log_pass="$(sed -n '3p' <<<"$approval")"
  [[ -n "$token" ]] || die "approved but no token"
  if [[ -n "$log_user" && -n "$log_pass" ]]; then
    LOKI_USER="$log_user"
    LOKI_PASS="$log_pass"
    log "Approved. Token + identité log propre reçus ($LOKI_USER)."
  else
    log "Approved. Token received (identité log absente — le shipper garde le seed partagé du bootstrap)."
  fi

  # 5. persist config + push OS inventory
  mkdir -p "$CONF_DIR"
  cat > "$CONF_DIR/agent.conf" <<EOF
HUB="$HUB"
HOSTNAME="$HOSTNAME_VAL"
TOKEN="$token"
LOKI_URL="$LOKI_URL"
LOKI_USER="$LOKI_USER"
LOKI_PASS="$LOKI_PASS"
LOKI_CA="$LOKI_CA"
SERVICES_JSON='$arr_services'
CONTAINERS_JSON='$arr_containers'
LOGS_JSON='$arr_logs'
EOF
  chmod 600 "$CONF_DIR/agent.conf"
  log "Agent config written to $CONF_DIR/agent.conf (mode 600)"

  # 5b. Le shipper installé avant l'approbation (flux bootstrap) a démarré
  # avec le seed partagé : appliquer l'identité log propre (régénération
  # alloy.hcl + restart). Non fatal : en échec, le shipper garde le seed
  # (l'IP de la cible est allowlistée et le seed valide tant qu'elle est
  # approuvée — migration douce, spec 2026-11-23).
  install_alloy_identity || true

  push_report "$token" "os" "$(printf '{"os":%s,"services":%s,"containers":%s,"logs":%s}' "$os_info" "$arr_services" "$arr_containers" "$arr_logs")"
  log "Pushed inventory (type=os: os + services + containers + logs)."

  # 6. collecteur périodique (état + paquets + disques → hub, toutes les 15 min)
  install_collect_timer

  # 7. mise à jour auto du client depuis le hub (toutes les 15 min, pull)
  install_sync_timer

  log "Done. This host now reports to $HUB."
}

main "$@"
WTBOOT_ENROLL_EOF

cat > "${CLIENT_DIR}/vigicortex-collect.sh" <<'WTBOOT_COLLECT_EOF'
#!/usr/bin/env bash
# VigiCortex client collector — gathers service state + installed package
# inventory (dpkg) + disk usage + perf (load/mémoire) + drift (ports,
# containers) and pushes it to the hub (systemd timer, 15 min).
# Bande passante maîtrisée — CHANGE-ONLY partout (même règle côté hub pour
# l'historique) :
#   - packages (~25 Ko) : push UNIQUEMENT si l'inventaire a changé ;
#   - state/disk/ports/containers : push UNIQUEMENT si le contenu a changé
#     (disk quantifié au % — used_kb bouge à chaque run, le % est le signal) ;
#   - metrics (load/mémoire/reboot-required, ~200 o) : poussé à CHAQUE run —
#   la charge est volatile, un change-only masquerait les pics.
# L'empreinte SHA-256 locale ($CONF_DIR/<type>.fingerprint) est mise à jour
# UNIQUEMENT après un push réussi (sinon le prochain run réessaie).
# Chaque section est tolérante à la panne : un échec de push n'empêche pas les
# autres (nouvelle tentative au run suivant). CVE detection: on the HUB,
# never on this host.
#
# Push model: this host authenticates with its bearer token and POSTs; the hub
# never reaches in. Without a valid token the hub rejects the push (401).
# CHAQUE flux part en UN POST /report (corps JSON {"type": <type>, "data": …})
# : state, packages, disk, metrics, ports, containers, client. Côté hub,
# l'ingestion
# (hub/enrollment/enroll.py, route /report) stocke chaque type dans
# data/<host>/<type>.latest.json (+ snapshot horodaté).
set -euo pipefail

CONF_DIR="${VIGICORTEX_CONF_DIR:-/etc/vigicortex}"
CONF="$CONF_DIR/agent.conf"
[ -r "$CONF" ] || { echo "no agent config at $CONF (run vigicortex-enroll.sh first)" >&2; exit 1; }
# shellcheck disable=SC1090
source "$CONF"
# HUB/TOKEN sont requis (échec explicite si absents). HOSTNAME est une vraie
# ASSIGNATION avec repli : la ligne « : … "${HOSTNAME:-…}" » n'assignait PAS
# (le builtin « : » n'affecte rien) — quand agent.conf n'a pas de HOSTNAME,
# la variable restait sans liaison et « set -u » crashait à la première
# utilisation (finding 3).
: "${HUB:?HUB not set}" "${TOKEN:?TOKEN not set}"
HOSTNAME="${HOSTNAME:-$(hostname 2>/dev/null || uname -n)}"
PY="${VIGICORTEX_PY:-python3}"

# Canal chiffré (audit HAUT-3) : un hub https exige la CA épinglée
# ($CONF_DIR/ca.crt, posé par le bootstrap). FAIL-CLOSED : https sans CA =
# échec explicite — jamais de TLS « -k » (non vérifié), jamais de repli http.
CA_CERT="$CONF_DIR/ca.crt"
CA_ARGS=()
if [[ "$HUB" == https://* ]]; then
  if [[ -f "$CA_CERT" ]]; then
    CA_ARGS=(--cacert "$CA_CERT")
  else
    echo "error: canal https sans CA épinglée ($CA_CERT manquante) — le bootstrap pose ce fichier ; sans lui aucune vérification TLS n'est possible" >&2
    exit 1
  fi
fi

# Échappement JSON complet (cohérent avec json_escape d'enroll.sh — finding 4) :
# backslash D'ABORD (sinon les séquences qu'on ajoute seraient re-échappées),
# puis guillemet, puis les caractères de contrôle \n/\r/\t (un saut de ligne
# littéral dans une chaîne JSON est INVALIDE pour json.loads côté hub).
json_escape() { local s=${1-}; s=${s//\\/\\\\}; s=${s//\"/\\\"}; s=${s//$'\n'/\\n}; s=${s//$'\r'/\\r}; s=${s//$'\t'/\\t}; printf '%s' "$s"; }

push() { # push <type> <data-json>  (payloads petits)
  local type="$1" data="$2"
  curl -fsS "${CA_ARGS[@]}" -X POST "$HUB/report" -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/json' \
    -d "$(printf '{"type":"%s","data":%s}' "$(json_escape "$type")" "$data")" >/dev/null
}

push_file() { # push_file <type> <fichier-json>  (payloads volumineux : le corps
  # passe par un fichier, jamais en argument shell — ARG_MAX ; le body est
  # composé sur le vol et envoyé via STDIN (--data-binary @-) — plus de
  # fichier temporaire dans /tmp, qui est parfois restreint/quota sur la
  # cible (finding 5))
  local type="$1" file="$2" rc=0
  { printf '{"type":"%s","data":' "$(json_escape "$type")"; cat "$file"; printf '}'; } \
    | curl -fsS "${CA_ARGS[@]}" -X POST "$HUB/report" -H "Authorization: Bearer $TOKEN" \
      -H 'Content-Type: application/json' --data-binary @- >/dev/null || rc=$?
  return $rc
}

# push_change_only <type> <fichier-json> <fingerprint-key> <empreinte>
# Même contrat que la section packages : compare l'empreinte du payload à la
# dernière poussée ($CONF_DIR/<key>.fingerprint), pousse seulement si
# différent, et ne sauvegarde l'empreinte qu'après un push RÉUSSI.
push_change_only() {
  local type="$1" file="$2" fp_key="$3" fp="$4"
  local fp_file="$CONF_DIR/${fp_key}.fingerprint"
  if [[ -f "$fp_file" ]] && [[ "$(cat "$fp_file" 2>/dev/null)" == "$fp" ]]; then
    echo "$type: inchangé — pas de push (change-only)"
    return 0
  fi
  if push_file "$type" "$file"; then
    printf '%s\n' "$fp" >"$fp_file" 2>/dev/null \
      || echo "warn: empreinte non sauvegardée ($fp_file) — prochain push redoublé" >&2
    echo "pushed $type (CHANGÉ) -> $HUB"
  else
    echo "warn: push $type échoué — nouvelle tentative au prochain run" >&2
  fi
}

fingerprint_of() { # fingerprint_of <fichier>
  "$PY" -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"
}

# --- state: check each selected service via systemctl ------------------------
state_entries=""
n=0
while IFS= read -r svc; do
  [ -z "$svc" ] && continue
  st="unknown"
  if command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet "$svc" 2>/dev/null; then st="up"; else st="down"; fi
  fi
  [ "$n" -gt 0 ] && state_entries="$state_entries,"
  state_entries="$state_entries{\"name\":\"$(json_escape "$svc")\",\"status\":\"$st\"}"
  n=$((n + 1))
done < <("$PY" -c 'import json, sys
try:
    for x in json.loads(sys.argv[1] or "[]"):
        print(x)
except Exception:
    pass' "${SERVICES_JSON:-[]}")


# Unités systemd en échec (pas seulement les services SUIVIS : un service
# tombé que personne n'a mis dans la liste resterait invisible sinon).
failed_entries=""
nf=0
if command -v systemctl >/dev/null 2>&1; then
  while IFS= read -r unit; do
    [ -z "$unit" ] && continue
    [ "$nf" -gt 0 ] && failed_entries="$failed_entries,"
    failed_entries="$failed_entries\"$(json_escape "$unit")\""
    nf=$((nf + 1))
  done < <(systemctl --failed --no-legend 2>/dev/null | awk '{print $1}')
fi

STATE_JSON="$(printf '{"host":"%s","services":[%s],"failed_units":[%s]}' \
  "$(json_escape "$HOSTNAME")" "$state_entries" "$failed_entries")"
state_tmp="$(mktemp)"; printf '%s' "$STATE_JSON" >"$state_tmp"
push_change_only "state" "$state_tmp" "state" "$(fingerprint_of "$state_tmp")"
rm -f "$state_tmp"

# --- vulns : push de l'inventaire de paquets (détection CVE côté hub) --------
# La cible ne porte AUCUN scanner et n'ouvre AUCUNE connexion SSH : elle pousse
# la liste des paquets installés (dpkg, lecture seule, sans root) + l'OS
# courant. Côté hub, le job vulns/detect.py construit le ScanResult Vuls, le
# passe au serveur Vuls (DB CVE 15 Go, 127.0.0.1 du hub) et stocke le résultat
# enrichi (vuls.latest.json) que le digest consomme.
if command -v dpkg >/dev/null 2>&1; then
  pkgs=""; n=0
  # dpkg-query (un seul passage), même requête que le scanner Debian de Vuls :
  #   binary:Package (peut porter :arch), Status-Abbrev (« ii »), Version,
  #   source:Package (« nom (version) »), source:Version.
  # Le mapping binaire→paquet SOURCE est obligatoire pour la détection CVE :
  # les données Debian de Vuls sont keyées par paquet source — sans lui, la
  # détection renvoie TOUJOURS 0 CVE (silence factice).
  # Quand source est vide, dpkg l'a omis car source == binaire → par défaut
  # on le prend au nom du binaire (comportement du scanner Vuls).
  while IFS=',' read -r name st ver src srcver; do
    st="${st//[[:space:]]/}"           # Status-Abbrev est padé (« ii » → « ii␣ »)
    [ "${st:1}" = "i" ] || continue    # 2e caractère du status = installé
    [ -n "$name" ] || continue
    name="${name%%:*}"                  # retire :amd64 / :i386
    src="${src%% *}"                    # « linux-signed-amd64 (6.12.111+1) » → nom seul
    [ -n "$src" ] || src="$name"
    [ -n "$srcver" ] || srcver="$ver"
    [ "$n" -gt 0 ] && pkgs="$pkgs,"
    pkgs="$pkgs{\"name\":\"$(json_escape "$name")\",\"version\":\"$(json_escape "$ver")\",\"source\":\"$(json_escape "$src")\",\"srcversion\":\"$(json_escape "$srcver")\"}"
    n=$((n + 1))
  done < <(dpkg-query -W -f '${binary:Package},${db:Status-Abbrev},${Version},${source:Package},${source:Version}\n' 2>/dev/null)
  os_pretty="unknown"; os_id="unknown"; os_ver=""; os_id_like=""
  if [ -r /etc/os-release ]; then
    . /etc/os-release
    os_pretty="${PRETTY_NAME:-unknown}"; os_id="${ID:-unknown}"; os_ver="${VERSION_ID:-}"
    os_id_like="${ID_LIKE:-}"
  fi
  PKG_JSON="$(printf '{"host":"%s","os":{"name":"%s","id":"%s","id_like":"%s","version":"%s","kernel":"%s","arch":"%s"},"packages":[%s]}' \
    "$(json_escape "$HOSTNAME")" "$(json_escape "$os_pretty")" "$(json_escape "$os_id")" \
    "$(json_escape "$os_id_like")" "$(json_escape "$os_ver")" "$(json_escape "$(uname -r 2>/dev/null || echo unknown)")" \
    "$(json_escape "$(uname -m 2>/dev/null || echo unknown)")" "$pkgs")"
  # PUSH ONLY ON CHANGE : l'inventaire (config/lib/dépendances) est quasi
  # statique — on ne le re-pousse QUE s'il a vraiment changé (installe,
  # upgrade, purge, changement de kernel/OS). Empreinte SHA-256 du payload,
  # conservée locale ($CONF_DIR) et mise à jour UNIQUEMENT après un push
  # réussi (sinon le prochain run réessaie). C'est ça qui protège le réseau
  # régime stable : ~25 Ko × cibles × 15 min deviennent quasi nuls.
  FP_FILE="$CONF_DIR/packages.fingerprint"
  fp="$("$PY" -c 'import hashlib, sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())' <<<"$PKG_JSON")"
  if [[ -f "$FP_FILE" ]] && [[ "$(cat "$FP_FILE" 2>/dev/null)" == "$fp" ]]; then
    echo "packages: inventaire inchangé — pas de push (change-only, $n paquets)"
  else
    tmp="$(mktemp)"
    printf '%s' "$PKG_JSON" >"$tmp"
    if push_file "packages" "$tmp"; then
      printf '%s\n' "$fp" >"$FP_FILE" 2>/dev/null || echo "warn: empreinte non sauvegardée ($FP_FILE non writable) — prochain push redoublé" >&2
      echo "pushed package inventory ($n package(s), CHANGÉ) -> $HUB"
    else
      echo "warn: push packages échoué — nouvelle tentative au prochain run" >&2
    fi
    rm -f "$tmp"
  fi
elif command -v rpm >/dev/null 2>&1; then
  echo "rpm détecté : inventaire paquets non supporté pour l'instant (dpkg attendu) — vulns non poussées"
else
  echo "dpkg absent : inventaire paquets indisponible — vulns non poussées"
fi

# --- disk : push de l'occupation des partitions (df -P, lecture seule) ------
# Le hub alerte quand une partition franchit un seuil (défaut 85/95 % —
# VIGICORTEX_DISK_WARN_PCT / VIGICORTEX_DISK_CRIT_PCT côté hub).
# df -P = format POSIX stable ; on exclut les pseudo-filesystems (tmpfs,
# devtmpfs, overlay docker, loop de snaps…) : ils ne grossissent pas avec le
# système et ne sont pas actionnables. MÊME LISTE d'exclusions que
# hub/digest/digest.py (parse_df) — garder les deux en sync.
if command -v df >/dev/null 2>&1; then
  disk_entries=""
  n=0
  while IFS=$'\t' read -r fs size_kb used_kb avail_kb pct mount; do
    [ -z "$fs" ] && continue
    [ "$n" -gt 0 ] && disk_entries="$disk_entries,"
    disk_entries="$disk_entries{\"fs\":\"$(json_escape "$fs")\",\"mount\":\"$(json_escape "$mount")\",\"size_kb\":$size_kb,\"used_kb\":$used_kb,\"avail_kb\":$avail_kb,\"use_pct\":${pct%\%}}"
    n=$((n + 1))
  done < <(df -P 2>/dev/null | awk '
    NR > 1 {
      fs = $1
      if (fs ~ /^(tmpfs|devtmpfs|udev|none|shm|overlay)$/) next
      if (fs ~ /^\/dev\/loop[0-9]+$/) next
      mount = $6; for (i = 7; i <= NF; i++) mount = mount " " $i
      printf "%s\t%s\t%s\t%s\t%s\t%s\n", fs, $2, $3, $4, $5, mount
    }')
  DISK_JSON="$(printf '{"host":"%s","disks":[%s]}' "$(json_escape "$HOSTNAME")" "$disk_entries")"
  disk_tmp="$(mktemp)"; printf '%s' "$DISK_JSON" >"$disk_tmp"
  # Empreinte QUANTIFIÉE (mount + use_pct) : used_kb/avail_kb bougent à chaque
  # run sans être actionnables — le % est le signal d'alerte, pas l'octet.
  disk_fp="$(printf '%s' "$DISK_JSON" | "$PY" -c '
import json, hashlib, sys
d = json.load(sys.stdin)
q = sorted((x["mount"], x["use_pct"]) for x in d.get("disks", []))
print(hashlib.sha256(repr(q).encode()).hexdigest())')"
  push_change_only "disk" "$disk_tmp" "disk" "$disk_fp"
  rm -f "$disk_tmp"
fi

# --- metrics : charge + mémoire + nb cœurs + reboot-required + boot (chaque run)
# ~200 octets, poussé à CHAQUE run : la charge est volatile, un change-only
# masquerait les pics. Le hub déduplique l'historique de son côté.
METRICS_JSON="?"
if [ -r /proc/loadavg ] && [ -r /proc/meminfo ]; then
  METRICS_JSON="$("$PY" - <<'MEOF'
import json
def rd(path):
    out = {}
    for line in open(path):
        k, _, v = line.partition(":")
        out[k.strip()] = v.strip()
    return out
la = open("/proc/loadavg").read().split()
mem = rd("/proc/meminfo")
swap = rd("/proc/meminfo")
def kb(v):
    try:
        return int(v.split()[0])
    except Exception:
        return None
m = {
    "load1": float(la[0]), "load5": float(la[1]), "load15": float(la[2]),
    "mem_total_kb": kb(mem.get("MemTotal", "")),
    "mem_avail_kb": kb(mem.get("MemAvailable", "")),
    "swap_total_kb": kb(swap.get("SwapTotal", "")),
    "swap_free_kb": kb(swap.get("SwapFree", "")),
}
import os, subprocess
m["nproc"] = os.cpu_count()  # nb cœurs → seuils charge côté hub (2×/4×)
try:
    m["boot_at"] = subprocess.run(["uptime", "-s"], capture_output=True,
                                  text=True, timeout=5).stdout.strip() or None
except Exception:
    m["boot_at"] = None
# Debian/Ubuntu : drapeau posé par un upgrade kernel (needrestart/unattended).
m["reboot_required"] = os.path.exists("/var/run/reboot-required")
try:
    m["reboot_required_pkgs"] = len(open("/var/run/reboot-required.pkgs").read().split())
except Exception:
    m["reboot_required_pkgs"] = None
print(json.dumps(m))
MEOF
)" && push "metrics" "$(printf '{"host":"%s","metrics":%s}' "$(json_escape "$HOSTNAME")" "$METRICS_JSON")" \
  && echo "pushed metrics -> $HUB" \
  || echo "warn: push metrics échoué — nouvelle tentative au prochain run" >&2
fi

# --- ports : dérive de configuration (change-only) ----------------------------
# Un service qui apparaît en écoute sans décision = signal d'attaque ou
# d'oubli. push UNIQUEMENT si l'ensemble des ports a changé.
if command -v ss >/dev/null 2>&1; then
  PORTS_JSON="$(ss -tlnp 2>/dev/null | awk 'NR>1 {
    n = split($4, a, ":"); port = a[n]
    if (port !~ /^[0-9]+$/) next
    proc = ""
    for (i = 5; i <= NF; i++) proc = proc " " $i
    print port "|" proc
  }' | sort -u | "$PY" -c '
import json, sys
rows = []
for line in sys.stdin:
    port, _, proc = line.strip().partition("|")
    if not port:
        continue
    rows.append({"port": int(port), "proc": proc.strip()[:120]})
print(json.dumps({"ports": rows}))')"
  if [ -n "$PORTS_JSON" ]; then
    ports_tmp="$(mktemp)"
    printf '{"host":"%s","ports":%s}' "$(json_escape "$HOSTNAME")" "$(printf '%s' "$PORTS_JSON" | "$PY" -c 'import json,sys; d=json.load(sys.stdin); print(json.dumps(d["ports"]))')" >"$ports_tmp"
    push_change_only "ports" "$ports_tmp" "ports" "$(fingerprint_of "$ports_tmp")"
    rm -f "$ports_tmp"
  fi
fi

# --- containers : inventaire docker (change-only) -----------------------------
# Les logs docker remontent déjà via Alloy ; ici c'est CE QUI TOURNE
# (image:tag) — l'entrée du futur palier Trivy (D15).
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  ct_json="$(docker ps --format '{{.Names}}	{{.Image}}	{{.Status}}' 2>/dev/null | "$PY" -c '
import json, sys
rows = []
for line in sys.stdin:
    parts = line.rstrip("\n").split("\t")
    if len(parts) == 3:
        rows.append({"name": parts[0], "image": parts[1], "status": parts[2]})
print(json.dumps({"containers": rows}))')"
  if [ -n "$ct_json" ]; then
    ct_tmp="$(mktemp)"
    printf '{"host":"%s","containers":%s}' "$(json_escape "$HOSTNAME")" "$(printf '%s' "$ct_json" | "$PY" -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["containers"]))')" >"$ct_tmp"
    push_change_only "containers" "$ct_tmp" "containers" "$(fingerprint_of "$ct_tmp")"
    rm -f "$ct_tmp"
  fi
fi

# --- client : version de l'arbre syncé (change-only) -------------------------
# Ligne 1 de client-sync.state (posée par vigicortex-sync.sh) = le rev du
# manifeste que le hub nous a servis. Le hub le compare à son propre rev
# d'arbre (analyze.py : client_sync_section) — une dérive = cible non sur
# l'arbre courante (sync cassé ou rollback manuel), visible dans le rapport
# sans rien cURLer sur la cible.
if [[ -f "$CONF_DIR/client-sync.state" ]]; then
  client_rev="$(head -n1 "$CONF_DIR/client-sync.state" 2>/dev/null || true)"
  if [[ -n "$client_rev" ]]; then
    cl_tmp="$(mktemp)"
    printf '{"host":"%s","client_rev":"%s"}' "$(json_escape "$HOSTNAME")" "$(json_escape "$client_rev")" >"$cl_tmp"
    push_change_only "client" "$cl_tmp" "client" "$(fingerprint_of "$cl_tmp")"
    rm -f "$cl_tmp"
  fi
fi
WTBOOT_COLLECT_EOF

cat > "${CLIENT_DIR}/vigicortex-collect.service" <<'WTBOOT_COLLECT_SVC_EOF'
[Unit]
Description=VigiCortex cible — push état + inventaire paquets + disques au hub (lecture seule)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
# Le collecteur ne fait que LIRE (dpkg -l, df, systemctl is-active) et POUSSER
# son snapshot au hub avec son bearer token. Aucun scanner, aucun accès entrant.
# root : lecture de /etc/vigicortex/agent.conf (mode 600, possédé par l'user
# ayant fait l'enrollment). Le chemin doit correspondre à VIGICORTEX_CLIENT_DIR
# (défaut /opt/vigicortex/client) utilisé lors du déploiement.
ExecStart=/opt/vigicortex/client/vigicortex-collect.sh
User=root
NoNewPrivileges=true
ProtectHome=true
WTBOOT_COLLECT_SVC_EOF

cat > "${CLIENT_DIR}/vigicortex-collect.timer" <<'WTBOOT_COLLECT_TIMER_EOF'
[Unit]
Description=VigiCortex cible — collecteur périodique (toutes les 15 minutes)

[Timer]
# Premier run 2 min après le boot (OnBootSec — le rattrapage au démarrage,
# c'est lui : il part à CHAQUE boot, éteinte ou non), puis toutes les 15 min.
# Audit (24/11) : plus de Persistent=true — sans effet sur les timers
# monotones (OnBootSec/OnUnitActiveSec), il ne rattrape que les OnCalendar.
OnBootSec=2min
OnUnitActiveSec=15min
AccuracySec=1min

[Install]
WantedBy=timers.target
WTBOOT_COLLECT_TIMER_EOF

cat > "${CLIENT_DIR}/vigicortex-sync.sh" <<'WTBOOT_SYNC_EOF'
#!/usr/bin/env bash
# vigicortex-sync.sh — cible : mise à jour automatique du client depuis le hub.
#
# Exécuté par le timer vigicortex-sync (toutes les 15 min, root) :
#   1. GET $HUB/client/manifest  (Bearer token) — rev de l'arbre + sha/size/mode
#      par fichier ;
#   2. si rev == dernier rev appliqué -> rien à faire (zéro téléchargement) ;
#   3. sinon : téléchargement CHANGE-ONLY des fichiers nouveaux/modifiés,
#      vérification sha256 fichier par fichier, snapshot de l'arbre courant
#      dans $CONF_DIR/client-lastgood (rollback manuel), installation atomique
#      (tmp + mv : le script en cours d'exécution garde son propre inode),
#      suppression des fichiers sortis de l'arbre, écriture de l'état de sync
#      UNIQUEMENT après succès.
#
# Le hub reste push-only : cette cible ne fait que TIRER (aucune connexion
# entrante, le token est requis et l'arbre client ne contient aucun secret —
# les credentials vivent dans agent.conf, par cible).
#
# Une panne (hub injoignable, hash inattendu, fichier indisponible) est
# TOUJOURS non fatale : avertissement + nouvel essai au run suivant. Le push
# de données (vigicortex-collect) est un service séparé et n'est jamais
# bloqué par un souci de sync.
#
# Sandbox/test : VIGICORTEX_CONF_DIR / VIGICORTEX_CLIENT_DIR redirigent les
# chemins ; le script ne demande jamais de mot de passe.
set -uo pipefail

log()  { printf '[vc-sync] %s\n' "$*"; }
warn() { printf '[vc-sync:warn] %s\n' "$*" >&2; }

# --- validation du manifeste (audit SÉCURITÉ — finding 7) ----------------------
# Le manifeste est PUSHÉ par le hub mais le client écrit en ROOT : on ne s'en
# remet PAS à sa bienveillance. Deux règles, appliquées AVANT tout écriture :
#   - rel : chemin relatif strict, pas de « .. », pas de composant « . »/« .. »,
#     pas absolu ; et le realpath final DOIT rester sous $CLIENT_DIR ;
#   - mode : valeur octale 3-4 chiffres UNIQUEMENT (jamais de lettres
#     suid/sgid/sticky).
# Un manifeste non conforme ANNULE le run (exit non nul, rien n'est écrit en
# dehors de $CLIENT_DIR) — c'est un événement de sécurité, pas une panne
# transitoire (contraste volontaire avec la tolérance « non fatal » du reste).
valid_rel() {  # valid_rel <rel> -> 0 si acceptable, 1 sinon
  local rel="$1"
  [[ "$rel" =~ ^[A-Za-z0-9._/-]+$ ]] || return 1   # charset strict
  [[ "$rel" == "." || "$rel" == ".." ]] && return 1
  [[ "$rel" == /* ]] && return 1                   # pas absolu
  local comp
  local IFS='/'
  for comp in $rel; do                             # refus de tout « . »/« .. »
    [[ "$comp" == "." || "$comp" == ".." ]] && return 1
  done
  # filet anti-symlink/traversal : le realpath final reste sous $CLIENT_DIR
  local dest="$CLIENT_DIR/$rel"
  local rp base
  rp="$(realpath -m -- "$dest" 2>/dev/null)" || return 1
  base="$(realpath -m -- "$CLIENT_DIR" 2>/dev/null)" || return 1
  [[ "$rp" == "$base" || "$rp" == "$base/"* ]] || return 1
  return 0
}
valid_mode() {  # valid_mode <mode> -> 0 si valeur octale 3-4 chiffres, 1 sinon
  local mode="$1"
  [[ "$mode" =~ ^[0-7]{3,4}$ ]]
}

CONF_DIR="${VIGICORTEX_CONF_DIR:-/etc/vigicortex}"
CLIENT_DIR="${VIGICORTEX_CLIENT_DIR:-/opt/vigicortex/client}"
AGENT_CONF="$CONF_DIR/agent.conf"
STATE="$CONF_DIR/client-sync.state"
LASTGOOD="$CONF_DIR/client-lastgood"
STAGE="$CONF_DIR/client-sync-stage"

[ -r "$AGENT_CONF" ] || { warn "agent.conf absent — sync ignoré (cible enrôlée ?)"; exit 0; }
# shellcheck disable=SC1090
source "$AGENT_CONF"
: "${HUB:?HUB manquant dans $AGENT_CONF}"
: "${TOKEN:?TOKEN manquant dans $AGENT_CONF}"

# Canal chiffré (audit HAUT-3) : un hub https exige la CA épinglée
# ($CONF_DIR/ca.crt, posé par le bootstrap). Fail-closed : https sans CA =
# sync ignoré ce run (jamais de TLS « -k ») — le push de données est un
# service séparé et n'est pas bloqué par ce souci.
CA_CERT="$CONF_DIR/ca.crt"
CA_ARGS=()
if [[ "$HUB" == https://* ]]; then
  if [[ -f "$CA_CERT" ]]; then
    CA_ARGS=(--cacert "$CA_CERT")
  else
    warn "canal https sans CA épinglée ($CA_CERT manquante) — sync ignoré (nouvelle tentative au run suivant)"
    exit 0
  fi
fi

# --- 1. manifeste ---------------------------------------------------------------
tmp_manifest="$(mktemp)"
trap 'rm -f "$tmp_manifest"' EXIT

fetch_manifest() {
  local i
  for i in 1 2 3; do
    curl -fsS "${CA_ARGS[@]}" --max-time 60 -H "Authorization: Bearer ${TOKEN}" \
      "$HUB/client/manifest" -o "$tmp_manifest" && return 0
    warn "manifeste indisponible (tentative $i/3)"; sleep $((i * 5))
  done
  return 1
}

if ! fetch_manifest; then
  warn "hub injoignable ($HUB) — nouvelle tentative au run suivant"
  exit 0
fi

# --- 1b. signature du manifeste (S2 — spec 2026-11-23 client-manifest-signing)
# Le manifeste est l'autorité du sync (sha256 par fichier) : un hub compromis
# (ou une réponse falsifiée à un instant T malgré le TLS) peut servir un
# manifeste COHÉRENT pour de MAUVAIS fichiers. La signature (Ed25519 du hub,
# sur le body exact du manifeste — rev + files, sérialisation déterministe,
# base64) vérifie l'intégrité MANIFESTE → ÉMETTEUR, en plus du TLS épinglé.
# Elle est vérifiée CONTRE LA CLÉ PUBLIQUE ÉPINGLÉE ($CONF_DIR/client-manifest.pub,
# 600, posée par le bootstrap — même contrat que le CA), AVANT toute
# validation/écriture et AVANT tout téléchargement.
# FAIL-CLOSED (contrat de non-fatalité) : publique absente, signature absente
# ou erronée -> avertissement + exit 0, état de sync INCHANGÉ (rien n'est
# téléchargé ni appliqué) ; le push collect est un service séparé et n'est pas
# bloqué. Rotation = régénération de la clé hub + re-bootstrap des cibles :
# le sync ne converge PAS la clé (périmètre volontaire, même contrat que le
# CA TLS).
MANIFEST_PUB="$CONF_DIR/client-manifest.pub"

verify_manifest_sig() {  # verify_manifest_sig <manifeste>
  # -> 0 signature valide ; 1 signature absente/invalide (ou parsing cassé) ;
  #    2 clé publique épinglée absente
  [[ -f "$MANIFEST_PUB" ]] || return 2
  local sig
  sig="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("signature",""))' "$1" 2>/dev/null)" || return 1
  [[ -n "$sig" ]] || return 1
  # body signé = sérialisation déterministe du manifeste SANS le champ
  # « signature » (qui n'est pas couvert par lui-même) — même contrat que
  # le signataire du hub.
  local bodyf
  bodyf="$(mktemp)" || return 1
  if ! python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
d.pop("signature", None)
sys.stdout.write(json.dumps(d, sort_keys=True, separators=(",", ":")))
' "$1" > "$bodyf" 2>/dev/null; then
    rm -f "$bodyf"; return 1
  fi
  # Voie primaire : python3 + cryptography (vérifié présent sur le hub lui-
  # même — une cible ; tranché au run). L'appel est marqué « vc-sig-verify »
  # (un import impossible -> exit 3, qui déclenche le repli ci-dessous).
  VIGICORTEX_SIG_BODY="$bodyf" VIGICORTEX_SIG_SIG="$sig" VIGICORTEX_SIG_PUB="$MANIFEST_PUB" \
  python3 -c '
# vc-sig-verify (S2 — spec 2026-11-23 client-manifest-signing)
import base64, os, sys
try:
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
except ImportError:
    sys.exit(3)
pub = load_pem_public_key(open(os.environ["VIGICORTEX_SIG_PUB"], "rb").read())
try:
    pub.verify(base64.b64decode(os.environ["VIGICORTEX_SIG_SIG"]),
               open(os.environ["VIGICORTEX_SIG_BODY"], "rb").read())
except Exception:
    sys.exit(1)
' 2>/dev/null && { rm -f "$bodyf"; return 0; }
  local rc=$?
  if [[ "$rc" != "3" ]]; then
    rm -f "$bodyf"; return 1           # vérifiée mais invalide (ou corps non conforme)
  fi
  # Repli (cible sans python3-cryptography) : openssl pkeyutl -verify -rawin
  # (Ed25519, OpenSSL 3.x) — $bodyf est conservée pour ce chemin.
  local ok=1 sigf
  if command -v openssl >/dev/null 2>&1 && sigf="$(mktemp)"; then
    if base64 -d > "$sigf" 2>/dev/null <<< "$sig" \
       && openssl pkeyutl -verify -pubin -inkey "$MANIFEST_PUB" \
            -rawin -in "$bodyf" -sigfile "$sigf" >/dev/null 2>&1; then
      ok=0
    fi
    rm -f "$sigf"
  fi
  rm -f "$bodyf"
  [[ "$ok" == "0" ]]
}

# (le script est en set -uo pipefail, SANS -e : un code de refus ici n'est
# pas une erreur — c'est une décision explicite ci-dessous)
verify_manifest_sig "$tmp_manifest"
sig_status=$?
case "$sig_status" in
  0) log "signature du manifeste validée (clé publique épinglée $MANIFEST_PUB)" ;;
  2) warn "clé publique du manifeste absente ($MANIFEST_PUB) — sync ignorée (fail-closed, état de sync inchangé, nouvelle tentative au run suivant)"
     exit 0 ;;
  *) warn "signature du manifeste absente ou invalide — sync ignorée (fail-closed, état de sync inchangé, nouvelle tentative au run suivant)"
     exit 0 ;;
esac

manifest_rev="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["rev"])' \
  "$tmp_manifest" 2>/dev/null)" \
  || { warn "manifeste invalide (réponse du hub non conforme — le hub est-il à jour ?)"; exit 0; }

# --- 2. déjà à jour ? -------------------------------------------------------------
state_rev=""
[[ -f "$STATE" ]] && state_rev="$(head -n1 "$STATE")"
if [[ "$state_rev" == "$manifest_rev" ]]; then
  log "client à jour (rev ${manifest_rev:0:12})"
  exit 0
fi

# Hashs de l'état précédent : sha<TAB>relpath
declare -A old_hash=()
if [[ -f "$STATE" ]]; then
  while IFS=$'\t' read -r h p; do
    [[ -n "$h" && -n "$p" ]] && old_hash["$p"]="$h"
  done < <(tail -n +2 "$STATE")
fi

# Manifeste -> TSV : relpath<TAB>sha<TAB>size<TAB>mode
manifest_tsv="$(python3 - "$tmp_manifest" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
for rel, meta in sorted(d["files"].items()):
    print("%s\t%s\t%s\t%s" % (rel, meta["sha256"], meta["size"], meta["mode"]))
PY
)" || { warn "parsing du manifeste impossible"; exit 0; }
[[ -n "$manifest_tsv" ]] || { warn "manifeste vide du hub — rien à synchroniser"; exit 0; }

# --- 2b. validation du manifeste AVANT tout téléchargement/écriture (finding 7) ---
# Une seule entrée non conforme (rel malveillant ou mode invalide) annule le
# run ENTIER : rien n'est écrit en dehors de $CLIENT_DIR, jamais de mode
# suid/sgid/sticky, jamais de traversée de chemin.
while IFS=$'\t' read -r vrel vsha vsize vmode; do
  [[ -z "$vrel" ]] && continue
  if ! valid_rel "$vrel"; then
    warn "manifeste du hub non conforme — rel rejeté : « $vrel »"
    warn "synchronisation annulée (rien n'est écrit en dehors de $CLIENT_DIR)"
    exit 1
  fi
  if ! valid_mode "$vmode"; then
    warn "manifeste du hub non conforme — mode rejeté : « $vmode » ($vrel)"
    warn "synchronisation annulée (rien n'est écrit en dehors de $CLIENT_DIR)"
    exit 1
  fi
done <<< "$manifest_tsv"

# --- 3. staging des fichiers nouveaux/modifiés (change-only) ---------------------
declare -A new_hash=()
rm -rf "$STAGE"; mkdir -p "$STAGE"
# résidu d'une installation interrompue (tmp + mv est atomique, mais si le
# process est mort entre cp et mv, un .install.* orphelin reste)
find "$CLIENT_DIR" -maxdepth 10 -name '.install.*' -delete 2>/dev/null || true
n_down=0
while IFS=$'\t' read -r rel sha size mode; do
  [[ -z "$rel" ]] && continue
  new_hash["$rel"]="$sha"
  # inchangé par rapport à l'état précédent ET présent -> laissé en place,
  # mais le MODE converge toujours vers celui du manifeste (filet : un mode
  # erroné côté cible se répare au run suivant sans re-téléchargement —
  # incident 17/11 : collect.sh 0644 -> systemd 203/EXEC).
  if [[ "${old_hash[$rel]:-}" == "$sha" && -f "$CLIENT_DIR/$rel" ]]; then
    chmod "$mode" "$CLIENT_DIR/$rel" 2>/dev/null || true
    continue
  fi
  dest="$STAGE/$rel"
  mkdir -p "$(dirname "$dest")"
  ok=0
  for i in 1 2 3; do
    if curl -fsS "${CA_ARGS[@]}" --max-time 60 -G -H "Authorization: Bearer ${TOKEN}" \
      --data-urlencode "path=$rel" "$HUB/client/file" -o "$dest" 2>/dev/null; then
      got="$(sha256sum "$dest" | awk '{print $1}')"
      [[ "$got" == "$sha" ]] && { ok=1; break; }
      warn "hash inattendu pour $rel (tentative $i/3) — re-téléchargement"
    else
      warn "téléchargement de $rel impossible (tentative $i/3)"
    fi
    rm -f "$dest"; sleep $((i * 5))
  done
  if [[ "$ok" != "1" ]]; then
    warn "abandon de la mise à jour : $rel introuvable au hash attendu (état précédent conservé)"
    rm -rf "$STAGE"
    exit 0
  fi
  n_down=$((n_down + 1))
done <<< "$manifest_tsv"

# --- 4. snapshot lastgood (arbre courant, pour rollback manuel) ------------------
if [[ -d "$LASTGOOD" ]]; then rm -rf "$LASTGOOD"; fi
mkdir -p "$LASTGOOD"
cp -a "$CLIENT_DIR/." "$LASTGOOD" 2>/dev/null || warn "snapshot lastgood impossible (non bloquant)"

# --- 5. installation atomique (tmp + rename sur le même fs) ---------------------
n_applied=0
collect_changed=0
sync_self_changed=0
UNIT_NAMES=()     # unités changées dans le manifeste (audit : convergence systemd)
ALLOY_REGEN=0     # générateur/shipper alloy changé -> alloy.hcl à régénérer
while IFS=$'\t' read -r rel sha size mode; do
  [[ -z "$rel" ]] && continue
  [[ -f "$STAGE/$rel" ]] || continue
  mkdir -p "$(dirname "$CLIENT_DIR/$rel")"
  tmpf="$(mktemp "$CLIENT_DIR/.install.XXXXXX")"
  cp -p "$STAGE/$rel" "$tmpf"
  chmod "$mode" "$tmpf"
  mv -f "$tmpf" "$CLIENT_DIR/$rel"
  n_applied=$((n_applied + 1))
  [[ "$rel" == "vigicortex-collect.sh" ]] && collect_changed=1
  [[ "$rel" == "vigicortex-sync.sh" ]] && sync_self_changed=1
  # audit : les .service/.timer changés convergent aussi dans
  # /etc/systemd/system (avant : scripts seuls, unités restées en version
  # précédente) ; le générateur alloy changé oblige la régénération du
  # alloy.hcl (la cible ne le fait pas d'elle-même).
  case "$rel" in
    vigicortex-*.service|vigicortex-*.timer|alloy/vigicortex-alloy.service)
      UNIT_NAMES+=("$rel") ;;
  esac
  case "$rel" in
    alloy/gen_alloy.py|alloy/vigicortex-alloy.hcl|vc-genlogs) ALLOY_REGEN=1 ;;
  esac
done <<< "$manifest_tsv"

# Fichiers sortis de l'arbre (présents dans l'ancien état, plus dans le
# manifeste). EXCEPTION : les fichiers bootstrap-only qu'enroll._client_tree
# exclut DÉLIBÉRÉMENT du manifeste — sur le hub-as-client, $CLIENT_DIR EST
# l'arbre source prod : le pruner effacerait de prod les fichiers requis
# pour un re-bootstrap / une re-génération (vu le 24/11 : le sync du hub a
# supprimé vigicortex-bootstrap.sh + regen_bootstrap.py de /opt/vigicortex).
if [[ ${#old_hash[@]} -gt 0 ]]; then
  while IFS= read -r rel; do
    [[ -z "$rel" ]] && continue
    [[ -n "${new_hash[$rel]:-}" ]] && continue
    case "$rel" in
      vigicortex-bootstrap.sh|regen_bootstrap.py) continue ;;
    esac
    if rm -f "$CLIENT_DIR/$rel"; then
      log "supprimé $rel (sorti de l'arbre client)"
    fi
  done < <(printf '%s\n' "${!old_hash[@]}")
fi

# --- 6. état de sync (UNIQUEMENT après un apply réussi) --------------------------
{
  echo "$manifest_rev"
  while IFS=$'\t' read -r rel sha size mode; do
    [[ -z "$rel" ]] && continue
    printf '%s\t%s\n' "$sha" "$rel"
  done <<< "$manifest_tsv"
} > "$STATE.tmp" && mv "$STATE.tmp" "$STATE"

# --- 7. redémarrage ciblé ---------------------------------------------------------
# Le collecteur tourne depuis le timer vigicortex-collect ; si son script a
# changé, il repart avec la nouvelle version (le run en cours, lui, a déjà
# chargé l'ancienne — un rename ne touche pas l'inode ouvert).
if [[ "$collect_changed" == "1" ]] && command -v systemctl >/dev/null 2>&1; then
  if systemctl list-unit-files 2>/dev/null | grep -q '^vigicortex-collect\.service'; then
    systemctl restart vigicortex-collect 2>/dev/null \
      && log "collecteur redémarré (script mis à jour)" \
      || warn "impossible de redémarrer vigicortex-collect (nouvelle version au prochain run)"
  fi
fi

# --- 7b. convergence unités systemd + shipper alloy (audit) -----------------------
# Le manifeste est l'autorité de l'arbre : les .service/.timer changés
# convergent dans /etc/systemd/system (le bootstrap les installe une fois ;
# avant ce correctif, une évolution d'unité côté hub ne partait JAMAIS vers
# les cibles) et un générateur alloy modifié régénère alloy.hcl + redémarre
# le shipper. Non-root ou sans systemctl : avertissement (le timer ne casse
# pas — même contrat de non-fatalité que le reste du script).
if [[ "${#UNIT_NAMES[@]}" -gt 0 ]]; then
  if command -v systemctl >/dev/null 2>&1 && [[ "$EUID" == "0" ]]; then
    for unit in "${UNIT_NAMES[@]}"; do
      local_unit="$(basename "$unit")"
      if ! install -m 644 "$CLIENT_DIR/$unit" "/etc/systemd/system/$local_unit" 2>/dev/null; then
        warn "unité $local_unit non installée (chemin source manquant ?)"
        continue
      fi
      log "unité convergée : /etc/systemd/system/$local_unit"
      systemctl daemon-reload >/dev/null 2>&1
      # Audit (24/11) : JAMAIS de restart de vigicortex-sync.service ici —
      # ce script EXÉCUTE À L'INTÉRIEUR de vigicortex-sync.service (oneshot
      # lancé par le timer) : un restart s'envoierait SIGTERM à lui-même
      # (ou bloquerait jusqu'au timeout) avant la fin du script (régénération
      # alloy, ménage de la staging, autres unités). Le fichier d'unité
      # est convergé (installé + daemon-reload) : la nouvelle définition
      # s'applique au run suivant du timer — même contrat que vigicortex-sync.sh
      # lui-même (sync_self_changed, ligne de log en fin de script).
      if [[ "$local_unit" == "vigicortex-sync.service" ]]; then
        log "vigicortex-sync.service mise à jour — redémarrée au run suivant (pas de SIGTERM à soi-même)"
        continue
      fi
      systemctl restart "$local_unit" >/dev/null 2>&1 \
        && log "$local_unit redémarré" \
        || warn "redémarrage de $local_unit impossible (état actuel conservé)"
    done
  else
    warn "fichiers d'unité changés mais non installés (root + systemctl requis) : ${UNIT_NAMES[*]}"
  fi
fi
if [[ "$ALLOY_REGEN" == "1" ]]; then
  if command -v systemctl >/dev/null 2>&1 && [[ "$EUID" == "0" ]] \
     && [[ -n "${LOKI_URL:-}" && -f "$CONF_DIR/log-sources.conf" && -f "$CLIENT_DIR/alloy/gen_alloy.py" ]]; then
    # params loki depuis agent.conf (source plus haut) — canal https : la CA
    # épinglée (D24) est portée par LOKI_CA ou au CA du bootstrap.
    if [[ -z "${LOKI_CA:-}" && "${LOKI_URL:-}" == https://* && -f "$CONF_DIR/ca.crt" ]]; then
      LOKI_CA="$CONF_DIR/ca.crt"
    fi
    if python3 "$CLIENT_DIR/alloy/gen_alloy.py" generate "$CONF_DIR/log-sources.conf" \
      --host "${HOSTNAME:-$(hostname)}" --loki-url "${LOKI_URL:-}" \
      ${LOKI_USER:+--loki-user "$LOKI_USER"} ${LOKI_PASS:+--loki-pass "$LOKI_PASS"} \
      ${LOKI_CA:+--loki-ca "$LOKI_CA"} \
      > "$CONF_DIR/alloy.hcl.new" 2>/dev/null; then
      chmod 600 "$CONF_DIR/alloy.hcl.new"
      mv -f "$CONF_DIR/alloy.hcl.new" "$CONF_DIR/alloy.hcl"
      if systemctl is-enabled --quiet vigicortex-alloy 2>/dev/null; then
        systemctl restart vigicortex-alloy >/dev/null 2>&1 \
          && log "alloy.hcl régénéré (générateur mis à jour) + shipper redémarré" \
          || warn "alloy.hcl régénéré mais redémarrage du shipper impossible"
      else
        log "alloy.hcl régénéré (générateur mis à jour) — shipper non activé, pas de redémarrage"
      fi
    else
      rm -f "$CONF_DIR/alloy.hcl.new"
      warn "régénération d'alloy.hcl impossible (générateur mis à jour) — config actuelle conservée"
    fi
  elif [[ "$EUID" != "0" ]]; then
    warn "générateur alloy changé mais régénération impossible (root requis)"
  fi
fi

rm -rf "$STAGE"
log "client mis à jour (${state_rev:0:12} -> ${manifest_rev:0:12} : $n_down téléchargé(s), $n_applied installé(s))"
[[ "$sync_self_changed" == "1" ]] && log "vigicortex-sync.sh lui-même mis à jour — nouvelle version active au run suivant"
exit 0
WTBOOT_SYNC_EOF

cat > "${CLIENT_DIR}/vigicortex-sync.service" <<'WTBOOT_SYNC_SVC_EOF'
[Unit]
Description=VigiCortex cible — mise à jour auto du client depuis le hub (pull, hashes, swap atomique)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
# Le script TIRE l'arbre client du hub (GET /client/manifest + /client/file avec
# son bearer token) : aucune connexion entrante sur la cible, le modèle push
# (anti-propagation) reste intact. Il écrit uniquement sous /opt/vigicortex/client
# et /etc/vigicortex (état de sync + lastgood). Une panne de sync est toujours
# non fatale : le push de données (vigicortex-collect) est un service séparé.
# root : lecture de /etc/vigicortex/agent.conf (mode 600) et écriture dans
# /opt/vigicortex/client.
# Filet incident 18/11 : le script a été distribué 0644 (mode faux dans le repo
# 11/14→11/17, d42c76d) — une fois 0644 côté cible, il ne peut PLUS se réparer
# lui-même (la convergence de mode vit DANS le script ; systemd renvoie
# 203/EXEC). ExecStartPre rend le script exécutable à chaque trigger du timer :
# le chicken-and-egg est clos, quel que soit l'historique du mode.
ExecStartPre=/usr/bin/chmod 0755 /opt/vigicortex/client/vigicortex-sync.sh
ExecStart=/opt/vigicortex/client/vigicortex-sync.sh
User=root
NoNewPrivileges=true
ProtectHome=true
TimeoutStartSec=300
WTBOOT_SYNC_SVC_EOF

cat > "${CLIENT_DIR}/vigicortex-sync.timer" <<'WTBOOT_SYNC_TIMER_EOF'
[Unit]
Description=VigiCortex cible — timer de sync client (toutes les 15 minutes)

[Timer]
# Premier run 5 min après le boot (après le premier push du collecteur),
# puis toutes les 15 min. Un run est quasi gratuit : si l'empreinte (rev) de
# l'arbre client n'a pas changé, aucun fichier n'est téléchargé.
# (Le run au boot vient d'OnBootSec — Persistent=true n'a d'effet que sur
# les timers OnCalendar ; retiré, audit 24/11.)
OnBootSec=5min
OnUnitActiveSec=15min
AccuracySec=1min

[Install]
WantedBy=timers.target
WTBOOT_SYNC_TIMER_EOF

cat > "${CLIENT_DIR}/alloy/vigicortex-alloy.hcl" <<'WTBOOT_ALLOY_HCL_EOF'
// VigiCortex log shipper — Généré par vigicortex-enroll.sh (ne pas éditer à la main).
// Sources : systemd journal + fichiers sélectionnés + containers docker.
// Destination : gateway du hub (TLS D24, certificat vérifié contre la CA
// épinglée /etc/vigicortex/ca.crt — bloc tls_config ci-dessous ; basic auth par cible)
// → Loki. Le hub n'a AUCUN accès vers cette machine.
// Schéma : Grafana Alloy v1.21 (labels sur les sources, external_labels sur l'écriture).

loki.source.journal "journal" {
  labels = { host = "{{HOST}}" }
  forward_to = [loki.write.hub.receiver]
}
{{FILE_BLOCK}}{{DOCKER_BLOCK}}
loki.write "hub" {
  endpoint {
    url = "{{LOKI_URL}}/loki/api/v1/push"
    basic_auth {
      username = "{{LOKI_USER}}"
      password = "{{LOKI_PASS}}"
    }
    // D24 (audit) : gateway en TLS — CA épinglée du hub (posée par le
    // bootstrap). Générée par gen_alloy.py (--loki-ca) quand le canal est
    // https (schéma loki.write Alloy v1.22 : tls_config / ca_file).
    tls_config {
      ca_file = "/etc/vigicortex/ca.crt"
    }
  }
  external_labels = { host = "{{HOST}}" }
}
WTBOOT_ALLOY_HCL_EOF

cat > "${CLIENT_DIR}/alloy/gen_alloy.py" <<'WTBOOT_GEN_ALLOY_EOF'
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
WTBOOT_GEN_ALLOY_EOF

cat > "${CLIENT_DIR}/alloy/vigicortex-alloy.service" <<'WTBOOT_ALLOY_SVC_EOF'
[Unit]
Description=VigiCortex log shipper (Grafana Alloy -> hub Loki, push)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
# État Alloy (positions de tail) dans un state directory systemd (créé à l'up).
StateDirectory=vigicortex-alloy
ExecStart=/usr/local/bin/alloy run /etc/vigicortex/alloy.hcl --storage.path /var/lib/vigicortex-alloy
Restart=always
RestartSec=5
# root : lecture du journal systemd + socket docker (périmètre : cibles approuvées)
User=root
# Le shipper ne tient aucun secret : la config pointe vers le hub Loki (push).
NoNewPrivileges=true
ProtectHome=true
ReadWritePaths=/var/log /var/lib/docker

[Install]
WantedBy=multi-user.target
WTBOOT_ALLOY_SVC_EOF

cat > "${CLIENT_DIR}/vc-genlogs" <<'WTBOOT_GENLOGS_EOF'
#!/usr/bin/env bash
# vc-genlogs — régénère alloy.hcl depuis log-sources.conf + recharge l'Alloy.
#
# Pour surveiller un répertoire de logs de plus, édite $CONF_DIR/log-sources.conf
# (une source par ligne) puis relance ce script :
#   sudo vc-genlogs
#
# Formats acceptés (une par ligne, '#' = commentaire) :
#   journal            -> journal systemd
#   /var/log/app/*.log -> fichier(s), GLOB ok
#   myapp:/var/log/app/*.log  -> idem + label Loki app="myapp"
#   docker:<conteneur> -> logs d'un conteneur docker
set -euo pipefail

CONF_DIR="${VIGICORTEX_CONF_DIR:-/etc/vigicortex}"
CONF="$CONF_DIR/log-sources.conf"
AGENT_CONF="$CONF_DIR/agent.conf"
ALLOY_HCL="$CONF_DIR/alloy.hcl"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GEN="$HERE/alloy/gen_alloy.py"

[[ -f "$CONF" ]] || { echo "ERREUR : instruction absente : $CONF" >&2; exit 1; }
[[ -f "$GEN"  ]] || { echo "ERREUR : module gen_alloy.py absent : $GEN" >&2; exit 1; }

# host + params Loki depuis agent.conf (écrit à l'enrôlement)
[[ -f "$AGENT_CONF" ]] && . "$AGENT_CONF"
: "${LOKI_URL:?LOKI_URL manquant — agent.conf absent ou incomplet ($AGENT_CONF)}"
HOSTNAME="${HOSTNAME:-$(hostname)}"

# D24 (audit) : canal loki https — CA épinglée portée par agent.conf
# (LOKI_CA), sinon défaut au CA du bootstrap ($CONF_DIR/ca.crt). Canal
# https sans CA = jamais de -k : pas de tls dans le HCL, push en échec
# franc côté shipper.
if [[ -z "${LOKI_CA:-}" && "$LOKI_URL" == https://* && -f "$CONF_DIR/ca.crt" ]]; then
  LOKI_CA="$CONF_DIR/ca.crt"
fi

# régénère alloy.hcl — audit (24/11) : écriture en .new + mv APRES succès.
# L'ancienne version redirigeait directement dans $ALLOY_HCL : une syntaxe
# invalide dans log-sources.conf (ex. « my-app: » mal formé, « docker: »
# interdit) cassait gen_alloy.py APRÈS avoir tronqué l'ancienne config
# fonctionnelle — perte silencieuse de la shipper (contrat documenté dans
# specs/2026-11-18-alloy-docker-sd.md : la config existante doit survivre
# à une régénération en échec).
TMP_HCL="${ALLOY_HCL}.new.$$"
trap 'rm -f "$TMP_HCL"' EXIT
if python3 "$GEN" generate "$CONF" \
  --host "$HOSTNAME" --loki-url "$LOKI_URL" \
  ${LOKI_USER:+--loki-user "$LOKI_USER"} ${LOKI_PASS:+--loki-pass "$LOKI_PASS"} \
  ${LOKI_CA:+--loki-ca "$LOKI_CA"} \
  > "$TMP_HCL"; then
  # Le pass Loki (basic_auth) est embarqué dans le HCL : jamais world-readable
  # (finding 1 — même contrat que install_alloy d'enroll.sh : alloy.hcl 600).
  chmod 600 "$TMP_HCL"
  mv -f "$TMP_HCL" "$ALLOY_HCL"
  echo "alloy.hcl régénéré depuis $CONF -> $ALLOY_HCL (mode 600)"
else
  echo "ERREUR : régénération impossible (config actuelle conservée) : $ALLOY_HCL inchangé" >&2
  echo "       vérifie la syntaxe de $CONF puis relance." >&2
  exit 1
fi

# recharge l'Alloy (root requis)
if command -v systemctl >/dev/null 2>&1; then
  if [[ "${EUID}" -ne 0 ]]; then
    echo "NOTE : rechargement de l'Alloy requis (sudo vc-genlogs) — alloy.hcl est prêt." >&2
  else
    systemctl restart vigicortex-alloy
    echo "Alloy rechargé."
  fi
fi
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
e38086048b69c7a3277c332dc6b2a2b5dcbc9488a67a8d57b3182bb0073fe2fb  vigicortex-enroll.sh
4ba4203a6ae58eb0ddd76d4a2203f2d627a72a9327dfed4c8603ec91a3d9d06e  vigicortex-collect.sh
72e15091f0851c7052242129b4dd0039473f2524d9fb0c372a47de67fa1d0367  vigicortex-collect.service
50553a5d0d4ef915b1bca5a1573febdfc4d65473a0d4f75cb5d5e51498012678  vigicortex-collect.timer
bfc180ed76b22383fe6a947f22590b945b6e562acbb7b06f11264f30ab5e785b  vigicortex-sync.sh
f0e36450ba469241490b264b5d0a32d0d2ef545e497342d01314c37718aa9931  vigicortex-sync.service
24730bd173a8f697eb24d56821db088be95b020e5727eb6a2513adbdbc66ac73  vigicortex-sync.timer
4c2aa7126f393f464a42e30185999ebc8a2c7dc3f74d0cd86bd71e37d3cdf611  alloy/vigicortex-alloy.hcl
2faedf99976df11ac9cfaa1b9fd05bc6149d689b8600363b1091b97e9461e855  alloy/gen_alloy.py
c20e67f9da1deffbe6c7d075411df18dbf81fda4039591fed09f9483b554a1cb  alloy/vigicortex-alloy.service
6a6d7f4d3f839dec37c16ba640813b3b67b1ce2aaeb1c06df576c47552ddba1e  vc-genlogs
3054e6319df40c75ac10162bfe17789d5e17be6b96be2f58ea1e2e619ce518e6  vigicortex-ca.crt
2b0348d7c49b09cf9eeb922e9215c579f211babb08b4935bdbacd5f3a1aaad1d  client-manifest.pub
WTBOOT_CHECKSUMS
) || die "fichier(s) embarqué(s) altéré(s) — le script a mal été copié/collé : recopier tout le contenu (bash -n ne suffit pas à le détecter)"
log "client déployé dans ${CLIENT_DIR} (rev b2f8562, intégrité OK)"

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
