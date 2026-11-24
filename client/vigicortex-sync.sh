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
