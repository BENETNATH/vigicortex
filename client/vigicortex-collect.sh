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
  done < <(systemctl --failed --no-legend 2>/dev/null | awk '{print $2}')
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
