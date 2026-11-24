#!/usr/bin/env bash
# test_hub_deploy_smoke_units.sh — finding 10 (hub-deploy.sh).
#
# U1 : syntaxe (bash -n).
# U2 : SMOKE — chaque unité timer INSTALLÉE par l'étape 7 doit apparaître
#      dans la checklist is-active de l'étape 9. Avant le fix,
#      vigicortex-vulns-data-refresh.timer et vigicortex-analyze.timer
#      (installées + activées) n'étaient pas vérifiées : un timer dead
#      (pas de refresh CVE à 24 h / pas d'analyse à 15 min) passait
#      le smoke en silence.
# U3 : gitrun — le `git pull`/`checkout` de l'étape 3 doit S'EXÉCUTER
#      COMME L'OWNER du repo (stat -c %U) via runuser/sudo -u : exécuté
#      comme root, il réécrit l'arbre de travail root-owned et les
#      services systemd (User=vigicortex) ne peuvent plus y écrire.
#      Fallback : owner inconnu ou non commutable -> git en user courant.
#      Testé en bac à sable : runuser/sudo/git stubés, GIT_OWNER forcé.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="$HERE/hub-deploy.sh"
[[ -f "$SCRIPT" ]] || { echo "KO - hub-deploy.sh absent : $SCRIPT"; exit 1; }

TMP="$(mktemp -d)"
BIN="$TMP/bin"
mkdir -p "$BIN"
trap 'rm -rf "$TMP"' EXIT

pass=0; fail=0
check() { # $1 = libellé, $2 = valeur attendue, $3 = valeur reçue
  if [ "$2" = "$3" ]; then echo "ok   - $1"; pass=$((pass+1)); else
    echo "FAIL - $1 (attendu $2, reçu $3)"; fail=$((fail+1)); fi
}

# ---- U1 : syntaxe
check "U1: bash -n hub-deploy.sh" 0 "$(bash -n "$SCRIPT" 2>&1 && echo 0 || echo 1)"

# has <regex> : 0 si présent dans le script, 1 sinon.
has() { if grep -Eq "$1" "$SCRIPT"; then echo 0; else echo 1; fi; }

# ---- U2 : tout timer installé est dans la checklist smoke
# Invariant : chaque vigicortex-*.timer installé (install -m 644) doit
# avoir un `systemctl is-active --quiet <name>` dans l'étape 9.
MISSING=""
while read -r t; do
  [ -n "$t" ] || continue
  t="$(basename "$t")"
  grep -q "systemctl is-active --quiet $t" "$SCRIPT" || MISSING="$MISSING $t"
done < <(grep -o 'deploy/systemd/vigicortex-[A-Za-z0-9._-]*\.timer' "$SCRIPT" | sort -u)
check "U2: tout timer installé vérifié au smoke (manquants:$MISSING)" "" "$MISSING"
check "U2: vigicortex-vulns-data-refresh.timer au smoke" \
  0 "$(has 'systemctl is-active --quiet vigicortex-vulns-data-refresh\.timer')"
check "U2: vigicortex-analyze.timer au smoke" \
  0 "$(has 'systemctl is-active --quiet vigicortex-analyze\.timer')"

# ---- U3 : git pull/checkout exécutés comme l'owner du repo (bac à sable)
# Le helper est extrait du script : de la ligne GIT_OWNER= au premier `}`
# de colonne 0 (fin de la fonction gitrun).
HELPER="$(sed -n '/^GIT_OWNER=/,/^}$/p' "$SCRIPT")"
check "U3: helper GIT_OWNER/gitrun présent (non vide)" 0 "$([ -n "$HELPER" ] && echo 0 || echo 1)"
# Audit (24/11) : le pull est indenté sous la condition « déjà à jour » —
# regex indépendante de l'indentation (l'invariant est « le pull passe par
# gitrun », gardé par ce check + « plus de ligne brute git -C pull »).
check "U3: le pull passe par gitrun" \
  0 "$(has '^[[:space:]]+gitrun -C "\$WT_HOME" pull --ff-only$')"
check "U3: le checkout pré-pull passe par gitrun (CA + pub manifeste + bootstrap)" \
  0 "$(has 'gitrun -C "\$WT_HOME" checkout -- client/vigicortex-ca\.crt client/client-manifest\.pub client/vigicortex-bootstrap\.sh')"
check "U3: plus de ligne brute git -C pull (direct, sans déléguer à l'owner)" \
  1 "$(has '^  git -C "\$WT_HOME" pull')"

# Stubs : runuser/sudo loguent leurs args ; git logue aussi.
# "$*" (un seul argument) : printf réutiliserait le format par argument
# avec "$@", et la ligne de log serait illisible.
cat > "$BIN/runuser" <<'ST'
#!/bin/sh
printf 'runuser %s\n' "$*" >> "$U_LOG"
exit 0
ST
cat > "$BIN/sudo" <<'ST'
#!/bin/sh
printf 'sudo %s\n' "$*" >> "$U_LOG"
exit 0
ST
cat > "$BIN/git" <<'ST'
#!/bin/sh
printf 'git %s\n' "$*" >> "$U_LOG"
exit 0
ST
chmod +x "$BIN/runuser" "$BIN/sudo" "$BIN/git"

GITDIR="$TMP/gitdir"; mkdir -p "$GITDIR"

run_gitrun() { # $1 = GIT_OWNER
  U_LOG="$TMP/u.log"; : > "$U_LOG"
  ( export PATH="$BIN:$PATH" U_LOG
    bash -c 'set -uo pipefail
      WT_HOME="$1"
      source "$2"
      GIT_OWNER="$3"
      gitrun -C /x pull --ff-only' _ "$GITDIR" "$HELPER_FILE" "$1" </dev/null )
}

# Le helper est sourcé d'un fichier (source < procsub est fragile pour
# les $() internes).
printf '%s\n' "$HELPER" > "$TMP/helper.sh"
HELPER_FILE="$TMP/helper.sh"

# U3a : owner différent de l'user courant -> git exécuté EN OWNER
# (runuser -u / sudo -n -u), jamais comme l'user courant.
run_gitrun "fakeowner-$RANDOM" || true
grep -q -- "-u fakeowner" "$TMP/u.log" && ok3a=0 || ok3a=1
grep -q 'git -C /x pull --ff-only' "$TMP/u.log" && ok3b=0 || ok3b=1
# le stub git (appelé directement, en user courant) ne doit PAS avoir vu
# le pull s'il a été délégué via runuser/sudo… sauf si le stub runuser/sudo
# lui-même invoquait git (ils ne le font pas) : le log git doit être vide.
[ -s "$TMP/u.log" ] && grep -qE '^git ' "$TMP/u.log" && ok3c=1 || ok3c=0
check "U3a: git délégué à l'owner (-u fakeowner via runuser/sudo)" 0 "$ok3a"
check "U3b: args du pull transmis intacts (-C /x pull --ff-only)" 0 "$ok3b"
check "U3c: pas d'exécution git en user courant quand l'owner diffère" 0 "$ok3c"

# U3d : owner = user courant -> git direct, AUCUNE délegation.
run_gitrun "$(id -un)" || true
grep -qE '^git -C /x pull --ff-only$' "$TMP/u.log" && ok3d=0 || ok3d=1
grep -qE '^(runuser|sudo) ' "$TMP/u.log" && ok3e=1 || ok3e=0
check "U3d: owner = user courant -> git exécuté directement" 0 "$ok3d"
check "U3e: aucune délegation runuser/sudo en U3d" 0 "$ok3e"

echo "==== test_hub_deploy_smoke_units: $pass passed, $fail failed ===="
[ "$fail" -eq 0 ]
