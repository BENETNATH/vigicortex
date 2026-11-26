# Spec — VigiCortex : support rootless docker (socket détecté + HCL)

Date : 2026-11-26 · Statut : approuvée (consigne user, client serv-ics-portal-i-01
en docker rootless)
Périmètre : `client/` uniquement (`vigicortex-enroll.sh` + `alloy/gen_alloy.py`
+ tests). Le bootstrap est régénéré ENSUITE par Hermes, en commit séparé
(voir Livraison). L'orchestrateur / hub ne change pas.

## Contexte

Un client peut tourner en **docker rootless** : le socket est dans le runtime
dir de l'user (`/run/user/<uid>/docker.sock`), atteint via `DOCKER_HOST` —
PAS le `/var/run/docker.sock` rootful.

Aujourd'hui, ça casse en deux :
1. **Détection** : `detect_containers` / `detect_log_sources` (enroll.sh:107-116)
   font `docker ps` (socket par défaut). L'enrôlement tourne en **root**
   (install du service) → pas de `DOCKER_HOST` dans l'env root → `docker`
   pointe `/var/run/docker.sock` → absent (rootless) → liste **vide, sans
   message** (`2>/dev/null || true`) → les conteneurs ne sont jamais proposés
   à la sélection.
2. **HCL** : même sélectionnés, `gen_alloy.py:206/224` code en dur
   `host = "unix:///var/run/docker.sock"` → le `discovery.docker` +
   `loki.source.docker` pointent au mauvais socket → zéro log conteneur.

Vérifié prod (26/11) : **root atteint le socket rootless**
(`sudo docker -H unix:///run/user/21533/docker.sock ps` liste les conteneurs) →
le fix est faisable : l'alloy (root) peut utiliser le socket rootless.

## Fix (le plus petit qui tient)

### 1. Détecter le socket — `detect_docker_sock()` (enroll.sh, nouvelle fonction)
Renvoie le socket complet (préfixe `unix://`) sur stdout, dans cet ordre :
- si `DOCKER_HOST` est set → `printf '%s\n' "$DOCKER_HOST"` ;
- sinon, socket rootless : `for s in /run/user/*/docker.sock; do [[ -S "$s" ]] && { printf 'unix://%s\n' "$s"; return 0; }; done` ;
- sinon, rootful par défaut : `printf 'unix:///var/run/docker.sock\n'`.
Compatible `set -u` (glob sans match → la boucle itère le motif littéral,
`[[ -S ]]` faux → fallback rootful ; pas de planté).

### 2. Détection (enroll.sh) — utiliser le socket
`detect_containers` + `detect_log_sources` : `docker -H "$sock" ps` au lieu de
`docker ps` (garder `command -v docker` + `2>/dev/null || true`). Le socket est
détecté une fois par `detect_docker_sock` et réutilisé (variable locale, pas de
nouvelle env).

### 3. HCL (gen_alloy.py) — flag `--docker-host`
- `main()` : `p_gen.add_argument('--docker-host',
  default='unix:///var/run/docker.sock', help='socket docker (rootless ou
  rootful)')`.
- `generate_alloy(...) : nouveau paramètre `docker_host` (défaut
  `unix:///var/run/docker.sock`).
- Les deux `host = "…"` (lignes 206 + 224) → `host = "%s"` avec
  `_hcl_str(docker_host)` ; le `labels = { host = … }` (l225) est inchangé
  (c'est le host VigiCortex, pas le socket).

### 4. Call sites (enroll.sh:491, 541)
Ajouter `--docker-host "$sock"` aux deux appels `python3 …/gen_alloy.py
generate …`.

## Cas limites / contraintes
- **rootful inchangé** : sans `DOCKER_HOST` + sans `/run/user/*/docker.sock`,
  socket = `/var/run/docker.sock` → HCL + comportement **byte-identiques**
  (tests existants verts).
- **`_hcl_str`** sur le socket (injection HCL2, même contrat que les autres
  valeurs).
- **un seul socket rootless** : le scan prend le premier ; >1 = ambigu
  (§Limites).

## Tests (à ajouter)
- `test_alloy_flow.sh` / `test_alloy_hcl_parse.sh` : un cas `--docker-host
  unix:///run/user/1234/docker.sock` → le HCL généré porte ce socket dans
  `discovery.docker` + `loki.source.docker` (et PAS `/var/run/docker.sock`). Le
  cas sans flag reste `unix:///var/run/docker.sock` (byte-identique).
- `detect_docker_sock` (unit bash) : `DOCKER_HOST` set → renvoi ; un faux
  `/run/user/N/docker.sock` présent → `unix://…` ; sinon → rootful.
- Barre client inchangée : `test_enroll_flow` (7/7), `test_alloy_install_flow`,
  `test_alloy_space_flow`, `test_log_sources_flow`, `test_choose_logs`,
  `test_bootstrap_interactive_propagation`.

## Contrats
- **INTERDIT** de toucher `client/vigicortex-bootstrap.sh` (régénéré par
  Hermes, commit séparé — cf. convention du repo).
- `--docker-host` est **optionnel** (défaut rootful) → les callers existants
  sans flag restent verts.
- `vigicortex-enroll.sh` reste 100755 ; aucun secret dans la sortie des tests.

## Livraison
- Barre locale : les tests ci-dessus verts + la barre client verte.
- Commit (opencode, via le harnais) : `client(alloy): support rootless docker —
  socket détecté + --docker-host (spec 2026-11-26)`, SANS régénération du
  bootstrap.
- Régénération (Hermes, après review + push) : `python3 client/regen_bootstrap.py`
  → `test_bootstrap_embed` 15/15 → commit séparé `chore(client): bootstrap
  régénéré (client tree rev <sha>)` → push.
- Deploy (action user) : `git pull && deploy/hub-deploy.sh` (la copie servie est
  mise à jour).

## Limites / non-fait
- **>1 rootless user** : le scan prend le premier socket ; un client à
  multi-rootless-users serait ambigu (rare — documenter, pas résolu).
- **Streaming docker logs depuis root** : non vérifié au run (seul `ps`
  confirmé) — à valider au run réel (le test hcl-parse « run ») ; si le
  user-namespace bloque le streaming (et pas seulement `ps`), fallback =
  file-tail du data-dir rootless ou tailer user-level.
- Le **journal + `/var/log`** sont inchangés (toujours poussés) ; seul le
  socket docker change.
