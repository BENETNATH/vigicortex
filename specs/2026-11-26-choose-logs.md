# Spec — VigiCortex : `choose_logs` — sélection ET ajout de sources de logs

Date : 2026-11-26 · Statut : approuvée (consigne user, incident serv-pi-form)
Périmètre : `client/` uniquement (le bootstrap est régénéré ENSUITE, par
Hermes, en commit séparé — voir Livraison). L'orchestrateur interactif
(`deploy-client`) fait l'objet d'une spec distincte et SUIVANT celle-ci.

## Contexte

La sélection des sources de logs de l'enrôlement vit dans
`client/vigicortex-enroll.sh` (le bootstrap l'embarque et le exécute —
`bash ${CLIENT_DIR}/vigicortex-enroll.sh`). Aujourd'hui :

- `detect_log_sources()` (ligne ~111) détecte : `journal`,
  `/var/log/*.log`, et `docker:<nom>.log` pour chaque conteneur actif.
- `choose()` (ligne ~122) ne sait que SÉLECTIONNER parmi cette liste
  détectée : `a` (tout) / `n` (rien) / numéros. **On ne peut pas AJOUTER une
  source qui n'est pas détectée** — ex. le log d'une app Flask custom
  (`/var/log/flask/app.log`) qui n'est pas dans `/var/log/*.log`.

Consigne user (26/11) : « i need to be able to select AND add log sources
(docker, systemd, var/logs, custom flask app …) ».

L'ajout d'une source custom n'existe nulle part dans le flux d'enrôlement.
La grammaire des entrées est déjà définie par `log-sources.conf` (que le
shipper Alloy parse) : `/chemin` (GLOB ok), `<nom>:/chemin` (app),
`docker:<conteneur>`, `journal`. C'est ce contrat qu'on réutilise pour
l'ajout interactif.

## Livrable

1. `client/vigicortex-enroll.sh` : nouvelle fonction `choose_logs()` +
   remplacement de l'appel de sélection des logs (ligne ~566) par
   `choose_logs`. Les services et les containers restent sur `choose`
   (sélection seule — auto-détectés).
2. `client/test_choose_logs.sh` (bash, **100755 DANS GIT**) : test pty des
   scénarios C1–C5 ci-dessous (pattern des tests interactifs existants :
   `client/test_bootstrap_interactive.sh` / `…_propagation.sh`).
3. ⚠ **INTERDIT : régénérer `client/vigicortex-bootstrap.sh`** (ni
   `python3 client/regen_bootstrap.py`, ni édition manuelle du bootstrap).
   La régénération est faite par Hermes, depuis le commit PUSHÉ, en commit
   séparé `chore(client)`. Si c'est fait quand même : le reviewer fait
   `git checkout -- client/vigicortex-bootstrap.sh` avant le record.

## Comportement attendu — `choose_logs()`

Signature : `choose_logs` ; lit la liste newline des sources détectées sur
**stdin** ; écrit la liste choisie (sélection + custom) sur **stdout**, une
par ligne. Se comporte exactement comme `choose()` pour la sélection, avec
en plus une 2e étape d'ajout.

- **Non interactif** (`NONINTERACTIVE == 1` **ou** `! -t 0`) : affiche
  TOUTES les sources détectées, **pas de prompt d'ajout** — contrat
  inchangé par rapport à `choose` (les flux NON-interactifs et les tests
  existants restent verts).
- **Interactif** (tty sur stdin) :
  1. liste détectée numérotée (identique à `choose`) ;
  2. prompt `report all [a], none [n], or numbers (e.g. 1,3)? [a]` →
     construit l'ensemble sélectionné (même logique que `choose`) ;
  3. prompt d'ajout :
     `add custom log sources [/chemin (GLOB ok), <nom>:/chemin,
     docker:<conteneur>, journal — séparés par virgules, vide = aucun]: `
     → chaque entrée non vide (après trim) est AJOUTÉE à la sélection, dans
     l'ordre saisi ;
  4. écrit la liste combinée (sélection puis custom), une par ligne.

Cas limites (à couvrir par les tests) :
- `n` + custom → sortie = custom seul ;
- `a` (ou Entrée) + custom → sortie = tout détecté + custom ;
- numéros + custom → sortie = les numéros choisis + custom ;
- `n` + vide → sortie vide ;
- une entrée custom qui COINCIDE avec une source détectée n'est pas
  dupliquée (sortie dédupliquée, ordre préservé : sélection d'abord, puis
  custom non déjà présent).

Grammaire custom acceptée (pas de validation au-delà du non-vide — le
shipper/`gen_alloy.py` valide à l'installation, même contrat que
`log-sources.conf`) : `/chemin` (GLOB ok), `<nom>:/chemin`,
`docker:<conteneur>`, `journal`. Un champ vide (entre deux virgules, ou un
prompt vide) est ignoré.

Contraintes d'implémentation :
- compatible `set -u` (tableaux vides : ne jamais `printf '%s\n' "${arr[@]}"`
  sur un tableau vide sans garde — `choose` actuel a ce piège latent, le
  corriger dans `choose_logs` : sortie vide propre si rien à émettre) ;
- pas de nouvelle variable d'env pour la sélection (le passage reste le
  flux pty ; l'orchestrateur `deploy-client` passe simplement le prompt) ;
- `choose()` n'est PAS modifié (services/containers conservent le
  comportement actuel) ; seul l'appel `sel_logs` change.

## Scénarios d'acceptation (test pty, `client/test_choose_logs.sh`)

Le test pilote `choose_logs` avec stdin sur un pty (pattern
`test_bootstrap_interactive.sh` — `VIGICORTEX_TTY`/`script -qec`/pty, quel
que soit le mécanisme déjà utilisé par les tests interactifs existants, le
reprendre) ; la liste détectée de référence est
`journal\n/var/log/dpkg.log\ndocker:loki.log` (3 entrées).

| # | Entrées pty | Assert (sortie) |
|---|---|---|
| C1 | sélection `1,3` puis ajout `/var/log/flask/app.log docker:web` | `journal`, `docker:loki.log`, `/var/log/flask/app.log`, `docker:web` (ordre : sélection puis custom) |
| C2 | sélection `n` puis ajout `myapp:/opt/myapp/logs/*.log` | `myapp:/opt/myapp/logs/*.log` seul |
| C3 | sélection `a` (Entrée) puis ajout vide | `journal`, `/var/log/dpkg.log`, `docker:loki.log` (tout détecté, pas de custom) |
| C4 | mode NON-interactif (`NONINTERACTIVE=1`, pas de pty) | tout détecté, **aucun** prompt d'ajout (contrat inchangé — même sortie qu'avant) |
| C5 | sélection `n` puis ajout vide | sortie vide (pas de ligne) |
| C6 | sélection `1` puis ajout `/var/log/dpkg.log extra.log` (dédup : `journal` déjà détecté) | `journal`, `/var/log/dpkg.log`, `extra.log` — `journal` une seule fois |

Le test doit ÉCHOUER sur une `choose_logs` qui n'ajoute pas (preuve de
discrimination : réversion temporaire de l'ajout → test rouge → restauration
→ vert), pas seulement passer sur le bon.

## Contrats
- Non-interactif = comportement byte-identique à aujourd'hui (tout, pas
  d'ajout) — `client/test_enroll_flow.sh`, `client/test_alloy_install_flow.sh`,
  `client/test_alloy_space_flow.sh`, `client/test_log_sources_flow.sh`,
  `client/test_bootstrap_interactive_propagation.sh` restent verts.
- `client/vigicortex-enroll.sh` reste **100755 DANS GIT** (mode = contrat).
- Aucun secret dans la sortie du test ; pas de réseau réel.

## Livraison
- Barre locale (après le run) : `client/test_choose_logs.sh` vert +
  `bash client/test_enroll_flow.sh` 7/7 + `client/test_alloy_install_flow.sh`
  (37) + `client/test_alloy_space_flow.sh` (34) +
  `client/test_log_sources_flow.sh` (22) +
  `client/test_bootstrap_interactive_propagation.sh` (17) verts.
  ⚠ `client/test_bootstrap_embed.sh` est ROUGE (10/11) sur CE commit —
  attendu (le fichier embarqué `vigicortex-enroll.sh` a changé, le bootstrap
  n'est pas régénéré ici) ; c'est le commit de régénération SUIVANT qui
  repasse 15/15.
- Commit (opencode, via le harnais) : 1 commit
  `client(enroll): choose_logs — sélection + ajout de sources de logs custom
  (spec 2026-11-26)`, SANS régénération du bootstrap.
- **Régénération (Hermes, après review + push du commit ci-dessus)** : depuis
  le commit PUSHÉ, `python3 client/regen_bootstrap.py` →
  `bash client/test_bootstrap_embed.sh` 15/15 → commit séparé
  `chore(client): bootstrap régénéré (client tree rev <sha>)` → push.
  La copie servie (`/opt/vigicortex/client/vigicortex-bootstrap.sh`) est mise
  à jour par le `git pull && deploy/hub-deploy.sh` de l'user (action user).

## Leçons (à porter en commentaire au-dessus de `choose_logs`, pas dans le
rapport)
1. sélection et ajout sont deux étapes distinctes — `choose` sélectionne
   (liste détectée), `choose_logs` ajoute (grammaire `log-sources.conf`) ;
2. le non-interactif doit rester byte-identique (tout, pas d'ajout) : c'est
   le contrat que les flux et l'automatisation comptent ;
3. `set -u` + tableau vide : jamais de `printf` sur `"${arr[@]}"` nu quand
   `arr` peut être vide — c'est le piège latent de `choose`, à ne pas
   répliquer.
