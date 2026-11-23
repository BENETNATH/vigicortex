# Spec : embarquer gen_alloy.py dans le bootstrap + génération HCL honnête + message de confirmation

Date : 2026-11-17 — Statut : validée (user : « oui, corrige tout cela »)

## Contexte

Sur une cible vierge, le bootstrap génère `/etc/vigicortex/alloy.hcl` via
`client/alloy/gen_alloy.py` — mais ce fichier n'est **pas** dans l'ensemble
embarqué du bootstrap (9 fichiers : enroll, collect×3, sync×3, alloy hcl,
alloy unit). Il n'arrive que par le client-sync du hub (manifeste 13
fichiers, timer 15 min).

Incident réel (serv-pi-diggy-p-01, 2026-11-17) : pendant le bootstrap,
`python3: can't open file '/opt/vigicortex/client/alloy/gen_alloy.py'` → la
redirection shell `> alloy.hcl` crée un fichier **vide** → le log
« log-sources.conf + alloy.hcl générés » est un mensonge → le service
`vigicortex-alloy` démarre « actif » sans shipper aucun log. Échec silencieux
des logs sur **toute** cible neuve.

Défaut lié (même run) : le log de confirmation du shipper dans
`vigicortex-enroll.sh` (~ligne 397) référence `$log_files`/`$log_dockers` —
deux variables jamais définies → sous `set -u`, erreurs bash « variable sans
liaison » affichées, et le message perd ses détails « + fichiers / +
containers ».

## Périmètre

1. `client/regen_bootstrap.py` :
   - `EMBEDDED` : ajouter `("alloy/gen_alloy.py", "{{GEN_ALLOY_EMBED}}")`
     (après `alloy/vigicortex-alloy.hcl`).
   - Template : nouveau bloc heredoc quoted `WTBOOT_GEN_ALLOY_EOF` écrivant
     `${CLIENT_DIR}/alloy/gen_alloy.py`, placé avec les autres blocs alloy
     (avant le `chmod` des scripts).
   - Liste de contrôle des placeholders résiduels : ajouter
     `"{{GEN_ALLOY_EMBED}}"`.
2. `client/vigicortex-enroll.sh` (fonction `install_alloy`) :
   - AVANT la génération : `gen_alloy.py` absent du répertoire client →
     `warn` avec le chemin exact + « logs désactivés » + `return 1`
     (aucune génération tentée).
   - APRÈS la génération : vérifier le code de sortie de python3 — en cas
     d'échec : supprimer le `alloy.hcl` partiel/vide, `warn` « génération
     de alloy.hcl échouée — logs désactivés » + `return 1`. Le log
     « log-sources.conf + alloy.hcl générés » n'est affiché que sur succès.
   - Log de confirmation du shipper : `log_files` et `log_dockers` dérivés
     de `$sel_logs` (présence d'entrées `^/|^app:` respectivement `^docker:`,
     grep gardé par `|| true`) ; structure du message conservée (« journal +
     fichiers + containers », ou simplement « journal »).
3. `client/test_bootstrap_embed.sh` :
   - Nouveau check de section : extraire `WTBOOT_GEN_ALLOY_EOF` et diff avec
     `client/alloy/gen_alloy.py`.
   - Nouvelle assertion : le bloc `WTBOOT_CHECKSUMS` contient une ligne
     `alloy/gen_alloy.py`.
   - Résultat final : 11 lignes ok (9 sections + gen_alloy + checksum).
4. `client/vigicortex-bootstrap.sh` : **uniquement** par
   `python3 client/regen_bootstrap.py` exécuté depuis le commit **PUSHÉ** —
   commit séparé `chore(client): bootstrap régénéré (client tree rev <sha>)`.
   Jamais d'édition manuelle du bootstrap.

## Hors périmètre

- Le contenu de `gen_alloy.py` lui-même (inchangé).
- Le manifeste hub (il liste déjà le fichier ; rien à changer côté hub).
- La réparation de diggy (vc-genlogs + restart — action user, déjà donnée).
- La validation du contenu du HCL généré au schéma (couvert par
  `test_alloy_hcl_parse.sh` sur le générateur seul).

## Tests

- `client/test_bootstrap_embed.sh` : 11 ok / 0 fail (10 sections + checksum).
- `bash -n client/vigicortex-bootstrap.sh` après régénération.
- **Condition réelle (hub, avant commit)** : exécuter la section
  « déploiement des fichiers client » du bootstrap régénéré vers un
  répertoire temporaire (`VIGICORTEX_CLIENT_DIR=/tmp/vc-embed-check`) : les
  10 fichiers arrivent, `sha256sum -c` passe, `alloy/gen_alloy.py` présent
  avec le hash exact de la source.
- Suite complète avant push :
  - `~/.venv-wt/bin/python -m pytest hub/ -q` (barre : 167 verts),
  - `client/test_alloy_space_flow.sh`, `client/test_alloy_hcl_parse.sh`,
    `client/test_log_sources_flow.sh`,
  - `client/test_client_sync_flow.sh` (17/17),
  - `client/test_enroll_flow.sh` (7/7), `client/test_collect_flow.sh`,
  - `client/test_bootstrap_interactive.sh` (5 scénarios).
- Si un test flow couvre l'installation alloy ou le log de confirmation,
  ses assertions sont mises à jour **dans le même commit** (règle : un fix
  de générateur embarque ses assertions).
