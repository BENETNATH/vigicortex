# Spec : sources docker Alloy — service discovery au lieu de cibles par nom

Date : 2026-11-18 — Statut : en attente de validation

## Contexte

Accident réel (18/11, `serv-pi-diggy-p-01`) : les 7 sources docker approuvées
(diggypaper-*) ne remontent aucun log dans Loki, alors que :
- le HCL généré contient bien le bloc `loki.source.docker` (7 cibles `name = ...`) ;
- les containers existent avec les noms exacts ;
- le service alloy tourne root (accès `/var/run/docker.sock` OK) ;
- les containers produisent des lignes en continu (healthchecks 10 s).

Cause racine — vérifiée dans le code d'Alloy v1.22.0
(`internal/component/loki/source/docker/docker.go`) : le composant identifie une
cible par le label `__meta_docker_container_id` du map de labels. Une cible
`{ name = "x" }` n'a pas ce label → `entry.Path == ""` → log `level=debug`
+ `ErrSkip` : **silencieux** au niveau de log par défaut. Le tailer ne démarre
jamais (preuve cible : `ls /proc/<pid>/fd` zéro fichier docker ouvert).

Point aveugle des tests : `alloy fmt` (syntaxe HCL2) et `alloy validate`
(schéma des composants) passent — `name` est un label légal dans un map de
labels. Le no-op est sémantique, aucun test existant ne le couvre.

## Périmètre

- `client/alloy/gen_alloy.py` : génération du/des bloc(s) docker uniquement
  (les blocs journal/fichier/write ne changent pas).
- `client/test_alloy_hcl_parse.sh` : gardes syntaxe/schéma conservées +
  nouvelles assertions sémantiques (§2).
- `client/test_log_sources_flow.sh` : assertions HCL mises à jour au nouveau
  format.
- Hors périmètre : le format de `log-sources.conf` (`docker:<conteneur>` reste
  identique), `wt-genlogs` (inchangé), le hub (Loki/gateway/analyseur), le
  flow d'enrôlement (seule la sélection traverse).

## §1 — HCL généré pour les sources docker

Si la sélection contient au moins une source `docker:<nom>` :

- un bloc de service discovery :
  ```
  discovery.docker "watchtower" {
    host = "unix:///var/run/docker.sock"
  }
  ```
- le bloc `loki.source.docker "containers"` :
  - `host = "unix:///var/run/docker.sock"`,
  - `labels = { host = "<host>" }` (inchangé),
  - `targets = discovery.docker.watchtower.targets` — les cibles viennent de
    la discovery (elles portent `__meta_docker_container_id`, que le composant
    exige) ;
  - un bloc `relabel_rules` UNIQUE :
    ```
    relabel_rules {
      source_labels = ["__meta_docker_container_name"]
      regex = "^(<nom1>|<nom2>|...)$"
      action = "keep"
    }
    ```
    les noms sont ceux de `log-sources.conf`, dans l'ordre, échappés avec
    `re.escape` ;
  - `forward_to = [loki.write.hub.receiver]` (inchangé).

Si la sélection ne contient AUCUNE source docker : pas de bloc
`discovery.docker`, pas de bloc `loki.source.docker` (comportement actuel).

La docstring de `gen_alloy.py` est mise à jour : `docker:<nom>` → « service
discovery docker + keep sur les noms sélectionnés » (la sémantique de la
valeur n'a PAS changé pour l'opérateur : on écrit toujours le nom du
conteneur).

## §2 — Garde sémantique (leçon de l'accident)

`test_alloy_hcl_parse.sh` : après `alloy fmt` + `alloy validate` (conservés),
ajouter les assertions strictes sur le HCL généré :

1. présence de `discovery.docker "watchtower"` ;
2. `targets = discovery.docker.watchtower.targets` dans le bloc
   `loki.source.docker "containers"` ;
3. le bloc `relabel_rules` porte `action = "keep"` et la regex contient les
   deux noms de la conf de test (`first`, `second`) ;
4. ABSENCE de cibles par simple nom : aucun `name = "` dans la liste
   `targets` du bloc docker (c'est cette forme qui produisait le no-op
   silencieux — c'est elle qu'on bannit formellement).

Le docstring du test est mis à jour pour expliquer : fmt/validate ne
detectent PAS un no-op sémantique (un label sans `__meta_docker_container_id`
est syntaxiquement légal) ; les assertions 1–4 sont LA garde sémantique.

`test_log_sources_flow.sh` : l'assertion `grep 'loki.source.docker
"containers"'` est conservée (le nom de bloc ne change pas) ; une assertion
`discovery.docker "watchtower"` y est ajoutée pour le cas docker ; l'assertion
de parse (`"name":"mycontainer"`) reste valable (le parse de la conf n'est
pas touché).

## §3 — Pièges de syntaxe HCL2 (rappel pour l'implémentation)

- `relabel_rules` est un BLOC (repeatable), pas une liste : une règle = un
  bloc. On n'en génère qu'une (keep).
- `source_labels` est une liste de chaînes ; à un élément :
  `["__meta_docker_container_name"]` — pas de virgule flottante ; à n>1,
  virgule APRÈS chaque élément, dernier inclus (piège HCL2 connu).
- La regex est une chaîne HCL entre guillemets doubles ; les noms composés
  (`diggypaper-backend-1`) n'ont pas de caractère spécial, mais `re.escape`
  est appliqué sans condition (robustesse, coût nul).
- `alloy validate` doit passer sur la forme complète : si le schéma
  `discovery.docker` ou `relabel_rules` est mal formé, le test §2 échoue en
  CI — c'est voulu.

## §4 — Migration côté cible (ops, post-déploy)

Les cibles existantes gardent leur `alloy.hcl` généré (le sync auto ne
régénère pas le HCL ; seule l'enrôlation le fait). Pour chaque cible avec des
sources docker :

1. `sudo wt-genlogs` — régénère `alloy.hcl` depuis `log-sources.conf`
   (inchangé, les entrées `docker:` sont déjà présentes) + `systemctl
   restart watchtower-alloy`.
2. Vérification côté hub : `series` Loki `{host=<cible>}` sur 10 min doit
   montrer les flux docker (labels `__meta_docker_container_name` /
   `__meta_docker_container_id`).

Cibles concernées : `serv-pi-diggy-p-01` (7 diggypaper),
`serv-ics-tools-p-01` (wordpress_temp-* — mêmes symptômes : aucun flux docker
dans Loki, donc le même no-op y est actif).

## §5 — e2e hub (option, tranché en revue)

`test_alloy_flow.sh` (hub, root, conteneurs loki/gateway) : ajouter un
conteneur jetable qui émet des logs (ex. `busybox sh -c 'while :; do echo
wt-e2e; sleep 2; done'`), le déclarer dans la conf de test, et ASSERT que le
flux arrive dans Loki (`127.0.0.1:8794`, query `{...}` sur 2 min). C'est le
seul test qui prouve que le tailer docker MARCHE de bout en bout, pas juste
que le HCL est bien formé. Gardes existantes (hub only, root only,
restauration htpasswd/compose) inchangées.

## Conventions

- TDD : les assertions §2 (état rouge sur le HCL actuel) avant la modif du
  générateur ; suite complète (pytest hub, embed, sync, enroll, collect
  change-only, space flow, hcl parse, log sources flow) verte avant push.
- Bootstrap : régénération dans un commit `chore(client)` séparé, depuis le
  commit poussé (embed 9/9).
- Ne jamais committer : `hub/data/`, `gateway/htpasswd`, `hub/alert.env`,
  `rebuild_watchtower.py`.
