# Spec : sources docker Alloy — service discovery au lieu de cibles par nom

Date : 2026-11-18 — Statut : en attente de validation

## Contexte

Accident réel (18/11, `target-01`) : les 7 sources docker approuvées
(7 conteneurs d'une même application) ne remontent aucun log dans Loki, alors que :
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
  identique), `vc-genlogs` (inchangé), le hub (Loki/gateway/analyseur), le
  flow d'enrôlement (seule la sélection traverse).

## §1 — HCL généré pour les sources docker

Si la sélection contient au moins une source `docker:<nom>` :

- un bloc de service discovery :
  ```
  discovery.docker "vigicortex" {
    host = "unix:///var/run/docker.sock"
  }
  ```
- un bloc fournisseur des règles (capsule) :
  ```
  loki.relabel "vigicortex" {
    forward_to = []
    rule {
      source_labels = ["__meta_docker_container_name"]
      regex = "^/?(<nom1>|<nom2>|...)$"
      action = "keep"
    }
    rule {
      source_labels = ["__meta_docker_container_name"]
      target_label = "container"
      regex = "^/?(.*)$"
      replacement = "$1"
      action = "replace"
    }
  }
  ```
  les noms sont ceux de `log-sources.conf`, dans l'ordre, échappés pour la
  regex RE2 puis les backslashes doublés pour la chaîne HCL2
  (`_hcl_regex_escape` — un `re.escape` brut produit des échappements que le
  HCL2 refuse, « unknown escape sequence ») ; le slash optionnel `/?`
  en tête est OBLIGATOIRE : le label `__meta_docker_container_name` porte le
  préfixe `/` de l'API Docker (voir §3, piège SLASH) ; la seconde règle
  (replace) copie le nom — slash ôté — dans le label PROPRE `container`,
  parce que la pipeline v2 jette les `__meta_*` au push (voir §3, piège
  METALABEL) ;
- le bloc `loki.source.docker "containers"` :
  - `host = "unix:///var/run/docker.sock"`,
  - `labels = { host = "<host>" }` (inchangé),
  - `targets = discovery.docker.vigicortex.targets` — les cibles viennent de
    la discovery (elles portent `__meta_docker_container_id`, que le composant
    exige) ;
  - `relabel_rules = loki.relabel.vigicortex.rules` — une **référence
    capsule**, JAMAIS une valeur littérale (cf. §3) ;
  - `forward_to = [loki.write.hub.receiver]` (inchangé).

Si la sélection ne contient AUCUNE source docker : pas de bloc
`discovery.docker`, pas de bloc `loki.relabel`, pas de bloc
`loki.source.docker` (comportement actuel).

**Allowlist des noms** : un nom de container est validé contre
`[A-Za-z0-9._-]+` à l'analyse de la conf ; tout autre caractère (guillemet,
backslash, espace, …) fait échouer le générateur avec un message explicite
(rc=1) — un nom hors allowlist casserait le HCL ou la regex générés, au pire
en rendant la config ENTIÈRE non chargeable (journal + fichiers + docker
tombent ensemble). `vc-genlogs` n'a donc jamais à générer un HCL cassé :
l'ancienne config reste en place.

La docstring de `gen_alloy.py` est mise à jour : `docker:<nom>` → « service
discovery docker + keep sur les noms sélectionnés » (la sémantique de la
valeur n'a PAS changé pour l'opérateur : on écrit toujours le nom du
conteneur).

## §2 — Gardes sémantiques (leçon de l'accident)

`test_alloy_hcl_parse.sh` : après `alloy fmt` + `alloy validate` (conservés),
ajouter les assertions strictes sur le HCL généré :

1. présence de `discovery.docker "vigicortex"` ;
2. `targets = discovery.docker.vigicortex.targets` dans le bloc
   `loki.source.docker "containers"` ;
3. la règle de keep porte `action = "keep"` et la regex contient les deux
   noms de la conf de test **dans l'ordre**, comparés à l'octet (`grep -F`) ;
4. ABSENCE de cibles par simple nom : aucun `name = "` dans la liste
   `targets` du bloc docker (c'est cette forme qui produisait le no-op
   silencieux — c'est elle qu'on bannit formellement) ;
5. FORME CAPSULE : présence du composant `loki.relabel "vigicortex"` ET
   `relabel_rules = loki.relabel.vigicortex.rules` (une valeur littérale
   échoue à la charge — cf. §3) ;
5c/5d/5e. METALABEL : présence de la règle `replace` vers le label propre
   `container` (`target_label = "container"`, `regex = "^/?(.*)$"`,
   `replacement = "$1"` — cf. §3, piège METALABEL) ;
6. **CHARGE RÉELLE** : `alloy run` sous `timeout 15` sur le HCL généré —
   rc=124 (timeout) = config chargée (alloy tourne = succès), tout autre rc =
   échec de charge. C'est la seule garde qui attrape les formes « fmt/validate
   OK, charge KO » (cf. §3). Port aléatoire haute plage pour éviter toute
   collision ; sans daemon docker la discovery échoue à RUNTIME, pas à la
   charge — le test reste valide partout.

Les noms de la conf de test sont RÉALISTES (tiret + point : `first-one`,
`second.two`) pour forcer l'échappement double regex/HCL2 — des noms sans
caractère spécial laisseraient le piège dormant.

Le docstring du test est mis à jour pour expliquer : fmt/validate ne
detectent ni le no-op sémantique (un label sans `__meta_docker_container_id`
est syntaxiquement légal) ni le piège capsule ; les gardes 1–6 sont LA
garde sémantique + charge.

`test_log_sources_flow.sh` : l'assertion `grep 'loki.source.docker
"containers"'` est conservée (le nom de bloc ne change pas) ; une assertion
`discovery.docker "vigicortex"` y est ajoutée pour le cas docker ; l'assertion
de parse (`"name":"mycontainer"`) reste valable (le parse de la conf n'est
pas touché).

## §3 — Pièges de syntaxe et de charge (rappel pour l'implémentation)

**Piège CAPSULE (le plus important, forme 2 de l'accident 2026-11-18)** :
`relabel_rules` de `loki.source.docker` est un attribut **capsule** — une
référence vers les règles exportées par un composant `loki.relabel`
(`loki.relabel.<nom>.rules`), jamais une valeur littérale (bloc repeatable ni
liste d'objets). La forme littérale est acceptée par `alloy fmt` ET
`alloy validate`, mais refusée à la charge :
`should be capsule, got array` → alloy sort → **tous** les flux de la cible
tombent (journal + fichiers + docker). Conséquence : le critère « validate
passe » est insuffisant ; la garde 6 de §2 (run réel) est obligatoire.
Confirmation source : `RelabelRules` implémente `AlloyCapsule()`
(`common/relabel/relabel.go`, Alloy v1.22.0).

**Piège SLASH (3e forme de l'accident 2026-11-18)** : le label
`__meta_docker_container_name` produit par `discovery.docker` porte le
préfixe barre oblique de l'API Docker (le champ `Name` renvoyé par le daemon
est `/nom` ; doc officielle : « Docker container names often appear with a
leading slash » — toutes les configs de référence extraient le nom propre
avec la regex `/(.*)`). Un keep `^(nom1|nom2)$` ne matche donc RIEN :
zéro cible, aucun tailer, silence total — la config est valide et chargée.
La regex du keep est `^/?(nom1|nom2|...)$` : slash optionnel, robuste avec ou
sans préfixe.

**Piège METALABEL (4e forme de l'accident 2026-11-18)** : la pipeline v2 de
l'Alloy (node `lokipipelinev2`, visible au shutdown dans la log) convertit les
entrées en OTel au push et **jette les labels `__meta_*` ET `log_stream`** —
vérifié en prod (2026-11-18) : les entrées docker arrivaient dans Loki dans
un stream `{host, service_name="unknown_service"}`, sans aucun identifiant de
conteneur (les 7 conteneurs d'une cible mélangés dans le même stream), alors
que les labels PROPRES survivent (`filename`, `app`, `host`, `job` →
`service_name`). D'où la règle `replace` de §1 : copie du nom (slash ôté)
dans le label propre `container`, appliquée dans le tailer AVANT la
conversion — le label survit. Conséquence opérationnelle : le diagnostic
« `fd | grep docker` = 0 » est SANS OBJET pour un tailer docker — le composant
suit les logs par l'API du daemon (`/logs?follow=1`, socket unix), il ne
d'ouvre AUCUN fichier `json.log` ; la preuve de vie est le push dans Loki
(`container=<nom>`), pas un fd.

**Piège HCL2 — échappement double** : la regex du keep est une chaîne HCL2.
Les caractères spéciaux RE2 sont échappés d'un backslash pour la regex, et ce
backslash doit être **doublé** dans la chaîne HCL2 (`\\.`), sinon
`unknown escape sequence` à la charge. Un `re.escape` Python brut échoue
(`-` → `\-`, refusé par le HCL2) : d'où `_hcl_regex_escape` (spéciaux RE2
seulement + double backslash), testé avec un nom portant un point.

**Piège HCL2 — virgules** : le bloc `rule` ne porte PAS de virgules de fin de
ligne (attributs, pas liste d'expressions) ; les listes d'expressions
(`targets = [...]`) exigent la virgule APRÈS chaque élément, dernier inclus.

**Charge sans daemon** : `alloy run` charge la config même sans docker
daemon (la discovery échoue à runtime, pas à la charge) — c'est ce qui rend
la garde 6 exécutable partout (CI, dev, hub).

## §4 — Migration côté cible (ops, post-déploy)

Les cibles existantes gardent leur `alloy.hcl` généré (le sync auto ne
régénère pas le HCL ; seule l'enrôlation le fait). Pour chaque cible avec des
sources docker :

1. `sudo vc-genlogs` — régénère `alloy.hcl` depuis `log-sources.conf`
   (inchangé, les entrées `docker:` sont déjà présentes) + `systemctl
   restart vigicortex-alloy`.
2. Vérification côté hub : `series` Loki `{host=<cible>}` sur 10 min doit
   montrer les flux docker (labels `__meta_docker_container_name` /
   `__meta_docker_container_id`).

Cibles concernées : `target-01` (7 conteneurs d'application),
`target-02` (conteneurs wordpress — mêmes symptômes : aucun flux docker
dans Loki, donc le même no-op y est actif).

## §5 — e2e hub (option, tranché en revue)

`test_alloy_flow.sh` (hub, root, conteneurs loki/gateway) : ajouter un
conteneur jetable qui émet des logs (ex. `busybox sh -c 'while :; do echo
vc-e2e; sleep 2; done'`), le déclarer dans la conf de test, et ASSERT que le
flux arrive dans Loki (`127.0.0.1:8794`, query `{...}` sur 2 min) **AVEC le
label `container` = nom du conteneur** (piège METALABEL : sans la règle
replace, les entrées arrivent sans identifiant de conteneur — §3). C'est le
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
  `rebuild_vigicortex.py`.
