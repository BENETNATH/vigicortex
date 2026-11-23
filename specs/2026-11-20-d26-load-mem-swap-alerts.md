# Spec : D26 — alertes charge / mémoire / swap (cibles + hub)

Date : 2026-11-20 — Statut : validée (user, option 1 : « étendre
`disk_alert.py` avec une ligne charge par cible »)

## Contexte

Les métriques de charge (load, mémoire, swap) sont **collectées** (payload
metrics, poussé à chaque run du collecteur ~15 min) et **rendues** dans les
rapports (lignes « charge », « REBOOT REQUIS » du digest/fr_report), mais
**jamais alertées** : aucune cible ne se réveille pour une charge haute, une
mémoire saturée ou un swap en cours — seule la panne de push (cible muette
> 1 h) la fait sortir du lot, via la ligne `push:` de la veille. Le disque
avait déjà ce traitement (seuils 85/95 %, franchissement + levée) ; la
charge/mémoire/swap non.

Décision user : réutiliser la mécanique existante du notifieur disque
(dedup par niveau, levées, gated delivery, repli Matrix, rétention) plutôt
qu'un second notifieur — une seule boucle, un seul email consolidé
« santé ».

## Seuils (défauts, override env)

| Signal   | warn                 | critical               |
|----------|----------------------|------------------------|
| charge   | load15 ≥ 2 × nproc   | load15 ≥ 4 × nproc     |
| mémoire  | 90 % utilisée        | 95 % utilisée          |
| swap     | 50 % utilisée        | 90 % utilisée          |

Env : `VIGICORTEX_LOAD_WARN_FACTOR` (2.0), `VIGICORTEX_LOAD_CRIT_FACTOR`
(4.0), `VIGICORTEX_MEM_WARN_PCT` (90), `VIGICORTEX_MEM_CRIT_PCT` (95),
`VIGICORTEX_SWAP_WARN_PCT` (50), `VIGICORTEX_SWAP_CRIT_PCT` (90).

**load15 et non load1** : le lissé 15 min évite le flapping (un apt de 2 min
fait un pic load1, pas un incident ; load15 ne bouge pas).

**Hub inclus** : le notifieur lit `/proc/loadavg` + `/proc/meminfo` locaux
(comme il lit déjà les disques du hub via `local_disks`) — la station de
supervision est supervisée comme ses cibles.

## Cible : champ `nproc` dans le payload metrics

Le seuil de charge est relatif au matériel : le collecteur pousse
`nproc` (`os.cpu_count()`, ~10 octets de plus dans le payload). C'est un
changement `client/` → bootstrap régénéré dans un commit séparé, livré aux
cibles par le sync 15 min (auto-update).

**Compatibilité descendante** : une cible au client pré-`nproc` ne pousse
pas le champ → le hub n'évalue PAS la charge (pas de seuil statique
défaut — un seuil fixe 2×1 fausserait sur une cible 4 cœurs), mais
continue d'évaluer mémoire et swap.

## Règles d'évaluation (capteur `metrics_alerts_map`)

- Une cible n'est évaluée que si son `metrics.latest.json` est **fraîche**
  (mtime ≤ `METRIC_MAX_AGE_S` = 1 h, cohérent avec le bucket `push:ok`).
  Plus vieux → **ni alerte, ni levée** : le silence est tranché par la ligne
  `push:` de la veille, pas par ce notifieur. (Les disques, statiques,
  restent évalués sur les dernières valeurs connues — comportement
  inchangé.)
- Hosts évalués (cibles fraîches + hub si `local_metrics()` a réussi)
  renvoyés au run : la logique de levée s'y appuie — une métrique livrée
  dont la cible est muette n'est PAS levée (fausse levée), mais est levée
  si le dossier cible disparaît du data-dir (cible retirée).
- Pas de swap (`swap_total = 0`) → rien à signaler, pas d'alerte.

## Livraison (inchangée, généralisée)

- warn → item stagié (`gate.stage`, `critical: false`, kind
  `"sante"` si métriques impliquées, `"disk"` si disques seuls) ; revue
  agent, filet SLA 2 h.
- critical → envoi immédiat, jamais gated, audit `reviewed_by: "direct"`.
- levées → envoi direct (info), retirées de l'état une fois livrées.
- Un run mixte (disque warn + charge warn) = **un seul item** portant les
  deux lignes ; subject : `[vigicortex] disque + santé : N alerte(s) /
  M levée(s) — hosts`.

## État (fichier conservé)

`alerts/disk_state.json` (nom conservé — la continuité du dedup survit au
deploy) : les clés métriques sont `host|load`, `host|mem`, `host|swap`
(format `host|<ident>` identique au disque `host|<mount>`). Valeurs
`{level, what, detail, ts/first/attempts}` ; la lecture du `use_pct`
d'anciens états disque reste supportée (levées « était à N % »).

## Périmètre volontairement exclu

- Le digest/rapport quotidien (`report_mail`) ne consomme pas encore les
  alertes métriques dans sa logique « notable » — les notifeurs livrent
  leur propre voie, l'agent voit les items pending via `alerts:pending`.
- Pas de seuil sur les unités en échec (signalé dans les rapports,
  sémantique d'alerte à définir séparément).

## Tests

21 tests dans `hub/alert/test_metric_alerts.py` (capteur : fraîcheur,
payload corrompu, hub local, nproc absent ; run : stage kind `sante`,
critical immédiat + audit, pas de fausse levée sur cible muette, levée
fraîche, cible retirée, escalade, run mixte un-seul-item, dry-run). Les
tests existants du notifieur disque verrouillent `local_metrics()`
(fixtures autouse) pour ne pas lire le `/proc` réel de la machine de test.
