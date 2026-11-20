# D33 — Livraison email + ntfy en parallèle (20 nov. 2026)

## Problème

La chaine de repli D30 (email → ntfy → Matrix) est un **repli
conditionnel** : ntfy ne part que si l'email lève. Or un serveur mail
peut **ACCEPTER (250 OK) puis perdre le message SANS BOUNCE** — dans ce
cas l'envoi « réussit », le repli ne se déclenche jamais, et l'alerte est
perdue. (Décision user, 20/11 : « mon serveur web peut tomber sans faire
de bounce ».)

## Décision

Les alertes partent sur **email ET ntfy en parallèle**, à chaque
livraison — le succès de l'un ne dispense pas l'autre :

- `channels.deliver_parallel(email_fn, text, subject, ntfy_fn,
  last_resort_fn)` : email tenté, ntfy tenté (si `NTFY_TOPIC`
  configuré), Matrix (dernier recours, D21) seulement si les deux lèvent.
  Renvoie la liste des canaux réussis : `["smtp","ntfy"]`, `["ntfy"]`,
  `["matrix"]` — liste vide si tous down (l'item reste pending, retry au
  run suivant, cap 24 h).
- `via` de l'audit/état : `"smtp"`, `"ntfy"`, `"matrix"`, `"smtp+ntfy"`
  (remplace les anciennes valeurs `"smtp"`/`"fallback"`).
- Appelé depuis : `gate._attempt` (deliver agent + sla_scan),
  `notify._send_direct` (repli LLM indispo), `disk_alert.run`
  (criticals + levées). Le paramètre injectable `fallback_post_fn`
  conserve son nom = dernier recours (Matrix).
- ntfy non configuré (`NTFY_TOPIC` absent) → canal sauté silencieusement
  (retour à D20 : email + Matrix dernier recours).

Conséquence opérationnelle : chaque alerte fait doublon (email + push
téléphone) — c'est voulu (redundance contre la perte silencieuse).

## Tests

6 tests `deliver_parallel` (les deux OK, email down → ntfy seul, ntfy
down → email seul, tous down → Matrix, tous down → liste vide, ntfy non
configuré → sauté) + tests gate/disk_alert parallèle (`via ==
"smtp+ntfy"`) + fakes `_Matrix` alignés sur la signature
`(text, subject)`. Barre : 332 → 336 verts.

## Déploiement

`git pull && deploy` sur le hub (action user) — aucune nouvelle variable
(`NTFY_TOPIC` déjà en place via D30).
