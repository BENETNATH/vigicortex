# D31 — Probe active hub→cible (ICMP) croisée avec push (20 nov. 2026)

## Problème

Sans probe active, la détection d'une cible down suit le push : ok <1 h,
stale 1-6 h, missing >6 h — soit jusqu'à ~1 h de délai avant que la veille
soit en confiance.

## Décision

Probe ICMP depuis le hub (`ping -c1 -W2`, IP depuis la DB enrollments,
lecture seule via le groupe `watchtower`) dans le monitor de veille
`/data/hermes-home/scripts/watchtower-night-watch.sh` (agent-side, hors du
repo) — ligne déterministe `probe:<host>=up|down|noip|unreachable`.

**La probe ne trancha jamais seule** ; elle croise `push:<host>` :

| push | probe | lecture |
|---|---|---|
| stale/missing | down | cible down — **haute confiance**, alerter sans attendre les 6 h |
| stale/missing | up | cible vivante, collector/flux push cassé — diagnostic cible, pas de panne cible |
| ok | down | ICMP filtré côté cible — **informationnel uniquement, jamais d'alerte** |
| ok | up | tout va |

Cas (c) réel : `serv-pi-diggy-p-01` pousse ses metrics normalement mais
filtre l'ICMP (firewall sous admin réseau, 20/11) — le premier réflexe
(probe seule = down) aurait donné une fausse alerte permanente.

## Surface

- Monitor (agent-side) : section probe après la section push.
- Prompt du job `watchtower-watch` (cron b32d4b9fc41b) : matrice de croisage
  ajoutée dans SIGNAUX.

Aucun code repo, aucune action sur les cibles (push-only conservé). La
stabilité du hash monitor est préservée : buckets déterministes, pas
d'horodatage ; vérifié sur 2 runs (aucun faux réveil).

## Déploiement

Aucun : la modification est agent-side (script monitor + prompt du job),
active immédiatement.
