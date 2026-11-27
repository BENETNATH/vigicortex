# Spec : versioning de l'arbre client dans le rapport (drift de sync visible)

Date : 2026-11-27 — Statut : validée

## Contexte

L'incident CA du 26/11 a laissé 4 cibles hors synchro d'arbre sans que rien
dans les rapports ne le signale : la dérive ne se voit qu'en comparant à la
main le rev servi (manifeste /client/manifest) au rev local de chaque cible
(client-sync.state). On veut le versioning de l'arbre qui remonte dans le
log/rapport pour s'assurer que les clients sont synchro, sans intervention.
En prime : corriger le faux « error(URLError) » du hub dans analyze.py
(sonde urllib vs CA sans keyUsage) et ajouter le keyUsage à la génération CA
pour les rotations futures.

## Périmètre

- §1 — la cible pousse le rev de son arbre syncé (nouveau flux `client`,
  change-only, sur le /report existant).
- §2 — le hub calcule le rev courant de son arbre et signale par cible
  ok / drift / absent / unknown dans analysis/latest.json + la summary.
- §3 — la sonde du hub passe de urllib à curl (CA épinglée, fail-closed) :
  même comportement que le collecteur des cibles, plus de faux error tant
  que la CA courante n'a pas de keyUsage.
- §4 — la génération CA (hub-deploy.sh) porte
  `keyUsage=critical,keyCertSign` dès la prochaine rotation.
- PAS dans le périmètre : le digest/mail (digest.py), la rotation CA elle-même,
  l'automatisation du re-câblage des cibles (suivi séparé : ssh-copy-id),
  le tracé des commits par cible.

## §1 — Flux `client` poussé par la cible

- `client/vigicortex-collect.sh` : nouvelle section après containers.
- Source : ligne 1 de `$CONF_DIR/client-sync.state` (posée par
  vigicortex-sync.sh, jamais lue ailleurs côté push).
- Payload : `{"host": <hostname>, "client_rev": <rev sha256>}`.
- Change-only (push_change_only, fingerprint local
  `$CONF_DIR/client.fingerprint`) : poussé UNIQUEMENT si le rev a changé.
- Cible sans fichier d'état (jamais syncée) : section ignorée, pas d'erreur.
- Ingestion hub : générique (route /report, aucun code à changer) →
  `data/<host>/client.latest.json`.

## §2 — Drift par cible dans le rapport

- `hub/analysis/analyze.py` : `client_sync_section(host_dir, current_rev)`
  compare le rev poussé au rev courant de l'arbre servie par le hub.
- Rev courant : mêmes fonctions pures que l'enrôlement
  (`client_tree._client_tree` + `_client_rev` — extraites d'enroll.py car
  celui-ci instancie son app + sa base SQLite à l'import, ce qui est mort
  dans le sandbox en lecture seule de vigicortex-analyze), import différé ; l'arbre est pris
  depuis `VIGICORTEX_CLIENT_DIR` (défaut /opt/vigicortex/client).
- Statuts :
  - `ok` — rev cible == rev hub ;
  - `drift` — les deux sont connus et diffèrent (sync cassé, rollback manuel
    client-lastgood, ou le hub vient de changer d'arbre : se résout au
    prochain pull, ~15 min) ;
  - `absent` — la cible n'a pas encore poussé de rev (arbre client pré-datant
    ce flux) ;
  - `unknown` — le hub ne peut pas calculer son rev (arbre absent ou
    import impossible) : jamais de faux ok.
- Sortie : champ `client_sync` par host dans analysis/latest.json ; la
  summary n'imprime la ligne `tree client: …` QUE si le statut n'est pas ok
  (silence quand c'est sain).

## §3 — Sonde du hub en curl

- `_default_probe` : `curl -sS --cacert <CA épinglée> --max-time 5` au lieu
  d'urllib+ssl (Python exige `keyUsage keyCertSign` sur les CA ; la CA
  générée par `openssl req -x509` ne le porte qu'après §4 — la sonde
  signalait un faux error pendant tout l'intervalle alors que les cibles
  poussent normalement). PAS de `-f` : un 401 est un code à RENVOYER (état
  sain de la gateway), pas une erreur — avec `-f`, curl sortirait ≠0 sur un
  401 et casserait le contrat du probe. Fail-closed inchangé : https sans CA
  épinglée = échec explicite ; jamais de `-k` ni de repli http. Contrat du
  probe inchangé (code HTTP renvoyé, exception = erreur transport/TLS) : un
  401 sur /client/manifest et /loki/ready reste l'état sain attendu.

## §4 — keyUsage de la CA générée

- `deploy/hub-deploy.sh` : `-addext "keyUsage=critical,keyCertSign"` sur le
  `openssl req -x509` de la CA. Ne s'applique qu'à la PROCHAINE génération
  (génération idempotante : CA existante valide non touchée) — la CA
  courante (2026-11-26, sans keyUsage, valide 10 ans) continue de faire
  passer les cibles (curl) ; §3 suffit pour le rapport d'ici là.

## Tests

- §2 : `test_analyze.py::test_client_sync_section` (ok/drift/absent/unknown)
  + `test_render_summary_client_drift` (ligne imprimée en drift, absente en
  ok).
- §1 : le flux est un appel du helper `push_change_only` existant (déjà
  couvert par test_collect_flow.sh) ; bash -n sur le script.
- §3 : pas de test réseau (contrat probe inchangé, couvert par les tests
  injectables de hub_section).
- En fin de run : suite complète hub/analysis relancée.

## Hors périmètre (noté, non tranché)

- Remonter le rev dans le digest/mail (digest.py) si un jour voulu.
- Réduire le coût du re-câblage CA (ssh-copy-id sur les 4 cibles → 0
  saisie).
- Purger la pending line serv-pi-form (4c2cac4b) : obsolète après la
  re-câblage — tranchée par la relance de vc-add-target (l'enrôlement
  nouveau la remplace).
