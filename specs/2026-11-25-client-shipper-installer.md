# Spec — VigiCortex : installateur de shipper côté client (vc-install-shipper)

Date : 2026-11-25 · Statut : approuvée (consigne user, incident diggy)

## Contexte

Incident du 25/11 : la cible diggy (192.168.122.53) était à moitié enrôlée
(`agent.conf` + tree client présents, binaire Alloy absent, unité absente,
`vc-genlogs` sans bit exéc — copie manuelle scp sans `-p`). La réparation a
été faite avec un script one-shot hors repo (`install-alloy-shipper.sh`,
référence de départ dans le spec : voir « Référence de départ »).
Contrat de l'arbre : tout réutilisable vit dans `client/` — un outil de
réparation manuel qui ne serait pas dans l'arbre = hors contrat.

Objectif : `client/vc-install-shipper` — installateur idempotent qui
(ré)installe le shipper Alloy sur une cible enrôlée, avec vérification
bout-en-bout (canary push + round-trip query via la gateway).

## Comportement attendu

Invocation : `vc-install-shipper` (sans args), sur la cible, en root.
Lecture : `/etc/vigicortex/agent.conf` (LOKI_URL, LOKI_USER, LOKI_PASS —
jamais loggés, jamais en arg de processus) + `/etc/vigicortex/log-sources.conf`.

Phases (5), sortie datée `[HH:MM:SS]` par phase, idempotent :

- **[0] gardes** — root ; arch amd64 ; LOKI_URL présent et **https**
  (la gateway est TLS-only `listen 8792 ssl` : http = die, le push clair
  renvoie 400 snappy).
- **[1] binaire Alloy** — `v1.22.0` (révision `3e1d273`) depuis
  https://github.com/grafana/alloy/releases (zip `alloy-linux-amd64.zip`,
  ~172 MB). Installé dans `/usr/local/bin/alloy` via `install -m 755`.
  **Sélection d'emplacement d'extraction** : le besoin = taille zip +
  décompressé (~578 MB) + marge 10 % ; candidats essayés dans l'ordre
  `TMPDIR → /var/tmp → /var → /tmp → /` (cas réel diggy : `/tmp` sur
  partition dédiée de 387 MB → `/var/tmp` choisi). Déjà installé (même
  version) → « déjà installé », phase passée.
- **[2] log-sources.conf** — absente → créée par défaut (journal systemd,
  format documenté dans le header du fichier) ; **existante → jamais
  modifiée**, phase passée avec mention.
- **[3] unité systemd** — `/etc/systemd/system/vigicortex-alloy.service`
  (contenu = `client/alloy/vigicortex-alloy.service` de l'arbre,
  `install -m 644` + daemon-reload + enable). Déjà présente → non
  réécrite.
- **[4] alloy.hcl** — `vc-genlogs` invoqué **via `bash`** (le bit exéc
  peut être perdu : cas réel diggy) ; `alloy.hcl` en 600 ; Alloy
  rechargé (systemctl reload ou restart si pas actif).
- **[5] vérification** — (a) canary push : HTTP 204 attendu ;
  (b) round-trip query via la gateway : `>0` entrée pour le job canary ;
  (c) 12 dernières lignes du journal du service affichées.

Échec `vc-genlogs` : rc non nul, l'ancienne `alloy.hcl` (si présente)
est conservée par contrat (fail-safe), message d'erreur explicite.
Aucun secret (LOKI_PASS) dans la sortie, dans un fichier ou en arg de
processus.

## Contraintes environnementales (leçons de l'incident — NE PAS PERDRE)

1. **Loki 3.4** : le champ `log` du payload de push doit être une
   **string** (timestamp ISO8601 en `ts` number) — un timestamp number
   dans le champ de log = rejection.
2. **Loki 3.x `/query`** : un sélecteur de stream nu
   (`{job="x"}`) est **rejette** ; utiliser une query métrique
   instantanée : `sum(count_over_time({job="vc-install-shipper"}[5m]))`,
   avec retries (6 × 3 s) car l'ingestion n'est pas instantanée.
3. `/tmp` peut être sur une partition dédiée très petite (diggy : 387 MB)
   — d'où la sélection multi-emplacements du [1].
4. Les scripts du tree client peuvent perdre leur bit exéc lors de
   copies manuelles — invocation par interpréteur (`bash script`),
   jamais dépendance au bit exéc.

## Référence de départ

`/home/hermes/vigicortex-cutover/install-alloy-shipper.sh` (208 lignes,
testé 22/22 en sandbox puis validé sur diggy le 25/11 22:10 : canary 204,
round-trip 4 entrées, journal propre). À réécrire proprement dans
`client/` — les tests ci-dessous font foi, pas le script.

## TDD — scénarios d'acceptation (`client/test_alloy_install_flow.sh`)

Sandbox sans root (pattern des flow tests client existants —
`test_alloy_space_flow.sh`, `test_flux_enumeration.sh`) : fake serveur
HTTP GitHub (zip servi localement), fake `df` (layout diggy), fake
`systemctl`, fake gateway loki (push + query). Scénarios :

1. **Install neuf** — toutes les phases s'exécutent ; binaire en place ;
   unité installée ; `alloy.hcl` généré (600) ; canary 204 ;
   round-trip > 0 ; rc 0.
2. **Idempotence** — re-run : « déjà installé » (binaire), log-sources
   existante non modifiée (contenu byte-identique), rc 0.
3. **/tmp trop petit** (fake df : /tmp 387 MB, /var/tmp 30 GB) —
   emplacement `/var/tmp` choisi, installation complète, rc 0.
4. **Partout trop petit** — die propre avec message explicite, rc non nul,
   aucun résidu partiel.
5. **vc-genlogs en 644** (bit exéc perdu) — [4] réussit quand même
   (invocation `bash`).
6. **vc-genlogs en échec** — rc non nul, ancienne `alloy.hcl` conservée
   (contenu inchangé), message explicite.
7. **LOKI_URL http** — die à [0], rien d'autre exécuté.
8. **Secrets** — la sortie complète ne contient pas la valeur de LOKI_PASS
   (scan de la capture).

Suite existante inchangée et verte : bootstrap embed, alloy hcl parse,
alloy space, flux enumeration, log sources.

## Livrables

- `client/vc-install-shipper` — mode **100755** (git).
- `client/test_alloy_install_flow.sh` — mode 100644 (bash, pas de pytest).
- Fichiers du tree client modifiés → `regen_bootstrap.py` + embed
  bootstrap + `client-manifest.pub` : **commit séparé** `chore(client)`
  (convention, voir skill vigicortex).
- Ligne journal dans `README.md` (journal de décisions).

## Hors périmètre (ponytail — déclaré explicitement)

- Pas de changement du chemin interactif du bootstrap (l'enrôlement
  complet reste le bootstrap ; cet outil est la réparation d'une cible
  déjà enrôlée).
- Pas de changement de la sync (`vc-sync`/manifest) : l'outil est livré
  aux cibles par le mécanisme existant.
- Pas de gestion multi-arch : amd64 uniquement (flotte actuelle ; les 3
  cibles sont amd64).
- Pas de gestion de la CA/gateway : la gateway du hub est outillée
  séparément (`deploy/hub-deploy.sh`).
- Risque assumé : l'outil suppose une cible enrôlée (agent.conf valide)
  ; une cible non enrôlée → die à [0] (comportement voulu, pas un
  ré-enrôlement).
