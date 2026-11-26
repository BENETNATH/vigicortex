# Spec — VigiCortex : enrôlement interactif côté hub (vc-add-target)

Date : 2026-11-26 · Statut : approuvée (consigne user, incident serv-pi-form)

> **Note de livraison (2026-11-26)** : la version livrée est `deploy/client-deploy.sh`
> (nom demandé par l'opérateur) — le MVP couvrant [1]→[5] en version simplifiée :
> interactif (cible IP/nom + user ssh), **1 ssh ControlMaster réutilisé** (1 mot de
> passe), bootstrap lancé en pty, puis **auto-découverte + auto-approbation** de la row
> pending (GET /pending → POST /enroll/<id>/approve, loopback) — **pas de 2e connexion
> au hub** (demande explicite de l'opérateur). Le nom « vc-add-target » et les phases
> [0]/[3]/[6] enrichies (résolution DNS de la cible, contrôle d'espace disque, prompt
> d'approbation explicite, vérification bout-en-bout Loki) restent la **cible complète**
> (itération suivante) — ce MVP les remplace par : détection IP réelle via la cible,
> garde « déjà enrôlé » (GET /inventory), et auto-approbation (la row est celle de
> l'IP cible qu'on vient de lancer, donc non ambiguë).

## Contexte

L'ajout d'une cible suit le runbook « Ajouter une cible » (deploy/README.md) :
copie/coller du bootstrap sur la cible, puis approbation curl depuis le hub.
Le 26/11, l'enrôlement réel de `serv-pi-form` est mort dès la première ligne
exécutable :

- le bootstrap servi par le hub porte `HUB_IP` = placeholder RFC 5737
  (192.0.2.10) — la départicularisation (commit 05efee0) a sorti les
  identifiants réels de l'arbre, le deploy câble le CA mais PAS l'IP du hub ;
- l'override `VIGICORTEX_HUB_IP` existe dans le bootstrap mais n'est documenté
  nulle part (runbook, README, specs : zéro mention) ;
- le message d'erreur oriente vers « déployer d'abord le hub » alors que le
  hub est déployé — c'est l'IP qui manque ;
- la variante ssh du runbook (`ssh user@host 'bash -s' < bootstrap`) est
  dépourvue de pty : `-t 0` faux → les questions interactives (Alloy, sources)
  sont SAUTÉES, `/dev/tty` illisible → le mot de passe seed doit passer en
  env, et une variable posée côté hub n'est PAS transmise par ssh (elle doit
  être dans la commande distante) — le chemin « fluide » du runbook est en
  fait un chemin de dégradation silencieuse.

Objectif : `deploy/vc-add-target` — orchestrateur interactif unique, lancé
SUR LE HUB, qui remplace la séquence manuelle : identification → vérifs →
câblage de l'IP du hub → copie + lancement du bootstrap en session pty →
approbation DANS le script → vérification bout-en-bout. L'opérateur ne
connaît plus ni `VIGICORTEX_HUB_IP`, ni la propagation d'env ssh, ni la
séquence curl.

## Livrables

1. `deploy/vc-add-target` (bash, **100755 DANS GIT**, messages FR, sortie
   datée `[HH:MM:SS]` par phase — maison).
2. `deploy/test_vc_add_target_flow.sh` (bash, **100755**, flux avec ssh +
   API enrollment STUBBÉS, pilotage interactif via pty).
3. Correction du message placeholder du bootstrap (une phrase, voir
   « Correction du message bootstrap » ci-dessous). ⚠ Ça change `client/` →
   régénération du bootstrap en commit séparé `chore(client)` PAR HERMES
   depuis le commit PUSHÉ — l'agent de code est INTERDIT de régénérer
   `client/vigicortex-bootstrap.sh` (convention arbre).
4. `deploy/README.md` § « Ajouter une cible » : chemin principal =
   `vc-add-target` ; le chemin manuel ssh est documenté AVEC
   `VIGICORTEX_HUB_IP` et le pattern scp + `ssh -t` (et le pourquoi :
   pty-less stdin pipe = prompts sautés).

## Comportement attendu

Invocation : `deploy/vc-add-target`, sans argument, **sur le hub, en root**
(garde : `id -u` ; le secret admin est lu de `/opt/vigicortex/hub/admin-secret.env`
600 — jamais échoé). Chemin de l'arbre : `$VIGICORTEX_TREE` (défaut
`/opt/vigicortex`) — injectable pour les tests.

Phases (sortie datée par phase) :

- **[0] gardes** — root ; fichier secret admin lisible ; bootstrap présent
  dans l'arbre servi (`client/vigicortex-bootstrap.sh`) ; `ssh`, `curl`,
  `python3` disponibles côté hub. Tout manque → die explicite, aucune
  mutation.
- **[1] identification cible** — demande `nom d'hôte ou IP de la cible` :
  - **nom** → `getent hosts <nom>` : non résolu → **stop dur** (l'allowlist
    gateway se règle par résolution du hostname : rien ne poussera sans DNS
    lab ; message explicite, exit 1). Résolu → IP notée.
  - **IP** → on demande d'abord l'user ssh (phase [2] avancée), puis
    `ssh <user>@<ip> hostname` → le vrai nom est lu de la cible → la vérif
    DNS porte sur CE nom (sinon stop dur, même message).
  - **disponibilité** (dans l'ordre, lecture seule, AUCUNE mutation avant
    la phase [3]) :
    - `GET /inventory` (header admin) : hostname déjà **approuvé** → stop,
      message 409 + « la cible existe déjà ; pour la réparer :
      `vc-install-shipper` sur la cible » (exit 1) ;
    - `GET /pending` : une ligne **pending** porte ce hostname → proposer à
      l'opérateur « approuver la demande existante au lieu de
      ré-enrôler [o/N] » ; oui → sauter au [5] avec cet id ; non →
      **stop** (ré-enrôler un hostname avec une row pending = cycle
      reject/refaire, message explicite, exit 1) ;
    - l'IP ne figure pas comme `ip` d'une AUTRE row approuvée (collision,
      warning + confirmation explicite pour continuer).
- **[2] câble hub + accès ssh** — le script calcule l'IP lab du hub
  (source de la route par défaut `ip -4 -o route get 1` — pattern house
  client-deploy.sh ; repli `hostname -I` filtré 127./169.254. ; jamais le
  1er IP brut de `hostname -I` — link-local sur hub multi-interfaces, S16 ;
  l'opérateur peut la corriger avant de valider — affichage + `Entrée = OK`),
  puis demande
  l'user ssh (défaut `petitdadm`, `Entrée = OK`). Test de connexion
  `ssh -o ConnectTimeout=10 <user>@<cible> true` : le mot de passe est saisi
  PAR L'OPÉRATEUR sur son terminal (interactif, jamais en arg). Échec →
  stop dur (exit 1), rien de créé. Canal **ControlMaster** ouvert ici
  (socket dans un tmp dédié, nettoyé au exit par trap ; un socket résiduel
  d'un run mort est purgé AVANT l'ouverture `-M` — piège cutover connu).
- **[3] vérifications cible (espace + outils)** — sur la cible, via le canal :
  - `df -k --output=avail /tmp /var/tmp /var / /usr` (+ le fs qui porte
    `/usr/local/bin` si distinct) → tableau affiché ;
  - candidats d'extraction alloy (même ordre que le bootstrap : /tmp puis
    /var/tmp ; seuil = `WT_ALLOY_MIN_FREE_KB` hub, défaut 1200000 KB ≈
    1.2 Go — CONSTANCE en tête du script, comment « = défaut
    client/vigicortex-bootstrap.sh, synchroniser les deux ») :
    au moins un éligible → « extraction OK sur <cand> » ; aucun →
    « le bootstrap demandera un emplacement : le plus grand candidat
    éligible est <X> (libre <Y>) » (le prompt interactif D34 restera la
    voie contractuelle — le script n'impose rien, il INFORME) ;
  - présence `python3` + `curl` sur la cible (le bootstrap les exige) ;
  - `scp` du bootstrap servi vers `~/vigicortex-bootstrap.sh` (écrasé si
    présent — fichier transitoire, jamais un repo sur la cible).
- **[4] bootstrap (session pty)** — `ssh -t <user>@<cible> 'bash
  ~/vigicortex-bootstrap.sh'` avec, DANS LA COMMANDE DISTANTE (pitfall :
  une env posée côté hub ne traverse pas ssh) :
  `VIGICORTEX_HUB_IP=<IP hub>` — **le seed n'est PAS passé** : le bootstrap
  l'interroge en saisie masquée sur `/dev/tty` (= le terminal de
  l'opérateur grâce au pty), et ses deux questions (Alloy, sources) y sont
  posées normalement. La session tourne **en arrière-plan** : le bootstrap
  cible attend l'approbation en pollant `/poll` (fenêtre ~1 h) — l'approbation
  [5] doit lui PARVENIR pendant la session ; après sa fin, le token ne sera
  pas persisté (row orpheline — leçon prod 26/11 : row 12:50 approuvée à
  17:43, token jamais persisté sur la cible).
- **[5] approbation (dans le script, CONCURRENT avec la session [4])** —
  `GET /pending` en boucle (~5 s) jusqu'à l'apparition de la row du hostname
  (la row apparaît quand le bootstrap a fini sa partie interactive), avec
  compte à rebours de la fenêtre (1 h, `VIGICORTEX_POLL_TIMEOUT`) affiché ;
  fenêtre expirée sans row → stop dur (le bootstrap est mort avant
  l'enrôlement). Row trouvée → résumé de la demande (hostname, ip, os) →
  demande explicite `approuver ? [o/N]` :
  - **oui** → `POST /enroll/<id>/approve` (le secret est dans le header,
    jamais dans la sortie) → « approuvé : identité log vc-<hostname>
    générée ; reconcile gateway déclenché ». Puis le script attend la fin
    de la session [4] et **exige la confirmation « Approved » dans sa
    sortie** (token persisté sur la cible) : sans elle, la row est approuvée
    mais le token ne partira jamais (row orpheline) → stop dur explicite
    (trancher par `GET /enroll/<id>/status` — révoquer, puis relancer).
    Jamais une approbation annoncée comme un succès sans parvenance à la
    session.
  - **non** → proposer `rejeter la demande [o/N]` (`POST /enroll/<id>/reject`
    sur une row pending — sémantique API : 2xx = row rejetée, la session la
    reçoit à son prochain `/poll` ; 409 si la row n'est plus pending,
    message tranchant par `GET /enroll/<id>/status` ; un échec de
    l'appel — réseau, autre code — est un stop dur, jamais un « rejetée »
    annoncé) ; garder ou rejeter, les deux aboutissent à un exit 0 avec
    état explicite — en gardant, la session pty est fermée au exit : pour
    approuver plus tard, relancer le bootstrap sur la cible, puis
    `vc-add-target` (sinon token orphelin).
  Aucune approbation ne part SANS saisie explicite de l'opérateur.
- **[6] vérification bout-en-bout (côté hub)** — après approbation :
  - `GET /loki/api/v1/label/host/values` (8794 local) : le hostname apparaît
    (retries ~10×3 s — l'ingestion n'est pas instantanée) ;
  - round-trip : `count_over_time({host="<hostname>"}[5m])` > 0 (mêmes
    retries) — **un 204 de push ne suffit pas** (leçon 24/11 : le 204 est un
    faux rassurant) ;
  - premier push metrics/état : le timer 15 min de la cible n'a peut-être
    pas encore tourné → le script ne BLOQUE PAS : « premier push attendu
    dans ≤ 15 min — vérifier : `ls data/<hostname>/` + ligne `push:` de la
    veille ».
  - **bilan final** affiché : hostname, IP, identité log, flux logs
    vérifié, état du premier push, rappel du chemin de révocation
    (throwaway : `POST /enroll/<id>/revoke` + `rm ~/vigicortex-bootstrap.sh`
     via le canal ssh ControlMaster — proposé en dernier, confirmation
     explicite, jamais automatique).

## Contrats

- **Secrets** : le secret admin est lu du fichier 600, jamais échoé, jamais
  en arg de processus ni dans la sortie ; le seed gateway n'est jamais passé
  par le script (saisie opérateur sur la pty cible) ; aucun secret dans
  l'argv du canal ssh (le stub de test enregistre les argv : assert).
- **Ordre des mutations** : aucune écriture hub (approve/reject) avant la
  phase [4] ; aucune commande distante avant la phase [2] ; les phases [1]
  et [3] sont strictement lecture seule.
- **Idempotence des lectures** : relancer le script sur un hostname
  approuvé aboutit au stop [1] (S10), sans effet de bord.
- **Exit codes** : 0 = enrôlé+approuvé+vérifié (confirmation « Approved »
  reçue de la session) OU rejet/garde explicite choisi par l'opérateur ;
  1 = stop dur (DNS, ssh, 409, space impossible, bootstrap mort avant
  enrôlement, session terminée sans « Approved » = row orpheline approuvée)
  avec cause affichée.
- **Nettoyage** : trap au exit — canal ssh fermé (`-O exit`), socket purge,
  tmp supprimé. Un run mort ne laisse pas de canal ouvert (piège cutover).
- **Jamais** : approbation auto, révocation auto, `docker` ou `systemctl`
  côté hub (le reconcile gateway est porté par son trigger approve — le
  script ne relance rien), écriture dans `client/` ou `hub/`.

## Correction du message bootstrap

Dans `client/vigicortex-bootstrap.sh` (et le template
`client/regen_bootstrap.py` qui en est la source embarquée — vérifier le
fichier réellement source de la ligne « hub injoignable sur …
(placeholder = non câblé …) »), le message doit nommer la variable :
« …placeholder RFC 5737 = l'IP du hub n'est pas câblée dans ce fichier —
relancer avec `VIGICORTEX_HUB_IP=<IP du hub>` (ou via `deploy/vc-add-target`
qui câble l'IP lui-même). » Un seul message, pas de refactor.

## Scénarios d'acceptation (flux test)

Le flux stubbe : `ssh`/`scp` (shim PATH qui rejoue une cible : sortie `df`,
`hostname`, loggue argv+env), l'API enrollment (faux serveur local ou shim
`curl` : `/inventory`, `/pending`, `/approve`, `/reject`, `/revoke`,
`/status`, `/poll`), et
l'API Loki (shim). L'interactif est piloté par un pty (Python `pty` ou
`script -qec`) avec saisies scriptées.

| # | Scénario | Assert |
|---|---|---|
| S1 | happy path : nom résolu, non enrôlé, ssh OK, espace OK | approbation demandée puis donnée ; sortie contient l'IP du hub câblée dans l'argv du bootstrap stub ; vérif label + round-trip ; bilan final ; exit 0 |
| S2 | nom non résolu | stop dur AVANT toute commande distante ; exit 1 ; message DNS |
| S3 | hostname déjà approuvé | stop au [1] ; message 409 + mention `vc-install-shipper` ; exit 1 ; zéro mutation (le stub API ne voit que GET) |
| S4 | row pending pour le hostname | proposition « approuver la demande existante » ; oui → POST /approve appelé avec LE BON id ; avertissement « token orphelin » (sans session bootstrap vivante, la vérif [6] tranche) ; exit 0 |
| S5 | ssh injoignable (stub refuse) | stop au [2], avant scp ; exit 1 |
| S6 | /tmp et /var/tmp sous seuil, /var OK | tableau df affiché ; ligne « le bootstrap demandera un emplacement : … /var » ; flux continue |
| S7 | opérateur refuse l'approbation puis choisit « garder » | ni /approve ni /reject appelés ; état explicite ; exit 0 |
| S8 | IP donnée (pas nom) | `hostname` lu via le stub ssh ; la vérif DNS porte sur le nom lu ; nom non résolu → stop dur |
| S9 | hygiène secrets | la capture pty brute ne contient NI le secret admin NI le seed ; l'argv logué du stub ssh ne contient aucun secret ; `VIGICORTEX_HUB_IP` EST présent dans l'env du bootstrap stub |
| S10 | re-run sur hostname approuvé | chemin S3 ; exit 1 ; aucune mutation |
| S11 | bootstrap stub mort avant enrôlement (session sans « Approved ») | le script va au [5], trouve la row pending et l'approuve si l'opérateur dit oui — mais la confirmation « Approved » n'arrivera jamais de la session morte → STOP DUR (exit 1) « row orpheline approuvée — trancher par GET /status » ; jamais un succès annoncé |
| S12 | opérateur refuse l'approbation puis rejette, et l'appel reject échoue (réseau ou code ≠ 2xx/409) | exit NON-zéro, die explicite avec tranchement /status conseillé ; jamais « rejetée » annoncé |
| S13 | opérateur refuse l'approbation puis rejette, et la row n'est plus pending (reject → 409) | tranchement GET /status affiché, état explicite, exit 0 |
| S14 | hostname avec row pending existante, opérateur refuse d'approuver la demande existante | garde [1] déclenchée, exit 1, die « cycle reject/refaire », zéro mutation (seuls des GET) |
| S15 | throwaway après vérification [6] (row approuvée temporaire) | POST /revoke sur la row approved + `rm ~/vigicortex-bootstrap.sh` via le canal ssh ; état explicite, exit 0 |
| S16 | opérateur accepte le défaut de l'IP hub (Entrée) | défaut = source de la route, jamais le 1er IP de `hostname -I` (hub multi-interfaces) ; `VIGICORTEX_HUB_IP=<src routé>` dans la commande pty |
| S17 | opérateur refuse l'approbation puis rejette (rejet propre 2xx) | POST /reject posé ; la session bootstrap est informée du rejet (sortie « rejected » visible) ; état explicite ; exit 0 |
| S18 | opérateur refuse l'approbation puis choisit « garder » | demande conservée pending ; la session pty est fermée au exit (avertissement : relancer le bootstrap pour approuver plus tard, sinon token orphelin) ; aucune mutation ; exit 0 |

Règles du flux : `set -euo pipefail` ; aucun réseau réel (garde SKIP
propre si lancé hors hub — pattern des flux hub-only) ; les stubs reçoivent
leur état par env/fichiers dans un tmp du test ; compter les lignes SKIP
dans la sortie en batch (un « N/N PASS » hors hub n'est AUCUNE preuve).

## Livraison

- Barre locale (après le run) : `deploy/test_vc_add_target_flow.sh` vert +
  `deploy/test_client_deploy.sh` toujours vert (le flux existant n'est pas
  cassé) + `bash client/test_bootstrap_embed.sh` 15/15 (le message
  bootstrap a changé → si la ligne est EMBARQUÉE, la régénération suit la
  convention du commit séparé, par Hermes, depuis le commit pushé).
- CI : inchangé (les flux deploy/ restent en barre locale — cohérent avec
  l'existant).
- Commit : 1 commit `deploy(vc-add-target): orchestrateur d'enrôlement
  interactif (spec 2026-11-26)` regroupant script + flux + runbook ; le
  message bootstrap peut partir dans le même commit (c'est un correctif de
  message, pas de logique) mais la RÉGÉNÉRATION du bootstrap reste le
  `chore(client)` séparé d'après.
- Deploy prod (action user) : `cd /opt/vigicortex && git pull &&
  deploy/hub-deploy.sh` (le script n'existe que dans l'arbre déployé ;
  `enable --now` non concerné — pas d'unité, c'est un outil manuel).

## Leçons d'incident (à porter dans les commentaires du script, pas dans le
rapport)

1. Placeholder RFC 5737 par défaut = un bootstrap non câblé doit être
   DÉTECTÉ et NANNÉ, pas seulement mourir (« hub injoignable sur
   192.0.2.10 » orientait vers un mauvais suspect) ;
2. `ssh user@host 'bash -s' < fichier` sans pty : prompts sautés +
   `/dev/tty` mort = dégradation silencieuse — un flux interactif exiger
   `ssh -t` et la copie préalable (scp), jamais un script pipé sur stdin
   quand des prompts sont attendus ;
3. une variable d'environnement posée côté client ssh n'est pas transmise —
   le câble passe DANS la commande distante ;
4. approbation = action sensible : toujours saisie explicite, jamais de
   timer ni de default auto ;
5. un run mort doit laisser au plus une row pending (révocable) — jamais une
   row approuvée sans consentement, jamais un canal ssh ouvert ;
6. l'approbation doit PARVENIR à la session bootstrap pendant sa vie (elle
   poller `/poll`, fenêtre ~1 h) : le [5] est donc CONCURRENT avec la
   session [4] (en arrière-plan) ; un [5] séquentiel exécuté APRÈS la fin
   de [4] est un deadlock structurel — sans approbation concurrente, la
   session expire, et l'approbation posée ensuite orpheline le token
   (row approved sans token sur la cible, leçon prod 26/11 : row 12:50
   approuvée à 17:43, token jamais persisté).
