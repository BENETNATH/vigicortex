# Spec : garde espace disque pour l'installation alloy (fallback de tmp)

Date : 2026-11-17 — Statut : validée

## Contexte

Le bootstrap installe Grafana Alloy en téléchargeant le zip (~300 Mo) puis en
extrait le binaire (~606 Mo pour v1.22 amd64) dans un tmp `mktemp -d` — c'est-à-dire
`/tmp`. Sur une cible avec un LV `/tmp` de 414 Mo (cas réel : `serv-pi-diggy-p-01`),
l'extraction échoue en `OSError: [Errno 28] No space left on device` et les logs sont
désactivés silencieusement (un warn). Il faut : vérifier l'espace AVANT, proposer un
autre emplacement sur la VM si besoin, et toujours chiffrer l'échec.

## Périmètre

- `client/watchtower-bootstrap.sh` uniquement (fonction `install_alloy` + helpers).
- Un nouveau test flow `client/test_alloy_space_flow.sh` + son enregistrement dans le CI.
- Ce qu'elle ne couvre PAS : le reste du bootstrap (le déploy client embarqué est
  bien plus petit), la taille du LV `/tmp` côté cible (choix ops), le téléchargement
  partiel/reprise, l'upgrade d'un alloy déjà installé (le bootstrap est one-shot,
  guard anti-re-run existant).

## §1 — Sélection du répertoire temporaire d'extraction

- L'emplacement d'extraction est choisi par essais successifs sur une liste EXPLICITE
  de candidats, dans l'ordre : `/tmp`, puis `/var/tmp`.
  (`$TMPDIR` n'est PAS un candidat — liste déterministe, testable ; noté hors périmètre.)
- Un candidat est éligible si les deux conditions tiennent :
  1. `mktemp -d "$cand/wt-alloy.XXXXXX"` réussit (existant + writable) ;
  2. l'espace libre du filesystem portant `$cand` (fonction `space_free_kb`) est
     ≥ le seuil préliminaire `WT_ALLOY_MIN_FREE_KB` (variable d'env, valeur par défaut
     `1200000` KB ≈ 1,2 Go — couvre v1.22 avec ~30 % de marge).
- Si aucun candidat n'est éligible :
  - mode interactif : proposer à l'opérateur — message chiffré (disponible par
    candidat) + invite « Entrée pour désactiver les logs, ou chemin absolu d'un autre
    répertoire : » ; un chemin saisi doit être un répertoire existant où `mktemp -d`
    réussit ET qui passe le seuil, sinon retour à l'invite (max 3 essais, puis
    dégradé) ;
  - mode non-interactif (`WATCHTOWER_NONINTERACTIVE=1`) : dégradé immédiat, sans invite.
- Dégradé = `warn` chiffré, nettoyage de tout tmp créé, `return 1` (logs désactivés,
  vuls/état restent actifs — comportement existant).

## §2 — Vérification exacte après téléchargement du zip

- Une fois le zip téléchargé dans le tmp choisi, calculer la taille EXACTE décompressée
  : somme des `file_size` des membres (fonction `alloy_zip_size_kb`, via `python3 -c`
  avec `zipfile`).
- Si `space_free_kb(tmp)` < taille décompressée + 10 % de marge : dégradé chiffré
  (besoin, disponible), suppression du tmp, `return 1`.
- Ce check est le filet de sécurité contre les futures releases qui grossiraient au-delà
  du seuil préliminaire de §1.

## §3 — Vérification de la destination finale

- La destination du binaire est `WT_ALLOY_BIN_DEST` (variable d'env, valeur par défaut
  `/usr/local/bin/alloy`) — surchargeable pour les tests.
- Avant l'installation : si l'espace libre du filesystem portant le répertoire
  destination < taille du binaire extrait + 10 % de marge → dégradé chiffré,
  suppression du tmp, `return 1`.

## §4 — Messagerie et mode interactif

- Tout message de fallback/dégradé contient les chiffres (Go disponibles par candidat,
  Go requis) — jamais un échec silencieux.
- Le prompt interactif lit sur `/dev/tty` (même pattern que la saisie du mot de passe
  Loki) pour rester utilisable dans un pipe.
- Le choix effectif de l'emplacement est loggé (`log`) avant le téléchargement.

## §5 — Testabilité

- Mesure d'espace unique : `space_free_kb <dir>` (un seul appel à `df` — les tests
  stubent `df` par un shim PATH, pas les fonctions internes du script).
- Taille zip unique : `alloy_zip_size_kb <zip>` (les tests construisent un zip
  synthétique local — aucun réseau dans le test flow).
- `WT_ALLOY_MIN_FREE_KB` et `WT_ALLOY_BIN_DEST` surchargeables (tests + ops).
- Le shim `df` du test doit respecter la signature réelle utilisée
  (`df -k --output=avail <dir>`) pour rester honnête.

## Tests

- `client/test_alloy_space_flow.sh` (nouveau, sans root, sans réseau, SKIP proprement
  hors hub n'est PAS requis — il ne touche aucune ressource prod) :
  - S1 : shim df → `/tmp` ~100 Mo, `/var/tmp` ~2 Go ⇒ choix de `/var/tmp` (assert sur
    le message « utilisation de » + le choix loggé) ;
  - S2 : shim df → `/tmp` et `/var/tmp` ~100 Mo, non-interactif ⇒ dégradé, message
    contient « espace insuffisant » + chiffres, `install_alloy` renvoie 1, aucun
    résidu de tmp ;
  - S3 : shim df → `/tmp` ~4 Go ⇒ choix de `/tmp` (comportement actuel conservé) ;
  - S4 : zip synthétique (~200 Ko décompressé) + shim df déclarant le tmp choisi à
    50 Mo ⇒ dégradé post-téléchargement avec les chiffres exacts ;
  - S5 : extraction ok + shim df déclarant le filesystem de `WT_ALLOY_BIN_DEST`
    insuffisant ⇒ dégradé destination, binaire absent de la destination ;
  - S6 : mode interactif, `/tmp` insuffisant, `/var/tmp` ok, réponse = Entrée ⇒
    `/var/tmp` ; réponse = chemin factice non éligible ⇒ retour à l'invite puis
    dégradé après 3 essais.
- TDD : les 6 scénarios rouges avant implémentation, verts après.
- En fin de run : suite complète relancée — `pytest hub/ -q` (167 verts),
  `client/test_bootstrap_embed.sh` (9/9), `client/test_client_sync_flow.sh` (17/17),
  `client/test_enroll_flow.sh` (7/7), `client/test_collect_flow.sh`,
  `client/test_bootstrap_interactive.sh` (5 scénarios).

## Hors périmètre (noté, non tranché)

- Respecter `$TMPDIR` comme premier candidat (liste déterministe choisie pour la
  testabilité — réévaluer si un environnement impose TMPDIR).
- Étendre le LV `/tmp` des cibles ou le déplacer sur `/var` (choix ops par VM).
- Télécharger le zip directement dans un répertoire durable pour éviter le double
  emploi d'espace (zip + extrait) — optimisation, pas un correctif.
- Vérifier l'espace pour les autres étapes du bootstrap (déploy client embarqué :
  quelques Mo, risque négligeable).
