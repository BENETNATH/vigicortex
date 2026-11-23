# Rapport QA e2e — garde espace disque alloy (spec 2026-11-17-alloy-space-check)

Date : 2026-11-17 — Machine : hub vigicortex (serv-pi-bot-i-01) — Repo : /home/hermes/vigicortex (branch main @ d42c76d, travail non commité, staged)
Persona : QA e2e variante CLI (test en condition réelle, lecture seule du repo, exécution des scripts de test)

## VERDICT GLOBAL

**PASS** — aucun FAIL. 6/7 comportements vérifiés en condition réelle ; [6] (extraction +
installation complètes du binaire ~578 Mo) est **BLOQUÉ pour cause de marge disque,
comme prévu au plan** (BLOQUÉ attendu et documenté, pas un échec). Le commit n'est pas
bloqué par les tests ; une étape de convention reste à faire avant commit (régénération
du bootstrap, voir Couverture).

## Verdicts par comportement

### [1] Mesure réelle de l'espace — **PASS**

Commande : `df -k --output=avail /tmp /var/tmp /data`

```
   Dispo
  370179
  958604
25875484
```

- /tmp : 370179 KB ≈ **362 Mo** (plan attendait ~362 Mo ✓) — LV `debian--vg-tmp` (463 Mo au total)
- /var/tmp : 958604 KB ≈ **936 Mo** (plan attendait ~963 Mo — écart normal d'usage) — LV `debian--vg-var` (1,9 Go)
- /data : 25875484 KB ≈ **24,7 Go** (plan attendait ~24 Go ✓) — LV `debian--vg-data`
- / (root) : 3,9 Go libres (6,5 Go) — LV `debian--vg-root`

### [2] Sélection §1 en condition réelle, non-interactif — **PASS**

Méthode : pattern de `client/test_alloy_space_flow.sh` (enroll sans `main "$@"`,
`set -euo` → `set -uo`), **sans shim** (df réel), `VIGICORTEX_NONINTERACTIVE=1`,
seuil non forcé (défaut 1200000 KB). Appel direct de `alloy_pick_tmpdir`.

```
== alloy_pick_tmpdir (réel, non-inter, seuil défaut) ==
[vigicortex:warn] espace insuffisant pour l'extraction alloy [/tmp=362 Mo /var/tmp=936 Mo ; seuil 1,14 Go] — logs désactivés (vuls/état restent actifs)
RC=1
RESIDU=[]
```

- Aucun candidat éligible (362 Mo et 936 Mo < seuil 1,14 Go) ✓
- Message dégradé avec les chiffres réels par candidat + seuil (§4) ✓
- Code retour 1 ✓
- Zéro résidu `vc-alloy.*` dans /tmp et /var/tmp (marqueur + `find -newer`) ✓

### [3] Taille exacte §2 avec la vraie donnée — **PASS**

Résolution d'URL avec le même pattern que le script (`api.github.com/repos/grafana/alloy/releases/latest`) :
`https://github.com/grafana/alloy/releases/download/v1.22.0/alloy-linux-amd64.zip`
(redirect GitHub standard vers le CDN d'assets — déclaration réseau du plan).
Téléchargé dans le scratch /data (jamais /tmp ni /var/tmp) : **180 541 925 octets** (172 Mo compressé).

```
alloy_zip_size_kb = 592072 KB
attendu : 527000-713000 KB (620000 ±15 %)
dans la fenêtre
= 578.2 Mo (592072 KB)
```

- Taille décompressée réelle : **592 072 KB ≈ 578 Mo** — dans la fenêtre 620000 KB ±15 % ✓
  (l'estimation « ~606 Mo » de la spec était prudente ; valeur réelle v1.22.0 amd64 = 578 Mo)
- Zip supprimé après mesure (vérifié : 0 zip restant dans le scratch) ✓

### [4] Test flow avec shims — **PASS**

`bash client/test_alloy_space_flow.sh` depuis /home/hermes/vigicortex :

```
S1 : /tmp ~100 Mo, /var/tmp ~2 Go -> choix /var/tmp      (3 ok)
S2 : /tmp et /var/tmp ~100 Mo, non-interactif -> dégradé chiffré (5 ok)
S3 : /tmp ~4 Go -> choix /tmp (comportement actuel conservé) (4 ok)
S4 : zip ~200 Ko + tmp ~50 Ko -> dégradé post-téléchargement (chiffres exacts) (5 ok)
S5 : extraction ok + fs de destination insuffisant -> dégradé destination (6 ok)
S6a : interactif, /tmp insuffisant, /var/tmp ok, réponse Entrée -> /var/tmp (3 ok)
S6b : interactif, aucun candidat, 3 chemins factices -> dégradé après 3 essais (5 ok)
===============================
test_alloy_space_flow: 34 passed, 0 failed
test_alloy_space_flow: TOUS PASSÉS (6 scénarios)
```

**34/34 assertions, 6/6 scénarios** ✓

### [5] Suite complète — **PASS**

```
pytest hub/ -q           : 167 passed, 1 warning in 12.69s   (barre : 167 verts ✓)
test_bootstrap_embed.sh  : 9 passed, 0 failed                (9/9 ✓)
test_client_sync_flow.sh : RESULT: 17 passed, 0 failed       (17/17 ✓)
test_enroll_flow.sh      : RESULT: 7 passed, 0 failed        (7/7 ✓)
test_collect_flow.sh     : RESULT: collect → hub → digest (state + packages + DISK) PASS ✓
test_bootstrap_interactive.sh : TOUS PASSÉS (5 scénarios)    (5/5 ✓)
```

### [6] Extraction + installation complètes en condition réelle — **BLOQUÉ (attendu)**

Pas d'extraction réelle du binaire (~578 Mo) sur cette machine, par contrainte de marge
disque — BLOQUÉ documenté, pas un échec. Preuve (plan [1]) :

```
/dev/mapper/debian--vg-tmp    463M    72M   362M  17% /tmp
/dev/mapper/debian--vg-var    1,9G   846M   937M  48% /var
/dev/mapper/debian--vg-root   6,5G   2,3G   3,9G  38% /
```

Charge réelle de l'installation : zip 172 Mo + extraction 578 Mo ≈ 750 Mo dans le tmp
choisi. Le LV /tmp (362 Mo dispo) est largement insuffisant ; le LV /var (937 Mo)
laisserait peu de marge avec les autres usagers du système. Le test réel complet sera
le **re-run du bootstrap sur la cible serv-pi-diggy-p-01 après deploy** (son /var a
44 Go de libre).

### [7] Prompt interactif §1/§4 — **PASS** (au-delà du minimum prévu au plan)

Le plan prévoyait BLOQUÉ « si le sous-agent n'a pas de tty » ; la condition ne s'est pas
produite : un vrai tty est obtenu via `script -qec` (pty). Tests en **condition réelle,
sans shim, seuil défaut, prompt lisible sur le VRAI /dev/tty** :

```
########## Run A : réponse = Entrée (désactiver les logs) ##########
[vigicortex:warn] espace insuffisant pour l'extraction alloy [/tmp=361 Mo /var/tmp=936 Mo ; seuil 1,14 Go] — un autre emplacement reste possible
Entrée pour désactiver les logs, ou chemin absolu d'un autre répertoire : [vigicortex:warn] logs désactivés (pas d'emplacement d'extraction suffisant : /tmp=361 Mo /var/tmp=936 Mo)
INNER_RC=1

########## Run B : 3 chemins factices (rejet + 3 essais épuisés) ##########
[vigicortex:warn] chemin non éligible : /nonexistent-qa7-a (essai 1/3) [/tmp=361 Mo /var/tmp=936 Mo]
[vigicortex:warn] chemin non éligible : /nonexistent-qa7-b (essai 2/3) [/tmp=361 Mo /var/tmp=936 Mo]
[vigicortex:warn] chemin non éligible : /nonexistent-qa7-c (essai 3/3) [/tmp=361 Mo /var/tmp=936 Mo]
[vigicortex:warn] 3 essais épuisés — logs désactivés [/tmp=361 Mo /var/tmp=936 Mo]
INNER_RC=1

########## Run C : 1 fake + 1 chemin valide (scratch, 24 Go) -> accepté ##########
[vigicortex:warn] chemin non éligible : /nonexistent-qa7-d (essai 1/3) [...]
CHOISI=[/data/hermes-home/cache/scratch/vc-qa-alloy/vc-alloy.pekQQ0]
INNER_RC=0
```

- Invite « Entrée pour désactiver les logs, ou chemin absolu d'un autre répertoire : »
  affichée sur le tty (§4) ✓
- Entrée → dégradé chiffré, rc=1 ✓ ; 3 chemins factices rejetés → « 3 essais épuisés »,
  rc=1 ✓ ; chemin valide → accepté, tmp émis, rc=0 ✓
- Aucun résidu `vc-alloy.*` créé dans /tmp ni /var/tmp ✓
- Périmètre respecté : `alloy_pick_tmpdir` appelé directement (jamais `install_alloy`)
  → aucun téléchargement ni extraction dans ces runs (aucune chevauchement avec [6]).

## Blocants

Aucun blocant au commit du point de vue tests. Deux éléments à noter (non bloquants) :

1. **Convention bootstrap (à faire au commit, hors périmètre testé)** : le bootstrap
   embarqué est cohérent AVEC le travail en cours (checksum embarqué
   `179cebbf…` == sha256 du `client/vigicortex-enroll.sh` live, vérifié octet par octet
   par hash), mais la ligne « Revision client embarquée : d42c76d » correspond au dernier
   commit poussé. Conformément à la convention du repo (bootstrap content-addressé sur
   l'arbre client, régénéré depuis le commit PUSHÉ, commit séparé
   `chore(client): bootstrap régénéré`), le bootstrap doit être régénéré **après** le
   commit du travail, puis re-testé (`test_bootstrap_embed.sh` 9/9).
2. **Coquille dans un commentaire** (les 2 fichiers, identique) : « on chiffrer
   TOUJOURS l'échec » → « on chiffre ». Cosmétique, pas de comportement.

## Couverture

**Testé (en condition réelle)**
- [1] Mesures df réelles /tmp, /var/tmp, /data.
- [2] §1 sélection sans éligibilité, non-interactif, seuil défaut, chiffres réels, rc=1, zéro résidu.
- [3] §2 taille exacte sur le vrai zip v1.22.0 amd64 téléchargé d'api.github.com/github.com (592 072 KB, fenêtre ±15 % vérifiée) ; téléchargement dans le scratch /data uniquement ; zip supprimé après mesure.
- [4] Les 6 scénarios S1–S6b du test flow (shims df/curl/alloy, zip synthétique, destination dans un tmp du test) — 34 assertions.
- [5] Suite complète : pytest hub 167, bootstrap embed 9, client sync 17, enroll 7, collect, bootstrap interactive 5.
- [7] §1/§4 interactif sur un VRAI /dev/tty : Entrée → dégradé ; 3 fakes → « 3 essais épuisés » ; fake + valide → acceptation (sans téléchargement).

**Non testé (et pourquoi)**
- [6] Extraction + installation complètes en condition réelle : BLOQUÉ par contrainte de
  marge disque (LV /tmp 362 Mo, LV /var 937 Mo pour ~750 Mo de charge). Couvert en lieu
  et place par : les shims S4/S5 (logique exacte §2/§3 avec chiffres), [3] (taille réelle
  du zip), et le re-run du bootstrap sur serv-pi-diggy-p-01 après deploy (44 Go sur /var).
- Intégrité embarquée du bootstrap : vérifiée par hash (checksum embarqué == live) et par
  `test_bootstrap_embed.sh` 9/9 ; pas de run du bootstrap complet en condition réelle
  (le bootstrap one-shot déploierait le client dans /etc/vigicortex — hors périmètre,
  réservé au re-run cible).
- `$TMPDIR` comme candidat : explicitement hors périmètre de la spec (liste déterministe
  /tmp puis /var/tmp — noté dans la spec « Hors périmètre »).
- Téléchargement partiel/reprise, upgrade d'un alloy existant : hors périmètre de la spec.

## Hygiène (preuves)

- Aucune modification du repo : `git status --porcelain` = les 5 fichiers staged du
  travail (inchangés avant/après) ; `git diff` (worktree vs index) vide.
- Rien écrit dans /opt/vigicortex.
- Réseau utilisé : api.github.com (résolution d'URL) + github.com/objects (zip v1.22.0,
  déclarée au plan [3]).
- Scratch : /data/hermes-home/cache/scratch/vc-qa-alloy/ (harnais q2, q7, zip transient,
  tmp interactif vc-alloy.pekQQ0) — nettoyé en entier après le rapport :
  `ls /data/hermes-home/cache/scratch/ | grep vc-qa-alloy` → ABSENT (preuve exécutée).
  Résidus /tmp et /var/tmp : `find /tmp /var/tmp -maxdepth 1 -name 'vc-alloy.*' | wc -l`
  → 0 ; aucun autre artefact du QA laissé (les fichiers `alloy-*`, `agent*.conf` etc.
  visibles dans /tmp pré-existaient au test).
