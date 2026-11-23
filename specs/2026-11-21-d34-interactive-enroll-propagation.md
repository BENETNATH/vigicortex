# D34 — Bootstrap : propagation de l'interactivité à l'étape d'enrôlement

Date : 2026-11-21
Statut : à implémenter
Périmètre : `client/regen_bootstrap.py` (template), `client/vigicortex-bootstrap.sh` (régénéré), test dédié
Déclencheur : enrôlement du hub comme sa propre cible — /tmp 463 Mo, /var ~900 Mo,
binaire Alloy 578 Mo décompressé → le seuil `WT_ALLOY_MIN_FREE_KB` (1,2 Go) est
structurellement infranchissable sur /tmp et /var/tmp. Le bootstrap s'est dégradé
silencieusement (« logs désactivés ») alors que l'opérateur était assis au
terminal, et a exigé une installation manuelle contournant le script — refusée.

## 1. Défaut constaté (root cause)

Le template du bootstrap (phase 2 « enrollment ») exporte **inconditionnellement**
`VIGICORTEX_NONINTERACTIVE=1` avant d'appeler `vigicortex-enroll.sh`. Toutes les
branches interactives d'enroll.sh sont donc mortes dans le flux standard :

- les menus de sélection `choose` (services / containers / log sources —
  « report all [a] » par défaut) ;
- le prompt de difficulté d'`alloy_pick_tmpdir` (TTY, max 3 essais,
  Entrée = désactiver les logs, chemin absolu = autre emplacement) ;
- le opt-in Alloy `[o/N]` (hors périmètre ici : le bootstrap exporte
  `VIGICORTEX_INSTALL_ALLOY=1`).

Le prompt de difficulté est pourtant documenté dans le docstring
(`interactif (VIGICORTEX_NONINTERACTIVE != 1 + TTY lisible) : invite
l'opérateur SUR LE TTY`) et prouvé fonctionnel par
`test_alloy_space_flow.sh` S6a/S6b (TTY factice) — mais uniquement lorsqu'on
appelle `install_alloy` directement avec `VIGICORTEX_NONINTERACTIVE=0`.
Dans le flux bootstrap réel, la variable est forcée à 1 : le prompt ne peut
jamais s'afficher, et la difficulté se solde par une dégradation silencieuse
(un seul `warn`).

Le re-exec sudo (non-root) ne porte pas non plus `VIGICORTEX_NONINTERACTIVE`
dans l'env transmis : un mode explicite de l'opérateur serait perdu après
l'élévation de privilège.

## 2. Correction

Template (`regen_bootstrap.py`) :

1. Nouveau fonction `export_enroll_interactivity()` appelée en phase 2 :
   - `VIGICORTEX_NONINTERACTIVE` explicite (non vide) → l'emporte, tel quel ;
   - sinon `VIGICORTEX_TTY` (défaut `/dev/tty`) lisible → `0`
     (opérateur présent : les difficultés sont interrogées) ;
   - sinon → `1` (automatisation / ssh sans pty / stdin pipé : comportement
     actuel conservé, dégradation chiffrée).
2. Le re-exec sudo porte `VIGICORTEX_NONINTERACTIVE` (vide si absent, pour
   que la propagation se fasse côté root avec l'état du TTY de l'opérateur).

`enroll.sh` n'est PAS modifié : ses branches étaient correctes, seule la
frontière du bootstrap était fausse.

## 3. Contrats

- C1 — Mode explicite de l'opérateur (env non vide) : inchangé, propagé à
  travers le re-exec sudo. `VIGICORTEX_NONINTERACTIVE=1` = zéro prompt,
  même TTY lisible (automatisation, contrat D24).
- C2 — Pas de TTY lisible, pas de mode explicite : non-interactif
  (`1`) — comportement actuel conservé (ssh sans pty, pipelines).
- C3 — TTY lisible, pas de mode explicite : interactif (`0`). L'opérateur
  reçoit les menus de sélection (Entrée = tout) et, en cas de difficulté
  bloquante (ex. espace d'extraction Alloy), le prompt dédié (3 essais,
  Entrée = dégrader, chemin = autre emplacement).
- C4 — Le prompt de difficulté n'apparaît que SI une difficulté existe
  (aucun candidat éligible) : un TTY présent n'ajoute pas de prompt par
  lui-même à l'installation Alloy quand /tmp ou /var/tmp passe le seuil.
- C5 — La sélection interactive (menus) s'applique aussi aux futurs
  enrôlements de cibles en TTY : c'est le comportement originalement conçu
  (les menus existent et sont testés) ; Entrée = tout, par défaut.

## 4. Tests

Nouveau `client/test_bootstrap_interactive_propagation.sh` (harnais shims
identique à test_alloy_space_flow.sh : df/curl/alloy stubés, zip synthétique,
`WT_ALLOY_BIN_DEST` hors prod, TTY = fichier, sans root ni réseau) :

- P1 — explicite `1` + TTY lisible → reste `1` (C1).
- P2 — explicite `0` + TTY non lisible → reste `0` (C1).
- P3 — absent + TTY lisible (fichier) → `0` (C3, **le défaut corrigé**).
- P4 — absent + TTY non lisible → `1` (C2).
- P5 — bout-en-bout : absent + TTY factice + /tmp et /var/tmp insuffisants
  → après propagation, `install_alloy` (fonctions d'enroll.sh) affiche le
  prompt « Entrée pour désactiver les logs », accepte un chemin valide,
  installe le binaire (preuve que la difficulté est réellement interrogée
  dans le flux réel).
- P6 — absent + TTY non lisible + candidats insuffisants → dégradation
  chiffrée sans prompt (C2/C4, régression du mode automatisation).

Aucun test existant n'est modifié ; `test_alloy_space_flow.sh` (S1–S6) reste
vert tel quel.

## 5. Hors périmètre

- Sémantique d'`alloy_pick_tmpdir` (seuils, candidats, 3 essais) : inchangée.
- Défauts des menus `choose` (Entrée = tout) : inchangés.
- Flux d'approbation / tokens / audit (D23/D24) : inchangés.

## 6. Déploiement

`python3 client/regen_bootstrap.py` → `test_bootstrap_embed.sh` (intégrité) →
suite client + pytest hub → déploy hub (pull + hub-deploy.sh, opérateur) →
ré-enrôlement du hub : le bootstrap doit afficher le prompt d'espace et
accepter `/data` (réponse opérateur), sans installation manuelle.
