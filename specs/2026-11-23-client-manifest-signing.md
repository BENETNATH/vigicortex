# Spec — VigiCortex : signature du manifeste client (suite d'HAUT-3)

Date : 2026-11-23 · Statut : **implémentée (S1–S4)** — run du 23/11,
vérifiée (421 passed / 2 skipped + 12/12 harnais), bootstrap régénéré
idempotent (sha `d61cb7ff…`). Tranché au run : signature hub via
`openssl pkeyutl -sign -rawin` (zéro dépendance — le venv hub ne porte
pas `cryptography`, contrairement à ce qu'écrivait « Risques &
garde-fous ») ; vérification cible `python3+cryptography` avec repli
`openssl pkeyutl -verify` (exercé au test). Clé injectable en test via
env `VIGICORTEX_CLIENT_MANIFEST_KEY` (unité systemd correspondante).

## Contexte

L'audit 2026-11-23 (cf. `specs/2026-11-23-audit-security-fixes.md`) a fermé
le MITM local sur le canal enrollment par du TLS épinglé (CA embarquée dans
le bootstrap, vérifiée par sha256, jamais de `-k`). Reste un dernier trou,
documenté dans l'audit comme périmètre volontaire : la chaîne de confiance
du **sync client** (mise à jour auto du client, `GET /client/manifest` +
`/client/file`, bearer token) repose sur le TLS épinglé **+ le sha256 par
fichier du manifeste** — mais le manifeste lui-même n'est signé par RIEN :
un hub compromis (ou une réponse falsifiée à un instant T malgré le TLS)
peut servir un manifeste cohérent (bons sha256 pour de MAUVAIS fichiers)
et faire converger le client root vers un arbre malveillant. Le sha256
vérifie l'intégrité transport → manifeste ; la signature vérifierait
l'intégrité **manifeste → émetteur**.

## Périmètre (pour le prochain run)

- **Clé de signature dédiée** (éclatée d'avec le CA TLS) :
  - `hub/tls/client-manifest.key` (Ed25519, 600, générée par
    `deploy/hub-deploy.sh`, idempotent, HORS git) ;
  - la clé publique `client-manifest.pub` embarqué dans le bootstrap
    (bloc vérifié par sha256 comme `vigicortex-ca.crt`).
- **Signature du manifeste** : le hub signe le JSON du manifeste
  (Ed25519 sur le body exact) ; le manifeste embarque le champ
  `"signature"` (base64) en plus de `rev`/`files`.
- **Vérification côté cible** (`vigicortex-sync.sh`) :
  - signature vérifiée contre la clé publique épinglée AVANT tout
    téléchargement ;
  - **fail-closed** : signature absente/erronée = sync ignorée (warn +
    exit 0, contrat existant de non-fatalité — le push collect n'est pas
    bloqué), l'état de sync n'avance pas.
- **Bootstrap** : `regen_bootstrap.py` embarque `client-manifest.pub`
  (nouvelle entrée EMBEDDED + sha256) ; la clé publique est posé
  `$CONF_DIR/client-manifest.pub` (600) avec le CA.
- **Deploy** : `hub-deploy.sh` génère la clé (idempotent), copie le
  publique dans `client/`, régénère le bootstrap (même mécanique
  pull-safe que le CA du hub : checkout avant pull, recâblage après).
- **Rotation** : régénération de la clé + re-bootstrap des cibles
  (même contrat que le CA TLS — le sync ne converge PAS la clé,
  périmètre volontaire).
- **Tests (TDD)** :
  - hub : le manifeste signé passe `alloy`/`pytest` (signature valide,
    champ présent, stable à contenu identique, différente si le manifeste
    change) ;
  - flow : `test_client_sync_flow.sh` — signature valide → sync OK ;
    manifeste falsifié (chausse un fichier, sha256 cohérent) → sync
    refusée, état intact ; clé absente côté cible → fail-closed.

## Contrats

- **S1** — `GET /client/manifest` renvoie le JSON avec `"signature"`
  (Ed25519 sur le body, base64) ; sans clé générée côté hub, le manifeste
  est servi SANS signature (les cibles récentes refusent — see S2) et le
  deploy loggue un avertissement.
- **S2** — `vigicortex-sync.sh` : signature vérifiée avant téléchargement ;
  échec de vérification → avertissement + exit 0 + état de sync inchangé.
- **S3** — bootstrap : publique embarqué (sha256), posé 600 ; le
  placeholder (clé du repo, jamais câblée) refuse toute signature.
- **S4** — suite complète verte (pytest hub/ + 9 harnais client), bootstrap
  régénéré, `test_bootstrap_embed.sh` vert.

## Risques & garde-fous

- La clé manifeste est un SECRET hub (600, hors git) — jamais dans
  `vigicortex-hub-secrets.env` (cible ne le voit jamais) ni dans l'arbre
  client (le client ne porte que la clé publique).
- Pas de dépendance tierce : `cryptography` (déjà dans le venv hub) ou
  `pynacl` ; côté cible, une vérification Ed25519 sans dépendance =
  `python3` + `cryptography` (présent sur les cibles Debian récentes) —
  sinon repli `openssl pkeyutl` (à trancher au run).
- Hors périmètre : signature des FICHIERS individuels (le sha256 du
  manifeste signé suffit — le manifeste est l'autorité) ; TLS de la
  gateway Loki 8792 (D24 optionnel, déjà documenté dans nginx.conf).
