# Spec — VigiCortex : corrections audit sécurité (4 points)

Date : 2026-11-23 · Statut : approuvée (consigne user, audit 4 points)

## Contexte

Audit du tree vigicortex (branch `vigicortex`, renommage non commité) :
2 critiques (API admin d'enrollment exposée 0.0.0.0:8790 sans auth ;
path traversal via `EnrollRequest.hostname`), 1 haut (auto-mise-à-jour
root via HTTP clair, MITM labo = RCE root), 1 moyen (injection HCL2 dans
gen_alloy.py). Chaque point : constat confirmé/refuté sur code,
correction TDD (test rouge → fix → vert), suite complète en fin de run.

## Périmètre

### CRITIQUE-1 — routes admin d'enrollment
- Routes admin : `GET /pending`, `GET /inventory`,
  `POST /enroll/{id}/approve`, `/reject`, `/revoke`, `GET /enroll/{id}/status`.
- Protection : header `X-VigiCortex-Admin` (valeur = env
  `VIGICORTEX_ADMIN_SECRET`, fichier 600 `EnvironmentFile=-` côté hub)
  **ET** `request.client.host ∈ {127.0.0.1, ::1}` (défense en profondeur :
  l'approval est un acte d'opérateur fait SUR le hub ; un secret fuité ne
  doit pas permettre l'auto-approbation depuis le labo. Rien de légitime
  n'y touche : le preflight bootstrap passe sur `/health` ouvert, la cible
  tire sur les routes bearer + `/poll`).
- AUCUNE valeur par défaut : secret absent → routes admin 403, le service
  démarre quand même.
- `VIGICORTEX_ADMIN_LOOPBACK_ONLY=0` désactive la couche loopback
  (tests unitaires TestClient uniquement — jamais prod).
- Nouvelle route ouverte `GET /health` (preflight bootstrap + smoke hub).
- La cible doit récupérer son token sans header admin : nouvelle route
  cible `GET /enroll/{id}/poll` (répond `status`, + `token` si approved) ;
  la capacité = l'id (32 hex = 128 bits, non énumérables) + rate limit par
  IP. Le client poll `/poll` au lieu de `/status` (contradiction audit
  tranchée : `/status` admin-only casserait la livraison du token au
  client — le modèle push n'a pas d'autre canal).
- Routes cibles inchangées : `POST /enroll`, `POST /report`,
  `GET /client/manifest`, `/client/file` (bearer).
- Le bootstrap préflight `/health` (plus `/inventory`).
- L'unité `vigicortex-enrollment.service` porte
  `EnvironmentFile=-/opt/vigicortex/hub/admin-secret.env` ; le deploy
  génère le secret (600, idempotent).

### CRITIQUE-2 — hostname
- Regex `^[A-Za-z0-9][A-Za-z0-9.-]{0,63}$` (pas de `/`, pas de `:`,
  pas de `..` en tête, ≤ 64 caractères) :
  - `POST /enroll` : refus 400, message explicite ;
  - `POST /report` : re-vérification (filet) du hostname de la row
    (DB migrée/corrompue), même refus 400.
- Noms réservés refusés : `alerts`, `analysis`, préfixe `_`
  (dossiers internes du data-dir).
- Les hostnames légitimes (uname, `e2e-vm-01`, `lab-vm-01`,…) passent.

### HAUT-3 — canal enrollment chiffré (8790)
- Choix : **TLS natif uvicorn** sur 8790 (plutôt qu'un front nginx) :
  l'enrollment est un service systemd du hub (pas un conteneur) — zéro
  compose à toucher, zéro proxy (pas de `host-gateway`, pas de timeout
  intermédiaire) ; le plus simple à exploiter, même robustesse
  (TLS 1.2/1.3, même CA épinglée côté cible).
- Le deploy génère CA + certificat serveur (idempotent, sous
  `$WT_HOME/hub/tls/` : `vc-ca.key`/`vc-ca.crt`/`vc-hub.key` 600 /
  `vc-hub.crt`), SAN = IP + hostname du hub.
- Épinglage côté cible : le bootstrap EMBARQUE le certificat CA
  (bloc vérifié par sha256 comme les autres fichiers), le pose
  `/etc/vigicortex/ca.crt` (600) avant toute requête ; `enroll`,
  `collect`, `sync` passent en `https://` + `--cacert` si le CA est
  présent (fail-closed : https sans CA = échec explicite).
- Le deploy copie le CA dans `client/vigicortex-ca.crt` et régénère le
  bootstrap sur le hub (le bootstrap collé aux cibles est celui du hub,
  comme déjà aujourd'hui). Le repo embarque un PLACEHOLDER de CA : tant
  que le CA labo n'est pas câblé, tout TLS échoue clairement (fail-closed).
- Rotation de CA = re-déploiement + re-bootstrap des cibles (documenté) —
  le sync ne fait PAS converger le CA (périmètre volontaire).
- TDD : flow tests sur le VRAI canal TLS (uvicorn `--ssl-*`, curl
  `--cacert`), pas de mock.
- La gateway Loki (8792, basic auth) reste hors périmètre (TLS optionnel
  D24 déjà documenté dans nginx.conf) ; `LOKI_URL` reste `http://`.
- La signature de manifeste séparée (au-delà du TLS épinglé + sha256 par
  fichier existants) est specée dans `specs/2026-11-23-client-manifest-
  signing.md` — pas implémentée ce run.

### MOYEN-4 — gen_alloy.py
- `app` validé `^[A-Za-z_][A-Za-z0-9_]*$` (identifiant HCL2 : le bloc
  `loki.process "mon-app"` est référencé `loki.process.mon-app.receiver`
  — non identifiant = HCL non loadable) : échec explicite, rc=1
  (même contrat que l'allowlist docker existante).
- `path`, `host`, `loki_url`, `loki_user`, `loki_pass` échappés comme
  chaînes HCL2 (backslash d'abord, puis guillemet — dans une chaîne
  HCL2 le backslash est le caractère d'échappement). `host` est
  échappé dans les DEUX usages (labels des sources + external_labels).
- TDD : fixture hostiles réels (tiret dans app → rc=1 ; guillemet dans
  path ; backslash dans host → HCL valide) vérifiés par le VRAI binaire
  alloy (`fmt` + `validate`).
- Fichiers embarqués changés (gen_alloy.py) → bootstrap régénéré
  (`python3 client/regen_bootstrap.py`), `test_bootstrap_embed.sh` vert.

### Hors périmètre (signalé, pas fait)
- TLS de la gateway Loki 8792 (D24 optionnel, documenté dans nginx.conf).
- Signature séparée du manifeste client (spec dédiée, ci-dessus).
- Les `watchtower.db` résiduels (fichiers de données, gitignorés).
- `hub/alert/test_notify.py::test_purge_state_corrupt_ts_no_crash` :
  échec préexistant INDÉPENDANT de l'audit (timestamp durci 16/11,
  TTL 7 j — le test est périmé le 23/11). Correction minimale :
  timestamp relatif (`time.time() - 10`), intent du test inchangé.

## Contrats

- **V1** — sans `VIGICORTEX_ADMIN_SECRET`, `GET /pending|/inventory`,
  `approve/reject/revoke`, `/status` → 403 ; `GET /health` → 200 ;
  `POST /enroll` et `POST /report` fonctionnent (202/401).
- **V2** — secret présent : header absent/erroné → 403 ; header correct
  depuis 127.0.0.1 → 200 ; header correct depuis une IP non-loopback → 403
  (couche loopback par défaut).
- **V3** — `POST /enroll` avec hostname `../../opt/x`, `a/b`, `a:b`,
  `alerts`, `analysis`, `_cve` → 400 message explicite ; `POST /report`
  d'une row (contournement DB) portant un hostname malveillant → 400,
  aucun fichier écrit ; hostname légitime → 202.
- **V4** — bootstrap : préflight `https://<hub>:8790/health` avec
  `--cacert` ; `/etc/vigicortex/ca.crt` posé 600 ; `agent.conf` porte
  `HUB=https://…` ; `enroll/collect/sync` piquent le CA.
- **V5** — flow tests (enroll/sync/collect) tournent le vrai canal TLS
  (uvicorn `--ssl-certfile/--ssl-keyfile`, curl `--cacert`) : vert.
- **V6** — gen_alloy : `my-app:/var/log/x.log` → rc=1 + message (pas de
  HCL généré) ; path avec guillemet, host avec backslash → HCL généré,
  `alloy fmt` + `alloy validate` verts ; bootstrap régénéré,
  `test_bootstrap_embed.sh` 11/11.
- **V7** — suite complète : `pytest hub/` + les 9 harnais client verts
  (compte exact dans le rapport).

## Risques & garde-fous

- Le renommage watchtower→vigicortex du working tree est PRESERVÉ (aucun
  revert, aucun re-fait — sauf si un fix audit l'exige).
- Le placeholder de CA rend le bootstrap fail-closed sur un hub non
  déployé : message d'erreur explicite (« hub injoignable / CA »), pas
  d'installation à moitié.
- Le `EnvironmentFile=-` (tire) : l'unité démarre sans le fichier secret
  (403 admin) — jamais d'échec de boot du service enrollment.
- `VIGICORTEX_ADMIN_LOOPBACK_ONLY=0` n'existe que dans conftest (tests) ;
  en prod la couche loopback est active par défaut.
