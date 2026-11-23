# Spec — Durcissement du canal log 8792 (allowlist IP résolue + identité par cible)

Date : 2026-11-23 · Statut : **validée (user, option A)**

## Contexte

Revue de sécurité hub + cibles (2026-11-23) :
- **8790 (ingestion / auto-update / enrôlement) est déjà solide** : HTTPS
  self-signed + CA épinglée côté cible (fail-closed), token par cible
  (révocable), admin = secret + origine loopback, rate limit. Rien à refaire.
- **8792 (push de logs, gateway nginx) est le point faible** : `0.0.0.0:8792`,
  HTTP (pas de TLS coordonné pour l'instant), basic auth **partagé**
  `vuls:WATCHTOWER_LOKI_PASS`.
- **Pas de firewall** sur le hub.

Risques sur 8792 : (1) mot de passe en clair (basic auth sur HTTP) ; (2)
**injection** — quiconque atteint 8792 et a le mdp pousse des logs arbitraires
→ aveugle/empoisonne le moniteur ; (3) surface = tout le segment (0.0.0.0, pas
de firewall).

**Tests prod (2026-11-23, agent sur le hub) :**
- **(a) Pas d'interface WAN** : seule interface physique = `ens18` (labo
  192.168.122.224) + bridges docker internes (172.x) ; default route via le
  gateway labo (192.168.123.254). → **D-S3 résolu, rien à binder.**
- **(b) Les IPs ne sont pas fiables** : `serv-pi-diggy-p-01` enregistré `.144`
  mais résout `.53` ; `serv-ics-tools-p-01` `.240` ✓ ; hub `.224` ✓. → cibles en
  **DHCP / IP variable, stables par le nom** (`*.igbmc.u-strasbg.fr`). Une
  allowlist IP figée sur l'`ip` stockée **bloquerait** diggy.

**Contrainte user** : pas de firewall, pas de https coordonné pour l'instant →
le durcissement tient **sans** rouler de TLS (le TLS D24 reste documenté dans
`nginx.conf` pour plus tard).

**Décision user : option A** — allowlist IP **re-synchronisée depuis le nom
résolu** + **identité log par cible** en 2ᵉ couche.

## Périmètre

1. **[HAUT] D-S1 — Allowlist IP sur 8792, option A** : `location /loki/`
   n'accepte que les IP **courantes** des cibles approuvées (résolues depuis
   leur **hostname**) + l'IP du hub ; `deny all` sinon. Ré-synchronisée
   (évènement approve/revoke + timer périodique) pour suivre le DHCP.
2. **[MOYEN] D-S2 — Identité log par cible** : remplacer le mdp partagé `vuls`
   par un basic-auth **par cible** (user `vc-<hostname>` + pass aléatoire fort,
   généré à l'approbation, livré via `/poll`, stocké `agent.conf` 600).
   Révocable + attribuable.
3. **[BAS, optionnel] D-S4 — Allowlist IP sur 8790** : les routes à token cible
   (`/report`, `/client/*`) n'acceptent que les IP courantes des cibles
   approuvées (même mécanisme de résolution).
4. **Mécanisme commun — `reconcile-gateway`** : sous-commande/CLI (logique pure,
   TDD) qui, depuis l'ensemble approuvé, résout les hostnames → IP, régénère
   `allowlist.conf` + `htpasswd_source`, maintient un état last-known-good.
   Le **reload** (`sudo docker exec vc-gateway nginx -s reload`) + l'exécution
   sont portés par un **systemd** (path unit sur un trigger écrit à
   l'approve/revoke + timer périodique), en root.
5. **D-S3** — résolu (pas d'action) : pas d'interface WAN.

**Hors périmètre** : TLS coordonné (D24) ; logs signés (D-S5) ; manifest
signing S1–S4 (run dédié séparé, déjà approuvé) ; le renommage vigicortex en
cours dans le worktree (ne pas toucher) ; les 4 fixes lot 1 + 9 du lot 2
(construis dessus, ne les refais pas) ; README/docs (l'architecte).

## Contrats

- **V0 — IP réelle (hygiène)** : le champ `ip` d'une enrollment = l'IP **réelle
  de connexion** (`request.client.host`), pas `req.ip` (spoofable — c'est le cas
  aujourd'hui). À usage d'audit/trace (l'allowlist elle-même repose sur le nom
  résolu, pas sur ce champ).
- **V1 (D-S1, option A)** : l'allowlist est générée à partir des **IP résolues
  des hostnames approuvés** + l'IP du hub ; `deny all`. Résolution via le DNS
  labo (`socket.gethostbyname`). **Sur échec de résolution → conserver
  l'IP last-known-good** (fichier d'état) pour ne pas faire tomber une cible
  sur une coupure transitoire ; si jamais d'IP connue → log d'avertissement
  (optionnel : alerte opérateur). Ré-synchronisation : à l'approve/revoke
  (trigger) + timer périodique. Requête `/loki/` d'une IP hors allowlist →
  **403** (même avec ident valides) ; d'une IP courante de cible approuvée →
  acceptée.
- **V2 (D-S2)** : chaque cible approuvée a une identité basic-auth **unique**
  (user `vc-<hostname>` + pass `secrets.token_urlsafe(N)`). Le htpasswd contient
  **exactement** une entrée **sha512_crypt (`$6$`, 5000 rounds)** par cible
  approuvée — format natif nginx (standard Unix, pas l'apr1 d'Apache) ;
  implémentation **pure stdlib** (`hashlib`), aucune dépendance additionnelle
  (décision user 2026-11-23 : robustesse sans lib ; conformité prouvée par
  oracles, voir Tests V2). L'identité est livrée via
  `/poll` (avec le token) et stockée côté cible dans `/etc/vigicortex/agent.conf`
  (mode 600) ; l'Alloy l'utilise (`basic_auth` user/pass). Pousse avec sa propre
  identité → accepté ; avec l'identité d'une **autre** cible, ou inconnue/révoquée
  → **401**.
- **V3 (D-S4, optionnel)** : les routes à token cible sur 8790 n'acceptent que
  les IP courantes (résolues) des cibles approuvées.
- **V4 — Idempotence `reconcile-gateway`** : sous l'ensemble approuvé + les
  résolutions fixés, la régénération est **déterministe** (re-run = zéro diff).
  Le `pass` log en clair n'est **jamais** dans le htpasswd (hash `$6$` uniquement)
  ; il est stocké en DB (640) pour être livré par `/poll`.

## Comportements attendus (contrat)

1. Cible approuvée → pousse ses logs (son IP courante + son identité). Toute
   autre IP → 403 ; toute autre identité → 401.
2. Révocation → (au prochain reconcile) son IP sort de l'allowlist **et** son
   ident sort du htpasswd → plus aucun push.
3. Hôte arbitraire du segment (sans identité, sans IP approuvée) → 403 sur
   `/loki/` : **l'injection est bloquée**.
4. **Drift d'IP (DHCP)** → le reconcile périodique re-résout et met à jour
   l'allowlist dans l'intervalle ; la cible continue de pousser (last-known-good
   couvre les coupures transitoires).
5. Le mdp partagé `vuls` n'existe plus après migration ; chaque cible a sa propre
   identité.

## Tests

- **Unit (TDD rouge→vert)** :
  - **V0** : `/enroll` stocke `request.client.host` — fixture `client.host =
    10.1.2.3`, `req.ip = "6.6.6.6"` → assert `ip == 10.1.2.3` (rouge sur le code
    actuel qui stocke `req.ip`).
  - **V1** : `reconcile` — approuvées {A,B}+hub, résolution A→ip_a, B→ip_b →
    `allowlist.conf` = exactement `allow ip_a; allow ip_b; allow <hub>; deny all;`.
    Résolution de B en échec → last-known-good `ip_b_prev` conservé ; jamais
    d'IP connue → B omise + avertissement. approve(A) → écrit le trigger ;
    revoke(A) → au prochain reconcile A est omis.
  - **V2** : génération htpasswd — une entrée `$6$` (sha512_crypt, 5000 rounds)
    par cible, user `vc-<hostname>` ; **conformité de l'implémentation stdlib
    prouvée par oracles indépendants** : (a) vecteurs connus émaillés dans le
    test ; (b) cross-check `openssl passwd -6 -salt <salt> <pass>` (binaire
    système — implémentation indépendante, sortie byte-identique attendue sur
    plusieurs couples salt/pass, dont pass > 64 octets) ; (c) le VRAI nginx en
    flow test (un hash fautif → 401 → le test est rouge). `/poll` renvoie
    l'identité ; une identité inconnue/révoquée n'est pas dans le htpasswd.
  - **V4** : deux `reconcile` consécutifs (mêmes inputs) → fichiers
    byte-identiques.
- **Condition réelle (contrôle e2e, avant commit)** :
  - Depuis une IP **non** approuvée : `curl -u <valides> -X POST …/loki/…` →
    **403**.
  - Depuis l'IP courante d'une cible approuvée, avec **son** identité → push
    accepté (logs visibles via Loki 8794 loopback).
  - Avec l'identité d'une **autre** cible (ou inconnue) → **401**.
  - **Drift** : changer l'IP d'une cible (ou simuler) → le reconcile périodique
    met à jour l'allowlist → la cible pousse à nouveau depuis la nouvelle IP.
  - `revoke` + reconcile → la cible → 403/401.
  - Rien ne touche la prod réelle pendant le test (copie tmp du data-dir +
    gateway éphémère, pattern des contrôles existants).

## Risques & garde-fous

- **Dépendance à la résolution** : le reconcile s'appuie sur le DNS labo qui
  résout les hostnames approuvés. Échec → last-known-good (pas de drop
  silencieux) ; jamais d'IP connue → avertissement (optionnel : alerte). Documenté.
- **Le reload est root** : `sudo docker exec vc-gateway nginx -s reload`.
  L'user `hermes` n'a **pas** d'accès docker direct (vérifié : `permission
  denied` sur le socket). Mécanisme : l'app (non-root) écrit un **trigger** à
  l'approve/revoke → un **path unit** root déclenche l'oneshot `reconcile` →
  reload ; + un **timer** root périodique (ex. 5 min) pour le drift d'IP.
- **Migration** : le setup actuel (mdp partagé `vuls`) converge vers l'identité
  par cible au premier reconcile — migrer les cibles approuvées existantes
  (1 fois) ; les cibles re-pollent pour récupérer leur identité. **Le hub est sa
  propre cible** : son IP doit être dans l'allowlist (sinon son push log est bloqué).
- **Confiance en l'hostname** : l'allowlist résout des hostnames approuvés via le
  DNS labo ; un nom résolu vers l'IP d'un attaquant serait allowlisté — atténué
  par l'approbation humaine du hostname (gate) + DNS labo de confiance. Risque
  résiduel documenté.
- **Ne pas toucher** : le renommage vigicortex (worktree en cours), le canal 8790
  existant (construis dessus), S1–S4 (run séparé), README/docs (l'architecte).
