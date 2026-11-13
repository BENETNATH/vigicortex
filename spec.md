# Spec — Hub monitoring/sécurité IGBMC (Hermes) — « watchtower »

Statut : évolué (2026-11-12), en attente de la VM pro.
Principe directeur : **le hub est un capteur + un acteur read-only** — il lit, alerte, propose, enregistre ; il n'écrit jamais rien sur les cibles et ne détient aucun credential qui y donne un shell/une écriture.

## Périmètre
- **Pro/IGBMC uniquement** — aucune VM perso.
- Cibles = les VMs labo IGBMC, **ajoutées par enrollment** (une VM s'enregistre, l'opérateur l'accepte via le bot). Inventaire traçé.

## Architecture : capteurs + acteur + hub
- **Hub** = VM pro centrale. Héberge : l'acteur (Hermes), les capteurs (Kuma, Vuls, Loki, Trivy), le service d'enrollment, le tableau de bord reporting.
- **Modèle d'accès = PUSH** : les cibles pousent leurs données au hub. Le hub n'a **aucun credential** vers les cibles → c'est l'anti-propagation (compromission du hub ≠ accès à la prod).

### Capteurs (5 piliers)
1. **État des services** — Uptime Kuma (probe des services en sortie, read-only, sans credential).
2. **Risques — infra** — Vuls (server-mode) : paquets OS machine + containers, **poussé depuis les cibles** (le cas « nouvelle CVE → qui est touché »).
3. **Risques — code/dépendances/images** — Trivy : SCA (pip/npm) + vulns couches d'images (CI + on-demand).
4. **Logs** — Loki : poussés depuis les cibles (Grafana Alloy/Promtail).
5. **Inventaire OS** — remonté à l'enrollment : distro, kernel, arch, hardware, packages, services (systemd), containers (docker), sources de logs.

### Acteur
- **Hermes (nouveau, sur le hub)** : rapports croisés état/risque, alertes, **contrôle** (acceptation des enrollments, ajout de cibles, rapports à la demande). **Read-only** sur l'infra (capteur ≠ acteur).

### Tableau de bord
- **Dashboard reporting custom (pas Grafana)** — FastAPI + frontend léger, sur le hub, **bind 127.0.0.1**, accès par tunnel SSH, jamais de `public_url`.
- Vues : **inventaire** (OS/services/containers/logs), **état** (Kuma), **risques** (Vuls/Trivy), **logs** (Loki search), **rapports**.
- Complémenté par Hermes (rapports actifs + alertes + contrôle) — le dashboard est la vue permanente, Hermes est l'acteur.
- **Option retenue si on passe en dashboard un jour : OpenObserve** (single binary, logs+métriques+traces, UI intégrée, SQL/PromQL, ingest HTTP compatible push) — remplacerait Loki + dashboard custom d'un coup. À valider sur la VM 4 Go (RAM) avant bascule.

## Déploiement — enrollment + approval (le script client)
- **`watchtower-enroll.sh`** lancé sur une VM cliente :
  - **Interactif** : détecte + liste — OS (distro/kernel/arch/hardware), services (systemd), containers (docker), sources de logs (journal, /var/log, docker logs). Menu interactif pour choisir ce que la VM remonte (quels logs, quels services à monitorer, OS info).
  - **Enrollment** : envoie une demande au hub (identité + inventaire + config proposée).
  - **Attente** : poll le hub.
  - **Une fois accepté** : installe/configure les collecteurs (Vuls push, log shipper push, état) et démarre la remontée avec le token délivré.
- **Hub — service d'enrollment** (FastAPI + SQLite) :
  - `POST /enroll` → demande **pending**.
  - `GET /pending` → liste des VMs qui veulent s'enregistrer.
  - `POST /enroll/{id}/approve` → délivre un token, enregistre dans l'inventaire.
  - **L'acceptation passe par le bot** (Hermes) : « VM X veut s'enregistrer — OS: Y, remontera: Z. Accepter ? » → « accepter » → Hermes appelle l'API.
- **Sécurité de l'enrollment** : une VM non acceptée = **aucun push accepté** (token requis + allowlist). Inventaire traçé (qui, quand, quoi).

## Hôte (le hub)
- VM pro dédiée, disque dédié (aucun partage avec les cibles), image minimale.
- Hermes sous **user non-root dédié** (`hermes`), sans sudo.
- **Aucun credential perso** sur le hub.
- Capteurs + dashboard + service d'enrollment sous **docker** (isolation).
- Skills : ajout uniquement après **SkillSpector**, ensemble minimal.
- `security.allow_lazy_installs: false` ; mises à jour Hermes/OS manuelles par le propriétaire.

## Réseau (hub)
- **Inbound** : uniquement du segment cibles sur les **ports collecteurs** (Vuls server, Loki, enrollment) + SSH admin via proxy IGBMC. Sinon rien.
- **Egress allowlist stricte (nftables)** :
  - `api.telegram.org` (bot)
  - `conversation.ia.unistra.fr` (modèle « coder » — zéro prompt labo vers un tiers)
  - plages cibles labo (probing Kuma, read-only)
  - registres Trivy/OS (pull des bases CVE, planifié)
  - NTP
  - le reste = drop + log
- **Proxy de logging optionnel** (mitmproxy/nginx transparent) → trace de tout ce qui sort.
- **Dashboard bind 127.0.0.1**, accès par tunnel SSH.
- Pas d'exposition de port Hermes sur le réseau.

## Accès cibles (anti-propagation)
- **Push uniquement** : le hub n'a **aucun credential** vers les cibles.
- **Docker** : le collecteur tourne **sur la cible** avec accès docker local → scanne les containers de son hôte, rien d'installé dedans. Cette puissance docker reste **côté cible** ; le hub n'y touche jamais.
- **Fallback SSH restreint lecture seule** (inventaire initial / dépannage / une cible qui ne peut pas héberger le collecteur) :
  - compte dédié, `authorized_keys` avec `command=` / `no-pty` / `from=<hub-ip>`, `no-port-forwarding,no-agent-forwarding,no-X11-forwarding`
  - **jamais le groupe `docker`** (root-equivalent), jamais `wheel`
  - sshd durci (`PasswordAuthentication no`, `AllowUsers monitoring`, `AllowTcpForwarding no`)
  - firewall cible : uniquement du hub, port SSH, rien d'autre
- **Agents de monitoring sur cibles** : scripts statiques qui *rapportent* (push), zéro capacité d'exécution à distance.

## Centrale sécurité (Trivy + opencode)
- **Trivy** : SCA (dépendances pip/npm) + vulns couches d'images (CI + on-demand).
- **opencode (hub)** : génération des **propositions** (bumps de pins, patches, PRs) — jamais l'exécution.
- **Modèle d'exécution = PR** : opencode ouvre des PR, le **merge = autorisation**. Le hub ne pousse jamais en direct sur main ; l'écriture sortante vers GitHub est la seule écriture egress.
- **Modèle B « exécution depuis le hub » rejeté** (casserait read-only cibles + élargirait l'egress).
- Seuil d'autonomie : propositions + validation humaine, **pas de merge automatique**.

## Opérationnel
- **Bot Telegram dédié = interface unique ET piste d'audit** : toute acceptation (enrollment), validation, rapport passe par le bot, traçable.
- **Alertes** : temps réel (service down / nouveau risque) + digest quotidien.
- **Rapports** : à la demande + planifiés, croisés état/risque, via le bot + le dashboard.
- Logs : egress + Hermes, retention locale.
- vSphere : dernier recours pour l'accès hôte (si SSH proxy indisponible).

## Déploiement par paliers (chaque étape validée avant la suivante)
1. **Hub bare** + Hermes + bot + **service d'enrollment**, aucune cible → vérifier l'allowlist (sortantes hors liste = drop logué) + l'approval flow (une VM fake s'enregistre, on l'accepte, token délivré).
2. **Une cible réelle** : enrollment + collecteurs → valider la remontée (OS info, état, Vuls, logs) + **absence d'écriture du hub vers la cible**.
3. **Risques complets** : Vuls (infra) + Trivy/centrale sécurité (code/dépendances/images) en lecture seule.
4. **Tableau de bord reporting** custom.
5. **Supervision élargie** aux autres cibles (par enrollment).

## État du build (2026-11-13)
**Construit + testé (sur machine, en attente de la VM pro) :**
- **Hub — service d'enrollment + ingestion** (`hub/enrollment/enroll.py`) : `POST /enroll`, `GET /pending`, `POST /enroll/{id}/approve|reject`, `GET /enroll/{id}/status` (poll + remise du token), `GET /inventory`, `POST /report` (Bearer → `data/<host>/<type>-<ts>.json` + `.<type>.latest.json`). Un payload `vuls` **brut** (ScanResult Vuls) est **normalisé au stockage** vers le schéma digest (`vuls_normalize.py`). **pytest 21/21** + E2E.
- **Client — enrollment** (`client/watchtower-enroll.sh`, bash) : détection OS/services/containers/logs, menu interactif + mode non-interactif, enrollment → poll → token, config `/etc/watchtower/agent.conf` (mode 600, incluant `VULS_URL`/`SERVICES_JSON`/`CONTAINERS_JSON`/`LOGS_JSON`), push de l'inventaire complet. **Option vuls (opt-in)** : installe le binaire vuls (releases GitHub, arch native) + config de scan SSH 127.0.0.1 (`$CONF_DIR/vuls/config.toml`, clé dédiée, non-destructif). **E2E 7/7**.
- **Client — collecteur** (`client/watchtower-collect.sh`, bash) : pousseur périodique ; état des services (via `systemctl is-active`), vulns : **scan local (binaire vuls, fast mode) → POST au serveur Vuls du hub (`$VULS_URL/vuls`) → push du résultat enrichi** (push par fichier, jamais en argument shell — ARG_MAX). Best effort : un échec vuln n'abandonne pas le run. **E2E** (`client/test_vuls_flow.sh`) : serveur Vuls réel + hub réel + collecteur réel → **623 vulns normalisées** (90 CVEs × packages, déduplées) → digérées par le digest.
- **Moteur de digest** (`hub/digest/digest.py`, stdlib) : lit par hôte l'inventaire + vulns + état (`.latest.json`), produit **rapport unifié + diff** (nouveaux/ partis risques, changements d'état, hosts) + résumé lisible ; CLI `run` (stocke `_last_report.json` pour le diff). **pytest 8/8** + preuve intégration (baseline → changement : nouveau CVE critical + nginx down détectés).
- **Hub — capteur Vuls server** (`hub/docker-compose.yml` service `vuls`, image `vuls/vuls:latest`) : `server -listen 0.0.0.0:8791 -to-localfile -results-dir /vuls/results`, bind mount `./vuls/vuls-data:/vuls` (config versionnée, DB + résultats ignorés git). **Architecture confirmée (testée en conditions réelles)** : la **détection des CVEs se fait côté hub** (DB vuls2 ~15 Go auto-téléchargée depuis `ghcr.io/vulsio/vuls-nightly-db`, rafraîchie ≤6 h, WORKDIR `/vuls` → persistance dans le bind mount) ; **les cibles ne portent que le binaire vuls + curl** (collecte locale, 0 CVE côté client). Scan réel validé : Ubuntu 24.04, 1184 paquets → **4494 CVEs** détectées côté serveur. Contract server : `GET /health`, `POST /vuls` (ScanResult : `packages` = map, `SrcPackages` = map — le subset doit être **cohérent binaire↔source**, sinon 503 ; fixture réelle dans `client/fixtures/`).
- **Hub — capteur Loki** (`hub/docker-compose.yml` + `hub/loki/loki-config.yaml`) : single-binary, fs storage, index tsdb v13, rétention 168 h, push HTTP bind `127.0.0.1:8794`. **E2E** : push 204 + query + labels (dans `test_sensors_flow.sh`).
- **Hub — capteur Kuma** (compose + `hub/sensors/kuma-init.py`) : compte + clé API + monitors via Socket.IO ; état lisible via `/metrics` (Basic auth clé API) : `monitor_status{monitor_name}` (1=UP), `monitor_response_time` (ms). **E2E** (`hub/sensors/test_sensors_flow.sh`) : init → monitor http (probe `loki:3100/ready` via réseau compose) → heartbeat UP → `/metrics` → cleanup (auto-nettoyage des clés/monitors `wt-flow-*` orphelins).
- **Chaîne complète prouvée** : enrollment → approval → push (os/vuls/state) → ingestion → normalisation Vuls → digest → résumé (le digest lit exactement ce que le client pousse).

**Reste à câbler :**
- [ ] **Acteur Hermes** (skill/workflow) : appelle le digest, interprète, alerte (bot), produit les rapports.
- [ ] Shipper de logs **Alloy** (template client + test push → Loki) — source de logs à arbitrer.
- [ ] **Centrale sécurité** (Trivy + opencode) — section distincte, palier ultérieur (images/containers SCA).
- [ ] **Deployment** : paquet transfert VM pro (compose + systemd + .gitignore + README) + validation RAM 4 Go (Vuls server + DB 15 Go + Loki + Kuma + Hermes).
- [ ] **Dashboard** reporting (2ᵉ temps, option OpenObserve) + cron quotidien (alertes/rapports à trancher).

## En attente
- [ ] La VM pro (provisionnement + nouveau Hermes)
- [ ] Bot Telegram dédié (token)
- [ ] Comptes cibles (fallback SSH restreint, sans docker)
- [ ] Clé modèle Unistra
- [ ] Arbitre : périmètre logs exact par cible (défaut : journal systemd, auth/SSH, nginx, logs containers)
