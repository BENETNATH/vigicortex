# Spec — Hub monitoring/sécurité IGBMC (Hermes) — « watchtower »

> **Document historique (phase de conception, nov. 2026).** Certaines parts
> ont été dépassées (Trivy, dashboard web, écritures egress, flux SSH
> hub→cible…). L'état actuel du système — architecture, décisions, runbook —
> est dans [README.md](../README.md) et [deploy/README.md](../deploy/README.md).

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
- **Hub — service d'enrollment + ingestion** (`hub/enrollment/enroll.py`) : `POST /enroll`, `GET /pending`, `POST /enroll/{id}/approve|reject|revoke` (revoke = cible approuvée : token détruit, push 401), `GET /enroll/{id}/status` (poll + remise du token), `GET /inventory`, `POST /report` (Bearer → `data/<host>/<type>-<ts>.json` + `.<type>.latest.json`). Un payload `vuls` **brut** (ScanResult Vuls) est **normalisé au stockage** vers le schéma digest (`vuls_normalize.py`). **pytest 21/21 + 10/10** + E2E.
- **Client — enrollment** (`client/watchtower-enroll.sh`, bash) : détection OS/services/containers/logs, menu interactif + mode non-interactif, enrollment → poll → token, config `/etc/watchtower/agent.conf` (mode 600, `VULS_URL`/`VULS_USER`/`VULS_PASS`/`LOKI_URL`/`LOKI_USER`/`LOKI_PASS`/`SERVICES_JSON`/`CONTAINERS_JSON`/`LOGS_JSON`). **Options opt-in** : binaire vuls (releases GitHub, arch native, config de scan SSH 127.0.0.1 non-destructif) + **Alloy log shipper** (binaire Grafana Alloy, config HCL générée depuis la sélection — journal + fichiers + containers docker — service systemd `watchtower-alloy`, `NoNewPrivileges`). **E2E 7/7**.
- **Client — collecteur** (`client/watchtower-collect.sh`, bash) : pousseur périodique ; état des services (via `systemctl is-active`), vulns : **scan local (binaire vuls, fast mode) → POST à la gateway Vuls du hub (`$VULS_URL/vuls`, HTTP basic) → push du résultat enrichi** (push par fichier, jamais en argument shell — ARG_MAX). Best effort : un échec vuln n'abandonne pas le run. **E2E** (`client/test_vuls_flow.sh`) : gateway réelle (401 sans creds) + serveur Vuls réel + hub réel + collecteur réel → **623 vulns normalisées** (90 CVEs × packages, déduplées) → digérées par le digest.
- **Hub — gateway cibles** (`hub/gateway/`, nginx alpine, **SEUL point d'entrée réseau** du hub) : `POST /vuls` (auth basic → `vuls:8791`, read timeout 30 min, body 64 Mo) + `/loki/…` (auth basic → `loki:3100`, rewrite du préfixe). htpasswd **généré au déploiement** (secret, hors git, 600) ; entrypoint conteneur **copie** le fichier monté en ro dans la couche écrivable puis corrige l'ownership de la copie (uid 101) — le fichier hôte n'est jamais modifié, les re-runs de déploiement restent possibles. **E2E** : 401 sans creds, flux vulns + push de logs à travers la gateway.
- **Acteur rapport Hermes** (`hub/report/actor.py`) : croise **digest (inventaire + vulns + état + diff)** avec **Kuma `/metrics`** (moniteurs DOWN) → **rapport FR** prêt pour Telegram (par hôte : OS, services up/down, top vulns CVSS, nouveaux risques, changements d'état, alertes Kuma). `fr_report()` pur + `run_report()` idempotent (persiste la baseline, un run = un rapport pour un cron). **pytest 7/7** + preuve en données réelles (scan serveur : 623 vulns, nouveau critical + service down détectés au 2ᵉ run).
- **Hub — capteur Vuls server** (compose `vuls`, image `vuls/vuls:latest`) : `server -listen 0.0.0.0:8791 -to-localfile`, **bind 127.0.0.1 uniquement** (réseau → gateway). DB vuls2 ~15 Go auto-téléchargée (`ghcr.io/vulsio/vuls-nightly-db`, rafraîchie ≤6 h) dans le bind mount `./vuls/vuls-data`. **Les cibles ne portent que le binaire vuls + curl** (0 CVE côté client). Scan réel validé : Ubuntu 24.04, 1184 paquets → 4494 CVEs côté serveur. Contract : `GET /health`, `POST /vuls` (`packages` = map, `SrcPackages` = map, join binaire↔source **cohérent** sinon 503 ; fixture réelle dans `client/fixtures/`).
- **Hub — capteur Loki** (compose + `hub/loki/loki-config.yaml`) : single-binary, fs storage, index tsdb v13, rétention 168 h, **push cibles via gateway** ; bind `127.0.0.1:8794` (queries hub-local). **E2E** : push 204 + query + labels.
- **Hub — capteur Kuma** (compose + `hub/sensors/kuma-init.py`, idempotent) : compte admin + clé API « digest » ; état lisible via `/metrics` (Basic auth clé API) : `monitor_status{monitor_name}` (1=UP, 0=DOWN, 2=PENDING), `monitor_response_time` (ms). **E2E** : init → monitor http → heartbeat UP → `/metrics` → cleanup.
- **Shipper de logs Alloy** (`client/alloy/` : template `watchtower-alloy.hcl` + unit systemd) : sources = systemd journal + fichiers sélectionnés + containers docker (`loki.source.docker`) ; push → gateway (`/loki`, auth basic) → Loki. **E2E** (`client/test_alloy_flow.sh`) : binaire Alloy réel → gateway (401 sans creds) → Loki → marqueurs retrouvés en query, zéro erreur de push.
- **Déploiement** (`deploy/`) : `hub-deploy.sh` idempotent (prérequis, user `watchtower`, clone/pull `/opt/watchtower`, venv, secrets consolidés `/root/watchtower-hub-secrets.env` 600, compose up, init Kuma, systemd **enrollment 8790 + digest horaire**, smoke tests) + `README.md` (architecture, ports, enrollment d'une cible, rapports, mise à jour, sécurité).
- **Chaîne complète prouvée** : enrollment → approval → push (os/vuls/state via auth) → ingestion → normalisation Vuls → digest → **acteur FR** (+ Kuma), et logs Alloy → gateway → Loki.

**Reste à câbler :**
- [ ] **Centrale sécurité** (Trivy + opencode) — section distincte, palier ultérieur (images/containers SCA).
- [ ] **Dashboard** reporting (2ᵉ temps, option OpenObserve) + fréquence/destinataires des alertes (à trancher).
- [ ] **Déploiement root complet** sur la VM pro (le mode non-root est testé ; les étapes useradd + systemd restent à exécuter en conditions réelles sur la VM).

## En attente
- [ ] La VM pro (provisionnement + nouveau Hermes)
- [ ] Bot Telegram dédié (token)
- [ ] Comptes cibles (fallback SSH restreint, sans docker)
- [ ] Clé modèle Unistra
- [ ] Arbitre : périmètre logs exact par cible (défaut : journal systemd, auth/SSH, nginx, logs containers)
