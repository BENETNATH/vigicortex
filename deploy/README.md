# VigiCortex — déploiement du hub

Le hub est une VM dédiée (dimension de référence : 2 CPU / 8 Go).

## Architecture (rappel)

```
 CIBLES                          HUB
 ┌─────────────────────┐   push    ┌─────────────────────────────────────┐
 │ collect.sh (timer)  │ ────────► │ 8790 enrollment (token/cible)       │
 │  - état services    │           │ 8792 gateway nginx (auth basic)     │
 │  - inventaire dpkg  │           │   /loki  → vc-loki (127.0.0.1)      │
 │ Alloy (logs)        │ ────────► │ Loki 8794                          │
 │ (journal/fichiers/  │           │ (hub-local uniquement)              │
 │  containers docker) │           │                                    │
 └─────────────────────┘           │ vulns-detect (timer 15 min) :       │
                                   │   inventaire → match natif (ST+OVAL)│
                                   │ vulns-data-refresh (24 h) :         │
                                   │   ST + OVAL par codename            │
                                   │ data/ : inventaires + vulns         │
                                   │ digest horaire → baseline           │
                                   │ agent : acteur = rapport FR       │
                                   └─────────────────────────────────────┘
```

**La cible ne porte AUCUN scanner** : pas de binaire vuls, pas de clé SSH,
pas de connexion (même locale). Elle pousse de l'état, de l'inventaire de
paquets (dpkg, lecture seule, sans root) et des logs. Toute la détection
CVE se fait côté hub, en boucle, **sur des données focalisées** (Security
Tracker Debian + OVAL Ubuntu, refreshées quotidiennement, moteur natif — D25).
Les cibles sont sous gestion d'un admin réseau (sshd durci, comptes AD) :
rien n'est modifié sur leurs `/etc/ssh`, groupes ou profils.

**Modèle d'accès = PUSH** : le hub n'a **aucun** credential vers les cibles.
Chaque cible pousse son état ; l'ingestion est authentifiée par un token
délivré à l'approbation. La gateway (SEUL point d'entrée réseau) est
protégée par HTTP basic : credentials PAR CIBLE (`vc-<hostname>`, régénérées
par le reconcile à chaque approve/revoke — voir « Secrets » ci-dessous).

**Contrat inventaire paquets (important)** : le collecteur pousse, pour
chaque paquet installé, le **mapping binaire→paquet source** (`source` +
`srcversion`, via `dpkg-query`). Ce champ est **obligatoire** pour la
détection : les données CVE (Security Tracker, moteur natif) sont keyées par
paquet **source** — un inventaire sans source donne des résultats **toujours
0 CVE** (silence factice, même sur une machine vulnérable). Voir la décision
**D18** du README racine pour le détail (sécurité contrat, filtre noyau,
preuve).

## Ports

| Port  | Service                | Exposition                     |
|-------|------------------------|--------------------------------|
| 8790  | enrollment / ingestion | réseau local (token par cible)  |
| 8792  | gateway (loki seul)    | réseau local (auth basic, TLS — D24 : certificat signé CA du hub) |
| 8794  | Loki                   | 127.0.0.1 uniquement           |

## Préparation de la VM (disque)

Le hub est **léger** (D25 : plus de DB CVE omnibus). Le lourd est Loki
(rétention 7 j) + les images docker + le code. Les données CVE focalisées
(Security Tracker compacté ~16 Mo + OVAL Ubuntu ~2 Mo/release) pèsent quelques
Mo, pas des dizaines. Le hub tient sur le LV root + `/data` ; il n'y a plus
de DB de 15 Go à placer sur `/data`.

**Le data-root Docker ne doit jamais rester sur `/var/lib/docker`** :
sur les VM Debian typiques `/var` est un LV de ~2 Go (le stack y meurt
en quelques heures). Toujours le déplacer sur le LV/data dédié :

```bash
echo '{"data-root": "/data/docker"}' | sudo tee /etc/docker/daemon.json
sudo systemctl restart docker
docker info | grep "Docker Root"   # → /data/docker
```

### Cas A — nouveau disque (ex. /dev/vdb, 30 Go — le hub est léger, D25)

```bash
sudo parted /dev/vdb mklabel gpt
sudo parted /dev/vdb mkpart data 1MiB 100%
sudo mkfs.ext4 -L data /dev/vdb1
UUID=$(sudo blkid -s UUID -o value /dev/vdb1)
echo "UUID=$UUID  /data  ext4  defaults,noatime  0 2" | sudo tee -a /etc/fstab
sudo mkdir -p /data && sudo mount -a
```

### Cas B — agrandissement du disque existant (LVM)

À faire du côté hyperviseur d'abord (agrandir le disque virtuel), puis :

```bash
sudo parted /dev/sda resizepart 5      # partition contenant le VG (vérifier avec lsblk)
sudo pvresize /dev/sda5                # le VG voit l'espace gagné
sudo lvcreate -L 40G -n data debian-vg # LV dédié au stack
sudo mkfs.ext4 -L data /dev/debian-vg/data
UUID=$(sudo blkid -s UUID -o value /dev/debian-vg/data)
echo "UUID=$UUID  /data  ext4  defaults,noatime  0 2" | sudo tee -a /etc/fstab
sudo mkdir -p /data && sudo mount -a
```

Puis le data-root Docker (voir plus haut). Vérif finale :
`df -h /data` (≥ 28 Go) + `docker info | grep "Docker Root"`.

## Déploiement (1ᵉʳ run)

```bash
sudo bash deploy/hub-deploy.sh
```

Le script est **idempotent** (re-lançable : pull + up + enable). Il :

1. vérifie les prérequis (docker + compose, git, python3, openssl, curl)
   et les **installe via apt** s'ils manquent (mode root, Debian —
   VM minimale sans python3-venv ni pip) ; testé par
   `deploy/test_prereqs.sh`
2. crée l'utilisateur système `vigicortex`
3. clone/pull le repo dans `/opt/vigicortex`
4. crée le venv python (fastapi, uvicorn, httpx)
5. génère les secrets : htpasswd gateway
   → `/root/vigicortex-hub-secrets.env` (mode 600, **hors git**)
6. lance le stack compose (loki, gateway — D22 : Kuma retiré, D25 : Vuls retiré)
7. installe les unités systemd (enrollment, digest horaire, vulns-detect
   15 min, vulns-data-refresh 24 h, analyse structurée 15 min, rétention
   horaire, alertes)
8. smoke tests de bout en bout (8790, gateway 401 sur /loki, loki,
   les timers)

**Données CVE (moteur natif, D25)** : au 1ᵉʳ run, le timer
`vigicortex-vulns-data-refresh` télécharge les données focalisées (Security
Tracker Debian compacté ~16 Mo + OVAL Ubuntu par codename ~2 Mo/release) dans
`hub/data/_cve/` et les refresh ensuite toutes les 24 h (par source,
`max_age` ~24 h). Un fetch mort garde le cache existant — la détection ne
s'arrête jamais à cause d'une source momentanément indisponible.

## Secrets

Tout est dans `/root/vigicortex-hub-secrets.env` (mode 600) :

- `VIGICORTEX_HUB` / `VIGICORTEX_LOKI_URL` — URLs hub pour les cibles
- `VIGICORTEX_LOKI_USER/PASS` — seed gateway (le seed est transmis à la
  cible au bootstrap ; les credentials effectives sont par cible
  `vc-<hostname>:<pass>`, régénérées à chaque approve/revoke dans
  `gateway/htpasswd_source` — une entrée $6$ par cible + le seed)

Le hub n'expose **aucun** service sensible dans ces secrets : la détection
CVE se fait en boucle côté hub (moteur natif, D25), la cible ne touche que
l'enrollment (8790) + la gateway /loki (8792). D22 : plus de secrets Kuma —
la santé du hub vient de l'analyse 15 min (`data/analysis/latest.json`), lue
par l'acteur.

## Ajouter une cible (enrollment)

**Chemin principal : `deploy/vc-add-target` (sur le hub, en root).**
Interactif, pas à pas avec horodatage : il lit l'inventaire + les demandes
pendantes (lecture seule), propose la cible (par IP ou par nom — un `hostname`
local vérifie l'IP si c'est une IP qui est donnée), pousse le bootstrap servi
par `scp` et le lance en `ssh -t` (pty : le seed et le choix des sources se
saisissent au terminal ; `VIGICORTEX_HUB_IP` passe **dans la commande
distante** — une env posée côté hub n'est pas transmise). **L'approbation et le
rejet sont toujours manuels, sur un input explicite de l'opérateur — jamais
d'auto-approbation.** Le secret admin reste dans un fichier 0600, jamais échoé,
jamais dans un argv.

```bash
# sur le hub (root) :
bash /opt/vigicortex/deploy/vc-add-target
```

**Variante manuelle (sans le script)** — le bootstrap one-shot. Ne jamais pipé
le script dans ssh sans pty (`ssh user@cible 'bash -s' < bootstrap.sh`) : sans
pty, le stdin pipé saute les prompts interactifs (seed, choix des sources).
Depuis le hub : `scp` + `ssh -t`, `VIGICORTEX_HUB_IP` dans la commande distante :

```bash
# sur le hub :
scp /opt/vigicortex/client/vigicortex-bootstrap.sh <user>@<cible>:~/vigicortex-bootstrap.sh
ssh -t <user>@<cible> \
  "VIGICORTEX_HUB_IP='<IP du hub>' VIGICORTEX_GW_PASS='<secrets VIGICORTEX_LOKI_PASS>' bash ~/vigicortex-bootstrap.sh"
```

(ou depuis la cible elle-même : nano → coller tout le contenu du fichier →
`bash -n` → lancer ; **un seul `sudo` demandé**, aucun repo ni OAuth sur la
cible.) Le script embarque les fichiers client (contrôle sha256), fait
l'enrollment, installe Alloy (logs) et le timer du collecteur, puis pousse le
premier état — l'approbation se fait ensuite côté hub, routes admin ci-dessous.

Sur le **hub** (routes admin : header requis, TLS natif 8790, secret 600
généré par hub-deploy.sh — jamais échoé en clair) :

```bash
export VIGICORTEX_ADMIN_SECRET=*** /opt/vigicortex/hub/admin-secret.env \
  | sed -n 's/^VIGICORTEX_ADMIN_SECRET=***' | head -n1)
curl -s -H "X-VigiCortex-Admin: $VIGICORTEX_ADMIN_SECRET" \
  https://127.0.0.1:8790/pending                   # liste des demandes
curl -s -H "X-VigiCortex-Admin: $VIGICORTEX_ADMIN_SECRET" -X POST \
  https://127.0.0.1:8790/enroll/<id>/approve       # approuver
curl -s -H "X-VigiCortex-Admin: $VIGICORTEX_ADMIN_SECRET" -X POST \
  https://127.0.0.1:8790/enroll/<id>/reject        # rejeter
```

Révocation d'une cible **déjà approuvée** (compromis, décommission) :

```bash
curl -s -H "X-VigiCortex-Admin: $VIGICORTEX_ADMIN_SECRET" -X POST \
  https://127.0.0.1:8790/enroll/<id>/revoke
```

Le token est détruit (le push renvoie 401, l'hôte sort de l'inventaire).
Pour la retrouver, la cible doit se ré-enregistrer (nouveau token).

## Réparations — quel outil pour quelle situation

| Situation | Outil | Où | Contrat |
|---|---|---|---|
| Nouvelle cible à enrôler | `deploy/vc-add-target` | hub (root) | interactif ; approbation/rejet manuels (`o`/`r`) — jamais auto ; la session bootstrap doit afficher « Approved » (sinon row orpheline) |
| Shipper Alloy absent/cassé sur une cible (binaire, unité, alloy.hcl) | `client/vc-install-shipper` | cible | idempotent, 5 phases + canary push + round-trip via la gateway ; ne ré-enrôle PAS (die si `/etc/vigicortex/agent.conf` absent → c'est au bootstrap) ; livré par la sync, pas par le bootstrap |
| Rotation CA du hub (SAN changé, `hub/tls/` régénérée) | `deploy/cable-ca.sh` | hub (root) | `export SSH_USER=<compte cible>` requis ; par cible : CA via stdin (1 ssh) puis UN seul sudo (install 600 + restart + vérif fp) ; appelé automatiquement par `hub-deploy.sh` après le restart du service |
| Row orpheline (approuvée, token jamais reçu) | routes admin + bootstrap | hub + cible | `POST /enroll/<id>/revoke` (header admin + `--cacert hub/tls/vc-ca.crt`) puis scp + `ssh -t` du bootstrap, puis `vc-add-target` → `o` |
| Hub à (re)déployer / mettre à jour | `deploy/hub-deploy.sh` | hub (root) | idempotent : prérequis, secrets, CA stable si les SAN sont complets, compose, timers, smoke, recâblage CA auto |
| Client d'une cible à vérifier / mettre à jour | `client/vigicortex-sync.sh` | cible | run manuel : « client à jour (rev …) » si rien n'a changé ; rollback : `cp -a /etc/vigicortex/client-lastgood/. /opt/vigicortex/client/` |
| Collecteur à forcer maintenant | `client/vigicortex-collect.sh` | cible | pousse état + paquets + disques (change-only : pas de push si rien n'a changé) |

Invariants de tous ces outils : CA du hub épinglée (jamais de `-k`, jamais de
repli http), change-only sur les flux, push only (le hub n'initie vers une
cible que le recâblage CA, en ssh explicite de l'opérateur).

## Rotation CA du hub (recâblage des cibles)

Quand le CA du hub est régénéré (SAN manquant, ou `hub/tls/` supprimée),
**les cibles existantes pinent l'ancienne CA** (`/etc/vigicortex/ca.crt`, 600) →
leur shipper ne peut plus vérifier le certificat du hub : **échec TLS silencieux**,
les cibles tombent. `hub-deploy.sh` **détecte automatiquement** la rotation
(fingerprint CA avant / après) et lance `deploy/cable-ca.sh` pour recâbler la
nouvelle CA sur les cibles approuvées + redémarrer leur shipper. Aucun
re-bootstrap nécessaire — l'identité log est basic-auth, pas un certificat signé
par le CA.

```bash
# sur le hub (root) — recâblage manuel (sinon : automatique par hub-deploy.sh) :
export SSH_USER=<compte ssh des cibles>
bash /opt/vigicortex/deploy/cable-ca.sh            # toutes les cibles approuvées
bash /opt/vigicortex/deploy/cable-ca.sh 1.2.3.4    # une cible précise
```

Après approbation, la cible reçoit son token, écrit `/etc/vigicortex/agent.conf`
(mode 600) et pousse son inventaire OS. Le collecteur (timer systemd sur la
cible, 15 min) pousse ensuite **état + inventaire de paquets dpkg** ;
Alloy pousse les logs. La détection CVE de cet inventaire se fait côté hub
(job `vulns/detect.py`, timer 15 min) — jamais sur la cible.

### Quelles sources de logs, et comment les lister sur chaque VM

Le bootstrap **détecte et fait choisir** les sources de logs à l'enrollment
(une liste numérotée, `a`=tout / `n`=rien / `1,3,5`=sélection). Trois
familles, une source Alloy chacune :

| Famille | Détection (cible) | Source Alloy | Où c'est pertinent |
|---|---|---|---|
| Services systemd (journald) | toujours présent | `loki.source.journal` | app en **service** systemd, syslog, boot, sshd, docker daemon |
| Fichiers `/var/log/*.log` | `ls /var/log/*.log` | `loki.source.file` (1 cible/`__path__`) | app qui écrit son propre fichier de log |
| Conteneurs docker | `docker ps` | `loki.source.docker` (1 cible/nom) | app en **conteneur** |

Pour **re-lister** les sources disponibles sur une VM à tout moment
(commandes locales, sans rien installer) :

```bash
# 1) services systemd → journald (une source unique couvre tous les units)
systemctl list-units --type=service --state=running --no-legend
#    (tout ce qui loggue dans le journal est capturé par l'unique source journal)

# 2) fichiers de log applicatifs
ls -1 /var/log/*.log 2>/dev/null

# 3) conteneurs docker actifs
docker ps --format '{{.Names}}' 2>/dev/null
```

Chaque famille envoyée est un **tail incrémental** (`tail_from_end=true` +
offset file dans `storage_path`) : au restart d'Alloy il reprend à l'offset,
un backfill one-shot n'arrive que si une source est ajoutée pour la
première fois — les logs déjà lus ne sont jamais re-poussés. Pour ajouter
une source sur une cible déjà enrollée, on re-génère la config Alloy
(même sélection que l'enrollment) — voir `client/vigicortex-bootstrap.sh`
fonction `install_alloy` / template `client/alloy/vigicortex-alloy.hcl`.

## Rapports & alertes (agent)

L'acteur croise digest + santé hub (analyse 15 min) et produit un
rapport **FR** :

```bash
cd /opt/vigicortex/hub
enrollment/.venv/bin/python report/actor.py report --data-dir data
```

- Un run = un rapport + persistance de la baseline (idempotent pour un cron).
- Le digest horaire (timer systemd) rafraîchit `data/_last_report.json`.
- En production, l'acteur tourne via l'agent (CLI + email) ; l'état se lit
  aussi dans le dashboard read-only (`hub/monitor.sh`, page statique sur
  :8792/dashboard régénérée par vigicortex-dashboard.timer, 15 min).

## Ops courantes (agent du hub)

```bash
# État du stack (2 conteneurs : loki + gateway, + 6 timers/services systemd)
docker ps --filter name=vc-
systemctl is-active vigicortex-enrollment \
  vigicortex-digest.timer vigicortex-vulns-detect.timer \
  vigicortex-vulns-data-refresh.timer \
  vigicortex-analyze.timer vigicortex-retention.timer

# Dernier rapport digest (baseline) + rapport FR de l'acteur
cat /opt/vigicortex/hub/data/_last_report.json
/opt/vigicortex/hub/enrollment/.venv/bin/python /opt/vigicortex/hub/report/actor.py \
  report --data-dir /opt/vigicortex/hub/data

# Récap à l'écran (dashboard CLI, lecture seule) : cibles OK / à traiter,
# risque, tâches + briques du hub + fraîcheur des pushs
/opt/vigicortex/hub/monitor.sh
# Dashboard web read-only : https://<hub>:8792/dashboard
# (page statique, timer 15 min ; mêmes protections que /loki/ : allowlist
# IP + basic auth par cible — depuis une poste de travail, tunnel SSH)

# Dernier run de détection CVE (statut par cible : ok / no-inventory /
# unsupported-os / server-error) — relance manuelle :
/opt/vigicortex/hub/enrollment/.venv/bin/python /opt/vigicortex/hub/vulns/detect.py \
  --data-dir /opt/vigicortex/hub/data
systemctl start vigicortex-vulns-detect && journalctl -u vigicortex-vulns-detect --no-pager | tail

# Analyse structurée (triage CVE Debian-aware + signaux logs + fraîcheur) :
# latest.json est 640 vigicortex:vigicortex — lecture agent via `sg vigicortex`
sg vigicortex -c 'cat /opt/vigicortex/hub/data/analysis/latest.json'
systemctl start vigicortex-analyze && journalctl -u vigicortex-analyze --no-pager | tail

# Prévisualiser la rétention avant purge (rien n'est supprimé) :
/opt/vigicortex/hub/enrollment/.venv/bin/python /opt/vigicortex/hub/enrollment/retention.py \
  --data-dir /opt/vigicortex/hub/data --dry-run

# Santé des briques du hub (l'acteur le fait déjà ; en direct)
# → section hub de data/analysis/latest.json (sondes loki/enrollment/gateway)

# Données CVE (moteur natif, D25) : caches ST + OVAL (petits, refresh 24 h)
ls -lah /opt/vigicortex/hub/data/_cve/   # st.json (+ st.meta.json) + oval_<codename>.json
# le timer les refresh ; un fetch mort garde le cache (fraîcheur = age_s)
systemctl status vigicortex-vulns-data-refresh.timer --no-pager

# détection : moteur natif (le job detect.py lit l'inventaire + les caches)
systemctl status vigicortex-vulns-detect.service --no-pager

# Logs d'une cible dans Loki (via l'API locale 8794, timestamps ns absolus)
curl -s -G http://127.0.0.1:8794/loki/api/v1/query_range \
  --data-urlencode 'query={host="nom-de-la-cible"}' \
  --data-urlencode "start=$(( $(date +%s) - 3600 ))000000000" \
  --data-urlencode "end=$(date +%s)000000000"

# Cibles connues (tokens jamais exposés ici)
curl -s -H "X-VigiCortex-Admin: $VIGICORTEX_ADMIN_SECRET" \
  https://127.0.0.1:8790/inventory

# Bande passante : volume push récent par cible (anti-saturation)
# Les cibles ne re-poussent l'inventaire paquets QUE s'il a changé
# (empreinte locale) ; state/disk (petits) partent à chaque run de 15 min.
/opt/vigicortex/hub/enrollment/.venv/bin/python /opt/vigicortex/hub/report/push_stats.py \
  --data-dir /opt/vigicortex/hub/data --window 3600
#   --json pour l'analyse ; sortie lisible + ⚠ si un host dépasse le seuil
#   (VIGICORTEX_PUSH_THRESHOLD_MB, défaut 10 Mo/1 h ; au-delà, l'acteur
#    ajoute une ligne « bande passante » au rapport (email))

# Revoyer un secret cible (jamais dans les logs/bot : fichier 600)
cat /root/vigicortex-hub-secrets.env
```

## Mise à jour

**Hub** (action utilisateur) :

```bash
cd /opt/vigicortex && sudo git pull && sudo bash deploy/hub-deploy.sh
```

Le deploy est idempotent : compose (images pinnées), venv,
installation des unités **+ redémarrage** d'enrollment et des 4 timers —
sans ce redémarrage, un pull qui change `hub/` laisserait l'ancien code en
mémoire et le live divergerait du repo .

**Cibles** : **rien à faire** — chaque cible tire son client du hub toutes
les 15 min (`vigicortex-sync.timer` : `GET /client/manifest` puis, seulement
si l'empreinte (rev) a changé, téléchargement change-only des fichiers,
vérification sha256, swap atomique, suppression des fichiers sortis de
l'arbre, `/etc/vigicortex/client-lastgood` conservé). Une évolution du
`client/` du repo est donc effective sur les cibles en ≤ 15 min, sans aucun
script jetable (le push-only reste intact : la cible ne fait que des GET
sortants avec son token).

Diagnostic et rollback :

```bash
# cible : timer actif + état de sync (ligne 1 = rev appliqué)
systemctl is-active vigicortex-sync.timer
sudo head -1 /etc/vigicortex/client-sync.state

# cible : run manuel — « client à jour (rev … ) » si rien n'a changé ;
# sinon journalise téléchargements/installations/suppressions
sudo bash /opt/vigicortex/client/vigicortex-sync.sh

# hub : rev de l'arbre servi (token d'une cible approuvée requis)
curl -s -H "Authorization: Bearer <token>" \
  https://127.0.0.1:8790/client/manifest \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["rev"])'

# rollback manuel : restaure l'arbre client précédent (avant le dernier sync
# qui a changé quelque chose) ; le timer reprendra ensuite la main
sudo cp -a /etc/vigicortex/client-lastgood/. /opt/vigicortex/client/
```

Les données (stockage Loki, données CVE focalisées, inventaires) sont en
volumes docker persistants + `/opt/vigicortex/hub/data` : survivent au
re-déploiement.

## Rétention (ne pas laisser les données s'accumuler)

Trois surfaces, trois mécanismes :

- **Loki (logs)** : `retention_period: 168h` dans `hub/loki/loki-config.yaml`
  — les chunks expirent seuls, rien à faire.
- **Historique de push `data/<host>/<type>-<ts>.json`** : chaque `/report`
  écrit un fichier horodaté **en plus** de `<type>.latest.json`. La purge est
  **au moment de l'écriture** (le handler `/report` appelle
  `retention.prune_host_history`, best effort, ne bloque jamais un push) +
  un **timer horaire** `vigicortex-retention` (filet de sécurité pour les
  cibles qui ne poussent plus). Fenêtre : `VIGICORTEX_RETENTION_DAYS`
  (défaut 7 j, aligné Loki).
- **Snapshots CVE `data/<host>/vuls-<ts>.json`** (un fichier par scan,
  **change-only** : écrit uniquement si le résultat a changé) : purgés par le
  même timer `vigicortex-retention` (qui tourne root) **et bornés à N≈5 par
  cible** (`prune_vulns_snapshots`, en plus de la purge par âge) — D25 : plus
  de results bruts Vuls (fin de `-to-localfile`).

**Invariants** : `*.latest.json`, `_last_report.json`, `baseline.json`,
`vigicortex.db` ne sont **jamais** supprimés ; la purge porte sur
l'horodatage du **nom de fichier** (UTC), pas le mtime. Le job de détection
n'écrit un `vuls-<ts>.json` qu'**uniquement si le résultat a changé**
(change-only) ; au-delà de N≈5 par cible, les plus anciens sont purgés.

```bash
# vérifier ce qui serait purgé (rien n'est supprimé) :
enrollment/.venv/bin/python enrollment/retention.py --data-dir data --dry-run
# forcer une purge maintenant :
systemctl start vigicortex-retention
```

## Sécurité (points clés)

- **Push only** : le hub n'a aucun accès sortant vers les cibles.
- **Rien sur la cible** : pas de scanner, pas de clé SSH, pas de daemon
  vuls — seulement un collecteur (lecture seule) et Alloy. Les cibles
  restent sous gestion de l'admin réseau (sshd durci, comptes AD) : rien
  de modifié sur leur /etc/ssh, groupes ou profils.
- **Un seul point d'entrée réseau** (gateway 8792, route /loki uniquement)
  avec auth basic ; Loki reste en 127.0.0.1. La détection CVE est locale
  (moteur natif, D25) — aucun serveur de scan n'est exposé au réseau.
- **Tokens par cible** pour l'ingestion (rotation = re-approval).
- **Secrets hors git** : htpasswd, mot de passe gateway, tokens cibles.
- **Pas de secret dans les backups** : les données `data/` sont de l'état,
  pas des credentials.
- En cas de compromis d'une cible : `POST /enroll/<id>/revoke` (token détruit,
  push bloqué en 401, sortie de l'inventaire) ; le push est le seul canal,
  le hub n'expose rien de plus.

## Paliers suivants (non inclus)

- **Trivy** : SCA + images (gap confirmé).
- **OpenObserve** : option dashboard 2ᵉ temps si le besoin apparaît.
