# Watchtower — déploiement du hub

Le hub tourne sur la VM Hermes IGBMC (2 CPU / 8 Go / 59 Go). Périmètre **pro/IGBMC uniquement**.

## Architecture (rappel)

```
 CIBLES IGBMC (labo)                  HUB (VM Hermes)
 ┌─────────────────────┐   push    ┌─────────────────────────────────────┐
 │ collect.sh (timer)  │ ────────► │ 8790 enrollment (token/cible)       │
 │  - état services    │           │ 8792 gateway nginx (auth basic)     │
 │  - inventaire dpkg  │           │   /loki  → wt-loki (127.0.0.1)      │
 │ Alloy (logs)        │ ────────► │ Kuma 8793 · Loki 8794 · Vuls 8791   │
 │ (journal/fichiers/  │           │ (hub-local uniquement)              │
 │  containers docker) │           │                                    │
 └─────────────────────┘           │ vulns-detect (timer 15 min) :       │
                                   │   inventaire → ScanResult →         │
                                   │   serveur Vuls local (DB 15 Go)     │
                                   │ data/ : inventaires + vulns         │
                                   │ digest horaire → baseline           │
                                   │ Hermes : acteur = rapport FR        │
                                   └─────────────────────────────────────┘
```

**La cible ne porte AUCUN scanner** : pas de binaire vuls, pas de clé SSH,
pas de connexion (même locale). Elle pousse de l'état, de l'inventaire de
paquets (dpkg, lecture seule, sans root) et des logs. Toute la détection
CVE se fait côté hub, en boucle, sur le serveur Vuls local (DB CVE ~15 Go).
Les cibles sont sous gestion d'un admin réseau (sshd durci, comptes AD) :
rien n'est modifié sur leurs `/etc/ssh`, groupes ou profils.

**Modèle d'accès = PUSH** : le hub n'a **aucun** credential vers les cibles.
Chaque cible pousse son état ; l'ingestion est authentifiée par un token
délivré à l'approbation. La gateway (SEUL point d'entrée réseau) est
protégée par HTTP basic (1 seul jeu de credentials, généré au déploiement).

**Contrat inventaire paquets (important)** : le collecteur pousse, pour
chaque paquet installé, le **mapping binaire→paquet source** (`source` +
`srcversion`, via `dpkg-query`). Ce champ est **obligatoire** pour la
détection Debian/Ubuntu : les données CVE du moteur vuls2 sont keyées par
paquet source — un inventaire sans source donne des scans **toujours 0 CVE**
(silence factice, même sur une machine vulnérable). Voir la décision **D18**
du README racine pour le détail (sécurité contrat, filtre noyau, preuve).

## Ports

| Port  | Service                | Exposition                     |
|-------|------------------------|--------------------------------|
| 8790  | enrollment / ingestion | réseau labo (token par cible)  |
| 8792  | gateway (loki seul)    | réseau labo (auth basic)       |
| 8793  | Kuma                   | 127.0.0.1 uniquement           |
| 8794  | Loki                   | 127.0.0.1 uniquement           |
| 8791  | Vuls server            | 127.0.0.1 uniquement           |

## Préparation de la VM (disque)

Le hub exige **≥ 60 Go de disque** : la DB CVE Vuls pèse **15 Go réels**
(mesuré en E2E), plus Loki, Kuma, images docker, Hermes et le code.
Une VM de 26 Go ne rentre pas, même après réorganisation LVM.

**La DB Vuls vit sur `/data`, jamais sur le LV root** : le conteneur
`wt-vuls` monte le bind `/data/watchtower/vuls-data:/vuls` (chemin absolu
dans `hub/docker-compose.yml`). Sur le LV root (6,7 Go) le download échoue
en `no space left on device` dès l'extraction. Le deploy fait
`mkdir -p /data/watchtower/vuls-data` (idempotent).

Le **data-root Docker ne doit jamais rester sur `/var/lib/docker`** :
sur les VM Debian typiques `/var` est un LV de ~2 Go (le stack y meurt
en quelques heures). Toujours le déplacer sur le LV/data dédié :

```bash
echo '{"data-root": "/data/docker"}' | sudo tee /etc/docker/daemon.json
sudo systemctl restart docker
docker info | grep "Docker Root"   # → /data/docker
```

### Cas A — nouveau disque (ex. /dev/vdb, 60 Go)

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
`df -h /data` (≥ 56 Go) + `docker info | grep "Docker Root"`.

## Déploiement (1ᵉʳ run)

```bash
sudo bash deploy/hub-deploy.sh
```

Le script est **idempotent** (re-lançable : pull + up + enable). Il :

1. vérifie les prérequis (docker + compose, git, python3, openssl, curl)
   et les **installe via apt** s'ils manquent (mode root, Debian —
   VM IGBMC minimale sans python3-venv ni pip) ; testé par
   `deploy/test_prereqs.sh`
2. crée l'utilisateur système `watchtower`
3. clone/pull le repo dans `/opt/watchtower`
4. crée le venv python (fastapi, uvicorn, httpx, python-socketio)
5. génère les secrets : htpasswd gateway + mot de passe Kuma admin
   → `/root/watchtower-hub-secrets.env` (mode 600, **hors git**)
6. lance le stack compose (loki, kuma, vuls, gateway)
7. initialise Kuma (idempotent : compte admin + clé API « digest »)
8. installe les unités systemd (enrollment, digest horaire, vulns-detect
   15 min, analyse structurée 15 min, rétention horaire)
9. smoke tests de bout en bout (8790, gateway 401 sur /loki, loki, kuma,
   les 4 timers)

**Au 1ᵉʳ run uniquement** : la DB CVE Vuls (~15 Go) est téléchargée
automatiquement par le conteneur `wt-vuls` depuis
`ghcr.io/vulsio/vuls-nightly-db` (rafraîchie ≤ 6 h). Le service est healthy
pendant le téléchargement ; les scans fonctionnent une fois la DB prête
(vérifier `docker logs wt-vuls`).

## Secrets

Tout est dans `/root/watchtower-hub-secrets.env` (mode 600) :

- `WT_KUMA_PASSWORD` — compte admin Kuma (UI locale 8793)
- `WATCHTOWER_HUB` / `WATCHTOWER_LOKI_URL` — URLs hub pour les cibles
- `WATCHTOWER_LOKI_USER/PASS` — credentials gateway (à transmettre aux
  cibles à l'enrollment ; seul usage réseau du hub par les cibles)

Le serveur Vuls n'apparaît **jamais** dans ces secrets : il reste
127.0.0.1 côté hub (la détection se fait en boucle, la cible ne le touche
pas). La clé API Kuma « digest » est imprimée par `kuma-init.py` lors du
1ᵉʳ run — à stocker dans l'env de Hermes (`WT_KUMA_API_KEY`) pour l'acteur.

## Ajouter une cible (enrollment)

Le mode principal est le **bootstrap one-shot** : l'utilisateur normal copie/
colle le contenu de `client/watchtower-bootstrap.sh` sur la cible (nano →
coller → `bash -n` → lancer), **un seul `sudo` demandé**, aucun repo ni
OAuth sur la cible. Le script embarque les fichiers client (contrôle
sha256), fait l'enrollment non-interactif, installe Alloy (logs) et le
timer du collecteur, puis pousse le premier état.

```bash
# sur la cible (utilisateur normal, un seul sudo demandé) :
nano ~/watchtower-bootstrap.sh   # coller tout le contenu du fichier
bash -n ~/watchtower-bootstrap.sh
WATCHTOWER_GW_PASS='<secrets WATCHTOWER_LOKI_PASS>' bash ~/watchtower-bootstrap.sh
```

Variante sans rien copier (depuis le hub) :
`ssh <user>@<cible> 'bash -s' < /opt/watchtower/client/watchtower-bootstrap.sh`

Sur le **hub** :

```bash
curl -s http://127.0.0.1:8790/pending                 # liste des demandes
curl -s -X POST http://127.0.0.1:8790/enroll/<id>/approve   # approuver
curl -s -X POST http://127.0.0.1:8790/enroll/<id>/reject    # rejeter
```

Révocation d'une cible **déjà approuvée** (compromis, décommission) :

```bash
curl -s -X POST http://127.0.0.1:8790/enroll/<id>/revoke
```

Le token est détruit (le push renvoie 401, l'hôte sort de l'inventaire).
Pour la retrouver, la cible doit se ré-enregistrer (nouveau token).

Après approbation, la cible reçoit son token, écrit `/etc/watchtower/agent.conf`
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
(même sélection que l'enrollment) — voir `client/watchtower-bootstrap.sh`
fonction `install_alloy` / template `client/alloy/watchtower-alloy.hcl`.

## Rapports & alertes (Hermes)

L'acteur croise digest + Kuma et produit un rapport **FR** :

```bash
cd /opt/watchtower/hub
enrollment/.venv/bin/python report/actor.py report \
  --data-dir data \
  --kuma-url http://127.0.0.1:8793 --kuma-key "$WT_KUMA_API_KEY"
```

- Un run = un rapport + persistance de la baseline (idempotent pour un cron).
- Le digest horaire (timer systemd) rafraîchit `data/_last_report.json`.
- En production, l'acteur tourne via le bot **Hermes** qui poste le rapport
  dans le groupe Rocket.Chat « Alertes-hermes » — pas de dashboard web.

## Ops courantes (Hermes du hub)

```bash
# État du stack (4 conteneurs + 5 timers/services systemd)
docker ps --filter name=wt-
systemctl is-active watchtower-enrollment \
  watchtower-digest.timer watchtower-vulns-detect.timer \
  watchtower-analyze.timer watchtower-retention.timer

# Dernier rapport digest (baseline) + rapport FR de l'acteur
cat /opt/watchtower/hub/data/_last_report.json
/opt/watchtower/hub/enrollment/.venv/bin/python /opt/watchtower/hub/report/actor.py \
  report --data-dir /opt/watchtower/hub/data \
  --kuma-url http://127.0.0.1:8793 --kuma-key "$WT_KUMA_API_KEY"

# Dernier run de détection CVE (statut par cible : ok / no-inventory /
# unsupported-os / server-error) — relance manuelle :
/opt/watchtower/hub/enrollment/.venv/bin/python /opt/watchtower/hub/vulns/detect.py \
  --data-dir /opt/watchtower/hub/data
systemctl start watchtower-vulns-detect && journalctl -u watchtower-vulns-detect --no-pager | tail

# Analyse structurée (triage CVE Debian-aware + signaux logs + fraîcheur) :
# latest.json est 640 watchtower:watchtower — lecture hermes via `sg watchtower`
sg watchtower -c 'cat /opt/watchtower/hub/data/analysis/latest.json'
systemctl start watchtower-analyze && journalctl -u watchtower-analyze --no-pager | tail

# Prévisualiser la rétention avant purge (rien n'est supprimé) :
/opt/watchtower/hub/enrollment/.venv/bin/python /opt/watchtower/hub/enrollment/retention.py \
  --data-dir /opt/watchtower/hub/data --dry-run

# Moniteurs DOWN Kuma (l'acteur le fait déjà ; en direct)
# → actor.py lit /metrics Kuma (Basic auth avec la clé API, user vide)

# Vuls server : état (crash loop = config.toml manquant, cause historique)
sudo docker logs --tail 20 wt-vuls          # "Listening on 0.0.0.0:8791" attendu
curl -s http://127.0.0.1:8791/health       # "ok"
# DB CVE (~15 Go, dézippée) : téléchargée au PREMIER SCAN par le serveur
# (pas au boot), déposée sur /data, auto-refresh si > 1 h d'ancienneté
sudo du -sh /data/watchtower/vuls-data/
sudo ls -lah /data/watchtower/vuls-data/vuls.db 2>/dev/null

# Logs d'une cible dans Loki (via l'API locale 8794, timestamps ns absolus)
curl -s -G http://127.0.0.1:8794/loki/api/v1/query_range \
  --data-urlencode 'query={host="nom-de-la-cible"}' \
  --data-urlencode "start=$(( $(date +%s) - 3600 ))000000000" \
  --data-urlencode "end=$(date +%s)000000000"

# Cibles connues (tokens jamais exposés ici)
curl -s http://127.0.0.1:8790/inventory

# Bande passante : volume push récent par cible (anti-saturation)
# Les cibles ne re-poussent l'inventaire paquets QUE s'il a changé
# (empreinte locale) ; state/disk (petits) partent à chaque run de 15 min.
/opt/watchtower/hub/enrollment/.venv/bin/python /opt/watchtower/hub/report/push_stats.py \
  --data-dir /opt/watchtower/hub/data --window 3600
#   --json pour l'analyse ; sortie lisible + ⚠ si un host dépasse le seuil
#   (WATCHTOWER_PUSH_THRESHOLD_MB, défaut 10 Mo/1 h ; au-delà, l'acteur
#    ajoute une ligne « bande passante » au rapport RC)

# Revoyer un secret cible (jamais dans les logs/bot : fichier 600)
cat /root/watchtower-hub-secrets.env
```

## Mise à jour

**Hub** (action utilisateur) :

```bash
cd /opt/watchtower && sudo git pull && sudo bash deploy/hub-deploy.sh
```

Le deploy est idempotent : compose (images pinnées), venv, init Kuma,
installation des unités **+ redémarrage** d'enrollment et des 4 timers —
sans ce redémarrage, un pull qui change `hub/` laisserait l'ancien code en
mémoire et le live divergerait du repo (fix `d1e984e`).

**Cibles** : **rien à faire** — chaque cible tire son client du hub toutes
les 15 min (`watchtower-sync.timer` : `GET /client/manifest` puis, seulement
si l'empreinte (rev) a changé, téléchargement change-only des fichiers,
vérification sha256, swap atomique, suppression des fichiers sortis de
l'arbre, `/etc/watchtower/client-lastgood` conservé). Une évolution du
`client/` du repo est donc effective sur les cibles en ≤ 15 min, sans aucun
script jetable (le push-only reste intact : la cible ne fait que des GET
sortants avec son token).

Diagnostic et rollback :

```bash
# cible : timer actif + état de sync (ligne 1 = rev appliqué)
systemctl is-active watchtower-sync.timer
sudo head -1 /etc/watchtower/client-sync.state

# cible : run manuel — « client à jour (rev … ) » si rien n'a changé ;
# sinon journalise téléchargements/installations/suppressions
sudo bash /opt/watchtower/client/watchtower-sync.sh

# hub : rev de l'arbre servi (token d'une cible approuvée requis)
curl -s -H "Authorization: Bearer ${TOKEN}" \
  http://127.0.0.1:8790/client/manifest \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["rev"])'

# rollback manuel : restaure l'arbre client précédent (avant le dernier sync
# qui a changé quelque chose) ; le timer reprendra ensuite la main
sudo cp -a /etc/watchtower/client-lastgood/. /opt/watchtower/client/
```

Les données (DB Kuma, stockage Loki, DB Vuls, inventaires) sont en volumes
docker persistants + `/opt/watchtower/hub/data` : survivent au re-déploiement.

## Rétention (ne pas laisser les données s'accumuler)

Trois surfaces, trois mécanismes :

- **Loki (logs)** : `retention_period: 168h` dans `hub/loki/loki-config.yaml`
  — les chunks expirent seuls, rien à faire.
- **Historique de push `data/<host>/<type>-<ts>.json`** : chaque `/report`
  écrit un fichier horodaté **en plus** de `<type>.latest.json`. La purge est
  **au moment de l'écriture** (le handler `/report` appelle
  `retention.prune_host_history`, best effort, ne bloque jamais un push) +
  un **timer horaire** `watchtower-retention` (filet de sécurité pour les
  cibles qui ne poussent plus). Fenêtre : `WATCHTOWER_RETENTION_DAYS`
  (défaut 7 j, aligné Loki).
- **Results Vuls `/data/watchtower/vuls-data/results/`** (un fichier par scan,
  root-owned ; la DB CVE ~15 Go est dans le même dossier, sur le LV `/data`)
  : purgé par le même timer `watchtower-retention` (qui tourne root).

**Invariants** : `*.latest.json`, `_last_report.json`, `baseline.json`,
`watchtower.db` ne sont **jamais** supprimés ; la purge porte sur
l'horodatage du **nom de fichier** (UTC), pas le mtime. Le job de détection
n'écrit un `vuls-<ts>.json` qu'**uniquement si le résultat a changé**
(les fichiers vuls sont les plus volumineux).

```bash
# vérifier ce qui serait purgé (rien n'est supprimé) :
enrollment/.venv/bin/python enrollment/retention.py --data-dir data \
  --vuls-results /data/watchtower/vuls-data/results --dry-run
# forcer une purge maintenant :
systemctl start watchtower-retention
```

## Sécurité (points clés)

- **Push only** : le hub n'a aucun accès sortant vers les cibles.
- **Rien sur la cible** : pas de scanner, pas de clé SSH, pas de daemon
  vuls — seulement un collecteur (lecture seule) et Alloy. Les cibles
  restent sous gestion de l'admin réseau (sshd durci, comptes AD) : rien
  de modifié sur leur /etc/ssh, groupes ou profils.
- **Un seul point d'entrée réseau** (gateway 8792, route /loki uniquement)
  avec auth basic ; Kuma/Loki/Vuls restent en 127.0.0.1. Le serveur Vuls
  n'est jamais exposé au réseau (la détection tourne en boucle locale).
- **Tokens par cible** pour l'ingestion (rotation = re-approval).
- **Secrets hors git** : htpasswd, mots de passe Kuma/gateway, tokens cibles.
- **Pas de secret dans les backups** : les données `data/` sont de l'état,
  pas des credentials.
- En cas de compromis d'une cible : `POST /enroll/<id>/revoke` (token détruit,
  push bloqué en 401, sortie de l'inventaire) ; le push est le seul canal,
  le hub n'expose rien de plus.

## Paliers suivants (non inclus)

- **Trivy** : SCA + images (gap confirmé, section dédiée dans spec.md).
- **OpenObserve** : option dashboard 2ᵉ temps si le besoin apparaît.
