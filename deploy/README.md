# Watchtower — déploiement du hub

Le hub tourne sur la VM Hermes IGBMC (2 CPU / 8 Go / 59 Go). Périmètre **pro/IGBMC uniquement**.

## Architecture (rappel)

```
 CIBLES IGBMC (labo)                 HUB (VM Hermes)
 ┌─────────────────────┐   push    ┌──────────────────────────────────┐
 │ collect.sh (cron)   │ ────────► │ 8790 enrollment (token/cible)    │
 │  - état services    │           │ 8792 gateway nginx (auth basic)  │
 │  - scan vuls (brut) │ ────────► │   /vuls  → wt-vuls (127.0.0.1)   │
 │ Alloy (logs)        │ ────────► │   /loki  → wt-loki (127.0.0.1)   │
 │ (journal/fichiers/  │           │ Kuma 8793 · Loki 8794 · Vuls 8791│
 │  containers docker) │           │ (hub-local uniquement)           │
 └─────────────────────┘           │ data/ : inventaires + scans      │
                                   │ digest horaire → baseline        │
                                   │ Hermes : acteur = rapport FR     │
                                   └──────────────────────────────────┘
```

**Modèle d'accès = PUSH** : le hub n'a **aucun** credential vers les cibles.
Chaque cible pousse son état ; l'ingestion est authentifiée par un token
délivré à l'approbation. La gateway (SEUL point d'entrée réseau) est
protégée par HTTP basic (1 seul jeu de credentials, généré au déploiement).

## Ports

| Port  | Service                | Exposition                     |
|-------|------------------------|--------------------------------|
| 8790  | enrollment / ingestion | réseau labo (token par cible)  |
| 8792  | gateway (vuls + loki)  | réseau labo (auth basic)       |
| 8793  | Kuma                   | 127.0.0.1 uniquement           |
| 8794  | Loki                   | 127.0.0.1 uniquement           |
| 8791  | Vuls server            | 127.0.0.1 uniquement           |

## Préparation de la VM (disque)

Le hub exige **≥ 60 Go de disque** : la DB CVE Vuls pèse **15 Go réels**
(mesuré en E2E), plus Loki, Kuma, images docker, Hermes et le code.
Une VM de 26 Go ne rentre pas, même après réorganisation LVM.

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
8. installe les unités systemd (enrollment + digest horaire)
9. smoke tests de bout en bout (8790, gateway 401, loki, kuma, systemd)

**Au 1ᵉʳ run uniquement** : la DB CVE Vuls (~15 Go) est téléchargée
automatiquement par le conteneur `wt-vuls` depuis
`ghcr.io/vulsio/vuls-nightly-db` (rafraîchie ≤ 6 h). Le service est healthy
pendant le téléchargement ; les scans fonctionnent une fois la DB prête
(vérifier `docker logs wt-vuls`).

## Secrets

Tout est dans `/root/watchtower-hub-secrets.env` (mode 600) :

- `WT_KUMA_PASSWORD` — compte admin Kuma (UI locale 8793)
- `WATCHTOWER_HUB` / `WATCHTOWER_VULS_URL` / `WATCHTOWER_LOKI_URL`
  — URLs hub pour les cibles
- `WATCHTOWER_VULS_USER/PASS` + `WATCHTOWER_LOKI_USER/PASS`
  — credentials gateway (à transmettre aux cibles à l'enrollment)

La clé API Kuma « digest » est imprimée par `kuma-init.py` lors du 1ᵉʳ run
— à stocker dans l'env de Hermes (`WT_KUMA_API_KEY`) pour l'acteur.

## Ajouter une cible (enrollment)

Sur la **cible** (VM IGBMC, user du groupe docker pour les containers) :

```bash
export $(grep -v '^#' /root/watchtower-hub-secrets.env \
  | grep -E 'WATCHTOWER_(HUB|VULS|LOKI)' | xargs)
bash client/watchtower-enroll.sh
```

Le script détecte l'OS/services/containers/logs, propose une sélection
interactive (opt-in vuls scanner + opt-in Alloy log shipper), envoie la
demande au hub et attend l'approbation (le token est délivré ensuite).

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
(mode 600) et pousse son inventaire OS. Le collecteur (cron systemd sur la
cible) pousse ensuite état + vulns ; Alloy pousse les logs.

## Rapports & alertes (Hermes)

L'acteur croise digest + Kuma et produit un rapport **FR** prêt pour Telegram :

```bash
cd /opt/watchtower/hub
enrollment/.venv/bin/python report/actor.py report \
  --data-dir data \
  --kuma-url http://127.0.0.1:8793 --kuma-key "$WT_KUMA_API_KEY"
```

- Un run = un rapport + persistance de la baseline (idempotent pour un cron).
- Le digest horaire (timer systemd) rafraîchit `data/_last_report.json`.
- Les seuils de fréquence/destinataires d'alerte sont **à trancher**
  (cron quotidien ? qui prévenir ?) — voir spec.md.

## Ops courantes (Hermes du hub)

```bash
# État du stack (4 conteneurs + 2 services systemd)
docker ps --filter name=wt-
systemctl is-active watchtower-enrollment watchtower-digest.timer

# Dernier rapport digest (baseline) + rapport FR de l'acteur
cat /opt/watchtower/hub/data/_last_report.json
/opt/watchtower/hub/enrollment/.venv/bin/python /opt/watchtower/hub/report/actor.py \
  report --data-dir /opt/watchtower/hub/data \
  --kuma-url http://127.0.0.1:8793 --kuma-key "$WT_KUMA_API_KEY"

# Moniteurs DOWN Kuma (l'acteur le fait déjà ; en direct)
# → actor.py lit /metrics Kuma (Basic auth avec la clé API, user vide)

# Logs d'une cible dans Loki (via l'API locale 8794, timestamps ns absolus)
curl -s -G http://127.0.0.1:8794/loki/api/v1/query_range \
  --data-urlencode 'query={host="nom-de-la-cible"}' \
  --data-urlencode "start=$(( $(date +%s) - 3600 ))000000000" \
  --data-urlencode "end=$(date +%s)000000000"

# Cibles connues (tokens jamais exposés ici)
curl -s http://127.0.0.1:8790/inventory

# Revoyer un secret cible (jamais dans les logs/bot : fichier 600)
cat /root/watchtower-hub-secrets.env
```

## Mise à jour

```bash
sudo bash deploy/hub-deploy.sh     # git pull + compose up + enable
```

Les données (DB Kuma, stockage Loki, DB Vuls, inventaires) sont en volumes
docker persistants + `/opt/watchtower/hub/data` : survivent au re-déploiement.

## Sécurité (points clés)

- **Push only** : le hub n'a aucun accès sortant vers les cibles.
- **Un seul point d'entrée réseau** (gateway 8792) avec auth basic ;
  Kuma/Loki/Vuls restent en 127.0.0.1.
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
