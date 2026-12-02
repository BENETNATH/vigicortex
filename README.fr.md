# VigiCortex — guide de démarrage (français)

La documentation de référence est en anglais ([README.md](README.md)). Ce guide résume
l'essentiel pour installer et utiliser VigiCortex v2.

## En bref

VigiCortex surveille une petite flotte de machines Debian/Ubuntu (10 à 50). Chaque machine
**pousse** toutes les 15 minutes son inventaire (OS, noyau, paquets), ses métriques, ses ports en
écoute, ses conteneurs et une version **réduite** de ses logs. Le hub répond en quelques secondes
à « qui est exposé à la CVE-X ? » et « qui a tel paquet en dessous de telle version ? », détecte les
attaques visibles dans les logs, ouvre des alertes dédupliquées et vous notifie.

Hub = un processus Python + SQLite. Client = un seul fichier Python, sans dépendance.

## Sécurité, en une phrase par point

* Le hub **ne peut rien faire** sur les clients : aucun canal hub → client, aucune clé SSH sur le hub.
* Un client compromis ne compromet pas le hub : données validées strictement, port d'ingestion
  séparé du portail, limites de taille et de débit.
* Le code de l'agent vient de **votre** copie du dépôt (via `vc-deploy`), jamais du hub ; les mises
  à jour par la clé restreinte doivent être signées par votre clé.
* Secrets hachés, TLS obligatoire, jeton client lié à la machine (vol détecté), agent sans
  privilèges dans un service systemd durci, Docker en option seulement (équivalent root, signalé).
* Les textes venant des clients sont marqués « non fiables » pour qu'un agent IA ne les prenne pas
  pour des instructions ; un jeton `agent` peut annoter mais jamais fermer ou rétrograder une alerte.

## Installer le hub

```bash
git clone -b v2 <url-du-dépôt> vigicortex && cd vigicortex
sudo ./deploy/install-hub.sh --preflight   # vérifie espace disque, mémoire, ports, systemd, restes v1
sudo ./deploy/install-hub.sh            # crée l'utilisateur, le service, demande le mot de passe du portail
sudoedit /etc/vigicortex/hub.env        # VC_PUBLIC_URL, notifications (ntfy, mail, webhook)
sudo systemctl restart vigicortex-hub
```

Mettre un reverse proxy TLS devant (exemple Caddy : `deploy/Caddyfile.example`) : un nom pour les
clients (port 8780), un nom pour vous (portail et API, port 8781, idéalement restreint à votre
réseau d'administration).

Jeton pour déployer les clients : `sudo vigicortex-hub token --label deploy --scope admin`.

## Déployer les clients depuis votre poste

À lancer depuis **votre poste**, pas depuis le hub (le hub ne doit jamais voir vos identifiants).

```bash
export VC_ADMIN_URL=https://hub-admin.example.org VC_ADMIN_TOKEN=vca_... VC_INGEST_URL=https://hub.example.org
client/vc-deploy install --hosts-file hosts.txt --ask-pass
```

Avant toute installation, une **vérification préalable** tourne sur chaque machine, sans rien
modifier et sans consommer de code d'enrôlement : Python ≥ 3.8, Debian/Ubuntu, systemd,
**liste de toutes les partitions** avec leur espace libre (alerte au-delà de 90 %, celles qui
reçoivent l'agent sont signalées ; si tout est sur `/`, c'est `/` qui est contrôlé),
**espace libre (≥ 5 Mo) et test d'écriture réel** sur chaque emplacement d'installation, restes de
la v1, syntaxe des options, accès au hub en TLS depuis la machine, décalage d'horloge. Le
répertoire temporaire d'envoi est le premier endroit avec assez de place parmi `/tmp`, `/var/tmp`,
`/dev/shm`, votre dossier personnel, puis n'importe quelle autre partition accessible en écriture ;
si aucun ne convient, toutes les partitions sont affichées avec leur espace libre.
Si un point bloque, rien n'est installé. L'installation n'affiche `OK` qu'une fois le premier
rapport accepté par le hub. `vc-deploy preflight --hosts-file hosts.txt --ask-pass` lance
uniquement ces vérifications.

Le mot de passe SSH/sudo est demandé **une seule fois** pour toute la liste. Autres commandes :
`check`, `status`, `run`, `upgrade`, `uninstall`, `cleanup-v1 [--apply]`, `setup-key`
(clé restreinte optionnelle : commande forcée, sudo limité à un seul programme, mises à jour
signées ; ensuite `--restricted` sans mot de passe).

## Les logs collectés

Sans configuration : journald (ou `/var/log/auth.log`, `syslog`, `kern.log` sans journald) et
**tous** les conteneurs Docker (si l'agent a accès à Docker). Sources personnalisées par client,
pour les applications en service ou qui écrivent leurs propres fichiers :

```bash
sudo vc-agent logs add monappli --type file --path '/var/log/monappli/*.log' --all
sudo vc-agent logs add api --type journal --unit api.service --match 'ERROR|denied'
sudo vc-agent logs add boutique --type docker --container 'shop-*'
sudo vc-agent logs test monappli      # montre ce qui serait envoyé, n'envoie rien
```

ou à l'installation : `vc-deploy install … --log monappli:file:/var/log/monappli/*.log`.
Ces sources sont configurées sur le client uniquement : le hub ne peut pas les modifier.

## Au quotidien

* Portail : flotte, hôte, alertes (acquitter, mettre en sourdine, résoudre), recherche CVE/paquet,
  requêtes permanentes (« watches »), enrôlement, digests, état du hub.
* CLI : `vcctl cve CVE-2024-6387`, `vcctl pkg 'openssl<3.0.11'`, `vcctl findings --min-severity high`,
  `vcctl watch add …`, `vcctl ack 42 --note "corrigé"`.
* Votre agent IA (Hermes ou autre) : jeton de portée `agent`, `vcctl` ou l'API REST.

## Migration depuis la v1

Voir [docs/MIGRATION.md](docs/MIGRATION.md) : nettoyage des clients puis du hub (simulation par
défaut, sauvegarde, `operator.env` conservé), installation v2, enrôlement, checklist de
validation, puis bascule de `main` sur `v2`.

## Pour aller plus loin

[SECURITY.md](SECURITY.md) · [docs/DESIGN.md](docs/DESIGN.md) · [docs/OPERATIONS.md](docs/OPERATIONS.md)
· [docs/SPEC.md](docs/SPEC.md) · [docs/AUDIT.md](docs/AUDIT.md)
