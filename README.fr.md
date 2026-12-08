# VigiCortex — guide en français

La documentation de référence est en anglais ([README.md](README.md)). Ce guide donne l'essentiel
et la procédure complète pour le cas courant : hub et clients sur le même réseau interne, accès
Internet sortant seulement, pas de DNS, connexion en SSH, et tout fait depuis le hub.

## En bref

VigiCortex surveille une petite flotte de machines Debian/Ubuntu (10 à 50). Chaque machine
**pousse** toutes les 15 minutes son inventaire (OS, noyau, paquets), ses métriques, ses partitions,
ses ports en écoute, ses conteneurs et une version **réduite** de ses logs. Le hub répond en
quelques secondes à « qui est exposé à la CVE-X ? » et « qui a tel paquet en dessous de telle
version ? », détecte les attaques visibles dans les logs, ouvre des alertes dédupliquées et vous
notifie. Hub = un processus Python + SQLite. Client = un seul fichier Python, sans dépendance.

## Sécurité, en une phrase par point

* Le hub **ne peut rien faire** sur les clients : aucun canal hub → client, aucune clé stockée.
* Un client compromis ne compromet pas le hub : données validées strictement, port d'ingestion
  séparé du portail, limites de taille et de débit.
* TLS partout : le hub a sa propre petite autorité de certification privée, les clients la vérifient.
* Le portail n'écoute que sur `127.0.0.1` du hub : on y accède par tunnel SSH, il n'est jamais exposé.
* Secrets hachés, jeton client lié à la machine (vol détecté), agent sans privilèges dans un
  service systemd durci, Docker en option seulement (équivalent root, signalé).
* Un jeton `agent` (pour votre IA) peut annoter mais jamais fermer ou rétrograder une alerte.

## Procédure complète (v1 → v2), depuis le hub

`192.0.2.10` = adresse interne du hub, à remplacer.

**0. Préparer** — se connecter au hub en `ssh` simple (**jamais `ssh -A`**) :

```bash
ssh vous@192.0.2.10
git clone -b v2 <url-du-dépôt> vigicortex-v2 && cd vigicortex-v2
nano hosts.txt      # une machine par ligne (web1 ou vous@db1:2222) ; ajoutez le hub s'il doit être surveillé
```

**1. Nettoyer les clients (v1)** — mot de passe demandé une seule fois :

```bash
client/vc-deploy cleanup-v1 --hosts-file hosts.txt --ask-pass --accept-new-host-keys          # simulation
client/vc-deploy cleanup-v1 --hosts-file hosts.txt --ask-pass --accept-new-host-keys --apply  # exécution
```

**2. Nettoyer le hub (v1)** — sauvegarde dans `/root` (données + réglages de notification
`alert.env`) ; la simulation affiche vos réglages v1 (e-mail, Matrix, ntfy) avec leur nom en v2 :

```bash
sudo deploy/cleanup/cleanup-v1.sh            # simulation
sudo deploy/cleanup/cleanup-v1.sh --apply    # taper « yes »
```

**3. Installer le hub v2** :

```bash
sudo ./deploy/install-hub.sh --preflight --tls-ip 192.0.2.10   # vérifications seules
sudo ./deploy/install-hub.sh --tls-ip 192.0.2.10               # installe, demande le mot de passe du portail
# /var trop petit ? la vérification propose une partition : ajouter par ex.  --data-dir /data/vigicortex
# --tls-ip attend une adresse IP ; un nom de machine s'ajoute avec --tls-name
sudo tar xOzf /root/vigicortex-v1-backup-*.tar.gz opt/vigicortex/hub/alert.env   # vos réglages v1
sudoedit /etc/vigicortex-hub/hub.env    # notifications, avec les noms v2 affichés par le nettoyage du hub
sudo systemctl restart vigicortex-hub
sudo vigicortex-hub check
sudo vigicortex-hub notify-test         # message de test sur chaque canal : OK / FAILED
```

`--tls-ip` crée le certificat pour l'adresse IP (pas besoin de DNS), ouvre l'ingestion TLS sur le
port 8780 (réservée au sous-réseau du hub) et garde le portail sur `127.0.0.1:8781`.
**Ouvrez le port TCP 8780 des clients vers le hub** sur le pare-feu interne.

**4. Déployer les clients** :

```bash
client/vc-deploy preflight --hosts-file hosts.txt --ask-pass   # vérifie chaque machine, ne change rien
client/vc-deploy install   --hosts-file hosts.txt --ask-pass   # installe et vérifie le premier rapport
```

Sur le hub, aucun jeton à créer : `vc-deploy` obtient lui-même un code d'enrôlement à usage unique
par machine (`sudo vigicortex-hub enroll-code`, même mot de passe). Depuis un autre ordinateur, il
faut un jeton `admin` dans `VC_ADMIN_TOKEN`.

Avant toute installation, une **vérification préalable** tourne sur chaque machine, sans rien
modifier et sans consommer de code d'enrôlement : Python ≥ 3.8, Debian/Ubuntu, systemd, **liste de
toutes les partitions** avec leur espace libre (celles qui reçoivent l'agent sont signalées ; si
tout est sur `/`, c'est `/` qui est contrôlé), **espace libre et test d'écriture réel** sur chaque
emplacement d'installation, restes de la v1, accès au hub en TLS depuis la machine, horloge. Si un
point bloque, rien n'est installé. Une machine n'est marquée `OK` qu'une fois son premier rapport
accepté par le hub.

**5. Valider** — portail depuis votre ordinateur :

```bash
ssh -L 8781:127.0.0.1:8781 vous@192.0.2.10
# puis ouvrir https://127.0.0.1:8781 (accepter une fois le certificat privé)
```

Connexion avec le compte admin créé à l'installation (après une mise à jour depuis la 2.0, l'ancien
« operator » devient ce compte admin, même mot de passe).

Port du portail : `VC_ADMIN_PORT` (8781 par défaut ; 80 possible, puis
`sudo vigicortex-update --force` qui accorde au service le seul droit d'utiliser un port < 1024).
Si le proxy ne parle à la VM qu'en HTTP : `VC_ADMIN_TLS=0`, avec obligatoirement
`VC_ADMIN_ALLOW_CIDRS` limité à l'adresse du proxy et `127.0.0.1/32` (le mot de passe circule
alors en clair entre le proxy et le hub, personne d'autre ne peut s'y connecter).

Sans tunnel, depuis le réseau interne : derrière votre HAProxy, avec un nom réservé aux adresses
internes, la liaison HAProxy → hub chiffrée et le certificat du hub vérifié. Le hub applique la même
restriction de son côté (`VC_TRUSTED_PROXIES` + `VC_ADMIN_ALLOW_CIDRS`). Exemple complet :
[deploy/haproxy.cfg.example](deploy/haproxy.cfg.example).

Toutes les machines vues il y a moins de 15 min, flux CVE Debian/Ubuntu à `ok` sur la page Status,
une trentaine d'échecs `ssh inconnu@<client>` doivent ouvrir une alerte SSH,
`client/vc-deploy check --hosts-file hosts.txt --ask-pass` tout à `ok`.

**6. Basculer `main`** une fois validé :
`git checkout main && git reset --hard v2 && git push --force-with-lease origin main`,
puis supprimer `/root/vigicortex-v1-backup-*.tar.gz`.

Détails : [docs/MIGRATION.md](docs/MIGRATION.md).

## Déployer depuis le hub : ce que ça implique

* Le mot de passe SSH/sudo tapé pour `vc-deploy` est utilisé sur le hub pendant le déploiement :
  quelqu'un qui contrôlerait déjà le hub à ce moment-là pourrait le capter — exactement comme
  n'importe quel `sudo` tapé sur le hub. Rien n'est conservé ensuite, et le hub ne peut toujours
  rien faire seul sur les clients.
* **Jamais `ssh -A` vers le hub** : root sur le hub pourrait utiliser vos clés pendant votre
  connexion (vc-deploy vous prévient).
* **`vc-deploy setup-key` est refusé sur le hub** : la clé restreinte et la clé de signature
  donneraient à qui prend le hub la main sur tous les agents. À faire depuis votre ordinateur.
* Alternative la plus stricte : lancer `vc-deploy` depuis votre ordinateur avec
  `--jump vous@192.0.2.10` ; le hub ne fait alors que relayer du SSH chiffré (voir README).

## Les logs collectés

Sans configuration : journald (ou `/var/log/auth.log`, `syslog`, `kern.log` sans journald) et
**tous** les conteneurs Docker (si l'agent a accès à Docker). Sources personnalisées par client :

```bash
sudo vc-agent logs add monappli --type file --path '/var/log/monappli/*.log' --all
sudo vc-agent logs add api --type journal --unit api.service --match 'ERROR|denied'
sudo vc-agent logs add boutique --type docker --container 'shop-*'
sudo vc-agent logs test monappli      # montre ce qui serait envoyé, n'envoie rien
```

Depuis le hub, sur une ou plusieurs machines déjà installées (format `nom:type:valeur[:regex]`) :

```bash
client/vc-deploy logs web-01 web-02 --ask-pass --log 'monappli:file:/var/log/monappli/*.log:ERROR|CRIT'
client/vc-deploy logs web-01 --ask-pass --remove-log monappli
client/vc-deploy logs web-01 --ask-pass          # liste les sources
```

ou à l'installation : `vc-deploy install … --log …`. Le portail aide aussi : page d'une machine,
*Add a log source*, qui affiche les deux commandes prêtes à copier. L'agent prévient s'il ne peut
pas lire les fichiers (il tourne sans privilège : donner l'accès avec `setfacl -m u:vigicortex:r`).
Ces sources restent configurées sur le client, par vous : le hub ne peut pas les modifier (sinon
un hub piraté pourrait faire lire n'importe quel fichier aux agents).

**Conteneurs Docker.** L'agent ne rejoint jamais le groupe `docker` (équivalent root). Il lit les
conteneurs à travers un proxy en lecture seule : `sudo vc-agent install --docker-proxy` (sur une
machine déjà enrôlée : la même commande, sans `--code`) installe celui de l'agent — utilisateur
dédié `vc-docker-proxy`, seul membre du groupe `docker`, GET uniquement sur une liste fixe de
chemins, socket Unix `/run/vigicortex-docker-proxy/docker.sock` (0660) accessible au seul groupe
`vc-docker-proxy`, dont l'agent est l'unique autre membre — ; sinon `--docker-endpoint
http://127.0.0.1:PORT` vers n'importe quel proxy existant (un port TCP local est accessible à
tous les utilisateurs de la machine). `vc-agent uninstall` le retire. Docker
rootless : pas de socket standard à relayer, utilisez le driver journald pour les conteneurs.

## Mettre à jour les agents

```bash
cd <dossier du dépôt sur le hub> && client/vc-deploy upgrade --ask-pass
```

Sans liste de machines, `upgrade`, `check`, `status` et `run` visent **toutes les machines
enrôlées dans le hub** (y compris celles ajoutées depuis le portail) : plus besoin de tenir
`hosts.txt` à jour, il ne sert qu'à installer de nouvelles machines. `sudo vigicortex-hub hosts`
affiche cette liste. `--user NOM` pour un autre compte SSH.

## Mettre à jour le hub

```bash
sudo vigicortex-update
```

Récupère les nouveautés du dépôt (affiche les changements), puis relance l'installation avec les
options déjà utilisées (adresse et nom TLS, dossier de données) : réglages et données conservés,
base migrée, service redémarré et vérifié. Rien de nouveau : il le dit et s'arrête (`--force` pour
réinstaller quand même).

## Le portail

* **Comptes** (page *Accounts*, réservée aux admins) : trois rôles. **viewer** voit tout sans rien
  changer ; **operator** acquitte, met en sourdine, résout, annote, ajoute des machines et gère les
  requêtes permanentes ; **admin** gère en plus les comptes, les jetons d'API et la révocation des
  machines. Chacun change son mot de passe dans *My account*. Une session dure 12 h sans activité
  (7 jours au plus) et se ferme à la déconnexion, au changement de mot de passe ou à la
  désactivation du compte. Plus personne ne peut se connecter : `sudo vigicortex-hub set-password`
  sur le hub (ou `sudo vigicortex-hub user passwd <nom>`).
* **Double authentification** (*My account*) : **application d'authentification** (scanner le QR
  code avec Google/Microsoft Authenticator, FreeOTP, Aegis, 1Password, Bitwarden…) ou **code reçu
  par e-mail** (utilise le SMTP du hub). Dix codes de secours à usage unique sont donnés à
  l'activation. Un code d'application ne sert qu'une fois ; un code e-mail vaut 10 minutes ; 5
  erreurs annulent la connexion. `VC_REQUIRE_2FA=1` dans `hub.env` la rend obligatoire : un compte
  sans 2FA ne peut alors que la configurer. Téléphone perdu : un admin la réinitialise (page
  *Accounts*, ou `sudo vigicortex-hub user reset-2fa <nom>`). Les scripts utilisent des jetons
  d'API : l'authentification « basic » est refusée aux comptes avec 2FA.
* **Ajouter une machine** (*Add a host*) : vous tapez son nom, le portail affiche **une commande à
  coller dans une session SSH sur cette machine**. Elle télécharge la CA et l'agent depuis le hub,
  vérifie leurs empreintes SHA-256 inscrites dans la commande, lance la vérification préalable,
  installe, enrôle avec un code à usage unique et vérifie le premier rapport. Le hub ne se connecte
  jamais à vos machines : il n'a aucun accès SSH ni root sur elles, volontairement (un hub piraté
  ne doit pas donner vos machines). Cette commande fait confiance au hub au moment de
  l'installation, comme `vc-deploy` lancé depuis le hub ; les agents déjà installés ne prennent
  jamais rien au hub. Pour plusieurs machines : `client/vc-deploy install` (sans jeton depuis le hub).
* **Alertes** : filtres, sélection multiple (acquitter, sourdine 7 jours, résoudre). *Resolve*
  n'est proposé que pour les alertes qui ne se ferment pas seules (logs, sécurité) : une alerte de
  logs résolue ne revient que si de nouveaux événements arrivent. Une alerte CVE, disque ou service
  se ferme seule quand la cause disparaît : acquittez-la (elle ne revient que si elle s'aggrave) ou
  mettez-la en sourdine.
* **Documentation** (menu) : les procédures, toutes les commandes, l'emplacement des fichiers et
  les principaux réglages ; pour les admins, les valeurs réelles de ce hub (chemins, ports,
  listes d'accès, canaux).
* **Logs d'une machine** (page de la machine, *open the logs*) : chaque source avec le nombre de
  lignes **lues** au dernier rapport (une source silencieuse mais vivante y apparaît ; un conteneur
  absent n'est pas collecté), puis les événements envoyés, filtrables par source, niveau, période
  et texte. Une alerte « collection » signale ce qui n'est pas collecté (Docker inaccessible ou
  rootless, fichier illisible).
* **Flotte** : adresse de chaque machine (celle d'où le hub a reçu le dernier rapport), état,
  système, alertes, mises à jour de sécurité, disque, mémoire, charge.

## Au quotidien

* Portail (tunnel SSH ou HAProxy interne) : voir ci-dessus.
* CLI sur le hub : `export VC_URL=https://127.0.0.1:8781 VC_CA=/etc/vigicortex-hub/ca.pem VC_TOKEN=vca_...`
  puis `vcctl cve CVE-2024-6387`, `vcctl pkg 'openssl<3.0.11'`, `vcctl findings --min-severity high`.
* Votre agent IA (Hermes ou autre) : voir « Alertes analysées par Hermes » ci-dessous.
* Certificat : valable 5 ans ; le hub prévient 30 jours avant ;
  `sudo deploy/make-tls.sh --renew --ip 192.0.2.10 && sudo systemctl restart vigicortex-hub`
  (même autorité, rien à changer sur les clients).

## Alertes analysées par Hermes

Avec `VC_AGENT_ALERTS=1` dans `/etc/vigicortex-hub/hub.env`, vous recevez l'**analyse d'Hermes**
plutôt que des alertes brutes :

1. le hub retient chaque nouvelle alerte grave ou critique pendant un délai de grâce
   (5 min pour une critique, 15 min sinon) ;
2. Hermes interroge `vcctl agent pending` toutes les 1 à 2 minutes, récupère le contexte
   (machine, logs, exposition CVE) et envoie son analyse avec
   `vcctl agent notify "<titre>" - --findings <ids>` ;
3. le hub l'envoie sur ntfy et par e-mail, avec en dessous un bloc de faits qu'Hermes ne peut pas
   modifier ; la priorité ntfy est celle de l'alerte la plus grave, pas celle choisie par Hermes ;
4. sans analyse à temps, le hub envoie l'alerte brute lui-même ; si Hermes se tait plus d'une
   heure, une alerte « agent silencieux » apparaît.

Hermes n'a besoin que d'un jeton (`sudo vigicortex-hub token --label hermes --scope agent`) : les
identifiants SMTP et ntfy restent sur le hub. Il ne peut ni fermer, ni rétrograder, ni retarder une
alerte au-delà du délai. Guide complet, boucle et instructions à donner à Hermes :
[docs/AGENT.md](docs/AGENT.md).

## Pour aller plus loin

[SECURITY.md](SECURITY.md) · [docs/DESIGN.md](docs/DESIGN.md) · [docs/OPERATIONS.md](docs/OPERATIONS.md)
· [docs/SPEC.md](docs/SPEC.md) · [docs/AUDIT.md](docs/AUDIT.md)
