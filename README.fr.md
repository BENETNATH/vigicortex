# VigiCortex

**Savoir lesquels de vos serveurs sont exposés quand une CVE sort, sans déployer de SIEM.**

VigiCortex est un petit outil de supervision de sécurité, auto-hébergé, pour un parc de machines
Debian et Ubuntu (typiquement 10 à 50 VM). Sur chaque machine, un agent léger envoie toutes les
15 minutes la liste de ses paquets, son état de santé et un résumé de ses logs à un hub central.
Le hub répond à des questions comme *« qui est exposé à CVE-2024-6387 ? »* ou *« qui a encore
openssl < 3.0.11 ? »*, repère les attaques dans les logs et vous prévient.

Le hub est un seul processus Python avec SQLite ; l'agent est un unique fichier Python sans
dépendance.

La documentation complète est en anglais : [README.md](README.md) et le dossier [docs/](docs/).

## Ce qu'il fait

- **Exposition aux CVE** à partir des inventaires de paquets, via le Debian Security Tracker et les
  données OVAL d'Ubuntu, mis à jour toutes les 6 heures. Un système qu'il ne sait pas évaluer est
  signalé « non pris en charge », jamais « sain ».
- **Requêtes sur les paquets** (`openssl<3.0.11`), utiles avant même la publication des bulletins.
- **Requêtes permanentes** (« watches ») réévaluées toutes les 15 minutes.
- **Attaques dans les logs** : force brute SSH, connexion réussie *après* une force brute
  (critique), échecs sudo/su, OOM, plantages, erreurs disque, services en échec, scanners web.
- **Santé des machines** : machine muette, disque plein, redémarrage requis, nouveau port ouvert,
  conteneur instable.
- **Une boîte de réception** dédupliquée (acquitter, mettre en sourdine, résoudre, annoter), avec
  journal d'audit ; les problèmes se ferment seuls quand leur cause disparaît.
- **Notifications** ntfy, e-mail, Matrix, webhook signé, et un résumé quotidien.
- **Portail, ligne de commande et API** : comptes avec rôles et double authentification, `vcctl`,
  API REST utilisable par un agent IA (qui peut commenter, jamais faire taire une alerte).

## Sécurité en bref

Les machines envoient, le hub écoute : il n'a aucun moyen de se connecter à elles (ni clé SSH,
ni commande, ni envoi de configuration ou de code). Un hub compromis peut vous mentir, pas
atteindre vos serveurs. Les logs bruts restent sur les machines. Détails : [SECURITY.md](SECURITY.md).

## Démarrage rapide

Hub sur Debian 12+ ou Ubuntu 22.04+ (Python 3.10+, ~256 Mo de RAM) ; clients Debian 11 à 13 ou
Ubuntu 20.04 à 24.04. Sur un réseau interne sans DNS (`192.0.2.10` = adresse du hub) :

```bash
git clone https://github.com/BENETNATH/vigicortex.git && cd vigicortex
sudo ./deploy/install-hub.sh --preflight --tls-ip 192.0.2.10   # vérifications seules
sudo ./deploy/install-hub.sh --tls-ip 192.0.2.10
```

Ajouter des machines depuis le hub :

```bash
printf 'web1\nadmin@db1:2222\n' > hosts.txt
client/vc-deploy preflight --hosts-file hosts.txt --ask-pass --accept-new-host-keys
client/vc-deploy install   --hosts-file hosts.txt --ask-pass
```

Ou, pour une seule machine : portail → **Add a host**, puis coller la commande affichée sur la
machine.

Le portail s'ouvre par un tunnel SSH (`ssh -L 8781:127.0.0.1:8781 vous@192.0.2.10`, puis
`https://127.0.0.1:8781`) ou derrière votre reverse proxy interne. Notifications à régler dans
`/etc/vigicortex-hub/hub.env`, puis `sudo vigicortex-hub check` et
`sudo vigicortex-hub notify-test`. Tout le reste : [guide d'installation](docs/INSTALL.md).

## Limites

Clients Debian et Ubuntu uniquement ; réponses aussi fraîches que le dernier rapport (15 minutes
au plus) ; le contenu des conteneurs n'est pas comparé aux flux de vulnérabilités ; pas de
recherche dans les logs. Projet maintenu par une personne, licence MIT.
