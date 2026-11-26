# VigiCortex — hub de supervision & sécurité

Supervision (état des services, espace disque, logs) et sécurité
(détection CVE) d'un parc de VMs (les cibles), centralisée sur une VM « hub ».
Trois propriétés fondamentales :

- **Push only** — les cibles pousent leurs données vers le hub ; le hub ne
  détient **aucun** credential vers les cibles et ne les atteint jamais.
- **Rien de sensible sur une cible** — aucun scanner, aucune clé SSH, aucun
  accès (même local) : la cible pousse de l'inventaire et de l'état en
  lecture seule. Les VMs restent sous gestion de l'admin réseau (sshd durci,
  comptes AD) — rien n'est modifié de leur côté.
- **Une seule interface : l'agent (CLI + email)** — les alertes partent **par email**
  (SMTP), Matrix en repli (D21). Pas de dashboard web.

Le [runbook d'exploitation](deploy/README.md) (déploiement, cibles, ops,
rétention, sécurité) est le document de référence pour l'administration
quotidienne. Ce README explique l'architecture et **pourquoi chaque choix
a été fait**.

---

## Ce que le hub fait, et ce que les cibles poussent

**En une phrase** : le hub est un centre de supervision + de sécurité des
cibles (VMs isolées). Chaque cible **pousse** son état (lecture seule) vers le hub ;
le hub ne détient aucun moyen de les atteindre. Le hub croise ces inventaires
avec les bases de données de sécurité, **détecte les CVEs actionnables**,
analyse les logs, et **prévient par email** quand il y a un risque nouveau ou
une dégradation. Il n'y a pas de dashboard : l'agent (CLI + email) est
l'interface opérateur unique.

**Ce que chaque cible pousse** (collecteur systemd, 15 min, token par cible —
tout est *change-only* sauf les métriques volatiles, pour tenir la bande
passante ~à 0) :

| Quoi | Contenu poussé | Cadence | Pousé quand |
|---|---|---|---|
| **Services** | état up/down des services sélectionnés (systemd, lecture seule) | 15 min | si l'état a changé |
| **Paquets** | inventaire des paquets installés (`dpkg-query`) + OS (id, version, kernel, arch) — c'est la donnée qui pilote la détection CVE | 15 min | si l'inventaire a changé |
| **Disques** | occupation des partitions (`df -P`, en %) | 15 min | si l'occupation a changé |
| **Métriques** | charge, mémoire, nb cœurs, reboot-requis (~200 octets) | **chaque run** | toujours (la charge est volatile) |
| **Drift** | ports ouverts, containers docker | 15 min | si le contenu a changé |
| **Logs** | journal systemd, fichiers applicatifs, logs containers (Grafana Alloy) | continu | en continu (Loki, rétention 7 j) |
| **OS** | inventaire initial (baseline) | 1× | à l'approbation |

**Ce que le hub en fait** :
- **Détection CVE — moteur natif (D25)** : le hub croise l'inventaire
  `packages` de chaque cible avec les données focalisées de sécurité
  (**Security Tracker Debian** + **OVAL Ubuntu**, refreshées quotidiennement
  par `vigicortex-vulns-data-refresh`) et compare les versions par *vercmp*
  de suite. Résultat trié : `update-available` (mise à jour réellement
  dispo), `fixed`, `unfixable`, `undetermined`. Côté cible : 0 scanner, 0 DB.
- **Analyse structurée** (15 min) : triage CVE Debian-aware, signaux sécurité
  dans les logs (bruteforce SSH, sudo, auth fail, ENOSPC…), fraîcheur des
  pushes, santé des sondes hub → `data/analysis/latest.json`.
- **Digest** (horaire) : diff par cible (nouveaux risques / escalades /
  levées) + baseline.
- **Alertes** (15 min) : nouveaux CVE, disques au-dessus des seuils,
  charge/mémoire/swap au-dessus des seuils (D26) → **email** (repli Matrix).
- **Rapport** (quotidien) : état des lieux par email.

---

## Architecture

```
  CIBLES (VMs isolées, admin réseau)
  ┌─────────────────────────────────────────────┐
  │ utilisateur normal + UN SEUL sudo          │
  │                                             │
  │ vigicortex-collect.sh  ◄── timer systemd    │  toutes les 15 min
  │   état services · inventaire dpkg · disques │  (Persistent=true)
  │ Grafana Alloy (logs: journal, fichiers,    │  logs en continu
  │   containers)                              │
  │                                             │
  │ /etc/vigicortex/agent.conf (mode 600)      │
  │   HUB · HOSTNAME · TOKEN · LOKI_*          │
  └──────────────┬──────────────────────────────┘
                 │ POUSSÉ uniquement (HTTP, token par cible)
                 ▼
  HUB (192.0.2.10)
  ┌──────────────────────────────────────────────────────────────────┐
  │ 8790  enrollment / ingestion    │ réseau local, token par cible  │
  │ 8792  gateway nginx (route      │ réseau local, auth basic        │
  │         /loki UNIQUE)           │                               │
  │ 8794  Loki (logs, rétention 7 j)│ 127.0.0.1 uniquement           │
  │  (serveur Vuls retiré — CVE : moteur natif, timer ci-dessous)    │
  │                                                                          │
  │ timers systemd :                                                        │
  │   vigicortex-digest        horaire → digest de l'état + baseline        │
  │   vigicortex-vulns-detect  15 min  → inventaire → match natif (ST+OVAL) │
  │   vigicortex-vulns-data-refresh 24 h → refresh données CVE (ST + OVAL)  │
  │   vigicortex-analyze       15 min  → analyse structurée (triage CVE,   │
  │                                       signaux logs, fraîcheur)        │
  │   vigicortex-retention     horaire → purge 7 j (historique) + N≈5 snap │
  │   vigicortex-alert         15 min  → CVE : alerte email (repli Matrix) │
  │   vigicortex-disk-alert    15 min  → disques : seuil + levées (email)  │
  │   vigicortex-report-mail   quotidien → état des lieux par email        │
  │                                                                          │
  │ /opt/vigicortex/hub/data/<host>/  : *.latest.json + historique horodaté │
  │ /opt/vigicortex/hub/data/analysis/ : latest.json (analyse structurée)   │
  │ /opt/vigicortex/hub/data/_cve/     : caches ST + OVAL compacts (16 Mo + │
  │                                       ~2 Mo/release)                    │
  └──────────────────────────────┬───────────────────────────────────────────┘
                                 │ lecture (digest + analyse hub)
                                 ▼
  AGENT (supervision, CLI + email)
  alertes FR : nouveaux risques · disques au-dessus des seuils ·
  moniteurs DOWN · levées — envoyées par email (SMTP, repli Matrix)
```

### Ce qui tourne où

| Côté | Composant | Rôle |
|---|---|---|
| Cible | `vigicortex-collect.sh` (timer 15 min) | Pousse état des services sélectionnés, inventaire de paquets (`dpkg -l`, lecture seule, sans root), occupation des partitions (`df -P`), métriques (load / mémoire / swap) et dérive (ports écoutants, containers docker) — tout arrive en un seul POST `/report` par flux |
| Cible | Grafana Alloy (service systemd) | Pousse les logs (journal, fichiers, containers docker) vers le Loki du hub |
| Hub | `enrollment` (FastAPI, 8790) | Enregistrement des cibles, approbation opérateur, tokens, ingestion `/report` |
| Hub | gateway nginx (8792) | Seule route réseau : `/loki` → Loki local, auth basic |
| Hub | Loki | Logs des cibles, rétention 7 jours |
| Hub | `vulns/detect.py` (timer 15 min) | **Match natif CVE** : croise l'inventaire dpkg poussé par la cible avec les données focalisées (Security Tracker Debian + OVAL Ubuntu), compare par *vercmp* de suite, stocke `vuls.latest.json` trié (update-available / fixed / unfixable / undetermined). Zéro scanner côté cible. |
| Hub | `vulns/detect.py --refresh` (timer 24 h) | Refresh des données CVE par source (ST + OVAL par codename, `max_age` ~24 h) ; un fetch mort garde le cache existant. |
| Hub | `digest/digest.py` (timer horaire) | Croise les derniers rapports par cible (état, vulns, disques) + les partitions du hub lui-même, produit un diff (nouveaux / escalades / levées) et un résumé |
| Hub | `analysis/analyze.py` (timer 15 min) | Analyse structurée du rapport de chaque cible : **triage CVE Debian-aware** (sépare « mise à jour réellement dispo » du bruit scanner : déjà corrigé, non-backporté, fix en release supérieure), **signaux sécurité dans les logs** (bruteforce SSH, sudo, auth fail, ENOSPC… avec verdicts calibrés pour les fenêtres 4 h / 24 h et l'activité du parc), **fraîcheur des données** (âge des pushes), santé des sondes hub. Sortie `data/analysis/latest.json` + `previous.json` (diffs entre runs) |
| Hub | `report/actor.py` | Interprète le diff + la santé hub (analyse) et rédige le rapport français |
| Hub | `report/query.py` | Répond à « qui est touché par CVE-X ? » : scan local + croisement OSV × inventaires + EPSS |
| Hub | `alert/pending_health.py` | Chien de garde de la chaîne d'alerte : signale les alertes en pending (> 1 h) ou perdues (> 24 h) |
| Hub | `report/push_stats.py` | Surveille le volume push par cible (fenêtre glissante) ; ligne « bande passante » au rapport si le seuil est dépassé |
| Hub | `retention` (timer horaire) | Purge l'historique de push (> 7 j) **et borne les snapshots CVE `vuls-<ts>.json` à N≈5 par cible** (change-only) ; les `.latest.json` et la baseline ne sont jamais purgés |
| Agent | supervision (CLI + email) | Fait tourner l'acteur ; veille + rapports riches (dialogue opérateur : CLI) |

### Flux de données

| Type | Source | Cadence | Stockage (hub) | Consommé par |
|---|---|---|---|---|
| `os` | enrollment (inventaire initial) | 1× à l'approbation | `os.latest.json` | digest (baseline) |
| `state` | collecteur cible | 15 min | `state.latest.json` | digest |
| `packages` | collecteur cible (dpkg-query) | 15 min (**push seulement si l'inventaire a changé**) | `packages.latest.json` | detect.py → match natif |
| `disk` | collecteur cible (df) | 15 min | `disk.latest.json` | digest (seuils) |
| `metrics` | collecteur cible (load / mémoire / swap / reboot-requis) | 15 min (**poussé à chaque run** — la charge est volatile, un change-only masquerait les pics) | `metrics.latest.json` | digest (charge / mémoire / swap, D26) + disk-alert (fraîcheur : cible muète > 1 h ni alertée ni levée) |
| `ports` | collecteur cible (ss, ports écoutants) | 15 min (**push seulement si le contenu a changé**) | `ports.latest.json` | — (stocké, non consommé : analyse/alerte = back-log explicite) |
| `containers` | collecteur cible (docker ps, ce qui tourne) | 15 min (**push seulement si le contenu a changé**) | `containers.latest.json` | — (stocké, non consommé : entrée du futur palier Trivy D15 ; analyse/alerte = back-log) |
| `cve` | detect.py (**match natif** ST + OVAL, vercmp par suite) | 15 min | `vuls.latest.json` (+ snapshot change-only, N≈5) | digest, analyseur |
| `cve-data` | Security Tracker Debian + OVAL Ubuntu (refresh par source) | 24 h | `data/_cve/` (caches compacts, ~16 Mo + ~2 Mo/release) | detect.py |
| `analysis` | analyseur (hub) | 15 min | `data/analysis/latest.json` (+ `previous.json`) | veille / acteur (lecture directe) |
| logs | Alloy | continu | Loki (rétention 7 j) | analyseur (signaux sécurité) / requêtes manuelles |

Tous les flux du collecteur (state, packages, disk, metrics, ports,
containers) arrivent au hub en **POST `/report`** (bearer token de la cible
approuvée, TLS vérifié contre la CA du hub), stockés dans
`data/<host>/<type>.latest.json` — le hub n'initie jamais de connexion vers
la cible (push uniquement).

---

## Modèle d'alerte

Le digest compare chaque run au run précédent (baseline) et ne produit des
**diffs** que pour : nouveau risque, **escalade** (ex. high → critical),
nouvelle alerte disque (franchissement de seuil), et **levée** (retour sous
le seuil / risque disparu). Le premier run sur une cible = baseline, sans
rebram.

- **Disques** — cibles ET hub : seuils `VIGICORTEX_DISK_WARN_PCT` (85 %) et
  `VIGICORTEX_DISK_CRIT_PCT` (95 %). L'alerte part **au franchissement**,
  pas à chaque run tant que le niveau ne change pas.
- **Charge / mémoire / swap** — cibles ET hub (D26) : load15 ≥
  `VIGICORTEX_LOAD_WARN_FACTOR` (2) × nproc (warn) / `…_CRIT_FACTOR` (4) ×
  nproc (critical), mémoire ≥ 90/95 %, swap ≥ 50/90 %. Même mécanique de
  franchissement/levée que les disques ; une cible muette (metrics > 1 h)
  n'est ni alertée ni levée — le silence est tranché par la ligne `push:`
  de la veille.
- **CVE** — nouveaux risques critical/high par cible, niveau par package.
- **Santé hub** — l'analyseur 15 min sonde loki/enrollment/gateway + fraîcheur
  des caches CVE (ST + OVAL, max_age 24 h) (D22 : remplace les moniteurs Kuma,
  retirés ; D25 : la sonde Vuls est remplacée par la fraîcheur des caches) ;
  l'acteur rend les briques dégradées.
- **État services** — transitions up → down (et retour).

L'acteur rédige le rapport FR (sections par cible + « Hub de supervision »)
et l'envoi part **par email** (SMTP) — Matrix en repli si l'email est indisponible.

---

## Journal des décisions

Chaque décision ci-dessous est contraignante pour la suite : ne pas la
contourner sans un nouveau document de décision.

### D1 — Push only, zéro accès hub → cible
Le hub n'a aucun credential vers les cibles (ni SSH, ni autre). Compromission
du hub ≠ accès à la prod : c'est le principe anti-propagation. Conséquence :
le hub ne peut pas « réparer » une cible, il ne peut que la surveiller —
et une cible non approuvée ne peut rien pousser (token jamais émis).

### D2 — Aucune machine de la cible n'est modifiée (admin réseau)
Les cibles sont gérées par un admin réseau (sshd durci, comptes AD,
profil AppArmor). Aucune manipulation de politique sshd, de groupe AD, de
`/etc/ssh/`, de profil AppArmor ni de clé dans un `~/.ssh` de compte AD n'est
permise — y compris en local (pas de « ssh localhost » ni de clé root locale
: sshd refuse les `authorized_keys` mal owned, et le durcissement l'interdit
de toute façon). Le mécanisme client/hub est donc 100 % push HTTP.

### D3 — Aucun scanner sur la cible (révision du 13 nov. 2026)
Version initiale : un binaire `vuls` sur chaque cible, déclenché en local
(sans SSH) avec sa propre clé. Rejetée : un binaire de sécurité sur la cible
élargit la surface d'attaque et obligeait à déposer une clé SSH. **Désormais
: la cible pousse uniquement l'inventaire de paquets (dpkg, lecture seule,
sans root) + OS courant ; la détection CVE se fait entièrement côté hub**
(`vulns/detect.py` construit le ScanResult et l'envoie au serveur Vuls local,
DB CVE ~15 Go rafraîchie ≤ 6 h). La cible ne porte plus que le collecteur
(et Alloy pour les logs).

> *(D25 : le serveur Vuls est retiré — la détection est désormais le
> **moteur natif** (match des paquets contre les données focalisées ST/OVAL),
> toujours côté hub, toujours zéro scanner sur la cible. Le principe tient.)*

### D4 — Installation côté cible : utilisateur normal + un seul `sudo`
L'utilisateur ne veut pas travailler avec le compte root sur les cibles, et
**root ne peut pas SSH**. Le bootstrap one-shot s'exécute en utilisateur
normal : chaque opération racine est un `sudo` explicite (installation des
unités, fichiers système), rien d'autre n'est root. Le mode d'installation
principal est **copier/coller le contenu du `.sh`** (nano → coller →
`bash -n` → lancer) : pas de repo, pas d'OAuth, pas de compte GitHub sur la
cible.

### D5 — Bootstrap interactif robuste
`client/vigicortex-bootstrap.sh` (auto-portant : 11 fichiers client embarqués
+ checksums SHA-256 vérifiés AVANT tout effet) :
- demande le **token Loki** (mot de passe gateway) de manière interactive,
  **saisie masquée** (fd dédié ouvert une fois sur `/dev/tty`, jamais en
  argument de ligne de commande ni dans l'historique) ;
- vérifie la gateway (POST `/loki` → un 401 = refus, 3 essais) et fait un
  préflight hub (8790, canal TLS — le CA du hub est embarqué et épinglé,
  jamais de `-k`) avant de démarrer l'enrollment ;
- guard anti-re-run : si `/etc/vigicortex/agent.conf` existe, avertit et
  demande confirmation ;
- le fallback `VIGICORTEX_GW_PASS=<…>` reste disponible (mode script).

### D6 — Le collecteur est TOUJOURS planifié
Un collecteur sans planification n'est qu'un snapshot initial : l'état, les
paquets et les disques resteraient figés, la supervision stagnerait
silencieusement. Une unité systemd `vigicortex-collect.timer` (15 min,
`Persistent=true` → rattrapage au boot si la VM était éteinte) est installée
par `enroll.sh` (et vérifiée par le bootstrap et le repair rc1). C'était le
dernier trou de couverture, corrigé le 13 nov. 2026.

### D7 — Le hub a très peu de disque : tout le lourd va sur `/data`
> *(D25 : la DB Vuls (~15 Go) est retirée — le « lourd » est maintenant Loki
> (rétention 7 j). Le principe demeure : le volumineux va sur `/data`, jamais
> sur le LV root.)*

La VM hub a un LV root de 6,7 Go. La DB CVE Vuls pèse ~15 Go réels :
- bind mount **absolu** `/data/vigicortex/vuls-data:/vuls` dans
  `docker-compose.yml` (jamais relatif, jamais sur le LV root — un download
  sur `/` échoue en `no space left on device`) ;
- le data-root Docker est sur `/data/docker` (sur les VM Debian typiques
  `/var` est un LV de ~2 Go, le stack y meurt en heures) ;
- la DB Vuls est téléchargée au 1er run (~15 Go, `ghcr.io/vulsio/vuls-nightly-db`).
Le runbook décrit les deux cas de préparation du disque (nouveau disque ou
LVM, `deploy/README.md`).

### D8 — Un seul point d'entrée réseau, Vuls jamais exposé
> *(D25 : le serveur Vuls est retiré du hub — plus de brique de scan à
> exposer. Le principe tient : une seule route réseau, la détection est
> locale.)*

Seuls deux ports sont exposés au réseau local : 8790 (enrollment, token par
cible) et 8792 (gateway, **route `/loki` uniquement**, auth basic). Loki
et Vuls restent en 127.0.0.1 ; le serveur Vuls n'apparaît dans aucun
secret côté cible car il n'est jamais touché par les cibles.

### D9 — Rétention : les données ne s'accumulent pas
Fenêtre 7 jours, alignée sur la rétention Loki (`retention_period: 168h`) :
- push : chaque `/report` écrit `<type>-<ts>.json` **+** `<type>.latest.json` ;
  la purge est **au moment de l'écriture** (best effort, ne bloque jamais un
  push) **et** au timer horaire (filet pour les cibles silencieuses) ;
- results Vuls : purgés par le même timer ; `vuls-<ts>.json` n'est écrit que
  si le résultat a changé ;
- **invariants** : `*.latest.json`, `_last_report.json`, `baseline.json`,
  `vigicortex.db` ne sont jamais supprimés.

### D10 — Alerte à la franchisse, pas de rebram horaire
Les seuils (disques 85/95 %, env `VIGICORTEX_DISK_*_PCT` ; charge/mémoire/
swap, D26) alertent au **franchissement** (nouveau ou escalade) et signalent
la **levée** au retour sous le seuil. Tant que le niveau ne change pas, le
destinataire n'est pas respammé à chaque run.

### D11 — Toute l'interface opérateur = l'agent (révisé par D20)
Pas de dashboard web. À l'origine, tout partait dans un canal de chat
(un bot y postait le rapport FR, via un patch du plugin pour autoriser les
messages du bot, même compte humain/bot). **Révisé par D20** : les alertes partent désormais par email
(SMTP) — le repli Rocket.Chat a été remplacé par Matrix (D21).

### D12 — Secrets : hors git, hors messages
- Hub : `/root/vigicortex-hub-secrets.env` (mode 600) — htpasswd gateway,
  URLs/credentials cibles. Jamais dans le repo.
- Opérateur : le fichier d'env opérateur (`VIGICORTEX_ENV_FILE`, défaut
  `/etc/vigicortex/operator.env`, mode 600) — `EMAIL_*` (SMTP des alertes),
  `VIGICORTEX_ALERT_TO`, `MATRIX_*` (repli, inactif — D21), …
- Les tokens par cible ne sont **jamais** postés dans un canal de chat ni
  écrits dans les logs : le hub les stocke en SQLite (mode 600) et ils ne
  s'affichent nulle part.

### D13 — Deploy idempotent + garde anti-auto-update
`deploy/hub-deploy.sh` est réexécutable (prérequis → apt si besoin, clone /
`git pull`, venv, secrets, compose, timers, smoke tests). Le `git pull`
peut réécrire le script en cours d'exécution : le script compare son empreinte
SHA-256 avant/après le pull et **se relance** (`exec`) si elle a changé.

### D14 — Tests déterministes, sans pty ni root
Le bootstrap expose deux hooks de testabilité, inactifs en production :
`VIGICORTEX_TTY` (défaut `/dev/tty`) et `VIGICORTEX_CONF` (défaut
`/etc/vigicortex/agent.conf`). Les tests de bootstrap (5 scénarios
interactifs + anti-dérive des fichiers embarqués) tournent sans pty, sans
sudo, sur un hub faux — reproductibles partout. La suite complète : unit
(pytest, 440 tests) + flux (enrollment, collect, digest, bootstrap,
Alloy, Loki) — voir « Tests » plus bas.

### D15 — Paliers différés (ne pas démarrer maintenant)
**Trivy** (SCA + images de conteneurs) et **OpenObserve** (dashboard 2ᵉ temps)
sont des paliers ultérieurs volontairement non inclus — le périmètre courant
est suffisant et leur intégration doit attendre la stabilisation du cœur.

### D16 — Bande passante maîtrisée : push change-only + surveillance hub
Objectif : ne pas saturer les cibles avec des transferts inutiles de
grosses quantités. Trois règles :
- **L'inventaire paquets (≈25 Ko, quasi statique) n'est repoussé QUE s'il a
  changé.** Le collecteur calcule une empreinte SHA-256 du payload
  (config/lib/dépendances + OS + kernel) et la compare à
  `$CONF_DIR/packages.fingerprint` ; l'empreinte n'est mise à jour qu'après un
  push réussi. En régime stable, les 15 min se réduisent à state + disk
  (quelques KB) ; l'inventaire part seulement à l'installe/upgrade/kernel.
- **Les logs ne poussent que du neuf.** Alloy (`loki.source.journal`/`file`/
  `docker`) est un tail incrémental : `tail_from_end=true` + fichiers d'offset
  dans `storage_path` ; au restart, il reprend à l'offset ; un backfill one-shot
  n'arrive que si une source est ajoutée pour la première fois. Rien n'est
  re-poussé en boucle, Loki est borné à 7 jours.
- **Surveillance côté hub.** Chaque push écrit un fichier horodaté
  `<type>-<ts>.json` dont la taille EST le volume transféré.
  `hub/report/push_stats.py` somme ces tailles par host sur une fenêtre
  glissante (1 h) ; l'acteur ajoute une ligne « bande passante » au rapport
  FR **uniquement si** une cible dépasse le seuil
  (`VIGICORTEX_PUSH_THRESHOLD_MB`, défaut 10 Mo/1 h) — télémétrie discrète
  sinon, le canal d'alertes (email) reste des faits/alertes. CLI pour l'inspection manuelle :
  `push_stats.py --data-dir <dir> [--window 3600] [--json]`.

### D17 — Vuls server : config requise + image pinnée (trouvé 14 nov. 2026)
> *(D25 : le serveur Vuls est retiré du hub — cette décision est historique,
> le moteur natif ne repose plus sur un serveur Vuls.)*

Symptôme vécu : « la DB est en train de télécharger » depuis des jours —
en réalité le conteneur était en **crash loop depuis le 1ᵉʳ deploy** :
`vuls server` quitte immédiatement sans `config.toml` lisible
(`config.Load` error → `ExitUsageError`, vérifié dans la source
future-architect/vuls), et `restart: unless-stopped` le relançait en
backoff. La DB CVE (~15 Go) est téléversée par le serveur **au premier
scan** (job `detect.py`), pas au boot — serveur mort = aucun download,
le répertoire de données restait vide (4 Ko).
- La config requise vivait dans le repo : `hub/vulns/config.toml`, installée
  par le deploy sur `/data/vigicortex/vuls-data/config.toml` (bind mount →
  `/vuls/config.toml`), re-copy idempotente à chaque run. *(D25 : le fichier
  et le serveur sont retirés du repo — plus aucune installation.)*
- `[vuls2] path = "/vuls/vuls.db"` : DB explicitement sur /data (le défaut
  de la bibliothèque vuls2 est le cache utilisateur du conteneur, perdu au
  re-create).
- Image **pinnée `vuls/vuls:v0.42.0`** (attention au préfixe `v` du tag
  Docker) : le tag `:latest` + `compose pull` à chaque deploy recréait le
  conteneur dès qu'une nouvelle version sortait
  → téléchargement DB interrompu et reparti de zéro.

### D18 — Contrat ScanResult : le mapping binaire→source est OBLIGATOIRE (trouvé 14 nov. 2026)
> *(D25 : le moteur natif ne passe plus par un ScanResult Vuls — il lit
> l'inventaire de paquets directement contre les données focalisées ST/OVAL.
> La leçon demeure : le mapping binaire→source est essentiel pour le match.)*

Symptôme vécu : scans « 0 CVEs detected » sur une cible Debian 12 saine
(617 paquets, nginx, sssd…) — **silence factice**, pas une machine saine.
Cause (vérifiée contre le serveur réel + DB 15 Go) : les données CVE
Debian/Ubuntu du moteur vuls2 sont **keyées par paquet SOURCE**
(`convertVCQueryPackage`, pkg/detect/ospkg/base de MaineK00n/vuls2 : sans
`SrcName`/`SrcVersion`, aucun critère source n'est formé). Le ScanResult
attend donc, outre `packages`, un champ **`srcPackages`** :
`{source: {name, version, binaryNames: [binaires installés]}}`.
- **Collecteur** : même requête que le scanner Debian de Vuls
  (`dpkg-query -W -f '${binary:Package},${db:Status-Abbrev},${Version},${source:Package},${source:Version}'`) ;
  source vide = dpkg l'a omis (source == binaire) → défaut au nom du
  binaire ; le nom source « `name (version)` » est tronqué au premier
  espace ; `Status-Abbrev` est padé (trim requis).
- **Sécurité contrat** : `binaryNames` ne doit contenir QUE des binaires
  installés — un nom absent crée un OSPackage sans nom côté serveur et
  fait **échouer tout le scan** (refus terminal de vuls2).
- **Filtre noyau** (règle du scanner Vuls) : pour la source kernel, seuls
  les binaires du kernel courant (linux-image/-headers-<rel>) sont
  conservés ; les anciens kernels installés ne polluent pas le rapport.
- **Preuve** : après correctif, un scan réel de l'hôte (572 paquets,
  Debian 13) contre le serveur prod : **941 CVEs / 3155 entrées** —
  avant, le même contrat sans `srcPackages` donnait 0.
- Conséquence normalisation : le moteur vuls2 fournit la version corrigée
  dans `affectedPackages[].fixedIn` → alimente `fixed` du schéma digest
  (affiché « fix : … » dans le rapport email) ; `fixedState` = « fixed »
  (fix connue) / « unfixed » (aucune fix dans la DB).

### D19 — Mise à jour auto du client : la cible tire son client du hub (14 nov. 2026)
Contexte : avec le push-only (D1), chaque évolution du client coûtait un
script jetable par cible (réparations, ponts) — fatigue opérateur et dérive
entre le repo et les cibles.
Décision : la cible **tire** (pull) son client depuis le hub :
- **Hub** : l'enrollment (8790) sert l'arbre `client/` du repo via
  `GET /client/manifest` (rev = hash du contenu de l'arbre + sha256/size/mode
  par fichier) et `GET /client/file?path=…` (octets, fichier borné à 2 Mo).
  Les deux exigent le **bearer token d'une cible approuvée** ; anti-traversal
  (regex + containment realpath), symlinks exclus du manifeste et refusés au
  fetch, fichiers `test_*` non déployés. Aucun secret dans l'arbre client
  (les credentials par cible restent dans `agent.conf`, côté cible).
- **Cible** : `vigicortex-sync.timer` (root, 15 min, Persistent) exécute
  `vigicortex-sync.sh` : si le rev local == rev du hub, **aucun
  téléchargement** ; sinon téléchargement change-only, vérification sha256
  fichier par fichier, snapshot de l'arbre précédent dans
  `/etc/vigicortex/client-lastgood` (rollback manuel), installation
  **atomique** (tmp + mv — le script en cours d'exécution garde son propre
  inode), suppression des fichiers sortis de l'arbre, état de sync
  (`/etc/vigicortex/client-sync.state`) écrit **uniquement après succès**.
  Une panne (hub injoignable, hash inattendu, fichier indisponible) est
  **jamais fatale** : avertissement + nouvel essai au run suivant ; le push
  de données (`vigicortex-collect`) est une unité séparée et n'est jamais
  bloqué par la sync.
- Le modèle push (D1) reste intact : aucune connexion entrante sur la cible,
  uniquement des GET sortants avec son token.
- Bande passante (D16) : un manifeste de quelques Ko par cible et par run ;
  les fichiers ne partent que s'ils ont changé.
- Cible nouvelle : le bootstrap installe déjà le timer (via enroll.sh) —
  l'auto-update est actif dès l'enrôlement ; le dernier pont manuel
  (`update-rc1-final.sh`, cible 1) a été retiré du repo après migration.
- **CI** (`.github/workflows/ci.yml`) : tests unitaires hub (digest, report,
  enrollment, analyse — 92) + tous les flows client à chaque push/PR ; rien ne
  part vers le hub si la suite est rouge.

### D20 — Pivot des alertes : Rocket.Chat → email (SMTP) (16 nov. 2026)
Contexte : Rocket.Chat posait plusieurs douleurs opérationnelles (pas de
compte bot dédié, token limité à `chat.postMessage`, longueur de message
bornée, patch du plugin à réappliquer après chaque update, dépendance à
`chat.example.lan`). Décision : **les alertes partent par email (SMTP)** ; le
canal de dialogue opérateur passe au CLI.
- **Canal partagé** `hub/alert/mail.py` : un seul module SMTP (stdlib
  `smtplib`/`email`), `send(subject, body, level)`, STARTTLS (port ≠ 465) ou
  SMTPS (465), auth optionnelle. **Best-effort** : une panne mail ne bloque
  jamais un job — l'alerte reste en pending, retry au run suivant.
- **Trois notifieurs** (tous sous l'utilisateur `vigicortex`) :
  - `vigicortex-alert` (15 min) — CVE : nouveaux risques / escalades,
    email-premier, repli Matrix (D21).
  - `vigicortex-disk-alert` (15 min) — disques cibles ET hub : alerte au
    franchissement (85/95 %) et signal de **levée** ; depuis D26, charge /
    mémoire / swap des cibles ET du hub dans le même notifieur (même
    mécanique de franchissement/levée) ; dedup par niveau (pas de rebram),
    état dans `alerts/disk_state.json`.
  - `vigicortex-report-mail` (quotidien) — état des lieux ; ne s'exprime que si
    quelque chose a changé (ou `--always`).
- **Config** : les balises `EMAIL_*` de l'env opérateur (même infra SMTP que
  l'email de l'opérateur — pas de duplication, cf. D21) +
  `VIGICORTEX_ALERT_TO` / `VIGICORTEX_CRITICAL_TO` + repli Matrix
  (`MATRIX_URL/USER/PASSWORD/ROOM`) vivent dans l'env opérateur (source de
  vérité). `hub-deploy.sh` les synchronise dans
  `/opt/vigicortex/hub/alert.env` (mode 600 `vigicortex:vigicortex`, hors
  git) que les unités chargent via `EnvironmentFile` — l'utilisateur
  `vigicortex` ne pouvant pas lire directement l'env opérateur
  (ProtectHome + droits).
- **Dedup** : chaque notifieur tient son propre état (`alerts/state.json`,
  `alerts/disk_state.json`) — livré / pending, rétention 7 j, pending borné
  à 24 h. On n'alerte qu'au franchissement / à l'escalade / à la levée.

### D21 — Repli Rocket.Chat → Matrix + réutilisation de l'infra SMTP opérateur (16 nov. 2026)
Suite de D20 : le repli d'alerte passe de Rocket.Chat à **Matrix** (mêmes
douleurs que le primaire d'alors, et le dialogue opérateur était déjà passé
au CLI — le repli RC ne servait plus que de secours). Et la config SMTP n'est
**pas dupliquée** : les notifeurs réutilisent les balises `EMAIL_*` de
l'env opérateur (même serveur/expéditeur/mot de passe que l'email de
l'opérateur) ; `EMAIL_ADDRESS` sert d'expéditeur ET de login SMTP.
- **Canal** `hub/alert/matrix.py` : stdlib (urllib), stateless — un run =
  login (`m.login.password`) + envoi du message (`PUT /rooms/{id}/send/…`) ;
  room ID (`!…:serveur`) ou alias (`#…:serveur`, résolu via le directory) ;
  corps borné à 4000 caractères. Absent des env = repli inactif (l'email
  reste le canal primaire ; les alertes down restent en pending, pas de
  perte).
- **Deploy** : `sync_alert_env` synchronise `EMAIL_*` + `VIGICORTEX_*_TO` +
  `MATRIX_*` de l'env opérateur vers `alert.env` ; plus de préservation
  `ROCKETCHAT_*` (le repli RC est retiré du code).
- **État (16 nov. 2026) — email seul** : le serveur Matrix de l'organisation
  (homeserver interne) est **SSO-only CAS** (flows `m.login.cas` /
  `m.login.sso`, aucun `m.login.password`) et **l'inscription est fermée**
  (vérifié par sondage de l'API client) : aucune identité bot n'y est
  possible sans admin (pas de compte service ni de registration token
  disponibles). Décision : **le repli Matrix reste inactif**
  (`MATRIX_*` vides) ; si l'email est down, les alertes restent en pending
  et retrient (aucune perte). Activation du repli = 4 lignes d'env dès que
  l'identité bot existe (homeserver administrable ou compte service DSI).

---

### D22 — Retrait de Kuma (17 nov. 2026)
Kuma tournait depuis le début **sans aucun moniteur créé** (kuma-init ne
faisait que admin + clé API) : ~300 Mo de RAM pour zére valeur. La santé
des briques du hub est désormais portée par **l'analyseur 15 min**
(`analyze.py`, section `hub` : sondes HTTP loki/enrollment/gateway + fraîcheur
des caches CVE (ST + OVAL, max_age 24 h) — la gateway répond 401 sans creds,
c'est l'état sain attendu), rendue par
l'acteur (`hub_health_lines`) depuis `data/analysis/latest.json`. Conséquences :
`kuma-init.py` supprimé, port 8793 libéré, secrets `WT_KUMA_*` retirés,
`requirements.txt` allégé (python-socketio/websocket-client retirés,
pytest déplacé dans `requirements-dev.txt`).

### D23 — Enrollment idempotent par hostname + audit (17 nov. 2026)
Bug du 14/11 : un double enrollment d'un hostname approuvé (probe sync),
apprové puis révoqué, a laissé le client avec un token mort (401
permanent) alors que la row d'origine restait valide — le contraste
« process frais OK / service live 401 » était un artefact (deux tokens
différents). Correctifs : `POST /enroll` refuse (409) un hostname déjà
approuvé (et ne retourne JAMAIS l'id existant — `/enroll/{id}/status`
expose le token) ; `approve` refuse (409) s'il existe une autre row
approuvée pour le même hostname (la rotation devient un acte conscient :
révoquer d'abord) ; table **`audit`** (enroll/approve/reject/revoke, avec
hostname et détail) — le probe du 14/11 aurait été attribuable en une
requête. Remarque périmètre : le parc est **Debian/Ubuntu uniquement** —
une cible `unsupported-os` désormais est une ANOMALIE à surveiller, pas
un cas normal.

### D24 — Anti-abus, change-only généralisé, nouvelles collectes (17 nov. 2026)
- **Rate-limit** : `/enroll` 10/h/IP, échecs d'auth 20/15 min/IP (429 ;
  bornes env `VIGICORTEX_RATE_*`). Les tokens restent en clair dans SQLite
  (mode 600) : le hash casserait le polling `/enroll/{id}/poll` par lequel
  le client récupère son token (`/status` est admin-only depuis l'audit
  CRITIQUE-1 ; le poll porte l'id 128-bit comme capacité + rate-limit par IP)
  — mitigations : audit (D23) + rate-limit.
- **Change-only partout** : le hub n'écrit l'historique horodaté QUE si le
  payload diffère du dernier (`latest.json` reste réécrit à chaque push :
  son mtime est le témoin de fraîneur) ; côté cible, state/disk/ports/
  containers ne sont poussés que si changés (disk quantifié au %).
  Historique > 2 j compressé en gzip (`VIGICORTEX_COMPRESS_DAYS`).
- **Nouvelles collectes** (lecture seule, ~200 o/run) : charge/mémoire,
  `reboot-required` (croisé avec le triage CVE : « fix appliquée mais noyau
  non rechargé »), unités systemd en échec, ports en écoute (dérive),
  inventaire containers (image:tag — entrée du futur palier Trivy),
  événements boot.
- **Durcissement** : `ProtectSystem=strict` sur toutes les unités hub ;
  TLS optionnel sur la gateway (config + mount prêts, certificat = acte de
  déploiement) ; `hub/report/query.py` : réponse ad hoc « qui est touché
  par CVE-X ? » (scan local + croisement OSV × inventaires + EPSS) ;
  `hub/alert/pending_health.py` : le rapport signale les alertes en pending
  > 1 h (et perdues > 24 h) — chien de garde de la chaîne d'alerte.

### D25 — Matcheur natif CVE, retrait de Vuls (19 nov. 2026)
- **Pourquoi** : la DB Vuls omnibus (~15 Go, re-fetch 70×/jour, latence de
  scan) servait à lire ~100 entrées actionnables par cible. Le parc
  (Debian + Ubuntu, ~10 cibles) est un cas **focalisé** : on peut matcher
  natif sur des données focalisées.
- **Données focalisées** : Security Tracker Debian (90 Mo → **16 Mo
  compacté**) + OVAL Ubuntu par codename (~2 Mo/release). Refresh **par
  source** (`vigicortex-vulns-data-refresh`, 24 h, `max_age` ~24 h ; un
  fetch mort garde le cache existant).
- **Classification** : le test fiable est le ***vercmp* contre la version de
  correction de la suite** — pas le statut ST seul (aligné sur
  `vuln-data-sources.md`). Résultat trié : `update-available` / `fixed` /
  `unfixable` / `undetermined`.
- **Noyau** : cas dédié — le ST clé le noyau sous `linux`, le paquet installé
  a pour source `linux-signed-*` (absent du ST) ; le matcher re-matche le
  noyau en cours par *major.minor* contre la série ST.
- **Scan-on-change** : le hub ne rescanne une cible que si
  `packages.latest.json` a changé (pushes change-only).
- **Rétention** : les `vuls-<ts>.json` change-only sont bornés à **N≈5** par
  cible ; fin de `-to-localfile` (20 Go de résultats bruts, morts).
- **Cutover opéré** : moteur natif → `vuls.latest.json`, serveur Vuls + DB
  (~15 Go) retirés du hub. **Rollback** : restaurer le service Vuls +
  `VIGICORTEX_CVE_ENGINE=shadow`.
- **Gate** (2 cibles réelles, ST live) : recall noyau 100 %, recall
  update-available ~100 % (1 artefact d'ID d'avis Debian) ; FP expliqués
  (lot kernel ST + vrais positifs du ST live).

Spécification : [specs/2026-11-19-d25-native-cve-matcher.md](specs/2026-11-19-d25-native-cve-matcher.md).

### D26 — Alertes charge / mémoire / swap, cibles + hub (20 nov. 2026)
- **Pourquoi** : la charge était collectée et rendue dans les rapports,
  jamais alertée — une cible à forte charge, mémoire saturée ou en swap ne
  déclenchait rien (seule la cible muette > 1 h sortait du lot, via la
  ligne `push:` de la veille).
- **Mécanique** : le notifieur `vigicortex-disk-alert` (15 min) est
  généralisé « disques + métriques » — MÊME boucle, MÊME état
  (`disk_state.json`, clés `host|load|mem|swap`), MÊME livraison gated
  (warn stagié → revue agent ; critical immédiat ; levées directes). Pas de
  second notifieur, un seul email consolidé « santé ».
- **Seuils** : load15 ≥ 2×nproc (warn) / 4×nproc (critical) — env
  `VIGICORTEX_LOAD_{WARN,CRIT}_FACTOR` ; mémoire 90/95 % ; swap 50/90 %
  (env `VIGICORTEX_{MEM,SWAP}_{WARN,CRIT}_PCT`). Hub inclus (`/proc` local,
  comme ses disques).
- **load15, pas load1** : le lissé 15 min évite le flapping sur les pics
  courts (apt, scan).
- **`nproc` dans le payload metrics** (client) : seuil de charge relatif au
  matériel ; cible au client pré-`nproc` → charge non évaluée (pas de faux
  seuil statique), mémoire/swap évaluées quand même.
- **Cible muette** : metrics > 1 h → ni alerte ni levée (le silence est
  tranché par la ligne `push:` de la veille) ; cible retirée (dossier
  absent) → levée.

Spécification : [specs/2026-11-20-d26-load-mem-swap-alerts.md](specs/2026-11-20-d26-load-mem-swap-alerts.md).

### D27 — Contrat de mode 2770 sur le data-dir d'alertes (20 nov. 2026)
- **Incident** : `data/alerts/` créé à la volée par les timers
  (`User=vigicortex`, `UMask=027`, `makedirs` sans mode) → 750, le groupe
  `vigicortex` n'écrivait pas → le heartbeat agent bloqué → le repli
  « LLM indispo → mail classique » permanent (chaque alerte en email
  direct, le tri agent du gated-delivery contourné).
- **Contrat** : `data/alerts/` (et `pending/`) en 2770
  `vigicortex:vigicortex` — les timers écrivent en `vigicortex`, l'agent
  écrit en groupe.
- **Mécanique** : `gate.ensure_dir(path)` — crée chaque niveau manquant et
  **converge le mode** (y compris sur un dossier existant : auto-réparation
  d'un 750 hérité sans re-deploy ; no-op si le mode est déjà bon ; chmod
  refusé → warn, jamais d'exception — le timer ne s'arrête pas). Trois
  call-sites : `gate._atomic_write` (heartbeat, pending, audit),
  `notify.save_state`, `disk_alert.save_state`.

Spécification : [specs/2026-11-20-d27-alerts-dir-mode.md](specs/2026-11-20-d27-alerts-dir-mode.md).

### D28 — Compression du message CVE « une seule mise à jour » (20 nov. 2026)
- **Pourquoi** : dans le cas d'une seule mise à jour massive (kernel
  21 095 CVE, observé le 20/11 sur `target-02`), le top 10 est un
  sous-ensemble arbitraire d'UN SEUL paquet — les lignes par-CVE n'apportent
  rien au-dessus de la ligne paquet (compteur + versions inst/fix +
  correction).
- **Règle** : dans `notify.build_message`, si le top est TRONQUÉ
  (> `_TOP_N` CVE) et provient UNIQUEMENT d'un paquet → le bloc « top N par
  sévérité » est supprimé. Jamais compressé : top non tronqué (≤ 10 CVE) ou
  top multi-paquets. Tous les paquets de la cible restent listés ; total et
  commande de correction inchangés.
- **Portée** : seul le corps du message change — staging/gated/SLA/dedup
  inchangés.

Spécification : [specs/2026-11-20-d28-cve-msg-single-package.md](specs/2026-11-20-d28-cve-msg-single-package.md).

### D29 — Remontée « reboot requis » : alerte santé + notable du rapport (20 nov. 2026)
- **Pourquoi** : après un `apt upgrade` sans reboot (ex. nouveau kernel),
  le correctif n'est pas actif — le triage CVE suit le kernel CHARGÉ
  (binaires du kernel courant, règle Vuls `runningKernelSrcPacks`), mais
  le besoin de reboot restait invisible : la ligne « REBOOT REQUIS » du
  rapport n'était rendue que si le rapport était déjà staged, et aucune
  alerte n'annonçait la bascule.
- **Alerte (notifieur D26)** : `reboot_required` (needs-reboot,
  `metrics.latest.json` frais ≤ 1 h côté cible ; `/var/run/reboot-
  required` local côté hub) → `warn` stagié « reboot requis — N
  paquet(s) — correctifs non actifs » (kind sante) ; levée directe au
  reboot (mail « reboot effectué »), cible muette → non évaluée
  (pas de fausse levée). Bool strict : valeur malformée → rien.
- **Rapport quotidien** : `diff_reports` détecte `reboot_changes`
  (cibles + hub, deux sens, sans faux changement sur côté inconnu) ;
  le passage **à requis** est « notable » → le rapport du jour part ;
  la levée seule ne stage pas (l'alerte de levée l'a déjà signalée).
- **Portée** : aucun changement client — le payload metrics pousse déjà
  `reboot_required` + `reboot_required_pkgs`.

Spécification : [specs/2026-11-20-d29-reboot-required.md](specs/2026-11-20-d29-reboot-required.md).

### D30 — Canal ntfy.sh en fallback des alertes (20 nov. 2026)
- **Pourquoi** : un seul canal de livraison (email) — si le SMTP sortant
  est indisponible, les alertes s'accumulent en pending sans autre voie.
- **Chaine** : email → **ntfy** (si `NTFY_TOPIC` défini dans alert.env) →
  Matrix. ntfy = POST texte plain sur `https://ntfy.sh/<topic>` : **le
  topic est la credential** (pas d'auth séparée) — long/aléatoire, jamais
  dans le log. `NTFY_TOPIC` absent → repli direct à Matrix (D20).
- **Sémantique** : best-effort — un échec ntfy/Matrix n'est pas bloquant
  pour le gating (l'item reste pending) ; l'audit porte `via="fallback"`.
  Troncature 4000 caractères, 10 s de timeout par tentative.
- **Vérifié** : POST depuis le hub → HTTP 200 en 0,36 s, message reçu au
  poll (20/11) — le DPI n'intercepte pas le trafic ntfy.sh.
- **Déploiement** : `NTFY_TOPIC=…` dans l'env opérateur (`VIGICORTEX_ENV_FILE`), puis
  `git pull && deploy` (hub-deploy.sh sync vers alert.env, 600).

Spécification : [specs/2026-11-20-d30-ntfy-fallback.md](specs/2026-11-20-d30-ntfy-fallback.md).

### D31 — Probe active hub→cible (ICMP) croisée avec push (20 nov. 2026)
- **Pourquoi** : sans probe active, la détection d'une cible down suit le
  push (ok <1 h, stale 1-6 h, missing >6 h) — jusqu'à ~1 h de délai.
- **Mécanisme** : `ping -c1 -W2` depuis le hub dans le monitor de veille
  (script `vigicortex-night-watch.sh` de l'agent, hors repo),
  IP depuis la DB enrollments (lecture seule, groupe `vigicortex`) —
  ligne `probe:<host>=up|down|noip|unreachable`.
- **Croisement** (la probe ne trancha jamais seule) :
  - push stale/missing + **probe down** → cible down, haute confiance :
    alerter sans attendre les 6 h ;
  - push stale/missing + **probe up** → cible vivante, collector/flux
    push cassé : diagnostic cible, pas de panne cible ;
  - push ok + **probe down** → ICMP filtré côté cible :
    **informationnel uniquement, jamais d'alerte** (cas réel : une cible,
    firewall sous admin réseau).
- **Aucun code repo, aucune action sur les cibles** (push-only conservé) —
  monitor + prompt du job `vigicortex-watch`. Hash monitor stable
  (vérifié : aucun faux réveil sur 2 runs).

Spécification : [specs/2026-11-20-d31-active-probe.md](specs/2026-11-20-d31-active-probe.md).

### D32 — Prévision de capacité disque (20 nov. 2026)
- **Pourquoi** : l'alerte disque (85/95) est réactive — une partition qui
  grossit lentement surprend à 85 %.
- **Mécanisme** : échantillonnage **horaire** dans le digest (qui tourne
  déjà à l'heure, 0 timer en plus) de la charge de chaque mont (cibles +
  hub) → `data/_capacity/samples.json` (`{host|mount: [{ts, pct}]}`,
  rétention 21 j, ~40 Ko, répertoire en **2770** — leçon D27).
- **Pente** : moindres carrés sur fenêtre 14 j, ≥12 points, palier de
  bruit 0,05 %/j (en dessous = pas de tendance, pas d'ETA).
- **Rendu** : champ `capacity` par host + hub ; ligne
  `CAPACITY <host>:<mount> → 85 % dans ~N j (rate %/j, 95 % dans ~M j)` ;
  diff `new_capacity_alerts` (prévision passe **sous 7 j** avant warn) /
  `cleared_capacity_alerts` ; pas de rebramée d'une prévision déjà sous le
  seuil. Le passage sous 7 j est **notable** → le rapport quotidien part.
- **Frontière** : la sévérité actuelle (85/95) reste du ressort du
  notifieur disque — D32 n'ajoute aucune alerte immédiate, seulement la
  prévision. Premiers ETAs exploitables après ~1 j d'histoire.

Spécification : [specs/2026-11-20-d32-capacity-forecast.md](specs/2026-11-20-d32-capacity-forecast.md).

### D33 — Livraison email + ntfy en parallèle (20 nov. 2026)
- **Pourquoi** : le repli conditionnel D30 ne se déclenche que si
  l'email LÈVE — un serveur mail peut accepter (250 OK) puis perdre le
  message **sans bounce** : l'envoi « réussit », l'alerte est perdue.
- **Mécanisme** : chaque livraison (deliver agent, sla_scan, envoi direct
  CVE, disques critical/levées) appelle `channels.deliver_parallel` :
  email ET ntfy partent TOUJOURS ensemble (ntfy si `NTFY_TOPIC`
  configuré) ; Matrix (D21) = dernier recours seulement si les deux
  lèvent ; tous down → l'item reste pending (retry, cap 24 h).
- **Audit** : `via` = `smtp` / `ntfy` / `matrix` / `smtp+ntfy`
  (remplace `smtp`/`fallback`). ntfy non configuré → sauté
  silencieusement (comportement D20).
- **Effet** : chaque alerte arrive en doublon (email + push téléphone) —
  voulu : redundance contre la perte silencieuse.

Spécification : [specs/2026-11-20-d33-parallel-delivery.md](specs/2026-11-20-d33-parallel-delivery.md).

### D34 — Installateur de shipper côté client `vc-install-shipper` (25 nov. 2026)
- **Pourquoi** : incident diggy — cible à moitié enrôlée (copie scp manuelle
  sans `-p` : binaire Alloy absent, unité absente, `vc-genlogs` sans bit
  exéc) réparée par un script one-shot HORS repo. Tout réutilisable vit
  dans `client/` : un outil de réparation qui n'y serait pas = hors contrat.
- **Mécanisme** : `client/vc-install-shipper` (100755, idempotent, 5 phases
  + vérification) — [0] gardes (root, amd64, LOKI_URL https + identité
  log), [1] binaire Alloy v1.22.0 avec choix multi-emplacements
  d'extraction (`TMPDIR → /var/tmp → /var → /tmp → /`, zip + décompressé
  + 10 %), [2] log-sources.conf (jamais modifiée si existante), [3] unité
  systemd (non réécrite si présente), [4] `vc-genlogs` invoqué **via bash**
  (le bit exéc peut être perdu) → alloy.hcl 600 + reload/restart, [5]
  canary push (204) + round-trip query métrique via la gateway (Loki 3.x
  rejette un sélecteur de stream nu) + 12 dernières lignes du journal.
- **Contrat** : échec `vc-genlogs` → rc non nul, ancienne alloy.hcl
  conservée (fail-safe) ; secret `LOKI_PASS` jamais en sortie ni en arg de
  processus (`curl -K`, fichier 600 auto-supprimé) ; cible non enrôlée →
  die à [0] (pas de ré-enrôlement — le bootstrap reste l'outil
  d'enrôlement). Livré par le sync existant (pas embarqué dans le
  bootstrap — chemin interactif inchangé).
- **Testé** : `client/test_alloy_install_flow.sh` — 8 scénarios d'acceptation
  en sandbox sans root (36 items).

Spécification : [specs/2026-11-25-client-shipper-installer.md](specs/2026-11-25-client-shipper-installer.md).

## Arborescence du repo

```
vigicortex/
├── README.md                  ← ce fichier (architecture + décisions)
├── deploy/
│   ├── README.md              ← runbook ops (déploiement, cibles, sécurité)
│   ├── hub-deploy.sh          ← déploiement idempotent du hub
│   ├── client-deploy.sh       ← enrôlement cible interactif + auto-approbation
│   ├── cable-ca.sh            ← recâblage CA des cibles (rotation CA, auto)
│   ├── test_prereqs.sh
│   ├── test_cable_ca.sh
│   └── systemd/               ← 20 unités hub (10 paires service/timer +
│                                 path reconcile : enrollment,
│                                 gateway-reconcile, digest, analyse, alert,
│                                 disk-alert, report-mail, vulns-detect,
│                                 vulns-data-refresh, retention)
├── client/
│   ├── vigicortex-bootstrap.sh← one-shot auto-portant (régénéré, révisé)
│   ├── vigicortex-enroll.sh   ← enrollment + config + timers collecteur/sync
│   ├── vigicortex-collect.sh  ← collecteur cible (état + dpkg + disques)
│   ├── vigicortex-collect.{service,timer}
│   ├── vigicortex-sync.sh     ← mise à jour auto : tire le client du hub
│   │                            (change-only, hashes, swap atomique, lastgood)
│   ├── vigicortex-sync.{service,timer}
│   ├── vc-genlogs             ← régénère alloy.hcl depuis log-sources.conf
│   ├── alloy/                 ← vigicortex-alloy.{hcl,service} + gen_alloy.py
│   ├── regen_bootstrap.py     ← régénérateur du bootstrap (embed + sha256)
│   └── test_*.sh              ← tests bootstrap + flux client
├── hub/
│   ├── docker-compose.yml     ← loki, gateway (le conteneur Vuls est retiré, D25)
│   ├── gateway/nginx.conf     ← route /loki uniquement, auth basic
│   ├── loki/loki-config.yaml  ← rétention 168 h
│   ├── enrollment/            ← service (FastAPI) + rétention.py + tests
│   ├── digest/                ← digest.py + tests
│   ├── analysis/              ← analyze.py (analyse structurée : triage CVE
│   │                            Debian-aware + signaux logs + fraîcheur) + tests
│   ├── report/                ← actor.py (rapport FR) + push_stats.py (bande passante) + tests
│   ├── vulns/                 ← detect.py (match natif CVE : 3 moteurs vuls/
│   │                            shadow/native) + stmatcher.py (vercmp par suite,
│   │                            kernel) + stdata.py (compact ST) + ovaldata.py
│   │                            (OVAL Ubuntu) + cve_data.py (refresh) + data/
│   │                            (caches) + tests
│   ├── alert/                 ← email/ntfy/matrix + gate.py (repli LLM) +
│   │                            pending_health.py + report-mail + tests
│   └── sensors/               ← sensors-up.sh + test (Loki)
├── scripts/                   ← harness (review gate avant commit, hooks, tests)
├── .github/                   ← CI (ci.yml + harness.yml)
└── specs/                     ← spécifications + journal des décisions
                                (historique, traçabilité)
```

## Tests

| Test | Où | Preuve |
|---|---|---|
| `pytest hub/digest hub/report hub/enrollment hub/analysis hub/alert hub/vulns` | poste dev + **CI** | digest, acteur, push stats, enrollment (gardes D23, rate-limit, change-only), rétention (compression + borne snapshots CVE), analyse, pending health, query CVE, **détection natif CVE** |
| `pytest hub/vulns` | poste dev + **CI** | **match natif CVE** : Security Tracker (Debian) + OVAL (Ubuntu), vercmp par suite, kernel, 3 moteurs, scan-on-change, refresh par source |
| `client/test_bootstrap_embed.sh` | poste dev + **CI** | les 11 fichiers embarqués (+ CA + .pub) = sources (anti-dérive) |
| `client/test_bootstrap_interactive.sh` | poste dev + **CI** | 5 scénarios : validation gateway, saisie masquée, terminal absent, guard re-run |
| `client/test_enroll_flow.sh` | poste dev + **CI** | enroll → approbation → push → 401 sur token falsifié |
| `client/test_collect_flow.sh` | poste dev + **CI** | collecteur réel → état + inventaire dpkg + partitions → alerte disque au diff, pas de rebram |
| `client/test_log_sources_flow.sh` | poste dev + **CI** | vc-genlogs + gen_alloy.py (parse/generate HCL) |
| `client/test_client_sync_flow.sh` | poste dev + **CI** | hub réel (uvicorn) + vrai script sync : premier run, no-op, modif/ajout/suppression, token invalide non fatal, lastgood |
| `hub/digest/test_digest_flow.sh` | poste dev | digest baseline → changement → diff (état down, nouveau risque) |
| `client/test_alloy_flow.sh` | **sur le hub** | binaire Alloy réel → gateway (auth) → Loki → query |
| `hub/sensors/test_sensors_flow.sh` | **sur le hub** | Loki push/query + section hub de l'analyse |

La génération du bootstrap se fait **après** toute modification de
`client/*` : `python3 client/regen_bootstrap.py`, puis `test_bootstrap_embed.sh`.

## Ops courantes (raccourcis)

```bash
# hub : état du stack
docker ps --filter name=vc-
systemctl is-active vigicortex-enrollment vigicortex-digest.timer \
  vigicortex-vulns-detect.timer vigicortex-retention.timer

# hub : ajouter/retirer une cible (routes admin : TLS + header secret +
# loopback — audit CRITIQUE-1 ; le secret 600 est dans
# /opt/vigicortex/hub/admin-secret.env)
export VIGICORTEX_ADMIN_SECRET="$(sed -n 's/^VIGICORTEX_ADMIN_SECRET=//p' /opt/vigicortex/hub/admin-secret.env | head -n1)"
curl -s -H "X-VigiCortex-Admin: $VIGICORTEX_ADMIN_SECRET" https://127.0.0.1:8790/pending
curl -s -H "X-VigiCortex-Admin: $VIGICORTEX_ADMIN_SECRET" -X POST https://127.0.0.1:8790/enroll/<id>/approve
curl -s -H "X-VigiCortex-Admin: $VIGICORTEX_ADMIN_SECRET" -X POST https://127.0.0.1:8790/enroll/<id>/revoke

# cible : installer le bootstrap (voir deploy/README.md, « Ajouter une cible »)

# cible : état du collecteur + logs
systemctl is-active vigicortex-collect.timer vigicortex-alloy.service
journalctl -u vigicortex-collect --no-pager | tail

# cible : état de la sync client (ligne 1 = rev appliqué, comparer au rev du
# manifeste hub) + run manuel (« client à jour » si rien n'a changé)
systemctl is-active vigicortex-sync.timer
sudo bash /opt/vigicortex/client/vigicortex-sync.sh
sudo head -1 /etc/vigicortex/client-sync.state
```

Le reste (déploiement du hub, préparation du disque, secrets, rétention,
sécurité, mise à jour) est dans [deploy/README.md](deploy/README.md).
