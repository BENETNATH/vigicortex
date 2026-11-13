# Zoom Out Review — spec.md (VM monitoring/sécurité IGBMC)

> **Document historique** : revue d'architecture de `spec.md`, conservée pour
> la traçabilité des décisions. L'état actuel est dans [README.md](../README.md).
Revieweur : egm-zoom-out (Skeptical Architect) — contexte zéro, read-only.
Cible : /home/petitdadm/igbmc-vm/spec.md (66 lignes, lu intégralement).
Date : 2026-11-02.

## Findings (flat list)

1. [SEVERITY: HIGH] [contradiction interne] L'allowlist egress contredit la mission 2 : GitHub et les registres de conteneurs ne sont pas dans la liste.
   - Prémisses non déclarées : le doc suppose que `api.telegram.org`, Unistra, plages cibles et NTP suffisent, alors que `gh` CLI, Trivy (DB vulns = releases GitHub ; images = registry) et les PR opencode exigent `github.com`/`api.github.com` et un registry.
   - Risque concret : la centrale sécurité ne peut tout simplement pas fonctionner — scans et PRs bloqués en egress dès la mise en production.
   - Question de décision : lister explicitement GitHub + registry (et leur TLS) dans l'allowlist, ou déclarer que les scans passent par un autre chemin (ex. scans hors VM, imports de rapports) ?

2. [SEVERITY: HIGH] [sécurité / modèle de confiance] opencode est un agent d'exécution arbitraire posé sur la même VM que l'orchestrateur, avec un credential écriture GitHub.
   - Prémisses non déclarées : le doc suppose qu'on peut contraindre un agent de code à « proposer jamais exécuter » sans isoler son utilisateur, son FS, son credential ni ses canaux ; il ne déclare aucune isolation entre opencode et le compte labo read-only.
   - Risque concret : la VM lit le contenu des repos scannés (intrants non fiables) et les fait passer au modèle → surface de prompt injection classique vers un agent qui détient un token GitHub capable d'ouvrir/pousser des PR.
   - Question de décision : opencode tourne-t-il dans un container/user dédié avec un token GitHub scopé (PR-only, org listée), et reçoit-il le contenu des repos en direct ou uniquement la sortie structurée de Trivy ?

3. [SEVERITY: HIGH] [hypothèse / dépendance externe] Le modèle Unistra « coder » est un point de défaillance unique non qualifié (dispo, quotas, péremption de la clé, contrat de rétention).
   - Prémisses non déclarées : la doc suppose un endpoint tiers (conversation.ia.unistra.fr) disponible, stable et confidentiel — tout en affirmant « zéro sortie de prompt labo vers un tiers » (Unistra est un tiers) ; le comportement quand le modèle est indispo (file, retry, alerte) n'est nulle part.
   - Risque concret : le cron de scans et l'interface entière se taisent silencieusement pendant une indispo ; les prompts (contenu de dépendances/patches) sortent pourtant chez Unistra, ce que le principe « la VM est un capteur » ne mentionne jamais.
   - Question de décision : déclarer la politique d'indisponibilité du modèle et corriger la phrase « zéro sortie vers un tiers » (exception explicite Unistra, conditions de rétention).

4. [SEVERITY: MEDIUM] [sécurité / inventaire credentials] Le token GitHub est absent du « set » de credentials déclaré (3 items) — la réalité impose au moins 4.
   - Prémisses non déclarées : « l'écriture sortante vers GitHub est la seule écriture egress » présuppose un credential GitHub sur la VM, or le set déclaré = bot token + compte labo + clé modèle.
   - Risque concret : écart entre l'inventaire déclaré et réel ; le stockage (config Hermes ? env ?) et le scope (lecture ? orgs ?) du token ne sont jamais définis.
   - Question de décision : compléter l'inventaire credentials (token GitHub + son scope + son stockage) et l'ajouter au principe directeur.

5. [SEVERITY: MEDIUM] [YAGNI] Le « proxy de logging optionnel fort » (mitmproxy/nginx transparent) est une couche réseau redondante au problème non démontré.
   - Prémisses non déclarées : l'allowlist nftables loge déjà tout egress ; le doc ne déclare aucun trafic précis dont le contenu sortant doit être inspecté, et ne dit pas comment le MITM gère le TLS (certif de confiance ou logs sans contenu).
   - Risque concret : un composant additionnel avec sa propre surface (mitmproxy à patcher manuellement, pas d'auto-update) qui tombe en panne au pire moment et rend la VM aveugle ou bloque le trafic.
   - Question de décision : couper le proxy, ou nommer le trafic à inspecter et la politique TLS — sinon, c'est un « optionnel fort » qui finira fort et obligatoire.

6. [SEVERITY: MEDIUM] [hypothèse / périmètre fonctionnel] La supervision read-only est fixée sur 4 commandes sudoers sans aucun cas d'alerte défini.
   - Prémisses non déclarées : le doc suppose que `systemctl status`, `journalctl -n`, `docker ps`, `df` suffisent à « superviser » ; ce qu'on surveille réellement (unités, disques, conteneurs) et les seuils d'alerte ne sont jamais déclarés.
   - Risque concret : la première vraie alerte exigerait une commande hors liste → extension ad hoc de la surface read-only, précisément au moment où le modèle « read-only » devrait être figé.
   - Question de décision : lister les cas d'alerte cibles (quoi, seuil, qui est notifié) et en déduire la liste de commandes — ou admettre que « supervision » = inspection manuelle sur demande.

7. [SEVERITY: MEDIUM] [hypothèse / durabilité] « Cibles ajoutées par chat » + inventaire « dans l'état de session » + scripts statiques sur cibles : trois mécanismes non spécifiés.
   - Prémisses non déclarées : que l'état de session est durable et fiable comme audit ; que n'importe quel chatteur peut ajouter une cible (pas de restriction d'identité déclarée) ; que les scripts sont déjà présents sur les cibles — alors que les mettre est une écriture vers des cibles déclarées read-only, par un canal non déclaré.
   - Risque concret : perte ou corruption de l'inventaire à un reset de session ; déploiement initial du monitoring impossible par le flux « ajout par chat » tel que spécifié.
   - Question de décision : où vit l'inventaire (fichier gité ?), qui est autorisé à ajouter/retirer une cible, et par quel canal les scripts statiques arrivent-ils sur les cibles ?

8. [SEVERITY: MEDIUM] [hypothèse / faisabilité] nftables exige le root ; l'allowlist ne peut pas être maintenue par l'user non-root sans sudo — contradictoire avec « cibles ajoutées par chat ».
   - Prémisses non déclarées : que la règle d'allowlist peut être ajoutée automatiquement quand une cible est ajoutée, alors que nftables = CAP_NET_ADMIN = root, et que la VM est « sans sudo ».
   - Risque concret : chaque nouvelle cible = intervention manuelle root via le proxy SSH (lente, sujet à erreur) ; l'automatisation « ajout par chat » est une illusion.
   - Question de décision : qui applique les changements nftables (owner manuel ? sudo restreint au owner ?), et le flux d'ajout de cible déclenche-t-il un ticket manuel plutôt qu'une automatisation ?

9. [SEVERITY: MEDIUM] [audit / SPOF] Le bot Telegram « interface unique ET piste d'audit » n'a ni contrôle d'accès ni stockage d'audit déclaré.
   - Prémisses non déclarées : que le bot est accessible uniquement par le propriétaire (pas de liste d'IDs utilisateurs) ; que l'audit « traçable » signifie l'historique Telegram, dont la rétention et l'accès sont contrôlés par Telegram.
   - Risque concret : fuite du token bot (l'un des 3 seuls credentials de la VM) = un attaquant obtient l'interface propriétaire entière, gestion de cibles comprise ; aucune copie locale de l'audit n'est déclarée.
   - Question de décision : restreindre le bot à des IDs utilisateurs explicites et dupliquer l'audit (logs locaux de validations) sur la VM, ou accepter l'historique Telegram comme audit unique ?

10. [SEVERITY: MEDIUM] [périmètre] « Multi-repos » n'est jamais quantifié : repos, cadence de scan, « autopilote » indéfinis.
    - Prémisses non déclarées : que le nombre et la taille des repos sont compatibles avec une VM de labo et les quotas du modèle local ; que « autopilote suggestions » veut dire un cron non supervisé (non défini).
    - Risque concret : scans Trivy + tri par le modèle + génération de PRs peuvent saturer la VM ou dépasser les quotas Unistra, sans qu'aucune limite ni seuil ne soit déclarable.
    - Question de décision : lister les repos visés et la fréquence de scan ; définir « autopilote » (cron seul, ou cron + notification ?).

11. [SEVERITY: LOW] [YAGNI] Renovate « en option » duplique partiellement le modèle de PR qu'on construit.
    - Prémisses non déclarées : que l'option Renovate coexistera avec opencode sans redondance, alors que Renovate propose déjà des PR de bump de dépendances.
    - Risque concret : à l'implémentation, le périmètre d'opencode « bumps de pins » disparaît ou se recoupe ; un outil de plus à patcher manuellement (pas d'auto-update).
    - Question de décision : trancher maintenant Renovate oui/non ; si oui, opencode ne fait que les patches manuels ?

12. [SEVERITY: LOW] [altitude / weeds] La spec descend aux règles nftables et aux entrées sudoers, hors de l'altitude d'une spec.
    - Prémisses non déclarées : que ces listes précises survivront au provisioning ; le doc ne dit pas comment elles seront vérifiées contre la réalité de la VM.
    - Risque concret : fausse précision qui dérive à la première mise en prod, documentation morte non maintenue.
    - Question de décision : garder la spec au niveau politique (« accès read-only OS + conteneurs », « egress strict allowlist ») et déplacer les listes de commandes dans un runbook de déploiement ?

13. [SEVERITY: LOW] [déploiement] Le critère d'acceptation de la palier 1 est vague.
    - Prémisses non déclarées : que « vérifier que l'allowlist tient » est mesurable tel quel ; pas de test défini.
    - Risque concret : validation subjective du premier palier ; le test de drop-logué pourrait être contourné sans s'en rendre compte.
    - Question de décision : définir le test concret (probe egress bloquée → log nftables → alerter via le bot ?) et l'écriture du résultat attendu.

14. [SEVERITY: LOW] [hypothèse] « vSphere dernier recours » = exception d'inbound jamais déclarée.
    - Prémisses non déclarées : que le propriétaire dispose d'un accès console vSphere ; l'inbound déclaré est « 0 sauf SSH proxy » — vSphere est un 3e chemin.
    - Risque concret : canal hors bande non documenté, invisible pour l'audit réseau.
    - Question de décision : déclarer vSphere comme exception inbound explicite (ou le couper du doc si l'accès console n'existe pas).
