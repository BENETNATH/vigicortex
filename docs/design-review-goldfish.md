# Review Goldfish — persona Skeptical Product Manager / Design (egm-design)

> **Document historique** : revue de conception de `spec.md`, conservée pour
> la traçabilité des décisions. L'état actuel est dans [README.md](../README.md).
Cible : `spec.md` (VM monitoring/sécurité IGBMC, Hermes) — lu en contexte zéro.
Format : flat-list EGM. Sévérité + catégorie + prémisses non déclarées / risques / questions de décision.

---

## HIGH

[HIGH] [architecture / principe] Le principe directeur « capteur, pas acteur — n'écrit jamais rien hors d'elle-même » (L4) est violé par la mission 2 : ouvrir une PR est une écriture sortante vers GitHub (L44–45, « la seule écriture egress »).
  - Risque : toute l'histoire de confiance repose sur un principe que le document se dément ; un lecteur ne peut pas savoir si « jamais » est absolu ou « sauf GitHub ».
  - Question : reformuler en « capteur pour les cibles labo, acteur-contraint (PR-only) pour GitHub » — ou retirer l'un des deux.

[HIGH] [réseau / faisabilité] L'allowlist egress (L22–26) ne permet pas la mission 2 : `gh` exige `github.com`/`api.github.com`, Trivy exige la mise à jour de sa base de vulns (feed) et, si scan d'images, la récupération des images ; aucun de ces egress n'est listé, le reste = « drop ».
  - Risque : en l'état, Trivy + `gh` ne peuvent pas fonctionner — blocage dur de la mission 2.
  - Question : ajouter github + registres + feed Trivy à l'allowlist (et relister), ou restreindre Trivy au manifest/déps sans scan d'image.

[HIGH] [credentials] Le set de credentials déclaré (L14) = bot token + compte labo read-only + clé modèle ; la mission 2 requiert un token GitHub pour ouvrir des PR — absent du set.
  - Risque : contradiction interne ; le token GitHub est un credential d'écriture qu'on n'avait pas déclaré.
  - Question : quel scope exact pour le token `gh` (PR/push vs merge) ? et l'ajouter au set déclaré.

[HIGH] [sécurité / prompt-injection] La centrale est un pipeline données labo → LLM → PR : un acteur qui peut écrire dans une cible (log, commentaire, nom de CVE) injecte des instructions que le modèle lit, qui peuvent déboucher sur une PR malveillante mergée par un humain.
  - Risque : les entrées labo ne sont jamais traitées comme non-fiables ; pas de sanitation, pas de garde-fou anti prompt-injection.
  - Question : définir « données labo = untrusted input » + revue humaine obligatoire du diff (pas merge aveugle).

[HIGH] [exécution / faisabilité] opencode est un agent qui exécute pour produire un patch ; le doc dit « jamais l'exécution » (L42) et l'egress nécessaire pour builder/vérifier un patch (registres npm/pypi) est absent de l'allowlist.
  - Risque : « mode propositions » ≠ absence d'exécution ; un patch non buildé est non vérifiable → PR de mauvaise qualité.
  - Question : opencode produit-il des PR « diff seul » (pas de build) ou build-il ? Si build, quel egress + quelle sandbox ?

## MEDIUM

[MEDIUM] [supervision / user-flows] La mission 1 « supervision » n'a ni seuils, ni cadence, ni politique d'alerte : les seules commandes sont des snapshots (`systemctl status`, `journalctl -n`, `docker ps`, `df`, L33).
  - Risque : « surveillance » sans alerte = snapshots que personne ne lit ; alert fatigue ou silence total selon une cadence non définie.
  - Question : quelles métriques, quel intervalle, quelle règle d'alerte (criticité, dédup, silences) ?

[MEDIUM] [user-flows / 3AM] Aucune politique 3AM / paging définie : le bot Telegram est l'interface unique ET la piste d'audit (SPOF pour la sortie ET l'audit) ; rien ne dit si un incident critique page le propriétaire ou attend le matin.
  - Risque : modèle Unistra down OU Telegram down ⇒ système muet et non-audit.
  - Question : quoi avertir à 3AM, quel canal de repli, et comment garantir l'audit si le bot est down ?

[MEDIUM] [données / durabilité] L'inventaire des cibles est « traçé dans l'état de la session Hermes » (L37) : cet état est volatile (reset, compression, nouvelle session).
  - Risque : perte d'inventaire au redémarrage ; les cibles « ajoutées par chat » disparaissent.
  - Question : stockage durable de l'inventaire (fichier/DB) + comportement au redémarrage.

[MEDIUM] [données / confiance] La Décision A (L23) fait reposer toute la confidentialité labo sur le fait que le modèle Unistra est dans le périmètre ; la confiance d'Unistra (logs des prompts, retention, entraînement) n'est jamais déclarée.
  - Risque : les seules données labo qui quittent le réseau labo vont à Unistra ; si elle n'est pas fiable, « zéro sortie de prompt labo vers un tiers » est faux.
  - Question : déclarer explicitement l'hypothèse de confiance d'Unistra + ses garanties.

[MEDIUM] [sécurité / PR] « le merge = autorisation » (L44) mais rien ne dit qui merge ni si le token `gh` de la VM a le scope merge ; si le bot « valide » puis la VM merge, c'est une écriture par la VM (façade read-only).
  - Risque : le modèle PR peut être contourné si la VM peut merge.
  - Question : le merge se fait-il hors VM (par le propriétaire) ? confirmer que le token `gh` n'a PAS le scope merge.

[MEDIUM] [scope] Duplication Renovate vs opencode (les deux produisent des PR de bumps, L42–43) et « Renovate en option » sans décision.
  - Risque : deux sources de PR de bump = confusion de propriété + scope creep.
  - Question : qui gère les bumps de dépendances, opencode ou Renovate — et Renovate est-il in ou out ?

## LOW

[LOW] [scope / critères] Aucun critère de succès mesurable (délai de détection d'une faille critique, taux de faux positifs, couverture des cibles) ; « validé en conception » est infalsifiable.
  - Question : 2–3 critères mesurables par mission.

[LOW] [déploiement] Les paliers (L55–59) disent « chaque étape validée » sans moyen ni preuve (ex. palier 1 « vérifier que l'allowlist tient » = comment ?).
  - Question : critère de validation + preuve exigée par palier.

[LOW] [scope] « ensemble minimal » de skills (L15) non listé ; le passage SkillSpector est une porte par-skill, pas un contrôle de périmètre ; « minimal » est infalsifiable sans liste.
  - Question : lister les skills v1.

[LOW] [credentials] Le bot token (credential d'écriture/audit) vit sur la VM censée être un capteur passif ; pas de rotation ni de scope limité mentionnés.
  - Risque : compromission de la VM = impersonation du système + lecture de l'audit.
  - Question : rotation du token + minimisation du scope du bot.

[LOW] [sécurité / exfiltration] `journalctl -n` (L33) peut lire des secrets dans les logs → canal d'exfiltration si la VM est compromise ou le modèle prompt-injecté.
  - Risque : « read-only » ≠ « sans sensibilité » ; les logs peuvent contenir des tokens.
  - Question : filtrer/masquer les secrets dans les lectures journal.

[LOW] [sécurité / périmètre] vSphere est un accès hôte root (L53) : la VM n'est pas un périmètre de sécurité contre un opérateur root ; le vrai périmètre est le réseau labo.
  - Risque : le document laisse croire que la VM est un périmètre ; ce n'est pas le cas face à un opérateur privilégé.
  - Question : afficher explicitement que le périmètre de confiance = réseau labo, pas la VM.
