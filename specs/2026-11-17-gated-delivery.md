# Spec : livraison gated — passage par l'agent avant tout email/alerte

Date : 2026-11-17 — Statut : validée (user, option A : « Passage par moi +
SLA de sécurité »)

## Contexte

Incident réel (user, 2026-11-17) : email « non pertinent » reçu — **1800
lignes** (une par CVE) sur une cible pourtant à jour. Cause :
`hub/alert/notify.py` envoie **un email par run listant TOUTES les CVE
« update-available »** ; au premier scan d'une cible, la liste complète
explose (1875 sur une cible — toutes sur `linux-image-6.1.0-54-amd64`,
46 sur l'autre — toutes sur `linux-image-6.12.115+deb13.1-amd64`). L'email est
une décharge, pas une décision : le triage (sévérité, paquet, version fix)
existe déjà dans l'analyse.

Factes vérifiées (le contenu est réel, c'est la forme qui est inactionnable) :
- Cible Debian : installé `6.12.115-2`, fix dispo `6.12.117-1` (46 CVE) — vercmp
  négatif, l'update existe (kernel : correction = apt upgrade + reboot).
- Cible Ubuntu : installé `6.1.190-1`, fix dispo `6.1.192-1` (1875 CVE).
- `state.json` : dedup par `host|CVE` (1100+ entrées livrées), email SMTP
  fonctionnel.

Décision user (option A) : **tout email/alerte passe par l'agent avant
envoi** — l'agent juge la pertinence (contexte du parc, faux positifs,
réinitialisation, redondance avec le rapport quotidien), puis approuve
(envoi) ou écarte (raison tracée). Filet de sécurité : un item en attente
plus de **2 h**, ou un item **critique** (disque ≥ 95 %), est envoyé
automatiquement avec la mention « non révisé par l'agent ».

## Périmètre

1. `hub/alert/gate.py` (NOUVEAU, module partagé) — le protocole d'item :
   - **Item** = un fichier JSON atomique dans `<data>/alerts/pending/<id>.json` :
     `{id, kind: "cve"|"disk"|"report", hosts, subject, message (corps
     rendu), critical: bool, created_ts, attempts}`.
   - `stage(...)`, `list_pending(data_dir)`, `deliver(item, send_fn)` →
     SMTP (mail.py) avec repli Matrix (matrix.py) si down ; `dismiss(item,
     reason)` ; `sla_scan(...)` : items `critical` OU âge > `SLA_S`
     (défaut `7200`, env `VIGICORTEX_ALERT_SLA_S`) → envoi avec en-tête
     « non révisé par l'agent (SLA) » ; échec canal → item reste pending
     (`attempts` +1, réessayé au run suivant) ; cap 24 h → abandonné + log.
   - **Audit** `<data>/alerts/audit.json` : `delivered: {id: {ts, via,
     reviewed_by: "agent"|"sla"}}` et `dismissed: {id: {ts, reason}}` —
     rétention 7 j (purge à l'écriture).
   - Un item livré/écarté est **supprimé** de `pending/` (la rétention
     vit dans l'audit).
2. `hub/alert/notify.py` (notifieur CVE) :
   - `build_message` **consolidé** : par cible — total, top 10 CVE (triés
     par sévérité), paquets concernés avec compteurs + versions
     installées/fix, commande de correction. PLUS la liste exhaustive.
   - `run` (le timer) : **stage** l'item consolidé au lieu d'envoyer ;
     dedup par `host|CVE` conservé dans `state.json` (section `delivered`,
     7 j) — un item stage/écrit marque ses CVE delivered pour ne pas
     re-stager ; la section `pending` par-CVE (retry canal) est
     **remplacée** par le pending par item (gate.py).
   - `run` appelle aussi `sla_scan` (filet de sécurité, même timer 15 min).
   - Nouveaux sous-commands CLI (usage agent) : `pending` (liste + corps),
     `deliver --id <id>`, `dismiss --id <id> --reason "…"`.
3. `hub/alert/disk_alert.py` :
   - seuil **warn (85 %)** → item staged (`critical: false`) ; seuil
     **critical (95 %)** → **envoi immédiat** (pas de gate — c'est l'urgence
     qui doit passer) + trace en audit `reviewed_by: "direct"`.
   - Levées de seuil : comme aujourd'hui (info, envoyée directement — pas
     une alerte).
4. `hub/alert/report_mail.py` (rapport quotidien) :
   - garder la logique `_notable` (ne s'exprimer que si changement
     notable) ; **stager le brouillon** au lieu d'envoyer (`kind:
     "report"`) ; SLA 2 h (un rapport non révisé part avec la mention —
     comportement de secours, jamais de perte).
5. `scripts/vigicortex-night-watch.sh` (job agent, hors repo — corrigé par
   l'assistant, pas par opencode) :
   - retirer les lignes RC (obsolètes, D23) ; ajouter à l'état : nombre
     d'items pending, âge du plus ancien, kinds — le job gated réveille
     l'agent quand une ligne change. Livraison à l'user = email/CLI,
     jamais RC.
6. Tests (MÊME commit que le code — règle générateur/assertions) :
   - `hub/alert/test_gate.py` (NOUVEAU) : stage/list/deliver/dismiss,
     SLA (critical immédiat, âge > SLA, mention « non révisé »), retry
     canal down, cap 24 h, audit + rétention, suppression du pending.
   - `test_notify.py` : update — le message consolidé (top 10 + compteurs,
     PAS la liste exhaustive ; assert sur un corpus > 10 CVE), le run
     **stage** (aucun appel SMTP injecté), le dedup par-CVE empêche le
     re-stage, `deliver`/`dismiss` fonctionnent.
   - `test_disk_alert.py` : update — warn staged / critical immédiat /
     levée directe.
   - `test_report_mail.py` : update — stager au lieu d'envoyer (logique
     notable inchangée).
   - `test_pending_health.py` : le chien de garde lit maintenant
     l'audit/pending par items — adapter si ses inputs changent.
   - Barre pytest : 168 + nouveaux tests, tout vert.
   - Flow condition réelle (hub, avant commit) : sur une COPIE tmp du
     data-dir prod, `notify.py run` → item staged correct (consolidé,
     pas d'email envoyé — SMTP non appelé, vérifier par injection de
     fonction qui lève si appelée) ; `sla_scan` avec envoi stubbé ;
     `deliver`/`dismiss` ; rien ne touche le `pending/` prod réel.

## Hors périmètre

- Le contenu des CVE (les 46 / 1875 détectés sont de vrais updates
  kernel dispo — la correction, c'est apt upgrade + reboot sur les cibles ;
  le gate change la forme de l'alerte, pas le fait).
- `mail.py` / `matrix.py` (transports, inchangés).
- L'heure du rapport quotidien (00:00 CET, inchangée).
- Le classifieur `analyze.classify_vuln` (vérifié correct sur les cas
  réels : vercmp installé < fix).
- Les unités systemd (ExecStart inchangés : `run` reste l'entrée du
  timer ; seuls les sous-commands agent sont nouveaux).

## Comportements attendus (contrat)

1. Un premier scan de cible → **un** item pending consolidé (pas d'email
   direct) ; l'email (si approuvé) contient total + top 10 + paquets.
2. Agent approuve → email envoyé, audit `reviewed_by: "agent"`.
3. Agent écarte → rien n'est envoyé, audit `dismissed` + raison.
4. Rien fait pendant 2 h → envoi automatique avec mention « non révisé
   par l'agent (SLA) » ; audit `reviewed_by: "sla"`.
5. Disque ≥ 95 % → envoi immédiat (jamais gated), audit `reviewed_by:
   "direct"` ; disque 85 % → gated.
6. Canal SMTP down → item reste pending, réessayé ; après 24 h → abandonné
   + log (jamais de perte silencieuse — le pending_health signale).
7. Le rapport quotidien notable est stagié ; l'agent peut l'écarter si le
   contenu n'est pas pertinent (ex : bruit d'initiation).
8. **Repli « LLM indispo → mail classique »** : l'agent (job watch) touche
   `alerts/agent_heartbeat` à chaque réveil (sub-command `notify.py
   heartbeat`). Si ce heartbeat est **absent ou plus vieux qu'`AGENT_WINDOW_S`**
   (défaut 30 min, env `VIGICORTEX_AGENT_WINDOW_S`), le run envoie l'alerte en
   **email direct** (mention « agent indisponible — envoi direct (repli
   LLM) ») au lieu de la stager — l'agent ne viendra pas la juger. Le dedup
   n'est posé QUE si l'envoi réussit : si les canaux sont down, le run suivant
   re-tente (jamais de perte silencieuse). `deliver`/`dismiss` rafraîchissent
   aussi le heartbeat (une action agent = LLM dispo). Le SLA (point 4) reste
   le filet de fond pour un item déjà stagié.

## Suites (après push)

- Deploy hub (action user) : `cd /opt/vigicortex && sudo git pull &&
  sudo bash deploy/hub-deploy.sh`.
- Correction + réactivation du job `vigicortex-watch` (cron agent, par
  l'assistant) : réveille l'agent sur nouvel item pending / changement
  d'état ; livraison email/CLI.
- Migration : `state.json` existant compatible (section delivered
  conservée — les CVE déjà livrées ne sont pas re-stagiées 7 j ; section
  pending par-CVE désormais ignorée, purgée au prochain run).
