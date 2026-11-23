# Spec : D29 — remontée « reboot requis » (alerte santé + notable du rapport)

Date : 2026-11-20 — Statut : validée (user, options 1 et 2 : critère
notable du rapport quotidien + alerte événementielle du notifieur santé)

## Contexte

Quand une cible a fait `apt upgrade` (nouveau kernel, ou tout paquet
necessitant un reboot) **sans rebooter**, le kernel chargé reste le
vieux : les CVEs kernel restent `update-available` dans le triage
(`vulns/detect.py` ne garde que les binaires du kernel COURANT — règle
Vuls `runningKernelSrcPacks`), donc le correctif n'est pas « actif ».
Deux signaux existaient déjà mais ne sortaient pas de leur boîte :

- la ligne « REBOOT REQUIS » du rapport FR (`report/actor.py`) n'était
  rendue que SI le rapport quotidien était staged — et un seul
  basculement `reboot_required` n'était pas « notable » ;
- aucune alerte événementielle ne signalait l'apparition (ou la levée)
  du besoin de reboot.

Le payload metrics pousse déjà `reboot_required` (fichier Debian
`/var/run/reboot-required`, needrestart) et `reboot_required_pkgs`
(compteur) à CHAQUE run — aucun changement client requis.

## Règle 1 — alerte santé (hub/alert/disk_alert.py, notifieur D26)

- **Capteur** : `reboot_required is True` (bool strict — valeur
  malformée, chaîne ou null → aucune alerte) → alerte `warn`
  « reboot requis » (+ « N paquet(s) — correctifs non actifs » quand le
  compteur est connu).
- **Cibles** : `metrics.latest.json` frais (≤ 1 h, même règle de
  silence que charge/mémoire/swap : cible muette → non évaluée,
  pas de fausse levée).
- **Hub** : `local_metrics()` lit `/var/run/reboot-required` (+
  `.pkgs`) — la station de supervision est supervisée comme le reste.
- **Livraison** : warn = item STAGIÉ (kind `sante`, jamais direct) →
  l'agent approuve ou écarte. Levée : la cible pousse `False` (reboot
  fait) → message direct « reboot effectué — plus de reboot requis »,
  clé `host|reboot` retirée de l'état.

## Règle 2 — notable du rapport quotidien (digest + report_mail)

- `digest.diff_reports` détecte `reboot_changes` (cibles ET hub) dans
  les deux sens : `{host, from, to}`. Le diff exige les deux côtés
  connus (bool) — une cible sans metrics (None) ou un rapport ancien
  sans la clé hub ne produit pas de faux changement.
- `render_summary` : lignes `REBOOT <host>: requis (correctifs non
  actifs)` / `REBOOT <host>: effectué (plus requis)` ; comptées dans la
  condition « no change ».
- `report_mail._notable` : le passage **à requis** stage le rapport du
  jour (obligation nouvelle). La **levée seule** ne stage pas —
  l'alerte de levée du notifieur santé l'a déjà signalée.

## Tests (10 nouveaux, barre 306 → 316 verts)

- `test_metric_alerts.py` : `test_reboot_sensor_strict_bool` (True →
  warn + compteur ; False / absent / chaîne → rien),
  `test_map_reboot_required_fresh`, `test_map_hub_reboot`,
  `test_reboot_stages_warn_kind_sante` (item stagié, dedup
  `host|reboot`), `test_reboot_cleared_after_reboot` (levée directe
  « reboot effectué »), `test_reboot_stale_no_false_clear` (cible
  muette → ni levée ni oubli du suivi).
- `test_digest.py` : `test_diff_reboot_changes` (bascules cibles + hub
  dans les deux sens, pas de faux changement sur côté inconnu),
  `test_render_summary_reboot_lines`.
- `test_report_mail.py` : `test_notable_reboot_required` (True →
  notable), `test_notable_reboot_clear_only` (levée seule → pas
  notable).

## Vérification réelle (20/11, données prod)

- `serv-ics-tools-p-01` : `reboot_required=True, pkgs=2` (kernel mis à
  jour, non rebooté) → dry-run `disk_alert.py run --dry-run` :
  « [warn] serv-ics-tools-p-01 : reboot requis — 2 paquet(s) —
  correctifs non actifs » stagié.
- Bascules simulées sur copie temporaire des données prod :
  `True→False` → ligne `REBOOT …: effectué`, notable=False ;
  `False→True` → ligne `REBOOT …: requis`, notable=True.

## Effets

- Le cas « upgrade sans reboot » est désormais signalé à l'apparition
  (alerte stagiée) et à la levée (mail direct), au lieu de rester
  visible seulement si un autre changement notait le rapport.
- Aucun changement client : `vigicortex-collect.sh` pousse déjà les
  deux champs du payload metrics.
