# D32 — Prévision de capacité disque (20 nov. 2026)

## Problème

L'alerte disque (disk_alert, seuils 85/95) est réactive : elle sonne quand
le seuil est déjà franchi. Aucune prévision — une partition qui grossit
lentement surprend à 85 %.

## Décision

Échantillonnage **horaire** dans le digest (qui tourne déjà à l'heure, 0
coût de timer en plus) + pente par moindres carrés :

- `data/_capacity/samples.json` — `{host|mount: [{ts, pct}]}`, rétention
  21 j, plafond 600 points/mont (~40 Ko), répertoire en **2770** (leçon
  D27 : UMask 027).
- Pente sur fenêtre 14 j, ≥12 points, **palier de bruit 0,05 %/j** (en
  dessous = pas de tendance, pas de prévision — évite les faux ETAs sur
  du bruit de mesure).
- ETA : jours avant warn (85 %) et crit (95 %), uniquement pour les
  croissances nettes.
- Champ `capacity` par host ET hub dans le rapport.
- Diff : `new_capacity_alerts` (prévision passe **sous 7 j** avant warn —
  le seuil d'alerte) / `cleared_capacity_alerts` (retour au-dessus).
  Une prévision déjà sous le seuil n'est pas rebramée (comme les alertes
  disque).
- Rendu : `CAPACITY <host>:<mount> → 85 % dans ~N j (rate %/j, 95 % dans ~M j)`.
- **Notable** du rapport quotidien (report_mail._notable) ; les cleared ne
  le sont pas.
- La sévérité « actuelle » (85/95) reste du ressort du notifieur disque —
  D32 n'ajoute pas d'alerte immédiate, seulement la prévision.

Premières prévisions exploitables après ~1 j d'histoire (12 points
horaires) ; fiables après quelques jours.

## Tests

6 tests digest (ETA croissance/plateau/bruit/peu de points, sampler
append+rétention+2770, attach+diff new/cleared/pas de rebramé, rendu) + 1
report_mail (notable). Barre : 326 → 332.

Dry-run prod 20/11 : 20 (host, mount) échantillonnés, dir 2770, 1er run
sans ETA (pas d'histoire) — comportement attendu.
