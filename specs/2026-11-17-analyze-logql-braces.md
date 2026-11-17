# Spec : log_section — sélecteurs LogQL valides (accolades stream-selector)

Date : 2026-11-17 — Statut : validée (user : « oui, répare moi cela et push »)

## Contexte

Incident réel (hub, 2026-11-17) : dans `data/analysis/latest.json`,
`hosts.*.logs.status = "error"` sur **toutes** les cibles, depuis la première
version de l'analyzer (`5ba00c9`).

Cause racine : `log_section` (hub/analysis/analyze.py, ~ligne 289) construit
le sélecteur `base = f'host="{host}", {sel}'` avec des **matchers nus, sans
accolades** (`host="X", job="..." |= "Failed password"`). Loki v3.4 rejette
cette forme : `parse error: unexpected IDENTIFIER, expecting NUMBER or { or
(` → HTTP 400 sur chaque requête → `log_section` dégrade en
`{"status": "error", "signals": []}` (comportement par design : « Never
blocks the pipeline »).

Les tests CI n'ont jamais détecté le bug : `log_section` reçoit des fonctions
de requête **injectées** (`query_count`/`query_lines`) — le sélecteur n'est
jamais envoyé à un vrai Loki.

Vérifié en condition réelle (hub, sondes directes sur Loki v3.4 local) :
- `count_over_time({job="loki.source.journal.journal"}[3600s])` → **OK**
  (séries host=serv-ics-tools-p-01 / serv-pi-diggy-p-01).
- `count_over_time(host="…", job="…")[3600s])` (forme actuelle) → **400**.
- `{host="serv-pi-diggy-p-01"}` seul → OK, 171 lignes/h (le label `host`
  existe, posé par Alloy).

Le sélecteur valide pour chaque signal est :
`{host="<h>", job="loki.source.journal.journal"} |= "Failed password"`
(matchers DANS les accolades, pipeline de filtrage DEHORS).

## Périmètre

1. `hub/analysis/analyze.py` :
   - `SIGNALS` : restructurer les tuples de `(key, sel, tiers)` en
     `(key, matcher, pipeline, tiers)` — `matcher` = `job="loki.source.journal.journal"`,
     `pipeline` = `|= "Failed password"` (ou `|~ "…"`) pour chaque signal
     (les 6 entrées actuelles ont toutes la même forme matcher+filtre).
   - `log_section` : `base = f'{{host="{host}", {matcher}}} {pipeline}'` —
     les requêtes `count_over_time(base[…])` (qcount) et `query_range(base)`
     (qlines) utilisent ce même `base`.
2. `hub/analysis/test_analyze.py` :
   - Nouveau test unitaire : une `qc` factice **capture** le sélecteur reçu
     et on assert la grammaire — commence par `{host="h1", job=`, le
     pipeline de filtrage est **après** la clôture des accolades, et le
     sélecteur transmis à `qlines` est le même. Le test existant
     `test_log_section_error_degrades` reste (qc qui lève → status error).
   - Les tests existants `test_log_section_verdicts_and_ips` et
     `test_log_section_error_degrades` passent sans changement sémantique
     (mettre à jour si la restructuration des tuples l'exige).
3. `hub/analysis/test_analyze_flow.sh` (NOUVEAU, flow hub-only) :
   - Garde : pas sur le hub (Loki local injoignable) → `echo "SKIP: …";
     exit 0` (jamais rouge hors hub — piège E2E prod).
   - Sur le hub : `analyze.py run --data-dir <data prod> --out-dir <tmp>`
     avec le vrai Loki ; assert `hosts.<h>.logs.status == "ok"` (PAS
     `"error"`) pour chaque host présent au moins dans Loki ; nettoyer le
     tmp. Ce test est le garde-fou qui manquait : il fait passer le
     sélecteur réel au vrai Loki.
   - Ajouter au CI (`.github/workflows/ci.yml`, step « hub flows ») avec le
     même pattern que les autres flows hub-only (ils SKIP proprement) —
     attention : push de workflow = scope workflow ; le CI l'exécutera en
     SKIP (pas de Loki sur le runner), c'est le rôle du run manuel sur le
     hub.

## Hors périmètre

- Le contenu des signaux / seuils (`SIGNALS`, `_verdict`) — inchangés.
- Les cotes (4h/24h), la limite de lignes, l'auth Loki (l'instance locale est
  sans auth, exposée derrière la gateway htpasswd — inchangé).
- La dégradation `status=error` (elle reste le comportement de fallback si
  Loki est vraiment down — le nouveau test flow l'attrapera).

## Tests

- Unit : `~/.venv-wt/bin/python -m pytest hub/ -q` → barre : **168 verts**
  (167 + le nouveau test de grammaire).
- `bash hub/analysis/test_analyze_flow.sh` : SKIP propre hors hub
  (vérifié en local), PASS sur le hub (vérifié en condition réelle avant
  push, puis après).
- Condition réelle (sur le hub, avant commit) : `analyze.py run
  --data-dir /opt/watchtower/hub/data --out-dir /tmp/wt-analysis2` →
  `logs.status == "ok"` pour serv-ics-tools-p-01 ET serv-pi-diggy-p-01, avec
  les 6 entrées de signaux présentes (verdicts calculés, counts ≥ 0) au lieu
  de `status: error`.
- CI : suite complète verte au push (le flow nouveau SKIP sur le runner).
- Post-push (action user) : `git pull` sur le hub (le timer re-lit le fichier
  à chaque run, pas de restart nécessaire) ; vérifier `latest.json` au
  prochain run de l'analyzer.
