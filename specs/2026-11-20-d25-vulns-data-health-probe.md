# Spec — santé CVE : remplacer la sonde Vuls 8791 par la fraîcheur des caches natifs (D25)

Date : 2026-11-20. Suite directe du cutover natif D25 (spec
`2026-11-19-d25-native-cve-matcher.md`, cutover opéré le 19/11).

## Contexte

Le cutover D25 a retiré le serveur Vuls du hub (conteneur + DB −15 Go,
engine=native). La détection est assurée par `hub/vulns/detect.py` (moteur
natif) sur données focalisées en cache : `hub/data/_cve/`
(`st.json` Debian Security Tracker + `oval_<codename>.json` par codename
Ubuntu), refresh quotidien par `watchtower-vulns-data-refresh.timer`
(`detect.py --refresh`, swap atomique → le mtime est le témoin fiable du
dernier fetch réussi ; un fetch mort garde le cache).

Reste : `hub/analysis/analyze.py` (section `hub`) sonde encore
`127.0.0.1:8791` (DEFAULT_VULS) → ligne permanente
`vuls: error(URLError)` dans `data/analysis/latest.json` (section
`hub.services`) pour un service qui n'existe plus. Trompeuse en lecture
opératrice (observed 11/20), silencieuse pour la veille (stable), mais
fausse.

Conforme spec D25 § Refresh : « stale > max_age → ligne d'alerte,
réutilise le pattern watch existant » (le pattern = le rendu générique des
services non ok dans `actor.hub_health_lines`, déjà en place).

## Périmètre

1. `hub/analysis/analyze.py` :
   - Retirer la sonde `("vuls", "/", None)` de `hub_section`, ainsi que
     `DEFAULT_VULS` et l'argument `--vuls-url` (aucun consommateur :
     `watchtower-analyze.service` ne le passe pas).
   - Nouveau contrôle `vulns_data` DANS `hub_section` (fraîcheur des
     caches, pas de sonde HTTP) :
     - Sources : ST via `cve_data.age_s(data_dir, now)` vs
       `cve_data.DEFAULT_MAX_AGE_S` ; OVAL via `ovaldata.age_s(data_dir,
       cn, now)` vs `ovaldata.DEFAULT_MAX_AGE_S` pour chaque
       `cn in ovaldata.DEFAULT_CODENAMES`.
     - Import de `cve_data` / `ovaldata` (`hub/vulns/`) dans le même style
       sys.path que l'import digest existant (l'analyseur tourne en
       script, pas en package).
     - Verdict dans `services` : `vulns_data` =
       - `ok` : tous les caches présents ET âge ≤ max_age ;
       - `stale` : au moins un cache présent mais âge > max_age ;
       - `missing` : au moins un cache absent (âge = None).
     - Détail en `vulns_data_ages` (clé de la section `hub`, au niveau
       `services`) : `{source: age_hours|None}`, arrondi 1 décimale,
       `None` si absent. Sources : `debian-st`, `ubuntu-<codename>`.
     - `hub_section` reçoit `data_dir` et `now` (déjà disponibles dans
       `build_report`) : ajuster la signature et le call site.
   - Docstrings : en-tête de module (« loki / vuls / enrollment » →
     « loki / enrollment / gateway + fraîcheur caches CVE ») et
     `hub_section`.

2. `hub/report/actor.py` : docstring de `hub_health_lines` uniquement
   (le rendu itère `services` de façon générique — aucune logique à
   changer ; `vulns_data` non ok ressort déjà comme ligne, ok reste
   silencieux).

3. Tests :
   - `hub/analysis/test_analyze.py` : nouveaux tests de `hub_section`
     pour `vulns_data` — `ok`, `stale`, `missing` (caches factices en
     tmp_path, mtimes posés, `now` injecté) + présence de
     `vulns_data_ages` cohérente. Mettre à jour tout test existant
     qui assert `services.vuls`.
   - `hub/report/test_actor.py` : fixtures `"vuls": "error(URLError)"`
     → `"vulns_data": "stale"` et `"vuls": "ok"` →
     `"vulns_data": "ok"` (les assertions de comportement restent les
     mêmes : ligne non ok ressort, tout ok = silencieux).

4. Docs :
   - `README.md` (~ligne 160 et ~484) : « sonde
     loki/vuls/enrollment/gateway » → « sonde
     loki/enrollment/gateway + fraîcheur des caches CVE (ST + OVAL,
     max_age 24 h) ».
   - `deploy/systemd/watchtower-analyze.service` : commentaire « URLs
     par défaut (127.0.0.1:8794/8791/8790) » → 8794/8790.

## Hors périmètre

- `hub/vulns/*` (detect/refresh/stdata/ovaldata) : le comportement de
  fraîcheur est déjà correct (swap atomique, mtime témoin).
- Script monitor `watchtower-night-watch.sh` (hors repo) : éventuelle
  ligne `hub:vulns_data` en follow-up Hermes, pas ici.
- `WATCHTOWER_VULS_URL` dans `watchtower-vulns-detect.service` :
  toujours consommé par les moteurs vuls/shadow (rollback D25).
- Le job watch (en pause), client/ (aucun changement → pas de
  régénération bootstrap).

## Tests (gate)

- Nouveaux unit tests `vulns_data` ok/stale/missing (+ détail âges).
- `env -u PYTHONPATH ~/.venv-wt/bin/python -m pytest hub/ -q` →
  baseline 273 verts @ fd41260 + les nouveaux tests (276 attendus, ou
  plus si le découpage de tests diffère — zéro rouge, zéro saut
  inexpliqué).
- `hub/analysis/test_analyze_flow.sh` : SKIP propre hors hub (ici on est
  sur le hub : si lancé localement il passe contre le vrai Loki ; le
  step « hub flows » du CI l'exécute et SKIPpe sur les runners GitHub).
- Pas de changement `client/` → pas de `regen_bootstrap.py`, pas de
  test bootstrap à exécuter.
