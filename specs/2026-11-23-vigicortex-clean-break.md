# Spec — VigiCortex : clean break de nommage (watchtower → vigicortex, zéro IGBMC)

Date : 2026-11-23 · Statut : approuvée (user, « GO »)

## Contexte

Le projet « watchtower » devient **VigiCortex** (marque) / **`vigicortex`**
(identifiant technique, minuscule, sans caractère spécial). Cassure totale :
aucun lien résiduel avec l'ancien nom ni avec IGBMC (docs, code, prod,
Hermes). Le repo actuel est privé ; IGBMC reste présent dans ~14 fichiers du
tree et dans l'historique git → **nouveau repo** `BENETNATH/vigicortex`,
histoire vierge, initial release **v1.0.0**. L'ancien repo : privé + archivé
(conservé ; suppression uniquement sur ordre explicite).

## Mapping (exhaustif)

| Auparavant | Maintenant |
|---|---|
| `Watchtower` (display : titres, subject emails, fallbacks) | `VigiCortex` |
| `watchtower` (technique : unités, chemins, user, fichiers, labels) | `vigicortex` |
| `WATCHTOWER_*` (54 env vars) | `VIGICORTEX_*` |
| `wt-*` (containers `wt-loki`/`wt-gateway`, `wt-genlogs`, préfixe tmp `wt-alloy.`) | `vc-*` |
| unités `watchtower-collect/sync/alloy/*.{service,timer}` (15 fichiers) | `vigicortex-*` |
| `/opt/watchtower` → `/etc/watchtower` → `/var/lib/watchtower-alloy` | `/opt/vigicortex` → `/etc/vigicortex` → `/var/lib/vigicortex-alloy` |
| user + groupe `watchtower` (hub) | `vigicortex` |
| `watchtower.db` (défaut `WATCHTOWER_DB`) | `vigicortex.db` |
| `/root/watchtower-hub-secrets.env` | `/root/vigicortex-hub-secrets.env` |
| `StateDirectory=watchtower-alloy` | `StateDirectory=vigicortex-alloy` |
| IGBMC (README, docs/spec.md, design reviews, commentaires) | vocabulaire neutre : « cibles approuvées », « labo » |

Invariants (ne changent PAS) : ports (8790/8792/8794), images docker
(`grafana/loki:3.4`, `nginx:alpine`), binaire `alloy` (tooling externe),
`vuls` (tooling externe), label Loki `host` (continuité des streams : les
requêtes s'appuient sur `host="X"` ; si un label `job` portait le nom ancien,
les vieux streams expirent à la rétention 168 h — sans action).

## Contrats

- **V1 — Tree pur** : après renommage, `grep -ri 'watchtower\|igbmc'` (hors
  `.git`) = 0 occurrence dans le nouveau tree. Garde de test dans le repo.
- **V2 — Suite verte post-rename** : pytest hub (barre 335) + les 9 harnais
  client + bootstrap embed 11/11, sans aucun changement de sémantique — le
  renommage est mécanique (noms), pas logique.
- **V3 — Bootstrap régénéré** du tree renommé (content-addressé), commit
  distinct `chore(client)`.
- **V4 — Migration flotte en place** (`deploy/migrate-vigicortex.sh`, TDD) :
  par machine — stop unités anciennes → renommer chemins/user → installer
  unités nouvelles → démarrer. **Tokens, historique de push, données Loki et
  positions Alloy (`/var/lib/...`) préservés** ; idempotent (deuxième run =
  no-op avec exit 0) ; dry-run par défaut (`--apply` pour exécuter) ; échec
  = rollback des renoms avant exit. Fenêtre de coupure ~2 min/machine.
  Ordre : hub d'abord (l'origine du client tree), puis les 2 cibles.
- **V5 — Hermes migré** (après validation prod) : jobs cron renommés
  (`vigicortex-*`), skill renommé, `.env` (`VIGICORTEX_*`), subject emails
  « VigiCortex ». Rien ne référence plus l'ancien nom côté agent.
- **V6 — Release initiale** : tag `v1.0.0` + release « VigiCortex — 1.0.0
  (clean break) » ; CI verte avant le tag.

## Périmètre HORS migration (à faire manuellement, listé)

- Topic ntfy : si la valeur contient l'ancien nom → nouveau topic +
  réabonnement téléphone (action user ; valeur dans le .env, jamais dans le
  repo).
- Conteneurs `wt-loki`/`wt-gateway` → `vc-loki`/`vc-gateway` : recréés par la
  migration hub (compose renommé) — la config Loki (rétention) est dans le
  volume, préservée ; les flux des cibles reprennent (offsets Alloy côté
  cible).
- Le hub est sa propre cible : sa log-sources.conf référence `docker:wt-*` →
  passe à `docker:vc-*` par la migration (régénération `alloy.hcl` incluse).

## Risques & garde-fous

- Renommage user hub : les fichiers `640 watchtower:watchtower` suivent via
  `chown -R` (migration) ; les unités portent `UMask=027` → le piège
  makedirs/D27 reste couvert (code inchangé).
- Auto-update cibles : le sync se fait par l'unité renommée depuis le manifest
  du hub renommé — aucune référence croisée ancien→nouveau après cutover
  (l'ancien état `/etc/watchtower/client-sync.state` suit le rename du
  dossier, la première exécution du nouveau sync converge).
- Rien n'est supprimé : l'ancien repo archivé, l'ancien user supprimé
  seulement après validation de la migration hub.
