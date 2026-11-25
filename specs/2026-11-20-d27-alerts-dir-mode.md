# Spec : D27 — contrat de mode 2770 sur le data-dir d'alertes

Date : 2026-11-20 — Statut : validée (user, option A : « forcer 2770 dans
le code »)

## Incident

Le run de veille de 10:48 a vu le heartbeat LLM échouer :
`PermissionError` à l'écriture de `data/alerts/agent_heartbeat`. Diagnostic :
`data/alerts/` avait été créé à la volée par les timers (`User=vigicortex`,
`UMask=027`) via `os.makedirs(..., exist_ok=True)` **sans mode** →
0777 & ~027 = **750** : le groupe `vigicortex` n'avait pas le bit write.
L'agent (user de l'opérateur, groupe `vigicortex`, via `sg vigicortex -c`) ne peut
ni toucher le heartbeat ni écrire dans `pending/` → le run `notify` lit le
heartbeat comme périmé → le repli « LLM indispo → mail classique » est
permanent : chaque alerte part en email direct au lieu d'être stagiée pour
revue agent (le tri du gated-delivery est contourné — le risque de spam
CVE non triés qui a motivé la spec 2026-11-17-gated-delivery).

## Contrat

Le data-dir d'alertes (`<data>/alerts/`, et ses sous-dossiers `pending/`)
vit en **2770** `vigicortex:vigicortex` (rwxr-s---) : les timers écrivent
en tant que `vigicortex`, l'agent écrit en tant que groupe.

## Implémentation

`gate.ensure_dir(path)` (helper partagé, `hub/alert/gate.py`) :

- crée chaque niveau manquant jusqu'à `path` (makedirs) ;
- **converge le mode** de chaque niveau créé ET de `path` lui-même si son
  mode diffère — auto-réparation d'un 750 hérité sans re-deploy manuel ;
  mode déjà correct = no-op ;
- `OSError` (chmod refusé) → warn journalisé, **jamais d'exception**
  (contrat : le timer et la CLI agent ne s'arrêtent pas).

Trois call-sites remplacés (`os.makedirs(dirname, exist_ok=True)` →
`gate.ensure_dir(dirname)`), les seuls créateurs du data-dir d'alertes :

- `gate._atomic_write` (heartbeat, items pending, audit.json) ;
- `notify.save_state` (alerts/state.json) ;
- `disk_alert.save_state` (alerts/disk_state.json).

## Tests (5 nouveaux, barre 297 → 302 verts)

- `test_ensure_dir_creates_nested_under_prod_umask` — création imbriquée
  `alerts/pending` sous `umask(0o027)` (contexte prod) → les deux niveaux
  en 2770 ;
- `test_ensure_dir_converges_existing_750` — un 750 hérité (l'incident) est
  corrigé au prochain passage ;
- `test_heartbeat_fresh_install_under_prod_umask` — régression complète :
  installation fraîche, umask prod, `touch_heartbeat` → `alerts/` 2770 +
  `agent_available` True (pas de repli) ;
- `test_save_state_creates_alerts_dir_2770` (×2, notify + disk_alert) — les
  deux `save_state` des timers créent le data-dir en 2770.

## Effets prod

Aucun besoin de re-deploy pour que le fix tienne : au prochain run de n'importe
quel notifieur, le dossier existant (750 en prod au moment du deploy) est
convergé en 2770 par `ensure_dir`. Le `chmod 2770` manuel reste l'action
immédiate pour débloquer le heartbeat sans attendre le run suivant.
