# D30 — Canal ntfy.sh en fallback des alertes (20 nov. 2026)

## Problème

Un seul canal de livraison des alertes (email). Si le SMTP sortant est
indisponible (DPI, maintenance, quota), les alertes s'accumulent en pending
sans autre voie de sortie.

## Décision

Chaine de repli **email → ntfy → Matrix** (D30) :

- `NTFY_TOPIC` défini dans `alert.env` → ntfy.sh est tenté après l'échec
  email, avant Matrix (qui n'est plus configurée en prod mais reste
  disponible).
- ntfy = POST texte plain sur `https://ntfy.sh/<topic>` : **le topic est la
  credential** (pas d'auth séparée) — long/aléatoire, jamais dans le log.
- `NTFY_TOPIC` absent → la chaine replie directement à Matrix
  (comportement D20 conservé).
- Best-effort : un échec ntfy/Matrix n'est pas bloquant pour le gating —
  l'item reste pending, l'audit porte `via="fallback"`.
- Troncature 4000 caractères côté ntfy (limite du service), 10 s de timeout
  par tentative.

Vérifié depuis le hub le 20/11 : POST → HTTP 200 en 0,36 s, message reçu au
poll — le DPI n'intercepte pas le trafic ntfy.sh.

## Surface

- `hub/alert/ntfy.py` — module ntfy (stdlib `urllib`) : `configured()`,
  `post(text, subject)`.
- `hub/alert/channels.py` — `fallback_post(text, subject)` : ntfy si
  configuré puis Matrix ; lève si aucun canal ne passe.
- `notify.py` / `gate.py` / `disk_alert.py` — envoi via `channels.fallback_post`
  (l'audit porte `via="fallback"`).
- `deploy/hub-deploy.sh` — sync `NTFY_URL`/`NTFY_TOPIC` depuis l'env
  opérateur (`VIGICORTEX_ENV_FILE`) vers `alert.env` (600).

## Tests

10 tests ntfy/chains (URL, headers, troncature, absence de topic, échec
HTTP, chaine ntfy→Matrix, tous en échec → lève). Barre : 316 → 326.

## Déploiement

1. Créer un topic ntfy.sh long/aléatoire, le mettre dans l'env opérateur (`VIGICORTEX_ENV_FILE`)
   (`NTFY_TOPIC=...`, optionnellement `NTFY_URL` pour un self-hosted).
2. `git pull && deploy` (hub-deploy.sh sync les variables dans alert.env).
