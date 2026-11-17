# Démarre les capteurs du hub (Loki).
# Wrapper docker compose : certains terminaux bloquent le `docker compose up` direct.
# D22 : Kuma retiré — santé du hub portée par l'analyseur (hub/analysis/analyze.py).
set -euo pipefail
cd "$(cd "$(dirname "$0")/.." && pwd)"
docker compose up -d
docker compose ps
