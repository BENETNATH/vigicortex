#!/usr/bin/env bash
# Démarre les capteurs du hub (Loki + Kuma).
# Wrapper docker compose : certains terminaux bloquent le `docker compose up` direct.
set -euo pipefail
cd "$(cd "$(dirname "$0")/.." && pwd)"
docker compose up -d
docker compose ps
