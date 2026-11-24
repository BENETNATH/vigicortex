#!/usr/bin/env bash
# Flow (hub only) : les sélecteurs réels de l'analyseur → le vrai Loki.
# Le garde-fou manquant de l'incident 2026-11-17 : les tests CI ne testaient
# log_section qu'avec des requêtes injectées — le sélecteur n'était jamais
# envoyé à un vrai Loki (v3.4 rejette la forme matchers-nus : HTTP 400).
# ⚠ À exécuter SUR LE HUB (Loki local 8794 + data-dir prod). Sinon SKIP.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOKI="http://127.0.0.1:8794"
DATA="${VIGICORTEX_DATA_DIR:-/opt/vigicortex/hub/data}"
fail() { echo "FAIL: $*" >&2; exit 1; }

# Garde : pas sur le hub (Loki local injoignable) → SKIP propre
# (jamais rouge hors hub — piège E2E prod).
if ! curl -fsS -m 5 "$LOKI/ready" >/dev/null 2>&1; then
  echo "SKIP: test_analyze_flow — Loki local ($LOKI) injoignable (à exécuter SUR LE HUB)"
  exit 0
fi
[[ -d "$DATA" ]] || { echo "SKIP: test_analyze_flow — data-dir prod $DATA absent"; exit 0; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}"/vc-analysis-flow.XXXX)"
trap 'rm -rf "$WORK"' EXIT

python3 "$HERE/analyze.py" run --data-dir "$DATA" --out-dir "$WORK" >/dev/null

python3 - "$WORK/latest.json" "$LOKI" <<'PYEOF' || fail "logs.status != ok pour un host présent dans Loki"
import json, sys, time, urllib.request
path, loki = sys.argv[1], sys.argv[2]
report = json.load(open(path))
report_hosts = set(report.get("hosts", {}))
# Loki fraîchement redémarré (store reset) : les shippers ré-alimentent
# l'index en quelques secondes — attendre qu'un host COMMUN apparaisse
# (max 2 min) plutôt que d'asserter sur un index vide (faux rouge).
in_loki = set()
for _ in range(24):
    try:
        with urllib.request.urlopen(loki + "/loki/api/v1/label/host/values", timeout=10) as r:
            in_loki = set(json.load(r)["data"])
    except Exception:
        in_loki = set()
    if in_loki & report_hosts:
        break
    time.sleep(5)
checked = []
for h, d in sorted(report.get("hosts", {}).items()):
    if h not in in_loki:
        continue  # host absent de Loki : hors assert (aucune série attendue)
    status = (d.get("logs") or {}).get("status")
    assert status == "ok", f"host {h} (présent dans Loki): logs.status={status!r} (attendu 'ok')"
    checked.append(h)
assert checked, "aucun host commun entre le rapport et Loki"
print("OK: logs.status=ok pour", ", ".join(checked))
PYEOF

echo "PASS: flow analyseur — sélecteurs réels acceptés par le vrai Loki"
