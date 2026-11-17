"""Tests du module pending_health — chien de garde de la chaîne d'alerte."""
import json
import time
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import pending_health  # noqa: E402

NOW = time.time()


def _state(tmp, fname, pending):
    adir = os.path.join(str(tmp), "data", "alerts")
    os.makedirs(adir, exist_ok=True)
    with open(os.path.join(adir, fname), "w") as f:
        json.dump({"delivered": {}, "pending": pending}, f)


def test_no_state_silent(tmp_path):
    dd = os.path.join(str(tmp_path), "data")
    os.makedirs(dd, exist_ok=True)
    assert pending_health.pending_summary(dd, now=NOW) == []
    assert pending_health.pending_entries(dd, now=NOW) == []


def test_recent_pending_is_not_noise(tmp_path):
    # < 1 h : retry normal du design best-effort, pas de bruit dans le rapport.
    _state(tmp_path, "state.json", {"lab-a|CVE-1": {"first": NOW - 600, "attempts": 1}})
    dd = os.path.join(str(tmp_path), "data")
    assert pending_health.pending_summary(dd, now=NOW) == []
    assert len(pending_health.pending_entries(dd, now=NOW)) == 1


def test_old_pending_is_signalled(tmp_path):
    _state(tmp_path, "state.json",
           {"lab-a|CVE-1": {"first": NOW - 2 * 3600, "attempts": 8}})
    dd = os.path.join(str(tmp_path), "data")
    lines = pending_health.pending_summary(dd, now=NOW)
    assert len(lines) == 2
    assert "en attente depuis 2.0 h" in lines[1]
    assert "lab-a|CVE-1" in lines[1]


def test_lost_pending_after_24h(tmp_path):
    _state(tmp_path, "disk_state.json",
           {"lab-b:/": {"first": NOW - 30 * 3600, "attempts": 96}})
    dd = os.path.join(str(tmp_path), "data")
    lines = pending_health.pending_summary(dd, now=NOW)
    assert any("PERDUE" in ln for ln in lines)
    assert "[disk]" in lines[1]


def test_corrupt_state_silent(tmp_path):
    adir = os.path.join(str(tmp_path), "data", "alerts")
    os.makedirs(adir, exist_ok=True)
    with open(os.path.join(adir, "state.json"), "w") as f:
        f.write("{not json")
    dd = os.path.join(str(tmp_path), "data")
    assert pending_health.pending_summary(dd, now=NOW) == []
