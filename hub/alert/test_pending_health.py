"""Tests du module pending_health — chien de garde de la chaîne d'alerte.

Inputs (livraison gated) : le pending PAR ITEM du gate
(alerts/pending/*.json — items cve/disk/report) + le retry des envois
directs (alerts/disk_state.json pending : critiques/levées dont l'envoi
immédiat a échoué, canaux down). > 1 h = signal, > 24 h = cap atteint
(PERDUE, abandonné au run suivant). Lecture seule, jamais d'exception.
"""
import json
import time
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import pending_health  # noqa: E402

NOW = time.time()


def _item(tmp, item_id, kind, created_ts, attempts=0, critical=False):
    pdir = os.path.join(str(tmp), "data", "alerts", "pending")
    os.makedirs(pdir, exist_ok=True)
    item = {"id": item_id, "kind": kind, "hosts": ["lab-a"], "subject": "suj",
            "message": "corps", "critical": critical, "created_ts": created_ts,
            "attempts": attempts}
    with open(os.path.join(pdir, item_id + ".json"), "w") as f:
        json.dump(item, f)
    return os.path.join(str(tmp), "data")


def test_no_state_silent(tmp_path):
    dd = os.path.join(str(tmp_path), "data")
    os.makedirs(dd, exist_ok=True)
    assert pending_health.pending_summary(dd, now=NOW) == []
    assert pending_health.pending_entries(dd, now=NOW) == []


def test_recent_pending_is_not_noise(tmp_path):
    # < 1 h : item en attente de revue (ou de retry) — normal, pas de bruit.
    dd = _item(tmp_path, "cve-1", "cve", NOW - 600)
    assert pending_health.pending_summary(dd, now=NOW) == []
    entries = pending_health.pending_entries(dd, now=NOW)
    assert len(entries) == 1
    assert entries[0]["key"] == "cve-1" and entries[0]["notifier"] == "cve"
    assert abs(entries[0]["age_s"] - 600) < 1


def test_old_pending_is_signalled(tmp_path):
    # > 1 h en pending : signal (le SLA a tenté et échoué, ou revue en cours).
    dd = _item(tmp_path, "cve-1", "cve", NOW - 2 * 3600, attempts=8)
    lines = pending_health.pending_summary(dd, now=NOW)
    assert len(lines) == 2
    assert "en attente depuis 2.0 h" in lines[1]
    assert "cve-1" in lines[1]
    assert "[cve]" in lines[1]


def test_lost_pending_after_24h(tmp_path):
    # > 24 h : cap atteint — PERDUE (abandonné au run suivant, tracé au log).
    dd = _item(tmp_path, "disk-1", "disk", NOW - 30 * 3600, attempts=96, critical=True)
    lines = pending_health.pending_summary(dd, now=NOW)
    assert any("PERDUE" in ln for ln in lines)
    assert "[disk]" in lines[1]


def test_disk_state_direct_retry_visible(tmp_path):
    """Le retry des envois directs (disk_state.json pending — canaux down)
    reste visible par le chien de garde : jamais de perte silencieuse."""
    adir = os.path.join(str(tmp_path), "data", "alerts")
    os.makedirs(adir, exist_ok=True)
    with open(os.path.join(adir, "disk_state.json"), "w") as f:
        json.dump({"delivered": {},
                   "pending": {"lab-b|/": {"first": NOW - 30 * 3600, "attempts": 96}}}, f)
    dd = os.path.join(str(tmp_path), "data")
    lines = pending_health.pending_summary(dd, now=NOW)
    assert any("PERDUE" in ln and "lab-b|/" in ln for ln in lines)
    assert "[disk]" in lines[1]


def test_corrupt_item_silent(tmp_path):
    pdir = os.path.join(str(tmp_path), "data", "alerts", "pending")
    os.makedirs(pdir, exist_ok=True)
    with open(os.path.join(pdir, "cve-x.json"), "w") as f:
        f.write("{not json")
    dd = os.path.join(str(tmp_path), "data")
    assert pending_health.pending_summary(dd, now=NOW) == []
    assert pending_health.pending_entries(dd, now=NOW) == []
