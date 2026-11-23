"""Tests push_stats — surveillance de bande passante (anti-saturation).

Fenêtre glissante sur les fichiers push horodatés ``<type>-<ts>.json`` :
les ``*.latest.json`` et les fichiers ``_`` sont exclus (ce ne sont pas des
transferts). Le seuil produit une ligne FR seulement si dépassé.
"""
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import actor  # noqa: E402
import push_stats  # noqa: E402


def _mk(data_dir, host, rtype, ts, size):
    d = os.path.join(data_dir, host)
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, f"{rtype}-{ts}Z.json")
    with open(p, "wb") as f:
        f.write(b"x" * size)
    return p


def test_recent_window_excludes_old_and_latest(tmp_path):
    now = datetime.now(timezone.utc)
    recent = (now - timedelta(minutes=5)).strftime("%Y%m%dT%H%M%S")
    old = (now - timedelta(hours=3)).strftime("%Y%m%dT%H%M%S")
    _mk(str(tmp_path), "h1", "state", recent, 100)
    _mk(str(tmp_path), "h1", "state", old, 999)
    _mk(str(tmp_path), "h1", "packages", recent, 200)
    with open(os.path.join(tmp_path, "h1", "state.latest.json"), "wb") as f:
        f.write(b"y" * 500)
    _mk(str(tmp_path), "_internal", "state", recent, 42)

    stats = push_stats.recent_push_bytes(str(tmp_path), 3600, now=now)
    assert set(stats) == {"h1"}
    assert stats["h1"]["state"] == {"bytes": 100, "count": 1, "last": recent + "Z"}
    assert stats["h1"]["packages"]["bytes"] == 200
    assert "state.latest" not in stats["h1"]


def test_saturation_lines_only_above_threshold():
    stats = {
        "quiet": {"state": {"bytes": 500, "count": 4, "last": ""}},
        "loud": {"state": {"bytes": 12 * 1024 * 1024, "count": 60, "last": ""},
                 "packages": {"bytes": 1024, "count": 1, "last": ""}},
    }
    assert push_stats.saturation_lines(stats, 10) == [] or all("quiet" not in l for l in
                                                               push_stats.saturation_lines(stats, 10))
    hot = push_stats.saturation_lines(stats, 10)
    assert len(hot) == 1 and "loud" in hot[0] and "12.0 Mo" in hot[0]


def test_human_bytes():
    assert push_stats.human_bytes(512) == "512 o"
    assert push_stats.human_bytes(2048) == "2.0 Ko"
    assert push_stats.human_bytes(5 * 1024 * 1024) == "5.0 Mo"


def test_cli_json(tmp_path):
    now = datetime.now(timezone.utc)
    _mk(str(tmp_path), "h1", "disk", (now - timedelta(minutes=1)).strftime("%Y%m%dT%H%M%S"), 300)
    out = subprocess.run(
        [sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "push_stats.py"),
         "--data-dir", str(tmp_path), "--json"],
        capture_output=True, text=True, check=True)
    data = json.loads(out.stdout)
    assert data["stats"]["h1"]["disk"]["bytes"] == 300


def test_actor_fr_report_bandwidth_line(tmp_path):
    # host connu (state.latest) + gros push récent → ligne bande passante
    d = os.path.join(str(tmp_path), "noisy")
    os.makedirs(d)
    with open(os.path.join(d, "state.latest.json"), "w") as f:
        json.dump({"host": "noisy", "services": [{"name": "ssh", "status": "up"}]}, f)
    now = datetime.now(timezone.utc)
    _mk(str(tmp_path), "noisy", "state", (now - timedelta(minutes=2)).strftime("%Y%m%dT%H%M%S"),
        20 * 1024 * 1024)
    os.environ["VIGICORTEX_PUSH_THRESHOLD_MB"] = "10"
    try:
        text = actor.fr_report(str(tmp_path))
    finally:
        os.environ.pop("VIGICORTEX_PUSH_THRESHOLD_MB")
    assert "bande passante : ⚠ noisy" in text and "20.0 Mo" in text


def test_actor_quiet_no_bandwidth_line(tmp_path):
    d = os.path.join(str(tmp_path), "calm")
    os.makedirs(d)
    with open(os.path.join(d, "state.latest.json"), "w") as f:
        json.dump({"host": "calm", "services": []}, f)
    os.environ["VIGICORTEX_PUSH_THRESHOLD_MB"] = "10"
    try:
        text = actor.fr_report(str(tmp_path))
    finally:
        os.environ.pop("VIGICORTEX_PUSH_THRESHOLD_MB")
    assert "bande passante" not in text
