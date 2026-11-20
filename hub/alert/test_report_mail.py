"""Unit tests du digest périodique (hub/alert/report_mail.py) — livraison gated.

Couvre : le critère « changement notable » (inchangé : ne s'exprimer que si
changement notable) et le run en mode STAGE — le brouillon du rapport est
stagié en item gate (kind "report") au lieu d'être envoyé ; le SLA 2 h du
gate est le filet de sécurité (un rapport non révisé part avec la mention).
Jamais de vrai SMTP dans les tests (le stage est local ; l'envoi est ensuite
agent/SLA).
"""
import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

import gate          # noqa: E402
import report_mail   # noqa: E402
import digest        # noqa: E402  (chargé par report_mail)

# Disques hub déterministes : report_mail.run → digest.inject_hub →
# local_disks() est un df RÉEL — la décision « notable » ne doit pas
# dépendre de l'état live du hub (un spike réel ≥85 % sur /data —
# download Vuls — avait rendu test_quiet_skips_stage rouge).
_FAKE_HUB_DISKS = [
    {"fs": "/dev/sda1", "mount": "/", "size_kb": 10_000_000, "used_kb": 4_000_000,
     "avail_kb": 6_000_000, "use_pct": 40},
    {"fs": "/dev/sdb1", "mount": "/data", "size_kb": 40_000_000, "used_kb": 12_000_000,
     "avail_kb": 28_000_000, "use_pct": 30},
]


@pytest.fixture(autouse=True)
def _pin_hub_disks(monkeypatch):
    monkeypatch.setattr(digest, "local_disks", lambda: _FAKE_HUB_DISKS)


# ----------------------------------------------------------- notable ----
def test_notable_new_risk():
    assert report_mail._notable({"new_risks": [{"host": "a", "id": "x"}]}) is True


def test_notable_quiet():
    d = {"new_risks": [], "new_disk_alerts": [], "new_hosts": [],
         "gone_hosts": [], "state_changes": [], "cleared_disk_alerts": []}
    assert report_mail._notable(d) is False


def test_notable_none():
    assert report_mail._notable(None) is False


def test_notable_disk():
    assert report_mail._notable({"new_disk_alerts": [{"host": "hub", "mount": "/"}]}) is True


def test_notable_service_down():
    d = {"state_changes": [{"host": "a", "service": "s", "from": "up", "to": "down"}]}
    assert report_mail._notable(d) is True


def test_notable_service_up_only_quiet():
    d = {"state_changes": [{"host": "a", "service": "s", "from": "down", "to": "up"}]}
    assert report_mail._notable(d) is False


# ----------------------------------------------------------------- run ----
def _baseline(data_dir, host="vm-x"):
    """Baseline avec un host : le rapport courant (data-dir vide) est alors
    notable (host disparu)."""
    with open(os.path.join(data_dir, "_last_report.json"), "w") as f:
        json.dump({"hosts": {host: {"cve": {"update_available": {"samples": []}},
                                    "logs": {"signals": []},
                                    "freshness": {}}}}, f)


def test_quiet_skips_stage(tmp_path):
    """Pas de host, pas de baseline -> diff None -> silencieux, rien n'est
    stagié (logique notable inchangée)."""
    code = report_mail.run(str(tmp_path))
    assert code == 0
    assert gate.list_pending(str(tmp_path)) == []


def test_notable_stages_draft(tmp_path):
    """Changement notable → brouillon STAGIÉ (kind report) : rien n'est
    envoyé, l'agent approuve ou écarte (SLA 2 h en filet)."""
    _baseline(str(tmp_path))
    code = report_mail.run(str(tmp_path))
    assert code == 0
    items = gate.list_pending(str(tmp_path))
    assert len(items) == 1
    it = items[0]
    assert it["kind"] == "report"
    assert it["subject"] == "[watchtower] digest — état des lieux"
    assert it["critical"] is False
    assert isinstance(it["message"], str) and it["message"]


def test_always_stages_even_if_quiet(tmp_path):
    code = report_mail.run(str(tmp_path), always=True)
    assert code == 0
    items = gate.list_pending(str(tmp_path))
    assert len(items) == 1 and items[0]["kind"] == "report"
    assert "digest" in items[0]["subject"]


def test_dry_run_does_not_stage(tmp_path, capsys):
    report_mail.run(str(tmp_path), always=True, dry_run=True)
    assert gate.list_pending(str(tmp_path)) == []
    assert "dry-run" in capsys.readouterr().out


def test_stage_failure_returns_1(tmp_path, monkeypatch, capsys):
    def boom(*a, **k):
        raise OSError("disk plein")
    monkeypatch.setattr(report_mail.gate, "stage", boom)
    code = report_mail.run(str(tmp_path), always=True)
    assert code == 1
    assert "stage impossible" in capsys.readouterr().err


def test_notable_reboot_required():
    """D29 : le passage À reboot-requis est notable → le rapport du jour part."""
    assert report_mail._notable({"reboot_changes": [{"host": "a", "from": False, "to": True}]}) is True


def test_notable_reboot_clear_only():
    """La levée seule ne stage pas le rapport (l'alerte de levée du notifieur
    santé l'a déjà signalée)."""
    assert report_mail._notable({"reboot_changes": [{"host": "a", "from": True, "to": False}]}) is False


def test_notable_new_capacity_alerts():
    """D32 : une prévision sous le seuil d'alerte est notable ; les
    cleared_capacity_alerts, non."""
    assert report_mail._notable({"new_capacity_alerts": [{"host": "vm-a"}]})
    assert not report_mail._notable({"cleared_capacity_alerts": [{"host": "vm-a"}]})
    assert not report_mail._notable({})
