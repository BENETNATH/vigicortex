"""Unit tests du digest périodique par email (hub/alert/report_mail.py).

Couvre : le critère « changement notable » (qui déclenche l'email) et le
comportement silencieux / --always / dry-run (l'envoi est injecté, jamais de
vrai SMTP dans les tests).
"""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import report_mail  # noqa: E402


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


def test_quiet_skips_send(tmp_path):
    """Pas de host, pas de baseline -> diff None -> silencieux, aucun envoi."""
    sent = []
    def send_fn(text, subject):
        sent.append((subject, text))
        return ["x@y"]
    code = report_mail.run(str(tmp_path), send_fn=send_fn)
    assert code == 0
    assert sent == []


def test_always_sends_even_if_quiet(tmp_path):
    sent = []
    def send_fn(text, subject):
        sent.append((subject, text))
        return ["x@y"]
    code = report_mail.run(str(tmp_path), always=True, send_fn=send_fn)
    assert code == 0
    assert len(sent) == 1
    assert "digest" in sent[0][0]


def test_dry_run_does_not_send(tmp_path, capsys):
    sent = []
    def send_fn(text, subject):
        sent.append((subject, text))
        return ["x@y"]
    report_mail.run(str(tmp_path), always=True, dry_run=True, send_fn=send_fn)
    assert sent == []
    assert "dry-run" in capsys.readouterr().out


def test_send_failure_returns_1(tmp_path):
    def bad_send(text, subject):
        raise OSError("SMTP down")
    code = report_mail.run(str(tmp_path), always=True, send_fn=bad_send)
    assert code == 1
