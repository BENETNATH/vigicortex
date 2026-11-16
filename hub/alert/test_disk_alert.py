"""Unit tests du notifieur disque par email (hub/alert/disk_alert.py).

Couvre : détection (nouvelle / escalade / pas de rebrame), levées, dedup
d'état, retry pending, repli Matrix, rétention, dry-run. Le capteur
(current_alerts) est monkeypatché : on teste la logique d'état/livraison,
pas le df réel.
"""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import disk_alert  # noqa: E402


def _alert(mount, pct, level, avail_kb=1024 * 1024):
    return {"fs": "/dev/vg/vol", "mount": mount, "use_pct": pct,
            "avail_kb": avail_kb, "level": level}


def _patch(monkeypatch, cur):
    """cur : {(host, mount): alert_dict} -> on force current_alerts."""
    monkeypatch.setattr(disk_alert, "current_alerts", lambda dd: cur)


class _SMTP:
    def __init__(self, fail=False):
        self.fail = fail
        self.sent = []

    def __call__(self, text, subject):
        if self.fail:
            raise OSError("SMTP down")
        self.sent.append((subject, text))


class _Matrix:
    def __init__(self, fail=False):
        self.fail = fail
        self.calls = []

    def __call__(self, text):
        if self.fail:
            raise OSError("Matrix down")
        self.calls.append(text)


def test_new_alert_emails(tmp_path, monkeypatch):
    _patch(monkeypatch, {("vm-a", "/data"): _alert("/data", 96, "critical")})
    smtp, rc = _SMTP(), _Matrix()
    disk_alert.run(str(tmp_path), smtp_send_fn=smtp, fallback_post_fn=rc)
    assert len(smtp.sent) == 1
    subject, body = smtp.sent[0]
    assert "disque" in subject and "/data" in body and "96%" in body and "critical" in body
    assert rc.calls == []
    st = disk_alert.load_state(str(tmp_path))
    assert st["delivered"]["vm-a|/data"]["level"] == "critical"
    assert st["pending"] == {}


def test_no_rebrame_same_level(tmp_path, monkeypatch):
    _patch(monkeypatch, {("vm-a", "/data"): _alert("/data", 86, "warn")})
    smtp = _SMTP()
    disk_alert.run(str(tmp_path), smtp_send_fn=smtp, fallback_post_fn=_Matrix())
    assert len(smtp.sent) == 1
    smtp2 = _SMTP()
    disk_alert.run(str(tmp_path), smtp_send_fn=smtp2, fallback_post_fn=_Matrix())
    assert smtp2.sent == []  # même niveau, déjà livré -> pas de rebrame


def test_escalation_alerts(tmp_path, monkeypatch):
    _patch(monkeypatch, {("vm-a", "/data"): _alert("/data", 86, "warn")})
    disk_alert.run(str(tmp_path), smtp_send_fn=_SMTP(), fallback_post_fn=_Matrix())
    _patch(monkeypatch, {("vm-a", "/data"): _alert("/data", 96, "critical")})
    smtp = _SMTP()
    disk_alert.run(str(tmp_path), smtp_send_fn=smtp, fallback_post_fn=_Matrix())
    assert len(smtp.sent) == 1 and "critical" in smtp.sent[0][1]


def test_deescalation_no_alert(tmp_path, monkeypatch):
    """crit -> warn : déjà notifié au niveau plus grave, pas de nouvelle alerte."""
    _patch(monkeypatch, {("vm-a", "/data"): _alert("/data", 96, "critical")})
    disk_alert.run(str(tmp_path), smtp_send_fn=_SMTP(), fallback_post_fn=_Matrix())
    _patch(monkeypatch, {("vm-a", "/data"): _alert("/data", 86, "warn")})
    smtp = _SMTP()
    disk_alert.run(str(tmp_path), smtp_send_fn=smtp, fallback_post_fn=_Matrix())
    assert smtp.sent == []


def test_cleared_notified_once(tmp_path, monkeypatch):
    _patch(monkeypatch, {("vm-a", "/data"): _alert("/data", 86, "warn")})
    disk_alert.run(str(tmp_path), smtp_send_fn=_SMTP(), fallback_post_fn=_Matrix())
    _patch(monkeypatch, {})  # la partition revient sous le seuil
    smtp = _SMTP()
    disk_alert.run(str(tmp_path), smtp_send_fn=smtp, fallback_post_fn=_Matrix())
    assert len(smtp.sent) == 1 and "LEVÉES" in smtp.sent[0][1]
    st = disk_alert.load_state(str(tmp_path))
    assert st["delivered"] == {}  # levée retirée de l'état
    # run suivant : plus rien (ni alerte, ni levée)
    smtp2 = _SMTP()
    disk_alert.run(str(tmp_path), smtp_send_fn=smtp2, fallback_post_fn=_Matrix())
    assert smtp2.sent == []


def test_both_fail_pending_then_smtp_recovers(tmp_path, monkeypatch):
    _patch(monkeypatch, {("vm-a", "/data"): _alert("/data", 86, "warn")})
    disk_alert.run(str(tmp_path), smtp_send_fn=_SMTP(fail=True), fallback_post_fn=_Matrix(fail=True))
    st = disk_alert.load_state(str(tmp_path))
    assert "vm-a|/data" in st["pending"]
    assert st["pending"]["vm-a|/data"]["attempts"] == 1
    # run suivant : SMTP OK -> livré
    disk_alert.run(str(tmp_path), smtp_send_fn=_SMTP(), fallback_post_fn=_Matrix(fail=True))
    st = disk_alert.load_state(str(tmp_path))
    assert "vm-a|/data" in st["delivered"]
    assert st["pending"] == {}


def test_smtp_fail_rc_fallback(tmp_path, monkeypatch):
    _patch(monkeypatch, {("vm-a", "/data"): _alert("/data", 86, "warn")})
    smtp, rc = _SMTP(fail=True), _Matrix()
    disk_alert.run(str(tmp_path), smtp_send_fn=smtp, fallback_post_fn=rc)
    assert len(rc.calls) == 1 and "/data" in rc.calls[0]
    st = disk_alert.load_state(str(tmp_path))
    assert "vm-a|/data" in st["delivered"]


def test_multi_mounts_and_hub(tmp_path, monkeypatch):
    _patch(monkeypatch, {
        ("vm-a", "/"): _alert("/", 90, "warn"),
        ("hub", "/data"): _alert("/data", 97, "critical"),
    })
    smtp = _SMTP()
    disk_alert.run(str(tmp_path), smtp_send_fn=smtp, fallback_post_fn=_Matrix())
    assert len(smtp.sent) == 1
    body = smtp.sent[0][1]
    assert "vm-a:/" in body and "hub:/data" in body


def test_dry_run_sends_nothing(tmp_path, monkeypatch, capsys):
    _patch(monkeypatch, {("vm-a", "/data"): _alert("/data", 96, "critical")})
    disk_alert.run(str(tmp_path), dry_run=True, smtp_send_fn=_SMTP(), fallback_post_fn=_Matrix())
    assert not os.path.exists(disk_alert.state_path(str(tmp_path)))
    out = capsys.readouterr().out
    assert "96%" in out


def test_retention_purge(tmp_path):
    now = 1_700_000_000.0
    state = {"delivered": {"vm-a|/": {"level": "warn", "ts": now - 8 * 24 * 3600}},
             "pending": {"vm-b|/": {"level": "crit", "first": now - 25 * 3600, "attempts": 3}}}
    saved = disk_alert.purge_state(state, now=now)
    assert saved["delivered"] == {} and saved["pending"] == {}
