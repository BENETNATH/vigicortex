"""Unit tests du notifieur CVE direct (hub/alert/notify.py).

Couvre : classification (via le vrai analyze.classify_vuln), dedup d'état,
livraison SMTP (canal primaire), repli Matrix, retry pending, rétention, dry-run.
"""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import notify  # noqa: E402


def _host(data_dir, name, vulns):
    d = os.path.join(data_dir, name)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "vuls.latest.json"), "w") as f:
        json.dump({"host": name, "vulns": vulns}, f)
    return d


VULNS = [
    # update-available : installé < fix dans bookworm-security
    {"id": "CVE-2026-1001", "severity": "high", "package": "bash",
     "installed": "5.2-2", "fixed": "5.2-5",
     "fixedState": 'bookworm-security version: "5.2-5"'},
    # déjà corrigé : installé >= fix
    {"id": "CVE-2026-1002", "severity": "medium", "package": "curl",
     "installed": "7.88-2", "fixed": "7.88-1",
     "fixedState": 'bookworm-security version: "7.88-1"'},
    # jamais corrigé sur cette release
    {"id": "CVE-2026-1003", "severity": "critical", "package": "linux-image",
     "installed": "6.1.0-1", "fixed": None, "fixedState": "unfixed"},
    # Debian ne corrige pas
    {"id": "CVE-2026-1004", "severity": "low", "package": "libxml2",
     "installed": "2.9-1", "fixed": "2.9-2", "fixedState": "ignored: low risk"},
]


def _data_dir(tmp):
    dd = str(tmp)
    _host(dd, "vm-a", VULNS)
    return dd


class _Matrix:
    def __init__(self, fail=False):
        self.fail = fail
        self.calls = []

    def __call__(self, text):
        if self.fail:
            raise OSError("Matrix down")
        self.calls.append(text)


class _SMTP:
    def __init__(self, fail=False):
        self.fail = fail
        self.sent = []

    def __call__(self, text, subject):
        if self.fail:
            raise OSError("SMTP down")
        self.sent.append((subject, text))


def test_new_actionable_uses_classifier(tmp_path):
    dd = _data_dir(tmp_path)
    res = notify.new_actionable(dd)
    assert set(res) == {"vm-a"}
    assert [c["id"] for c in res["vm-a"]] == ["CVE-2026-1001"]
    c = res["vm-a"][0]
    assert c["package"] == "bash" and c["installed"] == "5.2-2" and c["fixed"] == "5.2-5"
    assert c["severity"] == "high"


def test_no_actionable_no_state_no_send(tmp_path):
    dd = str(tmp_path)
    _host(dd, "vm-a", VULNS[1:])  # plus de CVE update-available
    rc, smtp = _Matrix(), _SMTP()
    code = notify.run(dd, fallback_post_fn=rc, smtp_send_fn=smtp)
    assert code == 0 and rc.calls == [] and smtp.sent == []
    assert not os.path.exists(notify.state_path(dd))


def test_run_smtp_success(tmp_path):
    """SMTP est le canal primaire : livré par email, Matrix n'est PAS appelé."""
    dd = _data_dir(tmp_path)
    rc, smtp = _Matrix(), _SMTP()
    code = notify.run(dd, fallback_post_fn=rc, smtp_send_fn=smtp)
    assert code == 0
    assert len(smtp.sent) == 1 and "CVE-2026-1001" in smtp.sent[0][1]
    assert rc.calls == []
    st = notify.load_state(dd)
    assert st["delivered"]["vm-a|CVE-2026-1001"]["via"] == "smtp"
    assert st["pending"] == {}


def test_run_smtp_fail_rc_fallback(tmp_path):
    """SMTP down -> repli Matrix. La CVE est livrée via le repli."""
    dd = _data_dir(tmp_path)
    rc, smtp = _Matrix(), _SMTP(fail=True)
    code = notify.run(dd, fallback_post_fn=rc, smtp_send_fn=smtp)
    assert code == 0 and len(rc.calls) == 1
    assert "CVE-2026-1001" in rc.calls[0]
    assert smtp.sent == []
    st = notify.load_state(dd)
    assert st["delivered"]["vm-a|CVE-2026-1001"]["via"] == "matrix"


def test_both_fail_pending_then_smtp_recovers(tmp_path):
    dd = _data_dir(tmp_path)
    now = 1_700_000_000.0
    code = notify.run(dd, fallback_post_fn=_Matrix(fail=True), smtp_send_fn=_SMTP(fail=True),
                      now=now)
    assert code == 0
    st = notify.load_state(dd)
    assert "vm-a|CVE-2026-1001" in st["pending"]
    assert st["pending"]["vm-a|CVE-2026-1001"]["attempts"] == 1
    # run suivant : SMTP de nouveau OK (Matrix toujours down) -> livrée via SMTP
    code = notify.run(dd, fallback_post_fn=_Matrix(fail=True), smtp_send_fn=_SMTP(),
                      now=now + 60)
    st = notify.load_state(dd)
    assert st["delivered"]["vm-a|CVE-2026-1001"]["via"] == "smtp"
    assert st["pending"] == {}
    # run suivant : plus rien à envoyer (dedup)
    rc2, smtp2 = _Matrix(), _SMTP()
    notify.run(dd, fallback_post_fn=rc2, smtp_send_fn=smtp2, now=now + 120)
    assert rc2.calls == [] and smtp2.sent == []


def test_dedup_second_run_silent(tmp_path):
    dd = _data_dir(tmp_path)
    notify.run(dd, fallback_post_fn=_Matrix(), smtp_send_fn=_SMTP())
    rc2, smtp2 = _Matrix(), _SMTP()
    notify.run(dd, fallback_post_fn=rc2, smtp_send_fn=smtp2)
    assert rc2.calls == [] and smtp2.sent == []


def test_new_cve_after_upgrade_alerts_only_the_new(tmp_path):
    dd = _data_dir(tmp_path)
    notify.run(dd, fallback_post_fn=_Matrix(), smtp_send_fn=_SMTP())
    # une 2ᵉ CVE devient actionnable
    vulns = VULNS + [
        {"id": "CVE-2026-2001", "severity": "critical", "package": "sudo",
         "installed": "1.9-3", "fixed": "1.9-6",
         "fixedState": 'bookworm-security version: "1.9-6"'},
    ]
    _host(dd, "vm-a", vulns)
    smtp, rc = _SMTP(), _Matrix()
    notify.run(dd, fallback_post_fn=rc, smtp_send_fn=smtp)
    assert len(smtp.sent) == 1
    assert "CVE-2026-2001" in smtp.sent[0][1]
    assert "CVE-2026-1001" not in smtp.sent[0][1]  # déjà notifiée


def test_retention_purge(tmp_path):
    dd = _data_dir(tmp_path)
    now = 1_700_000_000.0
    state = {"delivered": {"vm-a|CVE-old": {"ts": now - 8 * 24 * 3600, "via": "smtp"}},
             "pending": {"vm-a|CVE-stuck": {"first": now - 25 * 3600, "attempts": 9}}}
    saved = notify.purge_state(state, now=now)
    assert "vm-a|CVE-old" not in saved["delivered"]      # > 7 j
    assert "vm-a|CVE-stuck" not in saved["pending"]      # > 24 h


def test_retention_keeps_recent(tmp_path):
    now = 1_700_000_000.0
    state = {"delivered": {"vm-a|CVE-recent": {"ts": now - 3600, "via": "smtp"}},
             "pending": {}}
    saved = notify.purge_state(state, now=now)
    assert "vm-a|CVE-recent" in saved["delivered"]


def test_dry_run_sends_nothing(tmp_path, capsys):
    dd = _data_dir(tmp_path)
    rc, smtp = _Matrix(), _SMTP()
    code = notify.run(dd, dry_run=True, fallback_post_fn=rc, smtp_send_fn=smtp)
    assert code == 0
    out = capsys.readouterr().out
    assert "CVE-2026-1001" in out
    assert rc.calls == [] and smtp.sent == []
    assert not os.path.exists(notify.state_path(dd))


def test_message_format(tmp_path):
    dd = _data_dir(tmp_path)
    res = notify.new_actionable(dd)
    msg = notify.build_message(res)
    assert "vm-a : 1" in msg
    assert "CVE-2026-1001 [high] bash 5.2-2 -> 5.2-5" in msg
    assert "apt update && apt upgrade" in msg


def test_multi_hosts(tmp_path):
    dd = str(tmp_path)
    _host(dd, "vm-a", VULNS)
    _host(dd, "vm-b", VULNS)
    res = notify.new_actionable(dd)
    assert set(res) == {"vm-a", "vm-b"}
    smtp = _SMTP()
    notify.run(dd, fallback_post_fn=_Matrix(), smtp_send_fn=smtp)
    assert "vm-a" in smtp.sent[0][1] and "vm-b" in smtp.sent[0][1]
    st = notify.load_state(dd)
    assert len(st["delivered"]) == 2


def test_analysis_dir_not_treated_as_host(tmp_path):
    """Le sous-répertoire analysis/ (latest.json, pas de vuls.latest.json)
    ne doit pas passer pour une cible."""
    dd = _data_dir(tmp_path)
    os.makedirs(os.path.join(dd, "analysis"))
    with open(os.path.join(dd, "analysis", "latest.json"), "w") as f:
        json.dump({"hosts": {}}, f)
    assert notify.host_dirs(dd) == ["vm-a"]
