"""Unit tests for the report actor — rapport croisé FR (digest + Kuma).

L'acteur est l'interface de l'Hermes du hub : il lit le data-dir (mêmes
fichiers que le digest), optionnellement les métriques Kuma, et produit un
rapport lisible en français, prêt pour Telegram.
"""
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import actor  # noqa: E402


def _write(host_dir, name, data):
    import json
    os.makedirs(host_dir, exist_ok=True)
    with open(os.path.join(host_dir, name), "w") as f:
        json.dump(data, f)


def _data_dir(tmp, host="lab-vm-09"):
    dd = os.path.join(tmp, "data")
    os.makedirs(dd, exist_ok=True)
    hd = os.path.join(dd, host)
    _write(hd, "os.latest.json", {"os": {"name": "Ubuntu 24.04", "kernel": "6.8.0"},
                                  "services": ["ssh", "cron", "nginx"], "containers": [], "logs": []})
    _write(hd, "vuls.latest.json", {"host": host, "vulns": [
        {"id": "CVE-2026-0001", "cvss": 9.8, "severity": "critical", "package": "libcjson1",
         "installed": "2.13.1-1", "fixed": None, "fixedState": "unfixed"},
        {"id": "CVE-2026-0002", "cvss": 7.5, "severity": "high", "package": "libpoppler134",
         "installed": "24.02.0-1", "fixed": None, "fixedState": "unfixed"},
        {"id": "CVE-2026-0003", "cvss": 5.0, "severity": "medium", "package": "libcairo2",
         "installed": "1.18.0-1", "fixed": "1.18.1-1", "fixedState": "fixed"},
    ]})
    _write(hd, "state.latest.json", {"host": host, "services": [
        {"name": "ssh", "status": "up"}, {"name": "cron", "status": "up"}, {"name": "nginx", "status": "down"}]})
    return dd


def test_fr_report_first_run(tmp_path):
    dd = _data_dir(str(tmp_path))
    text = actor.fr_report(dd)
    assert "lab-vm-09" in text
    assert "Ubuntu 24.04" in text
    assert "1 critical" in text and "1 high" in text
    assert "nginx" in text and "DOWN : nginx" in text
    assert "CVE-2026-0001" in text
    assert "premier rapport" in text.lower() or "baseline" in text.lower()


def test_fr_report_with_diff(tmp_path):
    import json
    import sys
    sys.path.insert(0, str(Path(__file__).parent.parent / "digest"))
    import digest
    dd = _data_dir(str(tmp_path))
    # 1. baseline : sans la CVE-2026-0002
    _write(os.path.join(dd, "lab-vm-09"), "vuls.latest.json", {"host": "lab-vm-09", "vulns": [
        {"id": "CVE-2026-0001", "cvss": 9.8, "severity": "critical", "package": "libcjson1",
         "installed": "2.13.1-1", "fixed": None, "fixedState": "unfixed"},
        {"id": "CVE-2026-0003", "cvss": 5.0, "severity": "medium", "package": "libcairo2",
         "installed": "1.18.0-1", "fixed": "1.18.1-1", "fixedState": "fixed"},
    ]})
    with open(os.path.join(dd, "_last_report.json"), "w") as f:
        json.dump(digest.build_report(dd), f)
    # 2. le scan suivant ajoute CVE-2026-0002
    _write(os.path.join(dd, "lab-vm-09"), "vuls.latest.json", {"host": "lab-vm-09", "vulns": [
        {"id": "CVE-2026-0001", "cvss": 9.8, "severity": "critical", "package": "libcjson1",
         "installed": "2.13.1-1", "fixed": None, "fixedState": "unfixed"},
        {"id": "CVE-2026-0002", "cvss": 7.5, "severity": "high", "package": "libpoppler134",
         "installed": "24.02.0-1", "fixed": None, "fixedState": "unfixed"},
    ]})
    text = actor.fr_report(dd)
    assert "Nouveaux risques" in text
    assert "CVE-2026-0002" in text
    assert "libpoppler134" in text


def test_kuma_down_monitors():
    metrics = """# HELP monitor_status 1=up
monitor_status{monitor_name="API"} 1
monitor_status{monitor_name="Site web"} 0
monitor_status{monitor_name="En attente"} 2
monitor_response_time{monitor_name="Site web"} 120
"""
    down = actor.kuma_down_monitors(metrics)
    assert down == ["Site web"]  # DOWN ; PENDING (2) n'est pas une alerte


def test_kuma_all_up():
    metrics = 'monitor_status{monitor_name="API"} 1\n'
    assert actor.kuma_down_monitors(metrics) == []


def test_fr_report_with_kuma(tmp_path):
    dd = _data_dir(str(tmp_path))
    text = actor.fr_report(dd, kuma_down=["Site web"])
    assert "Kuma" in text
    assert "Site web" in text
    # host down doit rester visible
    assert "nginx" in text


def test_multi_hosts(tmp_path):
    dd = _data_dir(str(tmp_path), host="vm-a")
    _data_dir(str(tmp_path), host="vm-b")
    text = actor.fr_report(dd)
    assert "2 host" in text or "2 hosts" in text or "vm-a" in text and "vm-b" in text
    assert "vm-a" in text and "vm-b" in text


def test_cli_report(tmp_path):
    import subprocess
    dd = _data_dir(str(tmp_path))
    out = subprocess.run(
        [sys.executable, str(Path(__file__).parent / "actor.py"), "report", "--data-dir", dd],
        capture_output=True, text=True,
    )
    assert out.returncode == 0, out.stderr
    assert "lab-vm-09" in out.stdout
    # 2e run : baseline persistée → aucun changement
    out2 = subprocess.run(
        [sys.executable, str(Path(__file__).parent / "actor.py"), "report", "--data-dir", dd],
        capture_output=True, text=True,
    )
    assert out2.returncode == 0, out2.stderr
    assert "aucun changement" in out2.stdout
