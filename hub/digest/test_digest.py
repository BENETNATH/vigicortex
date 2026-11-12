import json
import os
import subprocess
import sys

import digest


def _mkhost(data_dir, host, os_data=None, vuls=None, state=None):
    d = os.path.join(data_dir, host)
    os.makedirs(d, exist_ok=True)
    if os_data is not None:
        json.dump(os_data, open(os.path.join(d, "os.latest.json"), "w"))
    if vuls is not None:
        json.dump(vuls, open(os.path.join(d, "vuls.latest.json"), "w"))
    if state is not None:
        json.dump(state, open(os.path.join(d, "state.latest.json"), "w"))


def _tmpdir(tmp_path):
    d = os.path.join(tmp_path, "data")
    os.makedirs(d)
    return d


def test_build_report_joins_inventory_vulns_state(tmp_path):
    dd = _tmpdir(tmp_path)
    _mkhost(dd, "lab-01",
            os_data={"os": {"name": "Debian 12", "kernel": "6.1"}, "services": ["nginx", "docker"],
                     "containers": ["nextcloud"], "logs": ["journal"]},
            vuls={"host": "lab-01", "vulns": [
                {"id": "CVE-2026-119618", "cvss": 9.8, "package": "apache2",
                 "installed": "2.4.69", "fixed": "2.4.71", "fixedState": "fixed"},
                {"id": "CVE-2026-73857", "package": "libxml2"}]},
            state={"host": "lab-01", "services": [
                {"name": "nginx", "status": "up", "latency_ms": 12},
                {"name": "docker", "status": "down"}]})
    rep = digest.build_report(dd)
    h = rep["hosts"]["lab-01"]
    assert h["os"]["name"] == "Debian 12"
    assert h["containers"] == ["nextcloud"]
    # risks normalized + severity computed
    by_id = {v["id"]: v for v in h["vulns"]}
    assert by_id["CVE-2026-119618"]["severity"] == "critical"
    assert by_id["CVE-2026-73857"]["severity"] == "unknown"  # no cvss, no severity given
    assert h["risk_counts"]["critical"] == 1
    # services joined with state
    svcs = {s["name"]: s for s in h["services"]}
    assert svcs["nginx"]["status"] == "up"
    assert svcs["docker"]["status"] == "down"
    assert svcs["nginx"]["latency_ms"] == 12


def test_build_report_missing_files_ok(tmp_path):
    dd = _tmpdir(tmp_path)
    _mkhost(dd, "bare", os_data={"os": {"name": "Ubuntu 24"}, "services": [], "containers": [], "logs": []})
    rep = digest.build_report(dd)
    assert rep["hosts"]["bare"]["os"]["name"] == "Ubuntu 24"
    assert rep["hosts"]["bare"]["vulns"] == []
    assert rep["hosts"]["bare"]["services"] == []


def test_diff_detects_new_and_gone_risks(tmp_path):
    dd = _tmpdir(tmp_path)
    _mkhost(dd, "h", vuls={"vulns": [{"id": "CVE-A", "cvss": 9.9}]})
    base = digest.build_report(dd)
    _mkhost(dd, "h", vuls={"vulns": [{"id": "CVE-B", "cvss": 7.5}]})  # A gone, B new
    curr = digest.build_report(dd)
    diff = digest.diff_reports(base, curr)
    assert [r["id"] for r in diff["new_risks"]] == ["CVE-B"]
    assert [r["id"] for r in diff["gone_risks"]] == ["CVE-A"]
    assert diff["new_critical_high"] == 1  # CVE-B cvss 7.5 → high


def test_diff_detects_state_changes(tmp_path):
    dd = _tmpdir(tmp_path)
    _mkhost(dd, "h", state={"services": [{"name": "nginx", "status": "up"}]})
    base = digest.build_report(dd)
    _mkhost(dd, "h", state={"services": [{"name": "nginx", "status": "down"}]})
    diff = digest.diff_reports(base, digest.build_report(dd))
    assert diff["state_changes"] == [{"host": "h", "service": "nginx", "from": "up", "to": "down"}]
    assert diff["new_down"] == 1


def test_diff_detects_new_and_gone_hosts(tmp_path):
    dd = _tmpdir(tmp_path)
    _mkhost(dd, "a", os_data={"os": {}})
    base = digest.build_report(dd)
    _mkhost(dd, "b", os_data={"os": {}})
    import shutil
    shutil.rmtree(os.path.join(dd, "a"))
    diff = digest.diff_reports(base, digest.build_report(dd))
    assert diff["new_hosts"] == ["b"]
    assert diff["gone_hosts"] == ["a"]


def test_summary_first_run_baseline(tmp_path):
    dd = _tmpdir(tmp_path)
    _mkhost(dd, "h", vuls={"vulns": [{"id": "CVE-X", "cvss": 9.9}]})
    rep = digest.build_report(dd)
    s = digest.render_summary(rep, None)
    assert "baseline" in s and "CVE-X" not in s  # baseline only counts, no per-cve on first run
    assert "critical/high" in s


def test_summary_diff_lists_new_risks(tmp_path):
    dd = _tmpdir(tmp_path)
    _mkhost(dd, "h", vuls={"vulns": []})
    base = digest.build_report(dd)
    _mkhost(dd, "h", vuls={"vulns": [{"id": "CVE-NEW", "cvss": 9.1, "package": "foo",
                                      "installed": "1", "fixed": "2"}]})
    curr = digest.build_report(dd)
    s = digest.render_summary(curr, digest.diff_reports(base, curr))
    assert "CVE-NEW" in s and "critical" in s


def test_cli_run_twice_diff(tmp_path):
    dd = _tmpdir(tmp_path)
    _mkhost(dd, "h", vuls={"vulns": []})
    py = sys.executable
    out1 = subprocess.run([py, os.path.join(os.path.dirname(__file__), "digest.py"), "run", "--data-dir", dd],
                          capture_output=True, text=True, check=True).stdout
    assert json.loads(out1)["first_run"] is True
    _mkhost(dd, "h", vuls={"vulns": [{"id": "CVE-Z", "cvss": 8.0}]})
    out2 = subprocess.run([py, os.path.join(os.path.dirname(__file__), "digest.py"), "run", "--data-dir", dd],
                          capture_output=True, text=True, check=True).stdout
    d2 = json.loads(out2)
    assert d2["first_run"] is False
    assert [r["id"] for r in d2["diff"]["new_risks"]] == ["CVE-Z"]
    assert os.path.isfile(os.path.join(dd, "_last_report.json"))
