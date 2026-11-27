"""Unit tests for the report actor — rapport croisé FR (digest + santé hub).

L'acteur est l'interface de l'agent du hub : il lit le data-dir (mêmes
fichiers que le digest) et la santé du hub depuis analysis/latest.json
(D22 : remplace les métriques Kuma, retirées), et produit un rapport lisible
en français, prêt pour l'email.
"""
import json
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


def _data_dir(tmp, host="test-vm-09"):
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
         "installed": "1.18.0-1", "fixed": "1.18.1-1", "fixedState": "unfixed"},
    ]})
    _write(hd, "state.latest.json", {"host": host, "services": [
        {"name": "ssh", "status": "up"}, {"name": "cron", "status": "up"}, {"name": "nginx", "status": "down"}]})
    return dd


def test_fr_report_first_run(tmp_path):
    dd = _data_dir(str(tmp_path))
    text = actor.fr_report(dd)
    assert "test-vm-09" in text
    assert "Ubuntu 24.04" in text
    assert "1 critical" in text and "1 high" in text
    assert "nginx" in text and "DOWN nginx" in text
    assert "CVE-2026-0001" in text
    assert "premier rapport" in text.lower() or "baseline" in text.lower()


def test_fr_report_with_diff(tmp_path):
    import json
    import sys
    sys.path.insert(0, str(Path(__file__).parent.parent / "digest"))
    import digest
    dd = _data_dir(str(tmp_path))
    # 1. baseline : sans la CVE-2026-0002
    _write(os.path.join(dd, "test-vm-09"), "vuls.latest.json", {"host": "test-vm-09", "vulns": [
        {"id": "CVE-2026-0001", "cvss": 9.8, "severity": "critical", "package": "libcjson1",
         "installed": "2.13.1-1", "fixed": None, "fixedState": "unfixed"},
        {"id": "CVE-2026-0003", "cvss": 5.0, "severity": "medium", "package": "libcairo2",
         "installed": "1.18.0-1", "fixed": "1.18.1-1", "fixedState": "unfixed"},
    ]})
    # audit CRITIQUE-8 : l'acteur diff contre SA baseline MAIL
    with open(os.path.join(dd, "_last_mail_report.json"), "w") as f:
        json.dump(digest.build_report(dd), f)
    # 2. le scan suivant ajoute CVE-2026-0002
    _write(os.path.join(dd, "test-vm-09"), "vuls.latest.json", {"host": "test-vm-09", "vulns": [
        {"id": "CVE-2026-0001", "cvss": 9.8, "severity": "critical", "package": "libcjson1",
         "installed": "2.13.1-1", "fixed": None, "fixedState": "unfixed"},
        {"id": "CVE-2026-0002", "cvss": 7.5, "severity": "high", "package": "libpoppler134",
         "installed": "24.02.0-1", "fixed": None, "fixedState": "unfixed"},
    ]})
    text = actor.fr_report(dd)
    assert "Nouveaux risques" in text
    assert "CVE-2026-0002" in text
    assert "libpoppler134" in text


def test_hub_health_lines_degraded(tmp_path):
    # D22 : la santé du hub vient de analysis/latest.json — les briques non
    # « ok » ressortent, les briques saines restent silencieuses.
    # D25 : la sonde Vuls est remplacée par la fraîcheur des caches CVE
    # (vulns_data : ok/stale/missing).
    dd = _data_dir(str(tmp_path))
    adir = os.path.join(dd, "analysis")
    os.makedirs(adir, exist_ok=True)
    with open(os.path.join(adir, "latest.json"), "w") as f:
        json.dump({"hub": {"services": {"loki": "ok", "vulns_data": "stale",
                                        "gateway": "degraded(401)"}}}, f)
    lines = actor.hub_health_lines(dd)
    assert len(lines) == 1
    assert "vulns_data stale" in lines[0]
    assert "gateway degraded(401)" in lines[0]
    assert "loki" not in lines[0]  # une brique saine ne crée pas de bruit


def test_hub_health_lines_all_ok_silent(tmp_path):
    dd = _data_dir(str(tmp_path))
    adir = os.path.join(dd, "analysis")
    os.makedirs(adir, exist_ok=True)
    with open(os.path.join(adir, "latest.json"), "w") as f:
        json.dump({"hub": {"services": {"loki": "ok", "vulns_data": "ok"}}}, f)
    assert actor.hub_health_lines(dd) == []


def test_hub_health_lines_missing_analysis_silent(tmp_path):
    # Analyse absente (analyseur pas encore run) : jamais fatal, jamais bruit.
    dd = _data_dir(str(tmp_path))
    assert actor.hub_health_lines(dd) == []


def test_fr_report_with_hub_health(tmp_path):
    dd = _data_dir(str(tmp_path))
    adir = os.path.join(dd, "analysis")
    os.makedirs(adir, exist_ok=True)
    with open(os.path.join(adir, "latest.json"), "w") as f:
        json.dump({"hub": {"services": {"vuls": "error(timeout)"}}}, f)
    text = actor.fr_report(dd)
    assert "vuls error(timeout)" in text
    # host down doit rester visible
    assert "nginx" in text


def test_multi_hosts(tmp_path):
    dd = _data_dir(str(tmp_path), host="vm-a")
    _data_dir(str(tmp_path), host="vm-b")
    text = actor.fr_report(dd)
    assert "2 host" in text or "2 hosts" in text or "vm-a" in text and "vm-b" in text
    assert "vm-a" in text and "vm-b" in text


# ------------------------------- disque ---------------------------------------
def test_fr_report_hub_section_ok(tmp_path, monkeypatch):
    """Hub sain = silencieux : pas de section, pas de ligne disque « OK »
    (le rapport est focalisé à l'essentiel — un disque sain n'est pas
    une tâche)."""
    import digest
    monkeypatch.setattr(digest, "local_disks", lambda: [
        {"fs": "/dev/vda1", "mount": "/", "size_kb": 100000, "used_kb": 40000,
         "avail_kb": 60000, "use_pct": 40}])
    monkeypatch.setenv("VIGICORTEX_HUB_NAME", "hub-01")
    dd = _data_dir(str(tmp_path))
    text = actor.fr_report(dd)
    assert "Hub de supervision" not in text
    assert "disques" not in text


def test_fr_report_hub_disk_alert(tmp_path, monkeypatch):
    import digest
    monkeypatch.setattr(digest, "local_disks", lambda: [
        {"fs": "/dev/vda1", "mount": "/", "size_kb": 100000, "used_kb": 96000,
         "avail_kb": 4000, "use_pct": 96}])
    dd = _data_dir(str(tmp_path))
    text = actor.fr_report(dd)
    assert "/ 96% [critical]" in text


def test_fr_report_disk_alert_diff(tmp_path, monkeypatch):
    import digest
    monkeypatch.setattr(digest, "local_disks", lambda: [])  # hub neutre : le test porte sur la cible
    dd = _data_dir(str(tmp_path))
    _write(os.path.join(dd, "test-vm-09"), "disk.latest.json",
           {"host": "test-vm-09", "disks": [
               {"fs": "/dev/sdb1", "mount": "/data", "size_kb": 100000, "used_kb": 70000,
                "avail_kb": 30000, "use_pct": 70}]})
    with open(os.path.join(dd, "_last_mail_report.json"), "w") as f:
        json.dump(digest.build_report(dd), f)
    _write(os.path.join(dd, "test-vm-09"), "disk.latest.json",
           {"host": "test-vm-09", "disks": [
               {"fs": "/dev/sdb1", "mount": "/data", "size_kb": 100000, "used_kb": 91000,
                "avail_kb": 9000, "use_pct": 91}]})
    text = actor.fr_report(dd)
    assert "DISQUE [warn] test-vm-09:/data à 91%" in text


def test_run_report_persists_hub_baseline(tmp_path, monkeypatch):
    import digest
    fake = [{"fs": "/dev/vda1", "mount": "/", "size_kb": 100000, "used_kb": 88000,
             "avail_kb": 12000, "use_pct": 88}]
    monkeypatch.setattr(digest, "local_disks", lambda: fake)
    dd = _data_dir(str(tmp_path))
    actor.run_report(dd)
    # audit CRITIQUE-8 : run_report pose la baseline MAIL
    last = json.load(open(os.path.join(dd, "_last_mail_report.json")))
    assert "hub" in last and last["hub"]["disk_alerts"][0]["mount"] == "/"
    # 2e run : la partition reste au même niveau → pas de nouvelle alerte
    text2 = actor.run_report(dd)
    assert "DISQUE [warn] hub:/data" not in text2


def test_cli_report(tmp_path):
    import subprocess
    dd = _data_dir(str(tmp_path))
    out = subprocess.run(
        [sys.executable, str(Path(__file__).parent / "actor.py"), "report", "--data-dir", dd],
        capture_output=True, text=True,
    )
    assert out.returncode == 0, out.stderr
    assert "test-vm-09" in out.stdout
    # 2e run : baseline persistée → aucun changement
    out2 = subprocess.run(
        [sys.executable, str(Path(__file__).parent / "actor.py"), "report", "--data-dir", dd],
        capture_output=True, text=True,
    )
    assert out2.returncode == 0, out2.stderr
    assert "aucun changement" in out2.stdout


def test_host_lines_new_collects(tmp_path):
    """D24 : unités en échec et reboot-required rendus comme tâches.
    La charge/mémoire n'est plus affichée : sans seuil, ce n'est pas
    une tâche (focalisation à l'essentiel)."""
    dd = _data_dir(str(tmp_path))
    hd = os.path.join(dd, "test-vm-09")
    _write(hd, "state.latest.json", {"host": "test-vm-09",
                                     "services": [{"name": "ssh", "status": "up"}],
                                     "failed_units": ["foo.service"]})
    _write(hd, "metrics.latest.json", {"host": "test-vm-09", "metrics": {
        "load1": 1.5, "load5": 0.9, "load15": 0.5,
        "mem_total_kb": 1000, "mem_avail_kb": 250,
        "reboot_required": True, "reboot_required_pkgs": 3}})
    text = actor.fr_report(dd)
    assert "REBOOT REQUIS" in text and "3 paquet(s)" in text
    assert "foo.service" in text
    assert "charge" not in text


def test_host_lines_no_reboot_no_noise(tmp_path):
    """Système sain : pas de ligne noyau/charge bruitée sans données."""
    dd = _data_dir(str(tmp_path))
    hd = os.path.join(dd, "test-vm-09")
    _write(hd, "state.latest.json", {"host": "test-vm-09",
                                     "services": [{"name": "ssh", "status": "up"}],
                                     "failed_units": []})
    text = actor.fr_report(dd)
    assert "REBOOT REQUIS" not in text
    assert "en échec" not in text


# --- Focalisation à l'essentiel : compteurs, OK, risque par cible -------------
def _clean_host(dd, name="vm-clean"):
    """Cible sans rien : services up, vulns medium seulement → OK."""
    hd = os.path.join(dd, name)
    os.makedirs(hd, exist_ok=True)
    _write(hd, "os.latest.json", {"os": {"name": "Ubuntu 24.04"},
                                  "services": ["ssh"], "containers": [], "logs": []})
    _write(hd, "vuls.latest.json", {"host": name, "vulns": [
        {"id": "CVE-2026-5001", "cvss": 5.0, "severity": "medium",
         "package": "pkg-m", "installed": "1.0-1", "fixed": None,
         "fixedState": "unfixed"}]})
    _write(hd, "state.latest.json", {"host": name,
                                     "services": [{"name": "ssh", "status": "up"}]})


def test_summary_counts_and_ok_line(tmp_path):
    """L'essentiel en tête : nb cibles, nb OK, liste OK — puis les tâches
    par cible avec le risque (ici : vulns crit/high + service down → MOYEN)."""
    dd = _data_dir(str(tmp_path))
    _clean_host(dd)
    text = actor.fr_report(dd)
    assert "Cibles : 2 — 1 OK / 1 à traiter" in text
    assert "OK : vm-clean" in text
    assert "test-vm-09 — Ubuntu 24.04 — risque MOYEN" in text
    # la cible OK ne détaille rien
    assert "vm-clean —" not in text


def test_host_risk_levels():
    """Règle factuelle du risque, du plus grave au plus léger."""
    base = {"services": [{"name": "ssh", "status": "up"}],
            "vulns": [], "risk_counts": {}}
    assert actor._host_risk(dict(base)) == "ok"
    assert actor._host_risk({**base, "services": [{"name": "ssh", "status": "down"}]}) == "BAS"
    assert actor._host_risk({**base, "metrics": {"reboot_required": True}}) == "HAUT"
    assert actor._host_risk({**base,
                             "disk_alerts": [{"mount": "/", "use_pct": 91, "level": "warn"}]}) == "MOYEN"
    assert actor._host_risk({**base,
                             "disk_alerts": [{"mount": "/", "use_pct": 96, "level": "critical"}]}) == "HAUT"
    assert actor._host_risk({**base, "failed_units": ["x.service"]}) == "MOYEN"
    assert actor._host_risk({**base,
                             "vulns": [{"id": "C", "severity": "high"}],
                             "risk_counts": {"high": 1}}) == "MOYEN"
    # reboot + disque warn : le plus grave l'emporte
    assert actor._host_risk({**base, "metrics": {"reboot_required": True},
                             "disk_alerts": [{"mount": "/", "use_pct": 91, "level": "warn"}]}) == "HAUT"


def test_summarize_counts(tmp_path):
    """summarize alimente le sujet du mail (mêmes compteurs que le rapport)."""
    dd = _data_dir(str(tmp_path))
    _clean_host(dd)
    risks = actor.summarize(dd)
    assert risks == {"test-vm-09": "MOYEN", "vm-clean": "ok"}


# --- audit lot 2 : top risques par severity sans CVSS (HAUT-5) ----------------
def test_top_risks_sorted_by_severity_without_cvss(tmp_path):
    """audit HAUT-5 : les vulns natives n'ont PAS de CVSS (source NVD
    séparée) — le top se trie par severity réelle (critical → high →
    medium). Avant le fix, le filtre `cvss is not None` vidait le top :
    le rapport ne listait AUCUN risque."""
    dd = _data_dir(str(tmp_path))
    _write(os.path.join(dd, "test-vm-09"), "vuls.latest.json",
           {"host": "test-vm-09", "vulns": [
               {"id": "CVE-2026-7001", "cvss": None, "severity": "medium",
                "package": "pkg-m", "installed": "1.0-1", "fixed": None,
                "fixedState": "unfixed"},
               {"id": "CVE-2026-7002", "cvss": None, "severity": "high",
                "package": "pkg-h", "installed": "2.0-1", "fixed": None,
                "fixedState": "unfixed"},
               {"id": "CVE-2026-7003", "cvss": None, "severity": "critical",
                "package": "pkg-c", "installed": "3.0-1", "fixed": None,
                "fixedState": "unfixed"}]})
    text = actor.fr_report(dd)
    for cid in ("CVE-2026-7003", "CVE-2026-7002", "CVE-2026-7001"):
        assert cid in text                      # le top n'est plus vide
    assert text.index("CVE-2026-7003") < text.index("CVE-2026-7002") \
        < text.index("CVE-2026-7001")           # critical → high → medium


# --- audit lot 2 : baseline du rapport MAIL (CRITIQUE-8) -----------------------
# L'acteur produit le RAPPORT QUOTIDIEN : il diff contre SA baseline
# (_last_mail_report.json), pas la baseline du digest horaire
# (_last_report.json) — sinon le diff du mail s'annulerait avec le run
# horaire du digest et le rapport quotidien ne verrait plus rien.

def _write_baseline(dd, name, obj):
    """Les baselines _last_*.json vivent DIRECTEMENT sous le data-dir
    (pas dans un dossier host) — écriture json directe."""
    with open(os.path.join(dd, name), "w") as f:
        json.dump(obj, f)


def test_fr_report_diffs_against_mail_baseline(tmp_path):
    dd = _data_dir(str(tmp_path))
    # seulement la baseline du DIGEST horaire est posée (sans les 2e/3e vulns
    # du scan courant — _data_dir pose les 3 CVE, on ne l'écrase PAS : le diff
    # doit voir les nouveautés du scan réel) : le rapport mail doit la
    # IGNORE → « Premier rapport », pas un diff.
    _write_baseline(dd, "_last_report.json", {"hosts": {"test-vm-09": {
        "vulns": [{"id": "CVE-2026-0001", "severity": "critical"}]}}})
    text = actor.fr_report(dd)
    assert "premier rapport" in text.lower() or "baseline" in text.lower()
    assert "Nouveaux risques" not in text
    # posée la baseline MAIL → le diff se fait contre elle
    _write_baseline(dd, "_last_mail_report.json", {"hosts": {"test-vm-09": {
        "vulns": [{"id": "CVE-2026-0001", "severity": "critical"}]}}})
    text2 = actor.fr_report(dd)
    assert "Nouveaux risques" in text2 and "CVE-2026-0002" in text2


def test_run_report_persists_mail_baseline_only(tmp_path, monkeypatch):
    """run_report écrit _last_mail_report.json et ne touche PAS
    _last_report.json (la baseline du digest horaire appartient au digest)."""
    import digest
    monkeypatch.setattr(digest, "local_disks", lambda: [])
    dd = _data_dir(str(tmp_path))
    actor.run_report(dd)
    mail = json.load(open(os.path.join(dd, "_last_mail_report.json")))
    assert "hosts" in mail and "test-vm-09" in mail["hosts"]
    assert not os.path.exists(os.path.join(dd, "_last_report.json"))


def test_run_report_uses_atomic_write(tmp_path, monkeypatch):
    """MOYEN-12 : la baseline mail est écrite atomiquement (tmp + replace)."""
    import digest
    monkeypatch.setattr(digest, "local_disks", lambda: [])
    calls = []
    real = digest.atomic_write_json
    monkeypatch.setattr(digest, "atomic_write_json",
                        lambda path, obj: (calls.append(path), real(path, obj))[1])
    dd = _data_dir(str(tmp_path))
    actor.run_report(dd)
    assert calls == [os.path.join(dd, "_last_mail_report.json")]


def test_fr_report_reboot_and_capacity_diff_lines(tmp_path, monkeypatch):
    """D29/D32 (audit bloquant) : fr_report affiche le basculement reboot
    et la prévision qui franchit le seuil — et ne dit plus « aucun
    changement » quand ce sont les seuls changements."""
    import digest
    monkeypatch.setattr(digest, "local_disks", lambda: [])  # hub neutre
    monkeypatch.setattr(digest, "capacity_etas",
                        lambda s: {"test-vm-09|/data": {"warn_days": 2.0,
                                                       "crit_days": 0.5,
                                                       "rate": 1.1}})
    dd = _data_dir(str(tmp_path))
    _write(os.path.join(dd, "test-vm-09"), "disk.latest.json",
           {"host": "test-vm-09", "disks": [
               {"fs": "/dev/sdb1", "mount": "/data", "size_kb": 100000,
                "used_kb": 70000, "avail_kb": 30000, "use_pct": 70}]})
    _write(os.path.join(dd, "test-vm-09"), "metrics.latest.json",
           {"host": "test-vm-09", "metrics": {"load1": 0.1,
                                             "reboot_required": False}})
    with open(os.path.join(dd, "_last_mail_report.json"), "w") as f:
        json.dump(digest.build_report(dd), f)
    # basculement : reboot requis + prévision sous le seuil d'alerte
    _write(os.path.join(dd, "test-vm-09"), "metrics.latest.json",
           {"host": "test-vm-09", "metrics": {"load1": 0.1,
                                             "reboot_required": True}})
    text = actor.fr_report(dd)
    assert "REBOOT test-vm-09: requis (correctifs non actifs)" in text
    assert "CAPACITÉ test-vm-09:/data → 85 % dans ~2 j" in text
    assert "aucun changement depuis le dernier rapport" not in text
