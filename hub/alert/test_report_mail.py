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
    """Baseline MAIL avec un host : le rapport courant (data-dir vide) est
    alors notable (host disparu). (audit CRITIQUE-8 : le rapport mail diff
    contre _last_mail_report.json, pas la baseline du digest horaire.)"""
    with open(os.path.join(data_dir, "_last_mail_report.json"), "w") as f:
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
    assert it["subject"] == "[vigicortex] 0 cibles — tout OK"
    assert it["critical"] is False
    assert isinstance(it["message"], str) and it["message"]


def test_always_stages_even_if_quiet(tmp_path):
    code = report_mail.run(str(tmp_path), always=True)
    assert code == 0
    items = gate.list_pending(str(tmp_path))
    assert len(items) == 1 and items[0]["kind"] == "report"
    assert items[0]["subject"].startswith("[vigicortex]")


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


# --- audit lot 2 : baseline MAIL quotidienne (CRITIQUE-8) ----------------------
# Le rapport mail (quotidien) diff contre SA baseline _last_mail_report.json,
# pas _last_report.json (baseline du digest horaire) — sinon le run horaire du
# digest annulerait le diff du mail. La baseline mail n'est mise à jour QU'au
# stage réussi (pas en dry-run, pas en échec de stage).

def test_reads_mail_baseline_not_digest_baseline(tmp_path):
    """Seule _last_report.json (digest) existe → le rapport mail fait un
    PREMIER rapport (diff contre None) : pas de stage, et la baseline digest
    n'est pas créée ni touchée."""
    with open(os.path.join(str(tmp_path), "_last_report.json"), "w") as f:
        json.dump({"hosts": {"vm-x": {"cve": {"update_available": {"samples": []}},
                                     "logs": {"signals": []}, "freshness": {}}}}, f)
    code = report_mail.run(str(tmp_path))
    assert code == 0
    assert gate.list_pending(str(tmp_path)) == []
    assert not os.path.exists(os.path.join(str(tmp_path), "_last_mail_report.json"))


def test_stage_success_updates_mail_baseline(tmp_path):
    """Stage réussi → la baseline mail est posée (le rapport courant) ;
    _last_report.json n'est PAS touché."""
    import digest
    code = report_mail.run(str(tmp_path), always=True)
    assert code == 0
    assert len(gate.list_pending(str(tmp_path))) == 1
    mail_baseline = json.load(open(os.path.join(str(tmp_path), "_last_mail_report.json")))
    assert "hosts" in mail_baseline
    assert not os.path.exists(os.path.join(str(tmp_path), "_last_report.json"))


def test_dry_run_does_not_touch_mail_baseline(tmp_path):
    code = report_mail.run(str(tmp_path), always=True, dry_run=True)
    assert code == 0
    assert gate.list_pending(str(tmp_path)) == []
    assert not os.path.exists(os.path.join(str(tmp_path), "_last_mail_report.json"))


def test_stage_failure_does_not_touch_mail_baseline(tmp_path, monkeypatch):
    """Échec technique du stage → la baseline mail n'est PAS mise à jour
    (le rapport suivant re-décide la notabilité, rien n'est perdu)."""
    def boom(*a, **k):
        raise OSError("disk plein")
    monkeypatch.setattr(report_mail.gate, "stage", boom)
    code = report_mail.run(str(tmp_path), always=True)
    assert code == 1
    assert not os.path.exists(os.path.join(str(tmp_path), "_last_mail_report.json"))


def test_scenario_T_T1h_T2h_mail_notable(tmp_path, monkeypatch, capsys):
    """Scénario complet CRITIQUE-8 :
    T    : rapport mail stagié — baseline mail posée (vulns [CVE-…-0001]).
    T+1h : le scan découvre CVE-…-0002 ; le digest horaire tourne et écrit
           SA baseline _last_report.json (qui contient DÉJÀ CVE-…-0002).
    T+2h : le rapport mail doit être NOTABLE — le nouveau risque se lit
           contre SA baseline, pas celle du digest.

    Pouvoir discriminant : on simule l'ancien comportement (le rapport mail
    lit _last_report.json du digest) → le diff est vide → SILENCIEUX. C'est
    précisément le bug : le rapport quotidien ne verrait plus jamais rien."""
    dd = str(tmp_path)
    hd = os.path.join(dd, "vm-x")
    os.makedirs(hd)

    def write_vulns(cves):
        with open(os.path.join(hd, "vuls.latest.json"), "w") as f:
            json.dump({"host": "vm-x", "vulns": [
                {"id": c, "severity": "high", "package": "p",
                 "installed": "1.0", "fixed": None, "fixedState": "unfixed"}
                for c in cves]}, f)

    write_vulns(["CVE-2026-0001"])
    # T : premier rapport (always) — stagié, baseline mail = [CVE-…-0001]
    assert report_mail.run(dd, always=True) == 0
    assert len(gate.list_pending(dd)) == 1
    mail_bl = json.load(open(os.path.join(dd, "_last_mail_report.json")))
    assert [v["id"] for v in mail_bl["hosts"]["vm-x"]["vulns"]] == ["CVE-2026-0001"]

    # T+1h : le scan découvre CVE-…-0002 ; le digest horaire persiste sa baseline
    write_vulns(["CVE-2026-0001", "CVE-2026-0002"])
    assert digest.main(["run", "--data-dir", dd]) == 0
    dig_bl = json.load(open(os.path.join(dd, "_last_report.json")))
    assert {v["id"] for v in dig_bl["hosts"]["vm-x"]["vulns"]} == \
        {"CVE-2026-0001", "CVE-2026-0002"}

    # Pouvoir discriminant : avec la baseline du DIGEST, le diff est vide
    with monkeypatch.context() as m:
        m.setattr(report_mail, "_read_last", lambda d: dig_bl)
        code = report_mail.run(dd)
    out = capsys.readouterr().out
    assert code == 0
    assert "silencieux" in out.lower()
    assert len(gate.list_pending(dd)) == 1          # rien de stagié

    # T+2h : le rapport mail (vraie baseline) est NOTABLE
    assert report_mail.run(dd) == 0
    items = gate.list_pending(dd)
    assert len(items) == 2
    it = next(i for i in items if "Nouveaux risques" in i["message"])
    assert it["kind"] == "report"
    assert "CVE-2026-0002" in it["message"]
    # baseline mail mise à jour au stage réussi
    mail_bl2 = json.load(open(os.path.join(dd, "_last_mail_report.json")))
    assert {v["id"] for v in mail_bl2["hosts"]["vm-x"]["vulns"]} == \
        {"CVE-2026-0001", "CVE-2026-0002"}


# ------------------------------------------------- D32 capacité (audit) ----
def test_mail_baseline_contains_capacity(tmp_path, monkeypatch):
    """D32 (audit bloquant) : report_mail.run attache les prévisions de
    capacité à la baseline persistée — sans attach_capacity,
    new_capacity_alerts est toujours vide au diff suivant et la capacité
    n'entraîne jamais le rapport quotidien."""
    hdir = tmp_path / "vm-x"
    hdir.mkdir()
    (hdir / "disk.latest.json").write_text(json.dumps(
        {"host": "vm-x", "disks": [
            {"fs": "/dev/sda1", "mount": "/", "size_kb": 100000,
             "used_kb": 85000, "avail_kb": 15000, "use_pct": 85}]}))
    monkeypatch.setattr(
        digest, "capacity_etas",
        lambda samples: {"vm-x|/": {"warn_days": 3.0, "crit_days": 1.0,
                                    "rate": 0.4}})
    assert report_mail.run(str(tmp_path), always=True) == 0
    baseline = json.load(open(os.path.join(str(tmp_path),
                                           "_last_mail_report.json")))
    caps = (baseline.get("hosts", {}).get("vm-x") or {}).get("capacity")
    assert caps and caps[0]["mount"] == "/" and caps[0]["warn_days"] == 3.0


def test_notable_capacity_alert_stages_report(tmp_path, monkeypatch):
    """D32 : une prévision qui franchit le seuil d'alerte est NOTABLE —
    le rapport quotidien est stagié (la clé capacity doit être dans les
    deux côtés du diff, d'où attach_capacity)."""
    hdir = tmp_path / "vm-x"
    hdir.mkdir()
    disk = {"host": "vm-x", "disks": [
        {"fs": "/dev/sda1", "mount": "/", "size_kb": 100000,
         "used_kb": 70000, "avail_kb": 30000, "use_pct": 70}]}
    (hdir / "disk.latest.json").write_text(json.dumps(disk))
    # baseline « sans » alerte capacité (prévision loin du seuil)
    with open(os.path.join(str(tmp_path), "_last_mail_report.json"), "w") as f:
        json.dump({"hosts": {"vm-x": {"capacity": [
            {"mount": "/", "warn_days": 40.0, "crit_days": 30.0,
             "rate": 0.1}]}}}, f)
    # courant : la prévision franchit le seuil d'alerte
    monkeypatch.setattr(
        digest, "capacity_etas",
        lambda samples: {"vm-x|/": {"warn_days": 5.0, "crit_days": 2.0,
                                    "rate": 2.0}})
    assert report_mail.run(str(tmp_path)) == 0
    items = gate.list_pending(str(tmp_path))
    assert len(items) == 1 and items[0]["kind"] == "report"
