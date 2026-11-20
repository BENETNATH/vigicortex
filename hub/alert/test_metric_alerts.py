"""Unit tests du notifieur santé (hub/alert/disk_alert.py) — charge/mémoire/swap.

Couvre : le capteur metrics_alerts_map (fraîcheur metrics ≤ 1 h, hub local,
payload corrompu, client sans nproc) et la logique d'état/livraison reprise
du notifieur disque — warn stagié (kind "sante"), critical immédiat (audit
direct), pas de fausse levée sur cible muette, levée réelle, escalade,
run mixte disques+métriques dans un seul item. Canaux TOUJOURS injectés —
jamais de vrai SMTP ni de /proc réel.
"""
import json
import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

import disk_alert  # noqa: E402
import gate        # noqa: E402


def _metrics(load15: float = 0.5, nproc: int | None = 4, mem_pct: int = 20,
             swap_pct: int | None = None,
             reboot_required: bool | None = None, reboot_pkgs: int | None = None):
    mt = 8 * 1024 * 1024  # 8 GiB
    m = {"load1": load15, "load5": load15, "load15": load15,
         "mem_total_kb": mt,
         "mem_avail_kb": round(mt * (100 - mem_pct) / 100),
         "swap_total_kb": 0, "swap_free_kb": 0}
    if nproc is not None:
        m["nproc"] = nproc
    if swap_pct is not None:
        st = mt // 8  # 1 GiB
        m["swap_total_kb"] = st
        m["swap_free_kb"] = round(st * (100 - swap_pct) / 100)
    if reboot_required is not None:
        m["reboot_required"] = reboot_required
    if reboot_pkgs is not None:
        m["reboot_required_pkgs"] = reboot_pkgs
    return m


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

    def __call__(self, text, subject):
        if self.fail:
            raise OSError("Matrix down")
        self.calls.append(text)


def _met(metric, level):
    return {"metric": metric, "level": level, "kind": "santé",
            "what": disk_alert._metric_what(metric),
            "detail": f"{metric} = valeur de test"}


def _disk_alert_dict(mount, pct, level, avail_kb=1024 * 1024):
    return {"fs": "/dev/vg/vol", "mount": mount, "use_pct": pct,
            "avail_kb": avail_kb, "level": level}


def _patch_maps(monkeypatch, disk_cur, met_map, fresh):
    """disk_cur : {(host, mount): alerte} ; met_map : {(host, metric): alerte}
    ; fresh : hosts effectivement évalués (cibles fraîches + hub éventuel)."""
    monkeypatch.setattr(disk_alert, "current_alerts", lambda dd: disk_cur)
    monkeypatch.setattr(disk_alert, "metrics_alerts_map", lambda dd: (met_map, fresh))


@pytest.fixture(autouse=True)
def _no_real_local_metrics(monkeypatch):
    """Les tests run() injectent metrics_alerts_map ; les tests du capteur
    monkeypatchent local_metrics individuellement — jamais de /proc réel
    par défaut."""
    monkeypatch.setattr(disk_alert, "local_metrics", lambda: None)


# ------------------------------------------------- capteur (unit) ----
def test_load_warn_and_critical():
    out = disk_alert._metric_alerts(_metrics(load15=9.0, nproc=4),
                                    2.0, 4.0, 90, 95, 50, 90)
    a = {x["metric"]: x for x in out}
    assert set(a) == {"load"}
    assert a["load"]["level"] == "warn" and "4 cœurs" in a["load"]["detail"]
    out = disk_alert._metric_alerts(_metrics(load15=16.0, nproc=4),
                                    2.0, 4.0, 90, 95, 50, 90)
    a = {x["metric"]: x for x in out}
    assert a["load"]["level"] == "critical"


def test_load_exact_warn_threshold():
    out = disk_alert._metric_alerts(_metrics(load15=8.0, nproc=4),
                                    2.0, 4.0, 90, 95, 50, 90)
    assert [x["metric"] for x in out] == ["load"]


def test_healthy_metrics_no_alert():
    out = disk_alert._metric_alerts(_metrics(load15=1.0, nproc=4, mem_pct=50,
                                             swap_pct=10),
                                    2.0, 4.0, 90, 95, 50, 90)
    assert out == []


def test_no_nproc_no_load_but_mem_still_checked():
    """Client antérieur au champ nproc : la charge n'est pas évaluée
    (pas de faux seuil), mémoire/swap le sont quand même."""
    m = _metrics(load15=99.0, nproc=None, mem_pct=93)
    out = disk_alert._metric_alerts(m, 2.0, 4.0, 90, 95, 50, 90)
    assert [x["metric"] for x in out] == ["mem"]
    assert out[0]["level"] == "warn"


def test_mem_levels():
    out = disk_alert._metric_alerts(_metrics(mem_pct=92), 2.0, 4.0, 90, 95, 50, 90)
    assert {x["metric"]: x["level"] for x in out} == {"mem": "warn"}
    out = disk_alert._metric_alerts(_metrics(mem_pct=96), 2.0, 4.0, 90, 95, 50, 90)
    assert {x["metric"]: x["level"] for x in out} == {"mem": "critical"}


def test_swap_warn_and_no_swap_no_alert():
    out = disk_alert._metric_alerts(_metrics(swap_pct=60), 2.0, 4.0, 90, 95, 50, 90)
    assert {x["metric"]: x["level"] for x in out} == {"swap": "warn"}
    out = disk_alert._metric_alerts(_metrics(), 2.0, 4.0, 90, 95, 50, 90)
    assert out == []  # swap_total = 0 → pas de swap, rien à signaler


def test_used_pct_defensive():
    assert disk_alert._used_pct(0, 0) is None
    assert disk_alert._used_pct("zzz", 10) is None
    assert disk_alert._used_pct(1000, None) is None
    assert disk_alert._used_pct(1000, 250) == 75
    assert disk_alert._used_pct(1000, 1500) == 0  # dispon > total → borné


def test_map_fresh_metrics_alerts(tmp_path):
    d = tmp_path / "vm-a"
    d.mkdir()
    (d / "metrics.latest.json").write_text(json.dumps(
        {"host": "vm-a", "metrics": _metrics(load15=9, nproc=4, mem_pct=96)}))
    m, fresh = disk_alert.metrics_alerts_map(str(tmp_path))
    assert fresh == {"vm-a"}
    assert set(m) == {("vm-a", "load"), ("vm-a", "mem")}
    assert m[("vm-a", "load")]["level"] == "warn"
    assert m[("vm-a", "mem")]["level"] == "critical"
    assert m[("vm-a", "mem")]["host"] == "vm-a"


def test_map_skips_stale_metrics(tmp_path):
    """metrics > 1 h : cible muette → ni évaluée, ni alerte (le silence est
    tranché par la ligne push: de la veille)."""
    d = tmp_path / "vm-a"
    d.mkdir()
    p = d / "metrics.latest.json"
    p.write_text(json.dumps({"host": "vm-a",
                             "metrics": _metrics(load15=99, nproc=1)}))
    past = time.time() - 2 * 3600
    os.utime(p, (past, past))
    m, fresh = disk_alert.metrics_alerts_map(str(tmp_path))
    assert m == {} and fresh == set()


def test_map_corrupt_metrics_no_crash(tmp_path):
    d = tmp_path / "vm-a"
    d.mkdir()
    (d / "metrics.latest.json").write_text("not json at all")
    m, fresh = disk_alert.metrics_alerts_map(str(tmp_path))
    assert m == {}
    assert fresh == {"vm-a"}  # le flux est vivant (fichier frais) → pas de levée


def test_map_hub_local_alert(tmp_path, monkeypatch):
    monkeypatch.setattr(disk_alert, "local_metrics",
                        lambda: {"load1": 9.0, "load5": 9.0, "load15": 9.0,
                                 "mem_total_kb": 8 * 1024 * 1024,
                                 "mem_avail_kb": 4 * 1024 * 1024,
                                 "swap_total_kb": 0, "swap_free_kb": 0,
                                 "nproc": 4})
    m, fresh = disk_alert.metrics_alerts_map(str(tmp_path))
    assert fresh == {"hub"}
    assert m[("hub", "load")]["level"] == "warn"
    assert m[("hub", "load")]["host"] == "hub"


# ------------------------------------------------- run (intégration) ----
def test_load_warn_staged_kind_sante(tmp_path, monkeypatch):
    _patch_maps(monkeypatch, {}, {("vm-a", "load"): _met("load", "warn")}, {"vm-a"})
    smtp, rc = _SMTP(), _Matrix()
    disk_alert.run(str(tmp_path), smtp_send_fn=smtp, fallback_post_fn=rc)
    assert smtp.sent == [] and rc.calls == []  # warn = jamais direct
    items = gate.list_pending(str(tmp_path))
    assert len(items) == 1
    it = items[0]
    assert it["kind"] == "sante" and it["critical"] is False
    assert it["hosts"] == ["vm-a"] and "load" in it["message"]
    st = disk_alert.load_state(str(tmp_path))
    assert st["delivered"]["vm-a|load"]["level"] == "warn"
    assert "detail" in st["delivered"]["vm-a|load"]


def test_disk_only_staged_kind_stays_disk(tmp_path, monkeypatch):
    _patch_maps(monkeypatch, {("vm-a", "/data"): _disk_alert_dict("/data", 86, "warn")},
                {}, set())
    disk_alert.run(str(tmp_path), smtp_send_fn=_SMTP(), fallback_post_fn=_Matrix())
    it = gate.list_pending(str(tmp_path))[0]
    assert it["kind"] == "disk"


def test_load_critical_sent_immediately(tmp_path, monkeypatch):
    _patch_maps(monkeypatch, {}, {("vm-a", "load"): _met("load", "critical")},
                {"vm-a"})
    smtp, rc = _SMTP(), _Matrix()
    disk_alert.run(str(tmp_path), smtp_send_fn=smtp, fallback_post_fn=rc)
    assert len(smtp.sent) == 1 and rc.calls == []
    subject, body = smtp.sent[0]
    assert "santé" in subject and "vm-a" in subject
    assert "charge (load15)" in body and "critical" in body
    assert gate.list_pending(str(tmp_path)) == []  # jamais gated
    audit = gate.load_audit(str(tmp_path))
    assert audit["delivered"]["vm-a|load"]["via"] == "smtp"
    assert audit["delivered"]["vm-a|load"]["reviewed_by"] == "direct"


def test_stale_metrics_no_false_clear(tmp_path, monkeypatch):
    """Métrique livrée puis cible muette (metrics > 1 h) : pas de levée —
    le silence est tranché par la veille, pas par ce notifieur."""
    _patch_maps(monkeypatch, {}, {("vm-a", "load"): _met("load", "warn")}, {"vm-a"})
    (tmp_path / "vm-a").mkdir()  # le dossier cible existe toujours
    disk_alert.run(str(tmp_path), smtp_send_fn=_SMTP(), fallback_post_fn=_Matrix())
    assert len(gate.list_pending(str(tmp_path))) == 1
    _patch_maps(monkeypatch, {}, {}, set())  # metrics muets → non évaluée
    smtp = _SMTP()
    disk_alert.run(str(tmp_path), smtp_send_fn=smtp, fallback_post_fn=_Matrix())
    assert smtp.sent == []
    st = disk_alert.load_state(str(tmp_path))
    assert "vm-a|load" in st["delivered"]  # toujours suivi


def test_fresh_below_threshold_clears(tmp_path, monkeypatch):
    """Métrique fraîche revenue sous le seuil → levée envoyée directement,
    retirée de l'état."""
    _patch_maps(monkeypatch, {}, {("vm-a", "load"): _met("load", "warn")}, {"vm-a"})
    (tmp_path / "vm-a").mkdir()
    disk_alert.run(str(tmp_path), smtp_send_fn=_SMTP(), fallback_post_fn=_Matrix())
    _patch_maps(monkeypatch, {}, {}, {"vm-a"})  # fraîche, mais sous le seuil
    smtp = _SMTP()
    disk_alert.run(str(tmp_path), smtp_send_fn=smtp, fallback_post_fn=_Matrix())
    assert len(smtp.sent) == 1
    subject, body = smtp.sent[0]
    assert "LEVÉES" in body and "vm-a" in body and "charge (load15)" in body
    assert "ALERTES" not in body
    st = disk_alert.load_state(str(tmp_path))
    assert st["delivered"] == {} and st["pending"] == {}


def test_removed_target_clears(tmp_path, monkeypatch):
    """Cible retirée (plus de dossier dans data-dir) : les alertes métriques
    suivies sont levées (le notifieur ne garde pas un fantôme)."""
    _patch_maps(monkeypatch, {}, {("vm-a", "mem"): _met("mem", "warn")}, {"vm-a"})
    (tmp_path / "vm-a").mkdir()
    disk_alert.run(str(tmp_path), smtp_send_fn=_SMTP(), fallback_post_fn=_Matrix())
    shutil_rmdir = os.rmdir
    shutil_rmdir(tmp_path / "vm-a")
    _patch_maps(monkeypatch, {}, {}, set())
    smtp = _SMTP()
    disk_alert.run(str(tmp_path), smtp_send_fn=smtp, fallback_post_fn=_Matrix())
    assert len(smtp.sent) == 1 and "LEVÉES" in smtp.sent[0][1]
    assert disk_alert.load_state(str(tmp_path))["delivered"] == {}


def test_escalation_load_warn_to_critical(tmp_path, monkeypatch):
    _patch_maps(monkeypatch, {}, {("vm-a", "load"): _met("load", "warn")}, {"vm-a"})
    disk_alert.run(str(tmp_path), smtp_send_fn=_SMTP(), fallback_post_fn=_Matrix())
    _patch_maps(monkeypatch, {}, {("vm-a", "load"): _met("load", "critical")},
                {"vm-a"})
    smtp = _SMTP()
    disk_alert.run(str(tmp_path), smtp_send_fn=smtp, fallback_post_fn=_Matrix())
    assert len(smtp.sent) == 1 and "critical" in smtp.sent[0][1]
    assert gate.load_audit(str(tmp_path))["delivered"]["vm-a|load"][
        "reviewed_by"] == "direct"


def test_mixed_disk_and_metrics_single_item(tmp_path, monkeypatch):
    """Un run mixte (disque warn + charge warn) → UN item stagié portant les
    deux lignes, kind "sante"."""
    _patch_maps(monkeypatch,
                {("vm-a", "/data"): _disk_alert_dict("/data", 86, "warn")},
                {("vm-a", "load"): _met("load", "warn")}, {"vm-a"})
    smtp = _SMTP()
    disk_alert.run(str(tmp_path), smtp_send_fn=smtp, fallback_post_fn=_Matrix())
    assert smtp.sent == []
    items = gate.list_pending(str(tmp_path))
    assert len(items) == 1
    it = items[0]
    assert it["kind"] == "sante"
    assert "/data" in it["message"] and "86%" in it["message"]
    assert "charge (load15)" in it["message"]
    assert it["hosts"] == ["vm-a"]
    subject = it["subject"]
    assert "disque" in subject and "santé" in subject


def test_no_rebrame_same_level_metric(tmp_path, monkeypatch):
    _patch_maps(monkeypatch, {}, {("vm-a", "mem"): _met("mem", "warn")}, {"vm-a"})
    disk_alert.run(str(tmp_path), smtp_send_fn=_SMTP(), fallback_post_fn=_Matrix())
    assert len(gate.list_pending(str(tmp_path))) == 1
    disk_alert.run(str(tmp_path), smtp_send_fn=_SMTP(), fallback_post_fn=_Matrix())
    assert len(gate.list_pending(str(tmp_path))) == 1


def test_dry_run_metric_sends_nothing(tmp_path, monkeypatch, capsys):
    _patch_maps(monkeypatch, {}, {("hub", "load"): _met("load", "critical")},
                {"hub"})
    disk_alert.run(str(tmp_path), dry_run=True, smtp_send_fn=_SMTP(),
                   fallback_post_fn=_Matrix())
    assert not os.path.exists(disk_alert.state_path(str(tmp_path)))
    assert gate.list_pending(str(tmp_path)) == []
    out = capsys.readouterr().out
    assert "charge (load15)" in out and "santé" in out


# ------------------------------------------------- reboot requis (D29) ----
def test_reboot_sensor_strict_bool():
    """Bool strict : True → warn (détail avec le compteur de paquets) ;
    False, absent, ou valeur malformée (chaîne) → aucune alerte."""
    a = disk_alert._metric_alerts(_metrics(reboot_required=True, reboot_pkgs=2),
                                  2.0, 4.0, 90, 95, 50, 90)
    rb = [x for x in a if x["metric"] == "reboot"]
    assert len(rb) == 1
    assert rb[0]["level"] == "warn" and rb[0]["what"] == "reboot requis"
    assert "2 paquet(s)" in rb[0]["detail"]
    for m in (_metrics(reboot_required=False), _metrics()):
        assert not [x for x in disk_alert._metric_alerts(m, 2.0, 4.0, 90, 95, 50, 90)
                    if x["metric"] == "reboot"]
    malformed = _metrics()
    malformed["reboot_required"] = "yes"  # type: ignore[assignment]  # valeur corrompue
    assert not [x for x in disk_alert._metric_alerts(malformed, 2.0, 4.0, 90, 95, 50, 90)
                if x["metric"] == "reboot"]


def test_map_reboot_required_fresh(tmp_path):
    d = tmp_path / "vm-a"
    d.mkdir()
    (d / "metrics.latest.json").write_text(json.dumps(
        {"host": "vm-a",
         "metrics": _metrics(reboot_required=True, reboot_pkgs=3)}))
    m, fresh = disk_alert.metrics_alerts_map(str(tmp_path))
    assert fresh == {"vm-a"}
    assert m[("vm-a", "reboot")]["level"] == "warn"
    assert "3 paquet(s)" in m[("vm-a", "reboot")]["detail"]


def test_map_hub_reboot(tmp_path, monkeypatch):
    monkeypatch.setattr(disk_alert, "local_metrics", lambda: {
        "load1": 0.5, "load5": 0.5, "load15": 0.5,
        "mem_total_kb": 8 * 1024 * 1024, "mem_avail_kb": 7 * 1024 * 1024,
        "swap_total_kb": 0, "swap_free_kb": 0, "nproc": 4,
        "reboot_required": True, "reboot_required_pkgs": 1})
    m, fresh = disk_alert.metrics_alerts_map(str(tmp_path))
    assert fresh == {"hub"}
    assert m[("hub", "reboot")]["level"] == "warn"


def _reboot_alert():
    return {"metric": "reboot", "level": "warn", "kind": "santé",
            "what": "reboot requis",
            "detail": "2 paquet(s) — correctifs non actifs"}


def test_reboot_stages_warn_kind_sante(tmp_path, monkeypatch):
    """Reboot requis → item stagié (jamais direct), kind sante, dedup host|reboot."""
    _patch_maps(monkeypatch, {}, {("vm-a", "reboot"): _reboot_alert()}, {"vm-a"})
    smtp, rc = _SMTP(), _Matrix()
    disk_alert.run(str(tmp_path), smtp_send_fn=smtp, fallback_post_fn=rc)
    assert smtp.sent == [] and rc.calls == []  # warn = jamais direct
    items = gate.list_pending(str(tmp_path))
    assert len(items) == 1
    it = items[0]
    assert it["kind"] == "sante" and it["critical"] is False
    assert "reboot requis" in it["message"]
    st = disk_alert.load_state(str(tmp_path))
    assert st["delivered"]["vm-a|reboot"]["level"] == "warn"


def test_reboot_cleared_after_reboot(tmp_path, monkeypatch):
    """Cible revenue sous le requis (reboot fait) → levée envoyée directement,
    message « reboot effectué », retirée de l'état."""
    _patch_maps(monkeypatch, {}, {("vm-a", "reboot"): _reboot_alert()}, {"vm-a"})
    (tmp_path / "vm-a").mkdir()
    disk_alert.run(str(tmp_path), smtp_send_fn=_SMTP(), fallback_post_fn=_Matrix())
    _patch_maps(monkeypatch, {}, {}, {"vm-a"})  # fraîche, plus de reboot requis
    smtp = _SMTP()
    disk_alert.run(str(tmp_path), smtp_send_fn=smtp, fallback_post_fn=_Matrix())
    assert len(smtp.sent) == 1
    subject, body = smtp.sent[0]
    assert "LEVÉES" in body and "reboot effectué" in body and "vm-a" in body
    assert "ALERTES" not in body
    st = disk_alert.load_state(str(tmp_path))
    assert st["delivered"] == {} and st["pending"] == {}


def test_reboot_stale_no_false_clear(tmp_path, monkeypatch):
    """Reboot suivi puis cible muette (metrics > 1 h) : pas de fausse levée —
    le silence est tranché par la veille, pas par ce notifieur."""
    _patch_maps(monkeypatch, {}, {("vm-a", "reboot"): _reboot_alert()}, {"vm-a"})
    (tmp_path / "vm-a").mkdir()
    disk_alert.run(str(tmp_path), smtp_send_fn=_SMTP(), fallback_post_fn=_Matrix())
    assert len(gate.list_pending(str(tmp_path))) == 1
    _patch_maps(monkeypatch, {}, {}, set())  # metrics muets → non évaluée
    smtp = _SMTP()
    disk_alert.run(str(tmp_path), smtp_send_fn=smtp, fallback_post_fn=_Matrix())
    assert smtp.sent == []
    st = disk_alert.load_state(str(tmp_path))
    assert "vm-a|reboot" in st["delivered"]  # toujours suivi
