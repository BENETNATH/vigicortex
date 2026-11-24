"""Unit tests du notifieur disque (hub/alert/disk_alert.py) — livraison gated.

Couvre : warn (85 %) stagié en item gate (critical: false, aucun canal
appelé, dedup niveau), critical (95 %) envoyé IMMÉDIATEMENT (jamais gated,
audit reviewed_by "direct", ntfy en parallèle (D33) + Matrix dernier
recours, retry canal down des envois directs (disk_state pending, cap
24 h), levées envoyées directement (info, pas un alerte, pas stagié), escalade/dé-escalade, dry-run, rétention.
Le capteur (current_alerts) est monkeypatché : on teste la logique d'état/
livraison, pas le df réel. Canaux TOUJOURS injectés — jamais de vrai SMTP.
"""
import os
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

import disk_alert  # noqa: E402
import gate        # noqa: E402


@pytest.fixture(autouse=True)
def _pin_local_metrics(monkeypatch):
    """local_metrics() lit le /proc RÉEL de la machine de test : le verrou
    pour que la charge du hub au moment du test ne pique pas les assertions
    (mêmes canaux/capteurs injectés que partout — jamais de /proc réel)."""
    monkeypatch.setattr(disk_alert, "local_metrics",
                        lambda: {"load1": 0.1, "load5": 0.1, "load15": 0.1,
                                 "mem_total_kb": 8 * 1024 * 1024,
                                 "mem_avail_kb": 4 * 1024 * 1024,
                                 "swap_total_kb": 0, "swap_free_kb": 0,
                                 "nproc": 4})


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

    def __call__(self, text, subject):
        if self.fail:
            raise OSError("Matrix down")
        self.calls.append(text)


# ----------------------------------------------------------------- warn ----
def test_warn_staged_not_sent(tmp_path, monkeypatch):
    """warn (85 %) → item stagié (critical: false) : aucun canal appelé,
    dedup marqué dans disk_state (pas de rebrame)."""
    _patch(monkeypatch, {("vm-a", "/data"): _alert("/data", 86, "warn")})
    smtp, rc = _SMTP(), _Matrix()
    disk_alert.run(str(tmp_path), smtp_send_fn=smtp, fallback_post_fn=rc)
    assert smtp.sent == [] and rc.calls == []
    items = gate.list_pending(str(tmp_path))
    assert len(items) == 1
    it = items[0]
    assert it["kind"] == "disk" and it["critical"] is False
    assert "/data" in it["message"] and "86%" in it["message"]
    assert it["hosts"] == ["vm-a"]
    st = disk_alert.load_state(str(tmp_path))
    assert st["delivered"]["vm-a|/data"]["level"] == "warn"


def test_no_rebrame_same_level(tmp_path, monkeypatch):
    """Même niveau déjà stagié → pas de re-stage (dedup par niveau)."""
    _patch(monkeypatch, {("vm-a", "/data"): _alert("/data", 86, "warn")})
    disk_alert.run(str(tmp_path), smtp_send_fn=_SMTP(), fallback_post_fn=_Matrix())
    assert len(gate.list_pending(str(tmp_path))) == 1
    disk_alert.run(str(tmp_path), smtp_send_fn=_SMTP(), fallback_post_fn=_Matrix())
    assert len(gate.list_pending(str(tmp_path))) == 1


# -------------------------------------------------------------- critical ----
def test_critical_sent_immediately_audit_direct(tmp_path, monkeypatch):
    """critical (95 %) → envoi immédiat (jamais gated) + audit reviewed_by
    "direct" : aucun item stagié, SMTP est le canal primaire."""
    _patch(monkeypatch, {("vm-a", "/data"): _alert("/data", 96, "critical")})
    smtp, rc = _SMTP(), _Matrix()
    disk_alert.run(str(tmp_path), smtp_send_fn=smtp, fallback_post_fn=rc)
    assert len(smtp.sent) == 1 and rc.calls == []
    subject, body = smtp.sent[0]
    assert "disque" in subject and "/data" in body and "96%" in body and "critical" in body
    assert gate.list_pending(str(tmp_path)) == []  # jamais gated
    audit = gate.load_audit(str(tmp_path))
    a = audit["delivered"]["vm-a|/data"]
    assert a["via"] == "smtp" and a["reviewed_by"] == "direct"
    st = disk_alert.load_state(str(tmp_path))
    assert st["delivered"]["vm-a|/data"]["level"] == "critical"
    assert st["pending"] == {}


def test_critical_smtp_fail_matrix_last_resort(tmp_path, monkeypatch):
    """D33 : email down + ntfy non configuré → Matrix dernier recours."""
    _patch(monkeypatch, {("vm-a", "/data"): _alert("/data", 96, "critical")})
    disk_alert.run(str(tmp_path), smtp_send_fn=_SMTP(fail=True), fallback_post_fn=_Matrix())
    audit = gate.load_audit(str(tmp_path))
    assert audit["delivered"]["vm-a|/data"]["via"] == "matrix"


def test_critical_email_and_ntfy_parallel(tmp_path, monkeypatch):
    """D33 : email OK + ntfy configuré → les deux partent (smtp+ntfy)."""
    import ntfy
    _patch(monkeypatch, {("vm-a", "/data"): _alert("/data", 96, "critical")})
    sent = []
    monkeypatch.setenv("NTFY_TOPIC", "vc-test-parallel-topic")
    monkeypatch.setattr(ntfy, "post", lambda text, subject="VigiCortex": sent.append(text))
    smtp = _SMTP()
    disk_alert.run(str(tmp_path), smtp_send_fn=smtp, fallback_post_fn=_Matrix())
    audit = gate.load_audit(str(tmp_path))
    assert audit["delivered"]["vm-a|/data"]["via"] == "smtp+ntfy"
    assert len(smtp.sent) == 1 and len(sent) == 1


def test_critical_both_down_pending_then_recovers(tmp_path, monkeypatch):
    """Envois directs, canaux down : retry via disk_state.pending (cap 24 h,
    abandonné + log), puis livraison + audit au retour du canal."""
    _patch(monkeypatch, {("vm-a", "/data"): _alert("/data", 96, "critical")})
    disk_alert.run(str(tmp_path), smtp_send_fn=_SMTP(fail=True),
                   fallback_post_fn=_Matrix(fail=True))
    st = disk_alert.load_state(str(tmp_path))
    assert st["pending"]["vm-a|/data"]["attempts"] == 1
    assert st["delivered"] == {}
    assert gate.load_audit(str(tmp_path))["delivered"] == {}  # rien de livré
    disk_alert.run(str(tmp_path), smtp_send_fn=_SMTP(),
                   fallback_post_fn=_Matrix(fail=True))
    st = disk_alert.load_state(str(tmp_path))
    assert st["pending"] == {} and st["delivered"]["vm-a|/data"]["level"] == "critical"
    assert gate.load_audit(str(tmp_path))["delivered"]["vm-a|/data"]["reviewed_by"] == "direct"


# ---------------------------------------------------------------- levées ----
def test_cleared_direct_no_gate(tmp_path, monkeypatch):
    """Levées : envoyées directement (info, pas une alerte) — jamais
    stagiées, retirées de l'état une fois livrées."""
    _patch(monkeypatch, {("vm-a", "/data"): _alert("/data", 86, "warn")})
    disk_alert.run(str(tmp_path), smtp_send_fn=_SMTP(), fallback_post_fn=_Matrix())
    it = gate.list_pending(str(tmp_path))[0]  # l'item warn, en attente de revue
    _patch(monkeypatch, {})  # la partition revient sous le seuil
    smtp = _SMTP()
    disk_alert.run(str(tmp_path), smtp_send_fn=smtp, fallback_post_fn=_Matrix())
    assert len(smtp.sent) == 1 and "LEVÉES" in smtp.sent[0][1]
    assert gate.list_pending(str(tmp_path)) == [it]  # la levée n'est PAS stagiée
    st = disk_alert.load_state(str(tmp_path))
    assert st["delivered"] == {} and st["pending"] == {}
    # run suivant : plus rien (ni alerte, ni levée, ni nouveau stage)
    disk_alert.run(str(tmp_path), smtp_send_fn=_SMTP(), fallback_post_fn=_Matrix())
    assert gate.list_pending(str(tmp_path)) == [it]


# ------------------------------------------------------------- escalade ----
def test_escalation_warn_to_critical_immediate(tmp_path, monkeypatch):
    """warn → critical : l'escalade est envoyée immédiatement (pas stagiée)."""
    _patch(monkeypatch, {("vm-a", "/data"): _alert("/data", 86, "warn")})
    disk_alert.run(str(tmp_path), smtp_send_fn=_SMTP(), fallback_post_fn=_Matrix())
    _patch(monkeypatch, {("vm-a", "/data"): _alert("/data", 96, "critical")})
    smtp = _SMTP()
    disk_alert.run(str(tmp_path), smtp_send_fn=smtp, fallback_post_fn=_Matrix())
    assert len(smtp.sent) == 1 and "critical" in smtp.sent[0][1]
    assert gate.load_audit(str(tmp_path))["delivered"]["vm-a|/data"]["reviewed_by"] == "direct"


def test_deescalation_no_alert(tmp_path, monkeypatch):
    """crit -> warn : déjà notifié au niveau plus grave, rien de nouveau
    (ni envoi, ni stage)."""
    _patch(monkeypatch, {("vm-a", "/data"): _alert("/data", 96, "critical")})
    disk_alert.run(str(tmp_path), smtp_send_fn=_SMTP(), fallback_post_fn=_Matrix())
    _patch(monkeypatch, {("vm-a", "/data"): _alert("/data", 86, "warn")})
    smtp = _SMTP()
    disk_alert.run(str(tmp_path), smtp_send_fn=smtp, fallback_post_fn=_Matrix())
    assert smtp.sent == []
    assert gate.list_pending(str(tmp_path)) == []


def test_warn_and_critical_same_run_two_paths(tmp_path, monkeypatch):
    """Un run peut prendre les deux chemins : warn stagié, critical envoyé
    directement — deux messages distincts, pas de confusion."""
    _patch(monkeypatch, {
        ("vm-a", "/data"): _alert("/data", 86, "warn"),
        ("hub", "/"): _alert("/", 97, "critical"),
    })
    smtp = _SMTP()
    disk_alert.run(str(tmp_path), smtp_send_fn=smtp, fallback_post_fn=_Matrix())
    assert len(smtp.sent) == 1
    assert "97%" in smtp.sent[0][1] and "86%" not in smtp.sent[0][1]
    items = gate.list_pending(str(tmp_path))
    assert len(items) == 1 and "86%" in items[0]["message"]
    assert gate.load_audit(str(tmp_path))["delivered"]["hub|/"]["reviewed_by"] == "direct"


# --------------------------------------------------------------- dry-run ----
def test_dry_run_sends_nothing(tmp_path, monkeypatch, capsys):
    _patch(monkeypatch, {("vm-a", "/data"): _alert("/data", 96, "critical")})
    disk_alert.run(str(tmp_path), dry_run=True, smtp_send_fn=_SMTP(),
                   fallback_post_fn=_Matrix())
    assert not os.path.exists(disk_alert.state_path(str(tmp_path)))
    assert gate.list_pending(str(tmp_path)) == []
    out = capsys.readouterr().out
    assert "96%" in out


# ----------------------------------------------------------------- état ----
def test_retention_purge(tmp_path):
    now = 1_794_800_000.0
    state = {"delivered": {"vm-a|/": {"level": "warn", "ts": now - 8 * 24 * 3600}},
             "pending": {"vm-b|/": {"level": "crit", "first": now - 25 * 3600, "attempts": 3}}}
    saved = disk_alert.purge_state(state, now=now)
    assert saved["delivered"] == {} and saved["pending"] == {}


# ---------------- état tamponné corrompu (run/purge ne doivent plus lever
# d'exception — même famille que le bug du gate, corrigé dans le diff) ----------------
def _write_disk_state(tmp_path, payload):
    p = os.path.join(str(tmp_path), "alerts", "disk_state.json")
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        json.dump(payload, f)


def test_run_pending_first_corrupt_no_crash(tmp_path, monkeypatch):
    # champ first de mauvais type dans la section pending de disk_state.json
    # (calcul abandonnés + purge) : run ne crashe plus.
    _write_disk_state(tmp_path, {"delivered": {},
                                 "pending": {"vm-a|/":
                                             {"first": "zzz",
                                              "level": "critical"}}})
    _patch(monkeypatch, {})
    assert disk_alert.run(str(tmp_path), smtp_send_fn=_SMTP(fail=True),
                          fallback_post_fn=_Matrix(fail=True)) == 0


def test_purge_state_corrupt_ts_no_crash(tmp_path):
    # ts/first de mauvais type : purge défensive (valeur par défaut = now →
    # âge 0 → conservé), jamais d'exception.
    state = {"delivered": {"k1": {"ts": "zzz"}},
             "pending": {"p1": {"first": "zzz"}}}
    saved = disk_alert.purge_state(state)
    assert "k1" in saved["delivered"] and "p1" in saved["pending"]


def test_save_state_creates_alerts_dir_2770(tmp_path):
    # D27 : save_state du notifieur disques (timer, UMask 027) crée
    # data/alerts group-writable — même contrat que notify/gate.
    d = str(tmp_path)
    old = os.umask(0o027)
    try:
        disk_alert.save_state(d, {"delivered": {}, "pending": {}})
    finally:
        os.umask(old)
    assert os.stat(os.path.join(d, "alerts")).st_mode & 0o7777 == 0o2770
    assert disk_alert.load_state(d) == {"delivered": {}, "pending": {}}


def test_silent_metric_state_not_purged_when_other_delivered(tmp_path, monkeypatch):
    """Audit (24/11) : la purge d'état ne touche QUE les clés notifiées.

    Cible vm-silent : metrics.latest.json PÉRIMÉ (périmé > METRIC_MAX_AGE_S)
    → non évaluée, pas d'alerte dans cur_map, pas de levée notifiée — mais
    l'état la suit encore (alerte livrée plus tôt). Dans le même run, une
    critique vm-crit est livrée (via SMTP). L'ancienne version purgeait
    TOUTES les clés absentes de cur_map (cleared_set) : l'état de vm-silent
    partait SANS notification, et sa levée réelle n'aurait jamais été
    rapportée. Maintenant : seul ce qui est notifié est purgé.
    """
    import time
    sd = tmp_path / "vm-silent"
    sd.mkdir()
    stale = sd / "metrics.latest.json"
    stale.write_text(json.dumps({"metrics": {"load1": 99, "load5": 99, "load15": 99,
                                             "mem_total_kb": 1024, "mem_avail_kb": 1024,
                                             "swap_total_kb": 0, "swap_free_kb": 0,
                                             "nproc": 4}}))
    old = time.time() - (disk_alert.METRIC_MAX_AGE_S + 600)
    os.utime(stale, (old, old))
    (tmp_path / "vm-crit").mkdir()
    _write_disk_state(tmp_path, {
        "delivered": {"vm-silent|load": {"level": "critical", "what": "load",
                                         "detail": "99.0",
                                         "ts": time.time() - 100}},
        "pending": {}})
    smtp = _SMTP()
    _patch(monkeypatch, {("vm-crit", "/"): _alert("/", 97, "critical")})
    disk_alert.run(str(tmp_path), smtp_send_fn=smtp, fallback_post_fn=_Matrix())
    assert smtp.sent, "la critique vm-crit aurait dû être livrée"
    st = json.loads((tmp_path / "alerts" / "disk_state.json").read_text())
    assert "vm-silent|load" in st["delivered"], \
        "état de la cible muette supprimé SANS notification (levée réelle perdue)"
    assert any(k.startswith("vm-crit|") for k in st["delivered"]), \
        "critique vm-crit non marquée delivered"
    # aucune levée fausse pour la cible muette : elle n'apparaît pas du tout
    # dans le message livré
    for subject, text in smtp.sent:
        assert "vm-silent" not in subject and "vm-silent" not in text, \
            "levée notifiée pour une cible non évaluée (metrics périmés)"
