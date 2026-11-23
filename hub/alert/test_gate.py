"""Unit tests du gate de livraison — le passage par l'agent (hub/alert/gate.py).

Couvre : stage (item JSON atomique dans pending/) / list_pending (tri,
défensif) / deliver (email + ntfy en parallèle, Matrix dernier recours,
audit reviewed_by "agent", suppression du pending) / dismiss (audit +
raison tracée) / sla_scan
(critical immédiat, âge > SLA_S par défaut 7200 s, override env, mention
« non révisé par l'agent (SLA) ») / retry canal down (attempts + 1, item
reste pending) / cap 24 h (abandonné + log) / audit + rétention 7 j
(purge à l'écriture). Canaux TOUJOURS injectés — jamais de vrai SMTP.
"""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import gate  # noqa: E402

NOW = 1_794_800_000.0  # timestamp de référence (tests déterministes)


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


def _stage(data_dir, **kw):
    kw.setdefault("kind", "cve")
    kw.setdefault("hosts", ["vm-a"])
    kw.setdefault("subject", "[vigicortex] sujet")
    kw.setdefault("message", "corps de l'alerte")
    kw.setdefault("critical", False)
    kw.setdefault("now", NOW)
    return gate.stage(str(data_dir), **kw)


# ------------------------------------------------------------------ stage ----
def test_stage_creates_atomic_item(tmp_path):
    dd = str(tmp_path)
    iid = _stage(dd)
    p = os.path.join(gate.pending_dir(dd), iid + ".json")
    assert os.path.isfile(p)
    item = json.loads(open(p).read())
    assert item == {"id": iid, "kind": "cve", "hosts": ["vm-a"],
                    "subject": "[vigicortex] sujet", "message": "corps de l'alerte",
                    "critical": False, "created_ts": NOW, "attempts": 0}
    # écriture atomique : aucun fichier .tmp résiduel
    assert not [n for n in os.listdir(gate.pending_dir(dd)) if n.endswith(".tmp")]


def test_stage_critical_flag(tmp_path):
    dd = str(tmp_path)
    iid = _stage(dd, critical=True)
    item = json.loads(open(os.path.join(gate.pending_dir(dd), iid + ".json")).read())
    assert item["critical"] is True


def test_stage_custom_id(tmp_path):
    dd = str(tmp_path)
    assert _stage(dd, item_id="cve-fixe") == "cve-fixe"
    assert os.path.isfile(os.path.join(gate.pending_dir(dd), "cve-fixe.json"))


# ---------------------------------------------------------------- list ----
def test_list_pending_sorted_defensive(tmp_path):
    dd = str(tmp_path)
    _stage(dd, item_id="cve-b", now=NOW + 1000)
    _stage(dd, item_id="cve-a", now=NOW)
    # fichier corrompu : ignoré, jamais d'exception
    with open(os.path.join(gate.pending_dir(dd), "cve-corrupt.json"), "w") as f:
        f.write("{not json")
    items = gate.list_pending(dd)
    assert [i["id"] for i in items] == ["cve-a", "cve-b"]  # plus ancien d'abord
    assert gate.list_pending(str(tmp_path / "inexistant")) == []


def test_find_pending(tmp_path):
    dd = str(tmp_path)
    iid = _stage(dd)
    assert gate.find_pending(dd, iid)["message"] == "corps de l'alerte"
    assert gate.find_pending(dd, "cve-inexistant") is None


# --------------------------------------------------------------- deliver ----
def test_deliver_smtp_audit_agent(tmp_path):
    dd = str(tmp_path)
    iid = _stage(dd)
    item = gate.list_pending(dd)[0]
    smtp, rc = _SMTP(), _Matrix()
    via = gate.deliver(dd, item, send_fn=smtp, fallback_post_fn=rc, now=NOW + 1)
    assert via == "smtp"
    assert len(smtp.sent) == 1
    assert smtp.sent[0][0] == "[vigicortex] sujet"
    assert smtp.sent[0][1] == "corps de l'alerte"  # pas de mention SLA (agent)
    assert rc.calls == []
    # l'item livré est supprimé de pending/ (la rétention vit dans l'audit)
    assert gate.list_pending(dd) == []
    audit = gate.load_audit(dd)
    assert audit["delivered"][iid] == {"ts": NOW + 1, "via": "smtp",
                                       "reviewed_by": "agent"}
    assert audit["dismissed"] == {}


def test_deliver_matrix_last_resort(tmp_path):
    """D33 : email + ntfy (non configuré) down → Matrix dernier recours."""
    dd = str(tmp_path)
    iid = _stage(dd)
    item = gate.list_pending(dd)[0]
    rc = _Matrix()
    via = gate.deliver(dd, item, send_fn=_SMTP(fail=True), fallback_post_fn=rc, now=NOW + 1)
    assert via == "matrix" and len(rc.calls) == 1
    audit = gate.load_audit(dd)
    assert audit["delivered"][iid]["via"] == "matrix"
    assert gate.list_pending(dd) == []


def test_deliver_email_and_ntfy_parallel(tmp_path, monkeypatch):
    """D33 : email OK + ntfy configuré → les deux partent, via "smtp+ntfy"
    (le succès de l'un ne dispense pas l'autre)."""
    import ntfy
    dd = str(tmp_path)
    iid = _stage(dd)
    item = gate.list_pending(dd)[0]
    smtp, rc = _SMTP(), _Matrix()
    sent = []
    monkeypatch.setenv("NTFY_TOPIC", "vc-test-parallel-topic")
    monkeypatch.setattr(ntfy, "post", lambda text, subject="VigiCortex": sent.append(text))
    via = gate.deliver(dd, item, send_fn=smtp, fallback_post_fn=rc, now=NOW + 1)
    assert via == "smtp+ntfy"
    assert len(smtp.sent) == 1 and sent == ["corps de l'alerte"]
    assert rc.calls == []
    audit = gate.load_audit(dd)
    assert audit["delivered"][iid]["via"] == "smtp+ntfy"
    assert gate.list_pending(dd) == []


def test_deliver_both_down_item_stays_pending(tmp_path):
    """Échec de canal : l'item reste pending (attempts + 1), pas d'audit."""
    dd = str(tmp_path)
    _stage(dd)
    item = gate.list_pending(dd)[0]
    via = gate.deliver(dd, item, send_fn=_SMTP(fail=True),
                       fallback_post_fn=_Matrix(fail=True), now=NOW + 1)
    assert via is None
    items = gate.list_pending(dd)
    assert len(items) == 1 and items[0]["attempts"] == 1
    assert gate.load_audit(dd)["delivered"] == {}


def test_deliver_retry_after_channel_back(tmp_path):
    dd = str(tmp_path)
    _stage(dd)
    item = gate.list_pending(dd)[0]
    assert gate.deliver(dd, item, send_fn=_SMTP(fail=True),
                        fallback_post_fn=_Matrix(fail=True), now=NOW + 1) is None
    item = gate.list_pending(dd)[0]  # rechargé (attempts = 1)
    via = gate.deliver(dd, item, send_fn=_SMTP(),
                       fallback_post_fn=_Matrix(fail=True), now=NOW + 60)
    assert via == "smtp"
    assert gate.list_pending(dd) == []


def test_deliver_cap_24h_abandoned(tmp_path, capsys):
    """Canal down ET cap 24 h dépassé : abandonné + log (jamais de perte
    silencieuse — le rapport quotidien signale via pending_health)."""
    dd = str(tmp_path)
    _stage(dd, now=NOW - 25 * 3600)
    item = gate.list_pending(dd)[0]
    via = gate.deliver(dd, item, send_fn=_SMTP(fail=True),
                       fallback_post_fn=_Matrix(fail=True), now=NOW)
    assert via is None
    assert gate.list_pending(dd) == []
    assert "abandonné" in capsys.readouterr().out


# ---------------------------------------------------------------- dismiss ----
def test_dismiss_records_reason_and_removes(tmp_path):
    dd = str(tmp_path)
    iid = _stage(dd)
    item = gate.list_pending(dd)[0]
    assert gate.dismiss(dd, item, "faux positif : déjà corrigé manuellement", now=NOW + 1) is True
    assert gate.list_pending(dd) == []
    audit = gate.load_audit(dd)
    assert audit["dismissed"][iid] == {"ts": NOW + 1,
                                       "reason": "faux positif : déjà corrigé manuellement"}
    assert audit["delivered"] == {}


def test_dismiss_unknown_item_false(tmp_path):
    dd = str(tmp_path)
    assert gate.dismiss(dd, {"id": "cve-inexistant"}, "x", now=NOW) is False
    assert gate.load_audit(dd)["dismissed"] == {}


# ------------------------------------------------------------------- SLA ----
def test_sla_critical_sent_immediately_with_header(tmp_path, monkeypatch):
    monkeypatch.delenv("VIGICORTEX_ALERT_SLA_S", raising=False)
    dd = str(tmp_path)
    _stage(dd, critical=True, now=NOW)
    smtp = _SMTP()
    sent = gate.sla_scan(dd, send_fn=smtp, fallback_post_fn=_Matrix(), now=NOW + 10)
    assert len(sent) == 1
    assert len(smtp.sent) == 1
    assert "non révisé par l'agent (SLA)" in smtp.sent[0][1]  # mention obligatoire
    assert "corps de l'alerte" in smtp.sent[0][1]
    audit = gate.load_audit(dd)
    assert audit["delivered"][sent[0]]["reviewed_by"] == "sla"
    assert gate.list_pending(dd) == []


def test_sla_age_over_default_sla_s(tmp_path, monkeypatch):
    monkeypatch.delenv("VIGICORTEX_ALERT_SLA_S", raising=False)
    dd = str(tmp_path)
    _stage(dd, now=NOW - 7201)  # > 7200 s (SLA par défaut)
    smtp = _SMTP()
    sent = gate.sla_scan(dd, send_fn=smtp, fallback_post_fn=_Matrix(), now=NOW)
    assert len(sent) == 1
    assert "non révisé par l'agent (SLA)" in smtp.sent[0][1]


def test_sla_env_override(tmp_path, monkeypatch):
    monkeypatch.setenv("VIGICORTEX_ALERT_SLA_S", "3600")
    dd = str(tmp_path)
    _stage(dd, now=NOW - 3601)
    smtp = _SMTP()
    assert len(gate.sla_scan(dd, send_fn=smtp, fallback_post_fn=_Matrix(), now=NOW)) == 1


def test_sla_no_action_before_sla(tmp_path, monkeypatch):
    """< SLA et non critical : pas d'envoi automatique (l'agent a le temps)."""
    monkeypatch.delenv("VIGICORTEX_ALERT_SLA_S", raising=False)
    dd = str(tmp_path)
    _stage(dd, now=NOW - 1000)
    smtp = _SMTP()
    assert gate.sla_scan(dd, send_fn=smtp, fallback_post_fn=_Matrix(), now=NOW) == []
    assert smtp.sent == []
    assert len(gate.list_pending(dd)) == 1


def test_sla_channel_down_retry_then_sla_delivers(tmp_path, monkeypatch):
    monkeypatch.delenv("VIGICORTEX_ALERT_SLA_S", raising=False)
    dd = str(tmp_path)
    _stage(dd, critical=True, now=NOW)
    assert gate.sla_scan(dd, send_fn=_SMTP(fail=True),
                         fallback_post_fn=_Matrix(fail=True), now=NOW + 10) == []
    items = gate.list_pending(dd)
    assert len(items) == 1 and items[0]["attempts"] == 1
    # canaux de retour : le run suivant (sla_scan) livre l'item.
    sent = gate.sla_scan(dd, send_fn=_SMTP(),
                         fallback_post_fn=_Matrix(fail=True), now=NOW + 20)
    assert len(sent) == 1
    assert gate.load_audit(dd)["delivered"][sent[0]]["reviewed_by"] == "sla"


def test_sla_cap_24h_abandoned_with_log(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("VIGICORTEX_ALERT_SLA_S", raising=False)
    dd = str(tmp_path)
    _stage(dd, now=NOW - 25 * 3600)  # cap 24 h dépassé, quel que soit le canal
    smtp = _SMTP()
    assert gate.sla_scan(dd, send_fn=smtp, fallback_post_fn=_Matrix(), now=NOW) == []
    assert smtp.sent == []
    assert gate.list_pending(dd) == []
    assert "abandonné" in capsys.readouterr().out


# --------------------------------------------------------------- heartbeat ----
def test_heartbeat_touch_creates_file(tmp_path):
    dd = str(tmp_path)
    gate.touch_heartbeat(dd, now=NOW)
    p = gate.heartbeat_path(dd)
    assert os.path.isfile(p)
    assert json.load(open(p)) == {"ts": NOW}


def test_agent_available_fresh_heartbeat(tmp_path, monkeypatch):
    monkeypatch.delenv("VIGICORTEX_AGENT_WINDOW_S", raising=False)
    dd = str(tmp_path)
    gate.touch_heartbeat(dd, now=NOW)
    assert gate.agent_available(dd, now=NOW) is True
    # 29 min après : toujours dispo (fenêtre 30 min)
    assert gate.agent_available(dd, now=NOW + 29 * 60) is True


def test_agent_available_stale_heartbeat(tmp_path, monkeypatch):
    monkeypatch.delenv("VIGICORTEX_AGENT_WINDOW_S", raising=False)
    dd = str(tmp_path)
    gate.touch_heartbeat(dd, now=NOW)
    # 31 min après : trop vieux → LLM indispo
    assert gate.agent_available(dd, now=NOW + 31 * 60) is False


def test_agent_available_absent(tmp_path, monkeypatch):
    monkeypatch.delenv("VIGICORTEX_AGENT_WINDOW_S", raising=False)
    dd = str(tmp_path)
    # pas de heartbeat → indispo (repli mail classique)
    assert gate.agent_available(dd, now=NOW) is False


def test_agent_available_env_override(tmp_path, monkeypatch):
    monkeypatch.setenv("VIGICORTEX_AGENT_WINDOW_S", "60")  # fenêtre 1 min
    dd = str(tmp_path)
    gate.touch_heartbeat(dd, now=NOW)
    assert gate.agent_available(dd, now=NOW + 30) is True
    assert gate.agent_available(dd, now=NOW + 90) is False


def test_agent_available_corrupt(tmp_path, monkeypatch):
    monkeypatch.delenv("VIGICORTEX_AGENT_WINDOW_S", raising=False)
    dd = str(tmp_path)
    os.makedirs(os.path.dirname(gate.heartbeat_path(dd)), exist_ok=True)
    open(gate.heartbeat_path(dd), "w").write("not json")
    assert gate.agent_available(dd, now=NOW) is False


def test_deliver_takes_heartbeat(tmp_path, monkeypatch):
    """Une action agent (deliver) rafraîchit le heartbeat → LLM dispo."""
    monkeypatch.delenv("VIGICORTEX_AGENT_WINDOW_S", raising=False)
    dd = str(tmp_path)
    _stage(dd)
    item = gate.list_pending(dd)[0]
    gate.touch_heartbeat(dd, now=NOW - 50 * 3600)  # heartbeat d'abord vieux
    gate.deliver(dd, item, send_fn=_SMTP(), fallback_post_fn=_Matrix(), now=NOW)
    assert gate.agent_available(dd, now=NOW) is True


def test_dismiss_takes_heartbeat(tmp_path, monkeypatch):
    """Une action agent (dismiss) rafraîchit aussi le heartbeat."""
    monkeypatch.delenv("VIGICORTEX_AGENT_WINDOW_S", raising=False)
    dd = str(tmp_path)
    _stage(dd)
    item = gate.list_pending(dd)[0]
    gate.touch_heartbeat(dd, now=NOW - 50 * 3600)
    gate.dismiss(dd, item, "bruit", now=NOW)
    assert gate.agent_available(dd, now=NOW) is True


# ----------------------------------------------------------------- audit ----
def test_audit_retention_7_days(tmp_path):
    dd = str(tmp_path)
    old = {"delivered": {"old-id": {"ts": NOW - 8 * 24 * 3600, "via": "smtp",
                                    "reviewed_by": "agent"},
                         "new-id": {"ts": NOW - 3600, "via": "matrix",
                                    "reviewed_by": "sla"}},
           "dismissed": {"old-id2": {"ts": NOW - 8 * 24 * 3600, "reason": "x"}}}
    os.makedirs(os.path.join(dd, "alerts"), exist_ok=True)
    with open(gate.audit_path(dd), "w") as f:
        json.dump(old, f)
    gate.record_dismissed(dd, "keep-id", "raison", now=NOW)  # purge à l'écriture
    a = gate.load_audit(dd)
    assert "old-id" not in a["delivered"]
    assert "old-id2" not in a["dismissed"]
    assert "new-id" in a["delivered"]
    assert a["dismissed"]["keep-id"]["reason"] == "raison"


def test_load_audit_defensive(tmp_path):
    assert gate.load_audit(str(tmp_path)) == {"delivered": {}, "dismissed": {}}


# --------------------------------- item à champ corrompu (type) --------
def _write_item(dd, item_id, **fields):
    """Fichier JSON VALIDE mais un champ de mauvais type — contraste avec
    le JSON malformé (déjà couvert) : le contrat reste « jamais
    d'exception », l'item doit rester visible et utilisable."""
    base = {"id": item_id, "kind": "cve", "hosts": ["vm-a"],
            "subject": "s", "message": "m", "critical": False,
            "created_ts": NOW, "attempts": 0}
    base.update(fields)
    os.makedirs(gate.pending_dir(dd), exist_ok=True)
    with open(os.path.join(gate.pending_dir(dd), item_id + ".json"), "w") as f:
        json.dump(base, f)


def test_list_pending_type_corrupt_created_ts_never_raises(tmp_path):
    """created_ts de mauvais type : jamais d'exception, l'item reste
    visible (ts forcé à la valeur par défaut → trié en premier)."""
    dd = str(tmp_path)
    _stage(dd, item_id="cve-ok", now=NOW)
    _write_item(dd, "cve-bad", created_ts="zzz")
    assert [i["id"] for i in gate.list_pending(dd)] == ["cve-bad", "cve-ok"]


def test_list_pending_nan_created_ts_never_raises(tmp_path):
    """NaN (parseable par json) : non fini → valeur par défaut, pas
    d'exception, pas d'item figé."""
    dd = str(tmp_path)
    _stage(dd, item_id="cve-ok", now=NOW)
    _write_item(dd, "cve-nan", created_ts=float("nan"))
    assert [i["id"] for i in gate.list_pending(dd)] == ["cve-nan", "cve-ok"]


def test_sla_corrupt_ts_young_item_not_sent(tmp_path, monkeypatch):
    """created_ts illisible → âge 0 (pas traité comme vieux) : pas d'envoi,
    l'item reste pending, aucune exception — le timer ne s'arrête pas."""
    monkeypatch.delenv("VIGICORTEX_ALERT_SLA_S", raising=False)
    dd = str(tmp_path)
    _write_item(dd, "cve-bad", created_ts="zzz")
    smtp = _SMTP()
    assert gate.sla_scan(dd, send_fn=smtp, fallback_post_fn=_Matrix(), now=NOW) == []
    assert smtp.sent == []
    assert len(gate.list_pending(dd)) == 1


def test_sla_corrupt_ts_critical_still_sent(tmp_path, monkeypatch):
    """La branche critical ne dépend pas de l'âge : envoi même avec
    timestamp corrompu (l'urgence passe)."""
    monkeypatch.delenv("VIGICORTEX_ALERT_SLA_S", raising=False)
    dd = str(tmp_path)
    _write_item(dd, "cve-bad-crit", created_ts="zzz", critical=True)
    smtp = _SMTP()
    sent = gate.sla_scan(dd, send_fn=smtp, fallback_post_fn=_Matrix(), now=NOW)
    assert sent == ["cve-bad-crit"]
    assert "non révisé par l'agent (SLA)" in smtp.sent[0][1]


def test_attempt_corrupt_ts_and_attempts_stays_pending(tmp_path):
    """Canal down + created_ts/attempts corrompus : l'item reste pending,
    attempts recalé depuis la valeur par défaut, pas d'abandon, pas
    d'exception."""
    dd = str(tmp_path)
    _write_item(dd, "cve-bad", created_ts="zzz", attempts="x")
    item = gate.find_pending(dd, "cve-bad")
    assert item is not None
    via = gate.deliver(dd, item, send_fn=_SMTP(fail=True),
                       fallback_post_fn=_Matrix(fail=True), now=NOW)
    assert via is None
    items = gate.list_pending(dd)
    assert len(items) == 1 and items[0]["attempts"] == 1


def test_audit_save_corrupt_ts_entry_kept(tmp_path):
    """ts corrompu dans audit.json : pas d'exception à l'écriture, l'entrée
    est conservée (la traçabilité prime sur la purge)."""
    dd = str(tmp_path)
    os.makedirs(os.path.join(dd, "alerts"), exist_ok=True)
    with open(gate.audit_path(dd), "w") as f:
        json.dump({"delivered": {"bad-ts": {"ts": "zzz", "via": "smtp",
                                            "reviewed_by": "agent"}},
                   "dismissed": {}}, f)
    gate.record_dismissed(dd, "keep-id", "raison", now=NOW)
    a = gate.load_audit(dd)
    assert "bad-ts" in a["delivered"]
    assert a["dismissed"]["keep-id"]["reason"] == "raison"


def test_item_id_traversal_rejected(tmp_path):
    """Un id CLI contenant un slash ou un point double ne sort jamais de
    pending/ (seul le CLI fournit un id externe ; l'id auto-généré est sûr)."""
    dd = str(tmp_path)
    assert gate.find_pending(dd, "../../../etc/passwd") is None
    assert gate.find_pending(dd, "a/b") is None
    assert gate.find_pending(dd, "..") is None


# ---------------- id malformé / nom de fichier pilote le chemin (corrigé du
# correctif incomplet : le champ id JSON ne doit jamais piloter le chemin —
# un id "a/b" ou absent faisait lever ValueError non attrapée dans le timer,
# et un id non-conforme au nom de fichier empêchait la suppression de
# l'item livré (re-livraison en boucle)) ----------------
def _raw_item(dd, filename, **fields):
    """Écrit un fichier pending SANS se fier au champ id (nom de fichier
    arbitraire) — les items sont identifiables par leur nom de fichier."""
    base = {"id": "cve-x", "kind": "cve", "hosts": ["vm-a"],
            "subject": "s", "message": "m", "critical": False,
            "created_ts": NOW, "attempts": 0}
    base.update(fields)
    d = gate.pending_dir(dd)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, filename), "w") as f:
        json.dump(base, f)


def test_item_id_malformed_skipped_and_visible(tmp_path):
    # id malformé → ignoré par list_pending (jamais d'exception), jamais
    # envoyé par sla_scan, le fichier reste en place (récupérable, visible
    # pour l'agent via pending_health / le listing).
    _raw_item(str(tmp_path), "bad-id.json", id="a/b", critical=True)
    assert gate.list_pending(str(tmp_path)) == []
    sent = []
    gate.sla_scan(str(tmp_path), send_fn=lambda t, s: sent.append(1))
    assert sent == []
    assert os.path.exists(os.path.join(gate.pending_dir(str(tmp_path)),
                                       "bad-id.json"))


def test_item_id_missing_skipped(tmp_path):
    _raw_item(str(tmp_path), "x.json", **{"id": None})
    assert gate.list_pending(str(tmp_path)) == []


def test_deliver_uses_filename_not_id_field(tmp_path):
    # Le champ id JSON ne correspond pas au nom de fichier : c'est le
    # fichier RÉEL qui est livré puis supprimé (pas un chemin fantôme
    # dérivé du champ).
    _raw_item(str(tmp_path), "cve-real.json", id="cve-other")
    items = gate.list_pending(str(tmp_path))
    assert len(items) == 1
    sent = []
    via = gate.deliver(str(tmp_path), items[0],
                       send_fn=lambda t, s: sent.append((t, s)))
    assert via == "smtp" and len(sent) == 1
    d = gate.pending_dir(str(tmp_path))
    assert not os.path.exists(os.path.join(d, "cve-real.json"))
    assert not os.path.exists(os.path.join(d, "cve-other.json"))
    audit = gate.load_audit(str(tmp_path))
    assert audit["delivered"]["cve-other"]["reviewed_by"] == "agent"


def test_deliver_file_missing_no_ghost(tmp_path):
    # Item disparu entre le listing et le deliver (livraison concurrente) :
    # rien n'est envoyé et le fichier n'est PAS récréé par le chemin de
    # reprise d'un échec de canal.
    _raw_item(str(tmp_path), "cve-gone.json", id="cve-gone")
    items = gate.list_pending(str(tmp_path))
    os.remove(os.path.join(gate.pending_dir(str(tmp_path)), "cve-gone.json"))
    sent = []
    via = gate.deliver(str(tmp_path), items[0],
                       send_fn=lambda t, s: sent.append(1))
    assert via is None and sent == []
    assert not os.path.exists(os.path.join(gate.pending_dir(str(tmp_path)),
                                           "cve-gone.json"))


def test_sla_scan_mixed_items_bad_id_no_crash(tmp_path):
    # Un item à id malformé (critical) à côté d'un item valide : sla_scan
    # livre le valide, ne crashe pas, ne touche pas l'invalid.
    _raw_item(str(tmp_path), "bad.json", id="../evil", critical=True)
    _raw_item(str(tmp_path), "cve-ok.json", id="cve-ok", critical=True)
    sent = []
    out = gate.sla_scan(str(tmp_path), send_fn=lambda t, s: sent.append(1),
                        now=NOW + 60)
    assert out == ["cve-ok"] and len(sent) == 1
    assert os.path.exists(os.path.join(gate.pending_dir(str(tmp_path)),
                                       "bad.json"))


# ------------------------------------- mode data/alerts (D27, 2026-11-20) ----
# Incident : le timer (User=vigicortex, UMask=027) a créé data/alerts à la
# volée en 750 (makedirs sans mode) → le groupe n'écrivait pas → le
# heartbeat agent est bloqué → le repli « LLM indispo → mail classique »
# est permanent. Contrat : ensure_dir crée ET converge en 2770.

def _under_umask_027(fn, *args, **kwargs):
    """Unités hub : UMask=027. On reproduit le contexte de création prod."""
    old = os.umask(0o027)
    try:
        return fn(*args, **kwargs)
    finally:
        os.umask(old)


def test_ensure_dir_creates_nested_under_prod_umask(tmp_path):
    d = str(tmp_path / "data")
    os.makedirs(d)
    _under_umask_027(gate.ensure_dir, os.path.join(d, "alerts", "pending"))
    for sub in ("alerts", "alerts" + os.sep + "pending"):
        assert os.stat(os.path.join(d, sub)).st_mode & 0o7777 == 0o2770


def test_ensure_dir_converges_existing_750(tmp_path):
    # Auto-réparation : un 750 hérité (l'incident) est corrigé au prochain
    # passage, sans re-deploy manuel.
    d = str(tmp_path / "data")
    os.makedirs(os.path.join(d, "alerts"))
    os.chmod(os.path.join(d, "alerts"), 0o750)
    gate.ensure_dir(os.path.join(d, "alerts"))
    assert os.stat(os.path.join(d, "alerts")).st_mode & 0o7777 == 0o2770


def test_heartbeat_fresh_install_under_prod_umask(tmp_path):
    # Régression complète : sur une installation fraîche (UMask 027),
    # touch_heartbeat (via _atomic_write) crée un alerts/ group-writable
    # et le run lit le heartbeat comme frais (agent dispo, pas de repli).
    d = str(tmp_path / "data")
    os.makedirs(d)
    _under_umask_027(gate.touch_heartbeat, d, NOW)
    assert os.stat(os.path.join(d, "alerts")).st_mode & 0o7777 == 0o2770
    assert gate.agent_available(d, NOW) is True
