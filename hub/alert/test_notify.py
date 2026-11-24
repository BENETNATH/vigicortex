"""Unit tests du notifieur CVE (hub/alert/notify.py) — livraison gated.

Couvre : classification (via le vrai analyze.classify_vuln), le message
CONSOLIDÉ (top 10 + compteurs par paquet, PAS la liste exhaustive — assert
sur un corpus de 15 CVE), le run en mode stage (aucun appel SMTP/Matrix
injecté), le dedup par host|CVE qui empêche le re-stage, le filet de sécurité
(sla_scan appelé par run : item > SLA livré avec la mention), les
sous-commands agent pending/deliver/dismiss, la migration de l'ancien
state.json (section pending par-CVE ignorée), la rétention, le dry-run.
Canaux TOUJOURS injectés/stubbés — jamais de vrai SMTP.
"""
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import gate    # noqa: E402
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
    # LLM dispo par défaut : le run stague (tests du passage agent). Les tests
    # du repli « LLM indispo → mail classique » suppriment ce heartbeat.
    gate.touch_heartbeat(dd)
    return dd


def _big_corpus(n_kernel=12, kernel_pkg="linux-image-6.1.0"):
    """Corpus > 10 CVE « update-available » : 12 kernel (2 critical,
    10 medium) + 3 bash (high) — pour tester le top 10 et les compteurs."""
    vulns = []
    for i in range(n_kernel):
        sev = "critical" if i < 2 else "medium"
        vulns.append({"id": f"CVE-2026-9{i:03d}", "severity": sev,
                      "package": kernel_pkg, "installed": "6.1.190-1",
                      "fixed": "6.1.192-1",
                      "fixedState": 'bookworm-security version: "6.1.192-1"'})
    for i in range(3):
        vulns.append({"id": f"CVE-2026-8{i:03d}", "severity": "high",
                      "package": "bash", "installed": "5.2-2", "fixed": "5.2-5",
                      "fixedState": 'bookworm-security version: "5.2-5"'})
    return vulns


def _kernel_heavy(n_kernel=12, kernel_pkg="linux-image-6.1.0", bash_sev="low"):
    """Cas « une seule mise à jour » : le top 10 (tronqué) provient
    UNIQUEMENT du paquet kernel — les autres paquets sont classés plus
    bas (bash en low, après les medium kernel)."""
    vulns = []
    for i in range(n_kernel):
        sev = "critical" if i < 2 else "medium"
        vulns.append({"id": f"CVE-2026-9{i:03d}", "severity": sev,
                      "package": kernel_pkg, "installed": "6.1.190-1",
                      "fixed": "6.1.192-1",
                      "fixedState": 'bookworm-security version: "6.1.192-1"'})
    for i in range(3):
        vulns.append({"id": f"CVE-2026-8{i:03d}", "severity": bash_sev,
                      "package": "bash", "installed": "5.2-2", "fixed": "5.2-5",
                      "fixedState": 'bookworm-security version: "5.2-5"'})
    return vulns


class _Matrix:
    def __init__(self, fail=False):
        self.fail = fail
        self.calls = []

    def __call__(self, text, subject):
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


class _NoSend:
    """Canal injecté qui fait échouer le test s'il est appelé : le run ne
    doit JAMAIS envoyer — il stague (la livraison passe par l'agent/SLA)."""

    def __call__(self, *args, **kwargs):
        raise AssertionError("canal appelé : le run ne doit que stager")


# ------------------------------------------------------------- classifier ----
def test_new_actionable_uses_classifier(tmp_path):
    dd = _data_dir(tmp_path)
    res = notify.new_actionable(dd)
    assert set(res) == {"vm-a"}
    assert [c["id"] for c in res["vm-a"]] == ["CVE-2026-1001"]
    c = res["vm-a"][0]
    assert c["package"] == "bash" and c["installed"] == "5.2-2" and c["fixed"] == "5.2-5"
    assert c["severity"] == "high"


def test_analysis_dir_not_treated_as_host(tmp_path):
    """Le sous-répertoire analysis/ (latest.json, pas de vuls.latest.json)
    ne doit pas passer pour une cible."""
    dd = _data_dir(tmp_path)
    os.makedirs(os.path.join(dd, "analysis"))
    with open(os.path.join(dd, "analysis", "latest.json"), "w") as f:
        json.dump({"hosts": {}}, f)
    assert notify.host_dirs(dd) == ["vm-a"]


def test_internal_dirs_never_hosts_even_with_scan(tmp_path):
    """HAUT-10 : analysis/ et alerts/ ne sont JAMAIS des cibles — même s'ils
    portent un vuls.latest.json (le garde n'est pas « il y a un scan ? » mais
    « c'est un dossier cible ? »)."""
    dd = _data_dir(tmp_path)
    for name in ("alerts", "analysis"):
        d = os.path.join(dd, name)
        # alerts/ existe déjà (touch_heartbeat du _data_dir) — exist_ok
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "vuls.latest.json"), "w") as f:
            json.dump({"host": name, "vulns": []}, f)
    assert notify.host_dirs(dd) == ["vm-a"]


# ------------------------------------------------------------ message ----
def test_build_message_consolidated_top10(tmp_path):
    """Corpus de 15 CVE : total + top 10 (triés par sévérité) + paquets avec
    compteurs et versions — PAS la liste exhaustive."""
    dd = str(tmp_path)
    _host(dd, "vm-a", _big_corpus())
    msg = notify.build_message(notify.new_actionable(dd))
    # total par cible + commande de correction
    assert "vm-a : 15 CVE" in msg
    assert "apt update && apt upgrade" in msg
    # top 10 par sévérité : 2 critical + 3 high + 5 medium (premiers par id)
    for i in range(2):
        assert f"CVE-2026-9{i:03d}" in msg      # critical
    for i in range(3):
        assert f"CVE-2026-8{i:03d}" in msg      # high
    for i in range(2, 7):
        assert f"CVE-2026-9{i:03d}" in msg      # medium 9002..9006
    # au-delà du top 10 : absent (pas de liste exhaustive)
    assert "CVE-2026-9007" not in msg
    assert "CVE-2026-9011" not in msg
    # paquets concernés avec compteurs + versions installées/fix
    assert "linux-image-6.1.0 : 12 CVE — 6.1.190-1 -> 6.1.192-1" in msg
    assert "bash : 3 CVE — 5.2-2 -> 5.2-5" in msg


# ------------------------------------------------- compression D28 ----
def test_build_message_kernel_case_compressed(tmp_path):
    """D28 : top TRONQUÉ 100 % un seul paquet (cas kernel) → pas de lignes
    par-CVE ; la ligne paquet (compteur + versions) porte l'info."""
    dd = str(tmp_path)
    _host(dd, "vm-a", _kernel_heavy())
    msg = notify.build_message(notify.new_actionable(dd))
    assert "vm-a : 15 CVE" in msg
    assert "par sévérité" not in msg          # bloc top supprimé
    assert "CVE-2026-9000" not in msg         # aucune ligne par-CVE
    assert "linux-image-6.1.0 : 12 CVE — 6.1.190-1 -> 6.1.192-1" in msg
    assert "bash : 3 CVE — 5.2-2 -> 5.2-5" in msg  # 2e paquet toujours visible
    assert "apt update && apt upgrade" in msg


def test_build_message_single_package_truncated_compressed(tmp_path):
    """D28 : un seul paquet, top tronqué → compression (cas pur kernel
    21000+ CVE, l'alerte du 20/11)."""
    dd = str(tmp_path)
    _host(dd, "vm-a", [v for v in _kernel_heavy() if v["package"] != "bash"])
    msg = notify.build_message(notify.new_actionable(dd))
    assert "vm-a : 12 CVE" in msg
    assert "par sévérité" not in msg
    assert "CVE-2026" not in msg
    assert "linux-image-6.1.0 : 12 CVE — 6.1.190-1 -> 6.1.192-1" in msg


def test_build_message_few_same_package_not_compressed(tmp_path):
    """D28 : ≤ _TOP_N CVE (top NON tronqué) → les lignes par-CVE restent
    (peu de lignes, et on voit lesquelles)."""
    dd = str(tmp_path)
    _host(dd, "vm-a", _kernel_heavy(n_kernel=5))
    msg = notify.build_message(notify.new_actionable(dd))
    assert "top 8 par sévérité" in msg        # 5 kernel + 3 bash, non tronqué
    assert "CVE-2026-9000" in msg


def test_build_message_mixed_top_not_compressed(tmp_path):
    """D28 : top tronqué mais MULTI-paquets → le bloc top est conservé
    (la compression doit masquer le bruit single-update, pas le triage)."""
    dd = str(tmp_path)
    _host(dd, "vm-a", _big_corpus())          # top 10 = kernel + bash
    msg = notify.build_message(notify.new_actionable(dd))
    assert "top 10 par sévérité" in msg
    assert "CVE-2026-9000" in msg


def test_message_format_single(tmp_path):
    dd = _data_dir(tmp_path)
    msg = notify.build_message(notify.new_actionable(dd))
    assert "vm-a : 1 CVE" in msg
    assert "CVE-2026-1001 [high] bash 5.2-2 -> 5.2-5" in msg
    assert "bash : 1 CVE — 5.2-2 -> 5.2-5" in msg
    assert "apt update && apt upgrade" in msg


# ----------------------------------------------------------------- run ----
def test_no_actionable_no_stage_no_send(tmp_path):
    dd = str(tmp_path)
    _host(dd, "vm-a", VULNS[1:])  # plus de CVE update-available
    code = notify.run(dd, fallback_post_fn=_NoSend(), smtp_send_fn=_NoSend())
    assert code == 0
    assert gate.list_pending(dd) == []
    assert not os.path.exists(notify.state_path(dd))


def test_run_stages_not_sends(tmp_path):
    """Le run stague l'item consolidé : aucun appel SMTP, aucun appel Matrix,
    dedup host|CVE marqué pour ne pas re-stager."""
    dd = _data_dir(tmp_path)
    code = notify.run(dd, fallback_post_fn=_NoSend(), smtp_send_fn=_NoSend())
    assert code == 0
    items = gate.list_pending(dd)
    assert len(items) == 1
    it = items[0]
    assert it["kind"] == "cve" and it["hosts"] == ["vm-a"] and it["critical"] is False
    assert "CVE-2026-1001" in it["message"]
    assert "vm-a" in it["subject"]
    st = notify.load_state(dd)
    assert "vm-a|CVE-2026-1001" in st["delivered"]


def test_run_dedup_no_restage(tmp_path):
    """Un item stage marque ses CVE delivered : le run suivant ne re-stage
    pas (dedup host|CVE, rétention 7 j dans state.json)."""
    dd = _data_dir(tmp_path)
    notify.run(dd, fallback_post_fn=_NoSend(), smtp_send_fn=_NoSend())
    n = len(gate.list_pending(dd))
    assert n == 1
    notify.run(dd, fallback_post_fn=_NoSend(), smtp_send_fn=_NoSend())
    assert len(gate.list_pending(dd)) == n


def test_run_channels_down_still_stages(tmp_path):
    """L'échec de canal ne bloque pas le stage (la livraison est découplée :
    c'est le rôle de l'agent/du SLA, le gate gère les retry)."""
    dd = _data_dir(tmp_path)
    code = notify.run(dd, fallback_post_fn=_Matrix(fail=True), smtp_send_fn=_SMTP(fail=True))
    assert code == 0
    assert len(gate.list_pending(dd)) == 1


def test_new_cve_after_upgrade_stages_only_the_new(tmp_path):
    dd = _data_dir(tmp_path)
    notify.run(dd, fallback_post_fn=_NoSend(), smtp_send_fn=_NoSend())
    # une 2ᵉ CVE devient actionnable
    vulns = VULNS + [
        {"id": "CVE-2026-2001", "severity": "critical", "package": "sudo",
         "installed": "1.9-3", "fixed": "1.9-6",
         "fixedState": 'bookworm-security version: "1.9-6"'},
    ]
    _host(dd, "vm-a", vulns)
    notify.run(dd, fallback_post_fn=_NoSend(), smtp_send_fn=_NoSend())
    items = gate.list_pending(dd)
    assert len(items) == 2
    assert "CVE-2026-2001" in items[1]["message"]
    assert "CVE-2026-1001" not in items[1]["message"]  # déjà stagié au run 1


def test_multi_hosts_single_consolidated_item(tmp_path):
    dd = str(tmp_path)
    _host(dd, "vm-a", VULNS)
    _host(dd, "vm-b", VULNS)
    gate.touch_heartbeat(dd)  # LLM dispo → staging (pas envoi direct)
    code = notify.run(dd, fallback_post_fn=_NoSend(), smtp_send_fn=_NoSend())
    assert code == 0
    items = gate.list_pending(dd)
    assert len(items) == 1
    assert "vm-a" in items[0]["message"] and "vm-b" in items[0]["message"]
    st = notify.load_state(dd)
    assert len(st["delivered"]) == 2


# ------------------------------------------------- repli LLM indispo ----
def _clear_heartbeat(dd):
    """Supprime le heartbeat : le LLM est considéré indisponible."""
    p = gate.heartbeat_path(dd)
    if os.path.exists(p):
        os.remove(p)


def test_run_llm_unavailable_sends_direct(tmp_path):
    """LLM indispo (pas de heartbeat) → l'alerte part en email direct
    (mail classique, mention repli) au lieu d'être stagiée. Aucun pending."""
    dd = _data_dir(tmp_path)
    _clear_heartbeat(dd)
    smtp, rc = _SMTP(), _Matrix()
    code = notify.run(dd, fallback_post_fn=rc, smtp_send_fn=smtp)
    assert code == 0
    assert gate.list_pending(dd) == []            # pas stagié
    assert len(smtp.sent) == 1                    # envoyé direct
    assert gate._FALLBACK_TAG in smtp.sent[0][1]  # mention repli
    assert rc.calls == []                         # pas de repli Matrix


def test_run_llm_unavailable_still_runs_sla_scan(tmp_path, monkeypatch):
    """S2 (audit) : le repli sans agent (envoi direct des nouvelles CVE)
    ne doit pas SAUTER le filet — sla_scan traite quand même les items
    déjà stagiés (disque, rapport, CVE du run précédent)."""
    dd = _data_dir(tmp_path)
    _clear_heartbeat(dd)
    seen = {}

    def fake_sla_scan(data_dir, send_fn=None, fallback_post_fn=None,
                      now=None):
        seen["called"] = True

    monkeypatch.setattr(notify.gate, "sla_scan", fake_sla_scan)
    code = notify.run(dd, fallback_post_fn=_Matrix(), smtp_send_fn=_SMTP())
    assert code == 0
    assert seen.get("called"), "sla_scan n'a pas été appelé dans le repli"


def test_run_llm_unavailable_no_resend(tmp_path):
    """LLM indispo : l'envoi direct réussit → dedup posé → pas de re-envoi
    au run suivant (même sans heartbeat)."""
    dd = _data_dir(tmp_path)
    _clear_heartbeat(dd)
    smtp = _SMTP()
    notify.run(dd, fallback_post_fn=_Matrix(), smtp_send_fn=smtp)
    assert len(smtp.sent) == 1
    notify.run(dd, fallback_post_fn=_Matrix(), smtp_send_fn=smtp)
    assert len(smtp.sent) == 1  # pas de re-envoi


def test_run_llm_unavailable_matrix_fallback(tmp_path):
    """LLM indispo + SMTP down → repli Matrix (le mail classique part quand
    même par le canal de repli)."""
    dd = _data_dir(tmp_path)
    _clear_heartbeat(dd)
    rc = _Matrix()
    code = notify.run(dd, fallback_post_fn=rc, smtp_send_fn=_SMTP(fail=True))
    assert code == 0
    assert len(rc.calls) == 1
    assert gate.list_pending(dd) == []


def test_run_llm_unavailable_both_down_no_loss(tmp_path):
    """LLM indispo + SMTP + Matrix down → rien n'est envoyé, mais le dedup
    n'est PAS posé : au run suivant (canal revenu) l'alerte part — jamais
    de perte silencieuse."""
    dd = _data_dir(tmp_path)
    _clear_heartbeat(dd)
    code = notify.run(dd, fallback_post_fn=_Matrix(fail=True),
                      smtp_send_fn=_SMTP(fail=True))
    assert code == 0
    assert gate.list_pending(dd) == []
    # run suivant : le canal est revenu → l'alerte part
    smtp = _SMTP()
    notify.run(dd, fallback_post_fn=_Matrix(fail=True), smtp_send_fn=smtp)
    assert len(smtp.sent) == 1


def test_heartbeat_subcommand_touches(tmp_path):
    """La sub-command heartbeat touche le heartbeat → le run suivant
    considère le LLM dispo (staging au lieu d'envoi direct)."""
    dd = _data_dir(tmp_path)
    _clear_heartbeat(dd)
    rc = notify.main(["heartbeat", "--data-dir", dd])
    assert rc == 0
    assert os.path.isfile(gate.heartbeat_path(dd))
    # et le run suivant stague (pas envoi direct)
    notify.run(dd, fallback_post_fn=_NoSend(), smtp_send_fn=_NoSend())
    assert len(gate.list_pending(dd)) == 1


def test_run_sla_scan_delivers_overdue_item(tmp_path, monkeypatch):
    """Filet de sécurité : run appelle sla_scan (même timer 15 min) — un item
    non révisé depuis > SLA est livré avec la mention, audit reviewed_by sla."""
    monkeypatch.delenv("VIGICORTEX_ALERT_SLA_S", raising=False)
    dd = _data_dir(tmp_path)
    now = 1_794_800_000.0
    notify.run(dd, fallback_post_fn=_NoSend(), smtp_send_fn=_NoSend(), now=now)
    assert len(gate.list_pending(dd)) == 1
    # 2 h 01 plus tard : le run livre l'item en attente via le canal.
    smtp = _SMTP()
    code = notify.run(dd, fallback_post_fn=_Matrix(fail=True), smtp_send_fn=smtp,
                      now=now + 2 * 3600 + 60)
    assert code == 0
    assert len(smtp.sent) == 1
    assert "non révisé par l'agent (SLA)" in smtp.sent[0][1]
    assert gate.list_pending(dd) == []
    audit = gate.load_audit(dd)
    assert list(audit["delivered"].values())[0]["reviewed_by"] == "sla"


# ------------------------------------------------------- sous-commands ----
def test_pending_subcommand_lists_items_and_body(tmp_path, capsys):
    dd = _data_dir(tmp_path)
    notify.run(dd, fallback_post_fn=_NoSend(), smtp_send_fn=_NoSend())
    it = gate.list_pending(dd)[0]
    rc = notify.main(["pending", "--data-dir", dd])
    assert rc == 0
    out = capsys.readouterr().out
    assert it["id"] in out
    assert it["subject"] in out
    assert "CVE-2026-1001" in out  # le corps est affiché


def test_deliver_subcommand_sends_and_audits(tmp_path, monkeypatch):
    dd = _data_dir(tmp_path)
    notify.run(dd, fallback_post_fn=_NoSend(), smtp_send_fn=_NoSend())
    iid = gate.list_pending(dd)[0]["id"]
    sent = []
    def fake_send(subject, text, level="warn", to=None):
        sent.append((subject, text))
        return ["x@y"]
    monkeypatch.setattr(gate.mail, "send", fake_send)
    rc = notify.main(["deliver", "--data-dir", dd, "--id", iid])
    assert rc == 0
    assert len(sent) == 1
    assert gate.list_pending(dd) == []
    audit = gate.load_audit(dd)
    assert audit["delivered"][iid]["reviewed_by"] == "agent"


def test_deliver_subcommand_unknown_id(tmp_path):
    dd = str(tmp_path)
    os.makedirs(dd, exist_ok=True)
    assert notify.main(["deliver", "--data-dir", dd, "--id", "cve-x"]) == 1


def test_dismiss_subcommand_records_reason(tmp_path):
    dd = _data_dir(tmp_path)
    notify.run(dd, fallback_post_fn=_NoSend(), smtp_send_fn=_NoSend())
    iid = gate.list_pending(dd)[0]["id"]
    rc = notify.main(["dismiss", "--data-dir", dd, "--id", iid,
                      "--reason", "bruit d'initiation"])
    assert rc == 0
    assert gate.list_pending(dd) == []
    audit = gate.load_audit(dd)
    assert audit["dismissed"][iid]["reason"] == "bruit d'initiation"


# ----------------------------------------------------------------- état ----
def test_load_state_ignores_legacy_pending(tmp_path):
    """Migration : la section pending par-CVE (retry canal, ancien design)
    est ignorée — remplacée par le pending par item (gate.py)."""
    dd = str(tmp_path)
    os.makedirs(os.path.join(dd, "alerts"), exist_ok=True)
    now = 1_794_800_000.0
    with open(notify.state_path(dd), "w") as f:
        json.dump({"delivered": {"vm-a|CVE-1": {"ts": now, "via": "smtp"}},
                   "pending": {"vm-a|CVE-1": {"first": now, "attempts": 3}}}, f)
    st = notify.load_state(dd)
    assert st["delivered"]["vm-a|CVE-1"]["via"] == "smtp"
    assert "pending" not in st


def test_retention_purge_delivered(tmp_path):
    now = 1_794_800_000.0
    state = {"delivered": {"vm-a|CVE-old": {"ts": now - 8 * 24 * 3600, "via": "staged"}},
             "pending": {"vm-a|CVE-stuck": {"first": now - 25 * 3600, "attempts": 9}}}
    saved = notify.purge_state(state, now=now)
    assert "vm-a|CVE-old" not in saved["delivered"]        # > 7 j
    assert "pending" not in saved  # purgée (section remplacée par gate.py)


def test_retention_keeps_recent(tmp_path):
    now = 1_794_800_000.0
    state = {"delivered": {"vm-a|CVE-recent": {"ts": now - 3600, "via": "staged"}},
             "pending": {}}
    saved = notify.purge_state(state, now=now)
    assert "vm-a|CVE-recent" in saved["delivered"]


# --------------------------------------------------------------- dry-run ----
def test_dry_run_stages_nothing(tmp_path, capsys):
    dd = _data_dir(tmp_path)
    code = notify.run(dd, dry_run=True, fallback_post_fn=_NoSend(), smtp_send_fn=_NoSend())
    assert code == 0
    out = capsys.readouterr().out
    assert "CVE-2026-1001" in out
    assert gate.list_pending(dd) == []
    assert not os.path.exists(notify.state_path(dd))


def test_dry_run_does_not_touch_existing_state(tmp_path):
    """Dry-run = ne touche PAS à l'état (ni stage, ni purges appliquées)."""
    dd = _data_dir(tmp_path)
    now = 1_794_800_000.0
    notify.run(dd, fallback_post_fn=_NoSend(), smtp_send_fn=_NoSend(), now=now)
    # une entrée ancienne qu'une purge appliquerait (> 7 j)
    state = notify.load_state(dd)
    state["delivered"]["vm-a|CVE-old"] = {"ts": now - 8 * 24 * 3600, "via": "staged"}
    notify.save_state(dd, state)
    code = notify.run(dd, dry_run=True, fallback_post_fn=_NoSend(),
                      smtp_send_fn=_NoSend(), now=now + 10)
    assert code == 0
    st = notify.load_state(dd)
    assert "vm-a|CVE-old" in st["delivered"]  # purge NON appliquée (dry-run)
    assert len(gate.list_pending(dd)) == 1


# ---------------- created_ts corrompu / état tamponné corrompu (la CLI agent
# doit survivre aux mêmes items que le gate — correctif du correctif) ----------------
def _raw_item2(dd, filename, **fields):
    base = {"id": "cve-a", "kind": "cve", "hosts": ["vm-a"],
            "subject": "s", "message": "m", "critical": False,
            "created_ts": 1_794_800_000.0, "attempts": 0}
    base.update(fields)
    d = gate.pending_dir(dd)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, filename), "w") as f:
        json.dump(base, f)


def test_cmd_pending_created_ts_corrupt_no_crash(tmp_path, capsys):
    # created_ts de mauvais type (chaîne), NaN, et valeur hors bornes
    # (1e300 → OverflowError de fromtimestamp) : la CLI agent ne lève plus
    # d'exception ; l'item reste visible (affiché) et intact sur disque.
    _raw_item2(str(tmp_path), "cve-a.json", id="cve-a", created_ts="zzz")
    _raw_item2(str(tmp_path), "cve-nan.json", id="cve-nan",
               created_ts=float("nan"))
    _raw_item2(str(tmp_path), "cve-big.json", id="cve-big", created_ts=1e300)
    rc = notify.cmd_pending(str(tmp_path))
    out = capsys.readouterr().out
    assert rc == 0
    assert "cve-a" in out and "cve-nan" in out and "cve-big" in out
    for n in ("cve-a.json", "cve-nan.json", "cve-big.json"):
        assert os.path.exists(os.path.join(gate.pending_dir(str(tmp_path)), n))


def test_purge_state_corrupt_ts_no_crash(tmp_path):
    # ts de mauvais type dans la section delivered de state.json : la purge
    # ne crashe plus (un état tamponné corrompu ne doit pas bloquer le
    # timer) ; l'entrée est conservée (âge calculé 0 par défaut).
    p = os.path.join(str(tmp_path), "alerts", "state.json")
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        json.dump({"delivered": {"k1": {"ts": "zzz"},
                                 "k2": {"ts": time.time() - 10}}}, f)
    s = notify.purge_state(notify.load_state(str(tmp_path)))
    assert "k1" in s["delivered"] and "k2" in s["delivered"]


def test_save_state_creates_alerts_dir_2770(tmp_path):
    # D27 : save_state (timer, UMask 027) crée data/alerts group-writable —
    # l'agent (groupe vigicortex) doit pouvoir écrire heartbeat/pending.
    d = str(tmp_path)
    old = os.umask(0o027)
    try:
        notify.save_state(d, {"delivered": {}})
    finally:
        os.umask(old)
    assert os.stat(os.path.join(d, "alerts")).st_mode & 0o7777 == 0o2770
    assert notify.load_state(d) == {"delivered": {}}
