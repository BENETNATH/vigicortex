"""Tests unitaires de l'analyseur (pure stdlib, pas de réseau)."""
import json
import os
import time

import analyze


def _mkhost(data_dir, host, vuls=None, os_data=None, packages=None, mtimes=None):
    d = os.path.join(data_dir, host)
    os.makedirs(d, exist_ok=True)
    if vuls is not None:
        json.dump(vuls, open(os.path.join(d, "vuls.latest.json"), "w"))
    if os_data is not None:
        json.dump({"os": os_data}, open(os.path.join(d, "os.latest.json"), "w"))
    if packages is not None:
        json.dump(packages, open(os.path.join(d, "packages.latest.json"), "w"))
    if mtimes:
        for name, t in mtimes.items():
            os.utime(os.path.join(d, name), (t, t))
    return d


# ------------------------------------------------------------- versions ----
def test_vercmp_debian_rules():
    assert analyze.vercmp("6.1.190-1", "6.1.176-1") == 1
    assert analyze.vercmp("6.1.176-1", "6.1.190-1") == -1
    assert analyze.vercmp("3.0.22-1~deb12u2", "3.0.17-1~deb12u2") == 1
    assert analyze.vercmp("7.88.1-10+deb12u15", "7.88.1-10+deb12u5") == 1
    assert analyze.vercmp("5.2.37-2+deb12u1", "5.2.37-2+deb12u1") == 0
    # tiré : 10 > 9 (comparaison numérique, pas lexicographique)
    assert analyze.vercmp("1.0-2", "1.0-10") == -1
    # tilde : se trie AVANT la fin de chaîne (réf. dpkg --compare-versions)
    assert analyze.vercmp("1.0~rc1", "1.0") == -1
    assert analyze.vercmp("1.0", "1.0~rc1") == 1
    assert analyze.vercmp("3.0.22-1~deb12u2", "3.0.22-1") == -1
    # époch : 1:2.0 > 2.0
    assert analyze.vercmp("1:2.0-1", "2.0-1") == 1
    assert analyze.vercmp("2.0-1", "1:2.0-1") == -1


# ------------------------------------------------------------- triage -----
def test_classify_kernel_noise():
    # CVE noyau « unfixed » sur le dernier kernel bookworm : jamais corrigé
    # sur cette release — à ne pas compter comme risque actionnable.
    v = {"id": "CVE-2019-12456", "severity": "high", "package": "linux-image-6.1.0-54-amd64",
         "installed": "6.1.190-1", "fixed": None, "fixedState": "unfixed"}
    assert analyze.classify_vuln(v) == "unfixed"
    v["fixedState"] = "ignored: Minor issue, requires invasive changes"
    assert analyze.classify_vuln(v) == "debian-wont-fix"


def test_classify_update_available_vs_fixed():
    base = {"id": "CVE-1", "severity": "high", "package": "openssl",
            "installed": "3.0.13-1~deb12u1", "fixed": None,
            "fixedState": 'upstream fixed version: "3.0.22-1", bookworm version: "3.0.13-1~deb12u1", bookworm-security version: "3.0.22-1~deb12u2"'}
    assert analyze.classify_vuln(base) == "update-available"
    base["installed"] = "3.0.22-1~deb12u2"
    assert analyze.classify_vuln(base) == "fixed"


def test_classify_upstream_only_bookworm():
    # Pattern réel (tracker open, 1198 entrées réelles vérifiées) : fix
    # amont uniquement, « bookworm version » = version présente dans
    # l'archive, pas une version de correction → pas un « fixed »
    # (ex. apparmor CVE-2016-1585, inst 3.0.8-3, archive 3.0.8-3,
    # fix amont 3.0.12-1).
    v = {"id": "CVE-2016-1585", "severity": "high", "package": "apparmor",
         "installed": "3.0.8-3", "fixed": None,
         "fixedState": 'upstream fixed version: "3.0.12-1", bookworm version: "3.0.8-3"'}
    assert analyze.classify_vuln(v) == "unfixable-release"
    # Même verdict si installé < archive : l'upgrade d'archive ne corrige
    # pas la CVE (tracker open sur la release).
    v["installed"] = "3.0.7-1"
    assert analyze.classify_vuln(v) == "unfixable-release"


def test_classify_archive_ahead_of_security():
    # Cas réel containerd CVE-2026-46680 : l'archive (u3) est devant
    # bookworm-security (u2) et le tracker est open — la CVE n'est fixée
    # ni dans l'archive ni en security.
    v = {"id": "CVE-2026-46680", "severity": "high", "package": "containerd",
         "installed": "1.6.20~ds1-1+deb12u3", "fixed": None,
         "fixedState": ('upstream fixed version: "2.1.9+ds1-1", '
                        'bookworm version: "1.6.20~ds1-1+deb12u3", '
                        'bookworm-security version: "1.6.20~ds1-1+deb12u2"')}
    assert analyze.classify_vuln(v) == "unfixable-release"
    # Même verdict quand installé < security : l'upgrade vers u2/u3 ne
    # corrige pas la CVE.
    v["installed"] = "1.6.20~ds1-1+deb12u1"
    assert analyze.classify_vuln(v) == "unfixable-release"


def test_classify_trixie_only():
    # Fix dispo seulement en trixie (pas de version bookworm) → jamais
    # actionnable sur bookworm.
    v = {"id": "CVE-2", "severity": "medium", "package": "curl",
         "installed": "7.88.1-10+deb12u15", "fixed": None,
         "fixedState": 'upstream fixed version: "8.11.1-1"'}
    assert analyze.classify_vuln(v) == "unfixable-release"


def test_classify_lineage_conflict():
    # Faux positif réel : CVEs samba mappées sur le binaire libldb2, fixed
    # = version du SOURCE samba (2:4.17.12+dfsg-0+deb12u4) alors que le
    # binaire installé 2:2.6.2+samba4.17.12+dfsg-0+deb12u4 porte déjà ce fix.
    v = {"id": "CVE-2026-58222", "severity": "high", "package": "libldb2",
         "installed": "2:2.6.2+samba4.17.12+dfsg-0+deb12u4", "fixed": None,
         "fixedState": 'bookworm-security version: "2:4.17.12+dfsg-0+deb12u4"'}
    assert analyze.classify_vuln(v) == "fixed"
    # un fixed différent (pas embarqué) reste bien actionnable
    v["fixedState"] = 'bookworm-security version: "2:4.17.13+dfsg-0+deb12u5"'
    assert analyze.classify_vuln(v) == "update-available"


def test_classify_rpm_style_fixed_field():
    v = {"id": "CVE-3", "severity": "high", "package": "bash",
         "installed": "5.2.15", "fixed": "5.2.37", "fixedState": ""}
    assert analyze.classify_vuln(v) == "update-available"
    v["installed"] = "5.2.37"
    assert analyze.classify_vuln(v) == "fixed"


def test_classify_removed():
    v = {"id": "CVE-4", "package": "x", "installed": "1", "fixed": None,
         "fixedState": "removed"}
    assert analyze.classify_vuln(v) == "package-removed"


def test_cve_section_counts(tmp_path):
    d = _mkhost(str(tmp_path), "h1",
                vuls={"host": "h1", "vulns": [
                    {"id": "A", "severity": "critical", "package": "openssl",
                     "installed": "3.0.17-1~deb12u2", "fixed": None,
                     "fixedState": 'bookworm-security version: "3.0.22-1~deb12u2"'},
                    {"id": "B", "severity": "high", "package": "linux-image-6.1.0-54-amd64",
                     "installed": "6.1.190-1", "fixed": None, "fixedState": "unfixed"},
                    {"id": "C", "severity": "low", "package": "net-tools",
                     "installed": "2.10-0.1+deb12u2", "fixed": None,
                     "fixedState": "ignored: Minor issue"},
                ]},
                os_data={"id": "debian", "version": "12",
                         "kernel": "6.1.0-54-amd64", "arch": "x86_64"})
    sec = analyze.cve_section(d)
    assert sec["status"] == "ok"
    assert sec["total_entries"] == 3
    assert sec["unique_cves"] == 3
    assert sec["packages_touched"] == 3
    assert sec["class_counts"]["update-available"] == 1
    assert sec["class_counts"]["unfixed"] == 1
    assert sec["class_counts"]["debian-wont-fix"] == 1
    assert sec["update_available"]["count"] == 1
    assert sec["update_available"]["top_packages"] == {"openssl": 1}
    assert sec["update_available"]["samples"][0]["id"] == "A"
    assert sec["update_available"]["samples"][0]["fixed"] == "3.0.22-1~deb12u2"
    assert sec["os"]["kernel"] == "6.1.0-54-amd64"


def test_cve_section_no_data(tmp_path):
    d = _mkhost(str(tmp_path), "h1")
    assert analyze.cve_section(d) == {"status": "no-data"}


# ------------------------------------------------------------- freshness ----
def test_freshness_section(tmp_path):
    now = time.time()
    d = _mkhost(str(tmp_path), "h1",
                vuls={"host": "h1", "vulns": []},
                os_data={"id": "debian"},
                packages={"packages": []},
                mtimes={"os.latest.json": now - 2 * 3600,
                        "packages.latest.json": now - 25 * 60})
    f = analyze.freshness_section(d, now)
    assert abs(f["os"]["age_hours"] - 2.0) < 0.1
    assert abs(f["packages"]["age_hours"] - (25 / 60)) < 0.1
    assert f["vulns_scan"]["age_hours"] is not None


def test_freshness_missing_files(tmp_path):
    d = _mkhost(str(tmp_path), "h1")
    f = analyze.freshness_section(d, time.time())
    assert f["os"]["age_hours"] is None


# ----------------------------------------------------------- log signals ---
def _fake_queries(counts, lines=None):
    def qc(selector, window_s):
        return counts.get((selector, window_s), 0)
    def ql(selector, limit=100):
        return (lines or {}).get(selector, [])
    return qc, ql


def test_log_section_verdicts_and_ips():
    failed_sel = '{host="h1", job="loki.source.journal.journal"} |= "Failed password"'
    counts = {(failed_sel, 4 * 3600): 30, (failed_sel, 24 * 3600): 60}
    lines = {failed_sel: [
        'Nov 15 10:00:01 h1 sshd[123]: Failed password for root from 203.0.113.7 port 22 ssh2',
        'Nov 15 10:00:02 h1 sshd[124]: Failed password for invalid user admin from 203.0.113.7 port 22 ssh2',
        'Nov 15 10:00:03 h1 sshd[125]: Failed password for root from 198.51.100.9 port 22 ssh2',
    ]}
    qc, ql = _fake_queries(counts, lines)
    sec = analyze.log_section("h1", qc, ql)
    assert sec["status"] == "ok"
    sig = {s["key"]: s for s in sec["signals"]}
    assert sig["sshd_failed"]["count_24h"] == 60
    assert sig["sshd_failed"]["verdict"] == "alerte"
    assert sig["sshd_failed"]["top_ips"][:2] == ["203.0.113.7", "198.51.100.9"]
    assert sig["enospc"]["count_24h"] == 0
    assert sig["enospc"]["verdict"] == "aucun"


def test_log_section_selector_grammar():
    """Grammaire LogQL : le stream-selector EST dans les accolades, le
    pipeline de filtrage EST dehors.

    Les matchers nus sans accolades (host="h1", job="…") sont rejetés par
    Loki v3.x (parse error → HTTP 400 sur chaque requête → log_section
    dégrade en status=error sur toutes les cibles — incident 2026-11-17).
    Le sélecteur capturé par la qc factice doit donc être de la forme
    {host="h1", <matcher>} |<filtre> — et identique pour qlines.
    """
    qc_sels, ql_sels = [], []
    def qc(selector, window_s):
        qc_sels.append(selector)
        return 5 if len(qc_sels) == 2 else 0  # sshd_failed 24h > 0 → qlines appelé
    def ql(selector, limit=100):
        ql_sels.append(selector)
        return []
    sec = analyze.log_section("h1", qc, ql)
    assert sec["status"] == "ok"
    assert len(qc_sels) == len(analyze.SIGNALS) * 2  # 4h + 24h par signal
    # le 1er signal (sshd_failed) : la forme exacte documentée
    assert qc_sels[0] == '{host="h1", job="loki.source.journal.journal"} |= "Failed password"'
    for sel in qc_sels:
        assert sel.startswith('{host="h1"'), sel
        # le pipeline de filtrage est APRES la clôture des accolades
        assert sel.index("|") > sel.index("}"), sel
    # le même sélecteur est transmis à qlines
    assert ql_sels
    assert ql_sels[0] == qc_sels[1]


def test_app_error_selector_exact_match():
    """MOYEN-11 : le signal app_error utilise LE MATCH EXACT LogQL (`|=`),
    pas le regex (`|~`) : « Traceback (most recent call last) » ne contient
    aucune classe de caractères regex — le `|~` n'apportait que du risque
    (Loki évalue le pattern en regex, coût + sémantique inattendue).
    Le flux n'existe pas de test_analyze_flow.sh CI : c'est le pytest du
    sélecteur généré qui est le garde-fou (le flow hub vérifie l'acceptation
    par le vrai Loki)."""
    qc_sels = []
    def qc(selector, window_s):
        qc_sels.append(selector)
        return 0
    analyze.log_section("h1", qc, lambda sel, limit=100: [])
    app_err = [s for s in qc_sels if 'Traceback' in s]
    assert len(app_err) == 2  # 4h + 24h
    for sel in app_err:
        assert '|= "Traceback (most recent call last)"' in sel, sel
        assert "|~" not in sel, sel
    # la table des signaux elle-même est au match exact
    sig = dict((s[0], s) for s in analyze.SIGNALS)
    assert sig["app_error"][2] == '|= "Traceback (most recent call last)"'


def test_log_section_error_degrades():
    def qc_boom(selector, window_s):
        raise OSError("loki down")
    def ql_boom(selector, limit=100):
        raise OSError("loki down")
    sec = analyze.log_section("h1", qc_boom, ql_boom)
    assert sec["status"] == "error"
    assert sec["signals"] == []


def test_verdict_tiers():
    assert analyze._verdict(0, [(0, "aucun"), (10, "bruit")]) == "aucun"
    assert analyze._verdict(5, [(0, "aucun"), (10, "bruit")]) == "bruit"
    assert analyze._verdict(99, [(0, "aucun"), (10, "bruit")]) == "alerte"


# ------------------------------------------------------------------ diff ---
def _report(hosts):
    return {"hosts": hosts}


def test_diff_and_summary(tmp_path):
    prev = _report({"h1": {"cve": {"update_available": {"samples": [
        {"id": "A"}]}},
        "logs": {"signals": [{"key": "enospc", "verdict": "aucun"}]}}})
    curr = _report({
        "h1": {"cve": {"update_available": {"samples": [
            {"id": "A"}, {"id": "B"}]}},
            "logs": {"signals": [{"key": "enospc", "verdict": "alerte"}]}},
        "h2": {"cve": {"update_available": {"samples": []}},
               "logs": {"signals": []}},
    })
    diff = analyze.diff_reports(prev, curr)
    assert diff["new_hosts"] == ["h2"]
    assert diff["gone_hosts"] == []
    assert ("h1", "B") in diff["new_actionable_cves"]
    assert ("h1", "A") not in diff["new_actionable_cves"]
    assert any(vc["signal"] == "enospc" and vc["to"] == "alerte"
              for vc in diff["verdict_changes"])
    s = analyze.render_summary(curr, diff)
    assert "new host" in s
    assert "new actionable CVE" in s
    assert "enospc" in s


# ------------------------------------------------------------------- hub ----
def _probe_ok(calls=None):
    def probe(key, url):
        if calls is not None:
            calls.append(key)
        return 200, ""
    return probe


def _mk_cve_caches(data_dir, now, st_age_h=None, oval_ages=None):
    """Caches factices hub/data/_cve/ (st.json + oval_<codename>.json),
    mtimes posés — même contrat de fraîcheur que vigicortex-vulns-data-refresh."""
    cve = os.path.join(data_dir, "_cve")
    os.makedirs(cve, exist_ok=True)
    if st_age_h is not None:
        p = os.path.join(cve, "st.json")
        with open(p, "w") as f:
            f.write("{}")
        t = now - st_age_h * 3600
        os.utime(p, (t, t))
    for cn, age_h in (oval_ages or {}).items():
        p = os.path.join(cve, f"oval_{cn}.json")
        with open(p, "w") as f:
            f.write("{}")
        t = now - age_h * 3600
        os.utime(p, (t, t))


def test_hub_section_vulns_data_ok(tmp_path):
    """D25 : plus de sonde Vuls — le verdict vulns_data vient de la fraîcheur
    des caches CVE natifs. Tous présents et frais (≤ max_age) → ok, et la
    sonde HTTP « vuls » n'existe plus (3 sondes seulement)."""
    now = time.time()
    d = str(tmp_path)
    _mk_cve_caches(d, now, st_age_h=1.0,
                   oval_ages={"focal": 2.0, "jammy": 3.0, "noble": 4.0})
    calls = []
    sec = analyze.hub_section(_probe_ok(calls), lambda _t: [], lambda _ds: [], d, now)
    assert sec["services"]["vulns_data"] == "ok"
    assert "vuls" not in sec["services"]
    assert calls == ["loki", "enrollment", "gateway"]
    assert sec["vulns_data_ages"] == {"debian-st": 1.0, "ubuntu-focal": 2.0,
                                      "ubuntu-jammy": 3.0, "ubuntu-noble": 4.0}


def test_hub_section_vulns_data_stale(tmp_path):
    """Au moins un cache présent mais âge > max_age (24 h) → stale ; le
    détail des âges (heures, 1 décimale) reste cohérent."""
    now = time.time()
    d = str(tmp_path)
    _mk_cve_caches(d, now, st_age_h=49.0,
                   oval_ages={"focal": 1.0, "jammy": 1.0, "noble": 1.0})
    sec = analyze.hub_section(_probe_ok(), lambda _t: [], lambda _ds: [], d, now)
    assert sec["services"]["vulns_data"] == "stale"
    assert sec["vulns_data_ages"]["debian-st"] == 49.0
    assert sec["vulns_data_ages"]["ubuntu-focal"] == 1.0


# --- audit lot 2 : dossiers internes du data-dir (HAUT-10) ----------------------
# analysis/ et alerts/ (écrits par le hub dans data/) ne sont pas des cibles :
# un prédicat partagé is_target_dir remplace les filtres ad-hoc dispersés
# (analyze, digest, detect, notify, retention, query) — avant, certains les
# ignoraient, d'autres non (le plus dangereux : la rétention purgeant
# l'historique d'un dossier interne).

def test_is_target_dir():
    assert analyze.is_target_dir("vm-a") is True
    assert analyze.is_target_dir("target-01") is True
    assert analyze.is_target_dir("_cve") is False      # préfixe _ (caches hub)
    assert analyze.is_target_dir("analysis") is False
    assert analyze.is_target_dir("alerts") is False
    assert analyze.IGNORED_DIR_NAMES == ("analysis", "alerts")


def test_build_report_ignores_internal_dirs(tmp_path):
    """build_report n'analyse QUE les cibles : analysis/ et alerts/ (avec
    des vuls.latest.json) n'apparaissent pas comme hosts."""
    d = str(tmp_path)
    for name in ("analysis", "alerts"):
        dd = os.path.join(d, name)
        os.makedirs(dd)
        json.dump({"host": name, "vulns": [{"id": "CVE-X", "severity": "high",
                                            "package": "x", "installed": "1",
                                            "fixed": None, "fixedState": "unfixed"}]},
                  open(os.path.join(dd, "vuls.latest.json"), "w"))
    d_host = os.path.join(d, "vm-a")
    os.makedirs(d_host)
    json.dump({"host": "vm-a", "vulns": []}, open(os.path.join(d_host, "vuls.latest.json"), "w"))
    rep = analyze.build_report(d, 0, time.time(),
                               query_count=lambda s, w: 0,
                               query_lines=lambda s, l=100: [])
    assert set(rep["hosts"]) == {"vm-a"}


def test_hub_section_vulns_data_missing(tmp_path):
    """Au moins un cache absent (âge None) → missing ; None dans le détail,
    sources complètes (debian-st + un par codename)."""
    now = time.time()
    d = str(tmp_path)
    _mk_cve_caches(d, now, st_age_h=1.0,
                   oval_ages={"focal": 1.0, "jammy": 1.0})  # noble absent
    sec = analyze.hub_section(_probe_ok(), lambda _t: [], lambda _ds: [], d, now)
    assert sec["services"]["vulns_data"] == "missing"
    ages = sec["vulns_data_ages"]
    assert ages["debian-st"] == 1.0
    assert ages["ubuntu-noble"] is None
    assert set(ages) == {"debian-st", "ubuntu-focal", "ubuntu-jammy", "ubuntu-noble"}


# ------------------------------------------------------------ client sync ----
def test_client_sync_section(tmp_path):
    """Le rev poussé par la cible (client.latest.json) vs le rev de l'arbre
    servie : ok / drift / absent / unknown."""
    host = tmp_path / "serv-test"
    host.mkdir()

    def push(rev):
        (host / "client.latest.json").write_text(
            json.dumps({"host": "serv-test", "client_rev": rev}))

    push("abc")
    assert analyze.client_sync_section(str(host), "abc")["status"] == "ok"
    s = analyze.client_sync_section(str(host), "def")
    assert s["status"] == "drift" and s["rev"] == "abc" and s["current"] == "def"
    (host / "client.latest.json").unlink()
    s = analyze.client_sync_section(str(host), "abc")
    assert s["status"] == "absent" and s["rev"] is None
    assert analyze.client_sync_section(str(host), None)["status"] == "unknown"


def test_render_summary_client_drift(tmp_path):
    def _rep(cs):
        return {
            "hosts": {"serv-x": {
                "cve": {"status": "ok", "unique_cves": 0, "severity_counts": {},
                        "class_counts": {},
                        "update_available": {"count": 0, "top_packages": {}}},
                "freshness": {},
                "logs": {"status": "ok", "signals": []},
                "client_sync": cs,
            }},
        }
    s = analyze.render_summary(
        _rep({"rev": "aa", "current": "bb", "status": "drift"}), None)
    assert "tree client: drift" in s and "cible=aa" in s and "hub=bb" in s
    # silence quand c'est sain
    assert "tree client" not in analyze.render_summary(
        _rep({"rev": "bb", "current": "bb", "status": "ok"}), None)


def test_current_client_rev(tmp_path, monkeypatch):
    """Le rev calculé par l'analyzeur == celui des fonctions pures de
    l'arbre (aucun écart possible entre le manifeste servi et la
    comparaison du rapport)."""
    tree = tmp_path / "client"
    tree.mkdir()
    (tree / "script.sh").write_text("#!/bin/sh\ntrue\n")
    (tree / "test_x.py").write_text("x = 1\n")  # exclu du manifeste
    monkeypatch.setenv("VIGICORTEX_CLIENT_DIR", str(tree))
    import sys as _sys
    _sys.path.insert(0, os.path.join(os.path.dirname(analyze.__file__),
                                     "..", "enrollment"))
    import client_tree
    want = client_tree._client_rev(client_tree._client_tree(str(tree)))
    assert analyze._current_client_rev() == want
    assert want is not None and "test_x.py" not in client_tree._client_tree(str(tree))


def test_client_tree_import_no_side_effects(tmp_path):
    """L'import du module pures (le chemin que prend l'unité analyze,
    sandbox en lecture seule) ne crée AUCUN fichier dans le CWD — c'est
    l'effet de bord de l'import d'enroll (base SQLite) qui justifiait
    l'extraction."""
    import sys as _sys
    _sys.path.insert(0, os.path.join(os.path.dirname(analyze.__file__),
                                     "..", "enrollment"))
    old_cwd = os.getcwd()
    os.chdir(tmp_path)
    try:
        import importlib
        import client_tree
        importlib.reload(client_tree)
        assert list(tmp_path.iterdir()) == []
    finally:
        os.chdir(old_cwd)
