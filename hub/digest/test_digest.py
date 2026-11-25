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
    _mkhost(dd, "target-01",
            os_data={"os": {"name": "Debian 12", "kernel": "6.1"}, "services": ["nginx", "docker"],
                     "containers": ["nextcloud"], "logs": ["journal"]},
            vuls={"host": "target-01", "vulns": [
                # audit D25 (24/11) : fixedState « unfixed » (correctif non
                # appliqué) — les entrées « fixed » ne sont plus des risques
                {"id": "CVE-2026-119618", "cvss": 9.8, "package": "apache2",
                 "installed": "2.4.69", "fixed": "2.4.71", "fixedState": "unfixed"},
                {"id": "CVE-2026-73857", "package": "libxml2"}]},
            state={"host": "target-01", "services": [
                {"name": "nginx", "status": "up", "latency_ms": 12},
                {"name": "docker", "status": "down"}]})
    rep = digest.build_report(dd)
    h = rep["hosts"]["target-01"]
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


def test_build_report_excludes_fixed_cves(tmp_path):
    """Audit D25 (24/11) : les CVE « fixed » ne comptent plus comme risques.

    vuls.latest.json porte TOUS les CVE du tracker (matcheur natif) ; le
    digest ne doit en compter que les non corrigées, sinon une machine à
    jour affichait des milliers de CVE déjà patchées.
    """
    dd = _tmpdir(tmp_path)
    _mkhost(dd, "up-to-date", vuls={"vulns": [
        # native : corrigée → exclue (le champ de vérité est classification)
        {"id": "CVE-FIXED-N", "severity": "high", "package": "a",
         "classification": "fixed", "fixedState": "fixed"},
        # native : correctif dispo → conservée
        {"id": "CVE-UA-N", "severity": "high", "package": "b",
         "classification": "update-available", "fixedState": "unfixed"},
        # native : non fixable sur la release → conservée (c'est un état,
        # pas « corrigé »)
        {"id": "CVE-UF-N", "severity": "low", "package": "c",
         "classification": "unfixable-release", "fixedState": "unfixed"},
        # legacy Vuls sans classification : TOUTES conservées (le flux Vuls
        # n'écrivait que des CVE non fixées ; son fixedState « fixed »
        # signifiait « fix disponible », pas « corrigé »)
        {"id": "CVE-L-1", "severity": "medium", "package": "d",
         "fixedState": "fixed"},
        {"id": "CVE-L-2", "severity": "medium", "package": "e",
         "fixedState": "unfixed"},
    ]})
    rep = digest.build_report(dd)
    ids = {v["id"] for v in rep["hosts"]["up-to-date"]["vulns"]}
    assert ids == {"CVE-UA-N", "CVE-UF-N", "CVE-L-1", "CVE-L-2"}
    rc = rep["hosts"]["up-to-date"]["risk_counts"]
    assert rc["high"] == 1 and rc["low"] == 1 and rc["medium"] == 2


def test_diff_fixed_cve_is_not_a_new_risk(tmp_path):
    """Audit D25 (24/11) : une CVE qui RESSTE « fixed » (ou le devient)
    n'est pas un « nouveau risque » — c'est ce qui déclenchait le
    rapport quotidien « Nouveaux risques » à chaque mise à jour du tracker.
    """
    dd = _tmpdir(tmp_path)
    _mkhost(dd, "h", vuls={"vulns": [
        {"id": "CVE-OLD", "severity": "high", "classification": "update-available"},
        {"id": "CVE-NEWFIXED", "severity": "critical", "classification": "fixed"},
    ]})
    rep = digest.build_report(dd)
    diff = digest.diff_reports(None, rep)
    new_ids = {r["id"] for r in diff["new_risks"]}
    assert "CVE-OLD" in new_ids
    assert "CVE-NEWFIXED" not in new_ids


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


# ------------------------------ disque ----------------------------------------
_DF_SAMPLE = """Filesystem     1024-blocks      Used Available Capacity Mounted on
/dev/sda1       500000000  250000000  250000000      50% /
tmpfs             3890000         0   3890000       0% /dev/shm
/dev/sdb1       100000000   97000000    3000000      97% /data
overlay        500000000  250000000  250000000      50% /var/lib/docker/overlay2/x/merged
/dev/loop4       8192000   8190000     12000     100% /snap/core20/1405
server:/export  200000000  100000000  100000000      50% /mnt/nfs with space
"""


def test_parse_df_filters_pseudo_fs():
    disks = digest.parse_df(_DF_SAMPLE)
    mounts = {d["mount"]: d for d in disks}
    assert set(mounts) == {"/", "/data", "/mnt/nfs with space"}
    assert mounts["/data"]["use_pct"] == 97
    assert mounts["/data"]["fs"] == "/dev/sdb1"
    assert mounts["/"]["size_kb"] == 500000000
    # NFS conservé (montage réel surveillable), mount avec espace intact
    assert mounts["/mnt/nfs with space"]["fs"] == "server:/export"


def test_disk_level_thresholds():
    assert digest.disk_level(42) is None
    assert digest.disk_level(85) == "warn"
    assert digest.disk_level(94) == "warn"
    assert digest.disk_level(95) == "critical"
    assert digest.disk_level(100) == "critical"
    assert digest.disk_level(None) is None
    assert digest.disk_level("87") == "warn"


def _disk_host(dd, host, pct, mount="/data"):
    import json as _json
    d = os.path.join(dd, host)
    os.makedirs(d, exist_ok=True)
    _json.dump({"host": host, "disks": [
        {"fs": "/dev/sda1", "mount": "/", "size_kb": 1000, "used_kb": 100, "avail_kb": 900, "use_pct": 10},
        {"fs": "/dev/sdb1", "mount": mount, "size_kb": 100000, "used_kb": int(pct) * 1000,
         "avail_kb": (100 - int(pct)) * 1000, "use_pct": pct},
    ]}, open(os.path.join(d, "disk.latest.json"), "w"))


def test_build_report_disk_alerts(tmp_path):
    dd = _tmpdir(tmp_path)
    _disk_host(dd, "h", 88)
    rep = digest.build_report(dd)
    h = rep["hosts"]["h"]
    assert len(h["disks"]) == 2
    assert h["disk_alerts"] == [{"fs": "/dev/sdb1", "mount": "/data", "use_pct": 88,
                                 "avail_kb": 12000, "level": "warn"}]
    # host DISQUE SEUL compte comme host monitoré
    dd2 = os.path.join(tmp_path, "data2")
    os.makedirs(dd2, exist_ok=True)
    _disk_host(dd2, "solo", 50)
    assert "solo" in digest.build_report(dd2)["hosts"]


def test_diff_disk_alert_crossing_stable_escalation_clear(tmp_path):
    dd = _tmpdir(tmp_path)
    _disk_host(dd, "h", 70)                      # sous le seuil
    base = digest.build_report(dd)
    assert base["hosts"]["h"]["disk_alerts"] == []

    _disk_host(dd, "h", 88)                      # franchit warn
    d = digest.diff_reports(base, digest.build_report(dd))
    assert len(d["new_disk_alerts"]) == 1
    assert d["new_disk_alerts"][0] == {"host": "h", "fs": "/dev/sdb1", "mount": "/data",
                                       "use_pct": 88, "avail_kb": 12000, "level": "warn"}
    assert d["cleared_disk_alerts"] == []

    prev = digest.build_report(dd)
    _disk_host(dd, "h", 90)                      # toujours warn, pas de rebrame
    d = digest.diff_reports(prev, digest.build_report(dd))
    assert d["new_disk_alerts"] == [] and d["cleared_disk_alerts"] == []

    prev = digest.build_report(dd)
    _disk_host(dd, "h", 96)                      # escalade warn → critical
    d = digest.diff_reports(prev, digest.build_report(dd))
    assert len(d["new_disk_alerts"]) == 1 and d["new_disk_alerts"][0]["level"] == "critical"

    prev = digest.build_report(dd)
    _disk_host(dd, "h", 70)                      # retour sous le seuil → levée
    d = digest.diff_reports(prev, digest.build_report(dd))
    assert d["new_disk_alerts"] == []
    assert d["cleared_disk_alerts"][0]["mount"] == "/data"


def test_inject_hub(monkeypatch):
    fake = [{"fs": "/dev/vda1", "mount": "/", "size_kb": 100, "used_kb": 96,
             "avail_kb": 4, "use_pct": 96}]
    monkeypatch.setattr(digest, "local_disks", lambda: fake)
    monkeypatch.setenv("VIGICORTEX_HUB_NAME", "hub-test")
    rep = {"hosts": {}}
    out = digest.inject_hub(rep)
    assert out["hub"]["name"] == "hub-test"
    assert out["hub"]["disks"] == fake
    assert out["hub"]["disk_alerts"][0]["mount"] == "/"
    assert out["hub"]["disk_alerts"][0]["level"] == "critical"
    # pas de disque → pas de clé hub
    monkeypatch.setattr(digest, "local_disks", lambda: [])
    assert "hub" not in digest.inject_hub({"hosts": {}})


def test_diff_hub_disk_alerts_counted(tmp_path, monkeypatch):
    dd = _tmpdir(tmp_path)
    monkeypatch.setattr(digest, "local_disks", lambda: [])
    base = {"hosts": {}}
    monkeypatch.setattr(digest, "local_disks", lambda: [
        {"fs": "/dev/vda1", "mount": "/", "size_kb": 100, "used_kb": 96, "avail_kb": 4, "use_pct": 96}])
    curr = digest.inject_hub({"hosts": {}})
    d = digest.diff_reports(base, curr)
    assert len(d["new_disk_alerts"]) == 1
    assert d["new_disk_alerts"][0]["host"] == "hub"


def test_summary_disk_alert_lines(tmp_path):
    dd = _tmpdir(tmp_path)
    _disk_host(dd, "h", 88)
    rep = digest.build_report(dd)
    d = digest.diff_reports(None, rep)
    s = digest.render_summary(rep, d)
    assert "DISK warn: h:/data at 88%" in s


def test_diff_reboot_changes():
    """D29 : basculement needs-reboot (cibles + hub) dans les deux sens ;
    aucun faux changement quand un côté est inconnu (metrics None)."""
    def rep(rb_vm: bool, rb_hub: bool | None = None) -> dict:
        curr: dict = {"hosts": {"vm-a": {"metrics": {"reboot_required": rb_vm}}}}
        if rb_hub is not None:
            curr["hub"] = {"disks": [], "reboot_required": rb_hub}
        return curr

    d = digest.diff_reports(rep(False, True), rep(True, True))
    assert {"host": "vm-a", "from": False, "to": True} in d["reboot_changes"]
    assert not [c for c in d["reboot_changes"] if c["host"] == "hub"]  # stable

    d2 = digest.diff_reports(rep(True, True), rep(True, False))
    assert {"host": "hub", "from": True, "to": False} in d2["reboot_changes"]
    assert not [c for c in d2["reboot_changes"] if c["host"] == "vm-a"]

    # inchangé → rien
    assert digest.diff_reports(rep(False), rep(False))["reboot_changes"] == []
    # cible sans metrics (None) → inconnu, pas de faux changement
    d3 = digest.diff_reports({"hosts": {"vm-a": {"metrics": {"reboot_required": True}}}},
                             {"hosts": {"vm-a": {"metrics": None}}})
    assert d3["reboot_changes"] == []
    # hub sans la clé (rapport ancien) → inconnu, pas de faux changement
    d4 = digest.diff_reports({"hosts": {}, "hub": {"disks": []}},
                             {"hosts": {}, "hub": {"disks": [], "reboot_required": True}})
    assert d4["reboot_changes"] == []


def test_render_summary_reboot_lines():
    rep = {"hosts": {}}
    diff = {"new_hosts": [], "gone_hosts": [], "new_risks": [], "gone_risks": [],
            "state_changes": [], "new_disk_alerts": [], "cleared_disk_alerts": [],
            "reboot_changes": [{"host": "vm-a", "from": False, "to": True},
                               {"host": "hub", "from": True, "to": False}],
            "new_critical_high": 0, "new_down": 0}
    s = digest.render_summary(rep, diff)
    assert "REBOOT vm-a: requis (correctifs non actifs)" in s
    assert "REBOOT hub: effectué (plus requis)" in s
    assert "no change" not in s


# --- D32 : prévision de capacité (échantillonnage + pente) -------------------

def _cap_series(start_pct, rate_per_day, days, step_h=4, t0=1_700_000_000):
    """Série d'échantillons synthétique : start_pct + rate/j, un point
    toutes les step_h heures pendant ``days`` jours."""
    return [{"ts": t0 + i * step_h * 3600,
             "pct": round(start_pct + rate_per_day * (i * step_h / 24), 2)}
            for i in range(days * 24 // step_h + 1)]


def test_capacity_etas_growth():
    """D32 : croissance nette > bruit → ETA warn/crit cohérente."""
    e = digest.capacity_etas({"h:/": _cap_series(70.0, 0.5, 14)})["h:/"]
    assert 0.4 < e["rate"] < 0.6
    assert 14 < e["warn_days"] < 18         # (85 - 77) / 0,5 ≈ 16 j
    assert 34 < e["crit_days"] < 38         # (95 - 77) / 0,5 ≈ 36 j
    assert e["pct"] == 77.0


def test_capacity_etas_flat_noise_and_short():
    """D32 : plateau, bruit sous le palier ou <12 points → pas de prévision."""
    assert digest.capacity_etas({"h:/": _cap_series(80.0, 0.0, 14)}) == {}
    noise = [{"ts": 1_700_000_000 + i * 4 * 3600, "pct": 79 + (i % 3) * 0.4}
             for i in range(42)]
    assert digest.capacity_etas({"h:/": noise}) == {}
    assert digest.capacity_etas({"h:/": [{"ts": i, "pct": i} for i in range(5)]}) == {}


def test_capacity_sample_appends_retains_and_mode(tmp_path):
    """D32 : sampler — append par (host,mount), rétention 21 j, dir 2770."""
    import json, os, stat
    rep = {"hosts": {"vm-a": {"disks": [{"mount": "/", "use_pct": 60}]}},
           "hub": {"disks": [{"mount": "/data", "use_pct": 45}]}}
    t0 = 1_700_000_000
    digest.capacity_sample(str(tmp_path), rep, now=t0)
    digest.capacity_sample(str(tmp_path), rep, now=t0 + 3600)
    s = json.loads((tmp_path / "_capacity" / "samples.json").read_text())
    assert len(s["vm-a|/"]) == 2 and len(s["hub|/data"]) == 2
    # point plus vieux que la rétention (21 j) → évincés, seul le nouveau reste
    digest.capacity_sample(str(tmp_path), rep, now=t0 + 22 * 86400)
    s = json.loads((tmp_path / "_capacity" / "samples.json").read_text())
    assert len(s["vm-a|/"]) == 1
    assert s["vm-a|/"][0]["ts"] == t0 + 22 * 86400
    assert stat.S_IMODE(os.stat(tmp_path / "_capacity").st_mode) == 0o2770


def test_attach_capacity_and_diff_new_cleared(tmp_path):
    """D32 : attach_capacity par host + diff new/cleared sous 7 jours."""
    import json
    samples = {"vm-a|/": _cap_series(79.0, 2.0, 3),    # → warn dans ~1 j
               "vm-b|/": _cap_series(70.0, 0.1, 14)}   # → 120 j (pas d'alerte)
    (tmp_path / "_capacity").mkdir()
    (tmp_path / "_capacity" / "samples.json").write_text(json.dumps(samples))
    curr = digest.attach_capacity(
        {"hosts": {"vm-a": {"disks": [{"mount": "/", "use_pct": 84}]},
                   "vm-b": {"disks": [{"mount": "/", "use_pct": 73}]}}},
        str(tmp_path))
    assert curr["hosts"]["vm-a"]["capacity"][0]["warn_days"] < 7
    assert curr["hosts"]["vm-b"]["capacity"][0]["warn_days"] > 30
    # new : vm-a passe sous le seuil (absent au run précédent)
    d = digest.diff_reports({"hosts": {"vm-a": {"capacity": []},
                                       "vm-b": {"capacity": curr["hosts"]["vm-b"]["capacity"]}}},
                            curr)
    assert len(d["new_capacity_alerts"]) == 1
    assert d["new_capacity_alerts"][0]["host"] == "vm-a"
    assert not d["cleared_capacity_alerts"]
    # cleared : vm-a repasse au-dessus (courant sans prévision sous 7 j)
    d2 = digest.diff_reports(curr,
                             {"hosts": {"vm-a": {"capacity": []},
                                        "vm-b": {"capacity": curr["hosts"]["vm-b"]["capacity"]}}})
    assert d2["cleared_capacity_alerts"][0]["host"] == "vm-a"
    assert not d2["new_capacity_alerts"]
    # inchangé sous le seuil → pas rebramé
    d3 = digest.diff_reports(curr, curr)
    assert d3["new_capacity_alerts"] == [] and d3["cleared_capacity_alerts"] == []


def test_render_summary_capacity_lines():
    diff = {"new_hosts": [], "gone_hosts": [], "new_risks": [], "gone_risks": [],
            "state_changes": [], "new_disk_alerts": [], "cleared_disk_alerts": [],
            "reboot_changes": [], "new_critical_high": 0, "new_down": 0,
            "new_capacity_alerts": [{"host": "vm-a", "mount": "/", "pct": 84,
                                     "rate": 2.0, "warn_days": 1.0, "crit_days": 6.0}],
            "cleared_capacity_alerts": []}
    s = digest.render_summary({"hosts": {}}, diff)
    assert "CAPACITY vm-a:/ → 85 % dans ~1 j" in s
    assert "no change" not in s
    # sans nouvelle prévision → pas de ligne, no change préservé
    diff["new_capacity_alerts"] = []
    assert "no change since last report." in digest.render_summary({"hosts": {}}, diff)


# --- audit lot 2 : écriture atomique partagée (MOYEN-12) ------------------------
# Les JSON de baseline/échantillons sont lus en continu (acteur, digest,
# retention) : une écriture non atomique (open("w") + dump) expose un fichier
# PARTIEL au lecteur concurrent. digest.atomic_write_json = tmp (nom unique par
# pid) + os.replace — le lecteur ne voit jamais que le contenu complet.

def test_atomic_write_json_basic(tmp_path):
    p = tmp_path / "x.json"
    digest.atomic_write_json(str(p), {"a": 1})
    assert json.loads(p.read_text()) == {"a": 1}
    digest.atomic_write_json(str(p), {"b": 2})  # réécriture
    assert json.loads(p.read_text()) == {"b": 2}
    # aucun tmp résiduel
    assert [f for f in os.listdir(tmp_path) if "tmp" in f] == []


def test_atomic_write_json_preserves_permissions(tmp_path):
    """Si le fichier cible existe, ses permissions sont conservées
    (pas de ré-initialisation 0o644 par défaut d'open())."""
    import stat
    p = tmp_path / "perm.json"
    p.write_text("{}", encoding="utf-8")
    os.chmod(p, 0o640)
    digest.atomic_write_json(str(p), {"x": 1})
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o640
    assert json.loads(p.read_text()) == {"x": 1}


def test_atomic_write_json_concurrent_reader(tmp_path):
    """Stress : un lecteur fait json.load en boucle pendant que l'écrivain
    réécrit un payload ~3 Mo — le lecteur ne doit JAMAIS observer un fichier
    partiel (JSONDecodeError). Avec l'écriture non atomique, ce test est
    instable (rouge sur l'ancien code)."""
    import threading
    payload = {"blob": "x" * (3 * 1024 * 1024), "n": 0}
    p = tmp_path / "concurrent.json"
    p.write_text(json.dumps(payload), encoding="utf-8")
    errors = []
    stop = False
    def reader():
        while not stop:
            try:
                with open(p) as f:
                    json.load(f)
            except json.JSONDecodeError as e:
                errors.append(str(e))
                break
            except OSError:
                break
    t = threading.Thread(target=reader, daemon=True)
    t.start()
    try:
        for i in range(200):
            digest.atomic_write_json(str(p), {"blob": "y" * (3 * 1024 * 1024), "n": i})
    finally:
        stop = True
        t.join()
    assert errors == [], f"lecteur a vu un fichier partiel : {errors[:3]}"
    assert json.loads(p.read_text())["n"] == 199


def test_capacity_sample_uses_atomic_write(tmp_path, monkeypatch):
    """Le sampler disque passe par atomic_write_json (jamais de écriture
    partielle visible par le run suivant / l'acteur)."""
    calls = []
    real = digest.atomic_write_json
    monkeypatch.setattr(digest, "atomic_write_json",
                        lambda path, obj: (calls.append(path), real(path, obj))[1])
    rep = {"hosts": {"vm-a": {"disks": [{"mount": "/", "use_pct": 60}]}}}
    digest.capacity_sample(str(tmp_path), rep, now=1_700_000_000)
    assert calls == [str(tmp_path / "_capacity" / "samples.json")]


def test_cli_run_last_report_uses_atomic_write(tmp_path, monkeypatch):
    """digest run : la baseline _last_report.json est écrite atomiquement."""
    dd = _tmpdir(tmp_path)
    _mkhost(dd, "h", vuls={"vulns": []})
    calls = []
    real = digest.atomic_write_json
    monkeypatch.setattr(digest, "atomic_write_json",
                        lambda path, obj: (calls.append(path), real(path, obj))[1])
    digest.main(["run", "--data-dir", dd])
    # capacity_sample écrit aussi _capacity/samples.json atomiquement (les
    # disques réels du hub via local_disks) — ce qui compte : la baseline
    # _last_report.json EST écrite en dernier, via atomic_write_json.
    assert calls[-1] == os.path.join(dd, digest.LAST_REPORT_REL)


# --- audit lot 2 : seuils disque configurables (MOYEN-13a) ----------------------
def test_capacity_etas_env_thresholds(monkeypatch):
    """capacity_etas lit VIGICORTEX_DISK_WARN_PCT / CRIT_PCT (défauts 85/95 —
    mêmes env que disk_level/disk_alerts, jamais deux sources de seuils)."""
    series = _cap_series(70.0, 0.5, 14)  # pct final = 77,0
    # retour : {"host|mount": {pct, rate, warn_days, crit_days}} — indexer
    e = digest.capacity_etas({"h:/": series})["h:/"]
    assert abs(e["warn_days"] - (85 - 77.0) / 0.5) < 0.5      # défauts
    # seuils env AU-DESSUS de l'usage : l'ETA est calculée sur les valeurs
    # env (≠ défauts) → prouve que l'env est réellement lue, pas ignorée.
    monkeypatch.setenv("VIGICORTEX_DISK_WARN_PCT", "90")
    monkeypatch.setenv("VIGICORTEX_DISK_CRIT_PCT", "96")
    e2 = digest.capacity_etas({"h:/": series})["h:/"]
    assert abs(e2["warn_days"] - (90 - 77.0) / 0.5) < 0.5     # seuil env
    assert abs(e2["crit_days"] - (96 - 77.0) / 0.5) < 0.5
    # seuils env SOUS l'usage : ETA bornée à 0 (déjà dépassés)
    monkeypatch.setenv("VIGICORTEX_DISK_WARN_PCT", "50")
    monkeypatch.setenv("VIGICORTEX_DISK_CRIT_PCT", "60")
    e3 = digest.capacity_etas({"h:/": series})["h:/"]
    assert e3["warn_days"] == 0.0 and e3["crit_days"] == 0.0  # déjà dépassés
    monkeypatch.delenv("VIGICORTEX_DISK_WARN_PCT")
    monkeypatch.delenv("VIGICORTEX_DISK_CRIT_PCT")
    assert digest.capacity_etas({"h:/": series})["h:/"]["warn_days"] == e["warn_days"]


# --- audit lot 2 : dossiers internes du data-dir (HAUT-10) ----------------------
def test_build_report_ignores_internal_dirs(tmp_path):
    """alerts/ et analysis/ (dossiers internes du hub) ne sont JAMAIS des
    « hosts » du rapport — même s'ils portent un *.latest.json."""
    dd = _tmpdir(tmp_path)
    for name in ("alerts", "analysis"):
        d = os.path.join(dd, name)
        os.makedirs(d)
        json.dump({"os": {"name": "internal"}},
                  open(os.path.join(d, "os.latest.json"), "w"))
    _mkhost(dd, "vm-a", os_data={"os": {"name": "Debian 12"}})
    rep = digest.build_report(dd)
    assert set(rep["hosts"]) == {"vm-a"}


# --- audit lot 2 : baselines séparées digest / rapport mail (CRITIQUE-8) -------
def test_baseline_rel_constants():
    """Le digest horaire garde _last_report.json ; le rapport mail quotidien
    a sa propre baseline _last_mail_report.json (deux cadences, deux baselines)."""
    assert digest.LAST_REPORT_REL == "_last_report.json"
    assert digest.MAIL_LAST_REPORT_REL == "_last_mail_report.json"
