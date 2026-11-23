"""Tests unitaires de la rétention (purge de l'historique horodaté).

Couvre :
- suppression sélective <type>-<ts>.json au-delà de la fenêtre,
- invariants : *.latest.json, _last_report.json, vigicortex.db intacts,
- fenêtre 0 = tout purger, nom exotique ignoré,
- UNITÉ : le timer ne purge QUE data/ (plus de chemin Vuls mort — CRITIQUE-9
  lot 2 : le serveur Vuls est retiré, la source de données CVE est native),
- le CLI --dry-run ne supprime rien.
"""
from __future__ import annotations

import json
import os
import sys

import retention

NOW = 1_799_999_999.0  # ~2026-11-14, horloge de référence


def _ts(days_ago: float, prefix: str = "state") -> str:
    """Nom de fichier horodaté UTC pour 'il y a days_ago jours'."""
    import time
    from datetime import datetime, timezone
    dt = datetime.fromtimestamp(NOW - days_ago * 86400.0, tz=timezone.utc)
    return f"{prefix}-{dt.strftime('%Y%m%dT%H%M%SZ')}.json"


def test_prune_host_history_removes_old_keeps_recent(tmp_path):
    d = tmp_path / "host-a"
    d.mkdir()
    old1 = _ts(9)            # 9 jours → à purger
    old2 = _ts(8, "packages")  # 8 jours → à purger
    recent = _ts(1)          # 1 jour → à garder
    latest = "state.latest.json"
    for f in (old1, old2, recent, latest):
        (d / f).write_text("{}")
    deleted = retention.prune_host_history(str(d), 7, now=NOW)
    assert sorted(deleted) == sorted([old1, old2])
    assert not (d / old1).exists()
    assert not (d / old2).exists()
    assert (d / recent).exists()
    assert (d / latest).exists()  # invariant : .latest.json jamais touché


def test_prune_host_history_never_touches_protected(tmp_path):
    d = tmp_path / "host-b"
    d.mkdir()
    protected = ["os.latest.json", "_last_report.json", "vigicortex.db",
                 "vuls.latest.json", "state-20261113.json"]  # ts invalide
    for f in protected:
        (d / f).write_text("x")
    deleted = retention.prune_host_history(str(d), 7, now=NOW)
    assert deleted == []
    for f in protected:
        assert (d / f).exists(), f"{f} aurait dû rester"


def test_prune_host_history_zero_window_removes_all_history(tmp_path):
    d = tmp_path / "host-c"
    d.mkdir()
    names = [_ts(0.1), _ts(0.2), _ts(6)]
    for f in names:
        (d / f).write_text("{}")
    (d / "state.latest.json").write_text("{}")
    deleted = retention.prune_host_history(str(d), 0, now=NOW)
    assert sorted(deleted) == sorted(names)
    assert (d / "state.latest.json").exists()


def test_prune_data_dir_skips_underscore_entries(tmp_path):
    d = tmp_path
    (d / "_scratch").mkdir()
    (d / "host-x").mkdir()
    (d / "_scratch" / "state-20200101T000000Z.json").write_text("{}")
    old = _ts(30)
    (d / "host-x" / old).write_text("{}")
    (d / "host-x" / "state.latest.json").write_text("{}")
    (d / "not-a-dir.json").write_text("x")
    deleted = retention.prune_data_dir(str(d), 7, now=NOW)
    assert list(deleted) == ["host-x"]
    assert (d / "_scratch" / "state-20200101T000000Z.json").exists()
    assert not (d / "host-x" / old).exists()


def test_missing_dirs_return_empty(tmp_path):
    assert retention.prune_host_history(str(tmp_path / "nope"), 7, now=NOW) == []
    assert retention.prune_data_dir(str(tmp_path / "nope"), 7, now=NOW) == {}


# --- audit lot 2 : le chemin Vuls est mort (CRITIQUE-9) -------------------------
# Le serveur Vuls est retiré (le match natif consomme data/ directement) :
# la fonction prune_vuls_results, le flag --vuls-results du CLI et le chemin
# /data/vigicortex/vuls-data/results dans l'unité systemd ne doivent plus
# exister — l'unité root du timer ne sert QUE data/.

import os.path as _osp  # noqa: E402
_REPO_ROOT = _osp.normpath(_osp.join(_osp.dirname(os.path.abspath(__file__)), "..", ".."))


def test_unit_retention_has_no_vuls_paths():
    """L'unité vigicortex-retention.service ne référence plus le dossier
    results/ Vuls (ni en ExecStart, ni en ReadWritePaths)."""
    unit = open(_osp.join(_REPO_ROOT, "deploy", "systemd",
                          "vigicortex-retention.service")).read()
    assert "--vuls-results" not in unit
    assert "/data/vigicortex/vuls-data" not in unit


def test_timer_comment_no_vuls_mention():
    """Le commentaire du timer ne mentionne plus le dossier Vuls."""
    timer = open(_osp.join(_REPO_ROOT, "deploy", "systemd",
                           "vigicortex-retention.timer")).read()
    assert "Vuls" not in timer


def test_prune_vuls_results_removed():
    """La fonction morte est retirée du module (plus de surface d'API)."""
    assert not hasattr(retention, "prune_vuls_results")


def test_cli_rejects_vuls_results_flag(tmp_path, capsys):
    """Le flag --vuls-results est refusé (argparse : code 2)."""
    d = tmp_path / "data"
    d.mkdir()
    # un flag inconnu → argparse lève SystemExit(2) (ne retourne pas un rc)
    try:
        retention.main(["--data-dir", str(d), "--vuls-results", str(tmp_path / "r")])
        raise AssertionError("SystemExit attendu")
    except SystemExit as e:
        assert e.code == 2
    assert "vuls-results" in capsys.readouterr().err


def test_cli_output_no_vuls_key(tmp_path, capsys):
    """La sortie JSON du CLI ne porte plus la clé vuls_results_deleted."""
    d = tmp_path / "data"
    (d / "host-a").mkdir(parents=True)
    rc = retention.main(["--data-dir", str(d), "--retention-days", "7"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert "vuls_results_deleted" not in out
    assert out["data_deleted"] == {} and out["total_deleted"] == 0


def test_prune_data_dir_skips_internal_dirs(tmp_path):
    """HAUT-10 : les dossiers internes (alerts/, analysis/) ne sont jamais
    purgés — même s'ils contiennent de l'historique horodaté ancien."""
    d = tmp_path
    old = _ts(30)
    for name in ("alerts", "analysis"):
        (d / name).mkdir()
        (d / name / old).write_text("{}")
        (d / name / "state.latest.json").write_text("{}")
    (d / "host-x").mkdir()
    (d / "host-x" / old).write_text("{}")
    deleted = retention.prune_data_dir(str(d), 7, now=NOW)
    assert list(deleted) == ["host-x"]
    for name in ("alerts", "analysis"):
        assert (d / name / old).exists()          # jamais touché
        assert (d / name / "state.latest.json").exists()


def _ts_real(days_ago: float, prefix: str = "state") -> str:
    """Nom de fichier horodaté relatif à l'horloge RÉELLE (les tests CLI
    ne peuvent pas forcer le now de main())."""
    from datetime import datetime, timedelta, timezone
    dt = datetime.now(timezone.utc) - timedelta(days=days_ago)
    return f"{prefix}-{dt.strftime('%Y%m%dT%H%M%SZ')}.json"


def test_cli_dry_run_deletes_nothing(tmp_path, capsys):
    d = tmp_path / "data"
    (d / "host-a").mkdir(parents=True)
    old = _ts_real(20)
    (d / "host-a" / old).write_text("{}")
    rc = retention.main(["--data-dir", str(d), "--retention-days", "7", "--dry-run"])
    assert rc == 0
    out = capsys.readouterr().out
    assert old in out
    assert (d / "host-a" / old).exists()  # dry-run : rien supprimé


def test_cli_real_run_deletes(tmp_path, capsys):
    d = tmp_path / "data"
    (d / "host-a").mkdir(parents=True)
    old = _ts_real(20)
    (d / "host-a" / old).write_text("{}")
    (d / "host-a" / "state.latest.json").write_text("{}")
    rc = retention.main(["--data-dir", str(d), "--retention-days", "7"])
    assert rc == 0
    assert not (d / "host-a" / old).exists()
    assert (d / "host-a" / "state.latest.json").exists()


if __name__ == "__main__":
    sys.exit(os.system(f"{sys.executable} -m pytest {os.path.abspath(__file__)} -v"))



def _ts_rel(days_ago: float, prefix: str = "state") -> str:
    """Nom <type>-<ts>.json pour 'il y a days_ago jours' (horloge réelle)."""
    import time as _t
    from datetime import datetime, timezone
    dt = datetime.fromtimestamp(_t.time() - days_ago * 86400.0, tz=timezone.utc)
    return f"{prefix}-{dt.strftime('%Y%m%dT%H%M%SZ')}.json"

# --- compression de l'arche froide (D24 : économie disque) ---------------------

def test_history_compressed_after_2_days(tmp_path):
    """> 2 j : l'historique est compressé en .gz (contenu intact) ; les
    fichiers récents restent en clair ; latest.json n'est jamais touché."""
    import gzip as _gzip
    import json as _json
    import retention as R
    import time as _time
    now = _time.time()
    hd = tmp_path / "host"
    hd.mkdir()
    old = hd / _ts_rel(3.0, "packages")   # 3 j : compressé, pas purgé
    old.write_text('{"host": "h", "packages": []}')
    recent = hd / _ts_rel(0.5, "packages")  # 12 h : reste en clair
    recent.write_text('{"host": "h", "packages": [1]}')
    latest = hd / "packages.latest.json"
    latest.write_text('{"host": "h"}')
    R.prune_host_history(str(hd), retention_days=7, now=now)
    assert (hd / (_ts_rel(3.0, "packages") + ".gz")).is_file()
    assert not old.exists()
    with _gzip.open(hd / (_ts_rel(3.0, "packages") + ".gz"), "rt") as f:
        assert _json.load(f) == {"host": "h", "packages": []}
    assert recent.is_file() and recent.read_text().find("[1]") >= 0
    assert latest.is_file()


def test_gz_deleted_after_retention(tmp_path):
    """Les .gz sortent de la fenêtre de rétention comme les .json."""
    import retention as R
    import time as _time
    now = _time.time()
    hd = tmp_path / "host"
    hd.mkdir()
    gz = hd / (_ts_rel(8.0, "state") + ".gz")  # 8 j : hors fenêtre → purgé
    gz.write_bytes(b"")
    deleted = R.prune_host_history(str(hd), retention_days=7, now=now)
    assert (_ts_rel(8.0, "state") + ".gz") in deleted
    assert not gz.exists()


def test_compression_disabled(tmp_path):
    """VIGICORTEX_COMPRESS_DAYS<=0 : pas de compression (comportement ancien)."""
    import retention as R
    import time as _time
    now = _time.time()
    hd = tmp_path / "host"
    hd.mkdir()
    old = hd / _ts_rel(3.0, "state")
    old.write_text("{}")
    os.environ["VIGICORTEX_COMPRESS_DAYS"] = "0"
    try:
        R.prune_host_history(str(hd), retention_days=7, now=now)
        assert old.is_file()  # pas de compression : le .json reste en clair
        assert not (hd / (_ts_rel(3.0, "state") + ".gz")).exists()
    finally:
        del os.environ["VIGICORTEX_COMPRESS_DAYS"]


def test_prune_vulns_snapshots_bounded_by_count(tmp_path):
    """Spec D25 : les snapshots change-only vuls-<ts>.json sont bornés par
    COMPTE (les N≈5 plus récents), PAS par durée."""
    d = tmp_path / "host"
    d.mkdir()
    # 8 snapshots RÉCENTS (0-0.7 j) → la purge par âge (7 j) ne les touche pas,
    # mais le compte les borne à VULNS_SNAPSHOT_KEEP.
    names = [_ts(0.1 * i, "vuls") for i in range(8)]
    for n in names:
        (d / n).write_text("{}")
    (d / "vuls.latest.json").write_text("{}")
    deleted = retention.prune_vulns_snapshots(str(d))
    keep = retention.VULNS_SNAPSHOT_KEEP
    assert len(deleted) == len(names) - keep
    remaining = sorted(n for n in os.listdir(d) if n.startswith("vuls-"))
    assert len(remaining) == keep
    assert (d / names[0]).exists()      # le plus récent (i=0) est gardé
    assert not (d / names[-1]).exists()  # le plus ancien (i=7) est purgé
    assert (d / "vuls.latest.json").exists()  # invariant : .latest.json intact


def test_prune_vulns_snapshots_under_limit_noop(tmp_path):
    d = tmp_path / "host"
    d.mkdir()
    names = [_ts(0.1 * i, "vuls") for i in range(retention.VULNS_SNAPSHOT_KEEP)]
    for n in names:
        (d / n).write_text("{}")
    assert retention.prune_vulns_snapshots(str(d)) == []
    assert all((d / n).exists() for n in names)


def test_prune_host_history_bounds_vulns_snapshots(tmp_path):
    """prune_host_history applique la borne par compte aux snapshots vuls."""
    d = tmp_path / "host"
    d.mkdir()
    names = [_ts(0.05 * i, "vuls") for i in range(8)]  # 8 récents (< 2 j)
    for n in names:
        (d / n).write_text("{}")
    retention.prune_host_history(str(d), retention_days=7, now=NOW)
    remaining = [n for n in os.listdir(d) if n.startswith("vuls-")]
    assert len(remaining) == retention.VULNS_SNAPSHOT_KEEP
