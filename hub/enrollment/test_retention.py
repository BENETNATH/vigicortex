"""Tests unitaires de la rétention (purge de l'historique horodaté).

Couvre :
- suppression sélective <type>-<ts>.json au-delà de la fenêtre,
- invariants : *.latest.json, _last_report.json, watchtower.db intacts,
- fenêtre 0 = tout purger, nom exotique ignoré,
- purge du dossier results/ Vuls par mtime,
- le CLI --dry-run ne supprime rien.
"""
from __future__ import annotations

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
    protected = ["os.latest.json", "_last_report.json", "watchtower.db",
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


def test_prune_vuls_results_by_mtime(tmp_path):
    d = tmp_path / "results"
    d.mkdir()
    old_f = d / "host-2026-11-01T00:00:00Z.json"
    new_f = d / "host-2026-11-13T23:00:00Z.json"
    old_f.write_text("{}")
    new_f.write_text("{}")
    (d / "subdir.json").mkdir()  # pas un fichier : ignoré
    import time
    os.utime(old_f, (NOW - 10 * 86400, NOW - 10 * 86400))
    os.utime(new_f, (NOW - 3600, NOW - 3600))
    deleted = retention.prune_vuls_results(str(d), 7, now=NOW)
    assert deleted == [old_f.name]
    assert not old_f.exists()
    assert new_f.exists()


def test_missing_dirs_return_empty(tmp_path):
    assert retention.prune_host_history(str(tmp_path / "nope"), 7, now=NOW) == []
    assert retention.prune_data_dir(str(tmp_path / "nope"), 7, now=NOW) == {}
    assert retention.prune_vuls_results(str(tmp_path / "nope"), 7, now=NOW) == []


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
