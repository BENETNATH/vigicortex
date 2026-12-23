"""Version lock: one version in three literals, moved only by scripts/bump.sh (spec 2026-12-10)."""

import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
LITERALS = (
    ("vigicortex/__init__.py", r'^__version__ = "([^"]+)"'),
    ("pyproject.toml", r'^version = "([^"]+)"'),
    ("client/vc-agent", r'^VERSION = "([^"]+)"'),
)


def literal(path, pat):
    m = re.search(pat, Path(path).read_text(), re.MULTILINE)
    return m.group(1) if m else ""


def test_the_three_version_literals_are_synced():
    """[1] __version__ stays canonical (the package is imported, as the hub and vigicortex-update
    read it); pyproject.toml and the agent are read as raw text (tomllib is 3.11+, the repo is 3.10+).
    """
    from vigicortex import __version__

    canonical = str(__version__)
    assert canonical, "the package carries no version"
    for rel, pat in LITERALS[1:]:
        found = literal(ROOT / rel, pat)
        assert found == canonical, (
            f"{rel} says {found!r} but the package says {canonical!r}: run scripts/bump.sh X.Y.Z to sync all three"
        )


def fake_tree(tmp_path, version="1.0.0"):
    """A throwaway repo: the real bump.sh over three stand-in literal files."""
    (tmp_path / "scripts").mkdir()
    shutil.copy2(ROOT / "scripts" / "bump.sh", tmp_path / "scripts" / "bump.sh")
    (tmp_path / "scripts" / "bump.sh").chmod(0o755)
    (tmp_path / "vigicortex").mkdir()
    (tmp_path / "vigicortex" / "__init__.py").write_text(
        f'"""x"""\n__version__ = "{version}"\n'
    )
    (tmp_path / "client").mkdir()
    (tmp_path / "client" / "vc-agent").write_text(
        f'#!/usr/bin/env python3\nVERSION = "{version}"\n'
    )
    (tmp_path / "pyproject.toml").write_text(
        f'[project]\nname = "x"\nversion = "{version}"\n'
    )
    return tmp_path


def bump(tree, *args):
    return subprocess.run(
        [str(tree / "scripts" / "bump.sh"), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def contents(tree):
    return {rel: (tree / rel).read_text() for rel, _ in LITERALS}


def test_bump_syncs_the_three_literals(tmp_path):
    """[2] happy path: all three literals at the target, exit 0, "sync OK"."""
    tree = fake_tree(tmp_path)
    p = bump(tree, "2.0.0")
    assert p.returncode == 0 and "sync OK: 2.0.0" in p.stdout
    for rel, pat in LITERALS:
        assert literal(tree / rel, pat) == "2.0.0", rel


@pytest.mark.parametrize("bad", ["2.1", "abc", "2.1.0.0"])
def test_bump_refuses_a_malformed_version(tmp_path, bad):
    """[3] not X.Y.Z: usage on stderr, exit 2, files untouched."""
    tree = fake_tree(tmp_path)
    before = contents(tree)
    p = bump(tree, bad)
    assert p.returncode == 2 and "usage" in p.stderr
    assert contents(tree) == before


def test_bump_needs_exactly_one_argument(tmp_path):
    """[3] no argument: usage, exit 2, files untouched."""
    tree = fake_tree(tmp_path)
    before = contents(tree)
    p = bump(tree)
    assert p.returncode == 2 and "usage" in p.stderr
    assert contents(tree) == before


def test_bump_refuses_the_current_version(tmp_path):
    """[4] target == __version__: "already at", exit 1, files untouched."""
    tree = fake_tree(tmp_path)
    before = contents(tree)
    p = bump(tree, "1.0.0")
    assert p.returncode == 1 and "already at 1.0.0" in p.stdout + p.stderr
    assert contents(tree) == before


def test_bump_does_not_edit_partially_when_a_pattern_is_missing(tmp_path):
    """[5] one pattern absent: explicit error, exit 1, no file touched (never a partial bump)."""
    tree = fake_tree(tmp_path)
    (tree / "client" / "vc-agent").write_text(
        "#!/usr/bin/env python3\n# someone deleted the VERSION line\n"
    )
    before = contents(tree)
    p = bump(tree, "2.0.0")
    assert p.returncode == 1 and "vc-agent" in p.stderr
    assert contents(tree) == before


def test_bump_does_not_edit_partially_when_a_literal_is_corrupted(tmp_path):
    """[C1] corrupted literal (prefix present, closing quote missing): the check must reject exactly
    what sed cannot edit — explicit error, exit 1, all three files untouched (never a partial bump)."""
    tree = fake_tree(tmp_path)
    (tree / "pyproject.toml").write_text('[project]\nname = "x"\nversion = "2.0.0\n')
    before = contents(tree)
    p = bump(tree, "2.0.0")
    assert p.returncode == 1 and "pyproject.toml" in p.stderr
    assert contents(tree) == before


def test_bump_refuses_a_multiline_version(tmp_path):
    """The value "9.9.9\\nx" would pass a line-based grep on its first line: usage, exit 2, files untouched."""
    tree = fake_tree(tmp_path)
    before = contents(tree)
    p = bump(tree, "9.9.9\nx")
    assert p.returncode == 2 and "usage" in p.stderr
    assert contents(tree) == before
