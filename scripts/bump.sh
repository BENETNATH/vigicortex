#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Bump the one version VigiCortex ships: the three literals (package, pyproject, agent) in a single
# controlled step, proven in sync afterwards. Commit and the signed tag vX.Y.Z stay a manual gesture.
set -eu

target=${1-}
# reject any newline up front: grep validates line by line, so a multiline argument ("2.1.0\nx")
# would pass on its first line and then die in a raw sed syntax error instead of the usage below
if [ $# -ne 1 ] || [[ $target == *$'\n'* ]] || ! printf '%s\n' "$target" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
    echo "usage: scripts/bump.sh X.Y.Z   (three dot-separated numbers)" >&2
    exit 2
fi
ROOT=$(CDPATH="" cd -- "$(dirname -- "$0")/.." && pwd)

current=$(sed -n 's/^__version__ = "\([^"]*\)"$/\1/p' "$ROOT/vigicortex/__init__.py")
if [ "$current" = "$target" ]; then
    echo "already at $target" >&2
    exit 1
fi

# every pattern must be found BEFORE any file is touched: a partial bump is worse than none.
# each check pattern mirrors EXACTLY the sed expression below: accept only what sed can edit
check() { grep -Eq "$2" "$ROOT/$1" || { echo "no version literal matching $2 in $1: nothing was changed" >&2; exit 1; }; }
check vigicortex/__init__.py '^__version__ = "[^"]*"'
check pyproject.toml '^version = "[^"]*"'
check client/vc-agent '^VERSION = "[^"]*"'

sed -i "s/^__version__ = \"[^\"]*\"/__version__ = \"$target\"/" "$ROOT/vigicortex/__init__.py"
sed -i "s/^version = \"[^\"]*\"/version = \"$target\"/" "$ROOT/pyproject.toml"
sed -i "s/^VERSION = \"[^\"]*\"/VERSION = \"$target\"/" "$ROOT/client/vc-agent"

python3 - "$ROOT" "$target" <<'PY'
import re, sys
root, target = sys.argv[1], sys.argv[2]
found = []
for rel, pat in (("vigicortex/__init__.py", r'^__version__ = "([^"]+)"'),
                 ("pyproject.toml", r'^version = "([^"]+)"'),
                 ("client/vc-agent", r'^VERSION = "([^"]+)"')):
    with open(root + "/" + rel, encoding="utf-8") as f:
        m = re.search(pat, f.read(), re.M)
    found.append(m.group(1) if m else None)
if any(v != target for v in found):
    print("SYNC FAILED: %s" % found, file=sys.stderr)
    sys.exit(1)
print("sync OK: " + target)
PY

echo "next (the script never commits, never tags):"
echo "  git add vigicortex/__init__.py pyproject.toml client/vc-agent"
echo "  git commit -m 'release $target'"
echo "  git tag -s v$target        # signed tag: VC_REQUIRE_SIGNED_TAG=1 refuses a release without one"
