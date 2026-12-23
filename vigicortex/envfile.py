"""Read /etc/vigicortex-hub/hub.env exactly as systemd's EnvironmentFile= does, without a shell.

Sourcing the file with `sh` breaks on values containing <, >, ;, &, $, spaces or quotes (a
password, "Name <mail@example.org>"...) and could even run commands. This parser never
interprets anything: KEY=VALUE per line, comments with # or ;, optional single or double
quotes around the value (backslash escapes inside double quotes), no expansion.
Also usable from shell scripts:  python3 -m vigicortex.envfile FILE KEY [DEFAULT]
"""

from __future__ import annotations

import os
import re
import sys

_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def parse(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        key, sep, val = line.partition("=")
        key = key.strip()
        if not sep or not _KEY.match(key):
            continue
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] == "'":
            val = val[1:-1]
        elif len(val) >= 2 and val[0] == val[-1] == '"':
            val = re.sub(r'\\(["\\$`])', r"\1", val[1:-1])
        out[key] = val
    return out


def load(path: str, override: bool = False) -> dict[str, str]:
    """Put the file's variables into os.environ (existing ones win unless override)."""
    with open(path, encoding="utf-8") as f:
        values = parse(f.read())
    for k, v in values.items():
        if override or k not in os.environ:
            os.environ[k] = v
    return values


if __name__ == "__main__":  # python3 -m vigicortex.envfile FILE KEY [DEFAULT]
    try:
        with open(sys.argv[1], encoding="utf-8") as fh:
            print(
                parse(fh.read()).get(
                    sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else ""
                )
            )
    except OSError:
        print(sys.argv[3] if len(sys.argv) > 3 else "")
