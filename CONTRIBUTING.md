# Contributing

Thanks for your interest. VigiCortex tries to stay small and safe, which explains most of the
rules below.

## Ground rules

1. **Keep the one-way design.** Read [SECURITY.md](SECURITY.md) first. No channel from the hub to
   the clients, nothing executed or fetched on a client because the hub said so, and no paths,
   commands, SQL or unescaped HTML built from client data.
2. **No site-specific data.** No real hostnames, IP addresses, mail addresses or secrets in code,
   docs or tests. Use `example.org` and the documentation ranges (192.0.2.0/24, 198.51.100.0/24,
   203.0.113.0/24, 2001:db8::/32). `tests/test_repo_hygiene.py` checks this.
3. **The agent stays one file, standard library only, Python 3.8+.** No `f"{x=}"`, no `X | Y`
   unions or builtin generics at runtime, no `str.removeprefix`.
4. **Alerts stay deterministic.** Rules, thresholds and matching are code with tests. An LLM may
   add notes and digests, nothing more.

## Development

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest -q
```

The tests need no network. Some use `ssh-keygen` and `dpkg` when available and are skipped
otherwise. GitHub Actions runs the suite on Python 3.10 to 3.15 for the hub, 3.8 for the agent,
the locked installation on 3.10 and 3.13, and `shellcheck`; a pull request must be green.

If you change the hub's dependencies in `pyproject.toml`, regenerate the lock with
`scripts/lock-deps.sh` (needs `uv`).

## Layout

```
vigicortex/          hub (FastAPI + SQLite)
  cve/               feeds, version ordering, matching
  web/               portal templates and static files (no inline script)
client/vc-agent      the agent (single file)
client/vc-deploy     SSH deployment, from the hub or your computer
deploy/              hub installer, systemd unit, configuration and proxy examples, dependency lock
docs/                installation, usage, logs, AI agents, operations, design
scripts/             version bump, dependency lock
tests/               pytest suite
```

## Pull requests

- One topic per pull request, with tests.
- Keep the agent's report and the hub's schema in sync: `tests/test_e2e_agent.py` checks a real
  report against the hub's validator.
- `WEB_PROBE_PATTERN` exists in both `vigicortex/logs.py` and `client/vc-agent`; a test checks
  they are equal.
- Releases: `scripts/bump.sh X.Y.Z` updates the three version strings, then add an entry to
  [CHANGELOG.md](CHANGELOG.md).
- By contributing, you agree that your contribution is licensed under the MIT license.
