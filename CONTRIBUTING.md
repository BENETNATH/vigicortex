# Contributing

Thanks for helping. A few rules keep VigiCortex small and safe.

## Ground rules

1. **Security first.** Read [SECURITY.md](SECURITY.md). Never add a hub→client channel, never
   execute or fetch anything on a client based on hub data, never build paths, commands, SQL or
   unescaped HTML from client data.
2. **No site-specific data.** No hostnames, IP addresses, mail addresses or secrets in the
   repository; configuration is environment variables (`VC_*`). `tests/test_repo_hygiene.py`
   enforces it. Use `example.org` and the RFC 5737 ranges (192.0.2.0/24, 198.51.100.0/24,
   203.0.113.0/24) in docs and tests.
3. **The client stays one file, standard library only, Python ≥ 3.8.** No f-string `=` specifiers,
   no `X | Y` type unions or builtin generics at runtime, no `str.removeprefix`.
4. **Alerts stay deterministic.** Rules, thresholds and matching are code with tests; an LLM may
   only add notes and digests.
5. **Every requirement change updates [docs/SPEC.md](docs/SPEC.md) and
   [docs/AUDIT.md](docs/AUDIT.md).**

## Development

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest -q
```

Tests need no network. GitHub Actions runs them on Python 3.10–3.15 (hub) and 3.8 (client),
plus `shellcheck` on the shell scripts; a pull request must be green.

Tests need no network. Some use `ssh-keygen` and `dpkg` when present (Debian/Ubuntu); they are
skipped or degrade gracefully otherwise.

Layout:

```
vigicortex/          hub (FastAPI + SQLite)
  cve/               feeds, version ordering, matching
  web/               portal templates and static files (no inline script)
client/vc-agent      the agent (single file)
client/vc-deploy     SSH deployment (from the hub or your computer)
deploy/              hub install script, systemd unit, env example, reverse proxy example, v1 cleanup
docs/                SPEC, AUDIT, DESIGN, OPERATIONS, MIGRATION
tests/               pytest suite
```

## Pull requests

* One topic per pull request, with tests.
* Keep the client schema and the hub schema in sync (`tests/test_e2e_agent.py` checks a real
  report against the hub's validator).
* If you change `WEB_PROBE_PATTERN`, change it in both `vigicortex/logs.py` and `client/vc-agent`
  (a test checks they are equal).
* By contributing you agree that your contribution is licensed under the MIT license.
