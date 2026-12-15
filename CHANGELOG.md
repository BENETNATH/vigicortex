# Changelog

## 1.0.0 (2026-12-15)

First public release.

- Hub: CVE exposure from pushed inventories (Debian Security Tracker, Ubuntu OVAL), package
  queries, watches, log rules, host health, findings inbox with audit trail, notifications
  (ntfy, e-mail, Matrix, signed webhook), daily digest.
- Portal with accounts, roles and two-factor authentication; `vcctl`; REST API with scoped
  tokens; optional agent-first alerts for an AI agent.
- Agent: single-file, standard-library Python client with a sandboxed systemd timer, reduced log
  templates, custom log sources and a read-only Docker proxy.
- Deployment: `install-hub.sh` with preflight, private CA for internal networks, hash-checked
  dependency lock and pre-upgrade backups; `vc-deploy` with preflight on every machine, single
  password prompt and an optional signed restricted key.
