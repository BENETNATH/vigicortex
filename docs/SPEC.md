# VigiCortex v2 — Requirements (cahier des charges)

This document is the contract the implementation is audited against.
Each requirement has an id; `docs/AUDIT.md` maps every id to code and tests.

## 1. Purpose

A **hub** VM supervises a fleet of Debian/Ubuntu VMs ("clients"). Its core use
case: *when a CVE is published, tell me within minutes which of my 10–50
machines are exposed*, from an inventory of installed packages and versions —
and surface attacks visible in the machines' logs. Everything is centralised
and operable from one small web portal, a CLI and an HTTP API that any AI agent
can use.

## 2. Functional requirements

| id | requirement |
|----|-------------|
| F1 | Clients push, every 15 min, their OS/kernel, installed packages (source mapping included), disk/load/memory, listening ports, containers, and a *reduced* view of service and container logs. |
| F2 | The hub answers "who is exposed to CVE-X?" and "who has package P below version V?" for the whole fleet, instantly, from the pushed inventory (no connection to the clients). |
| F3 | Standing queries ("watches", CVE or package) are re-evaluated every cycle (15 min) and raise/resolve findings by themselves. |
| F4 | CVE matching covers Debian (Security Tracker, by source package) and Ubuntu (Canonical OVAL, by binary package). Unsupported OS/suite is reported as *unsupported*, never as "clean". |
| F5 | Log attack detection with deterministic rules (SSH brute force / invalid users, sudo/su failures, web 4xx/5xx floods, OOM, segfaults, container crash loops, …) and novelty/spike detection on log templates. |
| F6 | One unified **findings** model (CVE, watch, log, host health, hygiene) with dedup, severity, ack, mute, auto-resolve and an audit trail. |
| F7 | Alerts: deterministic, immediate for severity ≥ configured threshold (ntfy, e-mail, Matrix, signed webhook). A daily deterministic digest is always produced. |
| F8 | Agent-agnostic integration: read API, write-back of notes and digests, CLI. The LLM *adds* context; it never gates an alert. |
| F9 | Web portal: fleet grid (with each host's address), host page, findings inbox with bulk actions, CVE/package query, watches, add a host, digests, hub status. |
| F10 | Hygiene of flows on both sides: bounded retention, purge, DB maintenance and rotated backups on the hub; bounded state, no raw log persistence, self-checks and a full uninstall on clients. |
| F11 | Deploy clients from one operator session over SSH with a single credential prompt for the whole list; optional restricted SSH key (forced command, sudoers limited to that one helper with four fixed arguments). |
| F12 | v1 → v2 migration: dry-run-by-default cleanup scripts for hub and clients; v2 lives on branch `v2`, never pushed to `main`. |
| F14 | Log sources per client: classic Debian/Ubuntu system logs (journald, or `/var/log/auth.log`, `syslog`, `kern.log` when there is no journal), **all** Docker containers discovered automatically (running and stopped, any number), and custom sources declared locally on each client: files (globs), systemd units / journal identifiers, Docker containers by name pattern; optional regex filter, "all lines" mode, label. Configured on the client only (the hub cannot change it, S1). |
| F15 | Reliable deployment: before any change or any use of an enrollment code, each client is checked (OS, Python, systemd, free space and a real write test on every install location, v1 leftovers, option syntax, hub reachable over TLS from the client, clock). Installs and upgrades are atomic as far as possible, report a precise reason on failure, and an install is only reported successful once the hub accepted the client's first report. One failing host never stops the others. The hub install has the same kind of preflight; the hub never fills its disk with feed downloads or backups. |
| F16 | Typical network: hub and clients on one internal network, outbound Internet only, no DNS, operator via SSH. TLS without public CA (private CA by IP), portal never exposed (SSH tunnel), deployment possible from the hub without giving the hub any lasting power over clients. |
| F18 | Portal accounts managed in the portal (and the hub CLI): roles viewer / operator / admin, login sessions, self-service password change, two-factor authentication by authenticator app or e-mail (optional or required), the last admin protected, recovery from the hub CLI. |
| F19 | Add a host from the portal: a one-time code and one command to paste on the machine (agent and CA pinned by SHA-256, preflight, install, enroll, first report checked); the hub never connects to clients. |
| F17 | Agent-first alerts (optional): the operator receives the AI agent's analysis rather than raw findings; the hub holds new high/critical findings for a bounded grace period, delivers the agent's message with an immutable facts block at the severity of the covered findings, sends uncovered findings raw at the deadline, reports a silent agent, and rate-limits agent messages. The agent never gates an alert. |
| F13 | Open source, MIT. No hostname, IP, mail address, secret or site policy in the repository: configuration is environment variables only. |

## 3. Non-functional

| id | requirement |
|----|-------------|
| N1 | Light: no Loki/Alloy. Client = one Python-stdlib file (Python ≥ 3.8), unprivileged, ≤ 64 MB, negligible CPU. Hub = one process + SQLite; vulnerability feeds are streamed (bounded memory). |
| N2 | Simple: hub install = one script; client install = one command (or `vc-deploy` for a list). |
| N3 | Testable offline: every feature has tests that need no network. |

## 4. Security requirements (priority one)

| id | requirement |
|----|-------------|
| S1 | **Hub cannot act on clients.** No hub→client channel exists: no commands, no configuration push, no code push. The hub holds no SSH key or client credential. The only thing it can do about a client is *answer a query from data the client pushed*. |
| S2 | **A compromised client cannot compromise the hub.** Ingest data is hostile: strict schema validation, hard size/count limits, per-host namespace enforced by the token, rate limits, never used to build paths/commands/SQL/HTML, bounded fields. Ingest runs on its own listener; the portal/API listener is separate and need not be reachable from client networks. |
| S3 | **A compromised hub cannot compromise clients.** Client parses hub responses through a whitelist of typed fields, executes nothing from them. Installed agents never fetch code from the hub (`vc-deploy` ships it from the operator's checkout). Exception chosen by the operator: the portal's "Add a host" command downloads the agent from the hub, pinned by fingerprints the hub displays; this trusts the hub at install time only, like running `vc-deploy` on the hub. There is no auto-update from the hub; upgrades are pushed by the operator, and through the restricted key they must carry an Ed25519 (ssh-keygen) signature made with a key held by the operator, never by the hub. |
| S4 | Credentials: client tokens and API tokens stored as SHA-256 only; enrollment codes single-use, short-lived, stored hashed; portal passwords stored as scrypt, sessions as SHA-256; brute-force lockout; constant-time comparisons; no secret in logs. |
| S5 | Transport: TLS required (own cert or reverse proxy); plain HTTP refused unless explicitly allowed for loopback testing; clients can pin a private CA. |
| S6 | Web hardening: CSP without inline script, no framing, no sniffing, no referrer, CSRF defence on every state-changing call, autoescaped templates. |
| S7 | Least privilege and sandboxing: hub and client run as dedicated unprivileged users under hardened systemd units; Docker access on clients is opt-in and flagged as root-equivalent — the built-in collect proxy (`--docker-proxy`) keeps it on its own unprivileged user, behind a unix socket only the agent user may open. |
| S8 | Token theft detection: a token is bound to the machine identity seen at enrollment; a mismatch raises a critical finding. Tokens are revocable instantly. |
| S9 | Everything the operator does that changes state is written to an audit table. |
| S10 | Logs and any client-provided text are *untrusted* when shown to an LLM: API responses flag them, control characters are stripped, lengths capped. |

## 5. Out of scope (documented, not hidden)

* Live remote queries to clients (conflicts with S1/S3). Freshness = last push (≤ 15 min).
* MCP server (the REST API + CLI are the stable surface; an MCP wrapper is a thin follow-up).
* Windows/RPM clients.
