# Design

## Goals and scope

A **hub** VM supervises a fleet of Debian and Ubuntu VMs, the **clients**. Its core job: when a
CVE is published, say within minutes which of 10 to 50 machines are exposed, from the inventory
of installed packages they push, and surface the attacks visible in their logs. Everything is
operated from one small web portal, a CLI and an HTTP API that an AI agent can also use.

Constraints that drove the design:

- **Light.** The client is one Python file using only the standard library (Python 3.8+),
  unprivileged, capped at 64 MB. The hub is one process with SQLite, and vulnerability feeds are
  streamed so memory stays bounded.
- **Simple to deploy.** One script installs the hub, one command (or `vc-deploy` for a list)
  installs a client.
- **One-way.** Clients push, the hub never reaches them. The consequences for security are in
  [SECURITY.md](../SECURITY.md).
- **Testable offline.** Every feature has tests that need no network.

Out of scope: live queries to clients (freshness is the last push, at most about 15 minutes), an
MCP server (the REST API and CLI are the stable surface), Windows and RPM-based clients, and
matching software inside containers against vulnerability feeds.

## Components

| component | file(s) | runs where | as |
|---|---|---|---|
| hub | `vigicortex/` (FastAPI, SQLite) | hub VM | `vc-hub`, systemd `vigicortex-hub.service` |
| agent | `client/vc-agent` (one file, stdlib, Python ≥ 3.8) | each client | `vigicortex`, systemd timer every 15 min |
| deployer | `client/vc-deploy` (+ `client/vc-deploy-helper` on clients for the restricted key) | the hub or your computer | you |
| CLI | `vigicortex/vcctl.py` (`vcctl`) | anywhere | you / your agent |

## Hub process

One process, three activities:

* **ingest listener** (`app_ingest.py`, default `127.0.0.1:8780`): `POST /api/v1/enroll`,
  `POST /api/v1/report`, `GET /healthz`. Nothing else, no docs, no static files.
* **admin listener** (`app_admin.py`, default `127.0.0.1:8781`): portal pages, `/static`, REST API.
* **scheduler thread** (`scheduler.py`), ticking every 20 s:
  * feeds: re-download when older than `VC_FEED_REFRESH_HOURS` (failing feeds every 30 min), in
    a separate thread;
  * cycle every `VC_CYCLE_SECONDS` (900): silent hosts, re-match hosts whose inventory or the
    feeds changed, evaluate watches, re-evaluate log rules (so findings resolve while a host is
    quiet), hub self-checks, notifications;
  * daily at `VC_DIGEST_HOUR_UTC`: purge, maintenance, backup, self-checks, deterministic digest.

Every database step is a short transaction (SQLite WAL), so ingestion is never blocked by
analysis.

## Data model (SQLite)

| table | content |
|---|---|
| `hosts` | name, token hash, machine hash, OS, kernel, last seen/IP, status (active/revoked) |
| `enroll_codes` | code hash, bound label, expiry, used at/by |
| `packages` | per host: binary name, version, source, source version, arch |
| `host_state` | latest metrics, disks, containers, ports, client hygiene notes |
| `metrics_hist` | load, memory, worst disk over time |
| `log_events` | reduced events: source, template (+hash), severity, count, IPs, sample, first/last |
| `findings` | unified findings: host, kind, key, severity, status, detail, first/last seen, occurrences, ack note, mute expiry, notes, notified severity |
| `cve_matches` | stored actionable matches per host (update available, or medium+ without fix) |
| `st_entries`, `oval_entries`, `feed_meta` | Debian tracker and Ubuntu OVAL data, feed status/ETag |
| `watches` | standing CVE/package queries |
| `digests` | deterministic, operator and agent digests |
| `api_tokens`, `audit`, `kv` | scoped token hashes, audit trail, small internal state |

## Report flow

1. The agent collects OS, packages (`dpkg-query`), metrics (`/proc`), disks (`statvfs`), listening
   ports (`/proc/net`), containers (Docker API) and log events, then POSTs gzip JSON.
2. The packages list is included only when its hash changed, once a day, or when the hub's answer
   says `want_inventory` (the agent then re-sends in the same run).
3. The hub validates (`models.py`), checks the token and the machine identity, writes host state,
   stores log events, evaluates log rules and health, and — if the inventory changed — re-matches
   CVEs and syncs CVE findings.
4. The agent commits its log cursors **only after** the hub acknowledged: a failed push is
   re-read next time, nothing is lost or double counted.

## CVE matching

* **Debian**: the Security Tracker JSON is keyed by *source* package. For each installed source
  package and suite, the installed source version is compared (dpkg ordering, `cve/versions.py`)
  with the fixed version in `<suite>-security` if present, else the suite. Classes:
  `update-available`, `unfixed`, `debian-wont-fix`, `unfixable-release`, `undetermined`,
  `package-removed`, `fixed`. Kernel CVEs are matched against the **running** kernel image only.
  A lineage check avoids false positives when a binary embeds another source's version
  (e.g. `libldb2` / samba).
* **Ubuntu**: Canonical OVAL per codename, keyed by *binary* package; parsed in two streaming
  passes (`iterparse`).
* Feeds are downloaded over HTTPS only, with size caps and ETag, parsed in a streaming way
  (bounded memory), loaded into staging tables and swapped atomically: a broken download never
  replaces good data.
* Unsupported OS/suite → a `coverage` finding and `unsupported` in queries, never "clean".
* `who_is_affected(CVE)` is computed live from feed tables and inventories; `known: false` when
  no feed has heard of the CVE yet.
* CVE findings are grouped one per package per host (`cve:<package>`), with the list of CVEs and
  the version that fixes them; they resolve when the package is upgraded.

## Log pipeline

Client side (`vc-agent`):

* Sources: journald (`journalctl -o json` from a cursor), or classic files with inode/offset
  cursors; all Docker containers through the API (per-container `since` cursors, multiplexed
  stream decoding, TTY aware); custom `[log:<name>]` sources (file globs, journal unit/identifier,
  container name patterns, optional regex, `all` mode, label).
* Kept: priority ≤ warning, security identifiers at any priority, error/warning keywords for
  sources without priority, web probes, and everything for `all = true` sources.
* Normalisation into templates: timestamps, UUIDs, IPv4/IPv6, hex, numbers and user names in
  authentication lines become placeholders; access-log lines become `HTTP <METHOD> status=<code>`.
* Reduction: identical (source, template, severity) are merged with a count, first/last time,
  top 5 IPs and one sample; at most 300 events per report, errors first.

Hub side (`logs.py`): fixed rules over a one-hour window with severity steps by count, scoped by
source; SSH success after ≥ 10 failures from the same IP in 24 h → critical; novelty (error
templates first seen in the last 24 h, after ≥ 2 days of history); spikes (≥ 50 and ≥ 5× the
7-day per-cycle average).

## Agent-first alerts

With `VC_AGENT_ALERTS=1`, `findings.alert_since` records when a finding became new, escalated or
reopened; `notify.dispatch_pending` skips it until `alert_since + grace` and then sends it raw. The
agent's `POST /api/v1/agent/notify` stores a row in `agent_messages` with a snapshot of the covered
findings and their severities; `dispatch_agent_messages` delivers it (agent text + facts block from
the database, priority = max covered severity) and marks the covered findings as notified at the
snapshot severity only, so an escalation that happened meanwhile is still alerted. See
[AGENT.md](AGENT.md).

## Findings lifecycle

`upsert(host, kind, key, severity, …)` returns an event: `new`, `updated`, `escalated` (severity
went up; reopens an acked finding), `reopened` (was resolved, or mute expired), `suppressed`
(muted). Each analysis step lists its active keys; keys that disappear are auto-resolved.
Notifications fire when an open finding reaches the threshold at a severity not yet notified.

## Why no Loki / Alloy / Wazuh

A central log stack (Loki + a gateway + Alloy shippers) is too heavy for small VMs and keeps raw
logs centrally. Wazuh covers Debian/Ubuntu CVE detection but needs several GB of RAM and an agent
that the manager can reconfigure. VigiCortex keeps only what the use case needs: inventories,
reduced logs, deterministic rules, a strict one-way flow.
