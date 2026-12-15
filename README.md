# VigiCortex

**Know which of your servers are exposed when a new CVE comes out, without running a SIEM.**

VigiCortex is a small, self-hosted security monitor for a fleet of Debian and Ubuntu machines,
typically 10 to 50 VMs. Each machine runs a tiny agent that sends its package list, its health
and a summary of its logs to a central hub every 15 minutes. The hub answers questions such as
*"who is exposed to CVE-2024-6387?"* or *"who still runs openssl older than 3.0.11?"*, spots
attacks in the logs, and tells you about it.

The hub is one Python process with SQLite. The agent is a single Python file with no
dependencies.

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/img/fleet-dark.png"><img src="docs/img/fleet.png" alt="Fleet overview: eight demo machines with their findings, pending updates and health"></picture>

## Why it exists

VigiCortex was built for a lab network: a dozen VMs on an internal network, not enough RAM or
time for Wazuh or an Elastic stack, and the same question every time a big vulnerability made
the news. It does that job well, plus the log and health checks that come cheaply once an agent
is on every machine. It is not trying to be a SIEM.

## What it does

- **CVE exposure.** Every machine's packages are matched against the Debian Security Tracker and
  Ubuntu's OVAL data, refreshed every 6 hours. The running kernel is taken into account. A
  system it cannot assess is reported as *unsupported*, not as clean.
- **Package queries.** `openssl<3.0.11` finds the affected machines even before the
  distributions publish an advisory.
- **Watches.** Save a CVE or package query: it is re-checked every 15 minutes and opens or closes
  a finding by itself.
- **Attacks in the logs.** Fixed rules for SSH brute force, a successful login *after* one
  (critical), root logins, sudo/su failures, OOM kills, crashes, disk errors, failed services,
  web scanners and HTTP error floods, plus errors never seen before and sudden spikes.
- **Host health.** Machines that go silent, full disks, memory pressure, pending reboots, new
  listening ports, crash-looping or unhealthy containers.
- **One inbox.** Deduplicated findings you can acknowledge, mute, resolve or annotate. They close
  by themselves when the cause goes away, and every action lands in an audit trail.
- **Notifications.** ntfy, e-mail, Matrix and signed webhooks, plus a daily digest.
- **Portal, CLI and API.** Accounts with roles and two-factor authentication, `vcctl` with JSON
  output, and a REST API with scoped tokens that an AI agent can use. An agent can add notes and
  summaries; it cannot change, delay beyond a short grace period, or silence an alert.

### Screenshots

All screenshots come from a demo fleet with made-up names and documentation addresses.

| Findings inbox | One machine | Who is exposed? |
|---|---|---|
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/img/findings-dark.png"><img src="docs/img/findings.png" alt="Findings inbox"></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="docs/img/host-dark.png"><img src="docs/img/host.png" alt="Host page"></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="docs/img/exposure-dark.png"><img src="docs/img/exposure.png" alt="CVE search"></picture> |

## How it works

```
   clients (unprivileged agent, systemd timer every 15 min)
   ───────────────────────────────────────────────────────────
   os/kernel · packages · metrics · ports · containers · reduced logs
                    │  HTTPS POST (gzip JSON, bearer token)
                    ▼
  ┌────────────── hub (one process) ───────────────┐
  │ ingest listener :8780   enroll + report only   │
  │ admin listener  :8781   portal + REST API      │
  │ scheduler: feeds, matching, watches, rules,    │
  │            notifications, daily maintenance    │
  │ SQLite (WAL), daily rotated backups            │
  └────────────────────────────────────────────────┘
                    ▲
        you (browser, vcctl) · your AI agent (API token)
```

Three choices shape everything else:

1. **Push only.** Machines send, the hub listens. The hub has no way to connect to them.
2. **Raw logs stay on the machines.** The agent turns log lines into templates with counters
   (`Failed password for <u> from <ip> port <n> ssh2` × 40, top source addresses, one sample)
   and drops routine noise at the source.
3. **Alerts come from code, not prompts.** Rules, thresholds and CVE matching are deterministic
   and covered by tests. An AI agent can only add context on top.

## Security in brief

- **The hub cannot touch your machines.** It holds no SSH key and no client credential, and there
  is no channel to send commands, configuration or code. A compromised hub can lie to you; it
  cannot reach your servers.
- **A compromised machine cannot take over the hub.** Reports go to a separate listener and are
  validated against a strict schema with size limits, under that machine's own identity.
- **Credentials are stored hashed** (SHA-256 for tokens, scrypt for passwords), brute force is
  locked out, and a client token used from another machine is refused and raises a critical
  finding.
- **TLS is required** as soon as the hub listens beyond loopback. On an internal network without
  DNS, the installer creates a private CA for the hub's IP address.

The full threat model is in [SECURITY.md](SECURITY.md).

## Quick start

You need a Debian 12+ or Ubuntu 22.04+ VM for the hub (Python 3.10+, about 256 MB of RAM) and
clients running Debian 11 to 13 or Ubuntu 20.04 to 24.04, which already have the Python 3.8+
the agent needs.

**1. Install the hub** (here on an internal network, `192.0.2.10` being the hub's address):

```bash
git clone https://github.com/BENETNATH/vigicortex.git && cd vigicortex
sudo ./deploy/install-hub.sh --preflight --tls-ip 192.0.2.10   # checks only, changes nothing
sudo ./deploy/install-hub.sh --tls-ip 192.0.2.10
```

The installer asks for the first admin password and prints where to find the portal.

**2. Add machines**, from the hub, over SSH:

```bash
printf 'web1\nadmin@db1:2222\n' > hosts.txt
client/vc-deploy preflight --hosts-file hosts.txt --ask-pass --accept-new-host-keys
client/vc-deploy install   --hosts-file hosts.txt --ask-pass
```

Or, for a single machine, open the portal, choose **Add a host**, and paste the command it
gives you into a shell on that machine.

**3. Ask questions:**

```bash
export VC_URL=https://127.0.0.1:8781 VC_CA=/etc/vigicortex-hub/ca.pem
export VC_TOKEN=$(sudo vigicortex-hub token --label me --scope read)
vcctl cve CVE-2024-6387
vcctl pkg 'openssl<3.0.11'
vcctl findings --min-severity high
```

Then set up notifications in `/etc/vigicortex-hub/hub.env` and check everything with
`sudo vigicortex-hub check`. The [installation guide](docs/INSTALL.md) covers the other network
layouts, reverse proxies and every option.

## Status and limitations

VigiCortex 1.0 is in daily use on a small lab network and maintained by one person. Issues and
pull requests are welcome; expect answers on a best-effort basis.

What it does not do, on purpose or not yet:

- **Debian and Ubuntu clients only.** No RPM-based distributions, no Windows.
- **Answers are as fresh as the last report**, up to about 15 minutes old. There are no live
  queries to the machines: that would require a channel from the hub to the clients.
- **Software inside containers is not matched against vulnerability feeds.** Container states and
  image versions are reported so that you can check them yourself.
- **No log search and no raw log storage.** Only the reduced templates reach the hub.
- **No MCP server.** Agents use the REST API or `vcctl`.

## Documentation

| | |
|---|---|
| [Installation](docs/INSTALL.md) | hub install, network layouts, reverse proxy, adding machines, uninstall |
| [Log sources](docs/LOGS.md) | what the agent collects, custom sources, Docker |
| [Usage](docs/USAGE.md) | portal, accounts and 2FA, `vcctl`, REST API, notifications, configuration |
| [AI agents](docs/AGENT.md) | connecting an agent and receiving its analysis instead of raw alerts |
| [Operations](docs/OPERATIONS.md) | backups, upgrades, troubleshooting |
| [Design](docs/DESIGN.md) | architecture, data model, CVE matching, log pipeline |
| [Security](SECURITY.md) | threat model, reporting a vulnerability |
| [Changelog](CHANGELOG.md) | releases |
| [En français](README.fr.md) | présentation et démarrage rapide |

## Development

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest
```

The tests need no network: they run the real agent against a real hub listener, with fake
`journalctl`, `ssh` and Docker, and CVE feed samples. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT, see [LICENSE](LICENSE).
