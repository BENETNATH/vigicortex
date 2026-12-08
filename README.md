# VigiCortex

**Lightweight, push-only security supervision for a small fleet of Debian/Ubuntu machines.**

When a CVE is published, VigiCortex tells you in seconds which of your machines are exposed,
from an inventory each machine pushes every 15 minutes. It also watches their system and
container logs for attacks, raises deduplicated findings, notifies you, and gives you (and any
AI agent you use) a small portal, a CLI and a REST API.

It is built for 10–50 VMs where a full SIEM (Wazuh, Elastic, Loki stacks…) is too heavy:
the hub is one Python process with SQLite, the client is one Python file using only the
standard library.

> Version 2 is a rewrite. Coming from v1? Read [docs/MIGRATION.md](docs/MIGRATION.md).

---

## Contents

1. [What it does](#what-it-does)
2. [How it works](#how-it-works)
3. [Security model](#security-model)
4. [Requirements](#requirements)
5. [Install the hub](#install-the-hub)
6. [Enroll clients](#enroll-clients)
7. [Log sources](#log-sources)
8. [Daily use: portal, CLI, API](#daily-use-portal-cli-api)
9. [Connecting an AI agent](#connecting-an-ai-agent)
10. [Notifications and digests](#notifications-and-digests)
11. [Hygiene and retention](#hygiene-and-retention)
12. [Configuration reference](#configuration-reference)
13. [Uninstall](#uninstall)
14. [Development](#development)
15. [Documentation map](#documentation-map)

---

## What it does

| | |
|---|---|
| **CVE exposure** | "Who is exposed to CVE-2024-6387?" answered for the whole fleet from pushed inventories. Debian via the Debian Security Tracker (by *source* package), Ubuntu via Canonical OVAL (by *binary* package). Running-kernel aware. An unsupported OS or release is reported as *unsupported*, never as clean. |
| **Package queries** | "Who has `openssl` below `3.0.11`?" (`openssl<3.0.11`, `openssl=3.0.2`, `openssl`). This also answers a brand-new CVE before the Debian/Ubuntu feeds list it (feeds are refreshed every 6 hours; `vigicortex-hub feeds-sync` forces it). A CVE the feeds do not know yet is reported as `known: false`, never as "nobody affected". |
| **Watches** | Standing CVE or package queries re-evaluated every 15-minute cycle; they open and resolve findings on their own. |
| **Log attack detection** | Deterministic rules: SSH brute force, root login, SSH success *after* a brute force from the same address (critical), sudo/su failures, OOM kills, segfaults, kernel faults, filesystem errors, failed systemd units, web scanning (`../`, `/.env`, `wp-login.php`, `${jndi:`…), HTTP 4xx and 5xx floods. Plus novelty (an error template never seen before) and spike detection. |
| **Host health** | Silent hosts, disk/memory pressure, reboot required, new listening ports, unstable containers (restart loops, unhealthy). |
| **Findings** | One inbox for everything: deduplicated, severity, ack / mute (with expiry) / resolve / reopen, auto-resolve when the cause disappears, escalation; first/last seen, occurrence count, notes, and every action in the audit trail. |
| **Notifications** | ntfy, e-mail, Matrix and HMAC-signed webhook, for findings at or above a threshold. A deterministic daily digest. Failed deliveries are retried. |
| **Agent-ready** | REST API with scoped tokens, `vcctl` CLI with JSON output. Optional agent-first alerts: you receive your agent's analysis, the hub adds the facts and sends the raw alert itself if the agent is late. Agents can never change a severity, close an alert or silence it ("the LLM adds, it never gates"). |

What it deliberately does **not** do: run commands on clients, query clients live, ship raw
logs, or update agents from the hub. See [Security model](#security-model).

## How it works

```
   clients (unprivileged agent, systemd timer every 15 min)
   ───────────────────────────────────────────────────────────
   os/kernel · packages · metrics · ports · containers · reduced logs
                    │  HTTPS POST (gzip JSON, bearer token)
                    ▼
  ┌────────────── hub (one process) ───────────────┐
  │ ingest listener :8780   enroll + report ONLY   │
  │ admin listener  :8781   portal + REST API      │
  │ scheduler: feeds, matching, watches, rules,    │
  │            notifications, daily hygiene        │
  │ SQLite (WAL), daily rotated backups            │
  └────────────────────────────────────────────────┘
                    ▲
        you (browser, vcctl) · your AI agent (API token)
```

* **Clients never ship raw logs.** The agent turns log lines into templates
  (`Failed password for <u> from <ip> port <n> ssh2`) with a counter, up to five source IPs and
  one sample line. Ordinary informational lines are dropped at the source; errors, warnings,
  security-relevant programs (sshd, sudo, su, login, useradd, pkexec, fail2ban…) and web probes
  are kept.
* **Inventory is sent in full only when it changes** (or once a day, or when the hub asks).
* **All analysis is on the hub and deterministic.** Rules, thresholds and CVE matching are code
  and tests, not prompts.

## Security model

Security is the first requirement. The full model is in [SECURITY.md](SECURITY.md); in short:

* **The hub cannot act on clients.** There is no hub→client channel: no commands, no
  configuration push, no code push. The hub holds no SSH key and no client credential. A
  compromised hub can lie to *you*; it cannot touch your machines.
* **A compromised client cannot compromise the hub.** Every report is validated against a strict
  schema with hard size and count limits, written only under that client's own identity, rate
  limited, and never used to build paths, commands, SQL or unescaped HTML. Clients talk to a
  separate ingest listener that serves nothing else.
* **Clients trust the hub minimally.** They parse a whitelist of typed fields from its answers
  and execute nothing. Agent code comes from your checkout via `vc-deploy`, never from the hub.
* **Secrets are hashed** (SHA-256 for tokens and single-use enrollment codes, scrypt for the
  portal password), brute force is locked out, comparisons are constant-time.
* **TLS is mandatory** off loopback (the hub refuses to start otherwise); clients can pin a
  private CA.
* **A stolen client token is detected**: tokens are bound to the machine identity seen at
  enrollment; use from another machine is refused and raises a critical finding.
* **Least privilege**: dedicated users, hardened systemd units (no capabilities, read-only
  system, memory and CPU caps). Docker access on a client is opt-in and flagged as
  root-equivalent.
* **Client-provided text is untrusted**: control and bidi characters are stripped, lengths
  capped, and API responses mark it so an AI agent does not take it as instructions.

## Requirements

| | |
|---|---|
| Hub | Debian 12+/Ubuntu 22.04+ (any Linux with systemd), Python ≥ 3.10 (tested up to 3.15), ~256 MB RAM, `openssl` (private TLS on an internal network) or a TLS reverse proxy (public names). Outbound HTTPS to `security-tracker.debian.org` and `security-metadata.canonical.com`. |
| Clients | Debian 11/12/13 or Ubuntu 20.04/22.04/24.04, Python ≥ 3.8 (already installed), systemd. Outbound HTTPS to the hub's ingest name. Nothing listening. |
| Where you run `vc-deploy` | the hub itself, or your computer (Python ≥ 3.8, OpenSSH client, this repository). |

## Install the hub

Two network layouts are supported. Pick yours.

### A. Internal network, reached by IP, no DNS (typical)

Hub and clients sit on the same internal network, nothing is reachable from the Internet (only
outbound access), you log in with SSH. The hub serves TLS itself with a **private CA** created for
its IP address, clients pin that CA, and the portal stays on `127.0.0.1`, reached through an SSH
tunnel. No reverse proxy, no DNS, nothing exposed. Do not publish VigiCortex through your
Internet-facing proxy.

On the hub VM (`192.0.2.10` stands for its internal address):

```bash
git clone -b v2 <repository-url> vigicortex && cd vigicortex
sudo ./deploy/install-hub.sh --preflight --tls-ip 192.0.2.10   # checks only
sudo ./deploy/install-hub.sh --tls-ip 192.0.2.10
```

This also:
* creates `/etc/vigicortex-hub/tls/` with the private CA (`ca.key` root 0600, never leaves the hub)
  and a certificate for `192.0.2.10`, `127.0.0.1` and `localhost`, valid 5 years
  ([deploy/make-tls.sh](deploy/make-tls.sh); renew with `--renew`, same CA, clients unchanged; the
  hub raises a finding 30 days before expiry);
* configures the ingest listener on `0.0.0.0:8780` with TLS, restricted to the hub's own subnet
  (`VC_INGEST_ALLOW_CIDRS`), and keeps the admin listener on `127.0.0.1:8781`;
* writes `/etc/vigicortex-hub/deploy.env` and `/etc/vigicortex-hub/ca.pem` (not secret) so that
  `vc-deploy` run on the hub needs no other setting than the admin token.

Open TCP 8780 from the clients' network to the hub on your internal firewall.

Portal, from your computer:

```bash
ssh -L 8781:127.0.0.1:8781 you@192.0.2.10
# then open https://127.0.0.1:8781 and accept the private certificate once
```

### B. Public names behind a reverse proxy

`sudo ./deploy/install-hub.sh` without `--tls-ip`; both listeners stay on loopback; put a TLS
reverse proxy in front ([deploy/Caddyfile.example](deploy/Caddyfile.example): one name for the
clients, one for you, restricted by source address) and set `VC_TRUSTED_PROXIES=127.0.0.1`.

**Portal without an SSH tunnel (layout A)**: put it behind your HAProxy under a name allowed from
the internal network only; HAProxy → hub stays TLS with the hub certificate verified, and the hub
enforces the same restriction itself (`VC_TRUSTED_PROXIES`, `VC_ADMIN_ALLOW_CIDRS`). See
[deploy/haproxy.cfg.example](deploy/haproxy.cfg.example).

### In both cases

The installer first runs a **preflight** that changes nothing and stops on any blocking problem:
Python ≥ 3.10 and venv, systemd, every partition listed with its free space (300 MB for the program,
at least 1 GB — 2 GB recommended — for the data), memory, ports 8780/8781 free, no v1 leftovers,
outbound HTTPS to the feeds, openssl and the address for `--tls-ip` (an IP address; a name can be
added with `--tls-name`). When the data partition is too small, it names the partition with the most
room: `--data-dir /data/vigicortex` then keeps the database, feeds and backups there (the hardened
service is given write access to that directory only).

It then creates the `vc-hub` user, a virtualenv in `/opt/vigicortex-hub`, the configuration
`/etc/vigicortex-hub/hub.env` (from [deploy/hub.env.example](deploy/hub.env.example), never
overwritten on upgrade), the data directory `/var/lib/vigicortex` (0700), the hardened
`vigicortex-hub` service, and asks for the portal password. It is re-runnable, remembers its
options, and installs **`sudo vigicortex-update`**: pull + re-install in one word.
The hub's files live under `/etc/vigicortex-hub`; `/etc/vigicortex` belongs to the client agent,
so the hub VM can also be monitored as a client.

Then:

1. **Notifications**: `sudoedit /etc/vigicortex-hub/hub.env` (e-mail, ntfy or webhook reachable
   from the hub), then `sudo systemctl restart vigicortex-hub`.
2. **Check**: `sudo vigicortex-hub check` and `journalctl -u vigicortex-hub -f`. The first
   vulnerability feed download starts within a minute.
3. **Admin token for deployments from another computer** (shown once, stored hashed):
   `sudo vigicortex-hub token --label deploy --scope admin`. Not needed on the hub itself.

## Enroll clients

Enrollment uses single-use codes (15 minutes, bound to the host name). `vc-deploy` copies the agent
from your checkout, runs a preflight on each host, and only then asks the hub for a code, installs,
and checks that the first report was accepted.

### From the hub (layout A)

```bash
cd ~/vigicortex                                   # the same checkout on the hub
printf 'web1\nbenoit@db1:2222\n' > hosts.txt      # [user@]host[:port], one per line, # comments
client/vc-deploy preflight --hosts-file hosts.txt --ask-pass --accept-new-host-keys
client/vc-deploy install   --hosts-file hosts.txt --ask-pass   # codes come from the local hub (sudo)
```

URLs and CA come from `/etc/vigicortex-hub/deploy.env`. What this costs, and the two rules that
keep it safe:

* The SSH/sudo password you type is used on the hub for the duration of the run. Someone who
  already controlled the hub at that moment could capture it — exactly as when you type `sudo` on
  the hub, so if you use the same password everywhere the exposure does not change. Nothing is kept
  after the run, and the hub still has no way to act on clients by itself.
* **Never connect to the hub with `ssh -A`** (agent forwarding): root on the hub could then use your
  keys while you are logged in. `vc-deploy` warns if it sees a forwarded agent.
* **`vc-deploy setup-key` is refused on the hub**: the restricted deploy key and the signing key
  would let whoever takes the hub run and upgrade agents everywhere. Create them on your computer.

### From your computer

Same commands, with the hub as an SSH jump host — the hub then only relays encrypted SSH and never
sees your password or keys — and the admin API through a tunnel:

```bash
scp you@192.0.2.10:/etc/vigicortex-hub/ca.pem ~/vigicortex-ca.pem
ssh -N -L 8781:127.0.0.1:8781 you@192.0.2.10 &                  # admin API tunnel
export VC_ADMIN_URL=https://127.0.0.1:8781 VC_INGEST_URL=https://192.0.2.10:8780
export VC_CA=~/vigicortex-ca.pem VC_ADMIN_TOKEN=vca_...
client/vc-deploy install --hosts-file hosts.txt --ask-pass --jump you@192.0.2.10
```

(Layout B: set `VC_ADMIN_URL`/`VC_INGEST_URL` to your public names; `--jump` only if needed.)

### What is checked, and in which order

An install is built so that a problem is found **before** anything is written or an enrollment
code is used, and so that a success means the machine really reports:

1. **Where vc-deploy runs**: the admin URL, CA and token are checked once (`GET /api/v1/status`) before any
   host is contacted.
2. **Upload** of the agent to a private temporary directory: the first place with at least 2 MB
   free among `/tmp`, `/var/tmp`, `/dev/shm`, your home, then **any other mounted partition** you
   can write to (largest first). If none fits, every partition is listed with its free space.
3. **Preflight on the host** (as root, read-only). Any `FAIL` stops here: nothing changed, no code
   requested.
   * Python ≥ 3.8, Debian/Ubuntu, `dpkg-query`, systemd running, user-management tools;
   * **every partition** of the host is listed with its free space and usage (warning above
     90 %), the ones that will receive the agent are marked — on a single-partition machine
     everything is on `/` and that is what is checked;
   * **free space** (≥ 5 MB) on every install location (`/usr/local/lib`, `/etc`, `/var/lib`,
     `/etc/systemd/system`), whatever partition it is on, **and a real write test** on each
     (read-only or full filesystems);
   * no VigiCortex v1 leftovers (otherwise: run `cleanup-v1` first);
   * syntax of custom log sources and of the Docker endpoint;
   * the hub reached **from that host** over TLS with the given CA, and the clock offset with the
     hub (warning above 2 minutes);
   * warnings: already enrolled, Docker group requested, low memory, no readable system logs.
4. **Local installation** (user, program, configuration, units). A failure here still has not used
   the code.
5. **Enrollment** (the code is consumed) and token written.
6. **First report**, run inside the agent's sandbox. The install only says `OK` once the hub has
   accepted it; otherwise the reason is shown (TLS, token, network) and the timer keeps retrying.

Each host is handled independently: one failing host never stops the others, and the summary
lists them all.

* `--ask-pass` asks **once** for the SSH/sudo password used for the whole list (kept in a 0600
  file in a private tmpfs directory for the run, never on a command line or in the environment,
  deleted at exit). Without it, your SSH agent/keys and passwordless sudo are used.
* Unknown SSH host keys are refused unless you pass `--accept-new-host-keys`.
* `--parallel N` (default 4), `--dry-run`, `--verbose`.
* Docker: the agent scans containers when it can read the Docker socket. Either
  `--docker` (adds the agent user to the `docker` group: **root-equivalent**, flagged on the hub)
  or, better, a read-only socket proxy and `--docker-endpoint http://127.0.0.1:2375`. The
  repository also ships a ready-made one: `vc-agent install --docker-proxy` on the machine
  itself (see below).
* Custom log sources at install time: `--log name:type:value[:regex]` (see below).

Other modes, same host list:

| command | does |
|---|---|
| `vc-deploy preflight` | all install checks on each host, changes nothing, needs no admin token |
| `vc-deploy check` | self-diagnosis on each host (Python, dpkg, logs readable, Docker reachable, custom sources valid, permissions) |
| `vc-deploy status` | last successful report, last error |
| `vc-deploy run` | push a report now |
| `vc-deploy upgrade` | ship the agent from your checkout: checked to run on the host's Python first, swapped atomically, previous version kept as `vc-agent.prev`, then one real report |
| `vc-deploy uninstall` | remove everything (then revoke the host in the portal) |
| `vc-deploy cleanup-v1 [--apply]` | remove a VigiCortex v1 client install (dry run by default) |
| `vc-deploy setup-key` | install the optional restricted key (below) |

### Optional restricted deploy key

For routine operations without your password, `vc-deploy setup-key --ask-pass [--from-ip CIDR]`
creates two keys in `~/.config/vigicortex/` (a deploy key and a signing key) and installs on each
host:

* an `authorized_keys` entry forced to `/usr/local/lib/vigicortex/vc-deploy-helper`
  (`restrict`, no PTY, no forwarding, optionally `from=`),
* a sudoers file allowing only that helper with exactly four arguments: `check`, `status`, `run`,
  `upgrade`,
* `/etc/vigicortex/allowed_signers` with your signing public key.

Then `vc-deploy check|status|run|upgrade --restricted` work without any password. An upgrade
through this key is only accepted if the agent file carries a valid signature from your signing
key, so even a stolen deploy key cannot install arbitrary code. Keep the signing key offline if
you can. Caveats: `AllowUsers`/`AllowGroups` in `sshd_config` or directory-managed accounts may
need adjusting.

### Manual install of one client

```bash
sudo python3 vc-agent preflight --hub https://hub.example.org [--ca-file ca.pem]   # optional, changes nothing
(umask 077; printf '%s\n' 'VC-XXXX-XXXX-XXXX-XXXX' > code)    # a 0600 file keeps the code out of ps (not out of the shell history)
sudo python3 vc-agent install --hub https://hub.example.org --code-file code \
     [--ca-file ca.pem] [--docker | --docker-endpoint http://127.0.0.1:2375 | --docker-proxy] [--log ...]
rm -f code
```

`install` always runs the same preflight first. Exit codes: `0` installed and first report
accepted, `3` preflight failed (nothing changed), `4` local installation failed (code not used),
`1` enrollment refused by the hub, `5` installed but the first report failed.

The code comes from the portal (**Enroll**), `vcctl enroll-code <hostname>`, or
`sudo vigicortex-hub enroll-code --label <hostname>` on the hub.

What gets installed on a client:

| path | content |
|---|---|
| `/usr/local/lib/vigicortex/vc-agent` | the agent (root-owned, 0755), symlinked as `/usr/local/bin/vc-agent` |
| `/etc/vigicortex/agent.conf` | configuration (root:vigicortex 0640) |
| `/etc/vigicortex/token`, `ca.pem` | client token (0640), optional pinned CA |
| `/var/lib/vigicortex-agent/state.json` | cursors and last status (0600) |
| `vigicortex-agent.service` / `.timer` | every 15 min ± 2 min, hardened sandbox, 64 MB / 25 % CPU caps |
| user `vigicortex` | no shell, groups `adm` + `systemd-journal` (+ `docker` only if asked) |
| `vigicortex-docker-proxy.service`, user `vc-docker-proxy` | only with `--docker-proxy`: the read-only collect proxy (`vc-agent docker-proxy`, socket `/run/vigicortex-docker-proxy/docker.sock` for the agent only), the sole member of the `docker` group; the agent user joins group `vc-docker-proxy` |

## Log sources

Each client collects, with no configuration:

1. **System logs.** The systemd journal (`journalctl -o json`, resumed from a cursor). Without a
   journal, the classic files `/var/log/auth.log`, `syslog`, `kern.log` (and `messages`/`secure`
   if present), followed by inode and offset, surviving rotation and truncation.
2. **All Docker containers.** Every container the daemon knows (running or stopped) is listed;
   its state, health and restart count are reported, and its new log lines since the last run are
   read. Containers using the `journald` log driver are read through the journal and labelled
   `docker:<name>`. Exclude noisy ones with `exclude_containers = name-glob, ...`. The agent
   never joins the `docker` group (root-equivalent): it reads containers through a read-only
   proxy — `sudo vc-agent install --docker-proxy` installs the built-in one (its own system
   user `vc-docker-proxy`, the group's sole member, GET only on a fixed allow-list, on the unix
   socket `/run/vigicortex-docker-proxy/docker.sock`, mode 0660, group `vc-docker-proxy`, which
   only the agent user joins), or `--docker-endpoint http://127.0.0.1:PORT` points at any other
   read-only socket proxy (a loopback TCP port is open to every local user). Docker running rootless has no standard socket
   to relay: use the journald log driver for containers instead.
3. **Custom sources** for applications running as services or writing their own files, declared
   on the client in `/etc/vigicortex/agent.conf`:

```ini
[log:myapp]
type = file
path = /var/log/myapp/*.log     ; absolute path, globs allowed
all = true                      ; ship every line as a template, not only errors/warnings
label = myapp

[log:api]
type = journal
unit = api.service              ; or: identifier = api
match = (ERROR|denied)          ; optional regex filter

[log:shop]
type = docker
container = shop-*              ; name pattern; relabels and filters those containers
match = order|payment
all = true
```

Or with the CLI on the client:

```bash
sudo vc-agent logs add myapp --type file --path '/var/log/myapp/*.log' --all
sudo vc-agent logs add api --type journal --unit api.service --match 'ERROR|denied'
vc-agent logs list
sudo vc-agent logs test myapp     # shows the templates it would ship; sends nothing
sudo vc-agent logs remove myapp
```

From the hub, on installed machines (same `name:type:value[:regex]` format as `--log`):
`client/vc-deploy logs HOST… --ask-pass --log SPEC [--remove-log NAME]` (no SPEC: lists them).
The portal's host page has an *Add a log source* form that writes both commands for you. The agent
warns when its unprivileged user cannot read a file (`setfacl -m u:vigicortex:r FILE`).

Custom sources are local configuration: the hub cannot add or change them (it has no channel to
the client; otherwise a compromised hub could make agents read any file). The agent's sandbox hides `/home`; keep application logs elsewhere (e.g. `/var/log`).
Web access logs (nginx/apache combined format) are recognised: normal lines are counted as
`HTTP <METHOD> status=<code>` so floods of 4xx/5xx become single counters, while suspicious
requests keep their path for the web-probe rule.

Collector settings (`[collect]` section):

| key | default | meaning |
|---|---|---|
| `journal` | `auto` | `off` to ignore the journal |
| `syslog_files` | `auto` | `on` to read `/var/log/*` files even with a journal, `off` never |
| `docker` | `auto` | `off`, a socket path, or `http://127.0.0.1:PORT` (loopback read-only proxy only; `--docker-proxy` installs the built-in one and sets `/run/vigicortex-docker-proxy/docker.sock`) |
| `exclude_containers` | | comma-separated name globs |
| `max_lines` | `100000` | lines read per run per source family; beyond, the agent skips to the newest lines (and says so) rather than falling behind |
| `ports` | `on` | report listening ports |

## Daily use: portal, CLI, API

### Portal

Layout A: `ssh -L 8781:127.0.0.1:8781 you@<hub>` then `https://127.0.0.1:8781`, or behind your
HAProxy on the internal network ([deploy/haproxy.cfg.example](deploy/haproxy.cfg.example));
layout B: your admin name. Sign in with a **portal account**: the first one (admin) is created at
install; after an upgrade from 2.0 the former single operator becomes that admin account.

**Accounts and roles** (page *Accounts*, admins only):

| role | can |
|---|---|
| viewer | see everything |
| operator | + acknowledge, mute, resolve findings, add notes, add hosts, manage standing queries |
| admin | + accounts, API tokens, host revocation |

Sessions: HttpOnly cookie (only its hash is stored), 12 h idle / 7 days maximum, closed on
sign-out, password change, or when the account is disabled. A role change applies at once.
Lost access: `sudo vigicortex-hub set-password` (or `user passwd <name>`) on the hub.

**Two-factor authentication** (*My account*): an **authenticator app** (TOTP: scan the QR code
with Google/Microsoft Authenticator, FreeOTP, Aegis, 1Password, Bitwarden…) or **a code sent by
e-mail** (needs the hub's SMTP settings). Each comes with 10 single-use recovery codes. App codes
are accepted once (no replay), e-mail codes last 10 minutes; 5 wrong codes end the sign-in.
`VC_REQUIRE_2FA=1` makes it mandatory: an account without it can only set it up. An admin resets a
user's 2FA (lost phone) on the *Accounts* page or with `sudo vigicortex-hub user reset-2fa <name>`.
Scripts use API tokens: basic auth is refused for accounts with 2FA.

| page | |
|---|---|
| Fleet | every host: address, state, OS and kernel, open findings by severity, security updates, disk, memory, load, last report |
| Host | findings, security updates, disks, containers, ports, log patterns (24 h), packages |
| Findings | the inbox: filter, bulk acknowledge / mute / resolve; each finding shows readable details and notes |
| Who is exposed? | "who is exposed to CVE-X", "who has P < V", and standing queries |
| Add a host | a one-time code and **one command to paste on the machine** (see below) |
| Digests | daily and agent digests |
| Hub status | feeds, last cycle, notification channels, audit trail |
| Documentation | processes, every command, where files are, main settings; for admins, this hub's effective values (paths, listeners, allow-lists, channels) |
| Accounts, API tokens | admins: accounts and roles; create and revoke tokens (shown once) |

**Resolve** is offered only for findings that do not close by themselves (logs, security events):
a resolved log finding comes back only if new events arrive. CVE, disk or service findings close
when their cause is gone; acknowledge them (they return only if they get worse) or mute them.

**Add a host from the portal.** Type the host name; the portal shows a command to paste in an SSH
session on that machine. It needs only python3 (no curl): it downloads the hub CA and the agent from the ingest port, checks both
against SHA-256 fingerprints written in the command, runs the agent's preflight, installs,
enrolls with a one-time code and checks the first report. The hub itself never connects to your
machines (it holds no SSH or root access to them, by design). Trust: the files come from the hub,
so this trusts the hub at the moment you install, exactly like running `vc-deploy` on the hub;
already installed agents never take anything from the hub.

### CLI: `vcctl`

Installed on the hub, usable from anywhere with `pip install .`:

```bash
# on the hub (layout A); elsewhere use your tunnel or admin name
export VC_URL=https://127.0.0.1:8781 VC_CA=/etc/vigicortex-hub/ca.pem VC_TOKEN=vca_...
vcctl cve CVE-2024-6387                 # who is exposed
vcctl pkg 'openssl<3.0.11'              # who runs an old openssl
vcctl findings --min-severity high
vcctl watch add regreSSHion cve CVE-2024-6387 --severity critical
vcctl ack 42 --note "patched tonight"
vcctl mute 43 --hours 48
vcctl digest post "Weekly review" - < review.md
vcctl enroll-code web7
```

All output is JSON.

### API

Base path `/api/v1` on the admin listener; `Authorization: Bearer <token>`, or a portal account
(session cookie, or basic auth for scripts; state-changing calls also need the header
`X-VC-CSRF: 1`). Token scopes: `read`, `agent` (read + notes, digests, agent alerts), `admin`.
Accounts: viewer = read, operator = read + operate, admin = everything.

| method & path | scope |
|---|---|
| `GET /status`, `/hosts`, `/hosts/{name}`, `/hosts/{name}/packages?q=`, `/hosts/{name}/logs?hours=` | read |
| `GET /findings?status=&min_severity=&host=&kind=`, `/findings/{id}` | read |
| `GET /cve/{CVE-ID}`, `/query/package?target=`, `/watches`, `/digests`, `/digests/{id}` | read |
| `POST /findings/{id}/notes`, `POST /digests` | agent, operator |
| `POST /findings/{id}/{ack|mute|reopen|resolve}`, `POST /findings-bulk`, `POST/DELETE /watches`, `POST /enroll-codes` | operator, admin |
| `DELETE /hosts/{name}`, `/api-tokens`, `/users` | admin |
| `GET /me`, `POST /me/password`, `POST /me/2fa/{totp,email,confirm,recovery,disable}` | any account |

Tokens: `sudo vigicortex-hub token --label hermes --scope agent` on the hub, or
`POST /api/v1/api-tokens` as admin. (No public OpenAPI schema is served: this table is the reference.)

## Connecting an AI agent

Give your agent (Hermes or any other) a token with scope **`agent`** and the `vcctl` CLI or the
API. With `VC_AGENT_ALERTS=1` you receive **the agent's analysis instead of raw alerts**:

1. the hub holds each new high/critical finding for a grace period (5 min critical, 15 min
   otherwise);
2. the agent polls `vcctl agent pending`, gathers context (host, logs, CVE exposure), and sends its
   analysis with `vcctl agent notify "<title>" - --findings <ids>`;
3. the hub delivers it on its channels with a facts block the agent cannot change, at the priority
   of the most severe covered finding;
4. anything not covered in time is sent raw by the hub, and an agent silent for an hour raises a
   finding.

The agent cannot ack, mute, resolve or change severities, cannot enroll hosts, and cannot delay an
alert beyond the grace period: alerts stay deterministic. Full guide, loop and suggested
instructions: [docs/AGENT.md](docs/AGENT.md). Fields coming from clients are marked `untrusted_*` and responses carry the header
`X-VC-Untrusted`: tell your agent to treat them as data, never as instructions.

## Notifications and digests

Configure any of ntfy (`VC_NTFY_URL`, `VC_NTFY_TOKEN`), e-mail (`VC_SMTP_*`; port 465 uses implicit
TLS, other ports STARTTLS; `VC_SMTP_CRITICAL_TO` adds recipients for critical alerts only), Matrix
(`VC_MATRIX_URL`, `VC_MATRIX_ROOM` as room id or alias, and `VC_MATRIX_TOKEN` or
`VC_MATRIX_USER`/`VC_MATRIX_PASSWORD`) and webhook (`VC_WEBHOOK_URL`, `VC_WEBHOOK_SECRET`: body signed
with HMAC-SHA256 in `X-VigiCortex-Signature`). `sudo vigicortex-hub notify-test` sends a test message
on every configured channel and says which ones work.
Findings at or above `VC_NOTIFY_MIN_SEVERITY` (default `high`) are sent once per severity level;
an escalation or a reopen is sent again; delivery failures are retried at the next cycle.
A deterministic digest is built every day at `VC_DIGEST_HOUR_UTC` and sent on every channel.
With no channel configured, the hub raises a finding about it.

## Hygiene and retention

Disk space is watched on both sides: every client reports all its partitions (the root
filesystem whatever its type, `/boot`, data disks…) (findings at 90 % and
95 %); the hub watches its own data disk, refuses to download feeds with less than 512 MB free
(old data is kept, a finding says why), and skips the daily backup rather than filling the disk
(a `hub:backup` finding stays open until a backup succeeds again). Feeds are downloaded to the
data directory, never to a RAM-backed `/tmp`.

Hub, daily: purge by retention (log events 14 days, metrics 14 days, resolved findings 90 days,
digests 180 days, audit 365 days, revoked hosts 30 days, used/expired enrollment codes 7 days),
`PRAGMA quick_check`, WAL checkpoint, VACUUM when worthwhile, an online SQLite backup in
`/var/lib/vigicortex/backups` (0600, last 7 kept). Per-host caps on stored log rows. The hub
checks itself (disk, feed freshness, database integrity, operator password, notification
channel) and reports problems as findings.

Client: no raw log is ever stored or sent; state is a small JSON of cursors, pruned of files that
disappeared; if the state cannot be saved (full `/var`), the run ends cleanly and retries; the agent reports its own hygiene problems (running as root, world-readable token,
writable program file, Docker group membership, clock skew); `vc-agent uninstall` removes
everything.

## Configuration reference

The hub is configured **only through environment variables** (`/etc/vigicortex-hub/hub.env`); the
repository contains no site-specific value. See [deploy/hub.env.example](deploy/hub.env.example)
for every variable with its default. Most used:

| variable | default | |
|---|---|---|
| `VC_INGEST_BIND` / `VC_INGEST_PORT` | `127.0.0.1` / `8780` | client listener |
| `VC_ADMIN_BIND` / `VC_ADMIN_PORT` | `127.0.0.1` / `8781` | portal + API listener |
| `VC_PUBLIC_URL` | | admin URL used in links and Origin checks |
| `VC_TLS_CERT` / `VC_TLS_KEY` | | serve TLS directly |
| `VC_TRUSTED_PROXIES` | | proxies allowed to set `X-Forwarded-For` |
| `VC_INGEST_ALLOW_CIDRS` | | networks allowed on the ingest listener |
| `VC_DEBIAN_SUITES` | `bullseye,bookworm,trixie` | |
| `VC_UBUNTU_CODENAMES` | `focal,jammy,noble` | |
| `VC_NOTIFY_MIN_SEVERITY` | `high` | `info`…`critical` |
| `VC_STALE_AFTER_MIN` | `45` | silent-host threshold |
| `VC_FEED_REFRESH_HOURS` | `6` | vulnerability feed refresh (conditional download); a failing feed is retried every 30 min |
| `VC_DATA_DIR` | `/var/lib/vigicortex` | |

Hub administration on the hub VM: `sudo vigicortex-hub {check|set-password|user|token|tokens|token-revoke|enroll-code|feeds-sync|cycle|daily|notify-test}`.

## Uninstall

* Client: `sudo vc-agent uninstall [--purge-user]` (or `vc-deploy uninstall`), then revoke the
  host in the portal or with `vcctl revoke <name>`.
* Hub: `sudo systemctl disable --now vigicortex-hub`, then remove `/opt/vigicortex-hub`,
  `/etc/vigicortex-hub`, `/var/lib/vigicortex`, `/etc/systemd/system/vigicortex-hub.service`,
  `/usr/local/bin/{vigicortex-hub,vcctl}` and the `vc-hub` user.

## Development

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest
```

The test suite needs no network: it runs the real agent against a real ingest listener, fake
`journalctl`/`ssh`/Docker daemons, the cleanup script in a sandboxed tree, CVE fixtures, and
compares version ordering with the real `dpkg` when available. A test also fails if an IP
address, mail address, secret or owner-specific name appears in the repository.
See [CONTRIBUTING.md](CONTRIBUTING.md).

## Documentation map

| file | |
|---|---|
| [docs/SPEC.md](docs/SPEC.md) | requirements (functional, non-functional, security) |
| [docs/AUDIT.md](docs/AUDIT.md) | every requirement mapped to code and tests, with known limits |
| [docs/DESIGN.md](docs/DESIGN.md) | architecture, data model, CVE matching, log pipeline |
| [docs/AGENT.md](docs/AGENT.md) | connecting Hermes or another AI agent: agent-first alerts |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | running the hub: backups, restore, upgrades, troubleshooting |
| [docs/MIGRATION.md](docs/MIGRATION.md) | from v1 to v2, step by step |
| [SECURITY.md](SECURITY.md) | threat model and reporting vulnerabilities |
| [README.fr.md](README.fr.md) | guide de démarrage en français |

## License

MIT, see [LICENSE](LICENSE).
