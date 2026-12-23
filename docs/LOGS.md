# Log sources

The agent reads logs locally and sends only a reduced view: each line becomes a template with a
counter, up to five source addresses and one sample line, for example
`Failed password for <u> from <ip> port <n> ssh2` × 40. Routine informational lines are dropped
on the machine. Errors, warnings, security-related programs (sshd, sudo, su, login, useradd,
pkexec, fail2ban…) and web probes are kept. Raw logs never leave the machine.

## What is collected without configuration

1. **System logs.** The systemd journal, read from a saved cursor. Without a journal, the classic
   files `/var/log/auth.log`, `syslog` and `kern.log` (and `messages`/`secure` when present),
   followed across rotation and truncation.
2. **Docker containers**, when the agent can reach Docker (see [below](#docker)): every container
   the daemon knows, running or stopped, with its state, health and restart count, and its new
   log lines since the last run.
Web access lines in the nginx/apache combined format are recognised in any of these sources (a
container's output, a file source…). Normal requests are counted as
`HTTP <METHOD> status=<code>`, so a flood of 404s becomes one counter, while suspicious requests
keep their path for the web-probe rule.

## Custom sources

For applications that log to their own files, to a specific journal unit, or from specific
containers. Sources are declared on the machine itself, in `/etc/vigicortex/agent.conf`:

```ini
[log:myapp]
type = file
path = /var/log/myapp/*.log     ; absolute path, globs allowed
all = true                      ; send every line as a template, not only errors and warnings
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

The same with the CLI, on the machine:

```bash
sudo vc-agent logs add myapp --type file --path '/var/log/myapp/*.log' --all
sudo vc-agent logs add api --type journal --unit api.service --match 'ERROR|denied'
vc-agent logs list
sudo vc-agent logs test myapp     # shows the templates it would send; sends nothing
sudo vc-agent logs remove myapp
```

Or from the hub, for installed machines (same `name:type:value[:regex]` format as `--log`):

```bash
client/vc-deploy logs HOST... --ask-pass --log 'myapp:file:/var/log/myapp/*.log'
client/vc-deploy logs HOST... --ask-pass --remove-log myapp
client/vc-deploy logs HOST... --ask-pass          # list
```

The *Add a log source* form on a host's page in the portal writes these commands for you.

Two things to keep in mind:

- Custom sources are local configuration on purpose: the hub cannot add or change them, because
  a compromised hub could otherwise make every agent read any file.
- The agent runs unprivileged and its sandbox hides `/home`. Keep application logs elsewhere
  (`/var/log` for instance). When it cannot read a file, it says so; `setfacl -m u:vigicortex:r FILE`
  usually fixes it.

## Docker

The agent never joins the `docker` group, which would make it root-equivalent. It reads Docker
through a read-only proxy instead:

- **Built-in proxy:** `sudo vc-agent install --docker-proxy` sets up
  `vigicortex-docker-proxy.service`. It runs as its own user, the only member of the `docker`
  group, allows a fixed list of read-only requests, and listens on
  `/run/vigicortex-docker-proxy/docker.sock` (mode 0660), which only the agent can open.
- **Your own proxy:** `--docker-endpoint http://127.0.0.1:PORT` points the agent at any other
  read-only socket proxy. Note that a loopback TCP port is reachable by every local user.
- **Docker group:** `--docker` adds the agent user to the `docker` group. It works, but it is
  root-equivalent and the hub flags it.

Containers using the `journald` log driver are read through the journal and labelled
`docker:<name>`, which also works with rootless Docker (which has no standard socket to relay).
Exclude noisy containers with `exclude_containers = name-glob, ...`.

## Collector settings

In the `[collect]` section of `/etc/vigicortex/agent.conf`:

| key | default | meaning |
|---|---|---|
| `journal` | `auto` | `off` to ignore the journal |
| `syslog_files` | `auto` | `on` to read `/var/log/*` files even with a journal, `off` never |
| `docker` | `auto` | `off`, a socket path, or a loopback `http://127.0.0.1:PORT` read-only proxy |
| `exclude_containers` | | comma-separated name globs |
| `max_lines` | `100000` | lines read per run and per source family; beyond that the agent skips to the newest lines and says so, rather than falling behind |
| `ports` | `on` | report listening ports |

## Detection rules

The hub applies fixed rules to the templates of the last hour (thresholds in brackets):

| rule | what it looks for |
|---|---|
| SSH authentication failures | failed passwords, invalid users, pre-auth disconnects (20 low, 60 medium, 300 high) |
| SSH success after brute force | a successful login from an address with 10+ failures in 24 h: **critical** |
| SSH root login | any successful login as root (medium) |
| sudo / su failures | wrong passwords, users not in sudoers (3 low, 10 medium) |
| OOM kills, segfaults, kernel faults | from the kernel log |
| Filesystem and disk I/O errors | ext4/XFS errors, I/O errors (high) |
| Failed systemd units | `Failed with result`, failed state |
| Web scanning | `../`, `/.env`, `/.git/`, `wp-login.php`, `${jndi:`… (10 low, 50 medium, 500 high) |
| HTTP 5xx / 4xx floods | from access-log counters |

On top of the rules, the hub flags error templates it has never seen before on a host, and
sudden spikes of a known template. Rules can be switched off with `VC_LOG_RULES_OFF`; the exact
patterns are in `vigicortex/logs.py`.
