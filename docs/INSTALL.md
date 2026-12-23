# Installation

This guide covers installing the hub, adding machines, and removing everything. Day-to-day use is
in [USAGE.md](USAGE.md); backups and upgrades are in [OPERATIONS.md](OPERATIONS.md).

## Requirements

| | |
|---|---|
| Hub | Debian 12+ or Ubuntu 22.04+ (any Linux with systemd should work), Python 3.10 or newer, about 256 MB of RAM, `openssl`. Outbound HTTPS to `security-tracker.debian.org` and `security-metadata.canonical.com`, and to PyPI during installation. |
| Clients | Debian 11, 12, 13 or Ubuntu 20.04, 22.04, 24.04, with systemd and Python 3.8+ (already installed). Outbound HTTPS to the hub. Nothing listens on the client. |
| Where you run `vc-deploy` | the hub itself, or your own computer (Python 3.8+, OpenSSH client, a checkout of this repository) |

## Install the hub

Pick the layout that matches your network.

### Layout A: internal network, no DNS (the common case)

The hub and the machines share an internal network, nothing is reachable from the Internet, and
you log in over SSH. The hub serves TLS itself with a private CA created for its IP address,
clients pin that CA, and the portal stays on `127.0.0.1`, reached through an SSH tunnel. No
reverse proxy and no DNS name are needed.

On the hub VM (`192.0.2.10` stands for its address):

```bash
git clone https://github.com/BENETNATH/vigicortex.git && cd vigicortex
sudo ./deploy/install-hub.sh --preflight --tls-ip 192.0.2.10   # checks only
sudo ./deploy/install-hub.sh --tls-ip 192.0.2.10
```

Besides the hub itself, this:

- creates the private CA in `/etc/vigicortex-hub/tls/` (`ca.key` is readable by root only and
  stays on the hub) and a certificate for `192.0.2.10`, `127.0.0.1` and `localhost`, valid five
  years. `deploy/make-tls.sh --renew` renews it with the same CA, so clients need nothing; the
  hub raises a finding 30 days before it expires;
- opens the client listener on `0.0.0.0:8780`, restricted to the hub's subnet
  (`VC_INGEST_ALLOW_CIDRS`), and keeps the portal on `127.0.0.1:8781`;
- writes `/etc/vigicortex-hub/deploy.env` and `/etc/vigicortex-hub/ca.pem` (neither is secret),
  so that `vc-deploy` run on the hub needs no extra settings.

Allow TCP 8780 from the clients to the hub on your firewall. To open the portal from your
computer:

```bash
ssh -L 8781:127.0.0.1:8781 you@192.0.2.10
# then browse to https://127.0.0.1:8781 and accept the private certificate once
```

### Layout B: public names behind a reverse proxy

Run `sudo ./deploy/install-hub.sh` without `--tls-ip`. Both listeners stay on loopback; put a TLS
reverse proxy in front, with one name for the clients and one for you, each restricted by source
address (see [deploy/Caddyfile.example](../deploy/Caddyfile.example)), and set
`VC_TRUSTED_PROXIES=127.0.0.1`.

### Portal behind an existing proxy (HAProxy)

If you would rather not use an SSH tunnel in layout A, publish the portal through your internal
reverse proxy under a name reachable from the internal network only. On the hub:

```bash
VC_ADMIN_BIND=0.0.0.0
VC_TRUSTED_PROXIES=<proxy address or range>
VC_ADMIN_ALLOW_CIDRS=127.0.0.1/32,<your workstation and VPN networks>
VC_PUBLIC_URL=https://<portal name>
```

How the pieces fit:

- `VC_ADMIN_ALLOW_CIDRS` lists the **users'** networks. Behind a declared proxy, the hub checks
  it against the address the proxy passes in `X-Forwarded-For`, so the portal stays closed even
  if the proxy's own rules change one day. The proxy must send that header (`option forwardfor`
  in HAProxy). If it does not, the hub logs a warning and sees every user as the proxy; listing
  the proxy itself in the allow list then hands the decision to the proxy's rules.
- Best: the proxy talks TLS to the hub and verifies the hub's certificate with its CA.
- If you cannot install the CA on the proxy, keep TLS without verification, or as a last resort
  set `VC_ADMIN_TLS=0`. The hub then accepts plain HTTP **only from the declared proxy and
  loopback**, never directly from users' machines.

`sudo vigicortex-hub check` warns about any combination that opens the portal wider than
intended. A complete example is in [deploy/haproxy.cfg.example](../deploy/haproxy.cfg.example).

### What the installer does

It starts with a preflight that changes nothing and stops on any blocking problem: Python and
venv, systemd, free space on every partition (300 MB for the program, at least 1 GB for the
data, 2 GB recommended), memory, ports 8780 and 8781, outbound HTTPS to the feeds, `openssl` and
the address given to `--tls-ip`. When the data partition is too small, it names the one with the
most room; `--data-dir /data/vigicortex` then keeps the database, feeds and backups there.

It then creates:

- the `vc-hub` user and a virtualenv in `/opt/vigicortex-hub`, with the exact dependency
  versions of `deploy/requirements.lock` (hashes checked);
- `/etc/vigicortex-hub/hub.env`, from [deploy/hub.env.example](../deploy/hub.env.example), never
  overwritten afterwards;
- the data directory `/var/lib/vigicortex` (mode 0700) and the hardened `vigicortex-hub` service;
- the first admin account (it asks for the password);
- `sudo vigicortex-update`, which pulls this checkout and reinstalls.

The script can be run again at any time and remembers its options. The hub's files live under
`/etc/vigicortex-hub`, while `/etc/vigicortex` belongs to the client agent, so the hub VM can
also monitor itself.

### After installing

1. **Notifications:** `sudoedit /etc/vigicortex-hub/hub.env` (e-mail, ntfy, Matrix or webhook),
   then `sudo systemctl restart vigicortex-hub` and `sudo vigicortex-hub notify-test`.
2. **Check:** `sudo vigicortex-hub check`, and `journalctl -u vigicortex-hub -f` to watch the
   first feed download, which starts within a minute.
3. **Admin token**, only if you will deploy from another computer:
   `sudo vigicortex-hub token --label deploy --scope admin` (shown once, stored hashed).

## Add machines

Enrollment uses single-use codes, valid 15 minutes and bound to a host name. `vc-deploy` copies
the agent from your checkout, checks each machine, and only then asks the hub for a code,
installs, and waits for the first report.

### From the hub

```bash
cd ~/vigicortex                                   # the same checkout as the hub
printf 'web1\nadmin@db1:2222\n' > hosts.txt       # [user@]host[:port], one per line, # for comments
client/vc-deploy preflight --hosts-file hosts.txt --ask-pass --accept-new-host-keys
client/vc-deploy install   --hosts-file hosts.txt --ask-pass
```

The URLs and the CA come from `/etc/vigicortex-hub/deploy.env`, and codes are taken from the
local hub with sudo. Two things to know:

- The SSH/sudo password you type is used on the hub during the run. Someone who already
  controlled the hub at that moment could capture it, exactly as when you type `sudo` there.
  Nothing is kept afterwards, including when the run is interrupted or the session drops.
- **Do not connect to the hub with `ssh -A`**: while you are logged in, root on the hub could use
  your forwarded SSH keys. `vc-deploy` warns when it sees a forwarded agent, and refuses to
  create the optional restricted keys on the hub.

### From your computer

The same commands, with the hub as an SSH jump host (it then only relays encrypted SSH and sees
neither your password nor your keys) and the admin API through a tunnel:

```bash
scp you@192.0.2.10:/etc/vigicortex-hub/ca.pem ~/vigicortex-ca.pem
ssh -N -L 8781:127.0.0.1:8781 you@192.0.2.10 &                  # admin API tunnel
export VC_ADMIN_URL=https://127.0.0.1:8781 VC_INGEST_URL=https://192.0.2.10:8780
export VC_CA=~/vigicortex-ca.pem VC_ADMIN_TOKEN=vca_...
client/vc-deploy install --hosts-file hosts.txt --ask-pass --jump you@192.0.2.10
```

In layout B, point `VC_ADMIN_URL` and `VC_INGEST_URL` at your public names; `--jump` is only
needed if the machines are not directly reachable.

### From the portal, one machine at a time

**Add a host** shows a one-time command to paste into a shell on the new machine. It needs only
`python3`: it downloads the hub's CA and the agent, checks both against SHA-256 fingerprints
written in the command, runs the preflight, installs, enrolls and checks the first report. The
hub never connects to the machine. The files come from the hub, so this trusts the hub at the
moment you install, just like running `vc-deploy` on the hub; installed agents never take
anything from it afterwards.

### What is checked before anything changes

An install is designed so that problems surface **before** anything is written or a code is
used, and so that "OK" means the machine really reports:

1. **Your side:** the admin URL, CA and token are tested once before any machine is contacted.
2. **Upload** of the agent to a private temporary directory, on the first location with at least
   2 MB free (`/tmp`, `/var/tmp`, `/dev/shm`, your home, then any writable partition).
3. **Preflight on the machine**, read-only. Any failure stops here:
   - Python 3.8+, Debian or Ubuntu, `dpkg-query`, systemd, user-management tools;
   - every partition with its free space, the ones receiving the agent marked; at least 5 MB and
     a real write test on each install location (`/usr/local/lib`, `/etc`, `/var/lib`,
     `/etc/systemd/system`);
   - the syntax of custom log sources and of the Docker endpoint;
   - the hub reached **from that machine** over TLS with the given CA, and the clock offset;
   - warnings for an existing enrollment, Docker group membership, low memory or unreadable logs.
4. **Local installation** (user, program, configuration, units). A failure here still has not
   used the code.
5. **Enrollment** (the code is consumed) and the token written.
6. **First report**, sent from inside the agent's sandbox. `OK` only once the hub accepted it;
   otherwise the reason is shown and the timer keeps retrying.

Each machine is handled on its own: one failure never stops the others, and the summary lists
them all.

### Options and other commands

- `--ask-pass` asks **once** for the SSH/sudo password used for the whole list. It is kept for
  the run in a 0600 file in a private RAM-backed directory, never on a command line or in the
  environment. Without it, your SSH agent and passwordless sudo are used.
- Unknown SSH host keys are refused unless you pass `--accept-new-host-keys`.
- `--parallel N` (default 4), `--dry-run`, `--verbose`.
- Docker: see [LOGS.md](LOGS.md#docker). `--docker-endpoint URL` points the agent at a read-only
  proxy; `--docker` adds the agent user to the `docker` group, which is root-equivalent and
  flagged on the hub.
- Custom log sources at install time: `--log name:type:value[:regex]` (see [LOGS.md](LOGS.md)).

| command | does |
|---|---|
| `vc-deploy preflight` | every install check, changes nothing, needs no admin token |
| `vc-deploy check` | self-diagnosis on each machine (Python, dpkg, readable logs, Docker, sources, permissions) |
| `vc-deploy status` | last successful report and last error |
| `vc-deploy run` | send a report now |
| `vc-deploy upgrade` | ship the agent from your checkout: tested on the machine's Python first, swapped atomically, the previous version kept as `vc-agent.prev`, then one real report |
| `vc-deploy logs` | list, add or remove custom log sources |
| `vc-deploy uninstall` | remove everything (then revoke the host in the portal) |
| `vc-deploy setup-key` | install the optional restricted key (below) |

With no host given, `upgrade`, `check`, `status` and `run` target every machine enrolled in the
hub.

### Optional restricted deploy key

For routine operations without your password, `vc-deploy setup-key --ask-pass [--from-ip CIDR]`
creates a deploy key and a signing key in `~/.config/vigicortex/` on your computer, and installs
on each machine:

- an `authorized_keys` entry forced to `/usr/local/lib/vigicortex/vc-deploy-helper` (`restrict`,
  no PTY, no forwarding, optionally `from=`);
- a sudoers file allowing only that helper, with exactly four arguments: `check`, `status`,
  `run`, `upgrade`;
- `/etc/vigicortex/allowed_signers` with your signing public key.

`vc-deploy check|status|run|upgrade --restricted` then work without a password. An upgrade
through this key is accepted only if the agent file carries a valid signature from your signing
key, so a stolen deploy key cannot install arbitrary code. Keep the signing key offline if you
can. `AllowUsers`/`AllowGroups` in `sshd_config` or directory-managed accounts may need
adjusting.

### Manual install on one machine

```bash
sudo python3 vc-agent preflight --hub https://hub.example.org [--ca-file ca.pem]   # optional
(umask 077; printf '%s\n' 'VC-XXXX-XXXX-XXXX-XXXX' > code)    # keeps the code out of ps
sudo python3 vc-agent install --hub https://hub.example.org --code-file code \
     [--ca-file ca.pem] [--docker-proxy | --docker-endpoint URL | --docker] [--log ...]
rm -f code
```

`install` always runs the preflight first. Exit codes: `0` installed and first report accepted,
`3` preflight failed (nothing changed), `4` local installation failed (code not used), `1`
enrollment refused, `5` installed but the first report failed. Codes come from the portal,
`vcctl enroll-code <hostname>`, or `sudo vigicortex-hub enroll-code --label <hostname>`.

### What ends up on a client

| path | content |
|---|---|
| `/usr/local/lib/vigicortex/vc-agent` | the agent (root-owned, 0755), linked as `/usr/local/bin/vc-agent` |
| `/etc/vigicortex/agent.conf` | configuration (root:vigicortex 0640) |
| `/etc/vigicortex/token`, `ca.pem` | client token (0640) and the pinned CA |
| `/var/lib/vigicortex-agent/state.json` | log cursors and last status (0600) |
| `vigicortex-agent.service` and `.timer` | every 15 min ± 2 min, sandboxed, capped at 64 MB and 25 % CPU |
| user `vigicortex` | no shell, groups `adm` and `systemd-journal` (and `docker` only if asked) |
| `vigicortex-docker-proxy.service` | only with `--docker-proxy`, see [LOGS.md](LOGS.md#docker) |

## Uninstall

- **Client:** `sudo vc-agent uninstall [--purge-user]` (or `vc-deploy uninstall`), then revoke
  the host in the portal or with `vcctl revoke <name>`.
- **Hub:** `sudo systemctl disable --now vigicortex-hub`, then remove `/opt/vigicortex-hub`,
  `/etc/vigicortex-hub`, `/var/lib/vigicortex` (or your `--data-dir`),
  `/etc/systemd/system/vigicortex-hub.service`, `/usr/local/bin/{vigicortex-hub,vcctl,vigicortex-update}`
  and the `vc-hub` user.
