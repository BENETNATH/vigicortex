# Operations

## Where things are (hub)

| | |
|---|---|
| program | `/opt/vigicortex-hub/venv` (wrappers `/usr/local/bin/vigicortex-hub`, `vcctl`) |
| configuration | `/etc/vigicortex-hub/hub.env` (root:vc-hub 0640); `deploy.env` and `ca.pem` (0644, not secret) |
| TLS (layout A) | `/etc/vigicortex-hub/tls/` (0750): `ca.key` root 0600, `hub.key` 0640, `ca.pem`/`hub.pem` |
| data | `/var/lib/vigicortex/vigicortex.db` (+ `-wal`), `backups/` — all 0600/0700 |
| service | `vigicortex-hub.service`, logs in `journalctl -u vigicortex-hub` |

`sudo vigicortex-hub …` loads `hub.env` and runs as `vc-hub`, so files keep the right owner.

## Routine

Nothing is required: the scheduler syncs feeds, runs the 15-minute cycle and the daily hygiene.
Useful commands:

```bash
sudo vigicortex-hub check          # configuration sanity (TLS policy, admin account, channels, e-mail TLS mode,
                                   # agent mode) and a warning for every unknown or misspelt VC_* variable
sudo vigicortex-hub feeds-sync     # force a vulnerability feed refresh now
sudo vigicortex-hub cycle          # run one analysis cycle now
sudo vigicortex-hub daily          # purge + maintenance + backup + digest now
sudo vigicortex-hub set-password [--user NAME]   # set a password; creates an admin if NAME does not exist (recovery)
sudo vigicortex-hub user list|add|passwd|role|disable|enable|delete|reset-2fa NAME [--role viewer|operator|admin]
sudo vigicortex-hub token --label NAME --scope read|agent|admin
sudo vigicortex-hub enroll-code --label HOSTNAME [--ttl MINUTES]
```

The hub reports its own problems as findings of kind `hub` (disk ≥ 90 %, a feed failing or
older than 48 h, no feed ever loaded, no notification channel, no admin account, database
integrity failure).

## Portal and TLS (internal network)

* Portal: `ssh -L 8781:127.0.0.1:8781 you@<hub>` then `https://127.0.0.1:8781`. It never listens on
  the network.
* Certificate: valid 5 years; a `hub:tls` finding appears 30 days before expiry. Renew with the same
  CA (nothing to change on clients):
  `sudo deploy/make-tls.sh --renew --ip <hub address> && sudo systemctl restart vigicortex-hub`.
  `sudo deploy/make-tls.sh --show` prints what it covers.
* Hub address changed: `--renew --ip <new address>`, update `VC_INGEST_URL` in
  `/etc/vigicortex-hub/deploy.env` and `[hub] url` in each client's `/etc/vigicortex/agent.conf`.
* A new CA (lost `ca.key`) means re-pinning every client: re-run `vc-deploy install` (the agent
  keeps its token and only takes the new `ca.pem`).

## Backups and restore

A consistent online copy is written daily to `/var/lib/vigicortex/backups/vigicortex-YYYYMMDD.db`
(last `VC_BACKUP_KEEP`, default 7). Every upgrade (`vigicortex-update`, `install-hub.sh` on an
existing hub) first writes `backups/pre-upgrade-YYYYMMDD-HHMMSS.db` (last 3 kept) and stops
before changing anything if that copy fails. Both sit on the hub's own disk: copy that directory
off the VM with your usual backup tool.

Restore:

```bash
sudo systemctl stop vigicortex-hub
sudo -u vc-hub cp /var/lib/vigicortex/backups/vigicortex-YYYYMMDD.db /var/lib/vigicortex/vigicortex.db
sudo rm -f /var/lib/vigicortex/vigicortex.db-wal /var/lib/vigicortex/vigicortex.db-shm
sudo systemctl start vigicortex-hub
```

Clients keep pushing: their state is complete again after one cycle (inventories after the
hub asks for them).

## Upgrades

* Hub: `sudo vigicortex-update`. It fetches the checkout the hub was installed from, lists the
  new commits, logs the resolved revision and checks the release tag pointing at it
  (`git verify-tag`) before moving the checkout (fast-forward only): an unsigned or invalid tag
  is a warning, and `sudo VC_REQUIRE_SIGNED_TAG=1 vigicortex-update` refuses a revision without a
  verified tag (unsigned, invalid or no tag at all). A refused revision is not applied, so the
  next run refuses it again. It then re-runs
  `install-hub.sh` with the remembered options (`/etc/vigicortex-hub/install.conf`
  for the TLS address and name, `hub.env` for the data directory): a pre-upgrade copy of the
  database is made, the dependencies are installed at the exact versions of
  `deploy/requirements.lock` (`pip --require-hashes`), configuration and data are kept, the
  database schema is migrated, the service restarted and both of its ports checked.
  To roll back: check out the previous revision, `sudo deploy/install-hub.sh`, and if the schema
  changed restore the `pre-upgrade-*.db` copy (see *Backups and restore*). Nothing new: it says
  so and stops (`--force` re-installs anyway). Other options pass through (`--dry-run`).
* Clients: `client/vc-deploy upgrade --ask-pass` on the hub: with no host given, `upgrade`,
  `check`, `status` and `run` target every host enrolled in the hub (`--enrolled`; name if it
  resolves to the address the hub sees, else that address; `--user` for the SSH user). Off the
  hub it reads the same list from the API (`VC_ADMIN_URL`, `VC_ADMIN_TOKEN`). A hosts file is only
  needed to install new machines. When a target is the machine vc-deploy runs on (the hub
  monitoring itself), the commands run locally, without SSH. An address from the hub whose host
  key you accepted under the machine's name is checked against that key (`HostKeyAlias`).
  Or with the restricted
  key `client/vc-deploy upgrade --hosts-file hosts.txt --restricted` (signed).

### Versions

The version lives in three literals — `vigicortex/__init__.py` (canonical: the hub, the banner
and `vigicortex-update` read it), `pyproject.toml` and `client/vc-agent` — and a sync test keeps
them aligned. Bump with `scripts/bump.sh X.Y.Z`: it rewrites the three, proves them in sync, and
never commits; then commit the three files and tag `vX.Y.Z` (signed: `git tag -s`, required by
`VC_REQUIRE_SIGNED_TAG=1`).

`vc-deploy upgrade` (standard path) proves what it deployed: each host's agent reports its own
version in its status, and the host fails when that version differs from the shipped one or is
missing — `vc-agent.prev` is kept either way. The Fleet page has an **Agent** column; a version
different from the hub's is flagged (run `client/vc-deploy upgrade` on that host).

## E-mail notifications

`sudo vigicortex-hub notify-test` prints, per channel, OK or the reason of the failure.

| reason | fix |
|---|---|
| server certificate not trusted (self-signed / internal CA) | put the mail server's CA in a PEM file and set `VC_SMTP_CA_FILE`; to see the certificate: `openssl s_client -connect HOST:587 -starttls smtp -servername HOST </dev/null 2>/dev/null \| openssl x509 -noout -subject -issuer -ext subjectAltName` |
| hostname mismatch | set `VC_SMTP_HOST` to a name listed in the certificate (not an IP or an alias) |
| login refused | `VC_SMTP_USER` / `VC_SMTP_PASSWORD` |
| no STARTTLS on this port | port 465 means implicit TLS; 587 means STARTTLS |

Other tools' switches such as `MAIL_USE_TLS` are not needed: VigiCortex always uses TLS (STARTTLS,
or implicit TLS on 465), and `check` lists any `VC_*` variable it does not know.
`VC_SMTP_TLS_VERIFY=0` (no certificate check) exists as a last resort; `check` warns while it is set.

## Hosts

* Rename or rebuild a machine: revoke the old host (`vcctl revoke NAME` or portal), uninstall the
  agent, enroll again. A revoked name can be re-enrolled immediately.
* `security:token-reuse` finding: the token was used from another machine (cloned VM image, or
  stolen token). Revoke the host, investigate, re-enroll.
* `security:machine-id-absent` finding: the agent could not report any machine identity (no
  machine-id, typical for containers), so its token is not bound to hardware.
  Resolves by itself once an identity appears; a report that stops carrying an identity on a
  bound host is refused. If the machine will never have one, revoke it and re-enroll from the
  real machine.
* `host:silent`: no report for longer than `VC_STALE_AFTER_MIN`. On the client:
  `vc-agent status`, `systemctl list-timers vigicortex-agent.timer`,
  `journalctl -u vigicortex-agent -n 50`.

## Install results (`vc-agent install` / `vc-deploy install`)

| exit | meaning | what was changed |
|---|---|---|
| 0 | installed, enrolled, first report accepted | everything |
| 3 | preflight failed (space, write test, OS, systemd, hub unreachable, bad option) | nothing; the code was not used |
| 4 | local installation failed before enrollment | partial files (`vc-agent uninstall` cleans); the code was not used |
| 1 | the hub refused the enrollment (expired/used code, name already enrolled) | local files only |
| 5 | installed and enrolled, but the first report failed | everything; the timer retries every 15 min |

`vc-deploy preflight` runs the checks of exit code 3 on a whole list without changing anything.

## Disk space

| where | guard |
|---|---|
| client install | all partitions listed (warning ≥ 90 %), install targets marked; ≥ 5 MB and a write test on each install location; temp upload in the first place with ≥ 2 MB among `/tmp`, `/var/tmp`, `/dev/shm`, home, then any writable partition |
| client runtime | partitions reported every cycle (findings at 90 % / 95 %); a full `/var` makes the run stop cleanly and retry |
| hub install | all partitions listed (program/data marked, warning ≥ 90 %); 300 MB for the program, ≥ 1 GB (2 GB recommended) for the data directory |
| hub feeds | refused below 512 MB free (previous data kept, `hub:feed:*` finding); downloaded into the data directory |
| hub backups | skipped if the disk cannot hold one more copy (`hub:backup` finding); no half-written file left |
| hub data disk | `hub:disk` finding at 90 % (high at 95 %) |

## Troubleshooting a client

```bash
vc-agent status                         # last success / last error
sudo -u vigicortex vc-agent check       # diagnostics as the agent user
sudo -u vigicortex vc-agent run --dry-run | less   # exactly what would be sent
sudo vc-agent logs test <source>        # what a custom log source produces
```

| symptom | cause |
|---|---|
| `HTTP 401` | token revoked or wrong; re-enroll |
| `HTTP 403 machine identity mismatch` | `/etc/machine-id` changed (clone) — revoke and re-enroll |
| `HTTP 429` | rate limited (more than 30 reports/hour) |
| `certificate verify failed` | pin the CA: `--ca-file` at install, or `[hub] ca = /etc/vigicortex/ca.pem` |
| no system logs | agent user not in `adm` / `systemd-journal` (re-run install) |
| Docker listed but no logs | `docker = off`, no usable socket or proxy (with `--docker-proxy`: `systemctl status vigicortex-docker-proxy`), or container log driver `none` |
| custom file not read | path under `/home` (hidden by the sandbox) or not readable by `vigicortex` |

## Tuning

Retention, thresholds and channels are environment variables (see
[deploy/hub.env.example](../deploy/hub.env.example)); restart the service after a change.
Client collection settings live in `/etc/vigicortex/agent.conf` on each client and take effect at
the next run.

## API tokens

`sudo vigicortex-hub tokens` lists them (label, scope, last use; never the value).
`sudo vigicortex-hub token-revoke <label>` revokes them. Revoke a token as soon as it is no longer
used (e.g. an old `deploy` token: deployments from the hub need none).

## Portal port and plain HTTP behind a proxy

`VC_ADMIN_PORT` sets the portal port. Below 1024 (e.g. 80), re-run the installer
(`sudo vigicortex-update --force`): it adds a systemd drop-in granting only
`CAP_NET_BIND_SERVICE`; `vigicortex-hub serve` refuses to start with a clear message otherwise.
A proxy that terminates HTTPS and talks HTTP to the hub: `VC_ADMIN_TLS=0` (the ingest listener
keeps TLS). Set `VC_TRUSTED_PROXIES=<proxy>`: in plain HTTP the hub then accepts connections
**only from that proxy and loopback** (anyone else gets 403, even from an allowed network), and
refuses to start without it (or, for older configurations, without a narrow
`VC_ADMIN_ALLOW_CIDRS` that lists the proxy). `VC_ADMIN_ALLOW_CIDRS` lists the users' networks
and `127.0.0.1/32`; behind a declared proxy it is checked against the address the proxy gives in
`X-Forwarded-For` (`option forwardfor` in HAProxy: without it the hub logs a warning and every user
shares the proxy's address, lockouts included). Listing the proxy's own address there means
"whoever the proxy lets through". Set `VC_PUBLIC_URL=https://<name>` so cookies stay `Secure`.
Local tools (`vcctl`, the AI agent) then use `http://127.0.0.1:<port>`. `sudo vigicortex-hub check`
prints a warning for any setting that opens the portal wider than this (to the clients' networks,
to a whole network in plain HTTP, or with an empty allow list).

## Watching the hub itself

The hub reports everything except its own death. Set `VC_HEARTBEAT_URL` to the "push" URL of an
external check (Healthchecks `https://hc-ping.com/<uuid>`, Uptime Kuma push monitor, Gatus external
endpoint…), with a period of `VC_CYCLE_SECONDS` (15 min) and some grace: the hub calls it (GET,
HTTPS) after every successful cycle; when the calls stop, the external service alerts you. A
failed call is only logged (the missing call is the alert). If either listener dies, the process
exits and systemd restarts it (`Restart=on-failure`), so `systemctl status` never shows a hub that
is up without accepting reports.

## Portal accounts

Managed on the *Accounts* page (admins) or with `sudo vigicortex-hub user ...`. Roles: viewer
(read), operator (+ acknowledge, mute, resolve, notes, add hosts, standing queries), admin
(+ accounts, API tokens, host revocation). The first admin is created at install.
Nobody can sign in any more: `sudo vigicortex-hub set-password --user <name>` on the hub.
Two-factor authentication: each user sets it up in *My account* (app or e-mail). Required for
everyone with `VC_REQUIRE_2FA=1`. Lost phone or mailbox, no recovery code left: an admin clicks
*Reset 2FA* on the *Accounts* page, or `sudo vigicortex-hub user reset-2fa <name>` on the hub.

## Log rules

The hub's log rules are listed in `vigicortex/logs.py` (`RULE_IDS`). Switch off the ones that do
not fit your fleet with `VC_LOG_RULES_OFF=id1,id2` in `hub.env` (e.g. `web-4xx` on a fleet of
public web servers); their findings close at the next cycle. `vigicortex-hub check` lists them
and flags unknown ids. Directory logins (SSSD, LDAP, Kerberos) are handled out of the box:
`pam_unix` "authentication failure" lines written before a successful directory login are not
counted as failures.
