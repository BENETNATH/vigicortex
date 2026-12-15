# Security

Security is VigiCortex's first requirement. This document states what the design protects
against, how, and what it does not cover.

## Reporting a vulnerability

Please do not open a public issue. Use the repository's private vulnerability reporting
("Security" tab → "Report a vulnerability") with a description and, if possible, a reproduction.

## Assets and trust boundaries

| asset | where | protection |
|---|---|---|
| your machines (clients) | fleet | the hub has **no way** to act on them |
| the hub database (inventory, findings) | hub, `/var/lib/vigicortex` (0700) | dedicated user, hardened unit, hostile-input handling |
| portal accounts | hub database (0600): scrypt hashes, roles, TOTP secrets, recovery codes as SHA-256; sessions stored as SHA-256 of the cookie | optional or required 2FA (app or e-mail); lockout after 5 failures / 10 min per address; 5 codes per sign-in; 12 h idle / 7 d max sessions |
| API tokens, client tokens | hub stores SHA-256 only; clients keep theirs in `/etc/vigicortex/token` (0640 root:vigicortex) | revocable, scoped, machine-bound (clients) |
| enrollment codes | hub stores SHA-256 only | single use, 15 min default, bound to a host name, lockout |
| your SSH credentials, admin deploy token | wherever you run `vc-deploy` (the hub or your computer), only during a run | password in a private tmpfs file deleted at exit; never stored by the hub service; never in argv/env |
| deploy signing key | your computer only (`setup-key` is refused on the hub) | required for upgrades through the restricted key |

Three boundaries: client → hub (ingest listener), operator/agent → hub (admin listener),
operator → clients (SSH, out of band; from the hub or from your computer through the hub as a jump host).

## Threats and answers

### A compromised hub

* There is no hub→client channel. Clients only ever *send*; the answer they read is parsed
  through a whitelist of typed fields (`ok`, `want_inventory`, `interval`, `server_time`, and the
  token at enrollment) and nothing in it is executed, fetched or used as a path.
* The hub holds no SSH key, no password and no credential for any client.
* Agent code is shipped from **your** checkout by `vc-deploy`. The hub never serves code. There is
  no auto-update. Through the optional restricted key, an upgrade must carry an `ssh-keygen`
  Ed25519 signature from your signing key, verified on the client against
  `/etc/vigicortex/allowed_signers`.
* Worst case: an attacker on the hub reads your inventory and findings, hides or invents alerts.
  They cannot reach your machines through VigiCortex.

### A compromised client

* Ingest is a separate listener that serves `/api/v1/enroll`, `/api/v1/report` and `/healthz`
  only. The portal and API listen elsewhere and need not be reachable from client networks.
* Reports are validated by a strict schema: every field typed, pattern-checked and size-capped
  (20 000 packages, 300 log events, 200 ports/containers…), body capped (4 MiB, also after gzip
  decompression), unknown fields dropped. Invalid → rejected whole.
* Writes are scoped to the host identified by the token; a client cannot write for another host.
* Rate limits per host and per source address; token-failure lockout; per-host cap on stored log
  rows.
* Client data is never used to build file paths, shell commands or SQL (parameterised queries
  only), and is autoescaped in HTML.
* Log rules are scoped by source: a container printing `Failed password for root` does not raise
  SSH findings.
* A client token used from a machine other than the one enrolled is refused and raises a critical
  `security:token-reuse` finding. Revocation is immediate (portal, `vcctl revoke`).

### Network attacker

* The hub refuses to bind a non-loopback address without TLS (`VC_ALLOW_INSECURE_HTTP=1` exists
  for tests only). Clients refuse plain `http://` except to loopback, and can pin a private CA.
* Behind a reverse proxy, `X-Forwarded-For` is honoured only from `VC_TRUSTED_PROXIES`;
  `VC_ADMIN_ALLOW_CIDRS` is checked on that forwarded address, and a plain-HTTP portal
  (`VC_ADMIN_TLS=0`) accepts connections only from the declared proxy and loopback.
* Password checks (scrypt, 32 MB each) run at most two at a time and their memory is returned to
  the system, so a burst of sign-in attempts cannot exhaust the hub's memory (`MemoryMax=512M`).
* Lockout and rate-limit tables are bounded without ever being reset: under address spraying,
  the entries with the fewest failures are dropped first.
* `VC_INGEST_ALLOW_CIDRS` restricts which networks can talk to ingest (fails closed on bad input).

### Web attacker against the portal

* Portal accounts with roles (viewer / operator / admin) checked on every request; login form,
  session cookie `__Host-vc_session` (HttpOnly, Secure, SameSite=Lax) whose value is never stored
  (SHA-256 only); sessions end on sign-out, idle timeout, password change, disabling; the last
  enabled admin cannot be removed. Same scrypt cost and timing whether the account exists or not.
* Two-factor authentication: TOTP (RFC 6238, ±30 s, each code accepted once) or e-mailed 6-digit
  code (10 min); second step bound to a 10-minute `Path=/login` cookie, 5 tries; setting it up,
  changing it or new recovery codes require the password again; enabling it closes the user's
  other sessions; basic auth refused for 2FA accounts; `VC_REQUIRE_2FA=1` confines accounts
  without it to setting it up.
* CSP `default-src 'none'`, scripts and styles from the hub only (no inline script or style),
  `frame-ancestors 'none'`, `nosniff`, `Referrer-Policy: same-origin`, HSTS over HTTPS.
* State-changing calls made by an account require the `X-VC-CSRF: 1` header (a cross-site form
  cannot set it) and reject cross-site `Sec-Fetch-Site` / `Origin`; the login form rejects
  cross-site posts (no login CSRF); the post-login redirect only accepts local paths.
* Jinja2 autoescaping everywhere; no unauthenticated OpenAPI schema or docs page.

### Prompt injection through logs

Log lines are attacker-controllable text. Control and bidirectional-override characters are
stripped, lengths capped, fields carrying client text are named `untrusted_*`, and API responses
carry an `X-VC-Untrusted` notice. An `agent`-scope token can add notes and digests but can never
ack, mute, resolve or re-grade a finding: a manipulated agent cannot silence an alert. With
agent-first alerts, the agent's message is delivered with a facts block it cannot edit, at the
priority of the most severe finding it covers, and any finding it does not cover within the grace
period (5 min critical, 15 min otherwise) is sent raw by the hub; agent messages are rate limited.

### Privilege on the clients

* The agent runs as `vigicortex` (no shell, no home) in a hardened systemd unit: no capabilities,
  `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, private `/tmp` and devices, syscall
  filter, address families limited to UNIX/IPv4/IPv6, 64 MB memory and 25 % CPU caps.
* It reads logs through the `adm` and `systemd-journal` groups. Docker access is opt-in: the
  `docker` group is root-equivalent and is reported as a hygiene finding; prefer a read-only
  docker-socket-proxy — one ships with the agent: `vc-agent install --docker-proxy` installs
  `vigicortex-docker-proxy.service`: GET only on a fixed allow-list of paths and query
  parameters (no `follow`), at most 4 clients at a time, answers streamed and capped at 8 MiB,
  running as its own system user `vc-docker-proxy`, the sole member of the `docker` group. What it relays is still
  sensitive: container details carry their environment variables (often secrets) and their
  logs. So it has no TCP port, which every local user and any container on the host network
  could reach: it serves the unix socket `/run/vigicortex-docker-proxy/docker.sock`, mode 0660,
  group `vc-docker-proxy`, whose only other member is the agent user. Anyone added to that group
  can read every container's environment. A third-party proxy given with `--docker-endpoint
  http://127.0.0.1:PORT` has no such restriction. The agent
  itself only issues `GET` requests on an allow-list of
  Docker API paths (`/containers/json`, `/containers/<id>/json`, `/containers/<id>/logs`).
* The program file is root-owned and not writable by the agent; the agent checks this.

### Deployment credentials

* `vc-deploy` can run on the hub or on your computer. On the hub, the password you type exists
  there during the run: an attacker who already controls the hub at that moment could capture it,
  exactly as with any `sudo` you type on the hub. Never use `ssh -A` to the hub (vc-deploy warns),
  and `vc-deploy setup-key` refuses to run on the hub. From your computer with `--jump <hub>`, the
  hub only relays encrypted SSH and sees neither password nor keys.
* With `--ask-pass` the password is typed once, written to
  a 0600 file in a 0700 directory under `/dev/shm`, given to `ssh` through an `SSH_ASKPASS` helper
  that answers password prompts only (never host-key questions), and passed to `sudo -S` on stdin.
  It never appears on a command line or in the environment, and is deleted at exit, including
  when the run is interrupted (Ctrl-C), killed (SIGTERM, SIGQUIT) or loses its terminal (SIGHUP, a
  dropped SSH session to the hub). Only SIGKILL or a power loss can leave it, in RAM, until the
  next reboot.
* Unknown host keys are refused unless `--accept-new-host-keys`.
* Enrollment codes travel to clients in a 0600 file, not on a command line.
* The restricted key is forced to one helper (`restrict`, optional `from=`), and sudoers allows
  that helper with four fixed arguments only.

### Audit

Every state change made by an account, an API token or the CLI (sign-ins, accounts, enrollment
codes, tokens, revocations, finding actions, watches, digests) is recorded in the `audit` table (kept 365 days)
and shown on the Status page.

## Out of scope / known limits

* A root-level compromise of a client can make that client lie about itself (inventory, logs).
  It cannot affect other clients or the hub beyond its own records.
* Availability under a determined denial-of-service on the ingest listener is bounded by rate
  limits but not guaranteed; put ingest behind your normal network filtering.
* The TOTP secrets are stored in the hub database (0600, owned by the service user) so that the
  hub can check codes: whoever reads that database can generate app codes for that account (but
  still needs the password). E-mail codes are as safe as the mailbox. Keep the admin listener on
  a management network, behind an SSH tunnel or a reverse proxy restricted to your workstations.
* "Add a host" in the portal downloads the agent from the hub: an attacker who controls the hub
  at that moment could serve a modified agent with matching fingerprints. It is the same trust as
  running `vc-deploy` on the hub; for the strictest setup, deploy from your own checkout
  (`vc-deploy --jump`). Installed agents never fetch code from the hub.
* The hub trusts the Debian and Ubuntu feeds it downloads over HTTPS.
