# Migrating from v1 to v2

v2 is a rewrite with a different architecture (no Loki, no Alloy, no nginx gateway, no
hub-side enrollment service, one unprivileged agent). There is no in-place upgrade: remove v1,
install v2, re-enroll. v1 data is not imported (v2 rebuilds everything from the first reports
within 15 minutes; vulnerability feeds are downloaded again).

The v2 code lives on the `v2` branch until you have validated it; `main` keeps v1.

This guide follows the usual layout: hub and clients on the same internal network, outbound
Internet only, no DNS names, you log in with SSH and **do everything from the hub**.
`192.0.2.10` stands for the hub's internal address. (Running the client steps from your own
computer instead is described in the README, "Enroll clients".)

## 0. Prepare (on the hub)

```bash
ssh you@192.0.2.10                 # plain ssh, NOT ssh -A
git clone -b v2 <repository-url> vigicortex-v2 && cd vigicortex-v2
nano hosts.txt                     # one client per line: web1  or  you@db1:2222
                                   # add the hub's own address too if it must be monitored
```

Your v1 notification settings (e-mail, Matrix, ntfy) are in `/opt/vigicortex/hub/alert.env`; the hub
cleanup (step 2) shows their v2 names and saves the values in its backup archive.

## 1. Clean the clients

```bash
client/vc-deploy cleanup-v1 --hosts-file hosts.txt --ask-pass --accept-new-host-keys          # dry run
client/vc-deploy cleanup-v1 --hosts-file hosts.txt --ask-pass --accept-new-host-keys --apply  # do it
```

The SSH/sudo password is asked once for the whole list. `--accept-new-host-keys` is needed the
first time the hub connects to each client (it records their SSH host keys; later runs check them).

Removed on clients: the v1 systemd units (`vigicortex-collect`, `vigicortex-sync`,
`vigicortex-alloy`, … any `vigicortex-*` unit that is not a v2 unit), `/opt/vigicortex`,
`/usr/local/bin/alloy`, `/usr/local/bin/vc-genlogs`, `/var/lib/vigicortex-alloy`, v1 files in
`/etc/vigicortex` (`ca.crt`, `alloy.hcl`, `log-sources.conf`, `client-manifest.pub`, the v1
key=value `agent.conf`, fingerprints, sync state, install logs…) and the v1 `vigicortex` user. The
v1 client files are archived first in `/root/vigicortex-v1-client-config-<date>.tar.gz`, and your v1
custom log sources (`log-sources.conf`) are printed with their v2 `--log` equivalent. Unknown files
are listed, never deleted.

If the hub VM is in `hosts.txt`, only its v1 *client* parts are cleaned at this step; its hub parts
(Docker stack, data, hub timers) are protected and cleaned at step 2, after a backup.

## 2. Clean the hub

```bash
sudo deploy/cleanup/cleanup-v1.sh            # dry run
sudo deploy/cleanup/cleanup-v1.sh --apply    # asks you to type "yes"
```

The dry run also lists which v1 notification settings you had (names only — e-mail, Matrix,
ntfy, from `/opt/vigicortex/hub/alert.env`) with their v2 names; the values go into the backup
archive and can be read back with
`sudo tar xOzf /root/vigicortex-v1-backup-<date>.tar.gz opt/vigicortex/hub/alert.env`.

It stops and removes the v1 Docker stack (project `vigicortex-hub`: `vc-loki`, `vc-gateway`, the
`loki-data` volume and network), all v1 timers and services, `/opt/vigicortex`, and archives v1
data and configuration to `/root/vigicortex-v1-backup-<date>.tar.gz` (0600) first.
Options: `--keep-data`, `--no-backup`, `--prune-images`, `--keep-user`, `--role hub|client`.
If the hub was also a v1 client, both roles are cleaned.

## 3. Install the v2 hub

```bash
sudo ./deploy/install-hub.sh --preflight --tls-ip 192.0.2.10   # checks only, changes nothing
sudo ./deploy/install-hub.sh --tls-ip 192.0.2.10               # asks for the portal password
# /var too small? the preflight suggests a partition: add e.g.  --data-dir /data/vigicortex
sudo tar xOzf /root/vigicortex-v1-backup-*.tar.gz opt/vigicortex/hub/alert.env   # your v1 settings
sudoedit /etc/vigicortex-hub/hub.env      # notifications, with the v2 names shown by the dry run
sudo systemctl restart vigicortex-hub
sudo vigicortex-hub check
sudo vigicortex-hub notify-test           # a test message on each channel: OK / FAILED
```

`--tls-ip` creates a private CA and a certificate for that address (no DNS, no Let's Encrypt
needed), serves TLS on port 8780 for the clients (only from the hub's subnet), keeps the portal on
`127.0.0.1:8781`, and writes `/etc/vigicortex-hub/deploy.env` for `vc-deploy`.
**Open TCP 8780 from the clients to the hub** on your internal firewall. v1 ports 8790/8792/8794
are no longer used.

## 4. Enroll the clients

```bash
client/vc-deploy preflight --hosts-file hosts.txt --ask-pass   # every host checked, nothing changed
client/vc-deploy install   --hosts-file hosts.txt --ask-pass   # installs, enrolls, checks the 1st report
```

On the hub no token is needed: `vc-deploy` gets one single-use enrollment code per host from the
local hub (`sudo vigicortex-hub enroll-code`, same password).

The preflight blocks a host that still has v1 leftovers, lacks space, cannot write its install
locations or cannot reach `https://192.0.2.10:8780`; fix what it says and run it again. A host is
only reported `OK` once its first report has been accepted.

Re-declare the application logs you had in v1 (`log-sources.conf`) as custom sources:
`--log name:file:/var/log/app/*.log` at install, or `sudo vc-agent logs add` on the client.

## 5. Validate

Portal, from your own computer:

```bash
ssh -L 8781:127.0.0.1:8781 you@192.0.2.10
# open https://127.0.0.1:8781 (accept the private certificate once), log in as admin
```

- [ ] Fleet: every host present, *last seen* < 15 min, OS and kernel correct.
- [ ] Status: Debian and Ubuntu feeds `ok` (the first download takes a few minutes), a
      notification channel listed.
- [ ] On the hub: `sudo vigicortex-hub token --label me --scope read`, then
      `export VC_URL=https://127.0.0.1:8781 VC_CA=/etc/vigicortex-hub/ca.pem VC_TOKEN=vca_...`, then `vcctl pkg 'openssl<99'` lists every host and `vcctl cve <a CVE you know>` the exposed ones.
- [ ] A test alert: about thirty failed `ssh nosuchuser@<client>` → an `ssh-auth-fail` finding.
- [ ] `client/vc-deploy check --hosts-file hosts.txt --ask-pass`: everything `ok`.
- [ ] The daily digest arrives the next morning.
- [ ] Then delete `/root/vigicortex-v1-backup-*.tar.gz` and, if you no longer need them,
      `/etc/vigicortex/operator.env` and `/root/vigicortex-hub-secrets.env`.

## 6. Make v2 the main line

```bash
git checkout main && git reset --hard v2 && git push --force-with-lease origin main
```

(or merge `v2` into `main` through a pull request to keep a merge commit).

## Rolling back

v1 stays on `main` until step 6: run `sudo vc-agent uninstall` on clients and
`sudo systemctl disable --now vigicortex-hub` on the hub, then redeploy v1 from `main`
(restore `/opt/vigicortex/hub/data` from the backup archive if needed).
