# Migrating from v1 to v2

v2 is a rewrite with a different architecture (no Loki, no Alloy, no nginx gateway, no
hub-side enrollment service, one unprivileged agent). There is no in-place upgrade: remove v1,
install v2, re-enroll. v1 data is not imported (v2 rebuilds everything from the first reports
within 15 minutes; vulnerability feeds are downloaded again).

The v2 code lives on the `v2` branch until you have validated it; `main` keeps v1.

## 0. Before you start

* Note your v1 settings worth keeping (mail, ntfy…): they are in `/etc/vigicortex/operator.env`
  on the hub. The cleanup keeps that file and `/root/vigicortex-hub-secrets.env`.
* Have the list of client machines in a `hosts.txt` (`[user@]host[:port]`, one per line).
* On your **workstation**: `git clone -b v2 <repository-url> vigicortex-v2 && cd vigicortex-v2`.

## 1. Clean the clients

From your workstation, one password for the whole list:

```bash
client/vc-deploy cleanup-v1 --hosts-file hosts.txt --ask-pass            # dry run: lists actions
client/vc-deploy cleanup-v1 --hosts-file hosts.txt --ask-pass --apply    # does it
```

Or on one machine: `sudo deploy/cleanup/cleanup-v1.sh` (dry run), then `--apply`.

Removed on clients: the v1 systemd units (`vigicortex-collect`, `vigicortex-sync`,
`vigicortex-alloy`, … any `vigicortex-*` unit that is not a v2 unit), `/opt/vigicortex`,
`/usr/local/bin/alloy`, `/usr/local/bin/vc-genlogs`, `/var/lib/vigicortex-alloy`, v1 files in
`/etc/vigicortex` (`ca.crt`, `alloy.hcl`, `log-sources.conf`, `client-manifest.pub`, the v1
key=value `agent.conf`, …) and the v1 `vigicortex` user. Unknown files are listed, never deleted.

## 2. Clean the hub

On the hub VM, from the v2 checkout:

```bash
sudo deploy/cleanup/cleanup-v1.sh            # dry run
sudo deploy/cleanup/cleanup-v1.sh --apply    # asks you to type "yes"
```

It stops and removes the v1 Docker stack (project `vigicortex-hub`: `vc-loki`, `vc-gateway`, the
`loki-data` volume and network), all v1 timers and services (alert, analyze, collect, dashboard,
digest, disk-alert, enrollment, gateway-reconcile, report-mail, retention, sync,
vulns-data-refresh, vulns-detect…), `/opt/vigicortex`, and archives v1 data and configuration to
`/root/vigicortex-v1-backup-<date>.tar.gz` (0600) first.

Options: `--keep-data` (keep `/opt/vigicortex/hub/data` and the Loki volume), `--no-backup`,
`--prune-images` (also remove the `grafana/loki` and `nginx` images), `--keep-user`,
`--role hub|client`. If the hub VM was also a v1 client, both roles are detected and cleaned.

## 3. Install the v2 hub

```bash
sudo ./deploy/install-hub.sh --preflight   # disk, memory, ports, systemd, v1 leftovers: changes nothing
sudo ./deploy/install-hub.sh
sudoedit /etc/vigicortex/hub.env      # VC_PUBLIC_URL, notifications (copy from operator.env)
sudo systemctl restart vigicortex-hub
```

Put TLS in front (v1's nginx gateway is gone): see `deploy/Caddyfile.example`. v2 listens on
loopback `8780` (clients) and `8781` (portal/API); v1 ports 8790/8792/8794 are no longer used —
close them in your firewall.

Create the deployment token: `sudo vigicortex-hub token --label deploy --scope admin`.

## 4. Enroll the clients

From your workstation:

```bash
export VC_ADMIN_URL=https://hub-admin.example.org VC_ADMIN_TOKEN=vca_... VC_INGEST_URL=https://hub.example.org
client/vc-deploy preflight --hosts-file hosts.txt --ask-pass   # every host checked, nothing changed
client/vc-deploy install --hosts-file hosts.txt --ask-pass [--docker-endpoint http://127.0.0.1:2375]
```

The preflight blocks a host that still has v1 leftovers, lacks free space or cannot reach the
hub; fix what it reports and run it again. `install` repeats the preflight and only reports `OK`
once the host's first report has been accepted by the hub.

Re-declare the application logs you had in v1 (`log-sources.conf`) as custom sources:
`--log name:file:/var/log/app/*.log` at install, or `vc-agent logs add` on the client.

## 5. Validate

- [ ] Portal → Fleet: every host present, *last seen* < 15 min, OS/kernel correct.
- [ ] Portal → Status: Debian and Ubuntu feeds `ok`, last cycle recent, a notification channel.
- [ ] `vcctl cve <a CVE you know affects one host>` lists that host as exposed.
- [ ] `vcctl pkg 'openssl<99'` lists every host.
- [ ] A test alert: `ssh nosuchuser@<client>` a few dozen times → `ssh-auth-fail` finding.
- [ ] `client/vc-deploy check --hosts-file hosts.txt --ask-pass` all `ok`.
- [ ] The daily digest arrives the next morning.
- [ ] Once happy: delete `/root/vigicortex-v1-backup-*.tar.gz` and, if you do not reuse them,
      `/etc/vigicortex/operator.env` and `/root/vigicortex-hub-secrets.env`.

## 6. Make v2 the main line

```bash
git checkout main
git reset --hard v2          # main now equals v2 (v1 stays in history)
git push --force-with-lease origin main
```

(or merge `v2` into `main` through a pull request if you prefer to keep a merge commit).

## Rolling back

v1 stays on `main` until step 6. To go back: run `sudo vc-agent uninstall` on clients and
`sudo systemctl disable --now vigicortex-hub` on the hub, then redeploy v1 from `main` (and
restore `/opt/vigicortex/hub/data` from the backup archive if needed).
