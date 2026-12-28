# Install, upgrade, uninstall, backup, restore, rollback

There is no installer script yet (see [ROADMAP.md](ROADMAP.md)). To evaluate first, run the [demo](demo.md). These are the steps the reference deployment was built with, on
Ubuntu 24.04 with Docker Engine + compose plugin, ufw and rsyslog. Paths assume `/opt/netmon`.

## Install
1. **Host:** a VM with ≥ 4 vCPU, 8 GB RAM, SSD. ClickHouse ≥ 26.6 needs x86-64-v3 (AVX2); on older CPU types pin
   ClickHouse 26.3 (`akvorado/docker-compose-local.yml` does this — remove the override when the CPU allows).
   Size disk and CPU for your site with [hardware-sizing.md](hardware-sizing.md); after install, Settings → System →
   Capacity planner sizes it from measurements.
2. **Akvorado:** download the upstream quickstart bundle for `AKVORADO_VERSION` into `/opt/netmon/akvorado`
   (Akvorado's documentation, "Quick start"), then copy this repository's `akvorado/config/*` over its `config/` and
   `akvorado/docker-compose-local.yml` and `akvorado/clickhouse/netmon-memory.xml` (ClickHouse memory limit: 60 % of
   RAM) to `akvorado/docker/` and `akvorado/docker/clickhouse/`. Add `docker/docker-compose-local.yml` as the last
   `COMPOSE_FILE` entry in `akvorado/.env` and choose the IPinfo GeoIP option there. `docker compose up -d`.
3. **App:** `cp config.example.yaml app/config.yaml` and edit (networks, NAT addresses, users). Create
   `secrets/` and `keys/` (mode 700) and `data/` owned by uid 10001, and the master key in `keys/master.key`
   ([configuration.md](configuration.md#secrets-at-rest)). `cd app && docker compose up -d --build`.
4. **Schema:** `docker exec app-netmon-app-1 python -m netmon.schema | docker exec -i akvorado-clickhouse-1 clickhouse-client --multiquery`.
5. **TLS front end:** `cp .env.example .env`, set `NETMON_SITE`; `cd caddy && docker compose --env-file ../.env up -d`.
   Afterwards the monitor's FQDN can be changed in the UI (Settings → Firewalls & sites → This monitor): the root helper
   rewrites the Caddyfile site line (this monitor's IP + the FQDN, between `# BEGIN/END netmon-hosts` markers), validates
   it in a throwaway Caddy container and restarts Caddy. Notification links follow the same FQDN.
   **Certificate:** the Caddyfile uses `tls internal`, so Caddy signs the certificate with its own private CA. It is
   *not* publicly trusted: browsers warn until you trust that CA on management machines (its root certificate is
   `/data/caddy/pki/authorities/local/root.crt` in the Caddy container), or you replace `tls internal` with a
   certificate from your own CA or a public one (`tls /path/cert.pem /path/key.pem`, or remove the line for ACME
   if the name is publicly reachable).
6. **Host helpers (root):** install `host/netmon-apply-sites` to `/usr/local/sbin/`, the `.path`/`.service` units to
   `/etc/systemd/system/`, `systemctl enable --now netmon-apply-sites.path`. Add firewalls in Settings → Firewalls;
   the helper renders the NetFlow/syslog ACLs, rsyslog config and Akvorado exporter metadata.
   Optional, for the capacity planner: `host/netmon-hostinfo` to `/usr/local/sbin/`, its `.service`/`.timer` to
   `/etc/systemd/system/`, `systemctl enable --now netmon-hostinfo.timer` (writes `data/hostinfo.json`: host NICs, CPU topology, disk models,
   container limits, Kafka volume size; read-only, every 5 minutes).
   From v1.99, the helpers write `data/hostinfo.json` and `data/host-sites.status.json` with mode
   `0600` for the app (UID and GID 10001). Update the installed helpers on upgrade. Existing files
   keep their previous permissions until each helper next writes successfully. Check ownership
   and mode after that write. A custom `NETMON_HOSTINFO` destination retains the caller's ownership.
   From v2.00, use regular configuration files in trusted host directories. The site helper
   rejects symbolic links on replacement. New configuration files are private to the helper
   owner. Replacements retain the existing owner, group and read access up to mode `0644`
   (`0640` for ufw). Review existing permissions separately. If a service runs as a different
   user, verify its group can read the required files. The helper stops on custom POSIX access ACLs during replacement to avoid changing their meaning.
7. **ufw:** allow 22 and 443 from management networks only; the helper adds the per-device flow (2055, 4739, 6343) and syslog (5514) rules.
8. **Firewall side:** [opnsense-setup.md](opnsense-setup.md). Then check the Coverage page.
9. **2FA:** TOTP 2FA is optional by default (`require_2fa` is off). Enroll your own account, then click
   Settings → Users & 2FA → "Require 2FA for all users" so every user must enroll at next login.

## Upgrade
- App: `git pull` (or copy the new release), `cd app && docker compose up -d --build`, the app applies additive
  ClickHouse migrations at startup (the manual schema step stays available and is idempotent). Read [CHANGELOG.md](../CHANGELOG.md) first; releases are tagged `vX.YY` and the running version
  is shown in the top bar and at `/netmon/healthz`.
- Akvorado: follow Akvorado's documented upgrade (download `docker-compose-upgrade.tar.gz` for the new version, review
  the `.dist` diffs, keep the local overrides, `docker compose pull`, stop the orchestrator, `docker compose up --wait`).
- After changing `akvorado/docker-compose-local.yml` or `akvorado/clickhouse/netmon-memory.xml`, copy both into
  `/opt/netmon/akvorado/docker/` and run `docker compose up -d clickhouse` there. ClickHouse restarts (about a
  minute); Kafka holds the flows meanwhile and the app retries.
- Patched third-party images: Kafka and the IPinfo GeoIP updater (`akvorado/docker-compose-local.yml`) and Caddy
  (`caddy/image/Dockerfile`) are built locally from the upstream images with current Alpine packages (and, for Caddy,
  a current Go toolchain and dependency versions), because the upstream images carried fixable CVEs. Refresh them when
  an image scan shows fixable CVEs: `docker compose build --pull kafka geoip && docker compose up -d kafka geoip` in
  `akvorado/`, and `docker compose build --pull && docker compose up -d` in `caddy/`. Restarting Kafka interrupts flow
  intake for a few seconds. Once upstream publishes fixed images, switch back to them and drop the local builds.

## Rollback
- App: check out the previous tag/commit and rebuild; the SQLite schema is additive (new tables/columns only), so an
  older app ignores newer additions. Keep the pre-upgrade backup until the new version has run for a day.
- Akvorado: restore the previous `.env`/compose files from the backup and `docker compose up -d`; flow data is kept.

## Backup
`host/netmon-backup` + `netmon-backup.timer` (daily 03:15 UTC): consistent SQLite snapshot + configs + `secrets/` +
`data/secrets/` (credentials entered in the UI) + the master key (`keys/`, needed to decrypt the stored credentials), as an
AES-256 (`openssl enc -pbkdf2`) archive in `/var/backups/netmon`, 30 days kept. Create the key first:
`install -m 600 /dev/null /root/netmon-backup.key && openssl rand -base64 48 > /root/netmon-backup.key`.
ClickHouse flow data is **not** included (it rebuilds from new flows). Copy the key and archives somewhere other than
this VM if you want to survive losing it — whether to keep off-host copies is your decision.

## Restore
    openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -pass file:/root/netmon-backup.key -in FILE | tar -xzf -
    tar -C /opt/netmon -xf files.tar
    install -o 10001 -g 10001 -m 600 netmon.db /opt/netmon/data/netmon.db
then start the akvorado, app and caddy compose projects and re-enable the systemd units. The archive's integrity and
contents were verified on the reference host; a full restore onto a fresh VM has **not** been performed yet.

## Uninstall
`docker compose down` in caddy, app and akvorado (add `-v` to delete flow data); disable and remove the systemd units
and `/usr/local/sbin/netmon-*`; remove `/etc/rsyslog.d/30-netmon-opnsense.conf`, the `netmon-syslog` ufw rules and the
`# BEGIN netmon-senders` block in `/etc/ufw/after.rules`; on the firewall remove the NetFlow destination, the remote
syslog target, the API user and netmon's aliases/rules (category `netmon`).
