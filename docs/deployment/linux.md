# Linux Installation

> Status: **Definitive** (layout, units), packaging tool **Provisional** (ADR-030: nfpm). Supported: Ubuntu 22.04/24.04, Debian 12+, RHEL/Rocky/Alma 8/9 (x86-64; arm64 after 1.0, DEC-055 (4)); glibc ≥ 2.31.

## 1. Packages
> Status (PD-201…PD-203, ADR-036, PD-220…PD-222): unsigned dev-build packages exist now (§10, owner request 2026-11-15); they are turnkey (first install initializes a node with the `admin`/`admin` bootstrap account and starts it); what they implement of this section is listed there. Signing and repositories are M14 (PD-205).

- **DEB** (`rustegon_<version>_<arch>.deb`) and **RPM** (`rustegon-<version>.<arch>.rpm`), GPG-signed; APT and YUM/DNF repositories (`https://packages.rustegon.io`, Provisional with PD-016) plus a `.tar.gz` static tarball for other distros.
- Layout:
  | Path | Content |
  |---|---|
  | `/usr/bin/rustegond`, `/usr/bin/rustegon` | binaries |
  | `/etc/rustegon/rustegon.toml` | config (conffile, preserved on upgrade) |
  | `/etc/rustegon/certs/` | TLS (0750 root:rustegon) |
  | `/etc/rustegon/secrets/` | KEK, passwords (0750, files 0600 rustegon) |
  | `/var/lib/rustegon/` | data (0700 rustegon) |
  | `/var/log/rustegon/` | log files (also journald) |
  | `/usr/lib/systemd/system/rustegon.service` | unit |
- `postinst`: creates system user/group `rustegon` (no shell, no home login), sets permissions, `systemctl daemon-reload`, **does not start** the service until initialized (prints next steps). `prerm`: stops service on removal (not on upgrade). `purge` (DEB) removes config but **never** data unless `RUSTEGON_PURGE_DATA=yes` set.

## 2. Step-by-step (single node)
```bash
# 1. Install
sudo apt install ./rustegon_1.0.0_amd64.deb          # or: sudo dnf install ./rustegon-1.0.0.x86_64.rpm
# 2. Ensure time sync (required)
timedatectl status | grep -E "synchronized: yes"
# 3. Initialize (interactive wizard: admin password, TLS (opt-in, answer yes outside a trusted network), encryption at rest, listen address)
sudo -u rustegon rustegon init --config /etc/rustegon/rustegon.toml
# 4. Start and enable
sudo systemctl enable --now rustegon
# 5. Verify
rustegon node status --host localhost --ca /etc/rustegon/certs/ca.crt   # without TLS: drop --ca
journalctl -u rustegon -f
# 6. GUI: https://<host>:7780/ui (http:// without TLS)
```
Non-interactive: `rustegon init --non-interactive --tls --admin-password-file /etc/rustegon/secrets/admin.pw --listen 0.0.0.0 --encryption file:/etc/rustegon/secrets/kek.key`.

**Status of the CLI (M14a, PD-058, PD-151, PD-152).** On a terminal `rustegon init` is the wizard: it asks for the data directory, configuration file, listen address, gRPC and REST ports, TLS (opt-in, ADR-034: "Enable TLS?" default No, flag `--tls`; then generate a CA and node certificate, or import PEM files: `--import-ca-cert`, `--import-cert`, `--import-key`, validated as the server validates them and implying `--tls`; with TLS the config holds `security.tls = true`, without it the listeners are plain text and no certificate is created), encryption at rest (default on in the wizard: a new owner-only key file of 64 hex digits, default `<config dir>/secrets/kek.key`, never overwritten; flag `--encryption none|file:<path>`) and the administrator password (twice, without echo, checked with the server's policy; stored owner-only in `<data_dir>/admin-password` for the first start), shows a summary and writes nothing before the confirmation. Every question has a flag and is skipped when the flag is given; `--non-interactive` (or a non-terminal stdin) never asks and keeps the defaults; `--interactive` runs the wizard with answers read line by line from stdin (scripted set-ups). `init` writes a *new* configuration and refuses to touch an existing installation or key file; it does not start or bootstrap the server — `rustegond` creates the first administrator on its first start. Quick start from a tarball or a source build:
```bash
# 1. CA, node certificate (SAN localhost/127.0.0.1/::1 + --host; --tls), KEK, config, password check
# (or run `rustegon init` alone on a terminal and answer the wizard)
rustegon init --data-dir /var/lib/rustegon --config /var/lib/rustegon/rustegon.toml \
  --listen 0.0.0.0 --tls --host db1.example.com --admin-password-file /etc/rustegon/secrets/admin.pw \
  --encryption file:/etc/rustegon/secrets/kek.key --non-interactive
# 2. first start creates `admin` with that password (without a password file: generated into
#    /var/lib/rustegon/initial-admin-password, owner-only, to be changed at first login)
rustegond --config /var/lib/rustegon/rustegon.toml --admin-password-file /etc/rustegon/secrets/admin.pw
# 3. connect (password from --password-file, RUSTEGON_PASSWORD or a prompt; never on the command line;
#    --ca selects TLS, without it the CLI connects in plain text)
rustegon shell --host db1.example.com --ca /var/lib/rustegon/certs/ca.crt --user admin -d shop
rustegon user passwd --host db1.example.com --ca /var/lib/rustegon/certs/ca.crt --user admin
rustegon user create alice --role read_write@shop --host … --ca … --user admin
```
Move `/var/lib/rustegon/ca/ca.key` offline after `init`; `rustegon cert create-node --ca <dir with ca.crt and ca.key> --out <dir> --host …` issues further node certificates and `rustegon cert show <file>` prints their expiry.

## 3. systemd unit
```ini
[Unit]
Description=Rustegon Database
Documentation=https://docs.rustegon.io
After=network-online.target time-sync.target
Wants=network-online.target time-sync.target
StartLimitIntervalSec=300         # a broken disk does not restart the node for ever (ADR-053)
StartLimitBurst=5

[Service]
Type=notify                      # rustegond calls sd_notify(READY=1) when ready
User=rustegon
Group=rustegon
ExecStart=/usr/bin/rustegond --config /etc/rustegon/rustegon.toml
ExecReload=/bin/kill -HUP $MAINPID   # reload certificates and dynamic file settings
KillSignal=SIGTERM
TimeoutStopSec=90                # drain up to 60 s
Restart=on-failure
RestartSec=10
LimitNOFILE=1048576
LimitCORE=0
# Hardening
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
CapabilityBoundingSet=
ReadWritePaths=/var/lib/rustegon /var/log/rustegon
ReadOnlyPaths=/etc/rustegon

[Install]
WantedBy=multi-user.target
```

**Failed disk write** (ADR-053): when a write of the Raft log or of the MANIFEST fails, `rustegond` logs the cause (`rustegond failed`) and exits with code 3; systemd restarts it after 10 s and the restart recovers every acknowledged write. After 5 starts within 5 minutes systemd gives up: check the disk (`dmesg`, SMART), then `systemctl reset-failed rustegon && systemctl start rustegon`.

Status of the binary (M4, PD-054): `rustegond` handles SIGTERM/SIGINT (graceful drain, bounded by `listen.shutdown_grace_secs`, default 30 s) and SIGHUP (immediate certificate reload; dynamic file settings are not re-read yet). It does not call `sd_notify` yet (packaging, M14): until then use `Type=simple`; readiness is the stdout line `rustegond ready grpc=… http=…`.

## 4. OS tuning (documented recommendations, checked by `rustegon doctor`)
`vm.swappiness=1`, transparent huge pages `madvise`, `fs.file-max ≥ 2M`, XFS or ext4 with `noatime`, NVMe scheduler `none`, NTP/chrony with max offset alarms, `ulimit -n 1048576`, disable `fstrim` during peak or rely on `discard=async`.

## 5. Logs
JSON logs to `/var/log/rustegon/rustegon-*.log` (rotation by size/day, 14 kept) and human-readable to journald (stderr). Audit log separate file `audit-*.log`. Logrotate is not needed (internal rotation).

## 6. Upgrade
`sudo apt install ./rustegon_1.1.0_amd64.deb` (or `dnf upgrade`): one minor version at a time. The package's post-install script runs `rustegon upgrade check --data-dir /var/lib/rustegon` with the new binaries (PD-778, database-engine.md §8.1): when the node's recorded cluster version is one this version cannot serve, it says so, **does not restart the service** (the running node keeps serving on the binaries it loaded) and leaves data and configuration untouched — install the previous version again, or the next minor first. Otherwise a running service is restarted (`try-restart`: SIGTERM, drain, start; a stopped one stays stopped). `rustegond` refuses such a start by itself as well, whatever installed it. Cluster: one node at a time — `rustegon node drain <id>`, upgrade the package, `rustegon cluster wait-healthy` — then `rustegon cluster finalize-upgrade` (or the automatic finalization after `upgrade.auto_finalize_after_secs`).

## 7. Uninstall
`sudo apt remove rustegon` / `sudo apt purge rustegon` / `sudo dnf remove rustegon` stop and disable the service and remove binaries and unit; **none of them deletes configuration, keys or data** — not even purge, which therefore differs from Debian custom (PD-203: `/etc/rustegon/secrets/kek.key` is needed to read encrypted data, so purge keeps `/etc/rustegon` too). The `rustegon` account is kept. Removal is manual: `sudo rm -rf /etc/rustegon /var/lib/rustegon /var/log/rustegon` after confirming backups.

## 8. Tests
TC-INS-004 install/start/stop/remove per distro, TC-INS-005 upgrade preserving data/config, TC-INS-006 hardening flags present (`systemd-analyze security rustegon` score ≤ 2.5).
**Matrix (AC-INS-002, PD-780)**: Ubuntu 22.04 and 24.04, Debian 12 and Rocky Linux 9 (for RHEL 9), plus Ubuntu 26.04 and Fedora 45 as the newest, all x86_64 containers with pinned digests. `scripts/package-tests.sh` runs TC-INS-004/005/013/016 in each (no systemd); `scripts/package-systemd-test.sh` boots Ubuntu 22.04, 24.04, Debian 12 and Rocky 9 with systemd as PID 1 for TC-INS-017 (enabled, `Type=notify`, active and ready, console, logs in the journal and in `/var/log/rustegon`, clean stop, remove and reinstall) and TC-INS-006. TC-INS-005 also covers the upgrade a node cannot take (its marker two minors ahead): the install says so and names the reason. The binaries are built in `rust:1-bookworm` (glibc 2.36) and were measured to start on glibc 2.34 (Rocky 9) and 2.35 (Ubuntu 22.04): nothing in them needs a newer symbol today, and the matrix is what keeps it so. Real machines and arm64 packages are not part of these runs.
Container variant of the dev-build packages (§10): `scripts/package-tests.sh` installs the x86_64 DEB in `ubuntu:24.04` and `ubuntu:26.04` and the RPM in `fedora:45` (pinned digests, no systemd, so `rustegond` is started directly as `rustegon`, as the unit does):
**TC-INS-004** files, owners, modes, system account without password, unit not enabled (no systemd), `--version`; **TC-INS-016** (ADR-036, PD-220…PD-222) the install ran `rustegon init --turnkey` as `rustegon`: only `/etc/rustegon/rustegon.toml` (owned by `rustegon`; loopback listeners, `security.turnkey_admin`, `log.dir = /var/log/rustegon`, no TLS, no password), empty data directory, the console step and the missing-systemd message printed; `rustegond` started as `rustegon` serves `/ui/` and logs to `/var/log/rustegon`; `admin`/`admin` logs in with `mustChangePassword`; REST (`GET /api/v1/databases`) and gRPC (`rustegon shell`) are refused before the change; `rustegon user passwd` changes it; afterwards only the new password works and no log holds the password; **TC-INS-005** upgrade to the same binaries repackaged with a higher version: no init, configuration unchanged, node starts on the kept data with the changed password; **TC-INS-013** (PD-203) remove (DEB: remove + purge): binaries gone, configuration, data and account kept; reinstall prints that it kept them (no init) and the node starts with the changed password. **TC-INS-017** (`scripts/package-systemd-test.sh`): the DEB in a container with systemd as PID 1 — install enables and starts `rustegon.service`, the console answers on 7780, `admin`/`admin` must change; remove disables it. Not covered: journald, TC-INS-006, Debian 12 and Rocky 9 of AC-INS-002, a real (non-container) host (manual owner check).

## 9. Release archive (`.tar.gz`, M14a)
Until the DEB/RPM packages (M14) every build is also published as `rustegon-<version>-linux-x86_64.tar.gz` and `rustegon-<version>-linux-aarch64.tar.gz` (glibc, built in `rust:1-bookworm`), next to a `SHA256SUMS` file. R1 archives are unsigned dev builds: `<version>` = `<semver>-dev.<commits>+g<sha>`, also printed by `rustegond --version` and `rustegon --version` (PD-154). One top-level directory `rustegon-<version>-linux-<arch>/` with `rustegond`, `rustegon`, `README.md` (the quick start below), `LICENSE`, `NOTICE`, `THIRD-PARTY-LICENSES.txt` (generated from the dependency graph, PD-155) and `rustegon.toml` (every default, commented out; not read by anything). Built with `cargo xtask dist` (repository-structure.md).
```bash
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf rustegon-<version>-linux-x86_64.tar.gz && cd rustegon-<version>-linux-x86_64
(umask 077; head -c 18 /dev/urandom | base64 | tr '+/' 'xy' > admin.pw)
./rustegon init --data-dir ./data --admin-password-file admin.pw
./rustegond --config ./data/rustegon.toml --admin-password-file admin.pw
# GUI: http://localhost:7780/ui/, sign in as admin with the password in admin.pw
```
For a service install, copy the binaries to `/usr/bin` and follow §2–§3. **TC-INS-009** (NFR-USE-001, AC-INS-004, PD-156): `scripts/walkthrough.sh <archive>` unpacks the archive, runs this quick start through the GUI e2e harness and signs in to `/ui` with Playwright, failing above 10 minutes; `scripts/ci-local.sh` runs it on the host archive (`--no-walkthrough` skips it).

## 10. Dev-build DEB and RPM (PD-201…PD-203, turnkey: ADR-036, PD-220…PD-222)
Owner request 2026-11-15, ahead of M14; turnkey by owner decision the same day (ADR-036). `cargo xtask dist --packages` builds, from the same `rust:1-bookworm` binaries as the tarballs (glibc 2.36), with nfpm in a pinned container (`packaging/linux/nfpm.yaml`, image in `packaging/linux/nfpm-image.txt`): `dist/rustegon-<version>-amd64.deb`, `…-arm64.deb`, `…-x86_64.rpm`, `…-aarch64.rpm`, covered by `SHA256SUMS`. Unsigned (PD-205). Tested on Ubuntu 24.04, Ubuntu 26.04 and Fedora 45 (x86_64, §8); the aarch64 packages are built, not install-tested. Package version `<semver>~dev.<commits>+g<sha>`, release 1 (PD-202).

- **First install** (no `/etc/rustegon/rustegon.toml`): the postinst runs, as `rustegon`, `rustegon init --turnkey --data-dir /var/lib/rustegon --config /etc/rustegon/rustegon.toml --log-dir /var/log/rustegon --grpc-port 7700 --http-port 7780` (PD-220): plain text on `127.0.0.1:7700`/`7780`, no encryption at rest, `security.turnkey_admin = true`. A failing init does not fail the package; the postinst prints the command to run by hand. Then, where systemd runs (`/run/systemd/system`), `systemctl enable --now rustegon.service` — on purpose also on distributions whose preset leaves new units disabled, e.g. Fedora (PD-221). In a container without systemd nothing is started and a message says so. The first start creates `admin` / `admin`: it must be changed at first login; until then every other operation is refused and `rustegond` refuses non-loopback listeners (ADR-036).
- **Upgrade**: configuration and data kept, init not run, `systemctl try-restart` (a stopped service stays stopped).
- **Remove / purge**: stop and disable the unit, keep configuration, keys and data (§7, PD-203; purge too). A later install reuses them (no init) and enables and starts the unit again (PD-222).
- Other differences from §1–§3: the sample configuration is `/usr/share/doc/rustegon/rustegon.toml.sample`; `/etc/rustegon` is `0750 rustegon:rustegon` so that `init` run as `rustegon` can write the configuration and key file; the unit is `rustegon.service`, `Type=notify` (`rustegond` sends `READY=1` once both listeners serve and `STOPPING=1` when it drains, PD-780; `NotifyAccess=main`, `TimeoutStartSec=180`) with `EnvironmentFile=-/etc/rustegon/rustegon.env` and the hardening of §3 extended until `systemd-analyze security` rates it at most 2.5 (TC-INS-006); the upgrade check of §6 runs in the post-install script; no package dependencies are declared.
```bash
sha256sum -c SHA256SUMS --ignore-missing
sudo apt install ./rustegon-<version>-amd64.deb        # or: sudo dnf install ./rustegon-<version>-x86_64.rpm (dnf warns "skipped OpenPGP checks"; plain `rpm -i` refuses unsigned packages on rpm 6, PD-205)
systemctl status rustegon                              # enabled and running
# open http://localhost:7780/ui/, sign in as admin / admin and choose a new password, or:
rustegon user --user admin passwd
```
To serve other hosts: change the password first, then set `[listen]` in `/etc/rustegon/rustegon.toml` (and `security.tls = true` with certificates, ADR-034), `sudo systemctl restart rustegon`. Without the turnkey layout (e.g. a hand-made node), `rustegon init` without `--turnkey` works as in §2. The package's `/usr/share/doc/rustegon/README.md` has the same quick start.
