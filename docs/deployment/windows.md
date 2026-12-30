# Windows Installation

> Status: **Definitive** (behaviour), packaging tool **Provisional** (ADR-030: WiX v5). Supported: Windows Server 2019/2022/2025 (production), Windows 10/11 (development). x86-64 only in 1.0.

## 1. Installer (`rustegon-<version>-x64.msi`)
> Status (PD-200, ADR-036, DEC-055): **the 1.0 MSI is the turnkey MSI of §10 with the additions of §11** (named `rustegon-<version>-windows-x86_64.msi`). §1–§5 describe the wider target; what §11 moves to 1.x (the options dialog of §2, the properties `MODE`, `JOIN`, `LISTEN_ADDR`, `ADMIN_PASSWORD_FILE`, `ENABLE_EAR`, the Shell and Logs shortcuts, the Event Log source, `rustegon service`) is marked *1.x* below.

- Authenticode-signed (PD-019; identities deferred to before the 1.0 release, PD-782). Per-machine install. Elevation required.
- Installs:
  - `C:\Program Files\Rustegon\bin\rustegond.exe`, `rustegon.exe` (CLI, added to system `PATH`)
  - Config `C:\ProgramData\Rustegon\rustegon.toml`
  - Data `C:\ProgramData\Rustegon\data` (the root `C:\ProgramData\Rustegon` is the property `DATADIR` of §11; the UI dialog is *1.x*; NTFS recommended: hard-link snapshots, durable directory flushes; other file systems fall back to copying for snapshots; exclude it from antivirus scanning, since scanner handles without delete sharing make file deletions fail until released)
  - Logs `C:\ProgramData\Rustegon\logs`
  - Secrets `C:\ProgramData\Rustegon\secrets` (when encryption at rest is enabled)
  - ACL (PD-208): `C:\ProgramData\Rustegon` and everything below it — not only `secrets` — carries a protected ACL (no inheritance from `C:\ProgramData`, whose Users entries would expose configuration, data and logs): SYSTEM and Administrators full control, `NT SERVICE\Rustegon` modify.
- Creates Windows service **`Rustegon`** (display name "Rustegon Database"), running as the virtual account `NT SERVICE\Rustegon` (least privilege, PD-207), start type Automatic (the dev-build MSI: not delayed), recovery: restart after 1 min (first, second), then none.
- Firewall rules: inbound TCP 7700 and 7780 (Domain/Private profiles) with `OPEN_FIREWALL=1` (§11); the checkbox and 7710 for a cluster node are *1.x*.
- MSI properties for silent installs: `INSTALLDIR`, `DATADIR`, `START_SERVICE`, `OPEN_FIREWALL`, `REMOVE_DATA` (1.0, §11); `MODE=single-node|cluster`, `JOIN`, `LISTEN_ADDR`, `ADMIN_PASSWORD_FILE`, `ENABLE_EAR=1` are *1.x*.

## 2. Step-by-step (interactive) — *1.x*
> In 1.0 the MSI asks nothing beyond the license (§10, §11): the node is the turnkey one, configured afterwards (`rustegon.toml`, the console's Settings and first-run page). This section is the 1.x target.

1. Run the MSI → accept license (Apache-2.0) → choose install & data folders.
2. **Mode**: Single node (default) or Cluster node (enter join addresses and this node's advertise address/locality).
3. **Initial setup**: choose "Configure now" (runs the CLI wizard `rustegon init` in a console window) or "Use web wizard" (*future, not implemented*: service in setup mode bound to `127.0.0.1:7780` and a one-time setup token; there is no `/ui/setup` page). The dev-build MSI has neither choice: it initializes the turnkey node of §10 (ADR-036).
4. Wizard steps (both variants): admin user & password, TLS (generate CA/certs or import PFX/PEM), encryption at rest (default on with a KEK file in `secrets\kek.key`, optional DPAPI protection, PD-014), listen addresses.
   Status of the CLI wizard (M14a, PD-151, PD-152): `rustegon init` in a console asks for the data directory, configuration file, listen address and ports, TLS (opt-in, ADR-034: "Enable TLS?" default No, flag `--tls`; generate, or import **PEM** CA certificate, node certificate and key, which implies `--tls`; PFX not yet), encryption at rest (default on: a new key file `<config dir>\secrets\kek.key`, 64 hex digits; DPAPI not yet) and the admin password (twice, no echo, server policy), then shows a summary and writes nothing before the confirmation. Every question has a flag (`--data-dir`, `--config`, `--listen`, `--grpc-port`, `--http-port`, `--tls`, `--import-ca-cert`/`--import-cert`/`--import-key`, `--encryption none|file:<path>`, `--admin-password-file`); `--non-interactive` never asks. Quick start from the zip: `rustegon init --data-dir C:\Rustegon\data`, then the printed `rustegond --config … --admin-password-file …` command. The web wizard is not implemented yet (M14).
5. Finish → service started; Start-menu shortcuts: "Rustegon Console" (GUI), "Rustegon Shell" (CLI REPL), "Rustegon Logs".
6. Verify: `rustegon node status --host localhost` (uses CA from `C:\ProgramData\Rustegon\certs\ca.crt`).

Silent example:
```powershell
msiexec /i rustegon-1.0.0-windows-x86_64.msi /qn DATADIR=D:\Rustegon OPEN_FIREWALL=1 /l*v install.log   # 1.0 (§11)
```

## 3. Service operations
```powershell
Start-Service Rustegon         # or: rustegon service start
Stop-Service Rustegon          # graceful: SCM stop → drain (≤ 60 s, service reports STOP_PENDING with wait hints)
Restart-Service Rustegon
Get-Service Rustegon
rustegon service status        # includes readiness and cluster membership
```
`rustegond.exe` integrates with SCM via the `windows-service` crate (handles stop/shutdown/preshutdown; the installer sets the preshutdown timeout to 90 s with `rustegond --configure-service`, §11 — Windows' own default is 10 s since Windows 10 1703; the same command sets the failure actions flag, so the recovery restarts also follow a stop with an error, e.g. exit code 3 after a failed disk write, ADR-053). Events of lifecycle are written to the Windows Event Log (source "Rustegon"); detailed logs in files.

Status of the binary (PD-054, PD-206): **`rustegond.exe --service --config <file>`** is the service mode the MSI registers: it reports `START_PENDING` until both listeners are bound, then `RUNNING`; stop, shutdown and preshutdown run the same graceful shutdown as Ctrl-C (`STOP_PENDING` with a 90 s wait hint), and the exit is reported as `STOPPED` (service-specific exit code 2 when the node failed; the reason is in the log files under `log.dir`, default `<data_dir>\logs`, since a service has no console). Started from a console, `--service` fails with a clear error. Not implemented (*1.x*): the Event Log source and the `rustegon service` subcommands. The 90 s preshutdown is set by the 1.0 MSI (§11). Without `--service`, `rustegond.exe` runs as a console process and shuts down gracefully on Ctrl-C, Ctrl-Break, console close and system shutdown (and, with `--stop-on-stdin-eof`, when its standard input closes, which a supervisor can use). Windows has no SIGHUP: certificate replacements are picked up by the file check every `tls.watch_secs` (default 10 s).

## 4. Upgrade
- Run the newer MSI (major upgrade, same UpgradeCode): it stops the service (drain), replaces the binaries, keeps configuration and data, runs `rustegon upgrade check --data-dir <DATADIR>\data` (N → N+1 minor only, skipping refused: the installation fails and Windows Installer restores the previous binaries and service, §11), then starts the service.
- Cluster: upgrade nodes one at a time; wait for node `ready` and no under-replicated ranges before the next (`rustegon cluster wait-healthy`).
- Rollback before finalization: install previous MSI (allowed while cluster version not finalized).

## 5. Uninstall
Programs and Features → Rustegon → Uninstall, or `msiexec /x {ProductCode}`. Service stopped and removed, binaries removed. **Data, config, logs and secrets are kept** unless the property `REMOVE_DATA=1` is given to the uninstall (`msiexec /x … REMOVE_DATA=1`, §11); the "Remove all data" dialog with `DELETE` typed is *1.x*.

## 6. Configuration and secrets
Edit `C:\ProgramData\Rustegon\rustegon.toml` (static settings require service restart); dynamic settings via GUI/CLI. The console (Settings) can also write static settings into this file and restart the database in place (PD-230); `log.*` settings still need a service restart. Secrets referenced by path; ACL check at startup warns if accessible to Users group.

## 7. Backup / restore
Console: **Backup → Backups and snapshots → Start backup** writes one file `C:\ProgramData\Rustegon\data\backups\<id>.bak`. **Backup → Restore** (or the Restore link of a backup) restores it online: pick the backup, confirm, and the service replaces all its data with the backup's and serves again by itself — no service stop, no new data directory (ADR-037). Users and passwords become those of the backup; the replaced data stays in `C:\ProgramData\Rustegon\data\store.pre-restore-<timestamp>` until you delete it. Command line: `rustegon backup create --to C:\ProgramData\Rustegon\data\backups`, `rustegon backup restore --from C:\ProgramData\Rustegon\data\backups --id <id>`, `rustegon backup restore-status`. Keep copies of the `.bak` files on another disk: the default destination is on the node's own disk.

See backup-restore.md; on Windows, local destination paths and UNC shares (`\\server\share\rustegon`) are supported (service account needs access; use a gMSA in domains).

## 8. Tests
TC-INS-001 install/uninstall (default, and with `INSTALLDIR`/`DATADIR`), TC-INS-002 upgrade N→N+1 keeping data, configuration and the changed password, and an upgrade refused by the cluster-version marker (the old service keeps running), TC-INS-003 the silent properties of §11 (`REMOVE_DATA=1` included): run by the owner with `scripts/msi-smoke.ps1` on a test machine (1.0: Windows 11 and whatever Server the owner has; the Server 2019/2022/2025 VM matrix is not automated, PD-780). In the gate, `scripts/package-tests.sh --msi` checks the tables of §11 without installing (TC-INS-011).
**TC-INS-011** (FR-INS-001, PD-200): `scripts/package-tests.sh --msi` on the newest `dist/*.msi` — ICE validation (`wix msi validate`), the decompiled tables (fixed UpgradeCode, `ProductVersion` mapping of PD-202, system `PATH` entry, major upgrade, per-machine) and an administrative image (`msiexec /a … TARGETDIR=<temp>`: no installation, no elevation) holding every file of §10, whose `rustegond.exe`/`rustegon.exe --version` print the build version.
**TC-INS-014** (PD-206): `rustegond` unit tests of the service mode (SCM controls mapped to shutdown reasons, status reports, `--service` outside the SCM refused). **TC-INS-015** (ADR-036, PD-207…PD-209): the same script checks the turnkey tables — `ServiceInstall` of `Rustegon` as `NT SERVICE\Rustegon`, automatic, `--service --config "[DATAROOT]rustegon.toml"`; `ServiceControl` start on install, stop on both, remove on uninstall; failure actions; the deferred, non-impersonated `init --turnkey` custom action that skips an existing configuration, its marker-limited rollback and commit cleanup (PD-224), no configuration search as the installing user; the protected ProgramData SDDL; the console shortcut and the exit text. The real install is the owner's manual check `scripts/msi-smoke.ps1` (§10).

## 9. Release archive (`.zip`, M14a)
Until the MSI (M14) every build is also published as `rustegon-<version>-windows-x86_64.zip`, next to a `SHA256SUMS` file. R1 archives are unsigned dev builds (no Authenticode; SmartScreen may warn): `<version>` = `<semver>-dev.<commits>+g<sha>`, also printed by `rustegond --version` (PD-154). One top-level folder `rustegon-<version>-windows-x86_64\` with `rustegond.exe`, `rustegon.exe`, `README.md` (the quick start below), `LICENSE`, `NOTICE`, `THIRD-PARTY-LICENSES.txt` (generated, PD-155) and `rustegon.toml` (every default, commented out). Built with `cargo xtask dist` (repository-structure.md).
```powershell
Get-FileHash rustegon-<version>-windows-x86_64.zip -Algorithm SHA256   # compare with SHA256SUMS
Expand-Archive rustegon-<version>-windows-x86_64.zip -DestinationPath .
cd rustegon-<version>-windows-x86_64
$b = New-Object byte[] 18; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
[Convert]::ToBase64String($b).Replace('+','x').Replace('/','y') | Set-Content -NoNewline admin.pw
.\rustegon.exe init --data-dir .\data --admin-password-file admin.pw
.\rustegond.exe --config .\data\rustegon.toml --admin-password-file admin.pw
# GUI: http://localhost:7780/ui/, sign in as admin with the password in admin.pw
```
**TC-INS-009** (NFR-USE-001, AC-INS-004, PD-156): `scripts/walkthrough.sh` (Git Bash) runs this quick start from the archive and signs in to `/ui` with Playwright, failing above 10 minutes; see linux.md §9.

## 10. Dev-build MSI (`.msi`, PD-200, turnkey: ADR-036)
Owner request 2026-11-15, ahead of M14; turnkey by owner decision the same day (ADR-036). `cargo xtask dist --packages` (Windows host, .NET SDK; WiX 5.0.2 pinned as a local .NET tool in `packaging/windows/dotnet-tools.json` with the `WixToolset.UI.wixext` and `WixToolset.Util.wixext` extensions of the same version, `packaging/windows/rustegon.wxs`) writes `dist/rustegon-<version>-windows-x86_64.msi` next to the zip, covered by `SHA256SUMS`. Unsigned (PD-205; SmartScreen warns), per-machine, needs elevation to install; dialogs: license (Apache-2.0), progress, exit.
- Installs `C:\Program Files\Rustegon\bin\rustegond.exe`, `rustegon.exe` (the `bin` folder is appended to the system `PATH`), and `README.md` (quick start), `LICENSE`, `NOTICE`, `THIRD-PARTY-LICENSES.txt`, `rustegon.toml.sample` in `C:\Program Files\Rustegon`.
- Creates the service **`Rustegon`** ("Rustegon Database", `NT SERVICE\Rustegon`, automatic start, restart after 1 min twice; command line `rustegond.exe --service --config "C:\ProgramData\Rustegon\rustegon.toml"`, §3, PD-206/PD-207) and `C:\ProgramData\Rustegon` with `data\` and `logs\` under the protected ACL of §1 (PD-208).
- **First install only** (no `C:\ProgramData\Rustegon\rustegon.toml` yet, tested by the LocalSystem action itself, PD-224; an install after an uninstall or an upgrade finds it and skips init): runs `rustegon init --turnkey --data-dir C:\ProgramData\Rustegon\data --config C:\ProgramData\Rustegon\rustegon.toml --log-dir C:\ProgramData\Rustegon\logs` (default ports 7700 and 7780) as LocalSystem (PD-209): plain text on `127.0.0.1:7700` and `127.0.0.1:7780`, no encryption at rest, `security.turnkey_admin = true`. Then it starts the service, whose first start creates `admin` / `admin` (must be changed at first login; while unchanged every other operation is refused and the service refuses non-loopback listeners, ADR-036). A failing init fails the installation, which rolls back (the configuration init wrote is deleted; an existing one never is: the rollback needs the `msi-init` marker written by this installation, PD-224).
- Start menu: **Rustegon Console** (→ http://localhost:7780/ui/). The exit dialog says: open the console, sign in as admin / admin, you will be asked to change the password.
- Upgrade (a newer build, major upgrade with same-version upgrades allowed; `ProductVersion` = `major.minor.patch.commits`, PD-202; fixed UpgradeCode `A09780E7-FBB6-4E78-8A29-BA350ACF46C1`): stops the service, replaces the binaries, keeps the configuration and data (init does not run again), starts the service.
- Uninstall: stops and removes the service, removes the program files, the shortcut and the `PATH` entry. **`C:\ProgramData\Rustegon` is kept** (configuration, data, logs; delete it by hand after a backup).
- No binaries-only option (`TURNKEY=0`, PD-209): use the `.zip` archive (§9) for binaries without a service.

Quick start:
```powershell
Get-FileHash rustegon-<version>-windows-x86_64.msi -Algorithm SHA256   # compare with SHA256SUMS
msiexec /i rustegon-<version>-windows-x86_64.msi /l*v install.log      # elevated; or double-click
# the service is running: open "Rustegon Console" (http://localhost:7780/ui/), sign in as
# admin / admin and choose a new password; or from a new terminal:
rustegon user --user admin passwd
msiexec /x rustegon-<version>-windows-x86_64.msi /qn                   # uninstall (C:\ProgramData\Rustegon kept)
```
To serve other hosts: change the password first, then set `[listen]` in `C:\ProgramData\Rustegon\rustegon.toml` (and `security.tls = true` with certificates, ADR-034), `Restart-Service Rustegon`.

Automated checks: TC-INS-011, TC-INS-014, TC-INS-015 (§8), TC-SEC-021…024 (security.md §2.2). **Owner's manual check** (it installs machine-wide): `scripts/msi-smoke.ps1` from an elevated PowerShell on a test machine — install, service running as `NT SERVICE\Rustegon`, `/api/v1/health/ready` = 200 and `/ui/` served, ProgramData ACL without Users, `admin`/`admin` login with `mustChangePassword` and refused data calls, password change, new password works and `admin` does not, reinstall keeps configuration and password, uninstall removes service and program files and keeps `C:\ProgramData\Rustegon`. An upgrade from an older build and the TC-INS-001/002 VM matrix remain manual.

## 11. The 1.0 MSI (M14 lane WN; PD-779 option (b), PD-785 option (a)) — **approved (DEC-055)**
> Written 2026-12-20, approved by the owner 2026-12-21. The implementation details below (remembered folders, `netsh`, `--configure-service`, the remove-data guard) were added at lane WN's start.

The 1.0 MSI is the turnkey MSI of §10, completed; where §1–§5 ask for more, that part moves to 1.x.

**Added to §10**
- **Silent properties** (TC-INS-003), all optional, usable with `/qn`:

  | Property | Default | Effect |
  |---|---|---|
  | `INSTALLDIR` | `C:\Program Files\Rustegon` | program folder; remembered in the registry (`HKLM\Software\Rustegon`) like `DATADIR`, so an upgrade replaces the binaries where they are |
  | `DATADIR` | `C:\ProgramData\Rustegon` | root of the configuration file, `data\` and `logs\`, under the protected ACL of §1; remembered in the registry (`HKLM\Software\Rustegon`, value `DataDir`) so that an upgrade and the uninstall find it; on an upgrade the remembered value wins over the command line (moving a node is not an upgrade) |
  | `START_SERVICE` | `1` | `0` leaves the service installed (automatic start) but stopped |
  | `OPEN_FIREWALL` | `0` | `1` adds the inbound rule `Rustegon` (TCP 7700 and 7780, Domain and Private profiles) with `netsh advfirewall`; an upgrade keeps it, the uninstall removes it (the node still listens on loopback only until the `admin` password is changed and `[listen]` is changed, ADR-036; a rule for other ports is the operator's) |
  | `REMOVE_DATA` | `0` | at uninstall only (never during an upgrade): `1` deletes `DATADIR` with its configuration, data, logs and keys, after the service has stopped; only a folder holding `rustegon.toml` is deleted (a guard against a wrong `DATADIR`); never without the property |
- **Upgrade one minor version at a time** (PD-777, PD-778): after the new files are in place and before the service starts, a deferred action runs `rustegon.exe upgrade check --data-dir <DATADIR>\data` on every install (a folder without the `cluster-version` marker passes: a new node, or one from before the marker); when it fails the installation fails with its message and Windows Installer rolls back to the previous binaries and restarts the service on them. `rustegond` refuses such a start by itself as well.
- **Service**: the 90 s preshutdown timeout of §3 is set by the installer: a deferred action after `InstallServices` runs `rustegond.exe --configure-service` (as LocalSystem; it sets `SERVICE_CONFIG_PRESHUTDOWN_INFO` of `Rustegon` and exits). The MSI's own `MsiServiceConfig` table is not used (WiX warns it does not work as expected, WIX1149).
- **First run in the console** (PD-785 (a), FR-INS-004): after the forced password change of the turnkey first sign-in, the console shows one first-run page — what the installer configured (loopback listeners, plain text, no encryption at rest), how to serve other hosts, turn on TLS and encryption at rest (links into Settings and to this document), and the driver connection string — once per node, dismissible. angular-gui.md S02 is rewritten to this; the setup mode of the old S02 (an uninitialized node serving a wizard) is not built.

**Not in the 1.0 MSI (moved to 1.x)**: the options dialog of §2; the properties `MODE`, `JOIN`, `LISTEN_ADDR`, `ADMIN_PASSWORD_FILE`, `ENABLE_EAR` (a cluster node, another listen address or encryption at rest are configured after the install: `rustegon.toml`, the console's Settings, `rustegon init` on a fresh `DATADIR`); the "Rustegon Shell" and "Rustegon Logs" shortcuts; the Event Log source; the `rustegon service` commands.

**Tests**
- In the gate, on the built MSI without installing it (as TC-INS-011/015 today): the property table and their defaults, the registry search for `DATADIR`, the firewall and remove-data actions and their conditions, the upgrade check action (deferred, after the files, before the service start, with a rollback), the preshutdown setting.
- **By the owner, on a test machine** (`scripts/msi-smoke.ps1` installs machine-wide and is never run by the implementation): TC-INS-001 install and uninstall, default and with `INSTALLDIR`/`DATADIR`; TC-INS-002 upgrade to a second MSI of a higher version keeping data, configuration and the changed password, and the refused upgrade (a `cluster-version` marker two minors ahead: the old service keeps running); TC-INS-003 the silent properties, `REMOVE_DATA=1` included.
- Not run anywhere yet: the Windows Server 2019/2022/2025 VM matrix of AC-INS-001 (no VMs, PD-780).

