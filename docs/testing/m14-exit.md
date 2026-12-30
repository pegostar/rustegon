# M14 exit evidence — packaging, installation and upgrades

> 2026-12-20, draft; **closed by the owner 2026-12-21 (DEC-057)**. Exit of development-phases.md M14: TC-INS-001…010, AC-INS-001…004, AC-OPS-004/006 (FR-INS-001…004, FR-OPS-004, FR-OPS-006). Started on the owner's confirmation (DEC-053), plan confirmed (DEC-054): lanes UG → DZ → LX → WN → DC → SG. M14a (`m14a-exit.md`) is the base and was not redone.

## Status

**M14 closed (DEC-057).** **Every lane implemented and closed by a green gate** (UG, DZ; LX, DC and SG by a composite run; WN by `gate-m14-wn-2.log`). Found by the WN gate 1 and fixed: replica moves by joint consensus (PD-789, DEC-056, ADR-051; `gate-adr051-1.log` green). Left open by the owner's decision (DEC-057), before the 1.0 release, not an exit condition: the real MSI installs (`scripts/msi-smoke.ps1`, TC-INS-001…003). The milestone is neither ticked nor tagged: that is the owner's.

## Gate runs (`scripts/ci-local.sh` in a clean `../rustegon-gate`)

| Lane | Log | Commit | Result |
|---|---|---|---|
| UG | `gate-logs/gate-m14-ug-1.log` | `c2693962` | failed at one step: console coverage map (AC-GUI-001) did not know the two new endpoints; everything before it passed (nextest 2166/2166) |
| UG | `gate-logs/gate-m14-ug-2.log` | `a99c676f` | **green**, `--no-docker`: nextest 2166 passed (32 slow, 3 skipped), six drivers, AC-DRV-003 128 × 7, GUI 185, Playwright 27, dist, TC-INS-009, MSI + TC-INS-011 |
| DZ | `gate-logs/gate-m14-dz-1.log` | `bb39d729` | failed on two tests outside the lane (a peer port clash; `fr_con_004_new_leader_with_a_lagging_clock_*`), nextest 2167/2169 |
| DZ | `gate-logs/gate-m14-dz-2.log` | `bb39d729` | **green**, `--no-docker`: nextest 2169/2169 (35 slow, 3 skipped), the rest as above |
| LX | `gate-logs/gate-m14-lx-1.log` | `7461ddaa` | full script, `RGN_LINUX_PLATFORMS=amd64`: host part, emulators, image, `package-tests.sh` 6/6 and `package-systemd-test.sh` 4/4 green; **failed in the Linux container step**: three `pd_750_*` engine tests under `cargo test` (a pre-existing test defect, fixed) |
| LX + SG + DC | `gate-logs/gate-m14-lx-2.log` | `cebad482` | killed by the host for low memory while compiling: no result |
| LX + SG + DC | `gate-logs/gate-m14-lx-3.log` | `cebad482` | stopped by the session's suspension in the Linux container step (its last line a `FAILED` with no message): no verdict; everything before it green |
| LX + SG + DC | `gate-logs/gate-m14-lx-4.log` | `36161db9` | failed: TC-INS-008 "cluster status through n3", a test defect (`\| head \| grep -q` under pipefail), fixed `56e818d1` |
| LX + SG + DC | `gate-logs/gate-m14-lx-5.log` | `56e818d1` | failed: TC-BKP-006 MinIO `HTTP 499` (known intermittent) |
| LX + SG + DC | `gate-logs/gate-m14-lx-6.log` | `56e818d1` | failed: `tc_mdc_006_xdc_job_is_adopted_*` (XDC bootstrap page over the 60 s transaction limit, pre-M14 code; PROGRESS Known Issues) |
| LX + SG + DC | `gate-logs/gate-m14-lx-7.log` | `56e818d1` | host part **green** (nextest 2172/2172, six drivers, AC-DRV-003, GUI 185, Playwright 27, dist, TC-INS-009, MSI + TC-INS-011); MinIO `HTTP 499` again |
| LX + SG + DC | `gate-logs/gate-m14-lx-7b-minio.log`, `gate-m14-lx-7b-tail.log` | `56e818d1` | the rest of the script, verbatim: MinIO 4/4, Azurite/GCS, OpenBao, local-kms, image TC-INS-007/008 (single node, three nodes), TC-INS-010, TC-INS-009 Docker, DEB/RPM on six distributions, systemd on four (exposure 1.2) **green**; Linux container step failed on `rustegon-txn` `pd_750_fragments_over_two_ranges_*` (process-wide budget, a test defect), fixed `85aca761` |
| LX + SG + DC | `gate-logs/gate-m14-lx-7c-linux.log` | `85aca761` | Linux container step only: stopped for low host memory after clippy and 139 test binaries green: no verdict |
| LX + SG + DC | `gate-logs/gate-m14-lx-8-linux.log` | `85aca761` | Linux container step only, after a Docker Desktop restart: clippy and every crate **green** (229 test binaries, 2153 tests, `rustegond`'s cluster tests included) except `xtask`: `tc_ins_018_signing_is_configured_*` ran `git hash-object` inside the mounted gate worktree, whose `.git` points to a Windows path (a test defect), fixed `30bbfc88` |
| LX + SG + DC | `gate-logs/gate-m14-lx-9-linux-xtask.log` | `30bbfc88` | Linux container, `xtask` only (clippy + `cargo test`, the failing conditions): **green**, 15/15 |
| WN | `gate-logs/gate-m14-wn-1.log` | `593987f7` | `--no-docker`: failed on `tc_mdc_001_six_nodes_in_three_zones_*` (nextest 2172/2173): a zone lost during an intra-zone replica move left two of four voters (PD-789 → ADR-051, joint consensus) |
| ADR-051 | `gate-logs/gate-adr051-1.log` | `079d9037` | `--no-docker`: **green** at the first run — the joint-consensus moves of PD-789: nextest 2174/2174, drivers, GUI 189, Playwright 27, dist, MSI + TC-INS-011 |
| WN | `gate-logs/gate-m14-wn-2.log` | `593987f7` | `--no-docker`: **green** — nextest 2173/2173, six drivers, GUI lint and i18n (1016 messages), unit 189/189, Playwright 27 (TC-SEC-024 through the first-run page, axe on `welcome`), dist, TC-INS-009, MSI + TC-INS-011 with the §11 tables |

**Verdict for LX, SG and DC: every step of `scripts/ci-local.sh` (Docker steps, amd64) green, in a composite run** — host part lx-7, Docker part lx-7b, Linux part lx-8 + lx-9. Between `56e818d1` and `30bbfc88` only two test files changed (`rustegon-txn/tests/fragment.rs`, a test of `xtask/src/main.rs`); both were also run on the host (`cargo test` of the fragment binary 20/20, the two TC-INS-018 tests; clippy clean). No single run of the whole script was green end to end: the intermittents met on the way (MinIO `HTTP 499`, `tc_mdc_006_xdc_job_is_adopted_*`) are outside M14 and listed in PROGRESS Known Issues.

## Exit items

| Item | Evidence | Status |
|---|---|---|
| AC-OPS-004 / FR-OPS-004 rolling upgrade (TC-ENG-005, TC-ENG-006) | cluster and node version records, marker, finalization, rollback, `upgrade check`, `cluster status/wait-healthy/finalize-upgrade` (database-engine.md §8.1); `tc_eng_005_006_rolling_upgrade_of_five_nodes_under_load_rollback_and_finalization` and the unit, engine and single-node tests of the traceability row; gate UG | **passed with a limit**: one build plays N and N+1 (`upgrade.dev_binary_version`), no release precedes 1.0 |
| AC-OPS-006 / FR-OPS-006 diagnostics bundle (TC-OPS-009) | `rustegon debug zip`, `GET /api/v1/diagnostics/logs`; `tc_ops_009_debug_zip_holds_the_listed_artifacts_and_no_secret`; gate DZ | passed (one node per run) |
| AC-INS-002 / FR-INS-002 DEB and RPM (TC-INS-004, 005, 006; 013, 016, 017) | `scripts/package-tests.sh` on Ubuntu 22.04, 24.04, 26.04, Debian 12, Rocky 9, Fedora 45; `scripts/package-systemd-test.sh` on Ubuntu 22.04, 24.04, Debian 12, Rocky 9 (`Type=notify`, journal and log file, clean stop, exposure 1.2 ≤ 2.5); both green in gate LX 1 and in `gate-m14-lx-7b-tail.log` | passed in containers, x86_64 |
| AC-INS-003 / FR-INS-003 Docker (TC-INS-007, TC-INS-008 single node and three nodes) | `scripts/docker-tests.sh`; the three-node part green in `lane-logs/dc3-docker-tests.log` and `gate-m14-lx-7b-tail.log` | passed, amd64 |
| TC-INS-010 deployment of recipe B | container variant in the same script (three nodes, one stopped, each restarted in turn) | **container variant only**: no VMs (PD-780) |
| AC-INS-004 / FR-INS-004 (TC-INS-009; CLI wizard) | unchanged from M14a, in every gate | passed (M14a) |
| FR-INS-004 GUI first run | the first-run page after the turnkey first sign-in (angular-gui.md S02, PD-785 (a)); `welcome.spec.ts`, TC-SEC-024 through it, axe | passed (lane WN) |
| AC-INS-001 / FR-INS-001 MSI (TC-INS-001, 002, 003) | windows.md §11 built: silent properties, upgrade check with rollback, firewall, remove-data, preshutdown; `package-tests.sh --msi` tables and action order (two mutants killed); `msi-smoke.ps1` extended | tables **passed**; the real installs (TC-INS-001…003) **wait for the owner's `scripts/msi-smoke.ps1` run** |
| Signing and SBOM (PD-019, PD-205, PD-782) | `cargo xtask dist --sign`, `packaging/SIGNING.md`, `tc_ins_018_*`; a CycloneDX SBOM per target | prepared; **nothing is signed**: no identity exists |

## Found and fixed on the way

- `rustegon cluster wait-healthy` gave up when its own login was refused for a moment after a restart (found by the five-node test).
- The image's health check never reported a cluster node healthy: it asked in plain text while cluster mode serves TLS (found by the three-node compose test).
- `rustegon node`'s REST helper cut answers at 64 KiB (now 4 MiB; found writing the bundle).
- Test defects, product unchanged: `fr_con_004_new_leader_with_a_lagging_clock_*` (a leadership move asked while a lease proposal was in flight); three `pd_750_*` tests and `tc_ql_008_cancel_*`, then `rustegon-txn`'s `pd_750_fragments_*` (a process-wide budget never restored or shared, visible only under `cargo test`); TC-INS-008's `cluster status` check (a pipe closed early under pipefail); TC-INS-018's stand-in signer (git started inside a worktree mounted in a Linux container).

## Decisions and open points for the owner

| Point | State |
|---|---|
| PD-779 the 1.0 MSI = the turnkey MSI completed; PD-785 the turnkey first sign-in plus a first-run page | **approved as windows.md §11 (DEC-055 (1))**; built in lane WN |
| PD-782 signing identities (Authenticode certificate or service, GPG key, where they live) | deferred to before the 1.0 release (DEC-055 (2)); the step is ready and fails closed |
| PD-783 distribution channels, apt/yum repositories | closed with (a): files and the image for 1.0, repositories later (DEC-055 (3)); nothing is published by the implementation |
| PD-786 a cluster node with a stale marker serves until its version transaction runs | recorded; harmless while nothing is gated, to close with the first gated format |
| PD-787 *healthy* without an under-replication report | recorded; `wait-healthy` uses member liveness and the answering node's ranges |
| arm64 | **out of 1.0** (DEC-055 (4)): x86_64 only; NFR-PORT-001 noted |
| Composite gate of LX, SG, DC | accepted (DEC-055 (5)); one whole green run at the 1.0 closing gate |
| PD-788 XDC bootstrap liveness | opened, fix before the 1.0 closing gate (DEC-055 (6)) |
| `tc_shd_005` pause under load; PD-776 | untouched, as instructed |

## Not covered / limits

- **x86_64 only.** This host's Docker cannot run arm64 containers (`exec format error`): no arm64 image, package or container test in M14 (M14a had them under QEMU). `RGN_LINUX_PLATFORMS=amd64` leaves arm64 out of the gate; that is not a pass for arm64.
- **Containers, not machines.** No Windows Server 2019/2022/2025 VM, no VM deployment of recipe B, no real Linux host (PD-780).
- **No second release.** Rolling upgrade, package upgrade (the same binaries repackaged with a higher version) and the compose restarts all run one build.
- The Unix code of `sd_notify.rs` is compiled and unit-tested only in the Linux container step; `STOPPING=1` is not asserted by a test.
- The bundle: one node per run; no backups, jobs or running queries; canaries without backup credentials or a session token; not run against a real cluster.
- `dist --sign` with a real certificate, DEB/RPM signatures of their own and the image's cosign signature were not run (no identity; PD-782, PD-783).
- No concurrent finalization/rollback test; no mutant for the cluster-mode stop on `RGN-5007`.
