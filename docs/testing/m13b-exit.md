# M13b exit evidence — cluster backup, destinations, schedules, KMS

> 2026-12-15, for the owner's review. Exit items from [development-phases.md](../implementation/development-phases.md) (M13b **Exit**): TC-BKP-*, TC-EAR-005/006, AC-BKP-001…005, AC-EAR-002/003 ([acceptance-criteria.md](acceptance-criteria.md)). OIDC moved after R3 (DEC-045 (6)) and is not an exit item.
> **Updated 2026-12-15 afternoon** after TC-BKP-003 and TC-BKP-012 were added (`a426804`): see "Gate run on `a426804`" below; those two items are no longer open.
> Every status below comes from runs on `main` `1dcca95`, Windows 11 host `dev-win11-x64`: one run of `bash scripts/ci-local.sh --no-docker` in the clean worktree `../rustegon-gate`, then the script's Docker emulator steps run alone on the same tree. Nothing here is copied from earlier runs, except where a row says so.

## Gate run

| Step | Result |
|---|---|
| `scripts/ci-local.sh --no-docker` on `1dcca95` (log `gate-logs/gate-1dcca95-1.log`, 13:48, exit 0) | green at the first run on this commit |
| fmt, clippy `-D warnings` | green |
| nextest `--workspace --all-features --profile ci` | `2108 tests run: 2108 passed (28 slow), 3 skipped`; no `FAIL` line in the log |
| doctest, rustdoc `-D warnings`, `cargo deny check`, `cargo audit`, buf lint, buf breaking vs `api-v1-alpha` | green |
| oasdiff breaking vs `api-v1-alpha` | "No breaking changes to report, but the specs are different" |
| drivers | .NET 908 passed, 0 failed; Java JDK 21 + 25 `BUILD SUCCESSFUL` (JPMS smoke on both); Node green; Python 168 passed; Go green; Rust 43/43; AC-DRV-003 126/126 for each of the 7 result files, R1 coverage 130/130 |
| GUI | lint + i18n (961 messages, it/de/es/fr complete), coverage map (100 operations, 74 reachable, 26 excluded with a reason), unit 182/182, build, Playwright 27 passed (the axe pass now includes `/backup/schedules`) |
| TC-INS-009 walk-through from the host archive; MSI + TC-INS-011 | green |
| Docker emulator steps of `ci-local.sh` run alone on `1dcca95` (log `gate-logs/emulators-1dcca95-1.log`, exit 0) | TC-BKP-006 MinIO (`bitnamilegacy/minio@sha256:451fe685…a349c`) 4/4; TC-BKP-007/008 Azurite (strict) + fake-gcs-server 2/2; TC-EAR-005 OpenBao v2.7.3 5/5; TC-EAR-005 local-kms 1/1 |
| Not run | linux/amd64 and linux/arm64 container runs, Docker image and DEB/RPM package tests (the rest of the full mode); `rustegon-sim --seeds 200 --workload all` |

The first gate run on `298a215` failed on two cluster tests (`tc_shd_001_size_split_after_flushes_keeps_every_write`, `tc_ops_007_drain_moves_leases_and_decommission_empties_the_node`): node 3 could not bind its peer port (os error 10048), because the harness took ports from `bind(:0)` and another process got one before the node bound it (seen before, PROGRESS 2026-12-08 item 3b). Fixed in `1dcca95`: the cluster harness picks peer ports below the OS ephemeral range. Afterwards the `cluster` binary passed 33/33 alone, and the gate above passed.

## Gate run on `a426804` (TC-BKP-003, TC-BKP-012)

| Step | Result |
|---|---|
| `scripts/ci-local.sh --no-docker` on `a426804` (log `gate-logs/gate-a426804-1.log`, 15:50, exit 0) | green at the first run |
| nextest `--workspace --all-features --profile ci` | `2110 tests run: 2110 passed (37 slow), 3 skipped`; no `FAIL` line |
| every other step of the run above (doctest, rustdoc, deny, audit, buf, oasdiff, drivers, GUI, Playwright 27, TC-INS-009, MSI + TC-INS-011) | green (.NET 908, Python 168, Rust 43/43, AC-DRV-003 7×126) |
| before the gate | both new tests 3/3 runs each; `rustegon-backup` + `rustegond` 243/243; workspace clippy clean |
| emulator steps | not rerun on `a426804` (no change to destinations or KMS since `1dcca95`) |

`a426804` also makes `rustegond` read `backup.export_part_bytes` (specified hidden setting, default 64 MiB unchanged), logs `job started` (`job`, `kind`, `resumed`) when a node starts a durable job, and lets the cluster tests' `wait_job` retry retryable errors while range 1 changes hands.

## Exit table

All tests named here ran in the steps above and **passed**; `crate::binary` names the integration-test binary. M13a items stay as in [m13a-exit.md](m13a-exit.md) and pass again in this nextest run.

| Exit item | What proves it | Tests | Status |
|---|---|---|---|
| **TC-BKP-001** / **AC-BKP-001** backup under writes restored equals the source at T (cluster / database / collection, remapped ids) | M13a single-node tests; cluster backup at the minimum closed timestamp (protected timestamp, ADR-048); restore of the chain under new database, collection and index ids equals the source spans at T; a three-node backup job then a restore under a new name | `rustegon-backup::cluster_backup` `ac_bkp_001_cluster_restore_remaps_ids_and_equals_the_source`, `tc_bkp_019_failed_restore_leaves_nothing_and_offline_objects_are_invisible`; `rustegond::cluster` `tc_bkp_018_cluster_backup_job_over_grpc_on_three_nodes`, `pd_303_cluster_dump_over_grpc_holds_every_document` | Met |
| **TC-BKP-002** incremental chain | a full then an incremental `.cbck`; the chain restored at the incremental's T; an incremental whose base is below a GC floor is refused (DEC-047 (2)) | `rustegon-backup::cluster_backup` `tc_bkp_018_full_then_incremental_cluster_backup`, `ac_bkp_001_cluster_restore_remaps_ids_and_equals_the_source`; engine `pd_757_export_changes_reports_updates_deletes_and_inserts_since_from` | Met in the library; no test carries the id TC-BKP-002, and no incremental runs through `rustegond` |
| **TC-BKP-003** cluster → other cluster restore | a backup of cluster A (three nodes, its own CA) at a destination both may use; A stops; cluster B (three other nodes, another CA) lists it, restores it, holds every document of the backup and none written after it | `rustegond::cluster` `tc_bkp_003_cluster_backup_restores_into_another_cluster` | Met (gate on `a426804`) |
| **TC-BKP-004** / **AC-BKP-002** PITR | single-node PITR (M13a) | see m13a-exit.md | Met for a single node; **cluster PITR not built** |
| **TC-BKP-005** / **AC-BKP-003** snapshots | M13a | see m13a-exit.md | Met for a single node; snapshots in cluster mode not tested |
| **TC-BKP-006…009** / **AC-BKP-004** destinations | MinIO, Azurite (strict mode), fake-gcs-server, local (above); unit tests of SigV4, Shared Key and the GCS JWT | `rustegon-backup::s3_minio` `tc_bkp_006_minio_*` (4); `rustegon-backup::object_stores` `tc_bkp_007_azurite_backup_round_trip_listing_and_refusal`, `tc_bkp_008_fake_gcs_backup_round_trip_listing_and_refusal`; units `dest::azure::tests::tc_bkp_007_*`, `dest::gcs::tests::tc_bkp_008_*`; TC-BKP-009 as in M13a | Met on emulators; real Azure/GCS accounts not used (DEC-045 (1)); UNC paths not tested |
| **TC-BKP-010** / **AC-BKP-005** (verify) | M13a, plus cluster backups listed/verified kind-blind, damage reported as RGN-5002 | M13a tests; `rustegon-backup::cluster_backup` `tc_bkp_018_full_then_incremental_cluster_backup`; `any::tests::pd_761_*` | Met |
| **TC-BKP-011** / **AC-BKP-005** (schedules and retention) | cron, due, claim, retention by chain (units and a real destination); CLI create/list/delete against `rustegond` (incremental on a single node RGN-1001, second schedule on a destination RGN-1031, outside the allowlist RGN-4002, unknown name RGN-1030); a single node fires `* * * * *` at the next minute, takes a node backup that deep-verifies, records `backup <id>`, and its retention deletes a 40-day-old backup and an old incomplete one while keeping a 1-day-old one; three nodes on one schedule: one fire, one `cluster_backup` job that succeeds, one `.cbck` at the shared destination; GUI screen | `rustegon-backup` `schedule::cron::tests::tc_bkp_011_*`, `schedule::tests::tc_bkp_011_*`, `schedule::retention::tests::tc_bkp_011_*`, `rustegon-backup::schedule_retention` `tc_bkp_011_retention_deletes_old_backups_and_keeps_the_newest`; `rustegon-cli::cli` `tc_bkp_011_cli_backup_schedule_create_list_delete_against_rustegond`; `rustegond::backup` `tc_bkp_011_schedule_takes_a_backup_and_applies_retention_on_a_live_rustegond`; `rustegond::cluster` `tc_bkp_011_cluster_schedule_fire_is_taken_by_one_node_and_starts_one_job`; GUI `backup.spec.ts` `tc_gui_bkp_011_*` (4); golden `grpc-backup.json`, `rest-backup.json` | Met (PD-765 provisional) |
| **TC-BKP-012** job resume after node kill | a job whose node loses its lease is adopted by another node and finished at the same T with its protection; a durable job adopted after its lease expires resumes from its checkpoint | `rustegon-backup::cluster_backup` `tc_bkp_018_adopted_job_keeps_t_and_protection`; `tc_eng_003_job_adopted_after_the_lease_expires_resumes_from_its_checkpoint`, `tc_eng_003_engine_job_survives_a_reopen_and_is_adopted_after_its_lease`; `rustegond::cluster` `tc_bkp_012_cluster_backup_job_resumes_on_another_node_after_its_node_is_killed` (the node running the job, found by its `job started` log, killed mid-export; after the 30 s lease one survivor logs `resumed` and commits the backup; documents written after the kill are not in it, so T was kept) | Met (gate on `a426804`) |
| **TC-BKP-013…017**, **TC-BKP-018/019** | logical dump/restore, store lock, `.bak`, online restore, dump format v2; cluster backup job and failed restore | `rustegond::cli` `tc_bkp_014_*`; `rustegon-backup::bak` `tc_bkp_015_*`; `rustegond::online_restore` `tc_bkp_016_*`; `rustegon-server::backup_logical` `tc_bkp_017_*`; `rustegon-backup::cluster_backup` `tc_bkp_018_*`, `tc_bkp_019_*` | Met |
| **TC-EAR-005** / **AC-EAR-002** KMS providers | Vault (OpenBao) and AWS (local-kms) in Docker, Azure Key Vault and GCP Cloud KMS by contract tests, DPAPI on Windows; a real node moves from a key file to Vault and to DPAPI and refuses to start without the key | `rustegon-security::kms_openbao` `tc_ear_005_openbao_wraps_and_unwraps_the_local_kek`; `rustegon-security::kms_aws_local` `tc_ear_005_aws_kms_emulator_wraps_and_unwraps_the_local_kek`; `kms_azure_contract` `tc_ear_005_azure_key_vault_contract`; `kms_gcp_contract` `tc_ear_005_gcp_cloud_kms_contract`; `kms::dpapi` `pd_014_dpapi_round_trip_and_entropy_binding`; `rustegon-cli::e2e_kms` `tc_ear_005_e2e_node_moves_from_a_key_file_to_vault_and_refuses_without_it`, `pd_014_e2e_node_moves_from_a_key_file_to_dpapi` | Met as DEC-045 (1) defines it; one real smoke test per cloud stays open before 1.0 |
| **TC-EAR-006** / **AC-EAR-003** online KEK rotation | engine rotation without rewriting data; `rustegond` rotates under writes, takes a backup under the new KEK, restarts with the new key only and refuses the old one | engine `tc_ear_006_kek_rotates_online_without_rewriting_data`; `rustegond::ear` `tc_ear_006_rustegond_rotates_the_kek_under_writes_and_restarts_with_the_new_key_only`; `ring::tests::pd_763_*`, `registry::tests::pd_763_*` | Met |

## Open points for the owner

1. Closed: **TC-BKP-003** (restore into another cluster) and **TC-BKP-012** (job resumed after its node is killed), gate on `a426804`.
2. **Cluster PITR (TC-BKP-004 in a cluster)**: not built. PITR exists for a single node only (M13a). AC-BKP-002 is met for a single node.
3. **TC-BKP-012 timing**: the test needs the export to last a few seconds (parts of 2 KiB); a much faster host could finish the job before the kill, and the test then fails with that message instead of passing. `backup.rate_limit`, `backup.protection_lease` and `backup.max_concurrent_exports_per_node` are specified but not implemented.
4. **Schedules (PD-765, provisional)**: no dry-run listing of what retention would delete; PITR segments are not pruned by retention; a single node refuses `incremental_cron`.
5. **Clouds**: no real Azure, GCS, AWS KMS, Azure Key Vault or GCP KMS account was used (DEC-045 (1)); Azure Entra ID authentication is not built (PD-764 (b)).
6. **Gate scope**: the linux/amd64 and arm64 containers, the image and package tests and the simulator were not run on `1dcca95` nor on `a426804`.

Possible owner decisions: accept the exit with points 2–6 recorded as known limits (as for M13a), or ask for cluster PITR (point 2, a larger piece of work) first.
