# Backup and Restore

> Status: **Definitive**. Feature F29. Crate `rustegon-backup`. Milestone M13.

## 1. Concepts
| Term | Definition |
|---|---|
| Full backup | All data of the scope as of a single cluster timestamp `T` (MVCC snapshot); online, no write blocking |
| Incremental backup | Changes in `(T_prev, T]` (MVCC versions and tombstones; SST time-bounded iteration) chained to a full backup |
| Backup chain | full + ordered incrementals; restore applies in order |
| PITR log | continuous archive of change feed (rangefeeds) into the destination, segmented per 5 min, enabling restore to any ts in `[T_full, latest_archived]` |
| Local snapshot | node-local hard-link checkpoint (storage-engine §10) — fast, same node, not a substitute for backups |
| Scope | cluster, database(s), collection(s) |

## 2. Backup architecture
```mermaid
sequenceDiagram
  participant U as Operator/Schedule
  participant J as Backup job (leased)
  participant L as Leaseholders / replicas
  participant D as Destination (S3/Azure/GCS/FS)
  U->>J: START BACKUP scope TO dest
  J->>J: choose T = now − 10s; protected timestamp T (prevents GC)
  J->>L: ExportSpan(span, T, [T_prev]) per range (parallel, rate-limited)
  L->>D: write SST files (encrypted with backup DEKs, compressed)
  J->>D: write manifest (descriptors at T, span → files, checksums, chain info)
  J->>D: write BACKUP_COMPLETE marker
  J->>J: release protected timestamp
```
- Exports run on any replica with closed ts ≥ T (prefer followers to offload leaseholders).
- Manifest includes schema descriptors (catalog at T), users/roles (cluster scope only, optional), zone configs, format versions, per-file BLAKE3 checksums, encryption key ids.
- Encryption: per-backup DEK wrapped with backup KEK (provider like EAR); backups readable without the source cluster (portable) given the KEK.
- Throughput controls: `backup.max_concurrent_exports_per_node` (2), `backup.rate_limit` (100 MiB/s per node).
- Failure: job resumes from checkpoint (completed spans recorded); incomplete backups lack the COMPLETE marker and are ignored by restore and cleaned by retention.

## 3. Operations (CLI, RGQL, API, GUI S22/S23)
```bash
# Full backup of a database to S3
rustegon backup start --scope database:shop --dest 's3://acme-backups/rustegon/shop?region=eu-south-1' \
        --credentials-file /etc/rustegon/secrets/s3.json --kek file:/etc/rustegon/secrets/backup-kek.key
# Incremental on top of latest chain
rustegon backup start --scope database:shop --dest s3://… --incremental
# Enable PITR log archive
rustegon backup pitr enable --scope cluster --dest s3://… --retention 7d
# Schedule: full weekly + incremental hourly, keep 30 days
rustegon backup schedule create --name nightly --scope cluster --dest s3://… \
        --full '0 2 * * SUN' --incremental '0 * * * *' --retention 30d
rustegon backup list --dest s3://…
rustegon backup verify --dest s3://… --id <backup_id> [--deep]   # deep = read & checksum every file
```
RGQL equivalents: `BACKUP DATABASE shop TO 's3://…' WITH (incremental = true)`, `RESTORE DATABASE shop FROM 's3://…' AS OF SYSTEM TIME '…' WITH (into_db = 'shop_restored')`.

## 4. Restore
```bash
# Restore a database into a new name (safe default)
rustegon restore start --from s3://… --scope database:shop --into-database shop_restored
# Point-in-time restore of a collection
rustegon restore start --from s3://… --scope collection:shop.orders --as-of '2026-11-02T10:15:00Z' --into-collection shop.orders_pitr
# Full cluster restore into an empty cluster
rustegon restore start --from s3://… --scope cluster
```
- Process: validate chain & checksums → create descriptors (new ids) in OFFLINE state → ingest SSTs per range (ADR-023, timestamps rewritten to restore ts) → apply incrementals → apply PITR log up to target ts → rebuild async indexes (vector, map-reduce) → bring ONLINE atomically.
- Overwriting an existing database requires `--replace` + typed confirmation; it drops the target after restore succeeds (no partial state visible).
- Users/roles restored only for cluster scope with `--include-security`.

## 5. Local snapshots
`rustegon snapshot create --name pre-upgrade` (all stores on the node; seconds), `rustegon snapshot list`, `rustegon snapshot restore --name …` (node offline; cluster mode: node rejoins and catches up via Raft — only valid within log retention, otherwise snapshot is refused). Mainly for single-node deployments and pre-upgrade safety.

## 6. Retention and deletion
Schedules apply retention by chain (a full is deleted only with its dependent incrementals). PITR log segments older than retention are deleted. Deletion is a job with dry-run listing.

### Schedules and retention as built (M13b; *Provisional (PD-765)*, AC-BKP-005, TC-BKP-011)
- **Schedule record** v1 at `0x02 'w' ‖ name` (JSON `{schedule_format: 1, name, destination, full_cron, incremental_cron?, databases, retention_days, created_by, created_at_ms, last_fire_ms, last_outcome?}`; fixture `crates/rustegon-backup/tests/fixtures/formats/backup-schedule/1/record.json`), written through serializable system transactions, so every node of a cluster sees the same schedules. Names: 1–64 of `[A-Za-z0-9._-]`. At most one schedule per destination (retention owns what is there; use a prefix or directory per schedule).
- **Cron**: five fields `minute hour day-of-month month day-of-week`, **UTC**; `*`, numbers, `a-b`, lists, steps `*/n` and `a-b/n`, month names `JAN`–`DEC`, day names `SUN`–`SAT` (`0` and `7` are Sunday); when both day fields are restricted a day matches either (classic cron). An expression with no fire time in the next 5 years is refused (RGN-1001).
- **Firing**: every node ticks (`backup.schedule_tick_secs`, default 30). A schedule is due at the latest cron time `t ≤ now` (full or incremental; full wins at the same minute) with `t > last_fire_ms`. The node that commits `last_fire_ms = t` in a transaction runs that fire; the others see it taken. A fire more than 1 hour late is skipped (`last_outcome = "missed"`). Single node: a node backup (`<id>.bak`, as `CreateBackup`); an `incremental_cron` is refused (node backups have no chain). Cluster mode: a `cluster_backup` job (`StartClusterBackup`), full at full times, incremental at incremental times from the newest complete cluster backup at the destination (a full when there is none); `databases` empty = the whole cluster. `last_outcome` records the backup id (single node) or the job id (cluster), or the error.
- **Retention** runs at each fire, before the new backup: the complete backups at the destination are grouped into chains (a node backup alone; a cluster full with the incrementals that continue it); a chain is deleted when its newest backup is older than `retention_days` (≥ 1), never the newest chain. Backups without `COMPLETE` whose id time is older than `retention_days` are deleted too. Deleting removes every object of the backup (`<id>.bak`, `<id>.cbck` or `backups/<id>/…`), `COMPLETE` first so a half-deleted backup is never listed.
- **API** (`BackupService`, privilege `backup` on `cluster`, the destination passes the allowlist at creation): `CreateBackupSchedule` (RGN-1031 for an existing name or destination), `ListBackupSchedules` (with each schedule's next full and incremental time), `DeleteBackupSchedule` (RGN-1030 for an unknown name). REST `GET`/`POST /api/v1/backup-schedules`, `DELETE /api/v1/backup-schedules/{name}`. CLI `rustegon backup schedule create --name --dest --full CRON [--incremental CRON] [--database DB]… --retention-days N`, `schedule list`, `schedule delete --name`. GUI `/backup/schedules`.
- **Not done**: a dry-run listing of what retention would delete; PITR segment retention.

## 7. RPO / RTO guidance
| Setup | RPO | RTO (estimate, to be measured) |
|---|---|---|
| Hourly incrementals | ≤ 1 h | depends on size; restore throughput Target ≥ 200 MiB/s/node |
| PITR log enabled | ≤ 5 min (segment interval; ⚙ down to 30 s) | same + log replay |
| XDC DR cluster | replication lag (seconds) | minutes (failover) |

## 8. Errors
Destination auth/permission errors (provider message surfaced), `RGN-1030` (backup id not found), `RGN-5002` (checksum mismatch during verify/restore), `RGN-4006` (backup KEK unavailable), `RGN-5007` (backup format newer than server).

## 9. Tests
TC-BKP-001 backup under load + restore equality (checksums per collection at T); TC-BKP-002 incremental chain; TC-BKP-003 cluster→other cluster restore; TC-BKP-004 PITR random ts; TC-BKP-005 local snapshots; TC-BKP-006…009 destinations (MinIO, Azurite, fake-gcs-server, local/UNC); TC-BKP-010 verify detects corruption; TC-BKP-011 schedules & retention; TC-BKP-012 job resume after node kill (`rustegond/tests/cluster.rs` `tc_bkp_012_cluster_backup_job_resumes_on_another_node_after_its_node_is_killed`; TC-BKP-003: `tc_bkp_003_cluster_backup_restores_into_another_cluster`); TC-BKP-013 logical dump/restore round trip under write load (FR-BKP-007); TC-BKP-014 data-directory lock: a second server or an offline restore on a store in use is refused (PD-068); TC-BKP-015 single-file `.bak`: one object, listed/verified/restored like a directory backup, damage and newer formats refused, readable by `tar`, v1 fixture (ADR-037); TC-BKP-016 online restore: a running node replaced by a backup without leaving the process, users and roles from the backup, the replaced store kept, an accepted restore resumed at the next start, a failure before the swap leaves the store served unchanged (ADR-037); TC-BKP-017 logical dump format v2: TTL options and TTL indexes, document counters, revisions and the revision bin survive dump → restore on both restore paths, expiry is enforced and swept after the restore, the v1 fixture still restores, a crash during the restore leaves a collection absent or complete with its counters and revisions (FR-BKP-007, FR-TTL-001, FR-CNT-001, FR-REV-001; "Logical dump format v2" below).

## Single-node scope (M13a, DEC-019)
Before replication exists, the same commands work on a single node, so the first release already has "backup in one command":
- `rustegon backup create --to <dest>`: online and consistent at an MVCC timestamp T, built on a storage checkpoint (hard links, M1) streamed to the destination with a manifest and per-file checksums; writes continue during the backup.
- `rustegon backup verify` and `rustegon backup restore --into <empty data dir>`; local snapshots (FR-BKP-003).
- PITR on a single node: the archived single-voter log segments (the WAL) are copied after every segment roll; restore = backup + replay to the chosen timestamp (FR-BKP-002).
- `rustegon dump` / `rustegon restore` (FR-BKP-007): logical export per collection in canonical extended JSON plus a metadata file (collection options, validators, index definitions), read at one MVCC snapshot; import rebuilds indexes. Portable across versions, slower than physical backup.
- Destinations in M13a: local/NFS and S3-compatible; Azure Blob, GCS, incremental chains, cluster-consistent backup across ranges, KMS and schedules follow in M13b.

### Engine primitives (M13a lane BD)
*Provisional (PD-063, PD-067, PD-068, PD-079); API list in database-engine.md §7.1.*
- **Consistency point T** (PD-063): a write fence closes T (TsCache low-water mark raised to T under the range latch, then a wait for transactions holding intents at or below T; idle ones past `txn.liveness_timeout` are aborted; default bound 120 s, cancellable) — writes never stop. The checkpoint taken after it (`EmbeddedDb::consistent_checkpoint`) also contains commits above T and the intents of transactions still running; the manifest records T, the exact applied index/term inside the image and its seqno.
- **Physical restore** (for BE): files into an empty store root — the checkpoint without `keys/` in `<store>/lsm/`, `keys/registry.enc` (encrypted stores) in `<store>/keys/registry.enc` — then `EmbeddedDb::open_restored` with `{T, applied_index, applied_term}`: it bootstraps the Raft log, opens the store, moves the HLC past T and **reverts the store to T** (aborts every intent and transaction record, deletes every version above T), so the restored store equals the source read at T. Re-running it after a crash completes it. The same revert serves PITR after its replay (PD-066).
- **Logical dump** (PD-067): `EmbeddedDb::pin_snapshot` (closed T + GC pin, released on drop) and `scan_at` (batched committed-only reads at T, no transaction, so not bounded by `txn.max_duration`); `databases_at` / `collections_at` / `indexes_at` give the metadata at T. **Refused in cluster mode** (RGN-2009 `reason = cluster_mode`, 2026-12-11, PD-303): the scan reads this node's engine, which holds only the ranges it has replicas of, without a lease fence, and the GC pin protects this node only — a dump could silently miss documents. The cluster dump comes with M13b.
- **Logical restore** (PD-067; FR-BLK-002, bulk-import.md §8): an existing target is refused with `RGN-1031` unless dropped; each collection then loads through the bulk import fast path (`start_fast_import` `CREATE` with the dumped options, validator and indexes; keeps `_id`, `_createdAt`, `_updatedAt`; new `_rev`; validators skipped) and appears complete, with its validator, indexes, counters and revisions, once its last file has arrived (format v2 below). Where the fast path is refused (cluster mode, PITR archiving on) the restore falls back to `prepare_import_target` → `import_documents` (bounded transactions) → `set_collection_options` (validator) → `create_index`.
- **Data-directory lock** (PD-068): `<data_dir>/store/LOCK` is held by `rustegond` (through its engine) and by `StoreLock::acquire` in offline tools; a held lock is `RGN-3002`. Offline restore and snapshot restore must hold it for their whole run.

### Backup format v1 (M13a)
Implemented by `rustegon-backup` (PD-064). Layout at a destination (`<prefix>` = the directory of a local/NFS/UNC destination, or bucket + prefix of an S3 destination):
```text
<prefix>/backups/<id>/manifest.json       versioned JSON manifest (below)
<prefix>/backups/<id>/lsm/*.sst           SSTs of the checkpoint
<prefix>/backups/<id>/lsm/MANIFEST-*, CURRENT   the checkpoint's version set
<prefix>/backups/<id>/keys/registry.enc   DEK registry wrapped by the KEK (encrypted stores only)
<prefix>/backups/<id>/COMPLETE            written last: "blake3:<hex of manifest.json>\n"
```
- **Id**: `<UTC yyyymmddThhmmssZ>-<8 random hex digits>`, e.g. `20261109T101500Z-3fa85f64`, so ids sort chronologically. Readers accept any id of 1–64 characters `[A-Za-z0-9._-]` not starting with `.`.
- **Keys** (relative paths) are `/`-separated segments of `[A-Za-z0-9._-]`, never `.`/`..`; manifests with other paths are rejected as corrupt, so a restore cannot write outside its target.
- **Commit protocol**: files are uploaded first (BLAKE3 computed while streaming), then `manifest.json`, then `COMPLETE`. Each object is written atomically (local: temp file `<name>~partial` + fsync + rename + directory fsync; S3: single or multipart PUT). A backup without `COMPLETE` is ignored by list, verify and restore (`RGN-1030`) and is left for retention; on a failed write the uploaded objects are deleted on a best-effort basis.
- **`manifest.json`** (format 1; fixture `crates/rustegon-backup/tests/fixtures/formats/backup-manifest/1/manifest.json`):

| Field | Meaning |
|---|---|
| `format_version` | `1`. Read first: a newer version fails with `RGN-5007` before anything else is parsed; unknown fields are ignored |
| `backup_id` | the id, equal to the directory name |
| `created_at` | RFC 3339 UTC, second precision |
| `consistency.timestamp` | consistency point T as HLC `{wall` (ns since epoch)`, logical}` (PD-063) |
| `consistency.applied_index`, `applied_term` | last Raft entry included in the image |
| `consistency.storage_seqno` | every storage write with seqno ≤ this value is in the image |
| `source` | `cluster_id`, `node_id`, `server_version` of the source |
| `encryption` | `{"mode": "plaintext"}` or `{"mode": "kek", "kek_id": "…"}` (the KEK that unwraps `keys/registry.enc`; backup KEK = store KEK in M13a) |
| `files[]` | `path` (relative key), `size` (bytes), `blake3` (64 hex digits), sorted by path |

- **Verify**: shallow = `COMPLETE` present and matching the manifest hash, manifest valid, every file present with its size; deep (`--deep`) also reads every file and compares BLAKE3. Missing, truncated or corrupt files, a tampered manifest or marker are `RGN-5002`.
- **Restore (files)**: only into an empty or absent directory (`RGN-1031` otherwise); every file is checked against size and BLAKE3 while it downloads and renamed into place only when it matches (`RGN-5002`). A failed restore leaves a non-empty target that must be wiped before retrying.
- **Destinations**: a plain path (`/var/backups`, `D:\backups`, `\\nas\share\rg`), `file:///path` / `file:///D:/path` / `file://server/share/path` (UNC), `s3://bucket/prefix?region=…&endpoint=https://…` (S3-compatible, below), `azure://account/container/prefix` and `gs://bucket/prefix` (M13b, below). Credentials are never part of the URL (PD-065). An unreachable destination is `RGN-3002`.

### S3-compatible destination (M13a lane BS3)
*Provisional (PD-065, PD-086, PD-087).* `s3://bucket/prefix` works with AWS S3 and S3-compatible stores (MinIO, Ceph RGW, …) through a built-in Signature Version 4 client (no AWS SDK, no `aws-lc`; TLS through rustls with the `ring` provider).

- **URL**: `s3://<bucket>[/<prefix>][?region=<region>&endpoint=<http(s)://host[:port]>]`. `region=` and `endpoint=` override the settings below; the prefix may contain any characters (percent-encoded in the URL).
- **Settings** (`[backup.s3]` in `rustegond.toml`, wired by the server; offline CLI commands use the defaults plus their own options):

| Setting | Default | Meaning |
|---|---|---|
| `credentials_file` | — (env) | JSON `{"access_key_id": "…", "secret_access_key": "…", "session_token": "…"}` (token optional; the `aws sts` spellings `AccessKeyId`/`SecretAccessKey`/`SessionToken` are accepted). Without it: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`. A configured file that cannot be read is an error, never a fallback to the environment. Re-read at every operation (rotation needs no restart) |
| `endpoint` | `AWS_ENDPOINT_URL_S3`, `AWS_ENDPOINT_URL`, else `https://s3.<region>.amazonaws.com` | S3-compatible endpoint; `http://` only when written explicitly (a warning is logged) |
| `region` | `AWS_REGION`, `AWS_DEFAULT_REGION`, else `us-east-1` | signing region |
| `force_path_style` | path-style for a custom endpoint, an IP literal or a bucket with dots; virtual-hosted otherwise | `https://host/bucket/key` vs `https://bucket.host/key` |
| `ca_file` | operating-system trust store | PEM CA bundle that replaces the system roots (private CA, self-signed MinIO) |
| `part_size_mib` | 16 (5–512) | multipart part size; objects up to this size are one `PUT`; raised automatically to stay within 10 000 parts |
| `max_attempts` | 5 | attempts per request for transient failures |
| `connect_timeout_secs` / `request_timeout_secs` | 10 / 300 | TCP+TLS connect; one request including its body |

- **Credentials** never travel in an RPC or on a command line, and are never logged (`Redacted`); errors name the file, not its content. Offline: `rustegon backup verify --dest s3://… --id <id> [--deep] [--s3-credentials-file <json>] [--s3-ca <pem>]`.
- **Atomicity**: an object is one `PUT` or a multipart upload; S3 shows it only when complete, so `COMPLETE`, written last, stays the commit point. A failed multipart upload is aborted; one interrupted by a crash stays invisible and should be reclaimed by a bucket lifecycle rule (`AbortIncompleteMultipartUpload`, e.g. after 7 days). Every request signs the SHA-256 of its body, so the store rejects a body corrupted in transit; ranged reads use `If-Match` on the ETag seen when the object was opened.
- **Retries**: connection errors, timeouts, HTTP 5xx, 429, `SlowDown` and `RequestTimeout` are retried with jittered exponential backoff (200 ms doubling, cap 10 s). Errors are `RGN-3002` with the S3 code and message (`retryable` false for 403/404/400-class answers), a missing object `RGN-1030`, MinIO "storage full" (507) `RGN-5003`.
- **Minimum IAM policy** (bucket `acme-backups`, prefix `rustegon/`); `s3:AbortMultipartUpload` is needed for the cleanup of failed uploads, `s3:DeleteObject` for the cleanup of failed backups and for retention:
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::acme-backups",
     "Condition": {"StringLike": {"s3:prefix": ["rustegon/*"]}}},
    {"Effect": "Allow",
     "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:AbortMultipartUpload"],
     "Resource": "arn:aws:s3:::acme-backups/rustegon/*"}
  ]
}
```
- **Tests**: TC-BKP-006 (backup round trip, listing pagination, wrong credentials, and PITR with base backup and log archive on S3 restored to several T, plaintext and encrypted) runs against MinIO (`bitnamilegacy/minio@sha256:451fe6858cb770cc9d0e77ba811ce287420f781c7c1b806a386f6896471a349c`, minio `DEVELOPMENT.2025-05-24T17-08-30Z`, PD-093; MinIO no longer publishes community images) in `scripts/ci-local.sh` docker mode (`RUSTEGON_TEST_S3_ENDPOINT`, `RUSTEGON_TEST_S3_ACCESS_KEY`, `RUSTEGON_TEST_S3_SECRET_KEY`; without them the test skips itself); the unit level runs everywhere against an in-process fake S3 server that checks every signature independently.

### Azure Blob and GCS destinations (M13b)
*Provisional (PD-764).* Same `Destination` contract as S3 (immutable objects that appear only when complete, `COMPLETE` written last stays the commit point, ranged reads that fail if the object changed, retries with jittered backoff, errors mapped as for S3: `RGN-3002`, `RGN-1030` for a missing object, `RGN-5003` when the store is full), through hand-written clients on `rustegon-net::http` (no SDK).

- **URLs**: `azure://<account>/<container>[/<prefix>][?endpoint=http(s)://host[:port][/path]]` (account 3–24 lowercase letters or digits; container 3–63 lowercase letters, digits and `-`); default endpoint `https://<account>.blob.core.windows.net`, an endpoint with a path is used as a base (Azurite: `http://127.0.0.1:10000/devstoreaccount1`). `gs://<bucket>[/<prefix>][?endpoint=]` (bucket 3–63 lowercase letters, digits, `-`, `_`, `.`); default endpoint `https://storage.googleapis.com`. The allowlist matches them like S3 (account + container or bucket, prefix by segments, endpoint).
- **Settings** `[backup.azure]` and `[backup.gcs]` (same keys): `credentials_file`, `endpoint`, `ca_file`, `part_size_mib` (16, 1–512: Put Block size for Azure, resumable chunk size for GCS; objects up to it are one request), `max_attempts` (5), `connect_timeout_secs` / `request_timeout_secs` (10 / 300).
- **Azure credentials**: `credentials_file` JSON `{"account_key": "…"}` (Shared Key, HMAC-SHA256 of the canonical request) or `{"sas_token": "…"}` (appended to every request, needs read, write, delete, list on the container); without a file `AZURE_STORAGE_KEY`, else `AZURE_STORAGE_SAS_TOKEN`. Requests use `x-ms-version: 2021-08-06`. Objects above the part size are Put Block × n + Put Block List (blocks stay uncommitted, i.e. invisible, until the list is committed; uncommitted blocks expire after 7 days). Ranged reads send `x-ms-range` and `If-Match`.
- **GCS credentials**: `credentials_file` or `GOOGLE_APPLICATION_CREDENTIALS`: a service-account JSON key; the node signs an RS256 assertion (scope `devstorage.read_write`) and trades it at the key's `token_uri` for a bearer token, renewed 5 minutes before it expires. `STORAGE_EMULATOR_HOST` (`host:port`, the Google client libraries' convention) sets the endpoint to `http://host:port` without authentication; a custom `endpoint` without any credentials also sends none (emulators); the default endpoint without credentials is refused. Objects above the part size use a resumable upload (an object exists only when its last chunk is accepted; a failed upload is cancelled); reads are `alt=media` ranged GETs with `ifGenerationMatch` on the generation seen when the object was opened.
- **Integrity**: TLS protects transfers; every backup file is checked against the BLAKE3 of the manifest when it is restored or verified deeply (no per-request content hash, unlike S3's signed SHA-256).
- **Tests**: TC-BKP-007 (Azure) and TC-BKP-008 (GCS): round trip with a multi-part object, listing beyond one page, wrong credentials, and a node backup + restore through the destination, against Azurite and fake-gcs-server pinned by digest in `scripts/ci-local.sh` docker mode (`RUSTEGON_TEST_AZURE_ENDPOINT`, `RUSTEGON_TEST_GCS_ENDPOINT`; without them the tests skip themselves); the unit level checks the Shared Key string-to-sign, the JWT assertion (signature verified against the same key as the KMS test) and the response parsers. Real-cloud smoke tests before 1.0 (DEC-045 (1)).

### Logical dump format v1 (M13a)
*Provisional (PD-067, PD-084, PD-085). Read by every server; written until format v2 (next section), which keeps everything said here.* Implemented by `rustegon-server::services::backup_logical` (`dump`, `logical_restore`; the `BackupBackend` of `rustegond` delegates to them). A dump is a set of files, streamed by `Dump` and written by `rustegon dump` as a directory:
```text
<db>.database.json                 database options
<db>/<coll>.metadata.json          collection kind, shard key, options (validator text verbatim, level, action), index definitions
<db>/<coll>.ndjson                 one document per line: canonical extended JSON (data-model.md §2), system fields included
<db>/case-<k>/<coll>.{metadata.json,ndjson}   k-th later collection whose name equals an earlier one ignoring ASCII case
dump.json                          the dump's manifest, last
```
- **Order**: every file once, contiguously, in byte order of its path; `dump.json` last. Path order puts `<db>.database.json` before the files of `<db>/` and a collection's metadata before its data, which the restore relies on (and checks). `rustegon restore` sends a dump directory in exactly that order.
- **`dump.json`** (fixture `crates/rustegon-server/tests/fixtures/formats/dump/1/`): `format` = `"rustegon-dump"`, `format_version` = `1` (read first; a newer version in `dump.json`, a metadata or a database file fails with `RGN-5007`; unknown fields are ignored), `timestamp` = T as HLC `{wall, logical}`, `databases[]` = `{name, file, collections[] = {name, metadata, data, documents, checksum}}`, `files[]` = `{path, bytes, blake3}` for every other file in path order.
- **Checksum** of a collection: the sum modulo 2^256 of BLAKE3(canonical JSON of the document **without `_rev`**) read as little-endian integers, 64 hex digits — independent of document order and equal for the source at T and the restored collection.
- **Dump**: one pinned snapshot T for every collection (closed by the write fence, protected from GC), committed-only reads, so the dump is consistent across collections, never blocks writers and may last longer than `txn.max_duration`. Users, roles, API keys, sessions and settings are never part of a dump (system keyspace); databases starting with `_` and `system.*` collections are skipped. A scope names databases and/or `db.coll`; a missing one is `RGN-1030`.
- **Restore**: per collection, in stream order: target created without validator (an existing collection, even empty, is `RGN-1031` unless `--drop`, which drops it at that moment; a missing database is created with its dumped options) → documents imported in bounded transactions (`_id`, `_createdAt`, `_updatedAt` kept, `_rev` regenerated, validators not applied). When `dump.json` arrives, every file must match its size and BLAKE3, every collection its document count and checksum, nothing unlisted may have arrived (`RGN-5002` otherwise); only then are validators set and indexes built. A malformed stream (bad or unknown path, wrong order, interleaved or truncated file, no `dump.json`, data after it, malformed document) is `RGN-1001`. A restore scope may select databases and collections of the dump; naming one the dump does not hold is `RGN-1030`.
- **Failure**: any error (including cancellation) drops again every collection and database the restore created, so a failed restore leaves no partial collection (`details.cleanup` = `done`, or `incomplete` if a drop failed; then remove the named objects by hand). Collections replaced through `--drop` are **not** brought back: snapshot the store first if their old contents matter (PD-084).

### Logical dump in cluster mode (M13b lane B; 2026-12-12, PD-303, ADR-048)
The `Dump` RPC (and `rustegon dump`) work in cluster mode on any node. The node takes a **cluster snapshot** (`EmbeddedDb::pin_cluster_snapshot`): T is the smallest closed timestamp it applied over the ranges it holds, a protected timestamp record (owner `dump`, lease 1 h) keeps every node's MVCC GC at or below T, and a local pin keeps its own compaction filter off T. Every read of the snapshot, the catalog at T included, goes to the leaseholder of each range it touches as a `RangeRequest::ExportAt` (protocol.md §11, tag 26): the leaseholder answers only once its own applied closed timestamp reached T (each range's state at T is then final and holds no intent at or below T), so the node needs no replica of the ranges it dumps; splits, merges and lease moves during the dump are routed like any request, a part is retried for up to 30 s. Before every read the scan checks that the protection does not expire within 5 s; a dump outliving its lease fails with `RGN-2007` instead of reading a partial history. The format is v2, restored by the same paths. The protection is released when the dump ends. T trails the newest commits by about `closed_ts.target_duration_ms` (3 s). Tests: `pd_303_cluster_snapshot_reads_every_range_at_t_on_a_node_leading_none`, `pd_303_cluster_snapshot_reads_a_range_this_node_holds_no_replica_of` (the dumping node removed from a range and its replica destroyed first), `pd_303_export_at_waits_for_the_closed_timestamp` (engine), `pd_303_cluster_dump_over_grpc_holds_every_document` (three `rustegond`).

### Cluster backup format v2 and cluster restore (M13b lane B; PD-757, PD-758, PD-759, DEC-047)
*Provisional (PD-757). Specified 2026-12-14, owner-reviewed (DEC-047); not implemented yet.* Builds on the cluster snapshot of the previous section (`pin_cluster_snapshot`, `ExportAt`), ADR-048, the durable jobs of `rustegon-jobs` (PD-755) and the destinations, allowlist, commit protocol and verification of backup format v1.

#### 1. Scope of v1 (what is in, what is not)
- **In**: user databases and collections (every key under `0x03 tenant db_id coll_id`:
  documents, counters, revisions, delete reasons, every index family), and their catalog
  descriptors at T. Scope = cluster (every user database), database(s), collection(s).
- **Not in v1** (listed in the manifest as `excluded`): system keyspace (users, roles, API keys,
  settings, jobs, statistics, CDC subscriptions and positions, PITR). Databases starting with
  `_` and `system.*` collections are skipped, as in the dump. Users/roles in a cluster backup:
  later, as a separate logical security export (they cannot be remapped like data).
- Node backups (format v1, `.nbck`) stay as they are; on a cluster node `CreateBackup` with a
  `scope` writes format v2, without scope stays refused (`RGN-2009 reason=cluster_mode`).

#### 2. Layout at a destination
```text
<prefix>/backups/<id>/manifest.json          format_version 2, kind "cluster" (below)
<prefix>/backups/<id>/data/<db_id>/<coll_id>-<part 6 digits>.rexp   collection span exports
<prefix>/backups/<id>/keys/dek.wrapped       backup DEK wrapped by the KEK (encrypted backups only)
<prefix>/backups/<id>/COMPLETE               last: "blake3:<hex of manifest.json>\n"
```
- Same directory as v1 so list/verify/retention/S3/allowlist code is shared. A v1-only reader
  meets `format_version: 2` and fails with `RGN-5007` before parsing anything else, so an older
  server never restores a cluster backup as a node image.
- Ids in paths are the **source** ids (decimal); names live only in the manifest.
- Single-file form **`<id>.cbck`** (DEC-047 (5)): same `.bak` container as
  `.nbck` (ustar, marker entry first, one zstd frame per entry), marker
  `"format": "rustegon-cbck"`, holding `backups/<id>/…` with `COMPLETE` last. `.rexp` parts are
  already zstd-compressed (and encrypted): their entries are stored as zstd frames at level 1
  (no gain from 19 on compressed bytes). The job writes `.cbck` by default, as `rustegond` does
  for node backups; list, verify, restore and the chain accept both forms, and a chain may mix
  them. A `.cbck` renamed `.nbck`/`.dbck` (or the reverse) is reported unreadable.

#### 3. Export file `rexp` v1 (one collection span, or a part of it)
Big-endian; `bytes` = `len u32 ‖ bytes`.
```text
header   magic "RGXP" ‖ version u8 = 1 ‖ flags u8 (bit 0 encrypted, bit 1 incremental)
         ‖ file_number u64 (unique within the backup, the nonce domain)
block*   stored_len u32 (> 0) ‖ stored
         stored = zstd(level 3, checksum on) of entries;
                  encrypted: AES-256-GCM(FileCipher(file_number, DEK), counter = block index,
                  aad = header ‖ block index u32) ‖ tag 16
end      stored_len u32 = 0 ‖ entries u64 ‖ blocks u32
entry    key bytes ‖ kind u8 (0 put, 1 delete) ‖ value bytes (put only)
```
- Keys are logical keys as stored (no MVCC suffix), sorted, each inside the file's collection
  span; values are the visible value at T exactly as `ExportAt` returns it (counters folded).
- A block holds ≤ 1 MiB of entries before compression; a file ends at ≤ 64 MiB of entries
  (then `<part+1>`), so a part is the unit of resume and of parallel download.
- Checks on read: magic, version (newer → `RGN-5007`), every key inside the span and strictly
  ascending, end marker with matching counts, AEAD tag; any failure `RGN-5002`. BLAKE3 of the
  whole file is also in the manifest (deep verify).
- Fixture: `crates/rustegon-backup/tests/fixtures/formats/rexp/1/` (plaintext + encrypted with a
  fixed key).

#### 4. `manifest.json` format 2
| Field | Meaning |
|---|---|
| `format_version` | `2` |
| `kind` | `"cluster"` (v1 manifests have no `kind` and mean `"node"`) |
| `backup_id`, `created_at` | as v1 |
| `consistency.timestamp` | T (HLC `{wall, logical}`) |
| `source` | `cluster_id`, `server_version`, `node_id` of the node that ran the job |
| `chain` | `{type: "full"}` or `{type: "incremental", base_id, previous_id, from: {wall, logical}}` (`from` = T of `previous_id`) |
| `scope` | as requested: `{cluster: true}` or `{databases: [...], collections: ["db.coll", ...]}` |
| `encryption` | `{"mode": "plaintext"}` (+ warning `plaintext_backup`) or `{"mode": "kek", "kek_id", "dek": "keys/dek.wrapped"}` |
| `databases[]` | `{name, source_id, descriptor, collections[]}` |
| `collections[]` | `{name, source_id, descriptor, files[] (paths, in key order), entries, deletes}` |
| `files[]` | `{path, size, blake3}` sorted by path (as v1) |
| `excluded` | `["users", "roles", "settings", "jobs", "statistics", "cdc", "pitr"]` |
- `descriptor` = the catalog descriptor at T as its catalog RDoc, base64 (the restore decodes it
  with `rustegon-catalog`'s strict codec, so a newer descriptor format fails with `RGN-5007`).
- Every incremental carries the **whole catalog of the scope at its T**: a collection absent
  from it was dropped and is not restored; a collection whose `source_id` is not in `previous_id`
  was created in between and is exported in full in this incremental (`flags` bit 1 clear).
- Fixture: `crates/rustegon-backup/tests/fixtures/formats/backup-manifest/2/`.

#### 5. Export protocol (the backup job)
1. **Start** (any node, privilege `backup` on the scope): job record `kind = "cluster_backup"`
   in `rustegon-jobs`; T and the protected-timestamp record from `pin_cluster_snapshot` (owner
   `backup_job`, id = job id, lease `backup.protection_lease` = 1 h). An incremental also checks
   that the previous backup is complete, same `kek_id`, same scope, and `from < T`.
2. **Catalog at T**: `ExportAt` over the catalog span on range 1's leaseholder; the scope is
   resolved there (missing name → `RGN-1030`). Indexes in state building at T: their entries are
   not exported and the index is restored as building (the build restarts).
3. **Per collection span** (`0x03 00 db coll` … next collection), in key order, up to
   `backup.max_concurrent_exports_per_node` (2) spans at a time:
   - full: `ExportAt(span, T, max_keys)` pages, as the dump does (routing, 30 s part retry);
   - incremental: new range request **tag 27 `ExportChanges`** (`start ‖ end ‖ from ts ‖ to ts ‖
     max_keys u32`) → response `ExportRows` (`list<key ‖ opt value> ‖ opt<resume key>`, no value = a delete):
     every key whose newest version ≤ `to` is newer than `from`, with its visible value at `to`
     or a delete. Served like `ExportAt` (closed at `to`, else `RGN-3007`), and refused with
     `RGN-2007` when the range's GC floor is above `from` (the deletes since `from` may be gone).
   - parts are encrypted, uploaded, and recorded in the job's progress (`{path, size, blake3,
     resume key}`) **after** the upload succeeded.
4. **Heartbeat**: every job lease renewal also extends the protection (`extend_protection`); a
   protection that would expire within 5 s fails the job with `RGN-2007` (as the dump).
5. **Commit**: `manifest.json`, then `COMPLETE`, then the protection is released and the job is
   `succeeded`. Failure or cancel: protection released, uploaded objects deleted best effort
   (no `COMPLETE`, so they are ignored and later removed by retention).
6. **Adoption** (job lease lost, PD-755): the adopting node keeps T, the same protection record
   (extends it; expired → job fails `RGN-2007`), and every part already in the progress; the
   span in progress restarts at its last recorded resume key with a new part number.
- Rate limit `backup.rate_limit` (100 MiB/s per node) on uploads. Metrics: `rustegon_backup_
  exported_bytes_total`, `rustegon_backup_job_duration_seconds`.

#### 6. Incremental chains and GC (PD-759)
An incremental needs every range's GC floor ≤ `from` (else deletes since `from` may have been
collected and the incremental would silently resurrect data). The protection record is released
at the end of each backup, so this holds only while `from > now − gc.ttl` (default 4 h).
- (a) **Chosen (DEC-047)**: no protection between backups; `ExportChanges` refuses
  with `RGN-2007` and the job fails with `RGN-2007 reason=chain_gc_expired`, telling the
  operator to take a full.
  Documented rule: incremental interval < `gc.ttl` (hourly incrementals on the default 4 h).
- (b) Keep a chain protection record at the last T between backups (owner `backup_chain`,
  renewed by the schedule). Holds history for the whole interval; needs a renewer outside a
  running job. Not built; later if (a) proves too strict.

#### 7. Restore with remapping (DEC-045 (8), AC-BKP-001) (PD-758)
`rustegon backup restore --from <dest> --id <id> [--scope db|db.coll ...] [--as <new name>]
[--into-database <name>]` on any node of any cluster (also a single node); privilege
`restore` on the target; job `kind = "cluster_restore"`.
1. **Check, before writing anything**: the chain up to `<id>` (each `COMPLETE`, manifests
   valid, `previous_id` links, same `kek_id`), DEK unwrapped (`RGN-4006`), scope names present
   (`RGN-1030`), target names free (`RGN-1031`).
2. **Descriptors OFFLINE**: one transaction creates every target database/collection with a
   **new id** from the target's sequences, copying the source descriptor (options, shard key,
   validator, indexes with their index ids and states) in a new state **`offline`**: invisible
   to reads, writes, listings and the query planner, name reserved. *Format note*: a third value
   of the descriptor state (database-engine.md), added before the first release, so
   `catalog_format` stays 1 and no node can meet a descriptor state it does not know.
3. **Data**: chain applied in order (full, then each incremental); each file streamed, checked
   (size, BLAKE3, `rexp` checks), keys rewritten: bytes `[2..6)` (db_id) and `[6..10)`
   (coll_id) of every `0x03` key replaced by the target ids — no value holds a db or collection
   id (data-model.md §3.2 families; asserted by a test that restores into shifted ids).
   Writes in **bounded transactions** (puts and deletes, ≤ `txn.max_write_keys`), the existing
   path of the dump fallback; idempotent, so resume after a crash replays from the last part
   recorded in the job's progress. *Faster path later*: sideloaded SST ingest once PD-307 (b)
   ships files to followers.
4. **Publish**: one transaction flips every restored descriptor from `offline` to `public`
   (version + 1, schema-lease drain as for any schema change, ADR-046). Documents keep `_rev`,
   `_createdAt`, `_updatedAt`, counters and revisions byte for byte (unlike the logical restore,
   no `_rev` is regenerated). Building indexes restart their build.
5. **Failure / cancel**: the offline descriptors become `dropping` (GC removes their spans);
   nothing restored was ever visible. Same `details.cleanup` as the logical restore.
- Target = same cluster under new names, another cluster, or a single node: the same code (on a
  single node the transactions are local).

#### 5a. As built (2026-12-14, PD-760)
- **API**: `BackupService.StartClusterBackup` / `POST /api/v1/cluster-backups` creates the job
  (one cluster backup at a time; the check reads the jobs before creating, so two starts racing
  on two nodes may both pass) and answers `{job_id, backup_id}`; `GetBackupJob` /
  `GET /api/v1/backup-jobs/{job_id}` follows it. The destination is checked against the starting
  node's allowlist and stored as given; any node that runs the job opens it with its own
  `[backup.s3]` settings, so a local destination must be reachable at the same path on every
  node (a shared mount) — use S3 otherwise.
- **Job loop**: `rustegond` in cluster mode runs a job loop (every 1 s a claim on the blocking
  pool, `rustegon_jobs::run_once`). A job cut off by a process stop is adopted after its lease
  (30 s). The `.cbck` is packed from the uploaded parts (read back from the destination, spooled
  in `<data_dir>/backup-staging/<id>.cbck-spool`), then the directory form is removed.
- **List, get, verify (PD-761)**: `ListBackups`, `GetBackup` and `VerifyBackup` (and their REST
  routes) cover cluster backups in both forms: `BackupInfo.kind` = `cluster`, `chain`,
  `previous_backup_id`, `databases`; `consistency` holds only T. `rustegon_backup::any`
  (`list_any`, `load_any_manifest`, `verify_any`) tries the node reader first and the cluster
  reader on `format_version: 2` or absence, so a damaged cluster backup reports its damage
  (RGN-5002), not RGN-5007. The offline `rustegon backup verify` uses the same reader.
- **CLI (PD-761)**: `rustegon backup cluster-create --to DEST [--database DB]… [--collection
  DB.COLL]… [--incremental-from ID] [--directory] [--wait]`, `rustegon backup cluster-restore
  --from DEST --id ID [--database DB]… [--collection DB.COLL]… [--as OLD=NEW]…
  [--into-database NAME] [--wait]` (`--into-database` = `--as` for the one database of the
  scope, read from the backup when no scope is given; more than one is refused), `rustegon
  backup job --id JOB [--wait]`; `--wait` polls every second and exits 1 when the job fails.
  `backup list|get` add `kind=cluster chain=… databases=…` to a cluster backup's line.
- **Not yet**: the GUI shows node backups only; a running job is not cancelled by the API.
- `keys/dek.wrapped` is JSON `{format_version: 1, kek_id, wrapped_dek (hex)}`, the shape of the
  PITR key sidecars.
- Tests: `rustegon-backup/tests/cluster_backup.rs` (`tc_bkp_018_full_then_incremental_cluster_backup`,
  `tc_bkp_018_adopted_job_keeps_t_and_protection`; mutants: protection released on a lost lease,
  incremental exported in full, adopter re-pinning a new T, each failing),
  `rustegond/tests/cluster.rs` `tc_bkp_018_cluster_backup_job_over_grpc_on_three_nodes`.

#### 7a. Restore as built (2026-12-14, PD-758)
- **Index ids are remapped too** (correction of §7.2): index ids come from the cluster-wide
  descriptor sequence and appear in the keys of the index families (`I U F G M`, bytes 11–15
  after the family byte), so a copied id could name another object of the target. Every public
  index gets a new id; id 0 (the TTL expiry index) stays. Index descriptors are written
  `public` with their collection `offline`: nothing reads them until the publish.
- **Job** `cluster_restore` (`rustegon-backup::cluster_restore`, `ClusterRestoreHandler` in the
  `rustegond` job loop): the chain is followed from the requested backup through
  `previous_id` (each link's `from` must equal the previous backup's T, else `RGN-5002`); the
  catalog restored is the newest backup's, filtered by `databases` / `collections` and with
  databases renamed by `rename`; a target database that exists receives the collections
  (`RGN-1031` for a taken collection name, nothing created); every file read is checked against
  the manifest's size and BLAKE3; writes go in transactions of at most 1 000 keys / 8 MiB;
  each applied part is checkpointed; publish is one transaction; any failure but a lost lease
  abandons (drops) every object created.
- **Engine** (`embedded/restore_cluster.rs`): `begin_cluster_restore`, `RestoreMap::remap`,
  `restore_writes` (refuses any key outside the restore's offline collections),
  `publish_cluster_restore`, `abandon_cluster_restore`; catalog `restore::{offline_mutation,
  publish_offline, abandon_offline}` and `DescriptorState::Offline` (`"offline"`).
- **API** (*Provisional*): `BackupService.StartClusterRestore` / `POST /api/v1/cluster-restores`
  `{destination, backupId, databases?, collections?, rename?}` → `{jobId}`, privilege `restore`
  on `cluster`, cluster mode only (RGN-2009 `single_node`); `GetBackupJob` follows it.
- **Limit**: a lease lost between the creation of the offline objects and the checkpoint that
  records them leaves them unknown to the adopter, whose own creation then fails with
  `RGN-1031` (the job fails; the leftover objects are invisible and must be dropped by name).
- Tests: `rustegon-backup/tests/cluster_backup.rs`
  `ac_bkp_001_cluster_restore_remaps_ids_and_equals_the_source` (chain full + incremental
  restored under another name equals the source spans byte for byte after remapping database,
  collection and index ids; documents read back through the engine),
  `tc_bkp_019_failed_restore_leaves_nothing_and_offline_objects_are_invisible`.

#### 8. Settings
`backup.protection_lease` (1 h), `backup.max_concurrent_exports_per_node` (2),
`backup.rate_limit` (100 MiB/s), `backup.export_part_bytes` (64 MiB, hidden).
*As built (2026-12-15)*: `backup.export_part_bytes` is read by `rustegond` (static, 1 B–1 TiB; tests use small parts so a job lasts). `backup.protection_lease`, `backup.max_concurrent_exports_per_node` and `backup.rate_limit` are not implemented yet (fixed lease of 1 h, no export limit, no rate limit). Every node logs `job started` (`job`, `kind`, `resumed` = the job continues another node's checkpoint) when it starts a durable job, so the node running a job, and an adoption, show in the logs.

#### 9. Tests (planned)
- Format: `rexp` and manifest v2 fixtures byte for byte; corrupt/truncated/reordered/foreign-span
  files → `RGN-5002`; newer version → `RGN-5007`; v1 reader refuses manifest v2.
- `tc_bkp_018_cluster_backup_restores_exact_state_at_t` (three `rustegond`, writers during the
  export; the restored collection equals the source read at T: keys, values, `_rev`, counters,
  revisions, index entries).
- `tc_bkp_018_incremental_chain_restores_deletes_and_new_collections`, with a negative control
  that drops the deletes.
- `tc_bkp_018_incremental_refused_when_gc_passed_its_base` (floor above `from` → `RGN-2007`).
- `tc_bkp_018_job_adopted_after_coordinator_kill_keeps_t_and_parts` (process kill, adoption,
  same T, no duplicate parts, protection extended, then released).
- `ac_bkp_001_restore_remaps_ids_into_another_cluster` (cluster / database / collection scopes,
  ids shifted, names changed; offline objects invisible until publish).
- `tc_bkp_018_restore_failure_leaves_nothing_visible` (crash points during step 3 and 4).
- Simulator: export under splits/merges/lease moves at T, compared with an oracle read at T.

### Logical dump format v2 (M8a exit)
*Provisional (PD-340).* Same code and layout as v1; `format_version` = `2` in every JSON file. What v2 adds is what M8a added to a collection (data-model.md §8, §10, §11), so that dump → restore gives back the collection **as stored at T**:
```text
<db>/<coll>.metadata.json     + options.ttl, options.revisions, per index: kind, expire_after_secs
<db>/<coll>.records.jsonl     counters and revisions of the collection, only when it has any
```
- **Collection options** (`options` of the metadata file): `ttl` = `null` (TTL off) or `{expire_after_secs: u64 | null, reset_on_update: bool}` (`null` seconds = `_expiresAt` only); `revisions` = `null` (off) or `{max_revisions, max_age_secs: u64 | null, purge_on_delete}`. Both absent in a v1 file = off.
- **Indexes**: `kind` = `"secondary"` (default when absent, v1) or `"ttl"` with `expire_after_secs` (a `"ttl"` index without it is `RGN-5002`). A TTL index is restored as a TTL index; like every index of a restore it is public at once, so it expires documents from the moment the collection appears.
- **Documents and expiry**: the data file holds every stored document at T, **including documents already expired at T that the sweeper had not deleted yet** — the dump is the stored state, not a reader's view, so that their counters and the revisions their deletion will write are not lost. `_expiresAt`, `_createdAt` and `_updatedAt` are kept, hence so is every expiry instant: after the restore an expired document is hidden from the first read on, and the `ttl_delete` job deletes it (the fast path writes the expiry-index entries with the documents; the fallback path through the TTL re-index that `set_collection_options` starts). The document count and checksum of `dump.json` therefore count expired documents too.
- **`<coll>.records.jsonl`**: one record per line, canonical extended JSON, counters (in document-key order, then name order) before revisions (in `_id` order, newest first):
  - `{"counter": {"_id": <id>, "name": "<name>", "value": <int64>}}` — the value of the counter at T (the sum of its increments up to T). The restore writes it as the counter's base value, so the restored counter reads exactly that value and later increments add to it. A counter whose value is outside int64 at T (`RGN-1009` at read, data-model.md §10) fails the dump with `RGN-1009`: delete that counter first. Counters of an expired, not yet deleted document are dumped with it.
  - `{"revision": <document>}` — one stored revision (a previous version, with the `_rev`, `_createdAt`, `_updatedAt` it had), of live documents and of deleted ones (the revision bin). The dump writes every revision present at T; it applies no retention of its own (the source already did, on write and in its prune pass). The restore stores each under the timestamp of its own `_rev`, so `GET REVISION … AT '<rev>'`, the order of `GET REVISIONS`, `LIST DELETED REVISIONS` and `REVERT` answer as on the source. Only the **current** version gets a new `_rev` (as in v1). Retention (`max`, `max_age`) is not applied while restoring; it applies again at the next write of the document and in the next `revisions_prune` pass, with the restored options. A revision whose timestamp is not older than the restored current version (on the fast path: than the restore's ingest timestamp) is refused with `RGN-1001`: the target's clock is behind the source's by more than the age of the dump, and storing it would put history after the present.
  - The file sorts after the collection's data file. Its name cannot be another collection's file (no name ends with both `.records.jsonl` and `.ndjson` or `.metadata.json`). A line that is neither record, or a malformed one, is `RGN-1001`.
- **`dump.json`**: each collection also carries `records` (the path, absent when there is no records file), `counters` and `revisions` (record counts, 0 when absent). The records file is listed in `files[]` with size and BLAKE3 like every file; the restore checks its presence against `records` and both counts (`RGN-5002`).
- **Restore, fast path**: counters and revisions are staged into the same ingest as the documents (`FastImport::add_counter`, `add_revision`), so the collection is published once, complete. Because the records file comes after the data file, a collection is published when its records file ends or when a file arrives whose path sorts after `<coll>.records.jsonl` (path order then guarantees none will come), at the latest when `dump.json` starts. A crash before that leaves the collection absent, after it complete with counters and revisions.
- **Restore, fallback path** (cluster mode, PITR archiving): counters and revisions are written in bounded transactions as the records arrive (`EmbeddedDb::import_counters`, `import_revisions`), before `dump.json` is verified and before the options (TTL, revisions, validator) are set and the indexes built. As for documents on this path, committed batches survive a crash.
- **Compatibility** (implementation-rules.md §6): this server writes v2 only and reads v1 and v2 (fixtures `crates/rustegon-server/tests/fixtures/formats/dump/1/` and `dump/2/`). A v1 dump restores as before (no TTL, no revisions, no counters; a TTL index dumped by an M8a server in v1 comes back as a plain index, which is what v1 recorded). A server older than this format refuses a v2 dump with `RGN-5007` at its first file (`<db>.database.json` carries the version) and creates nothing: it never restores a v2 dump without its TTL, counters and revisions. `.dbck` files hold the same files, so the same holds for them.
- **Not in a dump**: CDC subscriptions and their positions, statistics, the index-build and import job records (system keyspace).
- **Tests** (TC-BKP-017, `crates/rustegon-server/tests/backup_logical.rs` unless noted): `tc_bkp_017_round_trip_keeps_ttl_counters_and_revisions` (fast path: options, TTL index kind, stored documents, counters and revisions equal to the source; counters exact and still incrementable, a deleted counter absent; revisions by `_rev` in the source's order, retention at the next write, bin and revert), `tc_bkp_017_fallback_path_keeps_ttl_counters_and_revisions` (the same on a PITR-archiving target), `tc_bkp_017_expiry_is_enforced_and_swept_after_restore` (expired documents dumped, hidden after the restore, removed by `ttl_sweep` with their counters; later expiries kept; a TTL delete adds to the revision bin; both paths), `tc_bkp_017_dump_format_v2_fixture` (the writer reproduces `dump/2/` byte for byte and the fixture restores), `tc_bkp_013_dump_format_v1_fixture` (the v1 fixture restores), `tc_bkp_017_bad_records_are_refused_and_undone` (unknown record, malformed counter, count mismatches, records file not announced or missing, a revision from the future; both paths; a newer format version is in `tc_bkp_013_corrupt_truncated_and_out_of_order_streams_are_refused`), `tc_bkp_017_scope_skips_records_of_other_collections`, `tc_bkp_017_records_file_after_another_collections_files` (another collection's files between a data file and its records file); crash (`backup_logical_crash.rs`): `tc_bkp_017_crash_during_restore_leaves_counters_and_revisions_all_or_nothing` (a crash at sampled operations of a restore × every crash mode: each collection absent or complete with every counter and revision, for each of the three publish triggers); engine (`rustegon-sim/tests/fast_import.rs`): `tc_bkp_017_fast_import_stages_counters_and_revisions` (fast path and fallback write what the source held; duplicates and future revisions refused and undone).

### CLI and API on a single node (M13a, PD-062, PD-077)
*Provisional (PD-077).* Online commands talk to the node's `BackupService` with the usual connection options (`--host`, `--port`, `--ca`, `--user` + `--password-file`/`RUSTEGON_PASSWORD`/prompt, or `--api-key-file`; secrets never on the command line); offline commands work on files and need no server.

| Command | Where | RPC / effect | Privilege |
|---|---|---|---|
| `rustegon backup create --to <dest>` | online | `CreateBackup`: consistent at T (PD-063), returns when `COMPLETE` is written | `backup` |
| `rustegon backup list --dest <dest>` | online | `ListBackups`: complete backups oldest first, unreadable ones flagged | `backup` |
| `rustegon backup get --dest <dest> --id <id>` | online | `GetBackup`: the backup line (as `list`) then `path<TAB>size<TAB>blake3` per file | `backup` |
| `rustegon backup verify --dest <dest> --id <id> [--deep]` | offline | reads the destination directly (`rustegon_backup::verify`); the same check is `VerifyBackup` for the GUI | file access |
| `rustegon backup restore --from <dest> --id <id>` (ADR-037) | online | `RestoreBackup`: the running node is replaced by the backup ("Single-file backups and the online restore" below) | `restore` |
| `rustegon backup restore-status` | online | `GetRestoreStatus`: outcome of the last online restore | `backup` |
| `rustegon backup restore --from <dest> --id <id> --into <empty data dir> [--encryption-key-file f \| --encryption-key-env V] [--s3-credentials-file f] [--s3-ca f]` | offline | files checked and restored into an empty data dir, reverted to T (PD-063), refused while the data-dir lock is held (PD-068); rerunnable | file access |
| `rustegon snapshot create|list|delete --name <n>` | online | `CreateSnapshot` / `ListSnapshots` / `DeleteSnapshot` (hard-link checkpoints, FR-BKP-003) | `backup` |
| `rustegon snapshot restore --data-dir <dir> --name <n> [--encryption-key-file f \| --encryption-key-env V]` | offline | old store kept as `store.pre-restore-<ts>` (PD-068); rerunnable | file access |
| `rustegon dump --out <empty dir \| new file.dbck> [--database db]… [--collection db.coll]…` | online | `Dump`: the PD-067 layout written as streamed (files contiguous, `dump.json` last); with a `.dbck` path, one compressed `.dbck` file instead (PD-228) | `backup` |
| `rustegon restore --from <dump dir \| file.dbck> [--drop] [--database db]… [--collection db.coll]…` | online | `LogicalRestore`: options, then every file of the directory (or of the `.dbck`) in path order and `dump.json` last | `restore` |

- Destinations of the online commands are interpreted **by the server**: an absolute path on the server's machine or a URL; a relative path is refused (`RGN-1001`), and listing a missing local directory is `RGN-1030` (it is never created by a read). They must also pass the server's allowlist ("Destination allowlist" below): `<data_dir>/backups` plus `backup.allowed_destinations`; anything else is `RGN-4002` (`details.reason = destination_not_allowed`).
- Every online operation that changes or exports data (`create`, snapshot create/delete, dump, logical restore, and `VerifyBackup`) writes an audit record `backup` (or `restore` for the logical restore) when it starts — before it runs; if the record cannot be written the operation is refused — and one when it ends (`outcome` success/failure, `details.op`, `details.phase`, `details.target`, on failure `details.error_code`), and is charged to the per-user `admin_op` rate limit.
- REST exposes the unary operations (`/api/v1/backups`, `/api/v1/backups/{id}`, `/api/v1/backups/{id}/verify`, `/api/v1/snapshots`, `/api/v1/snapshots/{name}`, protocol.md §4); dump and logical restore are gRPC streams only.
- **Status (lane BE)**: every operation of the table works on `rustegond`: the engine backend (`rustegon-server::services::backup_engine::EngineBackupBackend`) serves `CreateBackup` and the snapshot RPCs through `rustegon_backup::PhysicalBackups` and `Dump`/`LogicalRestore` through lane BG's `services::backup_logical`; the offline restores are `rustegon_backup::restore_data_dir`.

### Database backups: `.dbck` (PD-226, PD-227)
*Provisional (PD-226, PD-227).* Code: `rustegon-server::services::backup::server_dump`, `rustegon-backup::archive`, REST `/api/v1/dumps` (protocol.md §4). The GUI's "back up / restore one database" (Backup → Single database):
- `POST /api/v1/dumps` dumps the named databases (or collections) at one snapshot T into **one file `<id>.dbck`** at an allowed destination (`<id>` has the backup id form, `yyyymmddThhmmssZ-xxxxxxxx`). The file is the compressed single-file container below, holding the files of the logical dump format v1 as `dumps/<id>/<path>`, `dump.json` last. Each dump file is compressed while it is produced into a spool (`<data_dir>/dump-spool/<id>/`, owner-only), then the archive is stored with one atomic put, so a `.dbck` that exists is complete; a failed dump stores nothing and removes its spool. Audited as `backup` with `details.op = dump`.
- `GET /api/v1/dumps?destination=` lists the `.dbck` files (a damaged one is reported in `unreadable`); node backups at the same destination are listed by `/api/v1/backups` only.
- `POST /api/v1/dumps/{id}/restore` reads the entries of `<id>.dbck` in path order, `dump.json` last, decompressing them as they are read, and feeds them to the logical restore: same checks and rules as `rustegon restore`; the GUI sends `dropExisting = true` after a plain confirmation, so only the dumped collections of the dumped databases are replaced. Audited as `restore` with `details.op = logical_restore`.
- `POST /api/v1/dumps/restore-file` (PD-229; GUI: Backup → Restore a database) restores a `.dbck` sent as the request body, e.g. a file the operator keeps on their own computer: the bytes are streamed into an owner-only `<data_dir>/dump-spool/upload-<id>.dbck`, the archive is restored like a stored one (every database and collection it holds; the GUI sends `dropExisting=true`) and the spool file is removed, also on failure. At most 64 GiB per upload; another content type or a `.nbck` is RGN-1001, a damaged file RGN-5002. Audited as `restore` with `details.op = logical_restore`.
- The CLI writes the same file with `rustegon dump --out <name>.dbck` and reads it with `rustegon restore --from <file>.dbck` (PD-228): the file is built on the operator's machine (spool `.<id>.dbck-spool/` beside it, removed afterwards), stored as `<id>.dbck` and renamed to the requested name. A `.dbck` copied to a destination as `<id>.dbck` is listed and restorable by the GUI; any other name is fine for the CLI (the id is in the file's marker). A path without the `.dbck` extension keeps the dump **directory** form; `--from` accepts both, and refuses a `.nbck` (node backups are restored by `rustegon backup restore`).

### Physical backups, snapshots and offline restore (M13a lane BE)
*Provisional (PD-082, PD-083).* Code: `rustegon-backup::{physical, offline, policy, settings}`, `rustegon-server::services::backup_engine`.
- **Online backup** (`CreateBackup`): `EmbeddedDb::consistent_checkpoint` (write fence, T) into `<data_dir>/backup-staging/<id>/lsm` — hard links, so staging costs metadata; the checkpoint's DEK registry moves to `keys/registry.enc`; `write_backup` uploads the tree (manifest `consistency` from the checkpoint, `encryption = kek` with the node's KEK id for an encrypted store, else `plaintext` plus the warning `plaintext_backup`, PD-064). The staging directory is removed on every path; leftovers of a crash are removed at the next start. A client that goes away or a deadline cancels the fence (`RGN-5005`).
- **Snapshots** (PD-083): snapshot `<n>` is a backup in format v1 inside the data directory, `<data_dir>/snapshots/backups/<n>/` (hard-linked checkpoint files hashed in place, `manifest.json`, `COMPLETE`), so `<data_dir>/snapshots` is an ordinary local destination: `rustegon backup verify --dest <data_dir>/snapshots --id <n> --deep` checks a snapshot. Creation is staged in `snapshots/.staging/<n>` and renamed into place after `COMPLETE` is durable; deletion removes `COMPLETE` first. Names follow the backup-id rule; an existing name is `RGN-1031`. Hashing reads the store's files once (no copy, no extra space).
- **Offline restore** (`rustegon backup restore`, `rustegon snapshot restore`; `rustegon_backup::restore_data_dir`): (1) refused while `<data_dir>/store/LOCK` is held (`RGN-3002`, PD-068); the manifest must be complete and readable; an encrypted backup needs the KEK named by the manifest (`RGN-4006` before anything is written); a backup restore needs an empty or absent data directory (`RGN-1031`). (2) A journal `<data_dir>/restore-in-progress.json` records the restore. (3) Download into `<data_dir>/store.restoring`, every file checked against size and BLAKE3 before it is renamed into place. (4) Swap: the current store becomes `store.pre-restore-<yyyymmddThhmmssZ>` (snapshot restore), `store.restoring` becomes `store`. (5) `EmbeddedDb::open_restored` with the manifest's `{T, applied_index, applied_term}` (log bootstrap, revert to T, flush). (6) The journal is removed. Rerunning the same command after any failure resumes from the journal (a partial download is redone; a run that failed after the engine's commit point only reopens the store); a journal of another restore is refused (`RGN-1031`). The lock is re-checked before the swap but not held across it (Windows cannot rename a directory holding an open lock file): keep the node stopped during a restore. Copy the node's certificates and configuration to a new data directory yourself; users and roles are part of the store and come back with it.
- **Destination allowlist** (PD-082, closes the PD-077 owner note): the server accepts a destination for `CreateBackup`, `ListBackups`, `GetBackup` and `VerifyBackup` only if it is `<data_dir>/backups`, an entry of `backup.allowed_destinations`, or below one of them. Local paths compare by path components (ASCII case-insensitive on Windows); paths with `..` are refused; symbolic links are not resolved (whoever can create links inside an allowed directory controls it anyway). An `s3://bucket[/prefix]` entry admits the same bucket with an equal or deeper prefix and the same `endpoint=` (an entry without endpoint admits only requests without one, so an allowed bucket name cannot be redirected to another server). Refusals are `RGN-4002` with `details.reason = destination_not_allowed`, audited as `privilege_denied` before any `backup` record.
- **Settings** (`[backup]`, static): `allowed_destinations` (list of strings; a TOML array in the file, comma-separated in `RUSTEGON__BACKUP__ALLOWED_DESTINATIONS` or `--set backup.allowed_destinations=a,b`; default empty = only `<data_dir>/backups`) and the nested table `[backup.s3]` (configuration file only) described in "S3-compatible destination" above.
- **Data directory**: `backups/` (default destination), `backup-staging/` (transient), `snapshots/` (local snapshots), and during a restore `store.restoring/` and `restore-in-progress.json`; after a snapshot restore `store.pre-restore-<ts>/` (remove it once the restored node is verified).
- **Tests**: `rustegon-backup/tests/physical.rs` (TC-BKP-001 exact equality at a pinned T under concurrent writers and a fenced backup under writers, TC-BKP-005 snapshots and an encrypted store on the real file system, TC-BKP-014 lock refusal, restore reruns, staging cleanup), `rustegon-server/tests/backup.rs` (TC-BKP-009 through the server, TC-BKP-005 over gRPC/REST, PD-082 refusals), `rustegond/tests/backup.rs` (TC-BKP-001 of a live `rustegond` under REST writes, TC-BKP-005 encrypted node), `rustegon-cli/tests/cli.rs` (`tc_bkp_001_cli_backup_snapshot_dump_and_restore_against_rustegond`: create/list/verify, allowlist, snapshot, dump + logical restore, offline restores against a real `rustegond`), golden fixtures `grpc-backup.json`/`rest-backup.json` with real outcomes.

### Single-file backups and the online restore (ADR-037)
**Compressed single files (PD-227, owner request 2026-11-18).** A node backup is written as **`<id>.nbck`** and a database backup as **`<id>.dbck`** (`rustegon-backup::archive`). Both use the `.bak` container (ustar, marker entry `rustegon-bak.json` first) with two differences: every entry after the marker is **one zstd frame** of its object (level 19, the highest regular level; 4 worker threads, fixed so the output is the same on every host; frame checksum on), and the marker records `"format": "rustegon-nbck"` or `"rustegon-dbck"`, `"compression": "zstd"` and `entries` (uncompressed size by entry name). `.nbck` holds `backups/<id>/…` (backup format v1, `COMPLETE` last), `.dbck` holds `dumps/<id>/…`. Entries are decompressed while they are read, so listing, shallow/deep verification and every restore read a `.nbck` exactly like a directory backup, also from S3 with ranged reads, without unpacking it first; the writer spools the compressed entries in `<staging>.nbck-spool` (removed afterwards). Existing `<id>.bak` files stay listed, verifiable and restorable; nothing writes them any more (the v1 writer stays for its fixture). A `.dbck` renamed `.nbck` is reported unreadable, never restored as a node. Fixtures: `rustegon-backup/tests/fixtures/formats/{nbck,dbck}/1/`; tests `rustegon-backup/tests/archive.rs` (TC-BKP-016). Cost: level 19 is slow on large stores (CPU-bound, several MB/s per worker); store files that are already compressed shrink little.

*Behaviour Definitive (ADR-037); format and file names Provisional (PD-225).* Code: `rustegon-backup::{bak, verify::open_backup, offline::{RestoreKind::Replace, abandon_unswapped_restore}}`, `rustegon-server::services::backup::{RestoreScheduler, BackupService::restore_backup, restore_status}`, `rustegond::restore`.
- **`.bak` (format 1).** One file `<id>.bak` per backup at the destination root, e.g. `C:\ProgramData\Rustegon\data\backups\20261117T144813Z-c5c6caba.bak`. It is a POSIX ustar archive of exactly the objects of a directory backup: `rustegon-bak.json` first (`{"format":"rustegon-bak","format_version":1,"backup_id":"<id>"}`), then `backups/<id>/lsm/…` and `keys/registry.enc`, then `backups/<id>/manifest.json`, and `backups/<id>/COMPLETE` last. `tar -tf` lists it and extracting it gives a directory destination. It is stored with one atomic put (local temp file + fsync + rename; S3 single or multipart PUT), so a partial `.bak` never exists. `rustegond` writes every `CreateBackup` as a `.bak`; `ListBackups`, `GetBackup`, `VerifyBackup` and every restore accept both forms, so directory backups taken earlier remain usable. Checks: header checksums, safe names (the key rule), no duplicates, the marker first and naming the file's id, every entry inside `backups/<id>/`, then the manifest and file hashes as for a directory backup (RGN-5002 on any mismatch, RGN-5007 for a newer marker).
- **Online restore.** `rustegon backup restore --from <dest> --id <id>` (no `--into`), `POST /api/v1/backups/{id}/restore {destination}`, `BackupService.RestoreBackup` or the console (Backup → Restore). Privilege `restore` on `cluster`; the destination must be allowed (PD-082). Steps: (1) the backup is located and deep-verified while the node serves (refusals change nothing: RGN-1030, RGN-5002, RGN-5007, RGN-4006 for a backup under another KEK, RGN-1031 if a restore is already scheduled); (2) `<data_dir>/online-restore.json` records the accepted restore, the response is sent and the node stops serving with its graceful shutdown; (3) `restore_data_dir` with `RestoreKind::Replace` restores the image next to the store, keeps the current store as `<data_dir>/store.pre-restore-<yyyymmddThhmmssZ>`, swaps and reverts to T; (4) the node serves again in the same process, `<data_dir>/restore-status.json` holds the outcome (`GET /api/v1/restore-status`, `rustegon backup restore-status`). Everything in the store comes from the backup — databases, users, roles, API keys, settings overrides — so sessions end and the backup's credentials apply. The rest of the data directory (configuration, certificates, the file of `security.cursor_token_key_file` if configured, logs, audit log, `backups/`, `snapshots/`) is kept.
- **Failures.** A restore accepted before a stop or a crash runs at the next start, before the store is opened. A failure before the swap (destination unreachable, disk full, damaged file) is abandoned: the partial download is removed, the node serves its previous store unchanged and the status is `failed` with the error. A failure after the swap stops the process with the error; the next start resumes the journaled restore (it never serves a half-restored store). After a successful restore remove `store.pre-restore-<ts>` once the data is checked.
- **Tests**: TC-BKP-015 `rustegon-backup/tests/bak.rs` (round trip, corruption, truncation, newer format, `tar -tf`, v1 fixture); TC-BKP-016 `rustegon-backup/tests/physical.rs` `fr_bkp_001_nbck_restores_over_the_store_and_keeps_it`, `tests/crash.rs` `fr_bkp_001_crash_during_bak_restore_over_the_store_never_loses_it` (crash at every file-system operation, plaintext and encrypted), `rustegon-server/tests/backup.rs` `fr_bkp_001_online_restore_is_verified_and_authorized_before_it_is_scheduled`, golden `tc_api_003_{grpc,rest}_backup`, `rustegond/tests/online_restore.rs` (`tc_bkp_016_online_restore_replaces_the_node_without_stopping_the_process`, `tc_bkp_016_pending_restore_runs_at_start_and_a_failed_one_keeps_the_store`), unit `rustegond::restore::tests::*`.

### Point-in-time recovery (M13a lane BF)
*Provisional (PD-066, PD-088, PD-089).* FR-BKP-002, FR-BKP-004, AC-BKP-002, TC-BKP-004. Code: `rustegon-backup::pitr` (archiver, archive format, replay plan), `rustegon-backup::offline::restore_data_dir_to_time`, `rustegond::pitr` (the node's archiver task), CLI `backup restore --to-time`.

**Model.** The single-voter Raft log is the store's WAL: every acknowledged commit is an entry of it. With archiving on, every sealed log segment is copied to the archive before it may leave the local disk, so a backup can be rolled forward: restore its image, propose the archived entries that follow its applied index, then revert the store to the target T (the same revert as a plain restore). Entries carry the evaluation timestamp of their batch, not the commit timestamp, and are not monotone in log order, so the replay must go past T before reverting. It stops at the **earlier** of:
- **PD-066**: the first entry with `ts > T + txn.max_duration` (a transaction committing at or below T started at or below T and is aborted after `txn.max_duration`, so its commit entry was evaluated before `T + txn.max_duration`);
- **PD-088**: the end of the first segment whose *closed timestamp* is `>= T`. Before every timed roll the archiver runs the write fence (`EmbeddedDb::close_timestamp`, at most 30 s, cancellable); when it returns, every transaction that can commit at or below the closed timestamp has committed and applied, so its entries are in the segments the roll seals. Without this rule the newest `txn.max_duration` of the archive could never be restored. A fence that times out only loses that segment's `closed_ts`; the roll still happens. The fence raises the timestamp-cache floor, so a transaction writing at or below it restarts at most once per interval; writes never stop.

**Archive format 1** (at `backup.pitr.destination`; local, NFS/UNC or S3, like backups):
```text
<prefix>/pitr/<timeline>/index.json                    ArchiveIndex, rewritten atomically after every pass that changes it
<prefix>/pitr/<timeline>/segments/<id:020>.rlog        byte copy of a sealed log segment (v1 plaintext or v2 encrypted)
<prefix>/pitr/<timeline>/segments/<id:020>.key.json    wrapped DEK of a v2 segment (still encrypted under the store's KEK)
```
- **Timeline**: 16 hex digits naming the log history of one store, created when archiving first runs on it and kept in `<store>/pitr-archive.json` (version 1: timeline, highest archived segment, continuity breaks not yet written to the index). A restored store has no such file (it is not part of a checkpoint), so it starts a new timeline: its log continues the image and diverges at the restore. Every backup taken with archiving on records its timeline in the manifest (`pitr: {"timeline": "…"}`, optional field; backup manifest format 1 unchanged).
- **`index.json`**: `format_version` (1; a newer one is `RGN-5007`, unknown fields are ignored), `timeline`, `txn_max_duration_ms` of the source, `segments[]` (`id`, `size`, `blake3`, `encrypted`, `first_index`/`last_index` of the store's range, `min_ts`/`max_ts` of its entries, optional `closed_ts`, `archived_at`), `breaks[]` (`first_segment`, `last_segment`, `detected_at`, `reason` = `max_unarchived_bytes` or `segments_missing`).
- An encrypted store's archive holds no plaintext: segments stay in format v2, their DEKs are kept wrapped, and reading them needs the store's KEK.

**Archiver** (`PitrArchiver::pass`): (1) with a roll, the fence closes a timestamp, then the active segment is sealed (`force_roll_log`; nothing on an idle store); (2) every sealed segment above the archive floor, in id order, is read through the standalone reader (every record validated, v2 decrypted; yields index and timestamp ranges) and copied with its BLAKE3 and, for v2, its wrapped DEK; (3) `index.json` is rewritten, then the local state and the floor are raised (`Release`) and a deletion pass releases the copied segments. The floor is passed to the log store at open (`EmbeddedDb::open_with_log_options`), so even the open's own deletion pass keeps unarchived segments, and it never passes a segment whose copy and index entry are not durable: a crash at any point loses no segment that has left the disk (a segment copied twice is overwritten with the same bytes). (4) **Bounded lag** (PD-066): when the sealed segments above the floor exceed `backup.pitr.max_unarchived_bytes` (the destination has been failing), the floor jumps to the newest sealed segment, a continuity break is recorded (local state at once, index at the next successful write), `rustegon_backup_pitr_continuity_breaks_total` increases and an error is logged. The archiver only reads the log and raises the floor: **writes are never blocked**, not even by a destination that hangs.

**On a node** (`rustegond`, PD-089): with `[backup.pitr] enabled = true` the start (1) checks `destination` against the backup allowlist (`<data_dir>/backups` or `backup.allowed_destinations`; otherwise the start fails with `RGN-4002`), (2) refuses a store locked by another process (`RGN-3002`) before touching the archiver state, (3) loads or creates the timeline and opens the engine with its floor. A background task runs a pass every `min(segment_interval_secs, 10 s)` (segments sealed by size rollovers are copied early) with a roll every `segment_interval_secs` (the RPO); a failed pass is logged and retried after 10 s. At shutdown, after open transactions are released and before the shutdown checkpoint, one final pass with a roll archives everything acknowledged (at most 30 s, then abandoned, which is crash-equivalent). Turning archiving off and on again records a `segments_missing` break for the segments deleted meanwhile.

| Setting (`[backup.pitr]`, configuration file only, static) | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Archive the Raft log |
| `destination` | — (required when enabled) | Archive destination (path, `file://`, `s3://`; `[backup.s3]` applies); must be allowed by the backup allowlist |
| `segment_interval_secs` | `300` | Roll and archive at least this often (1–86400): the RPO of the archive |
| `max_unarchived_bytes` | `1073741824` (1 GiB) | Sealed bytes the archive may lag before continuity is broken (≥ 1) |

**Metrics** (`/metrics`, only with archiving on): `rustegon_backup_pitr_archived_segments_total`, `rustegon_backup_pitr_archived_bytes_total`, `rustegon_backup_pitr_unarchived_bytes` (gauge), `rustegon_backup_pitr_continuity_breaks_total` (alert on any increase), `rustegon_backup_pitr_failed_passes_total`, `rustegon_backup_pitr_last_archived_timestamp_seconds` (wall time of the newest archived entry; alert on its age).

**Restore** (offline, node stopped or another machine): `rustegon backup restore --from <dest> --to-time <T> --into <empty data dir> [--id <id>] [--archive <dest>] [--encryption-key-file f | --encryption-key-env V] [--s3-credentials-file f] [--s3-ca f]`. T is RFC 3339 (`2026-11-10T09:30:00Z`, fractions and offsets accepted) or an HLC timestamp `<wall ns>[.<logical>]` as printed by `backup list` (`T=…`). The base is `--id`, or the newest complete backup at `--from` with a timeline and `T_b <= T` (any timeline: use `--id` when several share a destination); the archive defaults to `--from`. Everything of the plain offline restore applies (lock refusal, KEK check, journal, verified download, swap, rerun after any failure — with the same T; another T is refused while a journal exists); in addition the needed segments are downloaded into `<data_dir>/pitr-replay/` and checked (BLAKE3) before the swap, replayed by `EmbeddedDb::open_restored_with_replay`, and removed at the end. Refused before anything is written: a target before every base backup or before `--id`'s T (`RGN-1030`/`RGN-1001`), a target past the archive's end (no stop rule reachable yet, `RGN-1030`: wait for the next roll), a gap in the needed segments (missing segments, a recorded continuity break or non-contiguous log indexes, `RGN-5002`), a missing or wrong KEK (`RGN-4006`). A corrupt segment fails the download (`RGN-5002`) before the store is swapped in. The CLI prints the replay (`rolled forward to <T> (timeline …, n archived segments, m log entries, stop rule …)`).

**Tests**: `rustegon-backup/tests/pitr.rs` — TC-BKP-004 restores to random targets (racing writers, segment rolls and archiver passes; several seeds, plaintext and encrypted, no plaintext in an encrypted archive) equal the source read at T; the PD-066 rule alone; refusals; destination outage beyond `max_unarchived_bytes` (plaintext and encrypted); a destination hanging mid-copy while 200 transfers commit; a crash at every operation of an archiver pass (all crash modes, plaintext and encrypted: no segment lost, sidecars present, restore to the end exact); a crash at sampled operations of a PITR restore (rerun completes it); `fr_bkp_004_floor_holds_segments_until_archived`. `rustegond` units `pd_089_prepare_checks_the_allowlist_and_keeps_the_timeline`, `tc_bkp_004_archiver_task_archives_on_its_timer_and_at_stop`; `rustegon-server` unit `fr_bkp_002_pitr_families_only_when_registered`; `rustegon-cli/tests/cli.rs` `tc_bkp_004_cli_point_in_time_restore_against_rustegond` (real `rustegond` with `[backup.pitr]`, backup, writes around T, `backup restore --to-time T`, the node started on the restored store holds exactly the state at T under a new timeline).

### Crash safety (M13a lane BH1)
*Provisional (PD-091).* What a crash (process kill or power loss) during a backup operation leaves, single node:
- **Online backup, snapshot create/delete, PITR archiving**: the live store keeps exactly its committed state (these operations only read it; every acknowledged write survives). A backup or snapshot is either complete (`COMPLETE` written last; it is listed and passes `verify --deep`) or does not exist for list, verify and restore: a partial backup directory has no valid `COMPLETE`, so `verify` refuses it. A half-deleted snapshot is no longer listed and the next `snapshot delete` of the name finishes it. Staging trees (`backup-staging/`, `snapshots/.staging/`) are removed at the next start. The PITR archiver never loses a segment that has left the local disk (floor raised only after the copy and the index entry are durable). A crashed backup or snapshot is simply taken again (an interrupted snapshot name is free again).
- **Offline restore** (`backup restore`, `snapshot restore`, `--to-time`): rerun the same command; it resumes from `restore-in-progress.json` (a partial download is redone, a finished swap and engine revert are kept). A different restore over an unfinished one is refused (`RGN-1031`). While a restore is unfinished `rustegond` refuses the data directory (`RGN-3002`, `details.reason = restore_in_progress`: journal present, or the store's `RESTORING` marker for an ordinary engine open), so a half-reverted image is never served and no empty store is created in the middle of the swap. A snapshot restore never loses the replaced store: it is renamed to `store.pre-restore-<ts>` as a whole. A restore whose journal removal was not yet durable when the machine crashed is complete; the rerun only reopens the store.
- **Logical dump**: only reads; an interrupted stream has no `dump.json` (or a truncated file) and every restore of it is refused with `RGN-1001`, leaving the target untouched.
- **Logical restore** (PD-091, FR-BLK-002): through the fast path each collection is published at once, so after a crash the restore's collections are absent or complete (the node's next start undoes an unpublished one and removes its staging files); on the fallback path (cluster mode, PITR archiving) import batches are committed transactions and a collection may hold a subset of the dump (without validators and indexes yet). Nothing else in the target is touched. The rerun without `--drop` is refused cleanly (`RGN-1031`, nothing changed); the rerun with `--drop` restores exactly the dump.

**How it is tested**: deterministic sweeps on the simulated file system crash the process after every mutating file-system operation in turn and cut power in every crash mode (nothing unsynced survives; torn file tails; torn tails with zeros; a prefix of the unsynced metadata operations in order), then restart and check the guarantees above, for plaintext and encrypted stores (no file anywhere holds a document's plaintext): `rustegon-backup/tests/crash.rs` (online backup, snapshot create and delete, backup restore and snapshot restore), `rustegon-backup/tests/pitr.rs` (archiver passes, point-in-time restore), `rustegon-backup/tests/backup.rs` (`write_backup`), `rustegon-server/tests/backup_logical_crash.rs` (dump with racing writes, logical restore), `rustegon-sim/tests/backup.rs` (engine checkpoint and revert). Real-process tests (`rustegond/tests/backup_crash.rs`) hard-kill `rustegond` while the file system shows a backup staging or uploading (REST writers running), a snapshot being staged (encrypted node) and an archiver pass copying (PITR on), and kill the offline restore process while it downloads and after the swap; after each restart acknowledged writes are present, interrupted backups fail `verify`, `rustegond` refuses an unfinished restore, and a fresh backup, a snapshot restore, a point-in-time restore and the restore rerun yield the expected state.
