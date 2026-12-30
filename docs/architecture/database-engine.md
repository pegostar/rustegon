# Database Engine Architecture

> Status: **Definitive** unless marked. Covers the logical engine above storage: catalog, schema changes, memory management, caching, background jobs, system data, data migration. Storage internals: [storage-engine.md](storage-engine.md). Transactions: [transaction-management.md](transaction-management.md).

## 1. Logical hierarchy

```
Cluster
 └── Database (id: u32)               settings: replication, placement, survival goal, auto-index mode
      └── Collection (id: u32)        kind: document | table | timeseries
           ├── Indexes (id: u32)      secondary | unique | fts | geo | vector | mapreduce | ttl
           ├── Validator (optional)
           ├── Revisions config
           ├── TTL config
           ├── Shard key (hashed|range)
           └── CDC config (pre/post images)
```

IDs are allocated from a cluster-wide sequence in the system catalog and never reused. Names map to IDs through name index entries so renames are O(1) metadata updates.

## 2. Catalog

### 2.1 Storage
The catalog is stored in system ranges (`/sys/catalog/...`), replicated with RF = max(5, cluster RF) when the cluster has ≥ 5 nodes, else RF of the cluster. Descriptors are RDoc documents with a `version: u64` incremented at each change.

### 2.2 Descriptor caching and schema leases
- Every node caches descriptors. A node may use descriptor version *v* only while it holds a **schema lease** on *v* (lease duration 5 min, renewed in background).
- A schema change publishing version *v+1* waits until no node holds a lease on *v−1* (two-version invariant: at most two adjacent versions in use cluster-wide). This is the F1/Spanner online schema change protocol and is what makes index builds and DDL online.
- **Mechanism (ADR-046, PD-747; M6 wave 4).** The lease is a deadline cell per cached entry (`validated + 10 s`, refreshed in the background every 2.5 s) carried by each transaction as a commit deadline; it is released by a drain message (`SchemaDrain`, protocol.md §11) that every descriptor change sends to every member before it returns, and expires on its own for a member that does not answer. A transaction that wrote catalog keys, or whose snapshot is older than the cached version, reads the catalog in the transaction as before.

### 2.3 Online schema change state machine (indexes, validators, shard key metadata)

```mermaid
stateDiagram-v2
  [*] --> DeleteOnly: CREATE INDEX
  DeleteOnly --> WriteOnly: all nodes on vN
  WriteOnly --> Backfilling: all nodes on vN+1
  Backfilling --> Validating: backfill done (job)
  Validating --> Public: uniqueness / count check ok
  Validating --> Dropping: check failed (RGN-1022)
  Public --> Dropping: DROP INDEX
  Dropping --> [*]: GC of index span
```

- *DeleteOnly*: writers delete index entries but do not add them. *WriteOnly*: writers maintain the index; readers ignore it. *Backfilling*: job scans base data at a fixed timestamp `T_b` and writes entries with timestamp `T_b` using `AddSST`-style batched writes; concurrent writers already maintain entries (> `T_b`). *Validating*: for unique indexes, a merge-scan of index vs base counts.
- The backfill job is resumable (checkpoint = last processed key per range span, stored in the job record).

### 2.4 Schema versioning (data format)
Rustegon is schema-less at the document level; "schema version" refers to (a) descriptor versions (above) and (b) **on-disk format versions** (`storage_format`, `rdoc_format`, `catalog_format`) stored in the cluster version record. Upgrades follow [§8](#8-data-migration-between-versions).

### 2.5 Catalog format v1 and M2 implementation (`rustegon-catalog`)
> Status: **Definitive** for the layout below (catalog format v1, fixtures `crates/rustegon-catalog/tests/fixtures/formats/catalog/1/`, freezes at M2 exit with the other M2 formats, DEC-018). FR-SCH-001, TC-SCH-001.

**System keys** (namespace `0x02`, data-model.md §3.2). The catalog owns the sub-namespace bytes `'d'`, `'n'`, `'s'` (and `'i'`, index descriptors below); other `/sys` users take other bytes in their milestones. Taken so far: `'a'` = advertised address records (`0x02 'a' node_id(u64 BE)` → record v1 `version u8 (= 1) ‖ node_id u64 ‖ address` (UTF-8 to the end, at most 255 bytes, empty: none), `rustegon-cluster::advertise`, fixture `crates/rustegon-cluster/tests/fixtures/formats/advertise/1/`, DEC-067), `'f'` = disk space records (`0x02 'f' node_id(u64 BE)` → record v1, ADR-054), `'z'` = slow disk records (`0x02 'z' node_id(u64 BE)` → the same record v1, ADR-055), `'v'` = cluster version (`0x02 'v'` → cluster version record v1; `0x02 'v' node_id(u64 BE)` → node version record v1; `rustegon-cluster::version`, §8.1, PD-777). `'y'` = locality records (`0x02 'y' node_id(u64 BE)` → locality record v1, distributed-architecture.md §5, PD-770). `'o'` = durable job records (`0x02 'o' id(16 bytes)` → job record v1, PD-755). `'h'` = protected timestamp records (`0x02 'h' record_id(16 bytes)` → record v1, ADR-048). `'t'` = optimizer statistics (`/sys/stats`, `0x02 't' collection_id(u32 BE)`, stats format 1, query-engine.md §2.1, *Provisional (PD-034)*). `'u'` users (`0x02 'u' name`, user format 1), `'k'` API keys (`0x02 'k' key_id`, API key format 1) and `'e'` sessions (`0x02 'e' 0x01 blake3(token)` → session format 1; by-user index `0x02 'e' 0x02 user 0x00 blake3(token)` → empty; realm secret `0x02 'e' 0x00` → realm format 1) = authentication (`rustegon-security::authn`, security.md §2, fixtures `crates/rustegon-security/tests/fixtures/formats/`, *Provisional (PD-047)*). `'r'` = custom roles (role format 1, PD-048). `'g'` = runtime setting overrides (`0x02 'g' <section>.<key>` → setting override format 1 `{setting_format: 1, type: "setting", name, value: <TOML text>, updated_at}`, `rustegon-server::security::settings`, *Provisional (PD-051)*). `'j'` = bulk import job records (`0x02 'j' reserved_collection_id(u32 BE)` → import job record format 1 `{import_job_format: 1, type: "import_job", job_id, database_id, collection_id, database, name, mode: "create"|"replace_empty", started_at, node}`, `rustegon-engine::embedded::import`, fixture `crates/rustegon-engine/tests/fixtures/formats/import_job/1/`, FR-BLK-002, bulk-import.md §5). `'c'` = change data subscriptions (`0x02 'c' name` → subscription record format 1 `{subscription_format: 1, type: "subscription", name, database, collection, filter, full_document, full_document_before_change, mode: "single"|"concurrent", partitions, ack_timeout_ms, batch_max, frontiers: [resume token text per partition], created_at}`, `rustegon-cdc::subscription`, fixture `crates/rustegon-cdc/tests/fixtures/formats/subscription/1/`, FR-CDC-005, *Provisional (PD-313)*). `'m'` = meta1 entries (`0x02 'm' range_end_key` → range descriptor v2, unversioned meta slot, written by `rustegon-cluster::range_desc`, not through system transactions; data-model.md §3.2, PD-442). `'l'` = node liveness records (`0x02 'l' node_id(u64 BE)` → liveness record v1, `rustegon-cluster::liveness`, fixture `crates/rustegon-cluster/tests/fixtures/formats/liveness/1/record.bin`, distributed-architecture.md §2, *Provisional (PD-630)*). `'q'` = store capacity records (`0x02 'q' node_id(u64 BE)` → capacity record v1, `rustegon-cluster::capacity`, fixture `crates/rustegon-cluster/tests/fixtures/formats/capacity/1/record.bin`: each node's lease and replica counts for the allocator and lease balancing, PD-746, *Provisional (PD-749)*). `'w'` = backup schedules (`0x02 'w' name` → schedule record format 1, JSON, `rustegon-backup::schedule`, backup-restore.md §6, *Provisional (PD-765)*). These records are read and written through `EmbeddedDb::system_transaction` (serializable, system keys only, writes applied only when the body succeeds).

| Entry | Key | Value |
|---|---|---|
| Descriptor | `0x02 'd' id(u32 BE)` | descriptor RDoc (below) |
| Name index | `0x02 'n' parent_id(u32 BE) name(bytes)` | id (u32 BE, 4 bytes) |
| Descriptor id sequence | `0x02 's' 0x01` | last allocated id (u32 BE, 4 bytes) |

- `parent_id` = 0 for databases, the database id for collections (collections of a database are one prefix scan, in byte order of their names). Names are validated ASCII without NUL (system-overview.md §9), so no name key is a prefix of another followed by `0x00` (MVCC separator rule, data-model.md §3.2).
- Databases and collections share one id sequence; ids are never reused. Absent sequence ⇒ first id is **100**: ids 1–99 are reserved for system objects with fixed ids, 0 is the root parent. Exhaustion after `u32::MAX` → `RGN-5004`.

**Descriptor RDoc** (canonical RDoc v1; integers int64; strict decoding — an unknown field, type or enum string is `RGN-5002 StorageCorruption`, because a new field means `catalog_format` 2):
```
database   { catalog_format: 1, type: "database", id, name, version, state: "public"|"dropping"|"offline",
             options: { implicitCollectionCreation: bool } }
collection { catalog_format: 1, type: "collection", id, database_id, name,
             kind: "document"|"table"|"timeseries", version, state,
             shard_key: { strategy: "hashed"|"range", fields: [string, ≥ 1] },
             options: { validator?: string, validationLevel: "off"|"strict"|"moderate",
                        validationAction: "error"|"warn" } }
```
- **Catalog format 3** (M10a lane LZ, FR-MDC-002, PD-770): database options gain `survivalGoal?: "zone"|"region"`, written only when it is not `"zone"` (the default), so every database descriptor without it keeps its format-1 bytes; a database descriptor of format 3 is read (fixture `crates/rustegon-catalog/tests/fixtures/formats/catalog/3/`); collections keep formats 1 and 2. Until M10b the API refuses `region`, so no M10a node writes format 3: the reader exists so that a node reads the databases of a newer node in a mixed-version cluster.
- `state` `"offline"` (2026-12-14, PD-758, DEC-047; added before the first release, so `catalog_format` stays 1): a database or collection being restored from a cluster backup, applied to both descriptor types: the name is reserved, and the object is invisible to reads, writes, listings and the planner until the restore publishes it (`"public"`) or abandons it (`"dropping"`).
- `version` starts at 1 and is incremented by every change. Default shard key `hashed(["_id"])`; default `validationLevel` `strict`, `validationAction` `error`.
- The **validator is stored as JSON text**, verbatim, and is evaluated from M3: stored RDoc field names cannot start with `$` (data-model.md §2.2) while JSON Schema keywords (`$jsonSchema`) do.

**Transaction-agnostic API.** The catalog never writes: reads go through `CatalogRead { get, scan_prefix }`, implemented by the caller over its transaction snapshot (it must see the transaction's own writes); `create_database`, `create_collection`, `drop_collection`, `drop_database` return the list of put/delete mutations the caller applies in the same transaction. A creation reads and bumps the id sequence and checks the name entry, so concurrent DDL conflicts in the transaction layer (`RGN-2001`) instead of producing duplicates. A drop deletes the name entry (the name is free again) and rewrites the descriptor as `dropping` with `version + 1`; dropping a database drops its collections; the data span is reclaimed by a GC job (later milestone).

**Implicit creation (FR-SCH-001).** `implicitCollectionCreation` is a **database option**, default `true`. `resolve_collection_for_write` returns the existing collection, or the mutations creating a default document collection, or `RGN-1030 NotFound` when the option is false. The database itself must exist (`RGN-1030`); databases are not created implicitly.

**Errors.** Missing object → `RGN-1030`; duplicate name → `RGN-1031`; invalid name → `RGN-1001 InvalidArgument` (no dedicated code).

**Index descriptors (M3; *Provisional (PD-032)* for the layout).** Stored in their own sub-namespace so that catalog format 1 records stay untouched: key `0x02 'i' collection_id(u32 BE) index_id(u32 BE)` → canonical RDoc with its own version field (**index descriptor format 1**, fixtures `crates/rustegon-catalog/tests/fixtures/formats/index/1/`, strict decoding):
```
index { index_format: 1, type: "index", id, database_id, collection_id, name, kind: "secondary",
        fields: [{path, order: "asc"|"desc"}], unique, sparse, partial?: string, hidden,
        scope: "global"|"local", state: "delete_only"|"write_only"|"backfilling"|"validating"|"public"|"dropping",
        origin: "manual"|"auto", version, include: [string], multikey, created_at: datetime }
```
**Index descriptor format 2** (M8a, TTL indexes, indexing.md §5.4; fixtures `…/formats/index/2/`): format 1 with `kind: "ttl"` and one more field `expire_after_secs: int64 (≥ 0)`. It is written only for a TTL index, so every other descriptor keeps its format-1 bytes; format 1 is still read; format 1 with `kind: "ttl"` or the new field, and format 2 without them, are corruption. An older binary refuses a format-2 descriptor (corruption) instead of misreading it.

Index ids come from the shared descriptor id sequence. Names: 1–128 chars `[A-Za-z0-9_.-]`, unique among the collection's non-dropping indexes (checked by the prefix scan; no name index). Every index descriptor change (create, state transition, drop, multikey flag) also rewrites the collection descriptor with `version + 1`, so writers (which read it) conflict with concurrent index DDL and version-keyed caches see the change. Errors: `RGN-1020`, `RGN-1021`, `RGN-1023` (65th index), `RGN-1033` (stale descriptor in a transition). State edges: those of §2.3 plus `X → Dropping` from every build state (failed/cancelled build). Usage statistics (FR-IDX-004) are not part of the descriptor (they would bump its version on every write). Indexes are built by the online build job of §2.3 (`rustegon_index::build`, M3 lane H; see indexing.md §5.1).

**Descriptor cache.** M2 has a **local** cache only (`LeaseCache`): by id and by (parent, name), keyed by descriptor version — a newer version replaces an older one, an older one never overwrites a newer one, and `invalidate_older_than(id, v)` drops an entry when a newer version is observed (e.g. `RGN-1034`). Cluster-wide schema leases and the two-version invariant of §2.2: ADR-046 (the engine's cache of descriptor sets per collection, not `LeaseCache`).

## 3. Write path (single document update, explicit internal steps)

1. Gateway resolves collection descriptor (leased), checks privilege `collection:update`.
2. Reads current version at txn read ts (needed for: update operators, index maintenance (old index keys), revisions, CDC pre-image when enabled).
3. Applies update operators → new RDoc. Validates (validator, limits, geo validity if geo index, vector dims if vector index).
4. Computes index deltas for each **public or write-only** synchronous index: `old_keys − new_keys` → delete intents, `new_keys − old_keys` → put intents.
5. If revisions enabled: put intent of previous version in revisions keyspace; prune if `maxRevisions` exceeded (delete intent of oldest).
6. Put intent of the new document version.
7. Commit (parallel commit). Async index consumers (vector, map-reduce) see the change via rangefeed.

## 4. Read path (point read)

1. Route `_id` key → range (range cache) → leaseholder (or follower per consistency level).
2. MVCC read at read ts: newest committed version ≤ read ts; if an intent ≤ read ts by another txn is found, resolve via txn status (wait/push, see transaction-management §5).
3. TTL filter (`_expiresAt ≤ read_ts` ⇒ not found).
4. Decode lazily only projected fields.

## 5. Memory management

| Pool | Default | Purpose | Behaviour on exhaustion |
|---|---|---|---|
| Block cache | 25 % of RAM (min 256 MiB) | Uncompressed (decrypted) SST data/index/filter blocks; sharded CLOCK-Pro | Eviction |
| Memtables | 6 % of RAM, max 4 memtables × 64 MiB per engine | Write buffer | Write stall → admission control |
| Query working memory | 20 % of RAM, per-query 256 MiB, per-stage 100 MiB | Sorts, hash joins, groups | Spill (if `allowDiskUse`) else `RGN-5004` |
| Raft entry cache | 512 MiB | Recent log entries for followers | Read from log store |
| Vector indexes | 20 % of RAM (`vector.memory_budget`) | HNSW graphs | New vector index builds rejected (`RGN-5004`), metric + alert |
| Connection/session | bounded per connection (16 MiB) | Buffers | Back-pressure via HTTP/2 flow control |

A global **memory accountant** (`rustegon-common::mem`) tracks reservations per pool; allocations above budget fail early instead of OOM. jemalloc (`tikv-jemallocator`) on Linux; mimalloc on Windows (Provisional, PD-010). Implemented so far: mimalloc as the global allocator of `rustegond` on Windows (`bins/rustegond/src/allocator.rs`, 2026-11-25, PD-233: the Windows process heap does not return freed memory, so the working set stayed at the high-water mark of the live heap and above it); Linux runs on the system allocator, glibc limited to three arenas at the start of the node (`allocator::limit_arenas`, PD-815, DEC-072, DEC-078: with one arena per thread a node kept several times its bounds and was killed for memory); three is the largest count that passes TC-CHAOS-019, and with two concurrent reads queued for the arenas' locks, PD-822. **Sizing** (TC-CHAOS-019, 2026-12-25): give a node 150 % of the sum of its bounds (with three arenas its peak was 125 to 136 % in three runs of 10 minutes), which are the block cache, four memtables, 100 MiB per sort or group running at once, 1 GiB of open cursors per principal (4 GiB per node) and `raft.max_inflight_bytes` per follower.

## 6. Caching layers
1. **Block cache** (storage).
2. **Descriptor cache** (catalog, leased).
3. **Range descriptor cache** (routing; invalidated by `NotLeaseholder`/`RangeKeyMismatch` responses).
4. **Plan cache** (per node, LRU 10 000 entries, keyed by normalized query text + descriptor versions + parameter type signature).
5. **Statistics cache** (table stats, histograms; refreshed by stats job).
No result cache (consistency complexity; not justified).

## 7. Background jobs
`rustegon-jobs` provides durable jobs stored in `/sys/jobs`: `{id, kind, state, lease_node, lease_expiry, progress, checkpoint, created_by}`. **As built (2026-12-12, *Provisional (PD-755)*):** key `0x02 'o' ‖ id (16 bytes)` (`'j'` is the bulk import's), job record v1 (`RDoc`: `job_format`, `type`, `kind`, `state` pending/running/succeeded/failed/cancelled, `lease_node`, `lease_expiry_ms`, `progress` in basis points, `checkpoint`, `payload`, `created_by`, `created_at_ms`, `error`; fixture `crates/rustegon-jobs/tests/fixtures/formats/job/1/record.bin`); `Jobs::{create, get, list, claim, renew, finish, cancel}` over a `JobStore` (one serializable transaction per call; `rustegon-backup::job_store::EngineJobStore` over `EmbeddedDb::serializable_system_transaction`); `run_once` + `JobHandler` + `JobContext::heartbeat` (renews when a checkpoint is stored or 10 s passed). A lost lease answers `PreconditionFailed`, a cancelled job `Cancelled`; the runner then stops without finishing. Not yet: the `rustegond` job loop and any job kind on it (the backup job of M13b lane B is the first). A node runs a job only while holding its lease (renewed every 10 s, expiry 30 s); if the node dies another node adopts the job and resumes from checkpoint.

| Job kind | Trigger | Concurrency |
|---|---|---|
| `index_backfill` | DDL | 1 per index, parallel per range (≤ 4 per node) |
| `ttl_delete` | every `ttl.interval_secs` (60 s) per collection with TTL | 1 per collection, deletes in txns of ≤ 1000 keys, ≤ `ttl.rate` docs/s until the backlog nears `ttl.max_lag_secs` (PD-390) |
| `mvcc_gc` | per range when GC-able bytes > 10 % or every 1 h | per range on leaseholder |
| `stats_refresh` | rows changed > 20 % or 24 h | 1 per collection |
| `auto_index` | advisor decision | ≤ 1 per collection at a time |
| `revisions_prune` | `maxAge` configured, hourly | 1 per collection |
| `backup`, `restore` | user/schedule | 1 cluster-wide each |
| `xdc_stream` | XDC configured | 1 per stream |
| `mapreduce_build` | index create/rebuild | 1 per index |

### 7.1 Backup primitives of the embedded engine (M13a lane BD, single node)
*Provisional (PD-063, PD-067, PD-068, PD-079).* `rustegon-engine` (`embedded/backup.rs`, `embedded/logical.rs`, `embedded/lock.rs`) offers the calls the backup services and tools (lanes BC/BE/BG) are built on; none of them blocks writers.

| Call | What it does |
|---|---|
| `close_timestamp(&FenceOptions)` | write fence: a fresh T at or below which nothing can commit any more (transaction-management.md §13); `FenceOptions { timeout (120 s), cancel: Option<CancelHandle>, cancel_check: Option<CancelCheck> }` (`CancelCheck` = `Arc<dyn Fn() -> bool>`, e.g. the server executor's token; M13a lane BE) → `RGN-5006` / `RGN-5005` |
| `pin_snapshot(&FenceOptions) -> PinnedSnapshot` | closed T + a GC pin at T, released on drop (storage-engine.md §11) |
| `consistent_checkpoint(target, &FenceOptions)`, `checkpoint_at(&snapshot, target)` | online LSM checkpoint whose read at T equals the source at T; returns T, applied index/term, seqno, the checkpoint info (storage-engine.md §10) |
| `open_restored(fs, root, clock, rng, options, kek, RestorePoint)` | opens an installed image: log bootstrap at the image's applied state, HLC past T, `revert_to(T)` (abort every intent, delete records and versions above T), flush; resumable |
| `revert_to(ts)`, `collect_garbage(threshold)`, `gc_threshold()`, `oldest_gc_pin()` | revert a store nobody uses yet (restore, PITR after replay); MVCC GC held back by pins |
| `scan_at(&Arc<PinnedSnapshot>, db, coll, ScanOptions) -> SnapshotScan` | streaming committed-only reads of one collection at T in batches (`batch_docs` 1000, `batch_bytes` 4 MiB), not bounded by `txn.max_duration`; `databases_at`, `collections_at`, `indexes_at` give the catalog at T |
| `prepare_import_target(db, &CollectionSpec, drop_existing)`, `import_documents(db, coll, docs, &ImportOptions)` | logical restore: target creation (non-empty → `RGN-1031` unless dropped), bulk load in transactions of ≤ `batch_docs` (500) / `batch_bytes` (8 MiB), keeping `_id`, `_createdAt`, `_updatedAt`, regenerating `_rev`, without validators, maintaining existing indexes; validator and indexes afterwards with `set_collection_options` and `create_index` |
| `StoreLock::{acquire, is_held}` | the `<store>/LOCK` held by every open `EmbeddedDb` (and an offline restore); held → `RGN-3002` (storage-engine.md §2) |

## 8. Data migration between versions
- **Cluster version gating.** Binary version ≥ cluster version. New features that change formats are gated behind cluster version upgrade (`rustegon cluster finalize-upgrade` or automatic after all nodes run the new binary for `upgrade.auto_finalize_after` = 24 h). Until finalized, a rollback to previous binary is supported.
- **Format migrations** are idempotent jobs registered per version (`migrations/vX_Y.rs`), run after finalization, resumable. None exists yet (no release precedes 1.0).
- **Rolling upgrades** supported between N and N+1 minor; skipping minors is not supported (the node itself refuses, §8.1; the installers only report it).

### 8.1 Cluster version (M14, FR-OPS-004, PD-777, PD-778)
*Versions.* A version here is `major.minor` (two `u16`); the patch level never takes part. Every binary has its **binary version** (the workspace version) and a constant **minimum supported cluster version**: the previous minor (for an `x.0` binary, the last minor of `x-1`, written by hand at that release). A binary may serve a cluster whose version `cv` satisfies `minimum supported ≤ cv ≤ binary version`; anything else is `RGN-5007 VersionIncompatible`.

*Records* (system keyspace of range 1, written only by transactions; `rustegon-cluster::version`):
- **Cluster version record v1**, key `0x02 'v'`: `format u8 (= 1) ‖ major u16 ‖ minor u16 ‖ since_wall_ns u64`, big endian, 13 bytes (fixture `tests/fixtures/formats/cluster_version/1/record.bin`). Written at bootstrap with the bootstrapping binary's version. A store without the record (every build before M14) is adopted at the version of the first binary that opens it: no released version precedes the record.
- **Node version record v1**, key `0x02 'v' node_id(u64 BE)`: `format u8 (= 1) ‖ node_id u64 ‖ major u16 ‖ minor u16 ‖ since_wall_ns u64`, 21 bytes (fixture `…/node_version/1/record.bin`): the binary version the node runs and since when. Each node writes its own at every start whose version differs from the record (single node: at open; cluster: the task that publishes the locality record), **in a transaction that also reads the cluster version record** and fails with `RGN-5007` when the rule above refuses the binary. The liveness record is unchanged (PD-777 (c) dropped: no format bump on the heartbeat path).
- Decoding refuses another format byte, truncation and trailing bytes (`RGN-5002`).

*Local marker.* `<data_dir>/cluster-version` (`major.minor\n`, temporary file + rename): the last cluster version this node saw, written before the node acts on a new one. `rustegond` reads it before opening the store and refuses to start, writing nothing, when the rule refuses its binary (exit code 2, the message names both versions and the supported range). The marker is a fast, offline check; the transaction above is the authority: a node that was down while the cluster finalized has a stale marker, starts, fails its node version transaction and stops (the usual drain, then exit code 2 with `RGN-5007`, `reason = cluster_version`). A single node runs that transaction at open, before its listeners. A cluster node cannot wait for range 1 at start and runs it from the serving loop, retried every second until range 1 answers: **until then it serves** (PD-786; harmless while no gate exists, to be closed with the first gated format).

*Finalization.* `finalize` to version `V` is **one serializable transaction**: it reads the cluster version record and the liveness and node version records of every member that is not decommissioned, requires each of them to hold a node version record equal to `V` and `V` to be one minor above the cluster version (or equal: then it changes nothing), and writes the cluster version record. Otherwise `RGN-2009 PreconditionFailed` listing the nodes not on `V`; a dead node that is still a member blocks it until it is upgraded or decommissioned. Because the node version transaction reads the cluster version record and the finalization reads every node version record, a node going back to the old binary and a finalization cannot both commit.
- **Automatic**: every node checks once a minute and finalizes when every member's record has held its own binary's `V`, above the cluster version, for `upgrade.auto_finalize_after_secs` (default 86400 = 24 h; `0` = never, finalize by hand). Several nodes may try at once: the transaction makes it one change.
- **Rollback**: while the cluster version is still the old one, any node may be restarted on the old binary (it republishes the old version, which also restarts the automatic timer). After finalization the old binary is refused by the marker or by its node version transaction.
- **Gates.** Code asks `ClusterVersion::is_active(V)` (true once the cluster version is ≥ `V`) before it writes a format or sends a message introduced in `V`. No gate exists in 1.0; the mechanism is tested on its own.
- A node learns a new cluster version by reading the record (at start and every minute, with the automatic check); and records it in the marker. (Nothing keeps the cluster version in memory yet: the first gate will, writing the marker before it acts on a new version.)

*Surfaces.* REST only, like the other cluster administration endpoints, in both modes: `GET /api/v1/cluster/version` (`clusterVersion`, `binaryVersion` of the answering node, `finalizable`, `blockedBy[]`, `nodes[{nodeId, version, sinceUnixMs}]`; rule of `GetSettings`, `cluster_view`) and `POST /api/v1/cluster/version/finalize` (rule of `UpdateSettings`, `cluster_manage`; audited `settings_change`, `op = finalize_upgrade`). CLI (PD-778, `bins/rustegon-cli/src/cluster.rs`):
- `rustegon upgrade check [--data-dir <dir>] [--online + connection options]` (alias `preflight`; at least one of the two): offline — the marker's version is one this version supports (a directory without a marker passes); online — the cluster version is supported by this version and the cluster is healthy. Exit 0 (`ok`) or 1 with one line per failed check. The configuration file is checked with `rustegond --print-config`, which owns the settings.
- `rustegon cluster status` (versions, problems and, in a cluster, the members: JSON lines), `rustegon cluster wait-healthy [--timeout-secs 600]` (exit 1 at the timeout), `rustegon cluster finalize-upgrade`.
- **Healthy** (PD-787) is what the API reports today: every member that is not decommissioned is live and not draining, and every range the answering node holds has a leaseholder and only live voters; a single node that answers is healthy. Ranges with fewer replicas than their replication factor are not reported by any API yet.
- There is no `rustegon service` command: the documents use `Start-Service` / `systemctl`.

*Tests.* `upgrade.dev_binary_version = "major.minor"` (logged at WARN at every start; never on a node with data to keep) makes a node claim another binary version: with it the same build plays N and N+1 until a release exists (PD-777 (e)). TC-ENG-005: five `rustegond` on N under a mixed read/write/transaction load are drained, stopped and restarted one by one claiming N+1, waiting for `cluster wait-healthy` in between; no client operation fails with a non-retryable error, the cluster version stays N, finalization is refused while one node is on N and succeeds afterwards. TC-ENG-006: after the same upgrade, every node goes back to N before finalization and the cluster serves; after finalization a node started on N stops with `RGN-5007` and writes nothing. Unit tests: record fixtures, the version rule, the finalization preconditions; mutants: finalization without the node records check, a node version write that does not read the cluster version.
- **External migration**: `rustegon import` for JSON/NDJSON/CSV/BSON dumps; `rustegon export` to NDJSON/CSV; both streaming.

## 9. System data (reserved)
Keyspace prefixes under `/sys`: `catalog`, `descriptors`, `ranges/meta1`, `ranges/meta2`, `liveness`, `settings`, `jobs`, `users`, `roles`, `sessions`, `audit` (if audit sink `internal`), `stats`, `advisor`, `cdc/subscriptions`, `xdc`, `backups`. Accessible only through admin APIs; direct reads require the `cluster_admin` role and are read-only.

## 10. Errors specific to the engine layer
`RGN-1030 NotFound` (database/collection/index), `RGN-1031 AlreadyExists`, `RGN-1033 SchemaChangeInProgress` (conflicting DDL on same object; retryable), `RGN-1034 DescriptorVersionMismatch` (internal, retried transparently), `RGN-5004 ResourceExhausted`.

## 11. Tests
TC-ENG-001 two-version invariant under concurrent DDL (simulation); TC-ENG-002 index backfill correctness under writes (checker compares index vs base at random timestamps); TC-ENG-003 job adoption after node kill; TC-ENG-004 memory accountant limits; TC-ENG-005 rolling upgrade N→N+1 with workload; TC-ENG-006 rollback before finalization.
