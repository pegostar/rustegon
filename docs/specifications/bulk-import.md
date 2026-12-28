# Bulk import fast path (FR-BLK-002) — design note

**Status: approved by the owner on 2026-11-30 (DEC-030, closes PD-273), with the recommendations of §10.**
Covers FR-BLK-002, AC-BLK-002 (TC-BLK-006, BM-BLK-02, NFR-PERF-009), ADR-023, transactions.md §6 last bullet.

## 1. Goal and non-goals
- Load a large stream of documents into a collection **all at once**: nothing visible until the end, then everything visible at one instant, at ≥ 250 MiB/s of 1 KiB documents on REF-1N.
- Bypass the per-document transaction path: no intents, no per-key latches, no log entry per document. Data goes to the store as sorted SSTs through `LsmEngine::ingest` (storage-engine.md §12).
- Non-goals (v1): importing into a collection that already holds data (that is `NON_ATOMIC` bulks, decided by the client before it starts); CSV/BSON parsing on the server (the CLI converts); cross-collection atomicity.

## 2. Key idea: build into an invisible collection id, publish with one catalog commit
Every key of a collection — documents, secondary and unique indexes, TTL expiry index, counters, revisions — lives under `0x03 tenant db_id coll_id family …` (data-model.md §3.2), one contiguous span per collection id. So:

1. **Reserve** a fresh collection id (the catalog id allocator, in a short transaction that also writes an *import job record*, §5). No name resolves to that id, so **no reader and no writer can touch its span**: emptiness is guaranteed by construction, not checked against concurrent writers.
2. **Stage**: stream, validate, encode, sort and write SSTs for that span (documents + every index entry), on the importing node.
3. **Ingest** the SSTs through the replica (§4.1). They are durable but still unreachable.
4. **Publish**: one ordinary serializable catalog transaction binds the name to the reserved id (creates the descriptor and its index descriptors `Public`, or replaces an existing empty collection, §3) and deletes the job record. The import becomes visible **atomically at the publish commit timestamp `T_pub`**.

Consequences:
- Atomic visibility does not depend on a single `ingest` call: the import may be ingested in several commands (bounded size, §4), visibility is gated by the catalog commit.
- MVCC: every staged version is a committed version at one **ingest timestamp `T_ing`**, taken from the HLC when the import starts (before the SSTs are written, since the version keys carry it). `T_ing < T_pub` follows from HLC monotonicity. No reader can have read the span, so the timestamp cache, closed timestamps and read refreshes need nothing special. `T_ing` is above the GC threshold by construction (taken from the HLC now).
- Readers at any `T < T_pub` do not resolve the name → absent collection; readers at `T ≥ T_pub` see all documents (`T_ing ≤ T`). This is the "single ingest timestamp, visible only at the end" of transactions.md §6.

## 3. Target modes
- `CREATE` (default): the collection must not exist (`RGN-1031` otherwise); the request carries the collection spec (options, TTL, revisions, indexes; validator — §6).
- `REPLACE_EMPTY`: the collection exists and is empty; the import builds a new id with the **same spec** (indexes, options, validator) and the publish transaction drops the old descriptor and binds the name to the new id. The publish transaction scans the old span for one key: serializable, so a write that landed meanwhile makes the publish fail with `RGN-1031` (`reason: "not_empty"`) and the import is undone (§5). Recommended because "import into an empty collection created beforehand" is the usual CLI flow.
- A non-empty target is refused at start with `RGN-1031` and `hint: "use NON_ATOMIC bulk writes"`; `rustegon import` does that fallback itself (it already has the bulk path). The server never silently changes mode (same principle as `AUTO` → `RGN-2004`).

## 4. Staging, sorting and ingest
- **Encode** each document as the write path stores it: `_id` required or generated (option, as `insert`), `_rev` from `T_ing`, `_createdAt`/`_updatedAt` = `T_ing` (kept from the input only for the logical-restore use, §8), version key `K ‖ 0x00 ‖ inverted(T_ing) ‖ 0x0D` (key layout v1, no intent/meta key).
- **Index entries** for every index of the spec (secondary, unique, multikey, TTL expiry index id 0) produced from the same encoded document by the existing index-key code (`write_indexes` logic, factored to emit `(key, value)` pairs instead of `txn.put`).
- **External sort**: entries are buffered up to `import.sort_buffer` (⚙ default 256 MiB), sorted, written as a run SST into `<data_dir>/import/<job>/`; at the end runs are k-way merged into the final, non-overlapping SSTs of ≤ 64 MiB each (⚙), in global key order (documents family before index families, by the §3.2 byte order). Staging files use `SstWriter` with the store's encryption options (EAR applies: no plaintext user data on disk; the TC-EAR-001 canary covers the staging directory). Disk quota: `import.max_staging_bytes` (⚙) → `RGN-5004`.
- **Duplicates** are found in the merge (adjacent equal keys): duplicate `_id` or unique-index key → `RGN-1005` with the `_id`s, whole import undone. Nothing partial is ever visible.
- **Ingest** through the replica as a new replicated op (§4.1) in groups of files ≤ 256 MiB per command; the files cover a fresh span, so `pick_level` puts them on the bottom level (no L0 debt, no compaction rewrite).

### 4.1 Replicated ingest (persisted format change)
The engine has no WAL: durability and replay come from the replica log (replication.md "Command format v1"). An ingest that bypassed the log would be lost by PITR replay (the publish would replay, the data would not) and never reach followers in M5. So:
- **Command format v2** = v1 plus op `6 IngestSst { file_id: 16 bytes, len u64, blake3: 32 bytes, span_start, span_end }` (implementation-rules.md §6: new version byte, v1 still read, fixtures `formats/command/2/`). Applying it ingests the *sideloaded* file `<data_dir>/sideload/<file_id>.sst` (checked against `len`/`blake3`; a mismatch poisons the replica as any apply failure).
- **Sideloaded files** are kept until the log is truncated past the command's index (log purge rule of replication.md §1 extended), so replay after a crash re-applies the ingest (idempotent at the MVCC level: same keys, same `T_ing`, same values).
- **Cluster (M5)**: the leader ships the file bytes with the entry (inlined in the peer message for that entry, chunked); followers write them to their own sideload directory before appending. Out of scope for M7a; the format is ready for it.
- **PITR (archiving on)**: archived segments would reference sideloaded files. Options in §10.

## 5. Failure, cancel, crash
- **Import job record** (system keyspace, new key family, format v1 + fixture): `{job_id, reserved coll_id, database, name, mode, started_at, node}`. Written with the id reservation; deleted by the publish transaction (success) or by the undo.
- **Undo** (any error, client cancel, deadline, stream broken): delete staging files; if anything was ingested, propose one `DeleteRange` over the reserved span; delete the job record. The reserved id is never reused (like a dropped collection).
- **Crash**: at open, every job record left is an import that died with its stream (single node: the importing node restarted) → undo as above before serving. Cluster (M5): the record carries a heartbeat like a transaction record and any node may undo an expired one.
- Expected outcome at every crash point: before the publish commit → after reopen the collection is absent (or still empty for `REPLACE_EMPTY`), span emptied, no staging/sideload files left; after the publish commit → every document present. Never a subset.

## 6. Validators, privileges, limits
- Validators run on every document as it streams (strict/moderate as on insert); `skip_validation: true` needs the privilege the logical restore already requires. A failure undoes the import (`RGN-1006` with the document index).
- Privileges: `insert` on the target (+ `create_collection` for `CREATE`, + `drop_collection` for `REPLACE_EMPTY`).
- Document limits (`validate_user_document`) as on insert. No `txn.max_write_*` limit applies (not a transaction); the bounds are the staging quota and `import.max_duration_secs` (⚙, default 6 h).
- One running import per target name; a second gets `RGN-2002` `reason: "import_running"`.

## 7. API (additive)
```proto
service ImportService {
  rpc Import(stream ImportRequest) returns (ImportResponse);   // client streaming
}
message ImportRequest {
  oneof msg {
    ImportHeader header = 1;      // first message, exactly once
    ImportBatch batch = 2;        // then any number (≤ 4 MiB each)
  }
}
message ImportHeader {
  string database = 1; string collection = 2;
  ImportTarget target = 3;            // CREATE (default) | REPLACE_EMPTY
  CollectionSpec spec = 4;            // CREATE only
  bool generate_ids = 5;              // documents without _id get one
  bool skip_validation = 6;
}
message ImportBatch { repeated bytes documents = 1; }   // RDoc v1 each
message ImportResponse { uint64 documents = 1; uint64 bytes = 2; Hlc visible_at = 3; }
```
REST: `POST /api/v1/databases/{db}/collections/{coll}/import?target=…` with an `application/x-ndjson` body (spec as the first line for `CREATE`). CLI: `rustegon import --db d --collection c file.ndjson|.json|.csv [--replace-empty] [--fallback-bulk] [--presplit N]`. Drivers (lane IF, PD-328): `importDocuments` on a collection in the six drivers (see each `*-driver.md`), options `target`, `generateIds` (default true), `skipValidation`, `batchBytes`; `CREATE` without spec, indexes and validator through `REPLACE_EMPTY`.

## 8. Relation to logical restore (PD-067/PD-084)
`LogicalRestore` loads each collection through the fast path (lane IF): `CREATE` from the dumped options, validator and indexes (built in the same pass), `keep_timestamps`, `skip_validation`, `generate_ids` off; its counters and revisions (dump format v2, PD-340) are staged into the same ingest (`FastImport::add_counter` / `add_revision`: a counter as the base value of its key, a revision under the timestamp of its `_rev`, both committed versions at `T_ing` like every staged entry), and the collection is published once its last file has arrived (backup-restore.md "Logical dump format v2"), so a crash leaves it absent or complete (`backup_logical_crash`). Neither call is offered on `ImportService`. Where the fast path is refused (`cluster_mode`, `pitr_archiving`) it falls back to `import_documents` (transactions of bounded size) as before. The dump checksum (which ignores `_rev`) lets TC-BLK-006 compare both paths on content.

## 9. Tests
- TC-BLK-006: the same input through the fast path and through `import_documents` gives equal collections (dump checksum and per-index entry sets equal), with TTL, unique and multikey indexes.
- Crash injection on `SimFileSystem` at every mutating operation of a small import × every `CrashMode`: all or nothing after reopen, no orphan span, staging or sideload files.
- Concurrent readers during an import never see a document before `T_pub`; a snapshot read at `T_pub` sees all.
- Duplicate `_id`, unique violation, validator failure, cancel, deadline, quota → nothing visible, no leftovers.
- `REPLACE_EMPTY` with a concurrent insert into the old collection → `RGN-1031 not_empty`, undone.
- Command format v2 fixture; v1 logs still replay. Job record format fixture. EAR canary over `import/` and `sideload/`.
- BM-BLK-02 only when the owner schedules it (result in `bench/results/`).

## 9a. Implementation notes (M7a lane IM; PD-306…PD-309)
- Engine: `EmbeddedDb::start_fast_import` → `FastImport::{add, add_all, finish, abort}` (`rustegon-engine::embedded::import`); dropping the handle undoes the import. Settings: `FastImportOptions` (`sort_buffer` 256 MiB, `max_staging_bytes` 256 GiB, `max_duration` 6 h, `target_file_size` 64 MiB, `ingest_group_bytes` 256 MiB), carried by the server's `DataPlaneConfig::import` (PD-308) and set by the `[import]` section of `rustegond` (`sort_buffer`, `max_staging_bytes`, `max_duration_secs`, `target_file_size`, `ingest_group_bytes`; system-overview.md §8, PD-326), which also bounds the logical restore.
- Files (PD-308): staging runs are `import/<job:016x><dek:016x>.run`, sideloaded SSTs `sideload/<hex(file_id)>.sst` with `file_id = job_id (8 B) ‖ dek number (8 B)` (a flat layout: the sim-api file system has no portable directory removal). Every file is an SST written by `SstWriter` under its own DEK of a third registry `keys/import/` when the store is encrypted; the DEKs are forgotten with the files. A sideloaded file is deleted after an engine flush persisted an applied state past its ingest command (replication.md "Command format v2"), which is the "log truncated past the command" condition of §4.1 for a store whose replay starts at its persisted applied state.
- Ingest concurrency (PD-327): the local replica checks the sideloaded files (length, BLAKE3) and copies them into the store at a reserved seqno (`LsmEngine::prepare_ingest`) **before** its proposal lock, so other writes on the node are applied and acknowledged during the copy (`tc_blk_002_a_write_proceeds_while_an_ingest_copies`); under the lock it only installs the copied files (one MANIFEST edit) and writes the applied state, in index order, where the whole ingest ran before; replay after a crash still applies the command through the one-phase path.
- Throughput (lane FP, BM-BLK-02 / NFR-PERF-009; PD-331…PD-334). Every pass of an import (run, merge, copy into the store) encodes, compresses and checksums each block, so the import is CPU bound on compressible data; the passes are spread over threads without changing what is written, when it is durable or when it is visible:
  - **Spill thread** (PD-331): a full sort buffer is sorted, checked for duplicates and written as a run by one thread while `add` fills the next buffer; one spill at a time, the previous one awaited first. An import therefore holds up to **2 × `sort_buffer`** of entries, and an error of a spill (duplicate in a run `RGN-1005`, I/O, staging quota) is reported by a later `add` (the next spill) or by `finish`. Nothing else of an import touches the file system while documents are added, so its file-system operations keep one order (the crash sweep enumerates them); cancel, drop and every error wait for the thread before the files are removed.
  - **Parallel merge** (PD-332): the merge of the runs is cut into at most `FastImportOptions::merge_threads` consecutive key ranges (default `max(2, cpus / 4)`, the rule of `storage.max_compactions`; not a `rustegond` key) at even quantiles of 64 keys sampled from every run when it is written, each range merged by its own scoped thread into its own sideloaded files. Equal keys fall in one range, so duplicates are found as before; files of different ranges do not overlap; each range ends with a file smaller than `target_file_size`, so `files` grows by at most `merge_threads − 1`. `merge_threads = 1` merges on the calling thread (reproducible operation order; `tc_blk_002_crash_at_every_operation_is_all_or_nothing`), 3 threads are swept by `tc_blk_002_crash_at_every_operation_of_a_parallel_merge_is_all_or_nothing`.
  - **Parallel ingest copy** (PD-333): the files of one ingest command are copied into the store by up to `storage.max_compactions` threads (`CompactionOptions::max_subcompactions`), still before the proposal lock and installed by one MANIFEST edit (storage-engine.md §12); so at most `ingest_group_bytes / target_file_size` files are copied side by side.
  - **Staging files carry no filter** (PD-333): runs and sideloaded SSTs are only scanned end to end; the copy into the store builds the store's filter.
  - `target_file_size` and `ingest_group_bytes` bound **file bytes on disk**, after compression (staging files are LZ4): `FastImportOutcome::files` counts the sideloaded SSTs ingested, so highly compressible documents give few of them (BM-BLK-02's repeated-character payload compresses about 30:1: 64 GiB of documents were 30 files).
  - `FastImportOutcome::timings` (`FastImportTimings`: spill, sideload, ingest, publish, cleanup) is reported by `rustegon-bench import` as `*_seconds`; workload keys `random_payload` (incompressible text), `sort_buffer` and `ingest_group_bytes` (PD-333, PD-334).
  - Not done: the copy into the store is still a rewrite (third write of every byte; PD-327 (b), a MANIFEST global seqno, would remove it at the price of a persisted format change and a DEK handover); `add` itself (validation, encoding) runs on the caller's thread.
- Crash order: the single-node replica applies before it logs (ADR-038/040), so an ingest whose log entry a crash loses leaves data in the reserved span; the job record is still there (it is committed before any ingest and deleted only by the publish or the undo), so the open-time undo removes it. At open the job records are first looked up without a transaction (so an open with nothing to recover draws no timestamp), then each one left is undone (`DeleteRange` over the span, record deleted), then every file left in `import/` and `sideload/` is removed after a flush.
- Refusals: cluster mode `RGN-2009 reason=cluster_mode` (PD-307); PITR archiving `RGN-1031 reason=pitr_archiving`; non-empty target `RGN-1031 reason=not_empty` + `hint`; `REPLACE_EMPTY` with an index being built `RGN-1033`; another import into the name `RGN-2002 reason=import_running`; staging quota `RGN-5004 reason=import_staging_quota`; `max_duration` `RGN-5006`; a duplicate `_id` or unique key `RGN-1005` with detail `ids`; validator `RGN-1006` with detail `document` (index in the stream).
- API (PD-309): `proto/rustegon/v1/import.proto` — `CollectionSpec { map<string, Value> options; optional Validator validator; repeated AstCreateIndex indexes }` (the `WITH` options of `CREATE COLLECTION` and structured `CREATE INDEX`, which must name the target), `visible_at` is an `HlcTimestamp`, `ImportResponse.bytes` = stored `RDoc` bytes. Access rule: `insert` + `create_collection` on the collection (the default `CREATE`; the handler requires `drop_collection` instead for `REPLACE_EMPTY` and `restore` on `cluster` with `skip_validation`). REST `POST /api/v1/databases/{db}/collections/{coll}/import?target=create|replace_empty&generateIds=&skipValidation=`, body `application/x-ndjson`, streamed (not bound by the JSON body limit; one line ≤ 64 MiB), the spec as the first line for `create` (`{"options":{…},"validator":{…},"indexes":[…]}`), privileges checked before the body is read; response `{documents, bytes, visibleAt}`. CLI `rustegon import --db d --collection c FILE [--replace-empty] [--fallback-bulk]`: `.ndjson`/`.jsonl`, `.json` (array), `.csv` (header row; JSON numbers, booleans and null typed, empty cells left out); ids generated for documents without `_id`; `--fallback-bulk` reloads the file with `NON_ATOMIC` bulk inserts after a `not_empty`, `pitr_archiving` or `cluster_mode` refusal. A `BulkWrite` call of the fallback answered with a retryable error (a range electing its leader, a lease moving: nothing of the failed chunk was written) is resent from its first uncommitted document, with pauses from 100 ms doubling up to 2 s, for at most 30 s per call; any other error (including `RGN-2006`) ends the import with the count of documents inserted. `--presplit N` (M6 wave 3 lane PS; PD-575 (a), PD-602; distributed-architecture.md §4 "Manual"; N 1…65536): before loading, the CLI creates the collection (`CREATE COLLECTION`, unless `--replace-empty`; an existing one is `RGN-1031` before any split) and runs `ALTER COLLECTION … SPLIT AT` the N−1 even `hash_bucket` starts (`i · 65536 / N`); when the server answers `not_hashed` (a range-sharded collection) it splits at the N-quantiles of the file's `_id` values in key order instead (documents without `_id` left out); then it loads into the existing empty collection (`REPLACE_EMPTY`; in cluster mode the fast path is refused, so `--fallback-bulk` is needed there). Output `presplit d.c<TAB>ranges=k<TAB>at=hash buckets|_id quantiles`. On a single node (`RGN-2009 single_node`) it prints `presplit skipped: a single node holds one range …` and loads without splitting. A non-empty target (with `--replace-empty`) is split anyway and the load then behaves as without `--presplit`. A failure after the creation leaves the empty, split collection behind (rerun with `--replace-empty`); the `_id` quantiles hold every `_id` of the file in memory.
- Input times (PD-325): `FastImportOptions::keep_timestamps` keeps `_createdAt`/`_updatedAt` from the input (`datetime`, set from `T_ing` when absent) and drops an input `_rev`, as `import_documents` loads a dump; only the logical restore (§8) sets it, `ImportService` never does.
- Not yet: the job record heartbeat (cluster), shipping sideloaded files to followers (M5), the `CollectionSpec` of `CREATE` in the drivers (PD-328).

## 10. Choices (decided by the owner, DEC-030: every recommendation below)
| Choice | Options | Recommendation |
|---|---|---|
| Visibility/emptiness | (a) reserved invisible id + catalog publish (this note); (b) new descriptor state `Importing` that refuses writes (catalog format change, every read path must hide it); (c) range latch held for the whole import (blocks the node's writers for minutes) | (a) |
| Existing empty target | (a) `REPLACE_EMPTY` checked at publish; (b) `CREATE` only | (a) |
| PITR with archiving on | (a) the archiver copies sideloaded files next to the segment; (b) refuse the fast path while archiving is on (`RGN-1031 reason: "pitr_archiving"`, client falls back to bulks) | (b) in M7a (small, reversible), (a) in M13b |
| Logical restore on the fast path | (a) follow-up after this item; (b) now | (a) |
| M7a scope | engine + gRPC + REST + CLI; drivers later | as stated |
