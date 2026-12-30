# Functional Requirements

> Status: **Definitive** (Phase 1). Each requirement has a unique ID, its source feature (`Fnn`, see [feature-analysis.md](feature-analysis.md)) or master-prompt section (`MP§n`), a priority, the delivery milestone (`Mnn`, see [development-phases.md](../implementation/development-phases.md)) and the acceptance criterion (see [acceptance-criteria.md](../testing/acceptance-criteria.md)).
>
> Priority: **MUST** = required for 1.0 GA; **SHOULD** = required for 1.0 unless an explicit pending decision defers it; **MAY** = post-1.0.
> Requirements are normative: the words *must*, *must not*, *should* follow RFC 2119.

## 1. Data model

| ID | Requirement | Src | Prio | MS | AC |
|---|---|---|---|---|---|
| FR-DOC-001 | The system must store documents composed of ordered field/value pairs using the type system of [data-model.md §2](../specifications/data-model.md#2-type-system). | F01 | MUST | M2 | AC-DOC-001 |
| FR-DOC-002 | Every document must have an immutable `_id`; if absent on insert, an `objectId` must be generated server-side. | F01 | MUST | M2 | AC-DOC-003 |
| FR-DOC-003 | Documents must be accepted and returned as canonical/extended JSON (REST) and RDoc binary (gRPC/drivers) losslessly. | F01 | MUST | M2 | AC-DOC-001 |
| FR-DOC-004 | Encoded document size must not exceed 16 MiB; nesting depth must not exceed 100; violations return `RGN-1002`/`RGN-1003`. | F01 | MUST | M2 | AC-DOC-002 |
| FR-DOC-005 | System metadata `_rev`, `_createdAt`, `_updatedAt`, `_expiresAt` must be maintained by the server and must not be writable except `_expiresAt`. | F01 | MUST | M2 | AC-DOC-004 |
| FR-DOC-006 | Field-level update operators must be supported: `set`, `unset`, `inc`, `mul`, `min`, `max`, `rename`, `currentDate`, `push` (with `each`, `slice`, `sort`, `position`), `pull`, `pullAll`, `addToSet`, `pop`, array filters. | F01 | MUST | M3 | AC-DOC-005 |
| FR-WCL-001 | The system must support `table` collections with a declared partition key, optional clustering key (with per-column order) and dynamic columns. | F02 | MUST | M8b (1.x module) | AC-WCL-001 |
| FR-WCL-002 | Rows of a partition must be stored contiguously and returned in clustering-key order. | F02 | MUST | M8b (1.x module) | AC-WCL-001 |
| FR-WCL-003 | Each cell must carry a write timestamp; cell-level, row-level, range-of-clustering and partition-level deletes must be supported. | F02 | MUST | M8b (1.x module) | AC-WCL-003 |
| FR-WCL-004 | Queries not restricting the full partition key and not served by an index must be rejected with `RGN-1013` unless `ALLOW SCAN` is specified. | F02 | MUST | M8b (1.x module) | AC-WCL-002 |
| FR-WCL-005 | Static columns (one value per partition) must be supported. | F02 | SHOULD | M8b (1.x module) | AC-WCL-004 |
| FR-SCH-001 | No schema must be required to insert documents; collections must be created implicitly on first write unless `implicitCollectionCreation=false`. | F03 | MUST | M2 | AC-SCH-001 |
| FR-SCH-002 | Collections must support optional validators (JSON Schema 2020-12 subset), `validationLevel` and `validationAction`. | F03 | MUST | M3 | AC-SCH-002 |
| FR-SCH-003 | Validation failures must report the failing JSON pointer and keyword. | F03 | MUST | M3 | AC-SCH-002 |

## 2. Query language and processing

| ID | Requirement | Src | Prio | MS | AC |
|---|---|---|---|---|---|
| FR-QL-001 | The system must provide RGQL as defined by [query-language.md](../specifications/query-language.md), covering read, write, DDL, aggregation, join and search statements. | F04 | MUST | M3 | AC-QL-001 |
| FR-QL-002 | Every RGQL statement must have an equivalent structured AST form (protobuf/JSON) accepted by the server. | F04 | MUST | M3 | AC-QL-003 |
| FR-QL-003 | Parameters (`$name`, positional `$1`) must be supported; drivers must never interpolate values into query text. | F04 | MUST | M3 | AC-QL-004 |
| FR-QL-004 | Syntax errors must report line, column and expected tokens. | F04 | MUST | M3 | AC-QL-005 |
| FR-QL-005 | `EXPLAIN` and `EXPLAIN ANALYZE` must return the physical plan with estimated and actual rows, index usage and timings. | F04 | MUST | M3 | AC-QL-006 |
| FR-QL-006 | Results must be streamed with server-side cursors, batch size control and cursor timeout (default 10 min idle). | F04 | MUST | M3 | AC-QL-007 |
| FR-QL-007 | Pagination must support `LIMIT/OFFSET` and keyset pagination via opaque continuation tokens. | F04 | MUST | M3 | AC-QL-007 |
| FR-QL-008 | Queries must support per-query deadline (`maxTimeMs`) and cancellation. | F04 | MUST | M3 | AC-QL-008 |
| FR-IDX-001 | Single-field, compound (≤32 fields), multikey, unique, sparse, partial and wildcard secondary indexes must be supported. | F05 | MUST | M3 | AC-IDX-001 |
| FR-IDX-002 | Secondary indexes must be maintained in the same transaction as the data change. | F05 | MUST | M3 | AC-IDX-003 |
| FR-IDX-003 | Index builds on existing data must be online (no blocking of reads/writes) and resumable after restart. | F05 | MUST | M3 | AC-IDX-002 |
| FR-IDX-004 | Index usage statistics (ops, last used, size) must be exposed. | F05 | MUST | M3 | AC-IDX-004 |
| FR-IDX-005 | Collections must support at most 64 indexes; exceeding returns `RGN-1023`. | F05 | MUST | M3 | AC-IDX-005 |
| FR-IDX-006 | Hidden indexes (maintained but ignored by the planner) must be supported to test drops safely. | F05 | SHOULD | M7b (1.x module) | AC-IDX-006 |
| FR-AIX-001 | The Index Advisor must record normalized query shapes with execution statistics. | F06 | MUST | M7b (1.x module) | AC-AIX-002 |
| FR-AIX-002 | In mode `auto` the system must create indexes for qualifying shapes per the rules in [indexing.md §6](../specifications/indexing.md#6-automatic-indexing). | F06 | MUST | M7b (1.x module) | AC-AIX-001 |
| FR-AIX-003 | Auto-indexes must respect guardrails: ≤10 per collection, I/O throttling, idle drop, cooldown, no unique auto-indexes. | F06 | MUST | M7b (1.x module) | AC-AIX-003 |
| FR-AIX-004 | Modes `off`, `recommend`, `auto` must be configurable per cluster, database and collection. | F06 | MUST | M7b (1.x module) | AC-AIX-004 |
| FR-MRI-001 | Map-reduce indexes with decomposable aggregates (`count`, `sum`, `avg`, `min`, `max`, `count_distinct_approx`) must be supported. | F07 | MUST | M9 (1.x module) | AC-MRI-001 |
| FR-MRI-002 | Map-reduce indexes must be maintained incrementally and asynchronously from the change feed. | F07 | MUST | M9 (1.x module) | AC-MRI-001 |
| FR-MRI-003 | Query results on map-reduce indexes must include staleness metadata and support `WAIT NON STALE`. | F07 | MUST | M9 (1.x module) | AC-MRI-002 |
| FR-AGG-001 | The aggregation pipeline stages listed in [query-language.md §7](../specifications/query-language.md#7-aggregation-pipeline) must be supported. | F08 | MUST | M7 | AC-AGG-001 |
| FR-AGG-002 | Pipeline stages must enforce a 100 MiB memory limit per stage and spill to disk only with `allowDiskUse`. | F08 | MUST | M7 | AC-AGG-002 |
| FR-AGG-003 | In a sharded cluster, filtering, projection, partial grouping and top-K must be pushed down to ranges. | F08 | MUST | M7 | AC-AGG-003 |
| FR-JOIN-001 | `LOOKUP` (left outer join), `INCLUDE` and `load()` must be supported and read at the query snapshot. | F09 | MUST | M7b (1.x module) | AC-JOIN-001 |
| FR-JOIN-002 | The planner must choose between index nested-loop join and hash join based on cost. | F09 | MUST | M7b (1.x module) | AC-JOIN-002 |
| FR-FTS-001 | Full-text indexes with configurable analyzers (standard, simple, whitespace, keyword, 7 language analyzers, ngram, edge_ngram, CJK bigram) must be supported. | F10 | MUST | M7b (1.x module) | AC-FTS-002 |
| FR-FTS-002 | `search()` must support boolean operators, phrases, prefix, fuzzy (edit distance ≤2), boosts; BM25 scoring; `score()` and `highlight()`. | F10 | MUST | M7b (1.x module) | AC-FTS-001 |
| FR-FTS-003 | Full-text indexes must be transactionally consistent with data. | F10 | MUST | M7b (1.x module) | AC-FTS-003 |
| FR-VEC-001 | Vector indexes (HNSW; cosine, dot, euclidean; 1–4096 dimensions; optional int8 quantization) must be supported. | F11 | MUST | M9 (1.x module) | AC-VEC-001 |
| FR-VEC-002 | `vector_near()` must support k, ef, pre-filtering and `exact` mode. | F11 | MUST | M9 (1.x module) | AC-VEC-002 |
| FR-VEC-003 | ANN index lag must be exposed; exact mode must be transactionally consistent. | F11 | MUST | M9 (1.x module) | AC-VEC-003 |
| FR-VEC-004 | Hybrid search with reciprocal rank fusion of FTS and vector results must be supported. | F11 | SHOULD | M9 (1.x module) | AC-VEC-004 |
| FR-GEO-001 | GeoJSON geometries and S2-based geo indexes must be supported. | F12 | MUST | M7b (1.x module) | AC-GEO-001 |
| FR-GEO-002 | `geo_within`, `geo_intersects`, `geo_near` (sorted by distance), `geo_distance`, `geo_circle` must be supported on the WGS84 sphere. | F12 | MUST | M7b (1.x module) | AC-GEO-001 |
| FR-GEO-003 | Invalid geometries must be rejected with `RGN-1041` at write time when a geo index exists. | F12 | MUST | M7b (1.x module) | AC-GEO-002 |

## 3. Transactions and consistency

| ID | Requirement | Src | Prio | MS | AC |
|---|---|---|---|---|---|
| FR-TXN-001 | Multi-document, multi-collection, multi-database transactions must be supported in single-node and cluster mode. | F13 | MUST | M2 (single range), M6 (distributed) | AC-TXN-001 |
| FR-TXN-002 | Default isolation must be `SERIALIZABLE`; `SNAPSHOT` and `READ COMMITTED` must be selectable per transaction. | F13 | MUST | M2/M6 | AC-TXN-001 |
| FR-TXN-003 | Every operation outside an explicit transaction must execute as an implicit transaction with the same guarantees. | F13 | MUST | M2 | AC-TXN-003 |
| FR-TXN-004 | Transactions must be atomic under any crash of client, gateway, coordinator or participant nodes. | F13 | MUST | M6 | AC-TXN-002 |
| FR-TXN-005 | Retryable errors (`RGN-2001`, `2005`, `2007`, `3002`) must be flagged `retryable=true`; drivers must provide a `withTransaction` helper with automatic retry and backoff. | F13 | MUST | M6/M11 | AC-TXN-004 |
| FR-TXN-006 | Ambiguous commit outcomes must return `RGN-2006`; commit must be idempotent by transaction id so clients can resolve it. | F13 | MUST | M6 | AC-TXN-005 |
| FR-TXN-007 | Limits (configurable): idle timeout 5 s without heartbeat, max duration 60 s, write set ≤ 64 MiB and ≤ 100 000 keys. | F13 | MUST | M2 | AC-TXN-006 |
| FR-TXN-008 | Deadlocks between waiting transactions must be detected (distributed wait-for graph) and resolved within 1 s by aborting one participant per priority rules. | F13 | MUST | M6 | AC-TXN-007 |
| FR-TXN-009 | Savepoints (`SAVEPOINT`, `ROLLBACK TO`) must be supported. | F13 | SHOULD | M6 | AC-TXN-008 |
| FR-TXN-010 | Active transactions must be listable and killable by administrators. | F13 | MUST | M6 | AC-TXN-009 |
| FR-CON-001 | Read consistency levels `linearizable` (default), `snapshot`, `bounded_staleness`, `follower`, `session` must be selectable per operation. | F14 | MUST | M10a | AC-CON-001 |
| FR-CON-002 | Write concerns `majority` (default), `all`, and (for cross-site collections) `local_dc_majority`, `async_cross_dc`, `sync_cross_dc` must be selectable per operation. | F14 | MUST | M10a (cross-site concerns: M10b) | AC-CON-002 |
| FR-CON-003 | Cassandra-style aliases `ONE`, `QUORUM`, `LOCAL_QUORUM`, `ALL` must be accepted and mapped as in [consistency.md §4](../architecture/consistency.md#4-cassandra-style-aliases). | F14 | SHOULD | M10a | AC-CON-003 |
| FR-CON-004 | No consistency option may acknowledge a write before it is durable on a Raft majority of its range in cluster mode. | F14 | MUST | M5 | AC-CON-004 |
| FR-CON-005 | Session consistency must be provided through causality tokens returned by every response and accepted by every request. | F14 | MUST | M10a | AC-CON-005 |

## 4. Distribution

| ID | Requirement | Src | Prio | MS | AC |
|---|---|---|---|---|---|
| FR-REP-001 | Each range must be replicated with Raft; replication factor configurable 1, 3, 5, 7 (default 3 in cluster mode, 1 in single-node). | F15 | MUST | M5 | AC-REP-001 |
| FR-REP-002 | Failed replicas must be automatically replaced after `server.time_until_store_dead` (default 5 min). | F15 | MUST | M6 | AC-REP-002 |
| FR-REP-003 | Replication lag (log index and time) per range and per node must be exposed. | F15 | MUST | M5 | AC-REP-003 |
| FR-REP-004 | Leader failure must result in a new leaseholder within 10 s (Target ≤ 4.5 s with default timings). | F15 | MUST | M5 | AC-REP-004 |
| FR-MM-001 | Every node must accept reads and writes for any key and transparently route to leaseholders. | F16 | MUST | M6 | AC-MM-002 |
| FR-MM-002 | Leaseholders must be balanced across nodes (no node holds > mean + 20 % leases at steady state). | F16 | MUST | M6 | AC-MM-003 |
| FR-MM-003 | Active-active collections across clusters with conflict policies `lww`, `crdt`, `revision_conflict` must be supported. | F16 | MUST | M10b (1.x) | AC-MM-001 |
| FR-SHD-001 | The keyspace must be partitioned automatically into ranges with size-based and load-based splits and merges. | F17 | MUST | M6 | AC-SHD-002 |
| FR-SHD-002 | Collections must support `hashed` (default on `_id`) or `range` shard keys, declared at creation and immutable. | F17 | MUST | M6 | AC-SHD-003 |
| FR-SHD-003 | Adding/removing nodes must trigger rebalancing without unavailability > 5 s per range. | F17 | MUST | M6 | AC-SHD-001 |
| FR-MDC-001 | Nodes must declare locality tags (`region`, `zone`, `rack`) used for replica placement diversity. | F18 | MUST | M10a | AC-MDC-001 |
| FR-MDC-002 | Survival goals `zone` (default) and `region` must be configurable per database. | F18 | MUST | M10a (`zone`) / M10b (`region`) | AC-MDC-002 |
| FR-MDC-003 | Home-region (pinned leaseholder) placement must be configurable per database/collection. | F18 | MUST | M10b (1.x) | AC-MDC-003 |
| FR-MDC-004 | Asynchronous cross-cluster replication (active-passive and active-active) with measured RPO must be supported. | F18 | MUST | M10a (active-passive) / M10b (active-active) | AC-MDC-004 |

## 5. Data lifecycle and special types

| ID | Requirement | Src | Prio | MS | AC |
|---|---|---|---|---|---|
| FR-CDC-001 | Change streams on collection, database and cluster scope with filters must be supported. | F19 | MUST | M8 | AC-CDC-001 |
| FR-CDC-002 | Change events must carry operation type, key, commit timestamp, resume token, and optionally full document and pre-image. | F19 | MUST | M8 | AC-CDC-002 |
| FR-CDC-003 | Streams must be resumable via resume token within retention; expired tokens return `RGN-1032`. | F19 | MUST | M8 | AC-CDC-003 |
| FR-CDC-004 | Resolved-timestamp checkpoints must be emitted at least every 1 s (configurable). | F19 | MUST | M8 | AC-CDC-004 |
| FR-CDC-005 | Durable server-side data subscriptions with acknowledgement and multiple concurrent workers must be supported. | F19 | MUST | M8 | AC-CDC-005 |
| FR-CDC-006 | Kafka and webhook sinks. | F19 | SHOULD | 1.x (DEC-058) | AC-CDC-006 |
| FR-TTL-001 | TTL indexes, per-document `_expiresAt`, per-row/cell TTL in tables and collection default TTL must be supported. | F20 | MUST | M8 | AC-TTL-001 |
| FR-TTL-002 | Expired data must be invisible to reads at timestamps ≥ expiry and physically deleted within `ttl.max_lag_secs` (default 600 s = 10 min, PD-390). | F20 | MUST | M8 | AC-TTL-001 |
| FR-TS-001 | `timeseries` collections with `timeField`, `metaField`, granularity and columnar bucket encoding must be supported. | F21 | MUST | M8b (1.x module) | AC-TS-002 |
| FR-TS-002 | Time functions `time_bucket`, `gap_fill`, `interpolate`, `rate`, `moving_avg` must be supported. | F21 | MUST | M8b (1.x module) | AC-TS-003 |
| FR-TS-003 | Downsampling rules (continuous aggregates) and retention must be supported. | F21 | MUST | M9 (1.x module) | AC-TS-004 |
| FR-CNT-001 | Document counters and table counter columns with commutative increments must be supported without transaction conflicts between increments. | F22 | MUST | M8 | AC-CNT-001 |
| FR-CNT-002 | Counters in active-active collections must converge (PN-counter CRDT). | F22 | MUST | M10b (1.x) | AC-CNT-002 |
| FR-REV-001 | Per-collection revision configuration (`enabled`, `maxRevisions`, `maxAge`, `purgeOnDelete`) must be supported. | F23 | MUST | M8 | AC-REV-001 |
| FR-REV-002 | Revision listing, retrieval, revert and revision bin for deleted documents must be supported. | F23 | MUST | M8 | AC-REV-002 |
| FR-BLK-001 | `bulkWrite` with mixed operations, ordered/unordered and `atomic` modes must be supported. | F24 | MUST | M7 | AC-BLK-001 |
| FR-BLK-002 | Bulk import fast path via SST ingestion into empty collections must be supported. | F24 | SHOULD | M7 | AC-BLK-002 |
| FR-CMP-001 | Block compression (`none`, `lz4`, `zstd(level)`) configurable per collection and per LSM level must be supported. | F25 | MUST | M1 | AC-CMP-001 |
| FR-CMP-002 | Raft log entry compression and negotiated network compression must be supported. | F25 | SHOULD | 1.x (DEC-059) | AC-CMP-002 |

## 6. Security

| ID | Requirement | Src | Prio | MS | AC |
|---|---|---|---|---|---|
| FR-EAR-001 | AES-256-GCM encryption of all persisted data files (SST, logs, spill, snapshots, backups) must be supported. | F26 | MUST | M1 (format), M4 (file KEK) | AC-EAR-001 |
| FR-EAR-002 | Envelope encryption with KEK providers `file`, `env` (M4) and Vault, AWS KMS, Azure Key Vault, GCP KMS (M13) must be supported. | F26 | MUST | M4/M13 | AC-EAR-002 |
| FR-EAR-003 | KEK rotation without data rewrite must be supported. | F26 | MUST | M13 | AC-EAR-003 |
| FR-TLS-001 | Listeners must use TLS 1.3 (1.2 by configuration) whenever TLS is on: always in cluster mode, where mTLS is mandatory between nodes and plain text is refused; on a single node TLS is opt-in (`security.tls = true`) and the default is plain text (ADR-034). | F27 | MUST | M4 | AC-TLS-001 |
| FR-TLS-002 | `rustegon init` must generate a cluster CA and node certificates when none are provided. | F27 | MUST | M4 | AC-TLS-002 |
| FR-TLS-003 | Certificates must be hot-reloadable without restart. | F27 | MUST | M4 | AC-TLS-003 |
| FR-SEC-001 | Authentication mechanisms SCRAM-SHA-256, X.509, API keys must be supported; OIDC for the GUI should be supported. | F28 | MUST/SHOULD | M4/M13 | AC-SEC-002 |
| FR-SEC-002 | RBAC with built-in and custom roles, role inheritance, and privileges scoped to cluster/database/collection must be supported. | F28 | MUST | M4 | AC-SEC-001 |
| FR-SEC-003 | No default credentials must exist; first admin is created by the init procedure. | F28, MP§11 | MUST | M4 | AC-SEC-003 |
| FR-SEC-004 | Audit logging of authentication, authorization failures, DDL, user/role changes and configuration changes must be supported. | F28, MP§11 | MUST | M4 | AC-SEC-004 |
| FR-SEC-005 | Rate limiting per user and per source IP for authentication and for API requests must be supported. | MP§11 | MUST | M4 | AC-SEC-005 |
| FR-SEC-006 | Account lockout after 10 failed logins in 5 min (configurable, temporary 15 min). | MP§11 | MUST | M4 | AC-SEC-006 |

## 7. Backup

| ID | Requirement | Src | Prio | MS | AC |
|---|---|---|---|---|---|
| FR-BKP-001 | Online full and incremental cluster-consistent backups must be supported. | F29 | MUST | M13 | AC-BKP-001 |
| FR-BKP-002 | Point-in-time recovery within the archived log window must be supported. | F29 | MUST | M13 | AC-BKP-002 |
| FR-BKP-003 | Local snapshots (hard-link checkpoints) must be supported. | F29 | MUST | M13 | AC-BKP-003 |
| FR-BKP-004 | Destinations local/NFS, S3-compatible, Azure Blob, GCS must be supported. | F29 | MUST | M13 | AC-BKP-004 |
| FR-BKP-005 | Restore at cluster, database and collection granularity, into same or different cluster, must be supported. | F29 | MUST | M13 | AC-BKP-001 |
| FR-BKP-006 | Backup verification and scheduled backups must be supported. | F29 | MUST | M13 | AC-BKP-005 |
| FR-BKP-007 | A logical dump/restore (`rustegon dump` / `rustegon restore`) of a database or collection in canonical extended JSON, including collection options, validators and index definitions, should be supported for portability across versions and machines (DEC-019). | F29 | SHOULD | M13a | AC-BKP-006 |

## 8. Interfaces, drivers, GUI, operations

| ID | Requirement | Src | Prio | MS | AC |
|---|---|---|---|---|---|
| FR-API-001 | A gRPC API (protobuf contracts in `proto/`) must expose all data and admin operations. | MP§9 | MUST | M4 | AC-API-001 |
| FR-API-002 | A REST/JSON API described by OpenAPI 3.1 must expose all operations needed by the GUI and tooling. | MP§9 | MUST | M4 | AC-API-002 |
| FR-API-003 | The API must be versioned (`rustegon.v1` packages, `/api/v1`), with compatibility rules of [protocol.md §9](../specifications/protocol.md#9-versioning-and-compatibility). | MP§9 | MUST | M4 | AC-API-003 |
| FR-DRV-001 | An official .NET driver (NuGet `Rustegon.Driver`) must implement [dotnet-driver.md](../specifications/dotnet-driver.md). | MP§7 | MUST | M11 | AC-DRV-001 |
| FR-DRV-002 | An official Java driver (Maven `com.rustegon:rustegon-driver`) must implement [java-driver.md](../specifications/java-driver.md). | MP§7 | MUST | M11 | AC-DRV-002 |
| FR-DRV-003 | Both drivers must pass the shared cross-driver conformance suite. | MP§7 | MUST | M11 | AC-DRV-003 |
| FR-DRV-004 | An official Node.js driver (npm `@rustegon/driver`) must implement [node-driver.md](../specifications/node-driver.md), connect with host, port, user, password and database (DEC-014) and pass the shared conformance suite with results identical to the .NET and Java drivers. | DEC-014 | MUST | M11 (later release) | AC-DRV-004 |
| FR-DRV-005 | An official Rust driver (crate `rustegon-driver`, library `rustegon`, async on Tokio) must implement [rust-driver.md](../specifications/rust-driver.md), connect with host, port, user, password and database (DEC-014), depend on no server crate and pass the shared conformance suite with results identical to the .NET and Java drivers. | DEC-014 | MUST | M11 | AC-DRV-005 |
| FR-DRV-006 | An official Python driver (distribution `rustegon`, asyncio API plus a blocking facade) must implement [python-driver.md](../specifications/python-driver.md) and pass the shared conformance suite with results identical to .NET and Java (DEC-014). | DEC-014 | MUST | M11 | AC-DRV-006 |
| FR-DRV-007 | An official Go driver (module `github.com/pegostar/rustegon/drivers/go`) must implement [go-driver.md](../specifications/go-driver.md) and pass the shared conformance suite with results identical to .NET and Java (DEC-014). | DEC-014 | MUST | M11 | AC-DRV-007 |
| FR-GUI-001 | The GUI must implement every screen of [angular-gui.md](../specifications/angular-gui.md). | F30 | MUST | M12 | AC-GUI-001 |
| FR-GUI-002 | The GUI must meet WCAG 2.2 AA. | F30, MP§8 | MUST | M12 | AC-GUI-002 |
| FR-INS-001 | Windows MSI installer with service registration, upgrade and uninstall must be provided. | MP§10 | MUST | M14 | AC-INS-001 |
| FR-INS-002 | Linux DEB and RPM packages with systemd units must be provided. | MP§10 | MUST | M14 | AC-INS-002 |
| FR-INS-003 | Official Docker image, Dockerfile, Compose examples (single node, 3-node cluster) must be provided. | MP§10 | MUST | M14 | AC-INS-003 |
| FR-INS-004 | A guided initial configuration (`rustegon init` CLI wizard and GUI first-run wizard) must be provided. | MP§10 | MUST | M14 | AC-INS-004 |
| FR-OPS-001 | Prometheus/OpenMetrics metrics endpoint and OpenTelemetry traces must be provided. | MP§8 | MUST | M4 | AC-OPS-001 |
| FR-OPS-002 | Structured JSON logs with rotation must be provided. | MP§13 | MUST | M0 | AC-OPS-002 |
| FR-OPS-003 | Health (`/health/live`, `/health/ready`) endpoints must be provided. | MP§10 | MUST | M4 | AC-OPS-003 |
| FR-OPS-004 | Rolling upgrades between adjacent minor versions without downtime must be supported. | MP§10 | MUST | M14 | AC-OPS-004 |
| FR-OPS-005 | Node drain/decommission must be supported. | MP§6 | MUST | M6 | AC-OPS-005 |
| FR-OPS-006 | A diagnostics bundle (`rustegon debug zip`) collecting logs, metrics, config (secrets redacted), range status must be provided. | MP§8 | MUST | M14 | AC-OPS-006 |
