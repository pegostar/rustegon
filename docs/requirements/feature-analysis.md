# Feature Analysis

> Status: **Definitive** (Phase 1 output). Source: `feature.md` (30 features).
> Every feature of `feature.md` is listed here with a stable ID `F01…F30`. No feature was removed or merged.
> Requirements derived from each feature are in [functional-requirements.md](functional-requirements.md); the full mapping is in [traceability-matrix.md](traceability-matrix.md).

## 0. Reading guide and conventions

| Prefix | Meaning | Example |
|---|---|---|
| `Fnn` | Original feature from `feature.md` | `F13` |
| `FR-<AREA>-nnn` | Functional requirement | `FR-TXN-001` |
| `NFR-<AREA>-nnn` | Non-functional requirement | `NFR-PERF-003` |
| `TC-<AREA>-nnn` | Test case / test suite | `TC-TXN-010` |
| `AC-<AREA>-nnn` | Acceptance criterion | `AC-TXN-001` |
| `ADR-nnn` | Accepted architecture decision | `ADR-007` |
| `PD-nnn` | Pending decision | `PD-003` |
| `RGN-nnnn` | Wire error code (see [protocol.md](../specifications/protocol.md#7-error-model)) | `RGN-2001` |

Status labels used across all documents: **Definitive**, **Provisional** (reversible, chosen to proceed), **Hypothesis** (needs validation), **Requirement**, **Target** (performance goal, not measured), **Measured** (only real measurements; none exist yet).

The column `DB` in `feature.md` (M = MongoDB, R = RavenDB, C = Cassandra) indicates the product that inspired the feature. It is used **only** as a hint for expected semantics; Rustegon does not promise wire or API compatibility with any of those products (see ADR-002).

## 1. Cross-cutting analysis

### 1.1 Conflicts and tensions discovered

| ID | Tension | Features | Resolution (summary) | Decision |
|---|---|---|---|---|
| X1 | **ACID by default** vs **masterless / multi-master** (every node accepts writes). True multi-master with concurrent writes on the same key cannot provide serializable ACID without coordination. | F13, F18, F16 | Two-tier design: (a) **Cluster mode (default)**: every node accepts client writes and coordinates transactions; data ranges are replicated with Raft and leadership is spread across all nodes → no single master, ACID preserved. (b) **Active-active mode (opt-in, per collection)** between independent clusters/DCs: asynchronous, conflict-resolved (HLC LWW, CRDT counters, or conflict revisions), **not ACID across sites**. | ADR-010 |
| X2 | **Tunable consistency** vs **ACID default**. Weak consistency levels would violate the default guarantees. | F16, F13 | Default is strongest (`linearizable` reads, `majority` writes, `serializable` txns). Weaker levels are explicit per-operation opt-ins; each weaker level documents exactly which guarantee is relaxed. No setting can make a *committed* write non-durable on a majority in cluster mode. | ADR-011 |
| X3 | **Automatic indexing** vs predictable performance and storage. | F06 | Guard-railed: auto-indexes are built in background, capped per collection, removed when unused, and the mode is configurable (`off`, `recommend`, `auto`; default `auto`). | ADR-016 |
| X4 | **Map-Reduce indexes** maintained synchronously would turn every write into a cross-range transaction in a sharded cluster. | F07, F19 | Map-reduce indexes are maintained **asynchronously** from the change feed; queries return staleness metadata and may wait for non-stale results. | ADR-017 |
| X5 | **Vector / full-text indexes** inside serializable transactions are expensive (HNSW graph mutation, BM25 statistics). | F10, F11, F13 | Full-text index: transactional (postings are ordinary MVCC keys). Vector ANN index: near-real-time async with bounded staleness; exact (brute-force) vector search is always transactionally consistent. | ADR-018, ADR-019 |
| X6 | **Document model** and **wide-column model** in the same product. | F01, F02 | Both are logical models over the same ordered MVCC key-value core. A database contains `document` collections, `timeseries` collections and `table` (wide-column) collections. | ADR-004 |
| X7 | **Schema-less** vs **consistency invariants** (ACID "C"). | F03, F13 | No schema required. Invariants enforced by the system: `_id` uniqueness, unique indexes, optional JSON-Schema-subset validators per collection, type rules of the data model. | ADR-005 |
| X8 | **Revisions** vs **MVCC versions** (both keep "old versions"). | F23 | MVCC versions are internal and garbage-collected (default 4 h GC window). Revisions are a user-facing, durable history with explicit retention. | ADR-021 |
| X9 | **Counters** (distributed, commutative) vs serializable reads. | F22 | Increments are blind commutative writes (no read dependency → no conflicts between increments). Reading a counter inside a serializable txn registers a read like any other key. | ADR-022 |
| X10 | Multi-DC replication latency vs ACID default. | F20, F13 | Synchronous multi-DC (Raft voters spread over ≥3 DCs) keeps ACID with WAN commit latency; asynchronous cross-cluster replication is available with documented RPO > 0. | ADR-012 |
| X11 | "GUI ufficiale" has an empty description in `feature.md`; "Linguaggio di query dedicato" also has an empty description. | F04, F30 | Interpreted using the master prompt (§8) and inspirations: F04 → RGQL text language + structured JSON filter AST; F30 → Angular 22 admin and data GUI. | ADR-013, ADR-027 |

### 1.2 Feature dependency graph

See the authoritative graph in [§2.1](#21-dependency-graph).

## 2. Authoritative feature list

| ID | Feature (`feature.md`) | Inspiration | Area code | Primary components |
|---|---|---|---|---|
| F01 | Modello a documenti | M, R | DOC | `rustegon-doc`, `rustegon-catalog` |
| F02 | Modello wide-column | C | WCL | `rustegon-doc`, `rustegon-catalog`, `rustegon-query` |
| F03 | Schema flessibile | M, R | SCH | `rustegon-doc`, `rustegon-catalog` |
| F04 | Linguaggio di query dedicato | M, R, C | QL | `rustegon-query` |
| F05 | Indici secondari | M, R, C | IDX | `rustegon-index` |
| F06 | Indicizzazione automatica | R | AIX | `rustegon-index`, `rustegon-query` |
| F07 | Indici Map-Reduce | R | MRI | `rustegon-index`, `rustegon-cdc` |
| F08 | Aggregation pipeline | M | AGG | `rustegon-query` |
| F09 | Join / relazioni | M, R | JOIN | `rustegon-query` |
| F10 | Full-text search | M, R | FTS | `rustegon-index` (fts) |
| F11 | Vector search | M, R, C | VEC | `rustegon-index` (vector) |
| F12 | Query geospaziali | M, R | GEO | `rustegon-index` (geo) |
| F13 | Transazioni ACID multi-documento | M, R | TXN | `rustegon-txn`, `rustegon-mvcc` |
| F14 | Consistenza regolabile | M, C | CON | `rustegon-txn`, `rustegon-cluster` |
| F15 | Replica | M, R, C | REP | `rustegon-raft`, `rustegon-cluster` |
| F16 | Architettura masterless / multi-master | R, C | MM | `rustegon-cluster`, `rustegon-xdc` |
| F17 | Sharding / partizionamento | M, R, C | SHD | `rustegon-cluster` |
| F18 | Replica multi-datacenter | M, R, C | MDC | `rustegon-cluster`, `rustegon-xdc` |
| F19 | Change streams / CDC | M, R, C | CDC | `rustegon-cdc` |
| F20 | TTL / scadenza dei dati | M, R, C | TTL | `rustegon-jobs`, `rustegon-query` |
| F21 | Time series | M, R | TS | `rustegon-timeseries` |
| F22 | Contatori | R, C | CNT | `rustegon-mvcc`, `rustegon-doc` |
| F23 | Revisioni dei documenti | R | REV | `rustegon-catalog`, `rustegon-txn` |
| F24 | Scritture in batch / bulk | M, R, C | BLK | `rustegon-server`, `rustegon-txn` |
| F25 | Compressione dei dati | M, R, C | CMP | `rustegon-storage` |
| F26 | Cifratura at rest | M, R | EAR | `rustegon-storage`, `rustegon-security` |
| F27 | Cifratura in transito (TLS) | M, R, C | TLS | `rustegon-net`, `rustegon-security` |
| F28 | Autenticazione e controllo accessi (RBAC) | M, R, C | SEC | `rustegon-security` |
| F29 | Backup e snapshot | M, R, C | BKP | `rustegon-backup` |
| F30 | GUI ufficiale | M, R | GUI | `gui/` (Angular 22), `rustegon-server` (REST) |

### 2.1 Dependency graph

```mermaid
graph LR
  F01[F01 Documents] --> F03[F03 Flexible schema]
  F01 --> F04[F04 Query language]
  F02[F02 Wide-column] --> F04
  F04 --> F05[F05 Secondary indexes]
  F05 --> F06[F06 Auto-indexing]
  F04 --> F08[F08 Aggregation]
  F08 --> F07[F07 Map-Reduce idx]
  F04 --> F09[F09 Joins]
  F05 --> F10[F10 Full-text]
  F05 --> F11[F11 Vector]
  F05 --> F12[F12 Geo]
  F13[F13 ACID txn] --> F05
  F13 --> F24[F24 Bulk]
  F13 --> F20[F20 TTL]
  F13 --> F23[F23 Revisions]
  F15[F15 Replication] --> F13
  F15 --> F14[F14 Tunable consistency]
  F15 --> F17[F17 Sharding]
  F17 --> F16[F16 Multi-master]
  F15 --> F18[F18 Multi-DC]
  F16 --> F18
  F15 --> F19[F19 CDC]
  F19 --> F07
  F19 --> F11
  F01 --> F21[F21 Time series]
  F20 --> F21
  F25[F25 Compression] --> F21
  F22[F22 Counters] --> F16
  F27[F27 TLS] --> F15
  F28[F28 RBAC] --> F30[F30 GUI]
  F29[F29 Backup] --> F15
  F04 --> F30
```

## 3. Per-feature analysis

Each feature follows the same template: **Required behavior · Dependencies · Expected behavior · Edge cases · Errors · Architectural implications · Performance · Tests · Acceptance**.

---

### F01 — Document model

- **Required behavior.** Data is stored as documents equivalent to JSON/BSON.
- **Dependencies.** Storage engine (key encoding), F03.
- **Expected behavior.**
  - A document is an ordered map of field name → value. Value types: `null`, `bool`, `int64`, `float64`, `decimal128`, `string` (UTF-8), `binary` (with subtype), `datetime` (ms since epoch, UTC), `timestamp` (HLC), `objectId` (12 bytes), `uuid`, `array`, `object`, `vector<f32>` (F11), `geo` values are ordinary GeoJSON objects (F12), `counter` (F22, read-only in document payloads).
  - Every document has a mandatory `_id` (any scalar type except `null`/array/float NaN; default auto-generated `objectId`). `_id` is immutable after insert.
  - System metadata (never stored inside user fields): `_rev` (opaque change vector/HLC string), `_createdAt`, `_updatedAt`, `_expiresAt` (optional, F20).
  - Clients exchange documents as **JSON** (REST, extended-JSON for non-JSON types) or **RDoc** binary (gRPC, drivers). Internal storage format: RDoc (see [data-model.md](../specifications/data-model.md)).
- **Edge cases.** Duplicate field names in input JSON (→ reject); field names starting with `$` (reserved for operators → reject at top-level of stored docs) or containing NUL; very deep nesting; non-UTF-8 strings; integers beyond int64 in JSON (→ decimal128 if `allowDecimalPromotion`, else error); `-0.0`, NaN, ±Inf (allowed in float64, NaN sorts first among numbers).
- **Errors.** `RGN-1002 DocumentTooLarge` (>16 MiB encoded), `RGN-1003 NestingTooDeep` (>100 levels), `RGN-1004 InvalidFieldName`, `RGN-1005 DuplicateKey` (`_id`), `RGN-1001 InvalidArgument` (bad encoding).
- **Architecture.** Order-preserving key encoding for `_id`; RDoc supports lazy field access without full decode (offset table), required for index maintenance performance.
- **Performance.** Encode/decode of a 1 KiB document: Target ≤ 2 µs each on reference hardware (NFR-PERF-010).
- **Tests.** TC-DOC-001…012 (round-trip JSON↔RDoc for all types, property-based fuzzing, limits, ordering).
- **Acceptance.** AC-DOC-001: any valid JSON document round-trips losslessly (byte-equal canonical JSON). AC-DOC-002: all limits produce the documented error code.

### F02 — Wide-column model

- **Required behavior.** Rows grouped by a partition key with flexible columns.
- **Dependencies.** F04, F17 (partition key drives placement), storage key encoding.
- **Expected behavior.**
  - A `table` collection declares: `partitionKey` (1..n columns, ordered), `clusteringKey` (0..n columns with ASC/DESC), optional `staticColumns`. All other columns are **dynamic** (any name, any type, per row) → "flexible columns".
  - A row is identified by (partition key, clustering key). A partition holds all rows sharing a partition key, stored contiguously and sorted by clustering key.
  - Per-cell write timestamp (HLC) and optional per-cell TTL (F20).
  - Queries must restrict the full partition key for single-partition reads, or use a secondary index / explicit `ALLOW SCAN` for multi-partition scans.
  - Partitions are hash-distributed (default) to avoid hot spots; tables can opt into range distribution.
- **Edge cases.** Huge partitions (> 1 GiB: warning metric; > `max_partition_size` 4 GiB default: writes rejected); missing clustering columns on insert; null partition key components; deleting a column vs whole row vs whole partition; range deletes on clustering prefix.
- **Errors.** `RGN-1001` (missing key columns), `RGN-1013 QueryTooComplex` (unrestricted scan without `ALLOW SCAN`), `RGN-1007 PartitionTooLarge`.
- **Architecture.** Same MVCC KV core. Per-cell keys (`table_id | hash(pk) | pk | ck | column`) were rejected because they inflate key count and per-key overhead; decision (ADR-004): one KV entry per **row** (`table_id | hash16(pk) | pk | ck`) holding an RDoc of cells with per-cell timestamps, plus one entry per partition for static columns.
- **Performance.** Single-partition slice read of 100 rows: Target p99 ≤ 5 ms single node.
- **Tests.** TC-WCL-001…010.
- **Acceptance.** AC-WCL-001: rows of one partition are returned in clustering order; AC-WCL-002: unrestricted scan without `ALLOW SCAN` is rejected.

### F03 — Flexible schema

- **Required behavior.** No mandatory schema.
- **Dependencies.** F01, F02.
- **Expected behavior.** Collections are created implicitly on first insert (configurable `implicitCollectionCreation`, default `true`; disabled → `RGN-1030 NotFound`). Documents in a collection may have different shapes. Optional per-collection **validator** (JSON Schema draft 2020-12 subset: `type`, `required`, `properties`, `enum`, `minimum/maximum`, `minLength/maxLength`, `pattern`, `items`, `additionalProperties`) with `validationLevel` (`off`|`strict`|`moderate`) and `validationAction` (`error`|`warn`).
- **Edge cases.** Adding a validator to a collection with non-conforming documents (allowed; `moderate` only validates docs that already conform); same field with different types across documents (indexes order values by type, see data-model §ordering).
- **Errors.** `RGN-1006 SchemaValidationFailed` (includes JSON pointer to failing path).
- **Architecture.** Catalog stores validators; validation runs in the write path before intents are written.
- **Tests.** TC-SCH-001…006. **Acceptance.** AC-SCH-001.

### F04 — Dedicated query language

- **Required behavior.** A query language specific to the database (empty description in source → interpreted, see X11).
- **Dependencies.** F01, F02, all index features.
- **Expected behavior.** **RGQL** (Rustegon Query Language): a declarative SQL-inspired language with document paths, covering read (`FROM … WHERE … SELECT`), write (`INSERT`, `UPDATE`, `UPSERT`, `DELETE`), aggregation (`GROUP BY`, pipeline stages), joins (`LOOKUP`, `INCLUDE`, `load()`), search predicates (`search()`, `vector_near()`, `geo_within()`…), DDL (`CREATE COLLECTION/TABLE/INDEX`), and parameters (`$name`). Drivers can also send a **structured query AST** (JSON/protobuf) equivalent 1:1 to RGQL. Full grammar: [query-language.md](../specifications/query-language.md).
- **Edge cases.** Injection (parameters only, never string concatenation in drivers); unknown fields (evaluate to `missing`, distinct from `null`); type mismatches in comparisons (cross-type comparison follows total order, no error); Unicode identifiers; reserved words as field names (backtick quoting).
- **Errors.** `RGN-1010 QuerySyntaxError` (line, column, expected tokens), `RGN-1011 QueryTypeError`, `RGN-1012 UnknownFunction`, `RGN-1013 QueryTooComplex` (AST depth > 256 or > 1000 nodes in IN list without param array).
- **Architecture.** Parser (hand-written recursive descent, ADR-013) → AST → logical plan → cost-based optimizer → physical plan → vectorized/iterator executor with distributed pushdown.
- **Performance.** Parse+plan of a typical query: Target ≤ 100 µs; plan cache keyed by normalized query shape.
- **Tests.** TC-QL-001…040 (grammar golden tests, fuzzing, differential tests vs reference evaluator).
- **Acceptance.** AC-QL-001: every grammar production in the spec has at least one golden test; AC-QL-002: fuzzing 1 h finds no panic.

### F05 — Secondary indexes

- **Required behavior.** Indexes on fields other than the primary key.
- **Dependencies.** F13 (index maintenance is transactional), F04.
- **Expected behavior.** Index kinds: single-field, compound (up to 32 fields, ASC/DESC each), multikey (arrays → one entry per element; at most one array field per compound index), unique, sparse (skip documents missing the field), partial (filter expression), wildcard (`path.**`), TTL (F20), plus specialized FTS/vector/geo/map-reduce. Indexes are **synchronously and transactionally** maintained: an index entry is written in the same transaction as the document change. Index builds on existing data are **online** (no write blocking) with a backfill + catch-up protocol.
- **Edge cases.** Unique index with existing duplicates (build fails with list of first 100 conflicts); multikey with two array fields; index key > 4 KiB (value truncated + hashed suffix for non-unique; rejected for unique → `RGN-1008 IndexKeyTooLarge`); concurrent index build and drop; partial index filter referencing missing fields.
- **Errors.** `RGN-1020 IndexAlreadyExists`, `RGN-1021 IndexNotFound`, `RGN-1022 IndexBuildFailed`, `RGN-1023 IndexLimitExceeded` (64 per collection), `RGN-1005 DuplicateKey`.
- **Architecture.** Index entries are MVCC keys in index keyspace co-located (same range) with base data when sharding key is a prefix; otherwise global indexes partitioned by index key (distributed txn needed). Decision ADR-015: **global secondary indexes** by default (consistent, transactional, range-partitioned by index key); **local indexes** optional for wide-column tables keyed by partition.
- **Performance.** Point index lookup: Target p99 ≤ 2 ms single node, ≤ 5 ms 3-node same DC.
- **Tests.** TC-IDX-001…025. **Acceptance.** AC-IDX-001 (index results equal full-scan results on 10⁶ randomized docs), AC-IDX-002 (online build under concurrent writes yields consistent index — verified by checker).

### F06 — Automatic indexing

- **Required behavior.** The database creates indexes based on executed queries.
- **Dependencies.** F05, query statistics.
- **Expected behavior.** The **Index Advisor** records normalized query shapes (filter fields, sort fields, equality vs range) and their cost. When a shape has been executed ≥ `auto_index.min_executions` (default 50) in a window of 1 h **and** its average examined/returned ratio ≥ 100 **and** no existing index covers it, the advisor (mode `auto`) creates an index named `auto_<collection>_<hash>` (ESR rule: Equality, Sort, Range field order). Guardrails: max 10 auto indexes per collection; build throttled (≤ 10% of node I/O budget); auto indexes not used for `auto_index.idle_drop_after` (default 7 d) are dropped; the advisor never creates unique indexes; an auto index used by an operator query can be **promoted** to manual. Modes: `off`, `recommend` (only report), `auto` (default).
- **Edge cases.** Thrashing (create/drop cycles → cooldown 24 h per shape); queries with `OR` (one index per branch only if each branch qualifies); high-write collections (skip if write/read ratio > 10).
- **Errors.** Not user-visible; advisor actions are emitted as events and audit log entries.
- **Tests.** TC-AIX-001…008. **Acceptance.** AC-AIX-001: after 50 qualifying executions an index exists and the plan switches to it.

### F07 — Map-Reduce indexes

- **Required behavior.** Precomputed aggregations maintained by indexes.
- **Dependencies.** F08 expression engine, F19 change feed.
- **Expected behavior.** A map-reduce index declares `source` collection, `map` (RGQL projection producing `{groupKey…, values…}` zero or more times per document) and `reduce` (`GROUP BY` keys with decomposable aggregates: `count`, `sum`, `avg` (stored as sum+count), `min`, `max`, `count_distinct_approx` (HyperLogLog)). Maintenance is incremental and **asynchronous** (ADR-017): a per-index consumer reads the change feed, computes deltas (old map output removed, new output added) and updates reduce buckets. `min`/`max` are maintained with per-group value multisets (top-K + recompute on underflow). Query results include `staleness: { indexedUpTo: HLC, lagMs }`; `WAIT NON STALE [timeout]` option blocks until the index has caught up with the query's read timestamp.
- **Edge cases.** Map function errors on a document (document skipped; error counter + last 100 errors exposed); group with zero count (removed); index rebuild after definition change (new version built side-by-side, swapped atomically).
- **Errors.** `RGN-1022` on invalid definition; `RGN-1024 IndexStaleTimeout`.
- **Tests.** TC-MRI-001…010. **Acceptance.** AC-MRI-001: after quiescence the index equals the equivalent on-the-fly aggregation for randomized workloads.

### F08 — Aggregation pipeline

- **Required behavior.** Server-side stage-based processing.
- **Dependencies.** F04.
- **Expected behavior.** Stages: `match`, `project`, `set` (addFields), `unset`, `group`, `sort`, `limit`, `skip`, `unwind`, `lookup` (F09), `count`, `facet`, `bucket`, `bucketAuto`, `sample`, `replaceRoot`, `sortByCount`, `graphLookup` (max depth 32), `unionWith`, `out`/`merge` (write results into a collection, transactional when the output fits a txn, otherwise batched with `atomic:false` explicit). Expressions: arithmetic, string, date, array, conditional, type conversion (catalog in query-language.md). Memory limit per stage 100 MiB; exceeding requires `allowDiskUse` (spills to temp files) else `RGN-5004`.
- **Distributed.** Optimizer pushes `match`/`project`/partial `group`/`sort+limit` (top-K) to ranges; final merge at gateway.
- **Tests.** TC-AGG-001…030. **Acceptance.** AC-AGG-001: differential testing vs reference evaluator on 10k generated pipelines.

### F09 — Joins / relations

- **Required behavior.** `$lookup`-style joins and RavenDB-style `include`/`load`.
- **Expected behavior.** Three mechanisms: (1) `LOOKUP <coll> ON <localExpr> = <foreignPath> AS <field>` — left outer join embedding an array; executor chooses index nested-loop (index on foreign path) or hash join; (2) `INCLUDE <path>` — referenced documents returned once in a side `includes` map (no duplication, one round-trip); (3) `load(<id expr>)` function in projections. All three read at the same snapshot as the main query.
- **Edge cases.** Missing referenced document (→ `null` for load, absent from includes, empty array for lookup); arrays of ids; self-joins; cyclic includes (each doc included once).
- **Performance.** Lookup without index on a large foreign collection triggers advisor (F06) and a plan warning.
- **Tests.** TC-JOIN-001…010. **Acceptance.** AC-JOIN-001.

### F10 — Full-text search

- **Expected behavior.** FTS index on one or more string fields with per-field analyzer (`standard`, `simple`, `whitespace`, `keyword`, language analyzers with stemming and stop-words for at least `en`, `it`, `de`, `fr`, `es`, `pt`, `nl`; `ngram(min,max)`, `edge_ngram`). Query: `search(field|*, 'query string')` with boolean operators, phrases (`"…"`), prefix (`term*`), fuzzy (`term~1`/`~2`), field boosts; relevance BM25 (k1=1.2, b=0.75 default); `score()` and `highlight(field)` functions. Index is **transactional** (ADR-018).
- **Edge cases.** Empty query; only stop-words; CJK text (`standard` uses Unicode word segmentation UAX#29; dedicated CJK bigram analyzer); very long fields (> 1 MiB text: only first 1 MiB indexed, flag set).
- **Errors.** `RGN-1010` for malformed query strings; `RGN-1021` if no FTS index.
- **Tests.** TC-FTS-001…015. **Acceptance.** AC-FTS-001: BM25 scores match a reference implementation within 1e-6 on a test corpus.

### F11 — Vector search

- **Expected behavior.** Vector index on a `vector<f32>` field (or array of numbers) with fixed `dimensions` (1..4096), metric `cosine` | `dot` | `euclidean`, ANN algorithm HNSW (`m`=16, `ef_construction`=200, query `ef`=64 default), optional scalar quantization int8. Query: `vector_near(field, $vec, k [, ef, filter])` with pre-filtering (filter applied during graph traversal) and `exact:true` brute force. Hybrid search: reciprocal rank fusion of FTS and vector results (`rrf()`).
- **Consistency.** ANN index near-real-time async (target lag p99 ≤ 1 s); exact search transactional (ADR-019).
- **Edge cases.** Dimension mismatch; zero vector with cosine (rejected); NaN components (rejected); deletes (tombstoned nodes, periodic graph repair).
- **Errors.** `RGN-1040 InvalidVector`.
- **Performance.** Target: recall@10 ≥ 0.95 at `ef`=64 on SIFT-1M / GloVe-100; p99 ≤ 20 ms for k=10 on 1 M vectors (Target, single node).
- **Tests.** TC-VEC-001…012. **Acceptance.** AC-VEC-001 (recall target measured), AC-VEC-002 (exact search equals brute force).

### F12 — Geospatial queries

- **Expected behavior.** GeoJSON `Point`, `LineString`, `Polygon` (with holes), `MultiPoint`, `MultiLineString`, `MultiPolygon`, `GeometryCollection`; WGS84 sphere. Index `geo` based on S2 cells (levels 4–30, covering up to 8 cells). Predicates: `geo_within(field, geometry)`, `geo_intersects(field, geometry)`, `geo_near(field, point, maxMeters [, minMeters])` (sorted by distance), `geo_distance(a, b)` function, circle `geo_circle(point, meters)`, bounding box.
- **Edge cases.** Antimeridian crossing; polygons with wrong winding (normalized: smaller area interpretation); self-intersecting polygons (rejected); poles; invalid coordinates (lon ∉ [-180,180], lat ∉ [-90,90]).
- **Errors.** `RGN-1041 InvalidGeometry`.
- **Tests.** TC-GEO-001…012. **Acceptance.** AC-GEO-001: results equal brute-force geometric evaluation on randomized datasets.

### F13 — Multi-document ACID transactions

- **Expected behavior.** Interactive and single-request transactions over any number of documents/rows/collections/databases in the cluster; default isolation **SERIALIZABLE**; also `SNAPSHOT` and `READ COMMITTED`. Atomic commit across ranges via parallel-commit protocol over Raft (see [transaction-management.md](../architecture/transaction-management.md)). Every single-document operation outside an explicit transaction is an implicit transaction with the same guarantees.
- **Edge cases.** Client disconnect mid-transaction (abort after heartbeat timeout 5 s); commit ambiguity on network failure (`RGN-2006` + idempotent commit retry with txn id); txn exceeding size or time limits; read-your-own-writes; concurrent DDL.
- **Errors.** `RGN-2001` … `RGN-2008`.
- **Tests.** TC-TXN-001…040, Jepsen-style (Elle) checker. **Acceptance.** AC-TXN-001: Elle finds no G0/G1/G2 anomalies under SERIALIZABLE with faults; AC-TXN-002: crash at any point preserves atomicity.

### F14 — Tunable consistency

- **Expected behavior.** Per-operation `readConsistency`: `linearizable` (default), `snapshot` (at given or current ts), `bounded_staleness(maxMs)`, `follower` (nearest replica, possibly stale; `maxStalenessMs` optional), `session` (read-your-writes + monotonic reads via causality token). Per-operation `writeConcern`: `majority` (default), `all` (wait until all voting replicas applied, for read-after-write on followers), `local_dc_majority` (active-active collections only), `async_cross_dc` / `sync_cross_dc` for cross-cluster replicated collections. Cassandra-style aliases accepted in wide-column API: `ONE`→`follower`, `QUORUM`/`LOCAL_QUORUM`→`linearizable` (LOCAL_QUORUM uses local-DC lease when available), `ALL`→`all`.
- **Constraint.** No write concern acknowledges a write before it is durable on a Raft majority in cluster mode (ADR-011).
- **Tests.** TC-CON-001…012. **Acceptance.** AC-CON-001: linearizability checker (WGL, Porcupine's algorithm, DEC-034) passes for `linearizable`; staleness bound respected for `bounded_staleness`.

### F15 — Replication

- **Expected behavior.** Each range replicated with Raft (default replication factor 3, configurable 1/3/5/7 per database or collection zone config). Automatic re-replication when a node is declared dead (default after 5 min unavailability); learners for catch-up; snapshots for far-behind replicas. Replication lag exposed per range.
- **Tests.** TC-REP-001…015. **Acceptance.** AC-REP-001: no acknowledged write lost with any minority of nodes killed (chaos).

### F16 — Masterless / multi-master architecture

- **Expected behavior.** See X1. (a) Every node is a gateway: accepts reads/writes for any key, routes to range leaseholders, coordinates transactions; leaseholders are balanced across all nodes; no single primary node. (b) **Active-active** collections replicated between clusters (or DCs) where each site accepts local writes with local ACID, asynchronously shipped; conflicts resolved per collection policy: `lww` (highest HLC wins, ties broken by site id), `crdt` (counters merge, sets union), `revision_conflict` (keep both as conflict revisions, resolve manually or via resolver expression).
- **Tests.** TC-MM-001…010. **Acceptance.** AC-MM-001: convergence — all sites converge to identical state after partition heals (checker).

### F17 — Sharding / partitioning

- **Expected behavior.** Automatic range-based partitioning of the whole keyspace into ranges (default max 256 MiB / split at 512 MiB hard; load-based split when QPS > 2500 for 10 s). Document collections: key = hash-prefixed `_id` by default (`shardKey: hashed(_id)`), configurable shard key (`range` or `hashed` on any fields, immutable after creation). Automatic merge of small adjacent ranges (< 32 MiB). Rebalancing by replica count, leaseholder count, disk usage and load.
- **Tests.** TC-SHD-001…006 (PD-752). **Acceptance.** AC-SHD-001: adding a node rebalances to within ±10 % of mean replica count; no unavailability > 5 s per range during moves.

### F18 — Multi-datacenter replication

- **Expected behavior.** Locality-aware topology (`region`, `zone`, `rack` tags). Mode **sync-multi-region**: Raft voters across ≥ 3 regions, survives region loss, ACID global. Mode **home-region**: leaseholder pinned to a region (low-latency local writes), voters spread for survival. Mode **async cross-cluster** (active-passive or active-active F16b) with RPO measured and exposed.
- **Tests.** TC-MDC-001…008 (WAN latency emulation, region kill). **Acceptance.** AC-MDC-001.

### F19 — Change streams / CDC

- **Expected behavior.** Subscribable ordered stream of changes per collection, database or cluster, with filter (RGQL `WHERE` on change), `fullDocument` (`off`|`updateLookup`|`required`), `fullDocumentBeforeChange` (requires `changeStreamPreAndPostImages` on collection), resume token (opaque: HLC + range frontier), **resolved timestamps** (guarantee: no further change with ts ≤ resolved will be emitted), at-least-once delivery with deterministic ordering per key and global order by commit timestamp after resolved. Sinks: client stream (gRPC/WebSocket), **data subscriptions** (server-side durable cursors with acked batches, RavenDB-style), and connectors (Kafka, webhook) in a later phase. Retention: change feed readable within MVCC GC window or extended `cdc.retention` (default 24 h).
- **Edge cases.** Resume token older than retention (`RGN-1032 ResumeTokenExpired`); range splits during streaming; DDL events (collection dropped → `invalidate` event).
- **Tests.** TC-CDC-001…012. **Acceptance.** AC-CDC-001: every committed change appears exactly once after dedup by (key, ts), in commit order per key.

### F20 — TTL / data expiry

- **Expected behavior.** (a) TTL index on a datetime field `expireAfterSeconds`; (b) per-document `_expiresAt`; (c) per-cell/per-row TTL in tables (`USING TTL n`); (d) collection-level default TTL. Expired data becomes **logically invisible immediately** at its expiry time (read path filters) and is physically deleted by a background job in batches via normal transactions (CDC emits `delete` with `reason: "ttl"`). Revisions (F23) of expired docs follow revision retention.
- **Edge cases.** Clock skew (expiry evaluated against the read timestamp, HLC); updating `_expiresAt` into the past (immediate invisibility); TTL on non-date values (ignored, metric).
- **Tests.** TC-TTL-001…008. **Acceptance.** AC-TTL-001: no expired document visible to any read whose timestamp > expiry; physical deletion within `ttl.max_lag_secs` (default 10 min, PD-390) under normal load.

### F21 — Time series

- **Expected behavior.** `timeseries` collection with `timeField`, optional `metaField`, `granularity` (`seconds`|`minutes`|`hours`|custom bucket span). Points are stored in **buckets** (per meta value and time window, ≤ 1000 points or 128 KiB) with columnar encoding: delta-of-delta for timestamps, Gorilla XOR for floats, delta+zigzag+varint for ints, dictionary for strings; then block compression. Queries: normal RGQL plus `time_bucket()`, `gap_fill`, `interpolate`, `rate()`, `moving_avg()`; retention via TTL; **downsampling** rules (continuous aggregates implemented as map-reduce indexes, F07). Late/out-of-order points accepted (bucket re-encoded). Updates/deletes allowed by meta+time predicates.
- **Tests.** TC-TS-001…010. **Acceptance.** AC-TS-001: compression ratio Target ≥ 5× vs plain documents on reference IoT dataset (to be measured).

### F22 — Counters

- **Expected behavior.** Dedicated `counter` type: (a) named counters attached to a document (`counters` API, like RavenDB) and (b) `counter` columns in tables (Cassandra-like). Operations: `increment(name, delta int64)`, `get`, `delete`. Increments are **blind commutative merge operands** (no read, no write-write conflict among increments). In active-active mode counters are PN-counter CRDTs per site. Overflow: saturation and wrapping were both rejected as silently wrong. Checking overflow at write time would require a read and reintroduce conflicts, so the value is computed in i128 at merge/compaction and read time; if it falls outside the i64 range the read returns `RGN-1009 CounterOverflow`. Increments never fail for overflow (ADR-022).
- **Tests.** TC-CNT-001…008. **Acceptance.** AC-CNT-001: N concurrent clients × M increments ⇒ final value exactly N·M·δ, with zero aborts.

### F23 — Document revisions

- **Expected behavior.** Per-collection `revisions` config: `enabled`, `maxRevisions` (default 50), `maxAge` (default unlimited), `purgeOnDelete` (default false). Each committed update/delete writes the **previous** version into the revisions keyspace in the same transaction. APIs: list revisions, get revision by `_rev`/timestamp, revert to revision (new write), revisions of deleted docs ("revision bin").
- **Tests.** TC-REV-001…008. **Acceptance.** AC-REV-001.

### F24 — Batch / bulk writes

- **Expected behavior.** `bulkWrite` with mixed ops (`insert`, `replace`, `update`, `upsert`, `delete`), `ordered` (stop at first error) or unordered; `atomic: true` executes the whole batch as one transaction (subject to txn limits) — default **`atomic: true` when the batch fits txn limits** to honour ACID-by-default, else error suggesting `atomic:false`; `atomic:false` commits in chunks (default 1000 ops) and returns per-op results. **Bulk import** fast path (`rustegon import`, streaming API) for empty collections builds SSTables directly and ingests them (ADR-023).
- **Limits.** Per request ≤ 100 000 ops and ≤ 48 MiB payload.
- **Tests.** TC-BLK-001…008. **Acceptance.** AC-BLK-001: atomic bulk is all-or-nothing under crash injection.

### F25 — Data compression

- **Expected behavior.** Block-level compression in SSTables: `lz4` for levels L0–L1, `zstd` (level 3) for L2+ (configurable per collection: `none`, `lz4`, `zstd(level)`, optional dictionary training for small documents). WAL/Raft log compression `lz4` for entries > 512 B. Network compression (gRPC `zstd`/`gzip`) negotiable. Time series columnar encoding (F21).
- **Tests.** TC-CMP-001…005. **Acceptance.** AC-CMP-001: data round-trips; compression ratio and CPU cost reported by benchmark.

### F26 — Encryption at rest

- **Expected behavior.** AES-256-GCM encryption of SSTable blocks, WAL/Raft log segments, temp spill files, backups. Envelope encryption: per-file data encryption keys (DEK) wrapped by a key encryption key (KEK) from a key provider: `file` (keyfile with 0600 permissions), `env`, HashiCorp Vault Transit, AWS KMS, Azure Key Vault, GCP KMS (providers after the `file` one are phase M12). KEK rotation re-wraps DEKs (no data rewrite); DEK rotation happens naturally with compaction. Enabled at node init (cannot be toggled on existing data without `rustegon rewrite-store`).
- **Errors.** `RGN-4006 KeyUnavailable` (node refuses to start).
- **Tests.** TC-EAR-001…006 (no plaintext in files: byte-scan test). **Acceptance.** AC-EAR-001.

### F27 — Encryption in transit (TLS)

- **Expected behavior.** TLS 1.3 (TLS 1.2 allowed by config) via rustls for: client↔node (gRPC, REST, GUI), node↔node (mTLS mandatory in cluster mode). `rustegon init --tls` creates a cluster CA and node certs when none are supplied. Single node: plain text by default, TLS with `security.tls = true` (ADR-034; plain text logged as a warning at startup and every 10 min; impossible with >1 node, where TLS/mTLS is mandatory).
- **Tests.** TC-TLS-001…006. **Acceptance.** AC-TLS-001: no listener accepts plain TCP with `security.tls = true` or in cluster mode.

### F28 — Authentication and access control (RBAC)

- **Expected behavior.** Users (SCRAM-SHA-256, X.509 client certs, API keys for services, optional OIDC for GUI SSO — phase M12), roles (built-in + custom), privileges (`action` on `resource`: cluster / database / collection), role inheritance, least privilege. No default credentials: the first admin is created by `rustegon init` (interactive or via secret file). Audit log of security-relevant events.
- **Tests.** TC-SEC-001…020. **Acceptance.** AC-SEC-001: privilege matrix test — every API endpoint denies access without the required privilege.

### F29 — Backup and snapshots

- **Expected behavior.** Online, consistent (single HLC timestamp across the cluster) full backups; incremental backups (changes since previous backup timestamp); point-in-time recovery via continuous change log archiving; local node **snapshots** (hard-link checkpoints) for fast local restore/clone; destinations: local/NFS path, S3-compatible, Azure Blob, GCS; encryption (F26) and compression of backups; scheduled backups; verification (`backup verify`); restore of cluster, database or collection, into the same or another cluster.
- **Tests.** TC-BKP-001…012. **Acceptance.** AC-BKP-001: restore of a backup taken under write load equals the source state at backup timestamp (checksum).

### F30 — Official GUI

- **Expected behavior.** Angular 22 web application served by every node (and buildable standalone) covering data exploration/editing, query editor, indexes, transactions, users/roles, cluster, replicas, backup/restore, monitoring, logs, diagnostics. Full spec: [angular-gui.md](../specifications/angular-gui.md).
- **Tests.** TC-GUI-001…040 (unit, component, Playwright e2e, axe accessibility). **Acceptance.** AC-GUI-001: every administrative REST operation is reachable from the GUI; WCAG 2.2 AA with zero axe critical violations.

## 4. Technically problematic features — documented alternatives

| Feature | Problem | Alternative adopted | Kept fully? |
|---|---|---|---|
| F16 masterless | Incompatible with serializable ACID on concurrent same-key writes | Leaderless-at-node-level + Raft per range; active-active with explicit weaker guarantees | Yes, both forms |
| F06 auto-indexing | Unbounded index growth, write amplification | Guardrails, `recommend`/`off` modes, idle drop | Yes |
| F07 map-reduce sync | Cross-range write amplification | Async with staleness API | Yes |
| F11 vector in txn | ANN structures not MVCC-friendly | Async ANN + transactional exact mode | Yes |
| F22 counter overflow check | Requires read on write | Overflow detected on read/merge | Yes |
| F18 multi-DC ACID | WAN latency | Three modes with explicit trade-offs | Yes |
