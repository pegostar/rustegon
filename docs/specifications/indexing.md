# Indexing Specification

> Status: **Definitive** unless marked. Features F05, F06, F07, F10, F11, F12, F20. Crate `rustegon-index`. Decisions ADR-015…ADR-020.

## 1. Index catalog entry
```json
{ "id": 17, "name": "idx_status_created", "collection": 5, "kind": "secondary",
  "fields": [{"path": "status", "order": "asc"}, {"path": "createdAt", "order": "desc"}],
  "unique": false, "sparse": false, "partial": "total > 0", "hidden": false,
  "scope": "global", "state": "public", "origin": "manual|auto", "version": 3,
  "created_at": "...", "stats": {"entries": 0, "bytes": 0, "last_used": null, "ops": 0} }
```
`stats` (FR-IDX-004) in M3 (*Provisional (PD-034)*, query-engine.md §2.1): `entries`/`bytes` are measured by the statistics job (stats record, `indexes`), `ops`/`last_used` are in-memory per-node counters (`rustegon-query::stats::IndexUsageRegistry`) fed by the executor — one op per executed index access, a lookup when every key range is one full key, else a scan, plus the entries read (*Provisional (PD-040)*, query-engine.md §3.1); index descriptor format 1 does not persist them. The embedded API exposes them with the sizes as `EmbeddedDb::index_stats(database, collection, index)` (`RGN-1021` for an unknown index). `SchemaService.IndexStats` and `GET …/{coll}/index-stats` (PD-803) serve them for every index of a collection: sizes as of the last `ANALYZE`, with its time, and usage added up over the members since each started; a member that does not answer is named.

## 2. Index kinds and consistency

| Kind | Consistency | Maintained by | Notes |
|---|---|---|---|
| secondary (single, compound, multikey, wildcard, partial, sparse) | transactional | write path | global by default; `LOCAL` for tables |
| unique | transactional | write path | enforced at commit via unique key intent conflicts |
| ttl | transactional (entries), deletion async | write path + ttl job | |
| fulltext | transactional | write path | ADR-018 |
| geo | transactional | write path | ADR-020 |
| vector (ANN) | async, near-real-time | rangefeed consumer | ADR-019; exact mode transactional |
| mapreduce / continuous aggregate | async | rangefeed consumer | ADR-017 |

## 3. Key formats
See [data-model §3](data-model.md#3-key-encoding). Index entry key for compound index: `enc(v1, dir1) ‖ enc(v2, dir2) ‖ … ‖ enc(_id)`; for unique: without `_id` suffix, value = `_id`. Covered fields (`INCLUDE (a,b)` in `CREATE INDEX … WITH (include = ['a','b'])`) are stored in the value.

- Missing field → indexed as `missing` (orders before null) unless `sparse` (entry skipped).
- Multikey: one entry per distinct array element; compound index may contain at most one array-valued field per document (else `RGN-1025 MultikeyCompoundArrays`); index flagged `multikey` once any array is seen (planner then can't assume single entry per doc).
- Wildcard `path.**`: entry key `enc(field_path_string) ‖ enc(value) ‖ enc(_id)` for every leaf under path.
- Key > 4 KiB: non-unique → value truncated to 3 KiB + 16-byte xxh3-128 suffix and flagged `truncated` (query must re-check document); unique → `RGN-1008`.

### 3.1 M3 implementation details (*Provisional (PD-032)*; `rustegon-index`, lane C)
Not fixed by the text above; chosen as conservative, reversible rules and covered by tests (`crates/rustegon-index/tests/keygen.rs`):
- **Value extraction**: a path segment on an object selects the field; on an array a canonical numeric segment (`a.0`) selects that element, any other segment fans out over the array's *object* elements (MongoDB rule); a terminal array yields one value per distinct element (distinct = equal key encoding, so `1` and `1.0` are one entry); an empty array is indexed as the value `[]`; nested arrays are indexed as whole values; `missing` is kept only when no value was found. A field is *array-valued* when it fanned out or ended on an array; > 1 array-valued field per document → `RGN-1025`.
- **Sparse compound**: the entry is skipped only when *every* indexed field is missing (MongoDB).
- **Wildcard**: `prefix.**` or `**` (whole document, excluding `_id` and the server-maintained fields); must be the only field and not unique; leaf path string = dotted path with backtick-quoted segments containing `.`; arrays traversed (multikey), empty objects/arrays are leaves; missing prefix → no entry.
- **Truncation**: "key" = the key part (field elements, without prefix and `_id`); > 4096 bytes → first 3072 bytes ‖ xxh3-128 (u128 BE) of the whole part, `truncated` flag in the value; unique → `RGN-1008`.
- **Entry value format 1** (fixture `crates/rustegon-index/tests/fixtures/formats/index_entry/1/`): empty for a plain non-unique entry; otherwise `0x01 flags [enc(_id)] [RDoc include object]` (flags: bit 0 truncated, bit 1 `_id` present — always for unique, bit 2 include present).
- **Multikey flag**: stored in the index descriptor; set (descriptor `version + 1`) by the first write that indexes an array value, in that write's transaction.
- **Partial predicates**: stored as text; evaluated by a caller-supplied evaluator (`PartialFilter`); without one, partial indexes are rejected (`RGN-1001`) rather than maintained wrongly.
- **Unique enforcement**: each unique put is a transactional read-modify-write (`Txn::update`) of the `U` key; another `_id` there (committed or own intent) → `RGN-1005 {index, key}`; conflicts with concurrent transactions are resolved by the transaction layer (waits, SERIALIZABLE refresh, SNAPSHOT write-write, READ COMMITTED atomic re-evaluation). A rejected batch is rolled back to a savepoint. Non-sparse unique indexes treat `missing` as a value (one document may miss the field).

## 4. Maintenance in the write path
For each changed document: `old_entries = keys(index, old_doc)`, `new_entries = keys(index, new_doc)`; write deletes for `old − new`, puts for `new − old`. Unique: put of a unique key conflicts (intent or committed value with different `_id`) → `RGN-1005 DuplicateKey` with `{index, key}`. Index entries carry MVCC timestamps like data, so index reads at a snapshot are consistent with base data.

## 5. Index build and lifecycle
- Online build state machine in [database-engine §2.3](../architecture/database-engine.md#23-online-schema-change-state-machine-indexes-validators-shard-key-metadata).
- Throttling: `index.build_max_bytes_per_sec` (64 MiB/s per node) and auto-pausing when foreground p99 latency degrades > 2× baseline.
- Progress `{scanned_keys, total_estimate, ratio}` exposed (metric + API + GUI).
- Failure (unique violation, invalid geometry with `strict_geo=true`) → index dropped; error report stores first 100 offending `_id`s.
- Hidden indexes: maintained, ignored by planner unless `OPTIONS(index='name')`.

### 5.1 M3 online build job (*Provisional (PD-037)*; `rustegon_index::build`, lane H)
Local (single-range) implementation of the state machine of database-engine §2.3 (FR-IDX-003); the invariants are argued in the module docs and covered by `crates/rustegon-sim/tests/index_build*.rs` and the `index-build` simulation workload.
- **Steps**: create (descriptor `DeleteOnly` + job record, the DDL transaction) → `WriteOnly` → `Backfilling` (each transition its own transaction) → backfill batches (≤ `batch_docs` = 1000 documents / `batch_bytes` = 4 MiB, in document key order after the checkpoint; entries + checkpoint + counters in one transaction; the batch reaching the end of the collection moves to `Validating`) → validation + `Public` in one transaction (index span == entries produced by the documents at its snapshot, else `RGN-1022`; unique collisions report up to 100 offending `_id`s; a missing multikey flag is repaired) → job record deleted.
- **Isolation**: job steps run at SNAPSHOT isolation. A SERIALIZABLE backfill would refresh the whole remaining document span read by its scan and retry under any concurrent insert. Correctness relies on write-write overlap: a writer replacing a version the batch indexed deletes every stale entry the batch writes. Writers stay SERIALIZABLE, which serializes them with the state transitions (the collection descriptor is rewritten).
- **Unique deletes** (change to §3.1 "Unique enforcement"): a writer deletes a unique entry only when it is absent or owned by the deleting document (read-modify-write; an absent key is still tombstoned to keep the write-write overlap). During a build the data may hold a duplicate the backfill has not reached, and a blind delete would remove the other document's entry.
- **Job record** (index build record format 1, fixture `crates/rustegon-index/tests/fixtures/formats/index_build/1/`): key `0x02 'b' collection_id(u32 BE) index_id(u32 BE)` → RDoc `{build_format: 1, type: "index_build", database_id, collection_id, index_id, phase: "build"|"cleanup", cursor?: binary (full key of the last document processed, or last entry deleted in cleanup), docs_scanned, entries_written, error?: string}`, strict decoding. It is kept out of the index descriptor because a per-batch descriptor write would bump the collection descriptor version and conflict with every writer. It is superseded by `/sys/jobs` records once `rustegon-jobs` exists.
- **Failure / cancel**: an `RGN-1022`, `RGN-1025` or `RGN-1008` from existing data, or a cancellation, moves the index to `Dropping` and the job to phase `cleanup`, in the same transaction. Cleanup batches (`cleanup_batch_keys` = 1000) then delete the index span and finally the record. A cancelled build ends with `RGN-5005 Cancelled`. `DROP INDEX` also deletes the job record, so a racing step conflicts and then finds the job gone.
- **Throttling**: each batch reports a pause of `max(bytes / max_bytes_per_sec, docs / max_docs_per_sec)` (defaults 64 MiB/s and unlimited). The driver waits it on its own clock. The embedded API has no timer and ignores it. Auto-pausing on foreground latency is not implemented yet.
- **Recovery**: after a restart the unfinished jobs are found by a prefix scan of the records and resume after their checkpoint. The embedded API resumes them on an explicit call (`resume_index_builds`) because it has no background threads. `rustegond` resumes them itself (PD-813): a single node at its start; in a cluster the node serving range 1 looks every 30 s and drives, one after the other, those whose record did not change since its last look (`resume_stalled_index_builds`), so a build outlives the loss of its node.
- **Limits**: validation reads the whole collection and index in one transaction (memory and `txn.max_duration` bound the collection size), and progress is not yet exposed as a metric.
- **5.4 TTL index**: on a datetime field (or array of datetimes: min used); `ttl_delete` job scans index entries ≤ `now − expireAfter` in key order and deletes documents in txns of ≤ 1000 (⚙), rate ≤ 10 000 docs/s/node (⚙). Non-datetime values ignored (metric `rustegon_ttl_non_date_values_total`).

### 5.4 TTL indexes, M8a implementation (*Provisional (PD-297)*; DEC-027; `rustegon-engine` `embedded/ttl.rs`)
- **Under the collection option.** TTL is a collection option (DEC-027): a TTL index is one more expiry source of a collection with TTL on, next to `_expiresAt` and the default TTL (data-model.md §8, effective expiry = the minimum). `CREATE TTL INDEX` on a collection with TTL off is `RGN-1001`; turning TTL off later leaves the index an ordinary, maintained index that expires nothing, and turning it on again needs no rebuild.
- **Definition.** `CREATE TTL INDEX name ON coll (field) EXPIRE AFTER d` (query-language.md §11), `d` an interval text or seconds ≥ 0 (0: the document expires at the field's datetime). Exactly one ascending, non-wildcard field; not unique, not partial (`RGN-1001`): the sweeper scans the ascending `I` entries, and an expiry must not depend on a predicate the entries do not reflect. `sparse`, `hidden` and `include` are allowed. Persisted as kind `ttl` with `expire_after_secs` in **index descriptor format 2** (database-engine.md §2.5); the structured definition (protocol `AstCreateIndex`) already carries the `TTL` flavour and `expire_after`, so protos and REST are unchanged.
- **Entries and build.** The entries are those of a secondary index on the field (indexing.md §3: multikey, fan-out over arrays of objects), maintained by the write path and built by the online build job of §5.1 like any index (in the background on the server). The index expires documents only once it is `Public`, at the same instant for every reader; while it builds nothing expires by it.
- **Expiry.** The earliest `datetime` the index holds for the document (the values of §3.1 "Value extraction", non-datetime values ignored) + `expire_after_secs`; hidden from every read at or past it (data-model.md §8). The metric `rustegon_ttl_non_date_values_total` is not exported yet.
- **Sweep.** Each `ttl_sweep` batch (≤ 1000 documents, one transaction) first takes the expiry entries of the collection option, then, per public TTL index, the entries in `[enc(datetime MIN), enc(datetime now − expireAfter)]` (other value types sort outside that range), re-checks each document against the whole policy and deletes it through the shared write path. Entries are transactional, so a due entry is an expired document. `rustegond` runs a pass of ≤ 10 000 documents every `ttl.interval_secs` (60 s) and, while documents are left, the next pass after `deleted / ttl.rate` (10 000 docs/s), never later than half of `ttl.max_lag_secs` (600 s) after the start of the last pass that left nothing due, and back to back from then on until one does (PD-390).

## 6. Automatic indexing
- **Shape normalization**: `(collection, eq_fields{sorted}, sort_fields[ordered with dir], range_fields{sorted}, has_text?, …)`; literal values removed.
- **Recorded stats** per shape (advisor store `/sys/advisor`, rolling 1 h and 24 h windows): executions, docs examined, docs returned, keys examined, avg latency, plan used.
- **Qualification** (all true): `executions_1h ≥ 50`; `examined/returned ≥ 100` averaged; current plan is collection scan or index with residual filter on qualifying fields; no existing (manual/auto) index whose prefix is ESR-compatible; collection write/read ratio ≤ 10; collection has < 10 auto indexes; shape not in cooldown.
- **Candidate**: fields ordered Equality (by selectivity, most selective first), then Sort (in order), then first Range field. Estimated benefit (cost saved × executions) must exceed estimated maintenance cost (writes/h × per-entry cost) × 2.
- **Action** by mode: `recommend` → record recommendation (visible in GUI/API with `CREATE INDEX` statement); `auto` → create index `auto_<coll>_<shapehash8>` with `origin=auto` via normal online build job (I/O ≤ 10 % budget).
- **Lifecycle**: auto index unused for 7 days → dropped (audit event); dropped auto shape → 24 h cooldown; manual `ALTER INDEX x SET ORIGIN manual` promotes it (no auto-drop). Advisor never drops manual indexes, never creates unique/partial/FTS/vector/geo indexes.
- **Configuration**: `auto_index.mode` (cluster/db/collection), `min_executions`, `ratio_threshold`, `max_per_collection`, `idle_drop_after`, `cooldown`.

## 7. Map-reduce indexes
- **Definition**: `MAP` query (single source collection, `WHERE` + projection; may `UNWIND`; may emit 0..n rows per doc) and `REDUCE` (`GROUP BY` keys + aggregates).
- **Storage**: `/M/<index_id>/<group key>` → aggregate state `{count, sum…, min/max multisets?, hll?}`; plus reverse map `/M/<index_id>/~src/<_id>` → list of group keys + contributions emitted by that doc (needed to retract on update/delete).
- **min/max**: state holds the K=32 smallest/largest values with multiplicities plus total count; if retraction empties the top-K, the group is marked dirty and recomputed by scanning the reverse map for that group (secondary key `/M/<id>/~grp/<group>/<_id>` maintained for this purpose).
- **Pipeline**: rangefeed consumer per index (job), processes events in commit order per source key, applies deltas in transactions of ≤ 1000 events; maintains `indexed_up_to` = min resolved ts processed across source ranges.
- **Query**: `FROM INDEX shop.orders.sales_by_day WHERE day >= $d` → returns `{rows, staleness:{indexed_up_to, lag_ms, is_stale}}`; `OPTIONS (wait_non_stale='5s')` waits until `indexed_up_to ≥ query read ts` else `RGN-1024`.
- **Rebuild**: definition change → build v+1 from a snapshot scan + catch-up from rangefeed at snapshot ts; atomic swap when caught up.

## 8. Full-text indexes
- **Analyzer pipeline**: char filters (HTML strip optional) → tokenizer (`standard` = UAX#29 words; `whitespace`; `keyword`; `ngram(min,max)`; `edge_ngram(min,max)`; `cjk_bigram`) → token filters (lowercase, ASCII folding, stop words per language, stemmer (Snowball via `rust-stemmers`: en, it, de, fr, es, pt, nl), length filter 1..255 bytes).
- **Postings**: `/F/<idx>/<field>/<term>/<_id>` → `{tf: varint, positions: delta-varint[] (if positions enabled, default true)}`; per-doc field length `/F/<idx>/~len/<field>/<_id>` → u32; stats via merge operators: `/F/<idx>/~df/<field>/<term>` (doc freq), `/F/<idx>/~n/<field>` (doc count, total length).
- **Scoring**: BM25 `idf = ln(1 + (N − df + 0.5)/(df + 0.5))`, `score = idf · tf·(k1+1)/(tf + k1·(1 − b + b·len/avglen))`, k1 = 1.2, b = 0.75 (⚙ per index); field boosts multiply. In a sharded cluster statistics are global (merge-operator keys are global per index span; read at query snapshot) → consistent scores across ranges.
- **Query execution**: term postings iterators with WAND/Block-Max-WAND top-K (Block-max metadata: per 128-doc block max tf stored in `/F/<idx>/~bm/...`, Provisional), phrase matching with positions, prefix via term range scan (max 1024 expansions ⚙), fuzzy via Levenshtein automaton over term dictionary scan (`fst`-like traversal on sorted term keys, max 256 expansions).
- **Highlight**: re-analyze stored field text at query time; fragments of 150 chars, `<em>` tags (⚙).
- Long text: only first 1 MiB per field indexed (`truncated` flag in index stats).

## 9. Vector indexes
- **Parameters**: `dimensions` (1..4096, required), `metric` (`cosine` normalizes at insert, rejects zero vectors; `dot`; `euclidean`), `m` (16), `ef_construction` (200), `ef_search` default (64), `quantization` (`none`|`int8` scalar per-dimension min/max with rescoring of top `k × 4` using full precision), `memory_budget` share.
- **Structure**: per range (of the base collection) an HNSW graph over documents in that range; node ids are dense u32 local ids with mapping table to `_id`; vectors stored in contiguous `Vec<f32>`/`Vec<i8>` arenas; neighbor lists `m` (layer 0: `2m`).
- **Maintenance**: rangefeed from the leaseholder's own range (local, no network); insert/update = (tombstone old) + insert; delete = tombstone; repair job reconnects neighbors of tombstoned nodes when tombstones > 10 %; full rebuild when > 30 %.
- **Persistence**: snapshot every 10 min or 100k changes: `aux/vector/<range_id>/<index_id>.snap` (encrypted if EAR) with `as_of_ts`; at restart load snapshot + replay rangefeed from `as_of_ts` (needs MVCC history ≥ ts; if GC'd → rebuild from scan).
- **Lease changes**: new leaseholder builds/loads graph; until ready, queries for that range fall back to exact scan (correct, slower; `vector_index_warming` metric).
- **Query**: fan-out `vector_near(k, ef, filter)` to ranges (top `k` per range, `ef ≥ k`), filter evaluated during traversal (ACORN-style relaxed filtering: when filter selectivity < 1 %, switch to exact scan over filtered candidates via secondary index); gateway merges by distance. Results annotated with `{ann: true, index_lag_ms}`.
- **Exact mode**: MVCC scan at txn snapshot computing distances (SIMD), heap top-k.
- **Recall/perf targets**: NFR-PERF-012 (Target).

## 10. Geospatial indexes
- Geometry validation (`geo` crate + custom spherical checks): closed rings, ≥ 4 points, no self-intersection (rejected `RGN-1041`), coordinates in range, holes inside shell; polygon edges are geodesics.
- Indexing: S2 region coverer (min level 4, max level 30, max cells 8) for each geometry; points use leaf cell; entry per covering cell `/G/<idx>/<cell id>/<_id>`.
- Querying: covering of query region (max 16 cells) → index scans over cell id ranges (cell and its ancestors) → candidate set → exact predicate with S2 geometry ops (`s2` crate; missing ops implemented on top).
- `geo_near`: expanding annuli search (ring buffers by distance), returns ordered by great-circle distance (Earth radius 6 371 008.8 m), stops at `maxMeters` or `LIMIT`.
- 2D planar (non-spherical) coordinates: `CREATE GEO INDEX … WITH (crs = 'planar', bounds = [...])` (SHOULD, M7).

## 11. Tests
TC-IDX-001 index vs full-scan equivalence (randomized docs & queries), TC-IDX-002 online build under concurrent writes + checker, TC-IDX-003 unique enforcement under concurrent inserts (no duplicates ever committed), TC-IDX-004 multikey rules, TC-IDX-005 truncation, TC-IDX-006 hidden indexes, TC-IDX-007…025 per kind/options; TC-AIX-001…008 (qualification rules, guardrails, idle drop, cooldown); TC-MRI-001…010 (equivalence after quiescence, min/max retraction, rebuild swap, staleness wait); TC-FTS-001…015 (analyzers golden tests per language, BM25 vs reference, phrase/prefix/fuzzy, distributed score consistency); TC-VEC-001…012 (recall on SIFT1M/GloVe, exact == brute force, filtered search, snapshot restart, lease move fallback); TC-GEO-001…012 (brute-force equivalence, antimeridian, poles, invalid geometry).
