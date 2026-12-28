# Testing Strategy

> Status: **Definitive**. Test IDs referenced from specifications (TC-…) are defined at suite level here; individual test functions carry the TC ID in their name or attribute (e.g. `#[test] fn tc_txn_006_three_cycle_deadlock()`), so the `Tests` column of traceability-matrix.md can be kept by searching test names (kept by hand; no `cargo xtask trace` tool, PD-154).

## 1. Test pyramid and gates

| Layer | Tooling | Runs | Gate |
|---|---|---|---|
| Unit (Rust) | `cargo nextest`, `proptest`, `insta` | every PR | must pass |
| Property/model-based | `proptest` with model (BTreeMap, reference interpreter) | every PR (short), nightly (long, 10× cases) | must pass |
| Deterministic simulation | `rustegon-sim` (seeded cluster simulation with faults) | PR: 200 seeds; nightly: 50 000 seeds; failing seeds stored as regressions | must pass |
| Integration (real processes) | `tests/integration` spawning `rustegond` (1 and 3 nodes) | every PR (subset), nightly (full) | must pass |
| Consistency checkers | Elle (via `elle-cli` jar or Rust port), Porcupine (Go tool invoked by harness) on histories. In `rustegon-sim` both kinds run in-process on every seed (`rustegon-sim::checker`): the Elle-style port, and at SERIALIZABLE a WGL linearizability check per register (Porcupine's algorithm; replication.md §10 "TC-REP-001 checkers"). It stands in for the Go tool (owner, DEC-034, closes PD-352) | nightly on 5-node cluster with nemesis; simulation: every PR | must pass |
| Chaos/resilience | chaos-testing.md | weekly + pre-release | no safety violation |
| Fuzzing | `cargo fuzz` targets (`fuzz/`, own workspace, nightly; how to run: `fuzz/README.md`): RGQL parser (`parse_statement`, `parse_script`, `roundtrip`, `ast_json` — M3), security parsers of the server (`scram_server`, `request_headers`, `rest_body`, `continuation_token`, `authorization`, `x509_identity` — M4, TC-SEC-010, PD-060), RDoc decoder, JSON decoder, protobuf handlers, SST reader, log record reader, SCRAM parser. Each target's checks also run on stable in nextest over seeds, mutations and committed reproducers (`fuzz/regressions/`) | nightly 1 h per target (OSS-Fuzz later) | no crash |
| Performance | `rustegon-bench` | nightly microbench (regression gate 5 %), weekly macro, pre-release full | targets tracked |
| Drivers | xUnit/JUnit + conformance suite + Testcontainers | every PR in driver dirs; nightly matrix | must pass |
| GUI | unit, component, Playwright e2e, axe | every PR in gui/; nightly full e2e | must pass |
| Packaging | VM/container install tests | nightly & release | must pass |
| Long-running | 7-day soak | pre-release | AC-REL-002 |

Coverage targets: NFR-MNT-002.

## 2. Backend Rust suites
| Suite | Scope (examples) |
|---|---|
| TC-STO-* | storage-engine §15 |
| TC-DOC-*, TC-WCL-*, TC-SCH-*, TC-TS-*, TC-TTL-*, TC-CNT-*, TC-REV-*, TC-CDC-* | data-model §12 |
| TC-QL-*, TC-AGG-*, TC-JOIN-* | query-language §15, query-engine §11 |
| TC-IDX-*, TC-AIX-*, TC-MRI-*, TC-FTS-*, TC-VEC-*, TC-GEO-* | indexing §11 |
| TC-ENG-* | database-engine §11 |
| TC-REP-* | replication §10 |
| TC-SHD-*, TC-MM-*, TC-MDC-* | distributed-architecture §11 |
| TC-SEC-*, TC-TLS-*, TC-EAR-* | security §11 |
| TC-BKP-* | backup-restore §9 |
| TC-API-* | protocol §10 |
| TC-OPS-* | observability, health, config, drain, debug bundle |
| TC-OPS-001 | config loader: precedence flag > env > file > default, unknown/invalid keys rejected |
| TC-OPS-002 | JSON log lines carry `ts, level, node_id, channel, msg, trace_id`; rotation daily (UTC) and by size; retention `max_files` |
| TC-OPS-003 | secret canaries absent from logs, config dumps and error messages; inline secrets rejected |
| TC-OPS-004 | `/metrics` is OpenMetrics text with every family of the milestone (M4 list: PD-059), per-route counts with bounded labels, authorized by `monitor` role or scrape API key only; certificate expiry exported by `rustegond` |
| TC-OPS-005 | `/health/live` 200 while serving; `/health/ready` 503 while starting, draining (graceful shutdown with drain delay, process level) or with an unhealthy store, 200 otherwise; no credentials read |
| TC-OPS-009 | `rustegon debug zip` (FR-OPS-006, AC-OPS-006, PD-781) against a node with encryption at rest, after statements, an API key and a failed login: the bundle holds every artifact of system-overview.md §7 "Diagnostics bundle" (`manifest.json` lists each with its outcome); no byte of any entry, decompressed, contains a canary (the admin password, the password of the failed login, the API key, the KEK hex); the logs entry is JSON lines and holds the node's start; an existing output file is never replaced. The privilege of `GET /diagnostics/logs` is checked by the REST privilege matrix (TC-SEC-001), backup credentials in settings by TC-OPS-003 |
| TC-BLK-*, TC-CMP-* | transactions spec §8, storage §15 |
| TC-CHAOS-* | chaos-testing.md |
| TC-INS-* | deployment docs |
| Regression | every fixed bug adds a test named `regression_<issue>` in the closest suite |

## 3. Deterministic simulation (ADR-029)
- One OS thread runs N simulated nodes; all I/O via sim implementations: `SimClock` (virtual time, per-node skew), `SimNetwork` (latency distributions, drops, reorder, duplication, partitions), `SimFs` (in-memory files with unsynced-data loss on crash, torn writes, ENOSPC, EIO, latency), `SimRng` (seeded).
- Workloads: register, bank, list-append, index-consistency, CDC-completeness, schema-change-under-load, splits/merges, rebalancing, XDC convergence.
- **Invariant checkers** run continuously: Raft safety (single leader per term, log matching), lease disjointness, MVCC timestamp monotonicity, applied state equality across replicas at equal indexes, index == base, no lost acknowledged writes, closed ts monotonic.
- Failure output: seed + minimal reproduction command `cargo run -p rustegon-sim -- --seed 0x… --workload bank`.
- **Multi-range cluster harness** (M6, PD-446 (a), PD-491; `rustegon-sim/src/workload/cluster.rs`): 3–5 nodes, each a `RaftStore` with one replica of every range of a static pre-split (1–200 ranges), on its own `SimFileSystem`; a seeded network with loss, delay (hence reorder), minority partitions that heal, leader transfers; power loss in every `CrashMode` and restart of a node between transactions. One thread, one seed → one history: every event is folded into a trace digest and `tc_txn_004_harness_is_deterministic_per_seed` runs a seed twice and compares digest, counters and history. Workload `multi-range` / `multi-range-faults` (`--nodes`, `--ranges`, `--keys`, `--txns`, `--cross-range`, `--crash-point NAME:K`): list-append on every range through the single-range coordinator of the range's leader; checked per range by Elle at the isolation's models, per key for lost / phantom writes, and for replica convergence. Today the transactions of one range run one after the other; `--cross-range` expects `RGN-2009 multi_range` from the node's routing until the distributed coordinator (wave 2) runs them. Campaign lines `multi-range-*` in `scripts/sim-campaign.sh`.
- **Fault points** (PD-490): `rustegon_sim_api::fault_point!("crate.area.moment", node)` in production code returns `Continue` unless a per-thread hook is installed (one relaxed atomic load otherwise). Each crate lists its points in `FAULT_POINTS` (`rustegon_cluster::FAULT_POINTS`: `cluster.apply.before_write`, `cluster.apply.after_write`, `cluster.propose.after_append`). The harness arms one point and crashes the node of its k-th hit (disk halted at once, its messages dropped, restarted before the next transaction); with faults the point and k are seeded, `--crash-point` fixes them. `tc_txn_004_every_cluster_fault_point_is_hit_and_survived` checks that every listed point is reachable and survived. With parallel commit (M6 wave 2, PD-501) `rustegon_txn::FAULT_POINTS` adds 32 points on `TxnConfig::fault_node` (35 in all): `rustegon-txn` `tests/parallel_commit.rs` crashes the store at each of them (TC-TXN-004), and with `--cross-range` the simulator arms them too and runs cross-range transactions through one coordinator over all ranges (PD-504).

## 4. Transaction and consistency tests
| ID | Test |
|---|---|
| TC-TXN-001 | Elle list-append & rw-register, SERIALIZABLE, with nemesis (partition, kill, pause, clock skew ≤ offset) |
| TC-TXN-002 | Bank: total balance invariant under concurrent transfers |
| TC-TXN-003 | Expected-anomaly tests: write skew blocked in SERIALIZABLE, observed in SNAPSHOT; non-repeatable read observed in READ COMMITTED |
| TC-TXN-004 | Fault point enumeration for parallel commit (≥ 30 points) in simulation |
| TC-TXN-005 | Concurrent status recovery of the same STAGING txn |
| TC-TXN-006 | Deadlock 2/3-cycles across ranges |
| TC-TXN-007 | Savepoints |
| TC-TXN-008 | Limits and timeouts |
| TC-TXN-009 | Clock skew injection within and beyond bound |
| TC-TXN-010 | Ambiguous commit resolution |
| TC-TXN-011…014 | Driver helper semantics, session binding, coordinator affinity |
| TC-TXN-015 | Txn listing/kill |
| TC-TXN-016…025 | Read refresh correctness (spans, condensation), uncertainty restarts, pipelined writes + read-your-writes |
| TC-TXN-026…030 | Interaction with splits/merges/lease transfers mid-transaction |
| TC-TXN-031…035 | Intent resolution & txn record GC, abandoned txns cleanup |
| TC-TXN-036…040 | Long-running reads vs GC (`RGN-2007`), historical reads, read-only follower txns |
| TC-CON-001…012 | consistency.md §8 |

## 5. Drivers
Shared **conformance suite** (`drivers/conformance/`, format and runner contract in its `README.md`): YAML test files `{description, setup?, tests: [{id, covers, requires?, setup: {collections, indexes, data, users}, operations: [{object, name, args, saveAs?, expect: result|error{code, exception, retryable, committed?}, match: exact|subset}], outcome}]}` validated by `schema/test.schema.json` and executed by runners in both drivers (TC-DRV-CONF-<CATEGORY>-NNN; categories `crud`, `query`, `cursor`, `bulk`, `txn`, `errors`, `schema`, `auth`, `client`). `model.yaml` lists every Driver Conceptual Model operation with status `r1` or `deferred(<milestone>)` (PD-069); AC-DRV-003 coverage = `r1` operations covered by a test passing on both drivers, and "identical results" = byte-identical normalised observations in the runners' `conformance-results.json`. Shared data files: RDoc codec vectors (`codec/`), builder → AST vectors (`ast/`, PD-070), error tables (`generated/`, PD-075), connection strings (`connstring.yaml`), retry scenarios (`retry.yaml`). The Rust gate keeps the suite consistent without the drivers: `rustegon-common` `driver_conformance` (schema, ids, coverage), `driver_tables` (error tables), `rustegon-doc` `driver_vectors`, `rustegon-server` `driver_ast` (generators fail on stale files; re-bless with `RGN_FIXTURES_BLESS=1`).
**Fault injection (PD-073).** The retry policy (retryable reads/writes, request-id reuse, backoff, RateLimited, re-authentication, `withTransaction` and RGN-2006 resolution) is tested against an **in-process fake gRPC server** per driver, scripted by `retry.yaml` (scenario = RPC → reply sequence, expected calls, delays and outcome); reconnect is tested by killing and restarting the real `rustegond` process on the same data directory. A server-side fault flag (`rustegond --test-faults`, not implemented) and toxiproxy network faults are later additions. Integration tests use the process fixture of PD-072 (`RUSTEGON_BIN_DIR`) until the M14a image enables Testcontainers.
Driver-specific: TC-DRV-NET-001…030 / TC-DRV-JAVA-001…030 (codecs property tests, mapping/source generator/annotation processor, async cancellation, pool behaviour, AOT/JPMS packaging, OTel).

## 6. Frontend
See angular-gui.md §5 (TC-GUI-001…040). Additional: contract tests ensuring generated API client matches committed OpenAPI.

## 7. Test data and environments
- Generators: `rustegon-bench::datagen` (documents with configurable shape/size, Zipfian keys, text corpora (Wikipedia abstracts subset), vectors (SIFT/GloVe downloads cached in CI artifact store), geo (OSM extract), time series (synthetic IoT)).
- Environments: CI runners (Linux x64/arm64, Windows), nightly 5-node cluster (VMs or k8s), REF-1N/3N/3R for benchmarks (performance-benchmarks.md).
- Test secrets generated per run; never committed.

## 8. Reporting
Nightly report (published artifact): pass/fail per suite, flaky list, coverage per crate, simulation seeds run, fuzz corpus growth, benchmark deltas; the `Tests` column of traceability-matrix.md is updated by hand when tests change (PD-154).
