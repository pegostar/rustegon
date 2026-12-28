# Acceptance Criteria

> Status: **Definitive**. Each criterion is objective and verifiable. "Auto" = verified by an automated test in CI (nightly or per-PR as stated in testing-strategy.md); "Bench" = verified by benchmark run on REF hardware; "Manual" = checklist executed per release. A requirement is accepted only when its AC passes (implementation-rules §2).

## Data model
| ID | Criterion | Verification |
|---|---|---|
| AC-DOC-001 | Every valid JSON / extended-JSON document (10⁶ generated cases incl. all types, unicode, edge numbers) round-trips JSON→RDoc→JSON to byte-equal canonical JSON and RDoc→RDoc canonical bytes. | Auto TC-DOC-001 |
| AC-DOC-002 | Documents of 16 MiB + 1 byte, depth 101, invalid field names produce exactly RGN-1002/1003/1004; 16 MiB and depth 100 succeed. | Auto TC-DOC-004 |
| AC-DOC-003 | Insert without `_id` returns generated objectId; updates trying to change `_id` fail with RGN-1001; 10⁶ concurrent inserts produce unique ids. | Auto TC-DOC-007 |
| AC-DOC-004 | `_rev`, `_createdAt`, `_updatedAt` are set by server on every write and rejected as user input (RGN-1004); `_expiresAt` writable. | Auto TC-DOC-008 |
| AC-DOC-005 | Every update operator of FR-DOC-006 matches the reference interpreter on 10⁵ generated cases. | Auto TC-DOC-009…012 |
| AC-WCL-001 | Rows of a partition are returned in clustering order (ASC/DESC per column) for 10⁴ randomized tables. | Auto TC-WCL-001 |
| AC-WCL-002 | Query without full partition key restriction and without usable index fails with RGN-1013 unless `allow_scan=true`. | Auto TC-WCL-004 |
| AC-WCL-003 | Cell timestamps exposed via `writetime()`; cell/row/range/partition deletes produce expected visibility (model-based test). | Auto TC-WCL-005…007 |
| AC-WCL-004 | Static column value is shared by all rows of a partition and survives row deletes. | Auto TC-WCL-008 |
| AC-SCH-001 | Insert into non-existing collection creates it (default) or fails RGN-1030 when disabled; documents with heterogeneous shapes coexist. | Auto TC-SCH-001 |
| AC-SCH-002 | Validator keywords pass the selected JSON-Schema-Test-Suite subset (100 %); failures report JSON pointer + keyword; `moderate`/`warn` semantics hold. | Auto TC-SCH-002…006 |

## Query
| ID | Criterion | Verification |
|---|---|---|
| AC-QL-001 | Every grammar production of query-language.md §3 has ≥ 1 golden test; all pass. | Auto TC-QL-001 (coverage script) |
| AC-QL-002 | Parser fuzzing ≥ 1 CPU-hour per RC: zero panics/timeouts; differential executor fuzzing 1 h: zero mismatches. | Auto (nightly) |
| AC-QL-003 | `parse(print(ast)) == ast` for 10⁵ generated ASTs; text and AST forms return identical results. | Auto TC-QL-003 |
| AC-QL-004 | Parameters of every type bind correctly; injection corpus (quotes, comments, operators in values) never changes query semantics. | Auto TC-QL-004 |
| AC-QL-005 | Syntax errors report correct line/column (golden corpus of 200 erroneous queries). | Auto TC-QL-005 |
| AC-QL-006 | EXPLAIN ANALYZE reports operators with estimated & actual rows, index used, timings; schema of output matches spec fixture. | Auto TC-QL-006 |
| AC-QL-007 | Cursors stream > 10⁶ results with bounded server memory (< 64 MiB per cursor); keyset tokens resume exactly (no duplicates/gaps) across gateway failover. | Auto TC-QL-007 |
| AC-QL-008 | Queries exceeding `maxTimeMs` fail with RGN-5006 within deadline + 50 ms; cancel stops fragments within 200 ms. | Auto TC-QL-008 |
| AC-IDX-001 | For 10⁶ random docs and 10⁴ random queries, results with indexes equal results with forced collection scan. | Auto TC-IDX-001 |
| AC-IDX-002 | Online index build under concurrent random writes yields index == base at random snapshot timestamps (checker), no write blocked > 100 ms by the build. | Auto TC-IDX-002 |
| AC-IDX-003 | Crash/abort at any point never leaves index entries without base data or vice versa (simulation). | Auto TC-IDX-003 |
| AC-IDX-004 | Index stats (entries, bytes, ops, last used) within 1 % of actual after workload. | Auto TC-IDX-007 |
| AC-IDX-005 | 65th index creation fails RGN-1023. | Auto TC-IDX-008 |
| AC-IDX-006 | Hidden index is maintained (equivalence check) and never chosen by planner unless forced. | Auto TC-IDX-006 |
| AC-AIX-001 | In mode `auto`, after 50 qualifying executions within 1 h an index with ESR order is built and subsequent plans use it. | Auto TC-AIX-001 |
| AC-AIX-002 | Query shapes are normalized (literals removed) and stats recorded for 100 % of executed queries. | Auto TC-AIX-002 |
| AC-AIX-003 | Guardrails: never > 10 auto indexes/collection; idle auto index dropped after configured time; cooldown prevents re-creation; no unique auto index; build I/O ≤ 10 % budget. | Auto TC-AIX-003…007 |
| AC-AIX-004 | Modes off/recommend/auto honoured at cluster, db and collection level with correct precedence. | Auto TC-AIX-008 |
| AC-MRI-001 | After quiescence, map-reduce index equals on-the-fly aggregation for 10³ randomized workloads incl. updates/deletes (min/max retraction). | Auto TC-MRI-001…004 |
| AC-MRI-002 | Results include staleness; `wait_non_stale` returns results with `indexed_up_to ≥ read_ts` or RGN-1024 on timeout. | Auto TC-MRI-005 |
| AC-AGG-001 | Differential testing: 10⁴ generated pipelines over random data match the reference interpreter. | Auto TC-AGG-001 |
| AC-AGG-002 | Stage exceeding 100 MiB fails RGN-5004 without `allow_disk_use`, and succeeds with identical results with it. | Auto TC-AGG-010 |
| AC-AGG-003 | EXPLAIN of sharded aggregation shows pushdown of match/project/partial group/top-K; results equal 1-range execution. | Auto TC-AGG-020 |
| AC-JOIN-001 | LOOKUP/INCLUDE/load semantics (incl. missing targets, arrays of ids, self joins) match spec examples and reference interpreter. | Auto TC-JOIN-001…006 |
| AC-JOIN-002 | Planner picks INL join when foreign index exists and selectivity is high, hash join otherwise (plan golden tests). | Auto TC-JOIN-007 |
| AC-FTS-001 | BM25 scores equal reference implementation within 1e-6 on test corpus; boolean/phrase/prefix/fuzzy/boost queries return expected sets. | Auto TC-FTS-001…008 |
| AC-FTS-002 | Analyzer golden tests pass for all analyzers and 7 languages. | Auto TC-FTS-009 |
| AC-FTS-003 | FTS results inside a transaction reflect the transaction's own writes and snapshot (transactional consistency checker). | Auto TC-FTS-010 |
| AC-VEC-001 | recall@10 ≥ 0.95 at ef=64 on SIFT-1M and GloVe-100 (measured, results file). | Bench BM-VEC-01 |
| AC-VEC-002 | `exact=true` results equal brute force for 10³ random queries; `k`, `ef`, filters honoured. | Auto TC-VEC-002…005 |
| AC-VEC-003 | ANN lag metric exposed and p99 ≤ 1 s under BM-VEC-02 write load (Target, measured). | Bench + Auto TC-VEC-006 |
| AC-VEC-004 | RRF hybrid ranking equals reference formula on fixtures. | Auto TC-VEC-010 |
| AC-GEO-001 | Geo predicates equal brute-force evaluation on 10⁵ random geometries incl. antimeridian/poles. | Auto TC-GEO-001…008 |
| AC-GEO-002 | Invalid geometries rejected with RGN-1041 (corpus of 50 invalid cases). | Auto TC-GEO-009 |

## Transactions and consistency
| ID | Criterion | Verification |
|---|---|---|
| AC-TXN-001 | Elle (list-append, rw-register) on 5-node cluster with nemesis (partitions, kills, clock skew ≤ max offset, pauses) for 1 h: zero G0/G1/G2 anomalies at SERIALIZABLE; only documented anomalies at SNAPSHOT/RC. | Auto (nightly) TC-TXN-001 |
| AC-TXN-002 | Simulation with crash injection at every enumerated commit-protocol fault point (≥ 10⁴ seeds): atomicity invariant (all-or-nothing visibility) holds. | Auto TC-TXN-004/005 |
| AC-TXN-003 | Single statements outside explicit txns are atomic and isolated (bank test without explicit txns using multi-doc statements). | Auto TC-TXN-002 |
| AC-TXN-004 | `withTransaction` retries exactly on retryable codes, respects deadline and backoff (both drivers). | Auto TC-TXN-011, TC-DRV-CONF |
| AC-TXN-005 | On injected commit ambiguity, TxnStatus never returns a wrong outcome; it returns the true one whenever the transaction record still exists, and `RGN-1030` (unknown) once it is gone (PD-121, DEC-059). | Auto TC-TXN-010/012 |
| AC-TXN-006 | Limits enforced: duration, idle heartbeat, write size/keys with documented error codes. | Auto TC-TXN-008 |
| AC-TXN-007 | 2- and 3-cycle deadlocks across ranges detected and one victim aborted within 1 s (p99 over 1000 runs). | Auto TC-TXN-006 |
| AC-TXN-008 | Savepoint rollback discards exactly the writes after the savepoint. | Auto TC-TXN-007 |
| AC-TXN-009 | Active txns listed with spec fields; kill aborts within 1 s. | Auto TC-TXN-015 |
| AC-CON-001 | WGL linearizability check (Porcupine's algorithm, DEC-034): linearizable reads/writes on registers under faults; bounded-staleness and follower reads respect bounds and transaction consistency. | Auto TC-CON-001/002/006 |
| AC-CON-002 | Write concern `majority`/`all` semantics incl. RGN-3006 with `committed=true`. | Auto TC-CON-005 |
| AC-CON-003 | Cassandra aliases map exactly as consistency.md §4. | Auto TC-CON-004 |
| AC-CON-004 | Killing the leader immediately after ack never loses the write (10⁴ trials). | Auto TC-REP-002 |
| AC-CON-005 | Session guarantees hold with randomized replica routing. | Auto TC-CON-003 |

## Distribution
| ID | Criterion | Verification |
|---|---|---|
| AC-REP-001 | No acknowledged write lost when killing any minority of replicas (and their disks for RF ≥ 3, one at a time) under load (Jepsen register + bank). | Auto TC-REP-002 |
| AC-REP-002 | After a node is dead for `time_until_store_dead`, under-replicated ranges return to full RF within 30 min for 100 GiB per node (Target). | Auto (nightly) TC-REP-011 |
| AC-REP-003 | Lag metrics exist per range/node and match injected delays within 10 %. | Auto TC-REP-010 |
| AC-REP-004 | Leader kill → first successful write p99 ≤ 4.5 s (Target, FR bound 10 s). | Bench BM-FAIL-01 |
| AC-MM-001 | XDC active-active with randomized concurrent conflicting writes: all sites converge (byte-equal) after quiescence for each policy. | Auto TC-MM-001…006 |
| AC-MM-002 | Every node accepts reads/writes for keys whose leaseholder is elsewhere (routing test on all node pairs). | Auto TC-MM-007 |
| AC-MM-003 | Lease counts per node within mean ± 20 % at steady state. | Auto TC-MM-008 |
| AC-SHD-001 | Adding/removing nodes rebalances replica counts within ± 10 % of mean; no range unavailable > 5 s. | Auto TC-SHD-005 |
| AC-SHD-002 | Size and load splits/merges trigger per thresholds; data correct across splits (checker). | Auto TC-SHD-001…004 |
| AC-SHD-003 | Hashed and range shard keys distribute sequential inserts as specified (hashed: no range > 2× mean load). | Auto TC-SHD-006 |
| AC-MDC-001 | Replicas spread across localities per constraints (diversity score maximal). | Auto TC-MDC-001 |
| AC-MDC-002 | Region-survival database keeps serving writes after a full region kill (3-region netem). | Auto TC-MDC-002 |
| AC-MDC-003 | Home-region leaseholders pinned; local-region reads/writes avoid WAN for that region (latency check). | Auto TC-MDC-003 |
| AC-MDC-004 | XDC RPO metric equals measured lag; failover produces consistent cut at reported ts. | Auto TC-MDC-005/006 |

## Lifecycle and special types
| ID | Criterion | Verification |
|---|---|---|
| AC-CDC-001 | Every committed change appears in the stream; after dedup by (key, commitTs) exactly once, ordered per key; nothing appears that was not committed. | Auto TC-CDC-001 |
| AC-CDC-002 | Event schema matches data-model §9 fixtures incl. pre/post images. | Auto TC-CDC-002 |
| AC-CDC-003 | Resume from any token within retention yields no gaps; expired token → RGN-1032. | Auto TC-CDC-003 |
| AC-CDC-004 | Resolved events at least every 1 s; no event with ts ≤ resolved after it. | Auto TC-CDC-004 |
| AC-CDC-005 | Data subscriptions: acked batches never redelivered, unacked redelivered after timeout, worker failover. | Auto TC-CDC-005…008 |
| AC-CDC-006 | Kafka/webhook sinks deliver at-least-once with ordering per key. | Auto TC-CDC-012 |
| AC-TTL-001 | No expired item visible to reads with ts > expiry; physical deletion within `ttl.max_lag_secs` under BM-TTL-01 load; CDC emits ttl deletes. | Auto TC-TTL-001…013 |
| AC-TS-001 | Compression ratio vs plain documents measured and reported on IoT reference dataset (Target ≥ 5×). | Bench BM-TS-01 |
| AC-TS-002 | Bucket encoding round-trips all values; out-of-order inserts correct. | Auto TC-TS-001…004 |
| AC-TS-003 | Time functions match reference implementations on fixtures. | Auto TC-TS-005…007 |
| AC-TS-004 | Continuous aggregates and retention produce expected results. | Auto TC-TS-008…010 |
| AC-CNT-001 | N=64 clients × M=10⁴ concurrent increments ⇒ exact final value, zero aborts caused by increments. | Auto TC-CNT-001 |
| AC-CNT-002 | Active-active counters converge to Σ of all increments across sites. | Auto TC-CNT-005 |
| AC-REV-001 | Revision config honoured (max, max age, purge on delete) under random workloads. | Auto TC-REV-001…004 |
| AC-REV-002 | Revisions list/get/revert/bin APIs match spec; revert creates new version. | Auto TC-REV-005…008 |
| AC-BLK-001 | Atomic bulk all-or-nothing under crash injection; non-atomic per-op results correct; ordered stops at first error. | Auto TC-BLK-001…005 |
| AC-BLK-002 | SST import fast path data equals batched path; ≥ NFR-PERF-009 Target measured. | Auto TC-BLK-006 + Bench BM-BLK-02 |
| AC-CMP-001 | All codecs round-trip; incompressible blocks stored raw; ratio/CPU reported. | Auto TC-CMP-001…005 |
| AC-CMP-002 | (1.x, DEC-059) Raft log compression and gRPC compression negotiated and interoperable. | Auto TC-CMP-005 |

## Security
| ID | Criterion | Verification |
|---|---|---|
| AC-EAR-001 | With EAR enabled, scanning all files of a store (SST, logs, manifest, spill, vector snapshots, checkpoints, backups) finds none of 10⁴ plaintext canaries. | Auto TC-EAR-001 |
| AC-EAR-002 | Each KEK provider wraps/unwraps; unavailable key → node refuses start with RGN-4006. | Auto TC-EAR-002…005 |
| AC-EAR-003 | KEK rotation online with no data rewrite and no downtime. | Auto TC-EAR-006 |
| AC-TLS-001 | With `security.tls = true` (and always in cluster mode, which refuses `false`): port scan shows no plain TCP listener; a default single node is plain text (ADR-034); TLS < 1.2 rejected; peers without cluster-CA cert rejected; certificates outside their validity rejected (TC-TLS-006, PD-060). | Auto TC-TLS-001…003, 006 |
| AC-TLS-002 | `rustegon init` produces working CA/node certs. | Auto TC-TLS-004 |
| AC-TLS-003 | Certificate replacement takes effect without restart within 1 min. | Auto TC-TLS-005 |
| AC-SEC-001 | Privilege matrix: for every endpoint, requests lacking the required privilege are denied (RGN-4002) and allowed with it. | Auto TC-SEC-001 |
| AC-SEC-002 | SCRAM test vectors, channel binding, X.509 mapping, API keys work; wrong credentials fail generically. | Auto TC-SEC-002, 011, 012 |
| AC-SEC-003 | Fresh install has no usable credentials before init; init requires/generates admin secret. Exception (ADR-036): the turnkey packages' `admin`/`admin` account is flagged must-change, refused for every other operation until changed, and the node refuses non-loopback listeners while it is unchanged; the password is never logged; the console forces the change. | Auto TC-SEC-003; turnkey TC-SEC-021…024 |
| AC-SEC-004 | All event types of security.md §4 produce audit entries with required fields. | Auto TC-SEC-004 |
| AC-SEC-005 | Rate limits enforced with RGN-4003 and `retryAfterMs`. | Auto TC-SEC-005 |
| AC-SEC-006 | Lockout after configured failures; unlock by admin; lockout expiry. | Auto TC-SEC-006 |

## Backup
| ID | Criterion | Verification |
|---|---|---|
| AC-BKP-001 | Backup under write load restored (cluster/db/collection, same or other cluster) equals source at backup ts (per-collection checksums). | Auto TC-BKP-001…003 |
| AC-BKP-002 | PITR to random ts within window equals source state at ts. | Auto TC-BKP-004 |
| AC-BKP-003 | Local snapshot creation is O(metadata) and restore from it yields consistent store. | Auto TC-BKP-005 |
| AC-BKP-004 | All destinations pass backup/restore tests (MinIO, Azurite, fake-gcs, local). | Auto TC-BKP-006…009 |
| AC-BKP-005 | Verify detects corrupted/missing backup files; schedules run at cron times and apply retention. | Auto TC-BKP-010…012 |
| AC-BKP-006 | `rustegon dump` under write load followed by `rustegon restore` into an empty server yields documents, collection options, validators and index definitions equal to the source at the dump timestamp (per-collection checksums). | Auto TC-BKP-013 |

## Interfaces, GUI, installation, operations
| ID | Criterion | Verification |
|---|---|---|
| AC-API-001 | Every data and security/backup administration operation reachable via gRPC; cluster and node administration via REST (1.0, DEC-059); golden fixtures pass for both. | Auto TC-API-003 |
| AC-API-002 | OpenAPI document complete (every REST route documented) and REST/gRPC parity tests pass. | Auto TC-API-002, 006 |
| AC-API-003 | `buf breaking` and `oasdiff` clean vs last release; cross-version matrix passes. | Auto TC-API-001, 004 |
| AC-DRV-001 | .NET driver passes conformance suite on net10.0; docs/package validation clean. | Auto |
| AC-DRV-002 | Java driver passes conformance suite on JDK 21/25; javadoc/central validation clean. | Auto |
| AC-DRV-003 | Conformance suite covers 100 % of Driver Conceptual Model operations; both drivers identical results. | Auto (coverage report) |
| AC-DRV-004 | Node.js driver passes the conformance suite (Node ≥ 20) with results identical to .NET and Java (`driver_results.rs`); lint and typecheck clean. | Auto |
| AC-DRV-005 | Rust driver passes the conformance suite with results identical to .NET and Java (AC-DRV-003 report); `cargo fmt`, `clippy -D warnings` and `cargo deny` (root `deny.toml`) clean; no dependency on a server crate. | Auto |
| AC-DRV-006 | Python driver passes the conformance suite with results identical to .NET and Java (AC-DRV-003 report); ruff and mypy --strict clean; generated sources current. | Auto |
| AC-DRV-007 | Go driver passes the conformance suite with results identical to .NET and Java (AC-DRV-003 report); gofmt/go vet clean; generated code reproducible. | Auto |
| AC-GUI-001 | Route→endpoint coverage map shows every admin REST operation reachable from the GUI; e2e journeys pass. | Auto TC-GUI-* |
| AC-GUI-002 | axe: zero critical/serious on all routes (light/dark); keyboard journeys pass; Lighthouse a11y ≥ 95. | Auto + Manual NVDA checklist |
| AC-INS-001 | MSI installs, registers service, starts, upgrades N→N+1 preserving data/config, uninstalls (data kept unless chosen) on Windows Server 2019/2022/2025. | Auto TC-INS-001…003 (VM pipeline); dev-build turnkey MSI (PD-200, ADR-036, PD-206…PD-209): TC-INS-011, TC-INS-014 (service mode), TC-INS-015 (service, custom action, ACL, shortcut tables); real install: manual owner check `scripts/msi-smoke.ps1` |
| AC-INS-002 | DEB/RPM install/upgrade/remove on Ubuntu 22.04/24.04, Debian 12, RHEL 9 (Rocky): systemd unit active, logs in journald + file. | Auto TC-INS-004…006; container variant for the dev-build turnkey packages (PD-201, PD-203, ADR-036, PD-220…PD-222): TC-INS-004, TC-INS-005, TC-INS-013, TC-INS-016; real systemd (Ubuntu 24.04 container, systemd PID 1): TC-INS-017 |
| AC-INS-003 | Docker image runs as non-root, healthcheck passes; single-node and 3-node compose examples pass smoke tests. | Auto TC-INS-007/008 |
| AC-INS-004 | Scripted walk-through: install → init → GUI login in ≤ 10 min (NFR-USE-001). | Auto TC-INS-009 + Manual |
| AC-OPS-001 | `/metrics` exposes all mandatory families; OTLP traces span gateway→fragments. | Auto TC-OPS-004 |
| AC-OPS-002 | JSON logs with required fields, rotation, no secrets (canary scan). | Auto TC-OPS-001…003 |
| AC-OPS-003 | `/health/live` and `/health/ready` reflect state (draining/unhealthy store → ready 503). | Auto TC-OPS-005 |
| AC-OPS-004 | Rolling upgrade N→N+1 of 5-node cluster under load: zero failed client ops beyond retryable ones handled by drivers; finalize and rollback-before-finalize work. | Auto TC-ENG-005/006 |
| AC-OPS-005 | Drain moves all leases in ≤ 60 s; decommission empties node without under-replication. | Auto TC-OPS-007/008 |
| AC-OPS-006 | Debug bundle contains listed artifacts with secrets redacted (canary scan). | Auto TC-OPS-009 |
| AC-PERF-001 | All NFR-PERF targets measured on REF environments with results files; each miss has a documented analysis and an accepted release decision. | Bench (M15) |
| AC-REL-001 | Chaos campaign (chaos-testing.md §3) completes with zero safety violations. | Auto (weekly) |
| AC-REL-002 | 7-day soak on REF-3N at 50 % load: no memory growth > 5 %, no error-rate increase, p99 within 20 % of day 1. | Auto (pre-release) |
| AC-REL-003 | Disk-full, corruption and fsync-failure scenarios behave per storage-engine §13 (no data corruption). | Auto TC-CHAOS-010…014 |
