# Consistency Model

> Status: **Definitive**. Feature F14 (tunable consistency). Decisions ADR-007, ADR-011, ADR-026.

## 1. Default
| Operation | Default |
|---|---|
| Transactions | SERIALIZABLE |
| Single reads outside txn | `linearizable` |
| Writes | `majority` (Raft quorum durable before ack) |
| Change streams | ordered per key, resolved-timestamp checkpoints |

## 2. Read consistency levels

| Level | Served by | Guarantee | Latency | Failure behaviour |
|---|---|---|---|---|
| `linearizable` | leaseholder | Sees all writes acknowledged before the read began; real-time order | 1 hop to leaseholder | Unavailable without lease quorum |
| `snapshot(ts?)` | leaseholder, or any replica if `ts ≤ closed_ts` | Consistent view at `ts` (default: now). Historical: `AS OF SYSTEM TIME` | low | Fails `RGN-2007` if ts < GC threshold |
| `bounded_staleness(max_ms)` | nearest replica whose closed ts ≥ now − max_ms; falls back to leaseholder | Consistent snapshot no older than `max_ms` | local | If no replica fresh enough and leaseholder unreachable → `RGN-3007` |
| `follower(max_staleness_ms?)` | nearest replica | Consistent snapshot at the replica's closed ts (typ. 3 s stale); never sees uncommitted data | local | Available while any replica up |
| `session` | per above, chosen to satisfy token | Read-your-writes, monotonic reads, monotonic writes, writes-follow-reads within a session (causality token = max commit/read ts observed) | local when replica caught up, else leaseholder | — |

All levels return **consistent snapshots** (never partial transactions): follower reads are at closed timestamps, which are transaction-consistent.

### Per-operation read consistency as implemented (M10a lane RC; FR-CON-001, FR-CON-005; PD-767, PD-768)
Implemented in `rustegon-txn` `Txn::read_at` (`txn/ops.rs` `eval_read`), `rustegon-engine` `Transaction::read_at`, `CursorOptions::read_at`, `EmbeddedDb::{follower_read_ts, hlc_now, observe_timestamp}` (`embedded/consistency.rs`), `rustegon-server` `services::data::{choose_read_ts, DataPlane::read_timestamp, level_error}`, `services::causality`, `grpc::local_read`.
- **One timestamp per operation.** The gateway picks it; `F` is the smallest closed timestamp it applied over its own replicas. `follower` → `F`; `follower(max)` and `bounded_staleness(Δ)` → `max(F, now − Δ)`; `session` → `max(F, token)`; `snapshot(at)` → `at`; `linearizable` (and none) → the transaction's own start at the leaseholder. Without `F` (no closed timestamp applied here yet) `follower` falls back to `linearizable`. A single node keeps PD-053: one replica at its latest state meets every level but an explicit `snapshot(at)`.
- **Who serves each range.** A read-only transaction reading at a chosen timestamp reads a range from this node's replica when the closed timestamp that replica applied is at or above it (its state there is final, replication.md §5), lease or not; otherwise the leaseholder serves it at the same timestamp and registers it in its timestamp cache, so the ranges read either way form one snapshot. No uncertainty interval at a chosen timestamp. A replica refusing (e.g. clock fence) hands the read to the leaseholder.
- **`RGN-3007`** for `bounded_staleness` (and `follower(max)`) when no replica here is fresh enough and the leaseholder did not answer.
- **Transactions.** `Begin` of a read-only transaction takes the level and keeps its timestamp; a read-write transaction refuses every level but `linearizable` (`RGN-1001`). Statements inside a transaction ignore a per-operation level (§5).
- **gRPC in a store of one range.** The gateway forwards data-plane calls of a node without the lease to the leaseholder before reading them (PD-480); `Get`, `GetMany` and `Execute` outside a transaction at a replica level are read first and stay on the gateway, and so do `GetMore`/`KillCursor` on a cursor of the gateway. An explicit transaction begun at such a level still runs on the leaseholder. REST is never forwarded.
- **Causality tokens** (`rgn-causality-token`, PD-768): text `1.<wall_ns>.<logical>` (decimal; version 1), unsealed. A data request carrying one has it checked (malformed, or wall beyond the node's physical clock + `max_clock_offset`: `RGN-1001`, `field = rgn-causality-token`) and merged into the gateway's HLC before it runs, so its writes commit above it. Every data response returns the largest of the request's token and what the operation read or committed at (implicit operations: the commit timestamp, a read-only one's being its read timestamp; cursors: their snapshot; `Commit`: the commit timestamp); a call that noted nothing echoes the request's token. Drivers keep the largest token of a session (PD-069, PD-768) and send it.
- **Not yet**: "nearest replica" is this node only (a gateway without a replica of a range asks its leaseholder); `follower` in an explicit transaction begun through a gateway of a one-range store runs on the leaseholder; an idempotent retry answered from the record returns the request's token.

## 3. Write concerns

| Concern | Ack when | Applicability |
|---|---|---|
| `majority` (default) | Raft quorum durable + applied on leaseholder | all |
| `all` | additionally applied on all voters (bounded wait ⚙ 5 s, then `RGN-3006 WriteConcernTimeout` — the write **is committed**; the error is informational, `retryable=false`, `committed=true`) | all |
| `local_dc_majority` | quorum of local site (XDC active-active) | XDC collections |
| `sync_cross_dc` | local commit + applied at all XDC peers' frontier (bounded wait) | XDC collections |
| `async_cross_dc` | local commit only (default for XDC collections) | XDC collections |

There is deliberately **no** `w:1`/"leader only" concern (ADR-011).

**XDC concerns in M10a (ADR-049 point 8; TC-CON-008…012):** an *XDC collection* is a collection of a database flagged as the source of a stream. There `async_cross_dc` is accepted and is the default (the local commit, acknowledged before the target has it); `local_dc_majority` and `sync_cross_dc` are refused `RGN-1001` until M10b; on any other database every XDC concern is refused `RGN-1001`. A target database refuses user data writes (`RGN-2009`, `reason = xdc_target`) until failover.

### Write concern `all` as implemented (M10a lane WC; FR-CON-002, AC-CON-002, TC-CON-005; PD-769)
Implemented in `rustegon-raft::wire` (`AppliedReport`, peer wire version 3), `rustegon-cluster` `peer` (reports sent and received), `RaftStore::{take_applied_reports, note_applied_report, await_voters_applied}`, `Replica::await_voters`, `rustegon-txn` `RangeRequest::AwaitVoters`, `Txn::await_voters`, `rustegon-engine` `Transaction::set_write_concern_all`, `rustegon-server` `services::data::run_implicit`.
- **What `all` adds to `majority`.** The operation commits exactly as with `majority`; before the client is answered, every voter of every range the operation wrote has **applied** the transaction's entries on that range (not only logged them: Raft's match index says nothing about applying, PD-769).
- **How a leaseholder knows.** Each replica reports its applied index to every other voter of its range in an *applied report* peer frame (replication.md §2, kind 8), after each apply that moved it, at most one frame per peer every 20 ms. A receiver keeps the largest index reported per range and node, in memory (a restarted node learns again from the next reports; an applied index never goes down).
- **The wait.** After the commit the coordinator sends each range it wrote an `AwaitVoters` range request (protocol.md §11). The leaseholder takes its own applied index `i` — it applied the transaction's entries on that range before answering them, so `i` covers them — and answers once every voter of the membership it applied (itself included) reported an applied index `≥ i`. One deadline for the whole operation, **5 s** after the commit (`rustegon_txn::WRITE_CONCERN_ALL_TIMEOUT`; `txn.write_concern_all_timeout_ms` is not a configuration key yet, like the other `txn.*` settings).
- **Timeout.** Past the deadline, on any error of the wait, or toward a leaseholder of an older version (it refuses the request, `RGN-5002`), the operation answers **`RGN-3006 WriteConcernTimeout`** with `committed = true`, `retryable = false`, and its causality token: the write is committed and stays. A voter that is down, partitioned or a 0.3 node (no reports) therefore makes every `all` write wait 5 s and answer `RGN-3006`.
- **Where it applies.** Implicit writes of the data plane (`DocumentService` writes, `QueryService.Execute` of a statement that writes data — DDL runs transactions of its own and is not waited for —, history revert) and `Commit` of an explicit transaction begun with `write_concern = ALL`. A read-only operation has nothing to wait for. A statement inside a transaction ignores its own concern (§5: the transaction's, given at `Begin`, applies at `Commit`). A single node (one voter) answers at once: `all` = `majority` (PD-053).
- **Lost reports** (closed before the M10a exit): every second (50 rounds of 20 ms) the transport resends every replica's report, changed or not (`take_applied_reports(all)`), so a report dropped by a full peer queue or a broken connection is replaced within a second, well inside the 5 s wait.
- **Not yet**: reports are per range and node, iterated over every range of the store every 20 ms (fine for the ranges of today's stores, to be revisited with tens of thousands of ranges per node, M15).

## 4. Cassandra-style aliases
Accepted on wide-column statements and in drivers' `ConsistencyLevel` enum for familiarity:

| Alias | Read maps to | Write maps to |
|---|---|---|
| `ONE`, `LOCAL_ONE` | `follower` | `majority` (logged notice: stronger than requested) |
| `QUORUM` | `linearizable` | `majority` |
| `LOCAL_QUORUM` | `linearizable` (leaseholder; with home-region placement this is local) | `majority` |
| `EACH_QUORUM`, `ALL` | `linearizable` | `all` |
| `SERIAL`, `LOCAL_SERIAL` | `linearizable` within SERIALIZABLE txn | n/a |

### Aliases as implemented (M10a lane WC; FR-CON-003, AC-CON-003, TC-CON-004; PD-769)
- **REST.** The read consistency `level` (query parameter `consistency`, JSON `consistency.level`) also accepts `one`, `local_one`, `quorum`, `local_quorum`, `each_quorum`, `all`, `serial`, `local_serial`, in lowercase or uppercase (`LOCAL_QUORUM`; mixed case is refused like any unknown value). A read maps as the table: `one`/`local_one` → `follower` (no bound), the others → `linearizable`. On `Execute` and on `Begin` without an explicit `writeConcern`, `each_quorum` and `all` select the write concern `all`; an explicit `writeConcern` wins. `one`/`local_one` on a statement that writes is served with `majority` (stronger than requested; documented here, not logged per request, PD-769). `serial`/`local_serial` = `linearizable` (every transaction is SERIALIZABLE by default).
- **gRPC** keeps its enums (`ReadConsistencyLevel`, `WriteConcern`): the aliases are a client-side convenience.
- **Drivers.** Each driver's consistency enum (`ConsistencyLevel` or the language's equivalent) carries the five levels (`Linearizable`, `BoundedStaleness`, `Follower`, `Session`, `Snapshot(at)`) and the aliases; its connection string's existing keys accept them: `readConsistency=<level or alias>` and `writeConcern=majority|all` (keys and values case-insensitive, as before). An alias sets the read level of reads; as the client-wide `readConsistency`, `EACH_QUORUM`/`ALL` also make `all` the client's default write concern unless `writeConcern` is set. `Snapshot` reads at the session's causality token when the operation has a session, else now (PD-769 (6)). The session's causality token is kept as the **largest** token seen (by `(wall, logical)`), not the last one received (PD-768).
- **RGQL** `OPTIONS (consistency = …)` waits for the wide-column statements (M8b).

## 5. Interaction with transactions
- Inside an explicit transaction, reads are always at the transaction's snapshot; the read level can only be set for **read-only** transactions (`follower`/`bounded_staleness` allowed: the txn then runs at a closed timestamp with no TsCache registration).
- Read-write transactions always use leaseholder reads.

## 6. Clocks
- HLC with `max_clock_offset` (`cluster.max_clock_offset_ms` ⚙, 500 ms default). Requirement: NTP/chrony/PTP. Offset monitor shuts down nodes exceeding 80 % of the bound relative to a majority (DEC-034, PD-410; `rustegon-cluster::clock_offset`): every 1 s each node sends each peer a clock ping on the peer transport (frame kinds 4/5 of the peer envelope, v2 since PD-445, body *clock probe v1*: `version u8 ‖ origin_monotonic_ns u64 ‖ origin_wall_ns u64 ‖ peer_wall_ns u64`); the pong echoes it with the peer's physical clock at arrival. Offset = `peer_wall − (origin_wall + rtt/2)`, error bound `rtt/2`; a sample whose round trip exceeds half the bound is discarded, one older than 5 s no longer counts. A peer is *beyond* when `|offset| + error > 0.8 × max_clock_offset` (the error counts against the node); a node is out of bound when the peers beyond are a strict majority of the peers with a fresh sample (one bad peer of two is a minority; with a single peer measured both nodes stop). An out-of-bound node fences its store first (no lease read, proposal, lease acquisition or extension), logs `clock offset exceeded` at ERROR with every measurement, drains like a shutdown and exits with code 2. No setting disables it; `cluster.max_clock_offset_ms = 0` is refused in cluster mode (nothing could be measured). Metrics `rustegon_clock_offset_seconds{peer}`, `rustegon_clock_rtt_seconds{peer}`.
- **What rests on the bound** (M5, replication.md §4): the real-time order of reads served under a leader lease. Within the bound no two replicas serve a range at the same instant. Beyond it a leaseholder whose clock lags may serve a stale read (never an uncommitted or torn one) for as long as its clock says its lease is valid; serializability and durability do not depend on clocks.
- Uncertainty intervals: a read at ts *t* that sees a value at *t' ∈ (t, t + max_offset]* written by another node restarts at *t'* (only once per node thanks to observed timestamps; the window is also bounded by the start of the lease the read is served under, transaction-management.md §13.3, PD-510).
- **Applied commands advance the HLC** (M5 lane WR, PD-c; replication.md §2 "Raft replica"): every replica, leader or follower, merges the applied state's `max_ts` into the node's HLC on the apply path (and at open and snapshot install). A command's `ts` is drawn from the proposer's HLC after every timestamp its batch writes (versions, commit timestamp) was merged into it, so it is above all of them; a leader serves only after it applied an entry of its own term (PD-271), hence every acknowledged commit. Its next transaction therefore starts above every acknowledged commit timestamp whatever the skew of its physical clock, so a leader change keeps single-key operations linearizable without relying on `max_clock_offset`. Test: `fr_con_004_new_leader_with_a_lagging_clock_reads_the_acknowledged_write` (`crates/rustegon-engine/src/embedded/cluster.rs`, a one-hour skew).

## 7. Formal statements (for test oracles)
1. **Durability**: if a client receives a success for a write with concern ≠ async_cross_dc, every subsequent `linearizable` read (from any client) observes it or a later version.
2. **Linearizability** of single-key operations at level `linearizable` (checked by a WGL linearizability check, Porcupine's algorithm, on register workloads; DEC-034).
3. **Serializability** of transactions at SERIALIZABLE (checked by Elle: no G0, G1a/b/c, G2).
4. **Bounded staleness**: a `bounded_staleness(Δ)` read returns state at ts ≥ request_arrival − Δ − max_offset.
5. **Session guarantees**: for any session, reads with token τ observe all of the session's writes with ts ≤ τ.
6. **Convergence (XDC)**: after quiescence, all sites' documents are byte-identical modulo origin metadata.

## 8. Tests
TC-CON-001 WGL linearizability (Porcupine's algorithm, DEC-034), TC-CON-002 staleness bound checker, TC-CON-003 session guarantees with randomized replica routing, TC-CON-004 alias mapping, TC-CON-005 `all` timeout semantics (committed=true), TC-CON-006 follower reads never observe partial txns, TC-CON-007 uncertainty restarts with skewed clocks, TC-CON-008…012 XDC concerns.

Where they run (M10a lane RC): TC-CON-001 is the WGL check of `crates/rustegon-sim/tests/workload.rs` `tc_rep_001_rw_register_linearizable_under_leader_kills_with_failover` (and its negative control `tc_rep_001_wgl_rejects_stale_reads_elle_misses_on_workload_histories`); TC-CON-002 `bins/rustegond/tests/cluster.rs` `tc_con_002_staleness_bounds_and_follower_reads_without_a_quorum`; TC-CON-003 `tc_con_003_session_through_random_gateways_keeps_the_session_guarantees` (same file); TC-CON-006 `crates/rustegon-engine/src/embedded/cluster.rs` `tc_con_006_follower_reads_never_observe_a_partial_transaction_across_ranges`; TC-CON-007 `crates/rustegon-sim/tests/clock_skew.rs` `tc_txn_009_*` and `crates/rustegon-txn/tests/uncertainty.rs` `tc_txn_009_*`. Unit tests: `fr_con_001_*` (engine, server), `fr_con_005_*` (token form and bound). TC-CON-008…012: PD-772.
