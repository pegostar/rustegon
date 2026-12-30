# Transactions — Interface Specification

> Status: **Definitive**. Architecture & guarantees: [transaction-management.md](../architecture/transaction-management.md). This document specifies the client-visible contract shared by gRPC, REST, RGQL and both drivers.

## 1. Transaction kinds
| Kind | How | Notes |
|---|---|---|
| Implicit | any single statement/operation outside a txn | Same ACID guarantees; server may auto-retry (≤ 3) if no result was streamed yet |
| Single-request | `ExecuteBatch{statements[], txn: {isolation}}` or RGQL script `BEGIN … COMMIT` in one request | Server retries transparently on retryable errors (whole script is re-executed; scripts must be deterministic) |
| Interactive | `BeginTransaction` → operations with `txn_id` → `Commit`/`Rollback` | Client-driven; driver `withTransaction` retries the callback |

## 2. Options
```protobuf
message TxnOptions {
  Isolation isolation = 1;        // SERIALIZABLE (default) | SNAPSHOT | READ_COMMITTED
  bool read_only = 2;
  Priority priority = 3;          // NORMAL (default) | HIGH | LOW
  optional Timestamp as_of = 4;   // historical read-only txn
  optional ReadConsistency read_consistency = 5; // only for read_only: FOLLOWER | BOUNDED_STALENESS
  uint32 timeout_ms = 6;          // default 60000 (server max txn.max_duration)
  optional string label = 7;      // shown in SHOW TRANSACTIONS / GUI
}
```

## 3. Lifecycle and state machine (client view)
```mermaid
stateDiagram-v2
  [*] --> Active: Begin
  Active --> Active: read / write
  Active --> Committing: Commit
  Committing --> Committed: success
  Committing --> Unknown: RGN-2006 (ambiguous)
  Unknown --> Committed: TxnStatus = COMMITTED
  Unknown --> Aborted: TxnStatus = ABORTED
  Active --> Aborted: Rollback / timeout / RGN-2001 / RGN-2005 / killed
  Committing --> Aborted: RGN-2001 (refresh failed)
```
- After `Aborted`, every further operation with that `txn_id` returns `RGN-2002 TransactionAborted{reason}`.
- **Statement errors vs. aborting errors** (*Provisional (PD-049)*). Inside an interactive transaction every statement or document operation runs under a statement savepoint: a request error (parse/bind, validation, duplicate key, not found, `RGN-5005`/`RGN-5006` from the statement's own interrupt, a write in a read-only transaction, an unknown savepoint) rolls back that statement only and the transaction stays `Active`. A transaction error (`RGN-2001`, `RGN-2002` pushed/expired, `RGN-2003`, `RGN-2004`, `RGN-2005`, `RGN-2007`, `RGN-2008`, storage errors) is returned as is (with its `retryable` flag) and moves the transaction to `Aborted` at once (intents removed); the server never re-runs a client-driven transaction. `Aborted` reasons: `rollback`, `conflict`, `deadlock`, `timeout_pushed`, `max_duration`, `too_large`, `killed` (remote cancel / kill), `error` (other non-retryable failures). DDL, `BEGIN`, `COMMIT` and `ROLLBACK` statements are refused inside an interactive transaction (`RGN-1001`, statement error; DDL runs in its own transactions); `SAVEPOINT` / `ROLLBACK TO SAVEPOINT` / `RELEASE SAVEPOINT` work. `Commit` of a committed transaction returns the same result (FR-TXN-006); `Rollback` is idempotent; abandoning the handle rolls it back.
- **Liveness** (*Provisional (PD-049)*): a read-write transaction must show a sign of life (any operation, or `Heartbeat`) at least every `txn.liveness_timeout` (5 s) or it is aborted (`timeout_pushed`, retryable); `HeartbeatResponse.expires_in_ms` is the time left before that or before `min(timeout_ms, txn.max_duration)`, whichever is first. Read-only transactions hold no locks and are bounded by the maximum duration only. `Status` reports an expiry or a push without waiting for the client's next call. The transaction id travels as the canonical lowercase hyphenated UUID text (`BeginResponse.txn_id`, `rgn-txn-id`).
- A txn is bound to the session that started it; other sessions can't use its id (`RGN-4002`).
- The gateway node that began the txn is its coordinator; if the client's connection drops, the driver reconnects **to the same node** (`txn_affinity` metadata) for ≤ 5 s; if impossible, txn is lost → `RGN-2002{reason: coordinator_lost}` (retry whole txn).
- **Coordinator restart** (*Provisional (PD-121 option (a'), PD-123)*, single node): a transaction open when its node stopped without a graceful shutdown is decided by its persisted record. `Status` answers `COMMITTING` while the record's heartbeat is younger than `txn.liveness_timeout`, then `ABORTED` with reason `coordinator_lost` (the record is aborted durably by that call); `Commit` of it then fails with `RGN-2002{reason: coordinator_lost}` (retryable) and `Rollback` succeeds. A transaction without a record (it committed — a one-phase commit deletes its record —, rolled back, or never wrote) is `RGN-1030`, never `ABORTED`. After a restart the owner of a transaction is unknown: any authenticated principal may ask (PD-123). A graceful shutdown rolls open transactions back (their ids are then `RGN-1030`).

## 4. Errors & retry contract
| Code | Name | retryable | Client action |
|---|---|---|---|
| RGN-2001 | TransactionConflict | yes | restart txn (driver helper does it) |
| RGN-2002 | TransactionAborted | depends on `reason` | restart if `reason ∈ {conflict, deadlock, coordinator_lost, timeout_pushed}` |
| RGN-2003 | TransactionTimeout | no | reduce txn scope |
| RGN-2004 | TransactionTooLarge | no | split work / `atomic:false` bulk |
| RGN-2005 | DeadlockDetected | yes | restart |
| RGN-2006 | CommitOutcomeUnknown | special | call `TxnStatus(txn_id)` (idempotent, available for 24 h ⚙) |
| RGN-2007 | ReadTimestampTooOld | yes (new ts) | restart |
| RGN-2008 | WriteTooOld (READ COMMITTED statement retry exhausted) | yes | restart |
| RGN-2009 | PreconditionFailed (`_rev` mismatch) | no | reload and reapply |
| RGN-3002 | Unavailable | yes | backoff |

Every error carries `{code, name, message, retryable, committed?, details{…}, trace_id}`.

## 5. Driver helper semantics (normative for both drivers)
```
withTransaction(options, callback):
  deadline = now + options.maxRetryTime (default 120 s)
  loop:
    txn = begin(options)
    try:
      result = callback(txn)
      commit(txn)                         # on RGN-2006 → resolve via TxnStatus, never re-run blindly
      return result
    catch e if e.retryable and now < deadline:
      rollback(txn) (best effort); sleep(backoff(attempt)); continue
    catch e:
      rollback(txn) (best effort); throw e
```
Backoff: full jitter, base 10 ms, ×2, cap 1 s. The callback **must be idempotent with respect to external side effects** (documented in driver docs).

*Clarifications (Provisional, M11 conformance suite; proposed with the M11 driver PDs):* `e.retryable` is the `ErrorDetail.retryable` flag of the failure (for RGN-2002 the server sets it from the abort reason), not the catalog default; an exception thrown by the callback itself (not a Rustegon error) rolls back and propagates without retry. RGN-2006 on commit is resolved with `TxnStatus`: `COMMITTED` → return the result; `ABORTED` → the transaction definitely did not commit, so it is handled like a retryable error (re-run while `now < deadline`); `ACTIVE`/`COMMITTING`/`UNSPECIFIED` → poll `TxnStatus` with the same backoff until the deadline, then throw `CommitOutcomeUnknown` (never re-run while the outcome is unknown). In manual mode the driver never resolves on its own: `CommitOutcomeUnknownException` carries a `Resolve`/`resolve` helper. Scenarios: `drivers/conformance/retry.yaml` (rule R6).

## 6. Bulk writes
```protobuf
message BulkWriteRequest {             // as implemented in proto/rustegon/v1/document.proto (PD-272)
  string database = 1; string collection = 2;
  repeated BulkOperation operations = 3; // insert | replace | update | upsert | delete (by id)
  bool ordered = 4;
  optional string txn_id = 5;          // run inside an interactive txn (forces ATOMIC)
  WriteOptions options = 6; map<string, Value> params = 7;
  BulkAtomicMode atomic = 8;           // UNSPECIFIED = AUTO | ATOMIC | NON_ATOMIC
  uint32 chunk_size = 9;               // NON_ATOMIC only, 0 = 1000
}
```
*Provisional (PD-272):* `AUTO` is one transaction in which a failed operation is rolled back alone (statement savepoint) and reported in `errors` while the others commit together (the PD-053 behaviour); `ATOMIC` is all or nothing — the first failed operation fails the call (detail `index`) and nothing is written; `ordered` stops at the first failure in every mode. A bulk also needs the action of each operation kind it carries (`insert`, `update`, `delete`) besides `bulk_write`. REST: `POST …/bulk` `{atomic?: "auto"|"atomic"|"non_atomic", chunkSize?}`.
- `AUTO`: ATOMIC if within txn limits, else `RGN-2004` with hint to use `NON_ATOMIC` (never silently drops atomicity).
- `NON_ATOMIC`: chunks committed independently; the response lists the failed operations `{index, error}` (index in the request; the others succeeded or, after an `ordered` stop, were not attempted); `ordered=true` stops at first failed op (preceding chunks remain committed — explicitly documented). A chunk whose transaction fails (conflict after retries, RGN-2004) reports each of its operations with that error; a cancelled call (deadline) also reports every operation not attempted. A call that fails **as a whole** after at least one chunk committed (a storage failure: the request's final durability wait fails, ADR-040) answers `RGN-2006 CommitOutcomeUnknown` (PD-292), never an error that reads as "nothing written": the committed chunks may or may not be durable. Details: `chunks_committed` (chunk commits that returned before the failure — the first chunks in request order that did not fail), `chunks`, `chunk_size`, `cause` (the underlying error). The client re-reads the documents of those chunks, or retries with the same `rgn-request-id`, before resending; a whole-call failure before any chunk committed keeps its own code.
- Bulk import fast path: `ImportService.Import(stream)` / `rustegon import` → SST ingestion when the target span is empty, else NON_ATOMIC chunks; whole import visible only at the end when using ingestion (single ingest timestamp).

## 7. Observability
`SHOW TRANSACTIONS` / `GET /api/v1/transactions`: `{txn_id, label, user, node, isolation, status, start, duration_ms, read_ts, write_ts, keys_written, ranges, waiting_on}`; `KILL TRANSACTION`. Metrics in system-overview §7.

**Listing and killing (FR-TXN-010, AC-TXN-009; DEC-063, PD-800).**
- *What.* The explicit transactions still open on any member, each held by the node that began it (`node`). The implicit transaction of a single statement is not listed. `status` is `active` or `committing`; `ranges` counts the ranges its writes went to; `waiting_on` is the transaction whose lock it waits for.
- *Who.* A principal sees and kills its own transactions; `txn_kill` on `cluster` extends both to everyone's. The id of another principal's transaction answers `RGN-1030` without it, as an unknown one.
- *Kill.* The transaction is aborted with reason `killed` (not retryable) and its locks are released within 1 s, also while a statement of it runs or waits for a lock; its next call gets `RGN-2002`. The answer is `killed: true`, or `false` when its commit had already started or it had ended: a commit is never undone. Every kill is audited.
- *Members that do not answer* within 2 s are named: a warning of the RGQL result, `unreachable_nodes` of the RPC. A kill whose id no answering member holds is `RGN-3002` (retryable) while some member did not answer, `RGN-1030` otherwise.
- *Surfaces.* RGQL, `TransactionService.List` / `Kill` (one row `{txn_id, killed}` in RGQL), REST `GET /transactions` and `POST /transactions/{txn_id}/kill`. `label` is `BeginRequest.label`, at most 128 bytes.

## 8. Tests
TC-TXN-011 helper retry semantics (fault injection per error code), TC-TXN-012 RGN-2006 resolution, TC-TXN-013 session binding, TC-TXN-014 coordinator affinity reconnect, TC-BLK-001…008 (atomic all-or-nothing with crash injection, ordered/unordered semantics, chunk results, import ingestion visibility).
