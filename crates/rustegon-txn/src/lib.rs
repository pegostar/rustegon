// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Transaction coordinator: ACID transactions over a node's local ranges (M2, M6 wave 1;
//! transaction-management.md, specifications/transactions.md; FR-TXN-001/002/007/008). Reads,
//! scans and refreshes span ranges; a transaction whose writes are all in its anchor's range
//! commits in one phase, one writing in several ranges with parallel commit (`txn/parallel.rs`,
//! status recovery in `recovery.rs`; M6 wave 2, FR-TXN-004).
//!
//! # Design
//! - **[`TxnCoordinator`]** is the node-level half: HLC, clock, the registry of live
//!   transactions shared by every local range (a push finds its holder whatever range it met
//!   the intent on), statistics, and a [`RangeRouter`]. It hands out [`Txn`] handles, offers the
//!   single-key fast path and a retry helper ([`TxnCoordinator::run`]).
//! - **[`RangeEvaluator`]** is the per-range half (`range.rs`): the range latch, the
//!   [`ts_cache::TsCache`] and the per-key wait queues ([`lock_table`]) of one
//!   [`rustegon_mvcc::Replica`]. `TxnCoordinator::new` builds one over a single replica
//!   ([`SingleRange`]).
//! - **[`Txn`]** reads at its read timestamp (READ COMMITTED: per statement), writes intents
//!   with increasing sequence numbers (the first one with the `PENDING` record at the anchor
//!   key), supports savepoints via `ignored_seq_ranges`, restarts in a new epoch, and commits in
//!   one command that resolves every intent and deletes the record (1PC, `txn/commit.rs`).
//! - **Isolation** (§4.1): SERIALIZABLE refreshes its reads at commit when its timestamp moved;
//!   SNAPSHOT refuses writes to keys committed after its snapshot (first-committer-wins);
//!   READ COMMITTED re-evaluates read-modify-write statements on the latest committed value
//!   ([`Txn::update`]).
//! - **Clock uncertainty** (§1.1, §13.3; `uncertainty.rs`): with `TxnConfig::max_clock_offset`
//!   (cluster mode) a read that meets a committed version it cannot order against its own start
//!   restarts above it (READ COMMITTED: the statement runs again).
//! - **Conflicts** (§5): waiters queue per key, push expired or lower-priority holders, and run
//!   a local wait-for cycle check every wait slice (victim: lowest priority, then youngest,
//!   `RGN-2005`). Intents of transactions whose coordinator is gone are resolved through their
//!   persisted record (`conflict.rs`).
//! - **Limits** (§9, §11): maximum duration (`RGN-2003`), write-set keys and bytes
//!   (`RGN-2004`), idle heartbeat abort (`RGN-2002`, `timeout_pushed`).
//!
//! # Latching
//! The range latch is a reader-writer lock: reads (with their timestamp-cache registration) take
//! it shared; evaluating and proposing a write batch takes it exclusively, so the state a batch
//! is evaluated against cannot change before it applies (the `rustegon-mvcc` concurrency
//! contract). This serialises writes of the range, which is the M2 simplification; per-key
//! latches of the M3 concurrency manager replace it without changing the rules above. A commit
//! and a fast-path write are applied under the latch and wait for their log `fsync` after
//! releasing it (group commit, ADR-040); rollbacks, aborts by pushers and intent resolutions
//! still hold it across theirs. Because the range may then hold commits that are not durable
//! yet, every operation that read it waits for them before it returns (`settle.rs`;
//! [`settled`] makes that one wait per request).
//!
//! # Lock order
//! 1. a range latch — at most one at a time per thread, never held while waiting for another
//!    transaction (node-wide operations visit ranges one after the other);
//! 2. one transaction's state mutex (`registry::TxnShared`), never two at once;
//! 3. leaves: the registry map, the timestamp cache, the wait queues.
//!
//! The replica's own locks are below all of them (proposals are made under the latch;
//! `Replica::sync_through` is called with or without it, never with a state mutex held).
//! Condition-variable waits hold only the mutex they wait on.
//!
//! # Time
//! Timestamps come from the HLC; durations (liveness, maximum duration) from the injected
//! [`rustegon_sim_api::Clock`]'s monotonic time, so tests drive them deterministically.

pub mod admin;
pub mod config;
mod conflict;
mod coordinator;
pub mod deadlock;
pub mod error;
pub mod eval;
mod fault;
pub mod fragment;
mod gc;
mod latch;
pub mod load;
pub mod lock_table;
pub mod range;
pub mod read_set;
mod recovery;
pub mod registry;
pub mod schema_lease;
mod settle;
pub mod stats;
pub mod ts_cache;
mod txn;
mod uncertainty;
mod wire;

pub use admin::{IndexUse, KillOutcome, QueryInfo, TxnAdmin, TxnInfo};
pub use config::{
    AccessMode, Isolation, Priority, TxnConfig, TxnOptions, WRITE_CONCERN_ALL_TIMEOUT,
};
pub use conflict::OrphanStatus;
pub use coordinator::{CommitInfo, IMPLICIT_READ_ATTEMPTS, TxnCoordinator};
pub use deadlock::PROBE_LOST_POINT;
pub use error::{AbortReason, Result, TxnError};
pub use fault::FAULT_POINTS;
pub use gc::{MAX_DEFERRED_RESOLUTIONS, RecordGcStats};
pub use range::{
    DynamicRouter, LocalRange, NO_LEADER_ATTEMPTS, NO_LEADER_PAUSE, ROUTED_ATTEMPTS, Range,
    RangeEvaluator, RangeHandle, RangeLayout, RangeRouter, RangeSpan, RangeTransport, RoutedRange,
    SendError, SingleRange, StaticRouter,
};
pub use schema_lease::{
    DrainPeers, DueKeys, SCHEMA_LEASE, SchemaLeaseCache, decode_drained, encode_drain,
};
pub use settle::{in_settled_scope, request_deadline, settled, with_cancel, with_deadline};
pub use stats::{RestartReason, TxnStatsSnapshot};
pub use txn::{CommitDeadline, Txn, WriteFence};
pub use wire::RANGE_RPC_VERSION;
