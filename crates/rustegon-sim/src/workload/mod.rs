// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Simulation workloads (ADR-029, testing-strategy.md §3) driving the M2 single-range
//! transaction coordinator (`rustegon-txn`) on the Raft-less `LocalReplica` of
//! `rustegon-cluster`, on the simulated file system.
//!
//! - [`register`]: Elle rw-register (TC-TXN-001; FR-TXN-001/002), with or without seeded
//!   faults (crash points, power cuts in every [`crate::CrashMode`], `EIO`, process restarts,
//!   client pauses, transaction timeouts). The history is verified by [`crate::checker`] and
//!   durability/atomicity are checked after every reopen.
//! - [`index_build`]: an online index build (FR-IDX-003, TC-IDX-002/003) interleaved with
//!   writes, cancellations and clean restarts on the embedded API; the final index is checked
//!   against the documents.
//! - [`multi_range`]: list-append on every range of a static pre-split over a 3–5 node
//!   [`cluster`] (PD-446 (a), PD-490), with network faults, leader transfers, node restarts and
//!   fault-point crashes; checked per range (Elle, no lost or phantom write) and for replica
//!   convergence.
//! - [`clock_skew`]: three nodes with skewed clocks within `max_clock_offset`, a write
//!   acknowledged while the next leaseholder is cut off, a transaction begun there afterwards
//!   and read after the lease moved (TC-TXN-009; read uncertainty intervals, PD-452).
//! - [`deadlock`]: wait-for cycles of 2 and 3 transactions across three ranges and three
//!   coordinators, with probe loss, lease moves and victim coordinator crashes (TC-TXN-006,
//!   AC-TXN-007, PD-564); one victim per cycle within 1 s, Elle on the whole history. Its
//!   members are OS threads (blocking waits), so it is not deterministic (see its docs).
//!
//! # Determinism
//! A run is a pure function of its seed: all clients are driven from **one OS thread**, by a
//! seeded scheduler that interleaves their operations one at a time; time is the virtual
//! [`clock::SimClock`]; random choices (including the coordinator's transaction ids) come from
//! seeded [`rng::SimRng`] streams; background maintenance (flush, compaction, log purge) runs at
//! fixed steps instead of on a thread; and faults come from the same seed. The coordinator's
//! blocking waits are the one thing a single thread cannot interleave, so the scheduler only
//! runs an operation that will not wait for another client (see `register::Driver`), except
//! when every client is blocked, where the stalling clock bounds the wait. A failure prints
//! the seed and the command that reproduces it.
//!
//! Not yet covered: transactions across ranges (wave 2 of M6; `multi_range` checks that they
//! are refused until then).

pub mod clock;
pub mod clock_skew;
pub mod cluster;
pub mod deadlock;
pub mod index_build;
pub mod multi_range;
pub mod register;
pub mod rng;
pub mod schema;
mod store;

pub use clock_skew::{ClockSkewConfig, ClockSkewFailure, ClockSkewStats, run_clock_skew};
pub use deadlock::{DeadlockConfig, DeadlockFailure, DeadlockStats, run_deadlock};
pub use index_build::{IndexBuildConfig, IndexBuildFailure, IndexBuildReport, run_index_build};
pub use multi_range::{
    MultiRangeConfig, MultiRangeFailure, MultiRangeReport, MultiRangeStats, check_history,
    run_multi_range,
};
pub use register::{
    Failure, FailureKind, RegisterConfig, RunReport, RunStats, models, run_rw_register,
};
use rustegon_txn::Isolation;

/// Every isolation level, strongest first.
pub const ISOLATIONS: [Isolation; 3] = [
    Isolation::Serializable,
    Isolation::Snapshot,
    Isolation::ReadCommitted,
];

/// The CLI name of an isolation level.
#[must_use]
pub fn isolation_name(isolation: Isolation) -> &'static str {
    match isolation {
        Isolation::Serializable => "serializable",
        Isolation::Snapshot => "snapshot",
        Isolation::ReadCommitted => "read-committed",
    }
}

/// Parses a CLI isolation name (see [`isolation_name`]).
#[must_use]
pub fn parse_isolation(name: &str) -> Option<Isolation> {
    ISOLATIONS.into_iter().find(|&i| isolation_name(i) == name)
}
