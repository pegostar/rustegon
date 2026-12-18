// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The fault points of the transaction layer (`rustegon_sim_api::fault`, PD-490, PD-501;
//! TC-TXN-004): every step of the commit protocols, of status recovery and of intent
//! resolution where a crash of the coordinator's node leaves a distinct durable state.
//!
//! A point hit on node `TxnConfig::fault_node` that the harness crashes makes the call site
//! stop at once and return [`crashed`]'s error, as its next I/O on the halted disk would; the
//! coordinator does nothing more for that operation (no cleanup: a dead node cleans nothing).

use rustegon_common::{Error, ErrorCode};
use rustegon_mvcc::ReplicaError;
use rustegon_sim_api::fault_point;

/// Every fault point of this crate, for harnesses that enumerate them.
pub const FAULT_POINTS: &[&str] = &[
    // Pipelined writes: an intent (with the PENDING record for the first) and its proposal.
    "txn.write.before_intent",
    "txn.write.after_intent",
    // One-phase commit.
    "txn.commit1pc.before_propose",
    "txn.commit1pc.after_propose",
    "txn.commit1pc.after_sync",
    // Parallel commit (`txn/parallel.rs`).
    "txn.pc.after_refresh",
    "txn.pc.after_verify",
    "txn.pc.before_staging",
    "txn.pc.after_staging",
    "txn.pc.before_prove",
    "txn.pc.after_prove",
    "txn.pc.implicitly_committed",
    "txn.pc.before_explicit_commit",
    "txn.pc.after_explicit_commit",
    "txn.pc.before_resolve",
    "txn.pc.after_resolve",
    "txn.pc.before_resolve_anchor",
    "txn.pc.after_resolve_anchor",
    // Rollback and cleanup of an aborted transaction, one range at a time.
    "txn.rollback.before_range",
    "txn.rollback.after_range",
    // Persisted heartbeat.
    "txn.heartbeat.before_persist",
    // Status recovery of a STAGING record (`recovery.rs`).
    "txn.recover.start",
    "txn.recover.before_query_intent",
    "txn.recover.after_query_intent",
    "txn.recover.after_prevent",
    "txn.recover.before_decide",
    "txn.recover.after_decide",
    // Resolution of an intent met by another transaction (`conflict.rs`).
    "txn.resolve.after_abort_record",
    "txn.resolve.before_intent",
    "txn.resolve.after_intent",
    // Orphan status (`TxnStatus` of a transaction whose coordinator is gone).
    "txn.orphan.before_abort",
    "txn.orphan.after_abort",
];

/// Hits `point` on `node`: `Err` if the node dies there (module docs).
pub(crate) fn hit(point: &'static str, node: u64) -> Result<(), ReplicaError> {
    debug_assert!(
        FAULT_POINTS.contains(&point),
        "unlisted fault point {point}"
    );
    if fault_point!(point, node).is_crash() {
        Err(crashed(point, node))
    } else {
        Ok(())
    }
}

/// The error a call site returns when its node died at `point`: the outcome of whatever it was
/// doing is unknown to its caller.
fn crashed(point: &str, node: u64) -> ReplicaError {
    ReplicaError::Log(
        Error::new(
            ErrorCode::Unavailable,
            format!("node {node} crashed at fault point {point}"),
        )
        .with_retryable(false),
    )
}
