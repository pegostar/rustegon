// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Per-operation read consistency and causality tokens (M10a lane RC; FR-CON-001, FR-CON-005;
//! consistency.md §2, §5; PD-767, PD-768).
//!
//! The engine gives the primitives; the server picks the read timestamp of each level:
//! - [`EmbeddedDb::follower_read_ts`]: `F`, the smallest closed timestamp this node applied
//!   over its replicas. Every local range can serve a read at `F` from its own applied state.
//! - [`super::Transaction::read_at`]: a read-only transaction reading at a chosen timestamp, each
//!   range served by the local replica when its applied closed timestamp covers it, else by
//!   the leaseholder at that timestamp (`rustegon_txn::Txn::read_at`).
//! - [`EmbeddedDb::hlc_now`] and [`EmbeddedDb::observe_timestamp`]: a causality token names an
//!   HLC timestamp; merging it into this node's HLC before an operation runs makes whatever the
//!   operation writes commit above it (monotonic writes, writes-follow-reads).

use rustegon_mvcc::Timestamp;

use super::EmbeddedDb;

impl EmbeddedDb {
    /// The node's HLC reading.
    #[must_use]
    pub fn hlc_now(&self) -> Timestamp {
        self.coord.hlc().now()
    }

    /// Merges `ts` (a causality token the caller checked against the clock bound, PD-768) into
    /// this node's HLC: every timestamp taken afterwards is above it.
    pub fn observe_timestamp(&self, ts: Timestamp) {
        self.coord.hlc().update(ts);
    }

    /// `F` (module docs): the smallest closed timestamp this node applied over its replicas,
    /// `None` on a single node or before any local range applied one. A range without a
    /// closed timestamp yet is left out: a read at `F` goes to its leaseholder.
    #[must_use]
    pub fn follower_read_ts(&self) -> Option<Timestamp> {
        let store = self.raft.as_ref()?;
        store
            .descriptors()
            .iter()
            .filter_map(|d| store.closed_timestamp(d.range_id).map(|(ts, _)| ts))
            .min()
    }
}
