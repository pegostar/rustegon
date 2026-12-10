// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Deferred intent resolution and transaction record GC of the store's coordinator
//! (transaction-management.md §13.7; FR-TXN-004; PD-640, PD-641; `rustegon_txn` `gc`).
//!
//! In cluster mode a parallel commit is acknowledged once its record is durably `COMMITTED`;
//! `rustegond` drains the resolutions it deferred with [`EmbeddedDb::resolve_deferred_intents`]
//! from a background task. Every MVCC GC pass (`collect_garbage*`) also collects the
//! transaction records of the ranges this node leads and sweeps the intents of dead
//! transactions ([`EmbeddedDb::collect_txn_records`]).

use rustegon_common::Error;
use rustegon_txn::{RecordGcStats, config::DEFAULT_RECORD_RETENTION};

use super::EmbeddedDb;

impl EmbeddedDb {
    /// Runs the intent resolutions deferred by this node's parallel commits and returns how
    /// many completed (`TxnCoordinator::resolve_deferred`). Blocking.
    ///
    /// # Errors
    /// A crash at a fault point (simulations only); failed resolutions stay queued.
    pub fn resolve_deferred_intents(&self) -> Result<usize, Error> {
        Ok(self.coord.resolve_deferred()?)
    }

    /// Resolutions deferred and not yet run.
    #[must_use]
    pub fn deferred_intent_resolutions(&self) -> usize {
        self.coord.deferred_resolutions()
    }

    /// One pass of transaction record GC over the ranges this node leads, decided records kept
    /// for `DEFAULT_RECORD_RETENTION` (`TxnCoordinator::collect_txn_records`). Blocking.
    ///
    /// # Errors
    /// Storage errors reading a range's records or intents.
    pub fn collect_txn_records(&self) -> Result<RecordGcStats, Error> {
        Ok(self.coord.collect_txn_records(DEFAULT_RECORD_RETENTION)?)
    }
}
