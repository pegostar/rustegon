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

use rustegon_common::{Error, ErrorCode};
use rustegon_txn::{AccessMode, RecordGcStats, TxnOptions, config::DEFAULT_RECORD_RETENTION};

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

    /// Re-reads the schema lease cache's entries that are due (ADR-046 point 3) in one read-only
    /// transaction, which keeps them valid while range 1 is reachable; returns how many were
    /// read. Blocking. A failure (range 1 without a leaseholder) leaves them to expire.
    ///
    /// # Errors
    /// The read's transaction error.
    pub fn refresh_schema_leases(&self) -> Result<usize, Error> {
        let Some(cache) = self.coord.schema_leases() else {
            return Ok(0);
        };
        let due = cache.due();
        if due.gets.is_empty() && due.scans.is_empty() {
            return Ok(0);
        }
        let mut txn = self.coord.begin(TxnOptions {
            access: AccessMode::ReadOnly,
            ..TxnOptions::default()
        });
        for key in &due.gets {
            let value = txn.get(key)?;
            cache.fill_get(key, value, txn.read_ts());
        }
        for prefix in &due.scans {
            let end = super::prefix_end(prefix)
                .ok_or_else(|| Error::new(ErrorCode::Internal, "unbounded schema scan"))?;
            let rows = txn.scan(prefix, &end, usize::MAX)?;
            cache.fill_scan(prefix, rows, txn.read_ts());
        }
        txn.commit()?;
        Ok(due.gets.len() + due.scans.len())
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
