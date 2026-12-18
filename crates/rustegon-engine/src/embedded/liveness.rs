// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Node liveness records in range 1 (distributed-architecture.md §2 "Liveness
//! (authoritative)"; FR-REP-002; PD-630…PD-633; the rules are `rustegon_cluster::liveness`).
//!
//! Every operation is one [`EmbeddedDb::system_transaction`] over the record keys
//! (`0x02 'l' node_id`): serializable, so a heartbeat and an epoch increment of the same record
//! cannot both commit on the basis of the same read. In cluster mode the coordinator sends its
//! reads and writes to range 1's leaseholder, wherever it is (the routed ranges of
//! `embedded/cluster.rs`), so a heartbeat works from every node and follows the lease when it
//! moves. A read served without a leaseholder (none answers during a failover) comes from this
//! node's applied state and the transaction then refuses to commit writes (`RGN-3001`,
//! replication.md §4 "Local reads"): the heartbeat loop simply tries again.
//!
//! The records are system keys like the catalog's: one small transaction per node per
//! heartbeat interval, latched only on its own key, so liveness never holds data traffic.

use rustegon_catalog::{CatalogRead, Mutation};
use rustegon_cluster::liveness::{
    LIVENESS_PREFIX, LivenessRecord, NodeLiveness, heartbeat_record, increment_epoch_record,
    liveness_key,
};
use rustegon_common::Error;

use super::{EmbeddedDb, SystemTxnHandle};

fn read_record(h: &SystemTxnHandle<'_>, node_id: u64) -> Result<Option<LivenessRecord>, Error> {
    h.get(&liveness_key(node_id))?
        .map(|bytes| LivenessRecord::decode(&bytes))
        .transpose()
}

fn write_record(h: &mut SystemTxnHandle<'_>, record: &LivenessRecord) -> Result<(), Error> {
    h.apply(vec![Mutation::Put {
        key: liveness_key(record.node_id),
        value: record.encode(),
    }])
}

impl EmbeddedDb {
    /// Heartbeats this node's liveness record under the epoch `liveness` holds (a new
    /// incarnation when it holds none; `rustegon_cluster::liveness`, "Epoch rules") and
    /// records the committed record in `liveness`.
    ///
    /// # Errors
    /// `RGN-2009` (`reason = liveness_epoch_changed`) when another node incremented the epoch
    /// this node held: `liveness` then holds none, and the next heartbeat starts a new
    /// incarnation. Transaction errors (no leaseholder for range 1: `RGN-3001`; a commit whose
    /// outcome is unknown: `RGN-2006`, after which the held epoch is unchanged and the next
    /// heartbeat finds out).
    pub fn liveness_heartbeat(&self, liveness: &NodeLiveness) -> Result<LivenessRecord, Error> {
        let node_id = liveness.node_id();
        let held = liveness.held_epoch();
        let expiry = liveness.options().expiry;
        let result = self.system_transaction(|h| {
            let stored = read_record(h, node_id)?;
            let record = heartbeat_record(stored.as_ref(), node_id, held, liveness.now(), expiry)?;
            write_record(h, &record)?;
            Ok(record)
        });
        match result {
            Ok(record) => {
                liveness.heartbeat_committed(record);
                // ADR-047 point 2: the first committed heartbeat arms the schema lease cache.
                if let Some(schema) = self.coord.schema_leases() {
                    schema.arm();
                }
                Ok(record)
            }
            Err(e) => {
                // ADR-047 point 1: a decommissioned node never uses the cache again.
                if e.details().get("reason").map(String::as_str) == Some("decommissioned")
                    && let Some(schema) = self.coord.schema_leases()
                {
                    schema.fence();
                }
                if e.details().get("reason").map(String::as_str) == Some("liveness_epoch_changed") {
                    // Nothing may be done under the old epoch any more (module docs of the
                    // rules): drop it before anyone looks again.
                    liveness.lose_epoch();
                }
                Err(e)
            }
        }
    }

    /// Increments the epoch of node `target` from `expected`, which must be its stored epoch,
    /// once its record expired by `liveness`'s clock ("Epoch rules"); the new record is
    /// merged into `liveness`.
    ///
    /// # Errors
    /// `RGN-2009` with `reason = node_live` while the record has not expired, `reason =
    /// liveness_epoch_changed` when the stored epoch is not `expected`; `RGN-1030` for a node
    /// without a record; transaction errors.
    pub fn liveness_increment_epoch(
        &self,
        liveness: &NodeLiveness,
        target: u64,
        expected: u64,
    ) -> Result<LivenessRecord, Error> {
        let record = self.system_transaction(|h| {
            let stored = read_record(h, target)?;
            let record = increment_epoch_record(stored.as_ref(), target, expected, liveness.now())?;
            write_record(h, &record)?;
            Ok(record)
        })?;
        liveness.observe([record]);
        Ok(record)
    }

    /// Every liveness record, by node id. Read through range 1's leaseholder while one
    /// answers, else from this node's applied state (possibly stale, module docs).
    ///
    /// # Errors
    /// `RGN-5002` for an undecodable record; transaction errors.
    pub fn liveness_records(&self) -> Result<Vec<LivenessRecord>, Error> {
        self.system_transaction(|h| {
            h.scan_prefix(&LIVENESS_PREFIX)?
                .into_iter()
                .map(|(_, value)| LivenessRecord::decode(&value))
                .collect()
        })
    }

    /// Reads every record ([`EmbeddedDb::liveness_records`]) into `liveness`.
    ///
    /// # Errors
    /// As [`EmbeddedDb::liveness_records`].
    pub fn liveness_refresh(&self, liveness: &NodeLiveness) -> Result<(), Error> {
        liveness.observe(self.liveness_records()?);
        Ok(())
    }
}
