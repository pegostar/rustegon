// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Drain and decommission of a node in cluster mode (distributed-architecture.md §2 "Drain",
//! "Decommission"; FR-OPS-005, AC-OPS-005; PD-701).
//!
//! Both are fields of the node's liveness record in range 1 (`draining`, `membership`), set by
//! one serializable system transaction from any node (`rustegon_cluster::liveness::{
//! drain_record, membership_record}`), so every node learns them from its liveness view:
//! - **Drain**: the drained node hands every lease it holds to a ready voter that is neither
//!   draining nor decommissioning, through the lease transfer (the only safe way a lease
//!   leaves its holder), every round of its lease task; no node transfers a lease to a
//!   draining node and the allocator places no replica on a leaving one. Replicas stay. A lease
//!   the drained node acquires anyway (it became leader after a failover) goes at the next
//!   round. The drain ends with an undrain ([`EmbeddedDb::liveness_undrain`]) or with the
//!   node's incarnation (a restart).
//! - **Decommission**: `decommissioning` also drains; the leaseholders' allocator passes
//!   replace the node's voters (add first, then remove: never below the replication factor),
//!   and once meta1 shows no range but range 1 with a replica on the node, the node marks
//!   itself `decommissioned` ([`EmbeddedDb::decommission_step`]). A decommissioned node never
//!   rejoins: its next incarnation's heartbeat is refused (`heartbeat_record`), so it gets no
//!   epoch and holds no epoch lease. Range 1 never moves
//!   (PD-672): it stays on every member of the Raft configuration, which the membership API
//!   (`DELETE /cluster/members/{id}`) changes.

use rustegon_cluster::{
    liveness::{
        LivenessRecord, NodeLiveness, NodeMembership, drain_record, membership_record,
        undrain_record,
    },
    range_desc::{FIRST_RANGE_ID, MetaReader},
};
use rustegon_common::Error;

use super::EmbeddedDb;
use rustegon_catalog::{CatalogRead, Mutation};
use rustegon_cluster::liveness::liveness_key;

/// What a drain round of this node did ([`EmbeddedDb::drain_step`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DrainRound {
    /// Lease transfers started, `(range, target)`.
    pub started: Vec<(u64, u64)>,
    /// Leases this node still serves.
    pub held: usize,
}

impl EmbeddedDb {
    /// Changes node `node_id`'s liveness record with `change` in one system transaction and
    /// merges the result into `liveness`.
    fn change_liveness(
        &self,
        liveness: &NodeLiveness,
        node_id: u64,
        change: impl Fn(Option<&LivenessRecord>) -> Result<LivenessRecord, Error>,
    ) -> Result<LivenessRecord, Error> {
        let record = self.system_transaction(|h| {
            let stored = h
                .get(&liveness_key(node_id))?
                .map(|bytes| LivenessRecord::decode(&bytes))
                .transpose()?;
            let record = change(stored.as_ref())?;
            if stored.as_ref() != Some(&record) {
                h.apply(vec![Mutation::Put {
                    key: liveness_key(node_id),
                    value: record.encode(),
                }])?;
            }
            Ok(record)
        })?;
        liveness.observe([record]);
        Ok(record)
    }

    /// Starts draining node `node_id` (module docs); idempotent.
    ///
    /// # Errors
    /// `RGN-1030` for a node without a liveness record; `RGN-2009` (`reason =
    /// decommissioned`); transaction errors (no leaseholder for range 1: `RGN-3001`).
    pub fn liveness_drain(
        &self,
        liveness: &NodeLiveness,
        node_id: u64,
    ) -> Result<LivenessRecord, Error> {
        self.change_liveness(liveness, node_id, |s| drain_record(s, node_id))
    }

    /// Ends node `node_id`'s drain (module docs); idempotent. The node serves leases again
    /// once every view saw its next heartbeat (`undrain_record`).
    ///
    /// # Errors
    /// As [`EmbeddedDb::liveness_drain`]; `RGN-2009` (`reason = invalid_transition`) for a
    /// decommissioning node.
    pub fn liveness_undrain(
        &self,
        liveness: &NodeLiveness,
        node_id: u64,
    ) -> Result<LivenessRecord, Error> {
        self.change_liveness(liveness, node_id, |s| undrain_record(s, node_id))
    }

    /// Starts decommissioning node `node_id` (module docs); idempotent.
    ///
    /// # Errors
    /// As [`EmbeddedDb::liveness_drain`].
    pub fn liveness_decommission(
        &self,
        liveness: &NodeLiveness,
        node_id: u64,
    ) -> Result<LivenessRecord, Error> {
        self.change_liveness(liveness, node_id, |s| {
            membership_record(s, node_id, NodeMembership::Decommissioning)
        })
    }

    /// The nodes no lease goes to (draining, decommissioning or decommissioned) by
    /// `liveness`'s view.
    #[must_use]
    pub fn lease_excluded(liveness: &NodeLiveness) -> Vec<u64> {
        liveness
            .list()
            .iter()
            .filter(|n| n.record.draining || n.record.membership != NodeMembership::Active)
            .map(|n| n.record.node_id)
            .collect()
    }

    /// One drain round of this node (`liveness.node_id()`, module docs): when its record says
    /// draining or decommissioning, every lease it can hand over now starts moving; `None`
    /// when it is not draining (or on a single node).
    #[must_use]
    pub fn drain_step(&self, liveness: &NodeLiveness) -> Option<DrainRound> {
        let store = self.raft.as_ref()?;
        let me = liveness.node_id();
        let record = liveness.record(me)?;
        if !record.draining && record.membership == NodeMembership::Active {
            return None;
        }
        let excluded = Self::lease_excluded(liveness);
        let (started, held) = store.drain_leases(me, &excluded);
        Some(DrainRound { started, held })
    }

    /// The ranges but range 1 that meta1, as this node's replica of range 1 holds it, shows
    /// with a replica on node `node_id`.
    ///
    /// # Errors
    /// Reading meta1.
    pub fn replicas_on(&self, node_id: u64) -> Result<Vec<u64>, Error> {
        let Some(store) = self.raft.as_ref() else {
            return Ok(Vec::new());
        };
        Ok(store
            .engine()
            .scan_meta(&[], usize::MAX)
            .map_err(Error::from)?
            .iter()
            .filter(|d| d.range_id != FIRST_RANGE_ID && d.lists(node_id))
            .map(|d| d.range_id)
            .collect())
    }

    /// The decommission step of this node: once it is `decommissioning`, holds no lease and
    /// meta1 shows no range but range 1 on it, it marks itself `decommissioned` (module
    /// docs). Returns its record when it changed.
    ///
    /// # Errors
    /// Reading meta1; transaction errors.
    pub fn decommission_step(
        &self,
        liveness: &NodeLiveness,
        held_leases: usize,
    ) -> Result<Option<LivenessRecord>, Error> {
        let me = liveness.node_id();
        let Some(record) = liveness.record(me) else {
            return Ok(None);
        };
        if record.membership != NodeMembership::Decommissioning
            || held_leases > 0
            || !self.replicas_on(me)?.is_empty()
        {
            return Ok(None);
        }
        // ADR-047 point 1: fence the schema lease cache before the record exists, so that every
        // transaction of this node acting under a cached value commits below it and the other
        // nodes' drains may skip this node once they see the record.
        if let Some(schema) = self.coord.schema_leases() {
            schema.fence();
        }
        let record = self.change_liveness(liveness, me, |s| {
            membership_record(s, me, NodeMembership::Decommissioned)
        })?;
        tracing::info!(node_id = me, "node decommissioned");
        Ok(Some(record))
    }
}
