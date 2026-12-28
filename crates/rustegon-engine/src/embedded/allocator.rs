// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The allocator pass of a node in cluster mode (distributed-architecture.md §5; FR-SHD-003,
//! FR-REP-002; PD-672…PD-674): for the ranges whose lease this node holds, the decisions of
//! `rustegon_cluster::allocator`, at most one per pass, carried out through the range's
//! membership changes (`RaftStore::add_replica` / `remove_replica`: add-then-remove, one
//! change at a time, never below quorum), then written to meta1.
//!
//! Inputs: the nodes (the caller's member list), their status from the liveness view
//! (`NodeLiveness`: only a live node is a target; a dead one's replicas are replaced, a
//! suspect one's kept), their localities (configuration), and their replica counts from
//! meta1 as this node's replica of range 1 holds it.
//!
//! **Range 1 never moves** (PD-672): it holds meta1 and the liveness records, every node
//! reads meta1 from its own replica of it and locates it without meta1 (PD-622), and its log
//! starts at the init entry (a new replica could not start from a snapshot). It stays on
//! every member of the cluster's configuration, which the membership API manages.

use std::{collections::BTreeMap, time::Duration};

use rustegon_catalog::{CatalogRead, Mutation};
use rustegon_cluster::{
    advertise::{ADVERTISE_PREFIX, AdvertiseRecord, advertise_key},
    allocator::{self, AllocatorOptions, Decision, NodeInfo, RangeReplicas},
    capacity::{CAPACITY_PREFIX, CapacityRecord, capacity_key},
    liveness::{NodeLiveness, NodeMembership},
    locality::{LOCALITY_PREFIX, LocalityRecord, locality_key},
    raft_replica::RaftStore,
    range_desc::{FIRST_RANGE_ID, MetaReader, RangeDescriptor},
    space::{DiskRecord, DiskState},
    split_queue::BlockingWaiter,
};
use rustegon_common::Error;

use super::EmbeddedDb;

/// How long one replica change of the pass may take (a snapshot to the new replica
/// included).
const CHANGE_WAIT: Duration = Duration::from_secs(60);

/// What an allocator pass needs besides the store.
#[derive(Debug)]
pub struct AllocatorRun<'a> {
    /// This node.
    pub node_id: u64,
    /// The liveness view of this node.
    pub liveness: &'a NodeLiveness,
    /// Every member node of the cluster (this one included).
    pub nodes: &'a [u64],
    /// Localities by node from `cluster.localities`: each overrides that node's own locality
    /// record (PD-770); a node with neither has none.
    pub localities: &'a BTreeMap<u64, Vec<(String, String)>>,
    /// Replication factor and constraints.
    pub options: &'a AllocatorOptions,
}

/// A change the pass made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllocatorDone {
    /// The range.
    pub range_id: u64,
    /// The decision carried out.
    pub decision: Decision,
    /// Its descriptor afterwards.
    pub descriptor: RangeDescriptor,
}

impl EmbeddedDb {
    /// One allocator pass (module docs): `Ok(None)` when no range this node leases needs a
    /// replica change, or on a single node. A lease handed over first (rule 5b, PD-790) ends
    /// the pass as `Ok(None)` too: the new leaseholder makes the replica change.
    ///
    /// # Errors
    /// The replica change's errors (retried at the next pass; a learner left behind is
    /// removed then).
    pub fn run_allocator(&self, run: &AllocatorRun<'_>) -> Result<Option<AllocatorDone>, Error> {
        let Some(store) = self.raft.as_ref() else {
            return Ok(None);
        };
        if run.options.num_replicas == 0 {
            return Ok(None);
        }
        // Replica counts by node: meta1 on this node's replica of range 1 (it may lag a
        // little; counts only steer rebalancing), else the local descriptors.
        let mut layout = store
            .engine()
            .scan_meta(&[], usize::MAX)
            .unwrap_or_default();
        if layout.is_empty() {
            layout = store.descriptors();
        }
        let mut counts: BTreeMap<u64, usize> = BTreeMap::new();
        for d in &layout {
            for r in &d.replicas {
                *counts.entry(r.node_id).or_default() += 1;
            }
        }
        // Lease counts: every node's capacity record (PD-749), this node's own exact.
        let capacities = self.capacities();
        // What the nodes declared themselves (PD-770); the configuration's entries win.
        let declared = self.localities();
        let [short, slow] = [DiskState::ShortOfSpace, DiskState::Slow].map(|s| self.nodes_with(s));
        let (own_leases, _) = own_counts(store);
        let nodes: Vec<NodeInfo> = run
            .nodes
            .iter()
            .map(|&id| {
                let record = run.liveness.record(id);
                NodeInfo {
                    node_id: id,
                    status: run.liveness.status(id),
                    // A drain moves leases only and keeps replicas (distributed-architecture.md
                    // §2 "Drain"); a decommission moves the replicas away (PD-701).
                    leaving: record.is_some_and(|r| r.membership != NodeMembership::Active),
                    short_of_space: short.contains(&id),
                    slow_disk: slow.contains(&id),
                    locality: run
                        .localities
                        .get(&id)
                        .or_else(|| declared.get(&id))
                        .cloned()
                        .unwrap_or_default(),
                    replicas: counts.get(&id).copied().unwrap_or_default(),
                    leases: if id == run.node_id {
                        own_leases
                    } else {
                        capacities
                            .get(&id)
                            .map_or(0, |c| usize::try_from(c.leases).unwrap_or(usize::MAX))
                    },
                }
            })
            .collect();
        let me = run.node_id;
        for d in store.descriptors() {
            if d.range_id == FIRST_RANGE_ID || !store.serves(d.range_id) {
                continue;
            }
            let Some(m) = store.membership(d.range_id) else {
                continue;
            };
            let range = RangeReplicas {
                range_id: d.range_id,
                voters: m.voters.clone(),
                learners: m.learners.clone(),
                leaseholder: me,
            };
            let decision = allocator::plan(&range, &nodes, run.options);
            if decision == Decision::Keep {
                continue;
            }
            if let Decision::TransferLease(to) = decision {
                if hand_lease_over(store, run.liveness, d.range_id, to) {
                    return Ok(None);
                }
                continue;
            }
            tracing::info!(range_id = d.range_id, ?decision, "allocator decision");
            let waiter = BlockingWaiter {
                store,
                clock: self.clock.as_ref(),
                deadline: self.clock.monotonic() + CHANGE_WAIT,
            };
            let descriptor = match decision {
                Decision::Keep | Decision::TransferLease(_) => continue,
                Decision::Add(n) => store.add_replica(d.range_id, n, &waiter),
                Decision::Remove(n) => store.remove_replica(d.range_id, n, &waiter),
                // One joint change (ADR-051): never one voter more than the range keeps.
                Decision::Move { from, to } => store.move_replica(d.range_id, from, to, &waiter),
            }
            .map_err(Error::from)?;
            // Meta1 follows at once; the leaseholders' re-assertion repairs a lost update.
            if let Some(meta) = self.meta1()
                && let Err(e) = meta.write(std::slice::from_ref(&descriptor))
            {
                tracing::warn!(error = %e, "meta1 update after a replica change failed");
            }
            return Ok(Some(AllocatorDone {
                range_id: d.range_id,
                decision,
                descriptor,
            }));
        }
        Ok(None)
    }

    /// This node's lease and replica counts (`(0, 0)` on a single node).
    #[must_use]
    pub fn own_capacity(&self) -> (u32, u32) {
        self.raft.as_ref().map_or((0, 0), |store| {
            let (leases, replicas) = own_counts(store);
            (
                u32::try_from(leases).unwrap_or(u32::MAX),
                u32::try_from(replicas).unwrap_or(u32::MAX),
            )
        })
    }

    /// Publishes this node's lease and replica counts as its capacity record (PD-749), read by
    /// every node's allocator. Blocking; a no-op on a single node.
    ///
    /// # Errors
    /// The system transaction's errors (range 1 unavailable): the next round writes again.
    pub fn publish_capacity(&self, node_id: u64) -> Result<(u32, u32), Error> {
        let Some(store) = self.raft.as_ref() else {
            return Ok((0, 0));
        };
        let (leases, replicas) = own_counts(store);
        let leases = u32::try_from(leases).unwrap_or(u32::MAX);
        let replicas = u32::try_from(replicas).unwrap_or(u32::MAX);
        let written_at = self
            .clock
            .wall()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
        let record = CapacityRecord {
            node_id,
            leases,
            replicas,
            written_at,
        };
        self.system_transaction(|t| {
            t.apply(vec![Mutation::Put {
                key: capacity_key(node_id),
                value: record.encode(),
            }])
        })?;
        Ok((leases, replicas))
    }

    /// Publishes this node's declared locality (`node.locality`) as its locality record
    /// (FR-MDC-001, PD-770), read by every node's allocator; writes nothing when the stored
    /// record already says it. Blocking; a no-op on a single node.
    ///
    /// # Errors
    /// `RGN-1001` for tiers the record cannot hold; the system transaction's errors (range 1
    /// unavailable): the caller tries again.
    pub fn publish_locality(&self, node_id: u64, tiers: &[(String, String)]) -> Result<(), Error> {
        if self.raft.is_none() {
            return Ok(());
        }
        let key = locality_key(node_id);
        let value = LocalityRecord {
            node_id,
            tiers: tiers.to_vec(),
        }
        .encode()?;
        self.system_transaction(|t| {
            let stored = t.scan_prefix(&key)?;
            if stored.first().is_some_and(|(_, v)| *v == value) {
                return Ok(());
            }
            t.apply(vec![Mutation::Put {
                key: key.clone(),
                value: value.clone(),
            }])
        })
    }

    /// Publishes the address this node announces to clients (`node.advertise`, DEC-067; empty:
    /// none); writes nothing when the stored record already says it. Blocking; a no-op on a
    /// single node.
    ///
    /// # Errors
    /// The system transaction's errors (range 1 unavailable): the caller tries again.
    pub fn publish_advertised(&self, node_id: u64, address: &str) -> Result<(), Error> {
        if self.raft.is_none() {
            return Ok(());
        }
        let key = advertise_key(node_id);
        let value = AdvertiseRecord {
            node_id,
            address: address.to_owned(),
        }
        .encode();
        self.system_transaction(|t| {
            let stored = t.scan_prefix(&key)?;
            if stored
                .first()
                .map_or(address.is_empty(), |(_, v)| *v == value)
            {
                return Ok(());
            }
            t.apply(vec![Mutation::Put {
                key: key.clone(),
                value: value.clone(),
            }])
        })
    }

    /// The address each node announces to clients, by node; an undecodable record is skipped
    /// (it is a hint). Blocking.
    ///
    /// # Errors
    /// The system transaction's errors (range 1 unavailable).
    pub fn advertised(&self) -> Result<BTreeMap<u64, String>, Error> {
        let rows = self.system_transaction(|t| t.scan_prefix(&ADVERTISE_PREFIX))?;
        let records = rows.iter().filter_map(|(_, v)| {
            AdvertiseRecord::decode(v)
                .inspect_err(|e| tracing::warn!(error = %e, "advertised address record skipped"))
                .ok()
        });
        Ok(records
            .filter(|r| !r.address.is_empty())
            .map(|r| (r.node_id, r.address))
            .collect())
    }

    /// Publishes whether `state` holds for this node's disk (ADR-054, ADR-055), read by every
    /// node's allocator and lease balancer; writes nothing when the stored record says it.
    /// Blocking; a no-op on a single node.
    ///
    /// # Errors
    /// The system transaction's errors (range 1 unavailable): the caller tries again.
    pub fn publish_disk_state(
        &self,
        node_id: u64,
        state: DiskState,
        set: bool,
    ) -> Result<(), Error> {
        if self.raft.is_none() {
            return Ok(());
        }
        let key = state.key(node_id);
        let value = DiskRecord { node_id, set }.encode();
        self.system_transaction(|t| {
            let stored = t.scan_prefix(&key)?;
            if stored.first().map_or(!set, |(_, v)| *v == value) {
                return Ok(());
            }
            t.apply(vec![Mutation::Put {
                key: key.clone(),
                value: value.clone(),
            }])
        })
    }

    /// The nodes no lease goes to because of their disk: short of space or slow.
    #[must_use]
    pub fn nodes_with_unfit_disk(&self) -> Vec<u64> {
        let mut nodes = self.nodes_with(DiskState::ShortOfSpace);
        nodes.extend(self.nodes_with(DiskState::Slow));
        nodes
    }

    /// The nodes for whose disk `state` holds, as they published it; an undecodable record is
    /// skipped (it only steers placement) and an unreadable range 1 gives none.
    fn nodes_with(&self, state: DiskState) -> Vec<u64> {
        let rows = match self.system_transaction(|t| t.scan_prefix(&state.prefix())) {
            Ok(rows) => rows,
            Err(e) => {
                tracing::debug!(error = %e, "disk state records not read");
                return Vec::new();
            }
        };
        rows.iter()
            .filter_map(|(_, v)| match DiskRecord::decode(v) {
                Ok(r) => r.set.then_some(r.node_id),
                Err(e) => {
                    tracing::warn!(error = %e, "disk state record skipped");
                    None
                }
            })
            .collect()
    }

    /// Every node's declared locality (PD-770), by node; an undecodable record is skipped (it
    /// only steers placement) and an unreadable range 1 gives none.
    #[must_use]
    pub fn localities(&self) -> BTreeMap<u64, Vec<(String, String)>> {
        let rows = match self.system_transaction(|t| t.scan_prefix(&LOCALITY_PREFIX)) {
            Ok(rows) => rows,
            Err(e) => {
                tracing::debug!(error = %e, "locality records not read");
                return BTreeMap::new();
            }
        };
        rows.iter()
            .filter_map(|(_, v)| match LocalityRecord::decode(v) {
                Ok(l) => Some((l.node_id, l.tiers)),
                Err(e) => {
                    tracing::warn!(error = %e, "locality record skipped");
                    None
                }
            })
            .collect()
    }

    /// Every node's capacity record (PD-749), by node; an undecodable one is skipped (it only
    /// steers rebalancing) and an unreadable range 1 gives none.
    #[must_use]
    pub fn capacities(&self) -> BTreeMap<u64, CapacityRecord> {
        let rows = match self.system_transaction(|t| t.scan_prefix(&CAPACITY_PREFIX)) {
            Ok(rows) => rows,
            Err(e) => {
                tracing::debug!(error = %e, "capacity records not read");
                return BTreeMap::new();
            }
        };
        rows.iter()
            .filter_map(|(_, v)| match CapacityRecord::decode(v) {
                Ok(c) => Some((c.node_id, c)),
                Err(e) => {
                    tracing::warn!(error = %e, "capacity record skipped");
                    None
                }
            })
            .collect()
    }

    /// One replica GC pass (PD-700; `rustegon_cluster::replica_gc`): destroys this node's
    /// replicas that meta1, as this node's replica of range 1 holds it, shows are no longer
    /// part of their range (removed from it, or merged away, at a higher generation), and opens
    /// a replica over a log left from an earlier life of a range meta1 names this node a member
    /// of. Meta1 holds committed descriptors only and may lag: a lagging entry only delays a
    /// collection. Returns how many replicas were destroyed.
    #[must_use]
    pub fn run_replica_gc(&self) -> usize {
        let Some(store) = self.raft.as_ref() else {
            return 0;
        };
        let source = match store.engine().scan_meta(&[], usize::MAX) {
            Ok(source) => source,
            Err(e) => {
                tracing::debug!(error = %e, "replica GC: reading meta1 failed");
                return 0;
            }
        };
        if source.is_empty() {
            return 0;
        }
        let done = store.collect_replica_garbage(&source);
        for (range_id, verdict) in &done {
            tracing::info!(range_id, ?verdict, "replica GC: stale replica destroyed");
        }
        done.len()
    }
}

/// Starts the lease transfer of rule 5b (PD-790); `false` when it did not start, which must not
/// hold up the pass's other ranges: a draining node would give the lease back at once, and a
/// target that is not ready is tried again at the next pass.
fn hand_lease_over(store: &RaftStore, liveness: &NodeLiveness, range_id: u64, to: u64) -> bool {
    if EmbeddedDb::lease_excluded(liveness).contains(&to) {
        return false;
    }
    match store.transfer_lease(range_id, to) {
        Ok(()) => {
            tracing::info!(range_id, to, "allocator: lease handed over before a move");
            true
        }
        Err(e) => {
            tracing::debug!(range_id, to, error = %e, "allocator: lease transfer not started");
            false
        }
    }
}

/// The leases this store holds and serves, and its replicas (every range).
fn own_counts(store: &RaftStore) -> (usize, usize) {
    let descriptors = store.descriptors();
    let leases = descriptors
        .iter()
        .filter(|d| store.serves(d.range_id))
        .count();
    (leases, descriptors.len())
}
