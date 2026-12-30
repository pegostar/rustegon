// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Cluster mode (M5 lane WR; replication.md §2 "Raft replica", FR-REP-001, FR-CON-004): the
//! store's single range on a Raft replica ([`RaftReplica`] over a [`RaftStore`]) instead of the
//! single-node [`rustegon_cluster::LocalReplica`]. The transaction layer, the catalog and the
//! document API are the same on both; what differs:
//!
//! - **Proposals** are acknowledged once durable on a majority and applied here; a node that
//!   does not lead answers `RGN-3001` (retryable on the leader). The request's deadline
//!   (`rustegon_txn::with_deadline`, PD-301) bounds the wait, and so does
//!   [`ClusterReplication::wait_limit`] for proposals without one (background jobs).
//! - **Backup, point-in-time recovery and restore are refused** with `RGN-2009`
//!   (`reason = cluster_mode`): they rest on the single voter's log (archived segments, a
//!   bootstrapped log after a restore) and on one node's image being the whole store. Cluster
//!   backup is M13b (backup-restore.md).
//! - **Log purge** follows the Raft rule (replication.md §2 "Purge"): the store purges after
//!   each round of passes, so [`EmbeddedDb::flush`] only flushes.
//!
//! The caller owns the transport: it creates it, passes it here as the store's
//! [`Transport`], and starts it (and the ticker) on [`EmbeddedDb::raft_store`] once the store
//! is open.
//!
//! **Several ranges** (M6 wave 3, lanes GW and ST; PD-555, PD-570): the store opens every
//! range of its persisted descriptors, and ranges split and merge at runtime (the split queue,
//! `embedded/splits.rs`). The coordinator routes per key over a [`rustegon_txn::DynamicRouter`]
//! (transaction-management.md §13.5, §13.6): a range whose lease this node holds is evaluated
//! here, any other range on its leaseholder, through the [`RangeSender`] the caller installs
//! with [`EmbeddedDb::set_range_sender`] (until then such requests answer `RGN-3001`).
//! Closed timestamps are published per range by its leaseholder, bounded by the range's own
//! intents (PD-578 (a), `rustegon_txn` `range/closed.rs`); change streams of a split store
//! read at the smallest closed timestamp this node applied over all ranges
//! ([`EmbeddedDb::cdc_resolved`]). MVCC GC deletions run per range this node serves.
//!
//! **Meta1 in range 1** (PD-540 (d), PD-620…PD-624; `rustegon_cluster::meta1`): reached
//! through [`ClusterMeta`] ([`EmbeddedDb::meta1`]): read from this node's replica of range 1
//! when it has one (fast path, possibly a follower that lags: the routing checks every key
//! where it is served), from range 1's leaseholder otherwise and for every read that must be
//! current; written through range 1's leaseholder, local or remote, by the node that split or
//! merged and by every leaseholder's re-assertion (`embedded/splits.rs`).

use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use rustegon_cluster::{
    lease::LeaseOptions,
    raft_replica::{RaftReplica, RaftStore, RangeOptions, Transport},
    range_desc::{MetaReader, init_descriptors},
};
use rustegon_common::{Error, ErrorCode};
use rustegon_mvcc::{GcThreshold, Hlc, Replica, replica::read_applied_state};
use rustegon_raft::{LogStore, LogStoreOptions, group::Membership};
use rustegon_sim_api::{Clock, FileSystem, Rng};
use rustegon_storage::{EngineOptions, LsmEngine};
use rustegon_txn::{RangeTransport, SendError};

use super::{EmbeddedDb, RANGE_ID, StoreLock, backup};

/// Ticks without a leader's message before a replica starts an election (raft-rs's usual
/// 10 × heartbeat); with the default 100 ms tick, 1 s to 2 s with the jitter below.
const ELECTION_TICKS: usize = 10;
/// Ticks between a leader's heartbeats.
const HEARTBEAT_TICKS: usize = 2;
/// Random part of the election timeout, in ticks: spreads the candidates of a failover.
const ELECTION_JITTER_TICKS: usize = 10;

/// How a store opens in cluster mode ([`EmbeddedDb::open_cluster`]).
pub struct ClusterReplication {
    /// This node's id, which is its replica id in the range's group until placement assigns
    /// replica ids (PD-300).
    pub node_id: u64,
    /// The node ids of the group's first configuration (this node included) for a cluster
    /// bootstrapped from a static peer list; used until the store holds a later one. Empty for
    /// a cluster created by init (`init` below) and for a node joining one (PD-380): the
    /// configuration then comes from the log, which starts with the init entry
    /// ([`rustegon_raft::group::init_group`]).
    pub voters: Vec<u64>,
    /// This node initializes a new cluster (`cluster.bootstrap = "init"`, PD-380): on a new
    /// store, its replica of every range writes the init entry (it is then the single voter)
    /// before it opens. Nothing happens on a store that already has a log; a store holding
    /// data without a log is refused. Requires `voters` empty.
    pub init: bool,
    /// Where the store sends its Raft messages (the peer transport, not started yet).
    pub transport: Arc<dyn Transport>,
    /// Entries a leader keeps for a lagging follower (`raft.log_retention_entries`).
    pub log_retention_entries: u64,
    /// Bytes of log entries a leader sends a follower beyond what it acknowledged
    /// (`raft.max_inflight_bytes`, replication.md §7 "Flow control").
    pub max_inflight_bytes: u64,
    /// Raft workers the store spreads its ranges over (`raft.workers` resolved,
    /// replication.md §2 "Raft workers"); 0 counts as 1.
    pub workers: usize,
    /// Longest wait of any proposal, also of one without a request deadline (a background
    /// job's); `None`: proposals without a deadline wait for their outcome.
    pub wait_limit: Option<Duration>,
    /// How long a range lease lasts (`raft.lease_duration_ms`, replication.md §4).
    pub lease_duration: Duration,
    /// The assumed bound on the offset between two nodes' clocks
    /// (`cluster.max_clock_offset_ms`, consistency.md §6); at most a quarter of
    /// `lease_duration`.
    pub max_clock_offset: Duration,
    /// The node's liveness view: epoch leases on every range but range 1 (ADR-045); `None`:
    /// expiration leases only (in-process tests that run no heartbeats).
    pub liveness: Option<Arc<rustegon_cluster::liveness::NodeLiveness>>,
}

/// What [`open_raft`] opened: range 1's replica (the store-wide operations use it), the store
/// and what the coordinator's range layout needs to make replicas of the other ranges.
pub(crate) struct OpenedRanges {
    pub(crate) first: Arc<dyn Replica>,
    pub(crate) store: Arc<RaftStore>,
    pub(crate) node_id: u64,
    gc: Arc<GcThreshold>,
    wait_limit: Option<Duration>,
}

/// This node's replica of `range_id` (every range's reads check the node's GC threshold: the
/// compaction filter drops versions below it in every range's keys, `RGN-2007` instead of a
/// silently short read).
fn range_replica(
    store: &Arc<RaftStore>,
    range_id: u64,
    gc: &Arc<GcThreshold>,
    clock: &Arc<dyn Clock>,
    wait_limit: Option<Duration>,
) -> Arc<dyn Replica> {
    let replica = RaftReplica::new(Arc::clone(store), range_id, Some(Arc::clone(gc)));
    Arc::new(match wait_limit {
        Some(limit) => replica.with_wait_limit(Arc::clone(clock), limit),
        None => replica.with_clock(Arc::clone(clock)),
    })
}

/// The store's ranges as the coordinator's [`rustegon_txn::DynamicRouter`] sees them
/// (transaction-management.md §13.6; M6 wave 3 lane ST, PD-570): the descriptors this node
/// applied, which splits and merges change at runtime, each range reached through a
/// [`rustegon_txn::RoutedRange`] (here while this node holds its lease, else on its
/// leaseholder).
struct StoreLayout {
    store: Arc<RaftStore>,
    gc: Arc<GcThreshold>,
    clock: Arc<dyn Clock>,
    wait_limit: Option<Duration>,
    transport: Arc<RaftRangeTransport>,
}

impl rustegon_txn::RangeLayout for StoreLayout {
    fn version(&self) -> u64 {
        self.store.layout_version()
    }

    fn ranges(&self) -> rustegon_txn::Result<Vec<(u64, Vec<u8>)>> {
        let table = routing_table(&self.store);
        self.transport.set_replicas(&table);
        Ok(table.into_iter().map(|d| (d.range_id, d.start)).collect())
    }

    fn replica(&self, range_id: u64) -> rustegon_txn::Result<Arc<dyn Replica>> {
        Ok(range_replica(
            &self.store,
            range_id,
            &self.gc,
            &self.clock,
            self.wait_limit,
        ))
    }

    fn handle(&self, local: Arc<rustegon_txn::RangeEvaluator>) -> rustegon_txn::Range {
        Arc::new(rustegon_txn::RoutedRange::new(
            local,
            Arc::clone(&self.transport) as Arc<dyn RangeTransport>,
            Arc::clone(&self.clock),
        ))
    }
}

/// The ranges the coordinator routes over (PD-623): this node's applied descriptors and
/// meta1 as its replica of range 1 holds it, the higher generation winning where two overlap
/// (meta1's own rule), in key order. A range with a local replica keeps its local descriptor
/// unless meta1 knows a newer one (a stale replica this node was removed from without learning
/// it); a range without one is routed by meta1 alone, through a remote-only handle.
///
/// Why the routing may lag without harm: it only chooses where a request goes. The replica
/// that evaluates checks every key against its own applied descriptor after registering a
/// read (`Replica::check_keys`, PD-545) and refuses a key it does not hold (`RGN-3003`), and
/// only the leaseholder evaluates; the coordinator then routes again from a newer table
/// (meta1 updates bump the layout version). The timestamp-cache handover is untouched: an
/// evaluator is kept per range id whether its range is local or remote, a new one starts at
/// `hlc.now()` (above every read this node served), reads served on other nodes are below
/// the start of any later lease (replication.md §4), and the `DynamicRouter` floor still
/// carries reads of this node's evaluators over to the evaluator taking their keys.
fn routing_table(store: &RaftStore) -> Vec<rustegon_cluster::range_desc::RangeDescriptor> {
    use rustegon_cluster::range_desc::{FIRST_RANGE_ID, MetaReader};
    let local = store.descriptors();
    let mut all = local.clone();
    // Range 1 is on every node (PD-672): meta1 is read from this node's replica of it.
    if store.descriptor(FIRST_RANGE_ID).is_some() {
        all.extend(
            store
                .engine()
                .scan_meta(&[], usize::MAX)
                .unwrap_or_default(),
        );
    }
    // Newest first; local before meta1 at the same generation (stable sort).
    all.sort_by_key(|d| std::cmp::Reverse(d.generation));
    let overlaps = |a: &rustegon_cluster::range_desc::RangeDescriptor,
                    b: &rustegon_cluster::range_desc::RangeDescriptor| {
        (a.end.is_empty() || b.start < a.end) && (b.end.is_empty() || a.start < b.end)
    };
    let mut table: Vec<rustegon_cluster::range_desc::RangeDescriptor> = Vec::new();
    for d in all {
        if !table
            .iter()
            .any(|t| t.range_id == d.range_id || overlaps(t, &d))
        {
            table.push(d);
        }
    }
    table.sort_by(|a, b| a.start.cmp(&b.start));
    if table.first().is_none_or(|d| !d.start.is_empty()) {
        // Without range 1's view (never: it is local) route by the local ranges alone.
        let mut local = local;
        local.sort_by(|a, b| a.start.cmp(&b.start));
        return local;
    }
    table
}

/// Meta1 in range 1 as this node reaches it (module docs; PD-620): the reader of the range
/// caches and the writer of the splits, merges and re-assertions.
///
/// **Bootstrap rule** (`rustegon_cluster::meta1`): range 1 is located through the coordinator's
/// router, which knows it from this node's own replica (it starts at the empty key and holds
/// every system key), never through meta1 itself; its leaseholder from that replica's lease or
/// a refusal's leader hint (`RoutedRange`).
pub struct ClusterMeta {
    store: Arc<RaftStore>,
    router: Arc<dyn rustegon_txn::RangeRouter>,
    config: rustegon_txn::TxnConfig,
}

impl std::fmt::Debug for ClusterMeta {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClusterMeta").finish_non_exhaustive()
    }
}

/// A key of range 1 (the meta1 sub-namespace), to route meta1 requests by.
const META1_ROUTING_KEY: [u8; 2] = [0x02, rustegon_cluster::range_desc::META1_SUBTAG];

impl ClusterMeta {
    /// Sends `req` to range 1's leaseholder (here if this node serves range 1).
    fn eval(
        &self,
        req: &rustegon_txn::eval::RangeRequest,
    ) -> Result<rustegon_txn::eval::RangeResponse, rustegon_mvcc::ReplicaError> {
        let as_replica = |e: rustegon_txn::TxnError| rustegon_mvcc::ReplicaError::Log(e.into());
        let range = self
            .router
            .range_for(&META1_ROUTING_KEY)
            .map_err(as_replica)?;
        range.eval(req, &self.config).map_err(as_replica)
    }

    /// Meta1 as range 1's leaseholder holds it.
    fn scan_leaseholder(
        &self,
        key: &[u8],
        limit: usize,
    ) -> Result<Vec<rustegon_cluster::range_desc::RangeDescriptor>, rustegon_mvcc::ReplicaError>
    {
        let req = rustegon_txn::eval::RangeRequest::MetaScan {
            key: key.to_vec(),
            limit: u32::try_from(limit).unwrap_or(u32::MAX),
        };
        match self.eval(&req)? {
            rustegon_txn::eval::RangeResponse::Meta(entries) => entries
                .iter()
                .map(|e| rustegon_cluster::range_desc::RangeDescriptor::decode(e))
                .collect(),
            other => Err(rustegon_mvcc::MvccError::Corruption(format!(
                "meta scan answered {other:?}"
            ))
            .into()),
        }
    }

    /// Writes `descriptors` to meta1 through range 1's leaseholder (`rustegon_cluster::meta1`:
    /// idempotent, ordered by generation). Returns once the update applied there.
    ///
    /// # Errors
    /// The routing and transport errors (`RGN-3001` when no leaseholder answered); a write
    /// whose outcome is unknown. Either way the re-assertion repeats it.
    pub fn write(
        &self,
        descriptors: &[rustegon_cluster::range_desc::RangeDescriptor],
    ) -> Result<(), Error> {
        if descriptors.is_empty() {
            return Ok(());
        }
        let req = rustegon_txn::eval::RangeRequest::MetaPut {
            update: rustegon_cluster::meta1::encode_update(descriptors),
        };
        match self.eval(&req)? {
            rustegon_txn::eval::RangeResponse::Done => Ok(()),
            rustegon_txn::eval::RangeResponse::ProposeFailed(e) => Err(e.into()),
            other => Err(Error::new(
                ErrorCode::Internal,
                format!("meta1 update answered {other:?}"),
            )),
        }
    }

    /// One re-assertion round (`rustegon_cluster::meta1`, PD-621): the ranges whose lease this
    /// node holds that meta1 does not show yet (read on range 1's leaseholder) are written
    /// again. Returns how many descriptors were written.
    ///
    /// # Errors
    /// As [`ClusterMeta::write`].
    pub fn reassert(&self) -> Result<usize, Error> {
        let stale = self.store.meta1_stale(&Fresh(self))?;
        self.write(&stale)?;
        Ok(stale.len())
    }
}

/// [`ClusterMeta`] read on range 1's leaseholder only.
struct Fresh<'a>(&'a ClusterMeta);

impl MetaReader for Fresh<'_> {
    fn scan_meta(
        &self,
        key: &[u8],
        limit: usize,
    ) -> Result<Vec<rustegon_cluster::range_desc::RangeDescriptor>, rustegon_mvcc::ReplicaError>
    {
        self.0.scan_leaseholder(key, limit)
    }
}

impl MetaReader for ClusterMeta {
    fn scan_meta(
        &self,
        key: &[u8],
        limit: usize,
    ) -> Result<Vec<rustegon_cluster::range_desc::RangeDescriptor>, rustegon_mvcc::ReplicaError>
    {
        // Fast path: this node's replica of range 1, which may lag; a stale descriptor only
        // sends a request where it is refused (`RGN-3003`) and the cache then reads fresh.
        if self
            .store
            .descriptor(rustegon_cluster::range_desc::FIRST_RANGE_ID)
            .is_some()
        {
            return self.store.engine().scan_meta(key, limit);
        }
        self.scan_leaseholder(key, limit)
    }

    fn scan_meta_fresh(
        &self,
        key: &[u8],
        limit: usize,
    ) -> Result<Vec<rustegon_cluster::range_desc::RangeDescriptor>, rustegon_mvcc::ReplicaError>
    {
        self.scan_leaseholder(key, limit)
    }
}

/// Sends a range request frame to another node and returns its response frame (PD-551):
/// `rustegond` carries it over the peer tunnels. Blocking; called from the coordinator's
/// thread.
pub trait RangeSender: Send + Sync {
    /// Sends `frame` to node `node`. `deadline`: what is left of the request's deadline.
    ///
    /// # Errors
    /// [`SendError::NotSent`] when nothing left this node, [`SendError::Lost`] when the answer
    /// is lost.
    fn send(
        &self,
        node: u64,
        frame: Vec<u8>,
        deadline: Option<Duration>,
    ) -> Result<Vec<u8>, SendError>;
}

/// The [`RangeTransport`] of a pre-split store (module docs): a range is served here while
/// this node holds its lease (the fences wait out a late extension, PD-530); otherwise the
/// target is the node a refusal named last, else this node's view — the applied lease's
/// holder, or the Raft leader when the two differ (the lease follows the leadership and a node
/// hears of a new leader before it applies the lease entry that leader commits, as
/// `rustegond`'s call-level route, PD-522).
pub(crate) struct RaftRangeTransport {
    store: Arc<RaftStore>,
    node_id: u64,
    /// Range → the node the last refusal named.
    hints: Mutex<BTreeMap<u64, u64>>,
    sender: OnceLock<Arc<dyn RangeSender>>,
    /// Range → its replicas' nodes (voters first) and the next one to try, for ranges this
    /// node has no view of (no local replica, PD-623): a refusal without a leader moves on.
    replicas: Mutex<BTreeMap<u64, (Vec<u64>, usize)>>,
    /// The cluster's members as `rustegond` names them ([`EmbeddedDb::set_cluster_members`]).
    members: Mutex<Vec<u64>>,
    /// The HLC drains merge answers into ([`SchemaDrainBroadcast`]).
    hlc: OnceLock<Arc<Hlc>>,
    /// A sender for drains only, used when no range sender is installed (in-process test
    /// clusters whose range requests stay local on purpose).
    drain_sender: OnceLock<Arc<dyn RangeSender>>,
}

impl RaftRangeTransport {
    pub(crate) fn new(store: Arc<RaftStore>, node_id: u64) -> Self {
        Self {
            store,
            node_id,
            hints: Mutex::new(BTreeMap::new()),
            sender: OnceLock::new(),
            replicas: Mutex::new(BTreeMap::new()),
            members: Mutex::new(Vec::new()),
            hlc: OnceLock::new(),
            drain_sender: OnceLock::new(),
        }
    }

    /// Whether this node runs liveness: its schema lease cache then waits for a heartbeat
    /// (ADR-047 point 2).
    pub(crate) fn runs_liveness(&self) -> bool {
        self.store.liveness().is_some()
    }

    /// Every other node a drain must reach: the named members and the nodes of every range
    /// descriptor this store holds, but the decommissioned ones (ADR-047).
    fn drain_targets(&self) -> std::collections::BTreeSet<u64> {
        let mut nodes: std::collections::BTreeSet<u64> = self
            .members
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .copied()
            .collect();
        for d in self.store.descriptors() {
            nodes.extend(d.replicas.iter().map(|r| r.node_id));
        }
        nodes.remove(&self.node_id);
        skip_decommissioned(nodes, self.store.liveness().map(AsRef::as_ref))
    }

    /// This node's id.
    pub(crate) fn node_id(&self) -> u64 {
        self.node_id
    }

    /// Sends the node-level request `frame` to every other member `to` chooses, at once; each answer, `None`
    /// from a member that gave none within `wait` (down, partitioned, no sender yet).
    pub(crate) fn ask_members(
        &self,
        frame: &[u8],
        wait: Duration,
        to: impl Fn(u64) -> bool,
    ) -> Vec<(u64, Option<Vec<u8>>)> {
        let sender = self.sender.get().or_else(|| self.drain_sender.get());
        let trace = rustegon_common::trace::current();
        std::thread::scope(|scope| {
            let calls: Vec<_> = self
                .drain_targets()
                .into_iter()
                .filter(|&node| to(node))
                .map(|node| {
                    let call = scope.spawn(move || {
                        let send = || sender?.send(node, frame.to_vec(), Some(wait)).ok();
                        rustegon_common::trace::scope(trace, send)
                    });
                    (node, call)
                })
                .collect();
            calls
                .into_iter()
                .map(|(node, call)| (node, call.join().ok().flatten()))
                .collect()
        })
    }

    fn replica_turns(&self) -> std::sync::MutexGuard<'_, BTreeMap<u64, (Vec<u64>, usize)>> {
        self.replicas
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Records the replicas of the ranges of a new routing table (`routing_table`).
    fn set_replicas(&self, table: &[rustegon_cluster::range_desc::RangeDescriptor]) {
        let mut turns = self.replica_turns();
        let mut next = BTreeMap::new();
        for d in table {
            let mut nodes = d.voter_nodes();
            for r in &d.replicas {
                if !nodes.contains(&r.node_id) {
                    nodes.push(r.node_id);
                }
            }
            nodes.retain(|n| *n != self.node_id);
            let turn = turns.get(&d.range_id).map_or(0, |(_, t)| *t);
            next.insert(d.range_id, (nodes, turn));
        }
        *turns = next;
    }

    /// The HLC schema drains merge answers into (the coordinator's).
    pub(crate) fn set_hlc(&self, hlc: Arc<Hlc>) {
        let _ = self.hlc.set(hlc);
    }

    /// Installs the sender; `false` if one was installed already.
    pub(crate) fn set_sender(&self, sender: Arc<dyn RangeSender>) -> bool {
        self.sender.set(sender).is_ok()
    }

    fn hints(&self) -> std::sync::MutexGuard<'_, BTreeMap<u64, u64>> {
        self.hints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn target(&self, range_id: u64) -> Option<u64> {
        let me = Some(self.node_id);
        let hint = self
            .hints()
            .get(&range_id)
            .copied()
            .filter(|h| Some(*h) != me);
        if hint.is_some() {
            return hint;
        }
        let holder = self.store.leaseholder(range_id);
        let leader = self.store.leader(range_id);
        let view = match (holder, leader) {
            (Some(h), Some(l)) if h != l => Some(l),
            (Some(h), _) => Some(h),
            (None, leader) => leader,
        };
        view.filter(|t| Some(*t) != me).or_else(|| {
            // No view (no local replica, PD-623): the range's replicas in turn; the one asked
            // names the leaseholder in its refusal.
            let turns = self.replica_turns();
            let (nodes, turn) = turns.get(&range_id)?;
            nodes.get(turn % nodes.len().max(1)).copied()
        })
    }
}

impl RangeTransport for RaftRangeTransport {
    fn serves(&self, range_id: u64) -> bool {
        self.store.serves(range_id) || self.store.leaseholder(range_id) == Some(self.node_id)
    }

    fn send(
        &self,
        range_id: u64,
        request: Vec<u8>,
        deadline: Option<Duration>,
    ) -> Result<Vec<u8>, SendError> {
        let not_sent = |why: &str| {
            SendError::NotSent(
                Error::new(
                    ErrorCode::NotLeaseholder,
                    format!("range {range_id}: {why}"),
                )
                .with_retryable(true)
                .with_detail("range_id", range_id.to_string()),
            )
        };
        let target = self
            .target(range_id)
            .ok_or_else(|| not_sent("no leaseholder known"))?;
        let sender = self
            .sender
            .get()
            .ok_or_else(|| not_sent("no route to other nodes yet"))?;
        sender.send(target, request, deadline)
    }

    fn holds(&self, range_id: u64) -> bool {
        self.store.descriptor(range_id).is_some()
    }

    fn refused(&self, range_id: u64, error: &Error) {
        let leader = error.details().get("leader").and_then(|l| l.parse().ok());
        let mut hints = self.hints();
        if let Some(node) = leader {
            hints.insert(range_id, node);
        } else {
            // Nobody named: route by this node's own view again, or the next replica.
            if let Some((_, turn)) = self.replica_turns().get_mut(&range_id) {
                *turn = turn.wrapping_add(1);
            }
            hints.remove(&range_id);
        }
    }

    fn pause(&self, range_id: u64, slice: Duration) -> bool {
        // Without a replica here there is no view to wait on: the next attempt asks the next
        // replica in turn (PD-623). With one, a leader it hears of ends the pause (PD-751).
        // This node as the known leader does not end it (PD-823): a refusal naming no leader
        // then came from here, a replica that leads without its own term applied yet (the
        // right range of a split); the attempts would all be spent within milliseconds.
        let elsewhere = || {
            self.store
                .leader(range_id)
                .is_some_and(|l| l != self.node_id)
        };
        if self.store.descriptor(range_id).is_none() || elsewhere() {
            return false;
        }
        self.store.wait_progress(slice);
        !elsewhere()
    }
}

impl std::fmt::Debug for ClusterReplication {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClusterReplication")
            .field("node_id", &self.node_id)
            .field("voters", &self.voters)
            .finish_non_exhaustive()
    }
}

/// The error of an operation cluster mode does not offer (module docs).
pub(crate) fn refused(what: &str) -> Error {
    Error::new(
        ErrorCode::PreconditionFailed,
        format!("{what} is not available in cluster mode (cluster backup arrives with M13b)"),
    )
    .with_detail("reason", "cluster_mode")
}

/// Opens the range on a Raft replica over `engine` and the log in `log_dir`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn open_raft(
    cluster: ClusterReplication,
    fs: Arc<dyn FileSystem>,
    log_dir: &Path,
    log_options: LogStoreOptions,
    engine: Arc<LsmEngine>,
    gc: &Arc<GcThreshold>,
    clock: &Arc<dyn Clock>,
    hlc: &Arc<Hlc>,
) -> Result<OpenedRanges, Error> {
    let leases = LeaseOptions {
        clock: Arc::clone(clock),
        duration: cluster.lease_duration,
        max_clock_offset: cluster.max_clock_offset,
    };
    if !leases.is_valid() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!(
                "the lease duration ({:?}) must be at least four times the maximum clock                  offset ({:?})",
                cluster.lease_duration, cluster.max_clock_offset
            ),
        ));
    }
    let log = Arc::new(Mutex::new(
        LogStore::open(fs, log_dir, log_options).map_err(Error::from)?,
    ));
    // The store merges every applied state into the coordinator's HLC: a new leader then
    // starts its transactions above every acknowledged commit, whatever its clock (PD-c).
    // Leases on that same HLC: reads and writes are served by the leaseholder only
    // (replication.md §4).
    let mut store = RaftStore::new(engine, Arc::clone(&log), cluster.transport)
        .with_leases(Arc::clone(hlc), leases)
        .with_max_inflight_bytes(cluster.max_inflight_bytes)
        .with_workers(cluster.workers)
        // A replica the allocator places here is created by its leader's first message
        // (PD-670), opened as every other range of this node.
        .with_replica_template(RangeOptions {
            range_id: 0,
            replica_id: cluster.node_id,
            bootstrap: Membership::default(),
            election_ticks: ELECTION_TICKS,
            heartbeat_ticks: HEARTBEAT_TICKS,
            election_jitter_ticks: ELECTION_JITTER_TICKS,
            log_retention_entries: cluster.log_retention_entries,
        });
    if let Some(liveness) = cluster.liveness {
        store = store.with_liveness(liveness);
    }
    let store = Arc::new(store);
    // A new store is one range over the whole key space; a store whose ranges splits and
    // merges changed opens the persisted descriptors (replication.md §2 "Splits and merges",
    // "Restart").
    let descriptors = init_descriptors(
        store.engine(),
        &[],
        &Membership::voters(cluster.voters.clone()),
    )?;
    for descriptor in descriptors {
        // Only range 1 is ever initialized: every other range was split off an initialized
        // one and starts from the split's applied state (PD-542).
        if cluster.init && descriptor.range_id == RANGE_ID {
            init_range(&log, store.engine(), descriptor.range_id, cluster.node_id)?;
        }
        let options = RangeOptions {
            range_id: descriptor.range_id,
            replica_id: cluster.node_id,
            bootstrap: Membership::voters(cluster.voters.clone()),
            election_ticks: ELECTION_TICKS,
            heartbeat_ticks: HEARTBEAT_TICKS,
            election_jitter_ticks: ELECTION_JITTER_TICKS,
            log_retention_entries: cluster.log_retention_entries,
        };
        store.open_range_with(&options, descriptor)?;
    }
    let first = range_replica(&store, RANGE_ID, gc, clock, cluster.wait_limit);
    Ok(OpenedRanges {
        first,
        store,
        node_id: cluster.node_id,
        gc: Arc::clone(gc),
        wait_limit: cluster.wait_limit,
    })
}

/// `targets` without the nodes whose liveness record, in `liveness`, says `decommissioned`
/// (ADR-047 point 3): such a node fenced its schema lease cache before writing that record, so
/// none of its transactions acts under a value a later drain replaces. Without a view (no
/// liveness) or a record, a node stays.
fn skip_decommissioned(
    mut targets: std::collections::BTreeSet<u64>,
    liveness: Option<&rustegon_cluster::liveness::NodeLiveness>,
) -> std::collections::BTreeSet<u64> {
    if let Some(view) = liveness {
        targets.retain(|n| {
            view.record(*n).is_none_or(|r| {
                r.membership != rustegon_cluster::liveness::NodeMembership::Decommissioned
            })
        });
    }
    targets
}

/// How long a drain waits for each member's answer before waiting the lease out instead.
const DRAIN_WAIT: Duration = Duration::from_secs(2);

/// The schema drains of ADR-046 point 4 over the range request transport (protocol.md §11
/// `SchemaDrain`): every other member retires the keys and answers its HLC, merged here; for a
/// member that does not answer within [`DRAIN_WAIT`] (down, partitioned, no sender yet) the
/// drain waits until this node's HLC passes `commit_ts + lease`, past every deadline a member
/// could still hold for the replaced values.
pub(crate) struct SchemaDrainBroadcast(pub(crate) Arc<RaftRangeTransport>);

impl rustegon_txn::DrainPeers for SchemaDrainBroadcast {
    fn drain_peers(&self, keys: &[Vec<u8>], commit_ts: rustegon_mvcc::Timestamp, lease: Duration) {
        let transport = &self.0;
        let Some(hlc) = transport.hlc.get() else {
            return;
        };
        let frame = rustegon_txn::encode_drain(hlc.now(), DRAIN_WAIT, commit_ts, keys);
        let answers = transport.ask_members(&frame, DRAIN_WAIT, |_| true);
        let members = answers.len();
        let mut answered = true;
        // No short circuit: each answer is merged.
        for (node, answer) in answers {
            match answer.as_deref().map(rustegon_txn::decode_drained) {
                Some(Ok((clock, h))) => {
                    hlc.update(clock);
                    hlc.update(h);
                }
                Some(Err(e)) => {
                    tracing::debug!(node, error = %e, "schema drain refused");
                    answered = false;
                }
                None => answered = false,
            }
        }
        if answered {
            return;
        }
        // Some member may still act under the replaced values until its deadline, at most
        // `commit_ts + lease` (ADR-046 "Why it is safe"): this node's next step runs above it.
        let wall = commit_ts
            .wall
            .saturating_add(u64::try_from(lease.as_nanos()).unwrap_or(u64::MAX));
        tracing::info!(
            members,
            "schema drain: a member did not answer, waiting the lease out"
        );
        loop {
            let now = hlc.now();
            if now.wall > wall {
                return;
            }
            let left = Duration::from_nanos(wall - now.wall).min(Duration::from_millis(50));
            // A bounded blocking pause on the store (it may end early: the loop checks again).
            transport
                .store
                .wait_progress(left.max(Duration::from_millis(1)));
        }
    }
}

/// The store's coordinator: over `replica` alone ([`rustegon_txn::TxnCoordinator::new`]) for
/// one range; for a pre-split store (module docs, PD-556) one `RoutedRange` per range over this
/// node's replica of it (evaluators on the coordinator's `hlc`), routed through one
/// [`RaftRangeTransport`], returned for the sender to be installed later.
///
/// # Errors
/// `RGN-5001` for ranges out of key order (a bug: descriptors come sorted).
pub(crate) fn coordinator(
    opened: Option<OpenedRanges>,
    replica: &Arc<dyn Replica>,
    hlc: Arc<Hlc>,
    clock: &Arc<dyn Clock>,
    rng: &Arc<dyn Rng>,
    txn_config: rustegon_txn::TxnConfig,
) -> Result<
    (
        rustegon_txn::TxnCoordinator,
        Option<Arc<RaftRangeTransport>>,
    ),
    Error,
> {
    let Some(opened) = opened else {
        let coord = rustegon_txn::TxnCoordinator::new(
            Arc::clone(replica),
            hlc,
            Arc::clone(clock),
            Arc::clone(rng),
            txn_config,
        );
        return Ok((coord, None));
    };
    let transport = Arc::new(RaftRangeTransport::new(
        Arc::clone(&opened.store),
        opened.node_id,
    ));
    let layout = StoreLayout {
        store: Arc::clone(&opened.store),
        gc: opened.gc,
        clock: Arc::clone(clock),
        wait_limit: opened.wait_limit,
        transport: Arc::clone(&transport),
    };
    let router = rustegon_txn::DynamicRouter::new(
        Arc::new(layout),
        Arc::clone(&hlc),
        txn_config.ts_cache_capacity,
    )
    .map_err(|e| Error::new(ErrorCode::Internal, e.to_string()))?;
    let coord = rustegon_txn::TxnCoordinator::with_router(
        Arc::new(router),
        hlc,
        Arc::clone(clock),
        Arc::clone(rng),
        txn_config,
    );
    Ok((coord, Some(transport)))
}

/// The smallest closed timestamp this node applied over every range of the store
/// (change streams on a store of several ranges, data-model.md §9, PD-583): every write at
/// or below it is in this node's engine for good, whichever range holds it, whoever
/// coordinated it. Read from the engine, where a split writes the right range's copy in
/// the batch that creates it.
///
/// # Errors
/// `RGN-3001` (retryable) while a range has no closed timestamp yet (none published since
/// the store began, or a range merged away meanwhile); storage errors.
pub(crate) fn applied_closed_timestamp(
    store: &RaftStore,
) -> Result<rustegon_mvcc::Timestamp, Error> {
    // A change stream reads this node's engine: every range must have a replica here. Once
    // the allocator places ranges on a subset of the nodes (PD-675) a node without one of
    // them refuses (retryable: a node holding every range serves the stream) instead of
    // silently missing that range's events.
    let local: std::collections::BTreeSet<u64> =
        store.descriptors().iter().map(|d| d.range_id).collect();
    if let Some(missing) = routing_table(store)
        .iter()
        .find(|d| !local.contains(&d.range_id))
    {
        return Err(Error::new(
            ErrorCode::NotLeaseholder,
            format!(
                "range {} has no replica on this node: its changes are not here",
                missing.range_id
            ),
        )
        .with_retryable(true)
        .with_detail("range_id", missing.range_id.to_string())
        .with_detail("reason", "range_not_local"));
    }
    let mut resolved: Option<rustegon_mvcc::Timestamp> = None;
    for d in store.descriptors() {
        let ct = rustegon_cluster::closed_ts::read_closed(store.engine(), d.range_id)
            .map_err(Error::from)?
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::NotLeaseholder,
                    format!("range {} has no closed timestamp yet", d.range_id),
                )
                .with_retryable(true)
                .with_detail("range_id", d.range_id.to_string())
            })?;
        resolved = resolved.into_iter().chain([ct]).min();
    }
    resolved.ok_or_else(|| Error::new(ErrorCode::Internal, "a store without ranges"))
}

/// Writes the init entry of `range_id` on a new store (`ClusterReplication::init`, PD-380).
fn init_range(
    log: &rustegon_raft::group::SharedLog,
    engine: &LsmEngine,
    range_id: u64,
    node_id: u64,
) -> Result<(), Error> {
    // An engine that applied entries without a log to show for them (a single-node store
    // switched to cluster mode) would never apply the init entry: it is below its applied
    // index, so the range would stay without a configuration.
    let applied = read_applied_state(engine, range_id)
        .map_err(Error::from)?
        .applied_index;
    if applied > 0 {
        let log_is_new = log
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .last_index(range_id)
            == 0;
        if log_is_new {
            return Err(Error::new(
                ErrorCode::PreconditionFailed,
                format!(
                    "cluster.bootstrap = \"init\" needs a new store: range {range_id} already                      applied entries up to {applied} without a Raft log"
                ),
            )
            .with_detail("reason", "store_not_new"));
        }
        return Ok(());
    }
    let initialized = rustegon_raft::group::init_group(log, range_id, node_id)
        .map_err(|e| Error::new(ErrorCode::Internal, format!("range {range_id}: {e}")))?;
    if initialized {
        tracing::info!(range_id, node_id, "cluster initialized: init entry written");
    }
    Ok(())
}

impl EmbeddedDb {
    /// [`EmbeddedDb::open_with_log_options`] in cluster mode (module docs): the store's range
    /// is a replica of a Raft group whose members are `cluster.voters`, speaking through
    /// `cluster.transport`. The caller starts the transport and the ticker on
    /// [`EmbeddedDb::raft_store`] afterwards; until then a group of several voters elects no
    /// leader and proposals answer `RGN-3001`. Deadlines are measured on `clock`.
    ///
    /// # Errors
    /// As [`EmbeddedDb::open_with_log_options`]; corruption when the log was purged past the
    /// engine (TC-REP-007).
    #[allow(clippy::too_many_arguments)]
    pub fn open_cluster(
        fs: Arc<dyn FileSystem>,
        root: &Path,
        clock: Arc<dyn Clock>,
        rng: Arc<dyn Rng>,
        options: EngineOptions,
        kek: Option<Arc<dyn rustegon_storage::encryption::KekProvider>>,
        log_options: LogStoreOptions,
        cluster: ClusterReplication,
    ) -> Result<Self, Error> {
        let store_lock = StoreLock::acquire(fs.as_ref(), root)?;
        backup::refuse_unfinished_restore(fs.as_ref(), root)?;
        Self::open_locked(
            store_lock,
            fs,
            root,
            clock,
            rng,
            options,
            kek,
            log_options,
            Some(cluster),
        )
    }

    /// The node's Raft store in cluster mode (`None` on a single node): the transport and the
    /// ticker deliver messages and ticks to it.
    #[must_use]
    pub fn raft_store(&self) -> Option<&Arc<RaftStore>> {
        self.raft.as_ref()
    }

    /// The replication lag gauges of the followers of every range this node leads
    /// (replication.md §7, exported at `/metrics`): empty on a single node and on a node that
    /// leads nothing.
    #[must_use]
    pub fn replication_lag_samples(&self) -> Vec<rustegon_cluster::replication_lag::LagSample> {
        self.raft
            .as_deref()
            .map(rustegon_cluster::replication_lag::samples)
            .unwrap_or_default()
    }

    /// Raft proposals this node made as a leader since it started ([`RaftStore::proposals`]);
    /// 0 on a single node, which has no Raft group.
    #[must_use]
    pub fn raft_proposals(&self) -> u64 {
        self.raft.as_deref().map_or(0, RaftStore::proposals)
    }

    /// Ranges this node leads; 1 on a single node, which serves its only range.
    #[must_use]
    pub fn leader_ranges(&self) -> u64 {
        self.raft.as_deref().map_or(1, RaftStore::leader_ranges)
    }

    /// Ranges of this node out of service until they rebuilt themselves from their leader
    /// (corrupt data or a failed apply; NFR-REL-003, ADR-052); 0 on a single node.
    #[must_use]
    pub fn quarantined_ranges(&self) -> u64 {
        self.raft
            .as_deref()
            .map_or(0, RaftStore::quarantined_ranges)
    }

    /// Publishes the closed timestamp of every range whose lease this node holds,
    /// [`EmbeddedDb::cdc_lag`] behind the clock (`closed_ts.target_duration_ms`; replication.md
    /// §5, TC-REP-006; per range, PD-578 (a)), and returns the smallest closed timestamp those
    /// ranges' replicas applied then. `None` on a single node and on a node that holds no
    /// lease. `rustegond` runs it periodically; change streams also run it at each poll
    /// ([`EmbeddedDb::cdc_resolved`]).
    ///
    /// # Errors
    /// The first range's error when no range published (`RGN-3001` when the lease or the
    /// leadership moved meanwhile; proposal errors).
    pub fn publish_closed_timestamp(&self) -> Result<Option<rustegon_mvcc::Timestamp>, Error> {
        let Some(store) = self.raft.as_ref() else {
            return Ok(None);
        };
        let mut closed: Option<rustegon_mvcc::Timestamp> = None;
        let mut failure = None;
        for (range_id, published) in self
            .coord
            .publish_closed_timestamps(self.cdc_lag(), &|id| store.serves(id))
        {
            match published {
                Ok(ct) => closed = closed.into_iter().chain(ct).min(),
                Err(e) => {
                    tracing::debug!(range_id, error = %e, "closed timestamp not published");
                    failure.get_or_insert(e);
                }
            }
        }
        match (closed, failure) {
            (None, Some(e)) => Err(e.into()),
            (closed, _) => Ok(closed),
        }
    }

    /// Meta1 in range 1 as this node reaches it (`ClusterMeta`); `None` on a single node.
    #[must_use]
    pub fn meta1(&self) -> Option<Arc<ClusterMeta>> {
        let store = self.raft.as_ref()?;
        Some(Arc::new(ClusterMeta {
            store: Arc::clone(store),
            router: Arc::clone(self.coord.router()),
            config: self.coord.config().clone(),
        }))
    }

    /// Whether the store runs in cluster mode.
    #[must_use]
    pub fn is_cluster(&self) -> bool {
        self.raft.is_some()
    }

    /// Whether the store holds several ranges now (split at runtime, lane ST): every call then
    /// runs on the node it reaches, whose coordinator routes every key to its range's
    /// leaseholder (module docs); with one range calls are forwarded whole (PD-570).
    #[must_use]
    pub fn is_split(&self) -> bool {
        self.raft
            .as_ref()
            .is_some_and(|s| s.descriptors().len() > 1)
    }

    /// Whether this node serves (holds the lease of) at least one range now; always true on a
    /// single node. The MVCC GC pass of a node collects exactly the ranges it serves, so a node
    /// serving none has nothing to collect (PD-754 (2): gating on range 1 alone left the ranges
    /// leased elsewhere uncollected).
    #[must_use]
    pub fn serves_any_range(&self) -> bool {
        self.raft
            .as_ref()
            .is_none_or(|s| s.descriptors().iter().any(|d| s.serves(d.range_id)))
    }

    /// Whether this node serves range 1, the system records; always true on a single node.
    #[must_use]
    pub fn serves_first_range(&self) -> bool {
        self.raft
            .as_ref()
            .is_none_or(|s| s.serves(rustegon_cluster::range_desc::FIRST_RANGE_ID))
    }

    /// Names every member of the cluster (node ids), so that schema drains (ADR-046 point 4)
    /// reach nodes holding no replica too; nodes of this store's range descriptors are always
    /// included. No effect on a single node.
    pub fn set_cluster_members(&self, members: Vec<u64>) {
        if let Some(t) = &self.range_transport {
            *t.members
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = members;
        }
    }

    /// Installs how this node reaches the other nodes' ranges (module docs); `false` on a
    /// single node or when a sender is installed already.
    pub fn set_range_sender(&self, sender: Arc<dyn RangeSender>) -> bool {
        self.range_transport
            .as_ref()
            .is_some_and(|t| t.set_sender(sender))
    }

    /// Evaluates a range request frame another node's coordinator sent (PD-551) and returns
    /// the response frame (`rustegon_txn::TxnCoordinator::serve_range_request`). Blocking.
    #[must_use]
    pub fn serve_range_request(&self, frame: &[u8]) -> Vec<u8> {
        self.coord.serve_range_request(frame)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use rustegon_cluster::lease::{DEFAULT_LEASE_DURATION, DEFAULT_MAX_CLOCK_OFFSET};
    use rustegon_doc::{Document, Value};
    use rustegon_raft::group::PeerMessage;
    use rustegon_sim_api::{OsRng, StdFileSystem, SystemClock};

    use super::*;

    /// A group of one sends nothing.
    struct NoPeers;

    impl Transport for NoPeers {
        fn send(&self, _: u64, _: PeerMessage) {}
    }

    fn open(dir: &Path) -> EmbeddedDb {
        let db = EmbeddedDb::open_cluster(
            Arc::new(StdFileSystem),
            dir,
            Arc::new(SystemClock::new()),
            Arc::new(OsRng),
            EngineOptions::default(),
            None,
            LogStoreOptions::default(),
            ClusterReplication {
                node_id: 1,
                voters: vec![1],
                init: false,
                transport: Arc::new(NoPeers),
                log_retention_entries: 10,
                max_inflight_bytes: rustegon_raft::settings::DEFAULT_MAX_INFLIGHT_BYTES,
                // Two workers: the range runs on one of them, the other stays empty.
                workers: 2,
                wait_limit: Some(Duration::from_secs(10)),
                lease_duration: DEFAULT_LEASE_DURATION,
                max_clock_offset: DEFAULT_MAX_CLOCK_OFFSET,
                liveness: None,
            },
        )
        .unwrap();
        // No ticker here: one tick lets the lone voter take its lease (replication.md §4).
        let store = db.raft_store().unwrap();
        store.tick();
        assert!(store.serves(RANGE_ID));
        db
    }

    /// M5 lane WR: a store in cluster mode serves documents through its Raft replica (a group
    /// of one leads at once), keeps them across a reopen, and refuses what rests on the single
    /// voter's log with RGN-2009 `reason = cluster_mode`.
    #[test]
    fn fr_rep_001_cluster_store_serves_documents_and_refuses_backup_and_the_local_replica() {
        let dir = tempfile::tempdir().unwrap();
        let mut doc = Document::new();
        doc.insert("_id", Value::Int64(1));
        {
            let db = open(dir.path());
            assert!(db.is_cluster() && db.is_healthy());
            db.create_database("shop", &rustegon_catalog::DatabaseOptions::default())
                .unwrap();
            put(&db, &doc);
            let err = db.replica().unwrap_err();
            assert_eq!(err.code(), ErrorCode::PreconditionFailed);
            assert_eq!(
                err.details().get("reason").map(String::as_str),
                Some("cluster_mode")
            );
            let snapshot = db
                .pin_snapshot(&super::super::FenceOptions::default())
                .unwrap();
            let err = db
                .checkpoint_at(&snapshot, &dir.path().join("cp"))
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::PreconditionFailed, "{err}");
            // The logical dump too: this node's engine is not the whole cluster (PD-303).
            let snapshot = std::sync::Arc::new(snapshot);
            let db = std::sync::Arc::new(db);
            let err = db
                .scan_at(
                    &snapshot,
                    "shop",
                    "items",
                    super::super::ScanOptions::default(),
                )
                .err()
                .unwrap();
            assert_eq!(err.code(), ErrorCode::PreconditionFailed, "{err}");
            assert_eq!(
                err.details().get("reason").map(String::as_str),
                Some("cluster_mode")
            );
            db.flush().unwrap();
        }
        let db = open(dir.path());
        assert!(db.get("shop", "items", &Value::Int64(1)).unwrap().is_some());
    }

    /// A node's clock, `offset` ahead of the system's wall time.
    struct Skewed {
        system: SystemClock,
        offset: Duration,
    }

    impl Clock for Skewed {
        fn monotonic(&self) -> Duration {
            self.system.monotonic()
        }
        fn wall(&self) -> std::time::SystemTime {
            self.system.wall() + self.offset
        }
        fn sleep(&self, d: Duration) -> rustegon_sim_api::BoxFuture<'static, ()> {
            self.system.sleep(d)
        }
    }

    /// The in-memory network of a test cluster: messages wait here until the pump delivers
    /// them; while `cut` is set they are dropped, while `hold` is set they wait (the pump still
    /// ticks: a loaded host delaying the messages).
    #[derive(Default)]
    struct Net {
        queue: std::sync::Mutex<std::collections::VecDeque<(u64, PeerMessage)>>,
        cut: std::sync::atomic::AtomicBool,
        hold: std::sync::atomic::AtomicBool,
    }

    impl Transport for Net {
        fn send(&self, range_id: u64, message: PeerMessage) {
            self.queue.lock().unwrap().push_back((range_id, message));
        }
    }

    /// No node is ticked.
    const NOBODY: usize = usize::MAX;
    /// Every node is ticked (leaders of different ranges on different nodes).
    const EVERYONE: usize = usize::MAX - 1;

    /// Three nodes in one process, a pump thread delivering their messages and ticking the one
    /// node `ticking` names: the others never time out, so the test, not the election jitter,
    /// decides who leads.
    /// The fragment counters of `rustegon_txn::fragment` and `rustegon_query::fragment` are
    /// process-wide, so a test that reads them must be the only trio running: in one process
    /// (`cargo test`, as the Linux container step of the gate runs it; nextest gives each test
    /// its own process) the other trios' queries were counted too (`left: 4, right: 1` in
    /// `gate-m14-lx-1.log`); the fragment budget is process-wide too. Every trio holds this
    /// gate shared, [`Trio::start_alone`] exclusively.
    ///
    /// Not an `RwLock`: a test with two trios takes the shared side twice on one thread, which
    /// an `RwLock` with a writer waiting turns into a deadlock. Here a shared entry waits only
    /// for a trio that *is* alone, never for one that waits to be.
    struct Gate {
        /// Trios inside, and whether one of them is alone.
        inside: Mutex<(usize, bool)>,
        changed: std::sync::Condvar,
    }

    static TRIOS: Gate = Gate {
        inside: Mutex::new((0, false)),
        changed: std::sync::Condvar::new(),
    };

    /// A trio's place inside [`TRIOS`], given back when it is dropped.
    struct Isolation {
        alone: bool,
    }

    impl Isolation {
        fn enter(alone: bool) -> Self {
            let poisoned = std::sync::PoisonError::into_inner;
            let mut inside = TRIOS.inside.lock().unwrap_or_else(poisoned);
            while inside.1 || (alone && inside.0 > 0) {
                inside = TRIOS.changed.wait(inside).unwrap_or_else(poisoned);
            }
            inside.0 += 1;
            inside.1 = alone;
            Self { alone }
        }
    }

    impl Drop for Isolation {
        fn drop(&mut self) {
            let mut inside = TRIOS
                .inside
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            inside.0 -= 1;
            if self.alone {
                inside.1 = false;
            }
            TRIOS.changed.notify_all();
        }
    }

    struct Trio {
        dbs: Vec<Arc<EmbeddedDb>>,
        stores: Vec<Arc<RaftStore>>,
        clocks: Vec<Arc<Skewed>>,
        net: Arc<Net>,
        ticking: Arc<std::sync::atomic::AtomicUsize>,
        stop: Arc<std::sync::atomic::AtomicBool>,
        pump: Option<std::thread::JoinHandle<()>>,
        /// Leadership messages the pump delivered (votes, transfers), for [`Trio::diagnose`].
        events: Arc<Mutex<Vec<String>>>,
        _dirs: Vec<tempfile::TempDir>,
        /// Dropped last: the nodes stop before another trio may count on being alone.
        _isolation: Isolation,
    }

    impl Trio {
        /// Node `i + 1` runs `offsets[i]` ahead; node 1 leads on return.
        fn start(offsets: [Duration; 3]) -> Self {
            Self::start_isolated(offsets, Isolation::enter(false))
        }

        /// As [`Trio::start`], with no other trio of this process running until it is dropped:
        /// for the tests that read process-wide counters (`TRIOS`).
        fn start_alone(offsets: [Duration; 3]) -> Self {
            Self::start_isolated(offsets, Isolation::enter(true))
        }

        #[allow(clippy::disallowed_methods, clippy::too_many_lines)]
        fn start_isolated(offsets: [Duration; 3], isolation: Isolation) -> Self {
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

            let net = Arc::new(Net::default());
            let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
            let clocks: Vec<Arc<Skewed>> = offsets
                .iter()
                .map(|&offset| {
                    Arc::new(Skewed {
                        system: SystemClock::new(),
                        offset,
                    })
                })
                .collect();
            let dbs: Vec<Arc<EmbeddedDb>> = dirs
                .iter()
                .zip(&clocks)
                .zip(1u64..)
                .map(|((dir, clock), id)| {
                    Arc::new(
                        EmbeddedDb::open_cluster(
                            Arc::new(StdFileSystem),
                            dir.path(),
                            Arc::clone(clock) as Arc<dyn Clock>,
                            Arc::new(OsRng),
                            EngineOptions::default(),
                            None,
                            LogStoreOptions::default(),
                            ClusterReplication {
                                node_id: id,
                                voters: vec![1, 2, 3],
                                init: false,
                                transport: Arc::clone(&net) as Arc<dyn Transport>,
                                log_retention_entries: 1000,
                                max_inflight_bytes:
                                    rustegon_raft::settings::DEFAULT_MAX_INFLIGHT_BYTES,
                                workers: 2,
                                wait_limit: Some(Duration::from_secs(30)),
                                lease_duration: DEFAULT_LEASE_DURATION,
                                max_clock_offset: DEFAULT_MAX_CLOCK_OFFSET,
                                liveness: None,
                            },
                        )
                        .unwrap(),
                    )
                })
                .collect();
            let stores: Vec<Arc<RaftStore>> = dbs
                .iter()
                .map(|d| Arc::clone(d.raft_store().unwrap()))
                .collect();
            install_drain_senders(&dbs);
            let ticking = Arc::new(AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let events = Arc::new(Mutex::new(Vec::new()));
            let pump = {
                let (net, stores, ticking, stop, events) = (
                    Arc::clone(&net),
                    stores.clone(),
                    Arc::clone(&ticking),
                    Arc::clone(&stop),
                    Arc::clone(&events),
                );
                let born = std::time::Instant::now();
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        // Only what is queued now: a steady stream of proposals (a change
                        // stream publishes a closed timestamp at each poll) would otherwise keep
                        // the queue from emptying and starve the ticks, hence the lease
                        // extensions, for seconds (a 3 s lease then lapses mid-test).
                        let queued_now = if net.hold.load(Ordering::Relaxed) {
                            0
                        } else {
                            net.queue.lock().unwrap().len()
                        };
                        for _ in 0..queued_now {
                            let queued = net.queue.lock().unwrap().pop_front();
                            let Some((range, message)) = queued else {
                                break;
                            };
                            if net.cut.load(Ordering::Relaxed) {
                                continue;
                            }
                            let to = usize::try_from(message.to()).unwrap() - 1;
                            let kind = message.kind();
                            // How a leadership changed: an election (votes) or a transfer
                            // (`MsgTimeoutNow` to the transferee).
                            if kind.contains("Vote")
                                || kind.contains("Transfer")
                                || kind.contains("TimeoutNow")
                            {
                                events.lock().unwrap().push(format!(
                                    "{:>6} ms {kind} {}->{} term {}",
                                    born.elapsed().as_millis(),
                                    message.from(),
                                    message.to(),
                                    message.term()
                                ));
                            }
                            stores[to].step(range, message);
                        }
                        match ticking.load(Ordering::Relaxed) {
                            EVERYONE => stores.iter().for_each(|s| s.tick()),
                            node => {
                                if let Some(store) = stores.get(node) {
                                    store.tick();
                                }
                            }
                        }
                        std::thread::sleep(Duration::from_millis(1));
                    }
                })
            };
            let trio = Self {
                dbs,
                stores,
                clocks,
                net,
                ticking,
                stop,
                pump: Some(pump),
                events,
                _dirs: dirs,
                _isolation: isolation,
            };
            Trio::until("node 1 to serve", || trio.stores[0].serves(RANGE_ID));
            trio.dbs[0]
                .create_database("shop", &rustegon_catalog::DatabaseOptions::default())
                .unwrap();
            trio
        }

        /// Waits (real time, bounded) until `done` holds.
        #[allow(clippy::disallowed_methods)]
        fn until(what: &str, mut done: impl FnMut() -> bool) {
            let start = std::time::Instant::now();
            while !done() {
                assert!(
                    start.elapsed() < Duration::from_secs(60),
                    "gave up waiting for {what}"
                );
                std::thread::sleep(Duration::from_millis(2));
            }
        }

        /// What decides who serves range 1, for a failure message: the leadership messages
        /// delivered so far, then each node's leader, lease and clock.
        fn diagnose(&self) -> String {
            let mut out = self.events.lock().unwrap().clone();
            for (i, store) in self.stores.iter().enumerate() {
                out.push(format!(
                    "node {}: leader {:?}, serves {}, lease {:?}, clock {:?}",
                    i + 1,
                    store.leader(RANGE_ID),
                    store.serves(RANGE_ID),
                    store.lease(RANGE_ID),
                    self.clocks[i].wall()
                ));
            }
            out.join("\n")
        }

        /// [`Trio::until`], with [`Trio::diagnose`] in the failure message.
        #[allow(clippy::disallowed_methods)]
        fn until_or_dump(&self, what: &str, mut done: impl FnMut() -> bool) {
            let start = std::time::Instant::now();
            while !done() {
                assert!(
                    start.elapsed() < Duration::from_secs(60),
                    "gave up waiting for {what}:\n{}",
                    self.diagnose()
                );
                std::thread::sleep(Duration::from_millis(2));
            }
        }

        /// Moves range 1's leadership from node `from + 1` to node `to + 1` by a transfer, with
        /// nobody ticking until `to + 1` leads, then only `to + 1` ticking. DEC-050 (2): if
        /// `from + 1` kept ticking while the transfer is delayed (a descheduled test thread under
        /// load), it gave the transfer up after its election timeout with its lease already
        /// handed over; the nodes that do not tick then stay in their leader lease and refuse
        /// every vote of the transferee, so nobody served again.
        ///
        /// The move is `transfer_lease`, asked again until it is accepted: `transfer_leader`
        /// hands the lease over only if no lease proposal is in flight, and otherwise moves
        /// the leadership alone, leaving the transferee to wait the old lease out by its own
        /// clock — an hour here when `from + 1` runs an hour ahead (the second cause of
        /// `fr_con_004_new_leader_with_a_lagging_clock_*`, seen in `gate-m14-dz-1.log`: a
        /// transfer asked while the lease's extension was pending).
        fn move_leadership(&self, from: usize, to: usize) {
            self.tick_only(NOBODY);
            let target = u64::try_from(to).unwrap() + 1;
            self.until_or_dump("the lease move to be accepted", || {
                self.stores[from].transfer_lease(RANGE_ID, target).is_ok()
            });
            self.until_or_dump("the transferee to lead", || {
                self.stores[to].is_leader(RANGE_ID)
            });
            self.tick_only(to);
        }

        fn tick_only(&self, node: usize) {
            self.ticking
                .store(node, std::sync::atomic::Ordering::Relaxed);
        }

        /// Lets each node's coordinator reach the ranges other nodes lead (`rustegond` sends
        /// range requests over its peer tunnels; here a call of the other node's engine).
        fn connect(&self) {
            let nodes: Vec<std::sync::Weak<EmbeddedDb>> =
                self.dbs.iter().map(Arc::downgrade).collect();
            for db in &self.dbs {
                assert!(db.set_range_sender(Arc::new(InProcess(nodes.clone()))));
            }
        }

        /// The key of document `id` of `shop.items`.
        fn doc_key(&self, id: i64) -> Vec<u8> {
            let c = self.dbs[0].collection("shop", "items").unwrap().unwrap();
            rustegon_doc::keyspace::document_key(
                c.database_id,
                c.id,
                c.shard_key.shard_hash(),
                &Value::Int64(id),
            )
            .unwrap()
        }

        /// `ALTER COLLECTION shop.items SPLIT AT (id)` on node 1 (`EmbeddedDb::split_at`,
        /// performed by node 1's split queue); returns once every node applied it.
        #[allow(clippy::disallowed_methods)]
        /// Waits until node 2 reads every range of `shop.items` (a range just split may not
        /// have a leader yet: the read fails with a retryable error until it has).
        fn until_node_2_reads_items(&self) {
            let p = rustegon_query::Params::new();
            Trio::until("node 2 to read every range of shop.items", || {
                self.dbs[1]
                    .query("shop", "FROM shop.items SELECT _id", &p)
                    .is_ok()
            });
        }

        fn split_at_doc(&self, id: i64) {
            use rustegon_cluster::split_queue::{QueueOptions, Tracker};

            let db = &self.dbs[0];
            let key = self.doc_key(id);
            let before = self.stores[0].descriptors().len();
            std::thread::scope(|s| {
                let split = s.spawn(|| db.split_at(std::slice::from_ref(&key)));
                let mut tracker = Tracker::default();
                Trio::until("the split queue to split", || {
                    db.run_split_queue(&mut tracker, &QueueOptions::default())
                        .unwrap()
                        .is_some()
                });
                split.join().unwrap().unwrap();
            });
            Trio::until("every node to apply the split", || {
                self.stores
                    .iter()
                    .all(|s| s.descriptors().len() == before + 1)
            });
        }

        /// The first id from `from` on whose document lands at or after document `split`'s key
        /// (`right`) or before it: `_id`s are hashed, so keys do not follow the ids' order.
        fn id_on(&self, right: bool, split: i64, from: i64) -> i64 {
            let at = self.doc_key(split);
            (from..from + 1000)
                .find(|&i| (self.doc_key(i) >= at) == right)
                .unwrap()
        }

        /// The closed timestamp node `i + 1` applied for `range`.
        fn closed_of(&self, i: usize, range: u64) -> Option<rustegon_mvcc::Timestamp> {
            self.stores[i].closed_timestamp(range).map(|(ts, _)| ts)
        }

        /// The write timestamp of the intent on document `id` (node 1's engine).
        fn intent_ts(&self, id: i64) -> rustegon_mvcc::Timestamp {
            rustegon_mvcc::MvccReader::new(self.stores[0].engine(), None)
                .get_intent(&self.doc_key(id))
                .unwrap()
                .expect("an intent")
                .meta
                .write_ts
        }

        /// Waits until every node applied what node 1 applied, then checks that no replica
        /// saw a closed-timestamp promise broken (TC-REP-006).
        fn assert_promises_kept(&self) {
            for d in self.stores[0].descriptors() {
                let id = d.range_id;
                Trio::until("every node to apply everything", || {
                    let applied = self.stores[0].applied_state(id).applied_index;
                    self.stores
                        .iter()
                        .all(|s| s.applied_state(id).applied_index >= applied)
                });
            }
            let broken: Vec<u64> = self.stores.iter().map(|s| s.closed_violations()).collect();
            assert_eq!(broken, [0, 0, 0]);
        }
    }

    /// Range requests between the nodes of a [`Trio`] (`Trio::connect`).
    /// Schema drains reach every node of a test cluster (ADR-046), whether or not its range
    /// requests do (`Trio::connect`).
    fn install_drain_senders(dbs: &[Arc<EmbeddedDb>]) {
        let nodes: Vec<std::sync::Weak<EmbeddedDb>> = dbs.iter().map(Arc::downgrade).collect();
        for db in dbs {
            let transport = db.range_transport.as_ref().unwrap();
            let _ = transport
                .drain_sender
                .set(Arc::new(InProcess(nodes.clone())));
        }
    }

    struct InProcess(Vec<std::sync::Weak<EmbeddedDb>>);

    impl RangeSender for InProcess {
        fn send(
            &self,
            node: u64,
            frame: Vec<u8>,
            _deadline: Option<Duration>,
        ) -> Result<Vec<u8>, SendError> {
            let db = usize::try_from(node)
                .ok()
                .and_then(|n| self.0.get(n.checked_sub(1)?))
                .and_then(std::sync::Weak::upgrade)
                .ok_or_else(|| {
                    SendError::NotSent(
                        Error::new(ErrorCode::NotLeaseholder, "no such node").with_retryable(true),
                    )
                })?;
            Ok(db.serve_range_request(&frame))
        }
    }

    impl Drop for Trio {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
            if let Some(pump) = self.pump.take() {
                let _ = pump.join();
            }
        }
    }

    /// Runs a setup write, retrying a refusal before anything was written (`RGN-3001`,
    /// retryable): under a loaded host a leader that missed its quorum for an election timeout
    /// steps down (check-quorum) and is elected again, and a test's setup must not fail on that
    /// window, as no client would.
    #[allow(clippy::disallowed_methods)] // Paced on the OS clock, like the pump thread.
    fn retried<T>(mut write: impl FnMut() -> Result<T, Error>) -> T {
        let start = std::time::Instant::now();
        loop {
            match write() {
                Ok(done) => return done,
                Err(e)
                    if e.code() == ErrorCode::NotLeaseholder
                        && e.retryable()
                        && start.elapsed() < Duration::from_secs(60) =>
                {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => panic!("setup write: {e}"),
            }
        }
    }

    /// Inserts `d` into `shop.items` through `db` ([`retried`]).
    fn put(db: &EmbeddedDb, d: &Document) {
        retried(|| db.insert("shop", "items", d));
    }

    fn doc(id: i64) -> Document {
        let mut doc = Document::new();
        doc.insert("_id", Value::Int64(id));
        doc
    }

    /// PD-c (linearizability across a leader change; replication.md §2 "Raft replica"): node 1,
    /// whose clock is an hour ahead, leads and commits a write; the leadership moves to node 2,
    /// whose clock is an hour behind that write. A read on node 2 started after the
    /// acknowledgement sees the write, because node 2 merged the applied commands' timestamps
    /// into its HLC before it could lead. Without the merge node 2 reads an hour in the past and
    /// misses even the database.
    #[test]
    fn fr_con_004_new_leader_with_a_lagging_clock_reads_the_acknowledged_write() {
        let trio = Trio::start([Duration::from_secs(3600), Duration::ZERO, Duration::ZERO]);
        put(&trio.dbs[0], &doc(1));
        trio.move_leadership(0, 1);
        // DEC-050 (2): it failed here twice under a whole suite's load (`move_leadership`).
        trio.until_or_dump("node 2 to serve", || trio.stores[1].serves(RANGE_ID));
        let read = trio.dbs[1].get("shop", "items", &Value::Int64(1));
        assert!(
            matches!(read, Ok(Some(_))),
            "the new leader missed the acknowledged write: {read:?}"
        );
    }

    /// PD-830 (FR-TXN-002): an insert that is a transaction of its own (ADR-056: no intent)
    /// passes its deadline while the followers are late, and commits once they answer, node 1
    /// still leading. A SERIALIZABLE transaction begun in between reads the document twice, with
    /// that commit in the middle: both reads say the same.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn pd_830_a_write_decided_after_its_deadline_does_not_change_what_others_read() {
        use std::sync::{atomic::Ordering, mpsc};

        let trio = Trio::start([Duration::ZERO; 3]);
        put(&trio.dbs[0], &doc(1));
        // Nobody steps down: node 1 keeps its term and its lease (3 s) throughout.
        trio.tick_only(NOBODY);
        trio.net.hold.store(true, Ordering::Relaxed);
        let writer = trio.dbs[0].begin(&crate::TxnOptions::default());
        writer.set_one_request();
        let deadline = trio.clocks[0].monotonic() + Duration::from_millis(200);
        let outcome = rustegon_txn::with_deadline(Some(deadline), || {
            writer.insert("shop", "items", &doc(7))?;
            writer.commit()
        });
        assert_eq!(outcome.unwrap_err().code(), ErrorCode::CommitOutcomeUnknown);
        let (first, reads) = mpsc::channel();
        let reader = {
            let db = Arc::clone(&trio.dbs[0]);
            let (go, resume) = mpsc::channel::<()>();
            let thread = std::thread::spawn(move || {
                let txn = db.begin(&crate::TxnOptions::default());
                let read = || {
                    txn.get("shop", "items", &Value::Int64(7))
                        .unwrap()
                        .is_some()
                };
                first.send(read()).unwrap();
                resume.recv().unwrap();
                first.send(read()).unwrap();
            });
            (go, thread)
        };
        // The first read either comes now or waits for the outcome.
        let early = reads.recv_timeout(Duration::from_millis(500)).ok();
        trio.net.hold.store(false, Ordering::Relaxed);
        Trio::until("the insert to commit", || {
            trio.dbs[0]
                .get("shop", "items", &Value::Int64(7))
                .is_ok_and(|found| found.is_some())
        });
        let before = early.unwrap_or_else(|| reads.recv().unwrap());
        reader.0.send(()).unwrap();
        let after = reads.recv().unwrap();
        reader.1.join().unwrap();
        assert_eq!(before, after, "one transaction read two states");
    }

    /// DEC-050 (2): a transfer whose messages wait 300 ms (as a loaded host delays them) still
    /// moves the leadership, because nobody ticks while it is under way
    /// (`Trio::move_leadership`); with node 1 ticking meanwhile (the order the tests used), it
    /// gives the transfer up and nobody serves again: the failure of
    /// `fr_con_004_new_leader_with_a_lagging_clock_reads_the_acknowledged_write`.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn dec_050_a_delayed_leader_transfer_still_moves_the_leadership() {
        use std::sync::atomic::Ordering;

        let trio = Trio::start([Duration::from_secs(3600), Duration::ZERO, Duration::ZERO]);
        put(&trio.dbs[0], &doc(1));
        trio.tick_only(NOBODY);
        trio.net.hold.store(true, Ordering::Relaxed);
        trio.stores[0].transfer_leader(RANGE_ID, 2).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        trio.net.hold.store(false, Ordering::Relaxed);
        trio.until_or_dump("node 2 to lead", || trio.stores[1].is_leader(RANGE_ID));
        trio.tick_only(1);
        trio.until_or_dump("node 2 to serve", || trio.stores[1].serves(RANGE_ID));
        assert!(matches!(
            trio.dbs[1].get("shop", "items", &Value::Int64(1)),
            Ok(Some(_))
        ));
    }

    /// FR-CON-001 (replication.md §4 "Timestamp cache"): a transaction begins on node 2; node
    /// 1, the leaseholder, whose clock is an hour ahead, then serves a read of a document that
    /// does not exist, at a timestamp above that transaction's. The lease moves to node 2 and
    /// the transaction inserts that document: its write is pushed above the read node 1
    /// served, although node 2's timestamp cache never saw that read (its low-water mark is
    /// the start of the new lease).
    #[test]
    fn fr_con_001_write_below_a_read_of_the_previous_leaseholder_is_pushed() {
        let trio = Trio::start([Duration::from_secs(3600), Duration::ZERO, Duration::ZERO]);
        let writer = trio.dbs[1].begin(&crate::TxnOptions::default());
        let reader = trio.dbs[0].begin(&crate::TxnOptions::default());
        assert!(
            reader
                .get("shop", "items", &Value::Int64(5))
                .unwrap()
                .is_none()
        );
        let read_ts = reader.commit().unwrap().commit_ts;
        trio.move_leadership(0, 1);
        Trio::until("node 2 to serve", || trio.stores[1].serves(RANGE_ID));
        writer.insert("shop", "items", &doc(5)).unwrap();
        let write_ts = writer.commit().unwrap().commit_ts;
        assert!(
            write_ts > read_ts,
            "write at {write_ts:?} below the read served at {read_ts:?}"
        );
    }

    /// The closed timestamp node `i + 1` applied.
    fn closed(trio: &Trio, i: usize) -> Option<rustegon_mvcc::Timestamp> {
        trio.stores[i].closed_timestamp(RANGE_ID).map(|(ts, _)| ts)
    }

    /// TC-REP-006 (replication.md §5): node 1, whose clock is an hour ahead, publishes a
    /// closed timestamp an hour above node 2's clock; every node applies it. The lease moves to
    /// node 2, where a transaction that began before (an hour below the closed timestamp)
    /// writes and commits: its commit lands above the closed timestamp. No replica saw a
    /// write at or below a closed timestamp it had applied.
    #[test]
    fn tc_rep_006_new_leaseholder_commits_above_the_closed_timestamp_of_its_predecessor() {
        let trio = Trio::start([Duration::from_secs(3600), Duration::ZERO, Duration::ZERO]);
        // The collection exists before the transaction begins (its catalog read would
        // otherwise fail the refresh).
        put(&trio.dbs[0], &doc(1));
        Trio::until("node 2 to apply it", || {
            trio.stores[1].applied_state(RANGE_ID) == trio.stores[0].applied_state(RANGE_ID)
        });
        let writer = trio.dbs[1].begin(&crate::TxnOptions::default());
        trio.dbs[0].set_cdc_lag(Duration::ZERO);
        let ct = trio.dbs[0].publish_closed_timestamp().unwrap().unwrap();
        Trio::until("every node to apply it", || {
            (0..3).all(|i| closed(&trio, i) == Some(ct))
        });
        // Not the leaseholder: nothing published.
        assert_eq!(trio.dbs[1].publish_closed_timestamp().unwrap(), None);
        trio.move_leadership(0, 1);
        Trio::until("node 2 to serve", || trio.stores[1].serves(RANGE_ID));
        writer.insert("shop", "items", &doc(2)).unwrap();
        let commit_ts = writer.commit().unwrap().commit_ts;
        assert!(commit_ts > ct, "commit at {commit_ts:?}, closed {ct:?}");
        // Node 2 publishes from where node 1 left: never below it.
        let next = trio.dbs[1].publish_closed_timestamp().unwrap().unwrap();
        assert!(next >= ct, "{next:?} {ct:?}");
        assert!(trio.stores.iter().all(|s| s.closed_violations() == 0));
    }

    /// FR-CON-001 `follower` (PD-767, consistency.md §2): node 2, cut off from the leaseholder,
    /// serves a read at the closed timestamp it applied from its own state, sees exactly the
    /// writes at or below it, and never serves a timestamp above it (that read goes to the
    /// unreachable leaseholder); a read-write transaction cannot choose its timestamp.
    #[test]
    fn fr_con_001_follower_read_at_the_applied_closed_timestamp_needs_no_leaseholder() {
        let trio = Trio::start([Duration::ZERO; 3]);
        put(&trio.dbs[0], &doc(1));
        trio.dbs[0].set_cdc_lag(Duration::ZERO);
        let ct = trio.dbs[0].publish_closed_timestamp().unwrap().unwrap();
        Trio::until("every node to apply it", || {
            (0..3).all(|i| closed(&trio, i) == Some(ct))
        });
        put(&trio.dbs[0], &doc(2));
        Trio::until("node 2 to apply the second insert", || {
            trio.stores[1].applied_state(RANGE_ID) == trio.stores[0].applied_state(RANGE_ID)
        });
        let follower = &trio.dbs[1];
        assert_eq!(follower.follower_read_ts(), Some(ct));
        let read_only = crate::TxnOptions {
            access: crate::AccessMode::ReadOnly,
            ..crate::TxnOptions::default()
        };
        let read = |ts| {
            let txn = follower.begin(&read_only);
            txn.read_at(ts).unwrap();
            let one = txn.get("shop", "items", &Value::Int64(1))?;
            let two = txn.get("shop", "items", &Value::Int64(2))?;
            Ok::<_, Error>((one.is_some(), two.is_some()))
        };
        // At `ct`: the first insert only, although the second is applied here.
        assert_eq!(read(ct).unwrap(), (true, false));
        // Above it the state may still change: the leaseholder must serve, and it is cut off.
        let err = read(follower.hlc_now()).unwrap_err();
        assert_eq!(err.code(), ErrorCode::NotLeaseholder, "{err}");
        let writer = follower.begin(&crate::TxnOptions::default());
        let err = writer.read_at(ct).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument, "{err}");
    }

    /// TC-CON-006 (AC-CON-001, FR-CON-001; consistency.md §2 "consistent snapshots", PD-767):
    /// on a store split in two ranges, transactions through node 1 keep two documents of
    /// different ranges equal while every node publishes closed timestamps; follower reads on
    /// node 2 at its `F`, served by its own replicas, never see one document of a transaction
    /// without the other, and see the values move forward.
    #[test]
    #[allow(clippy::disallowed_methods)] // The publisher thread paces itself on the OS clock.
    fn tc_con_006_follower_reads_never_observe_a_partial_transaction_across_ranges() {
        const WRITES: i64 = 60;
        let trio = Trio::start([Duration::ZERO; 3]);
        trio.tick_only(EVERYONE);
        trio.connect();
        for i in 0..60 {
            put(&trio.dbs[0], &doc(i));
        }
        trio.split_at_doc(30);
        trio.until_node_2_reads_items();
        for db in &trio.dbs {
            db.set_cdc_lag(Duration::ZERO);
        }
        let (a, b) = (Value::Int64(10), Value::Int64(50));
        let n_of = |d: Option<Document>| match d.and_then(|d| d.get("n").cloned()) {
            Some(Value::Int64(n)) => Some(n),
            _ => None,
        };
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for n in 1..=WRITES {
                    loop {
                        let txn = trio.dbs[0].begin(&crate::TxnOptions::default());
                        let write = |id: &Value| {
                            let mut d = Document::new();
                            d.insert("_id", id.clone());
                            d.insert("n", Value::Int64(n));
                            txn.replace("shop", "items", id, &d)
                        };
                        if write(&a)
                            .and_then(|_| write(&b))
                            .and_then(|_| txn.commit())
                            .is_ok()
                        {
                            break;
                        }
                    }
                }
                done.store(true, std::sync::atomic::Ordering::Relaxed);
            });
            scope.spawn(|| {
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    for db in &trio.dbs {
                        let _ = db.publish_closed_timestamp();
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
            });
            let read_only = crate::TxnOptions {
                access: crate::AccessMode::ReadOnly,
                ..crate::TxnOptions::default()
            };
            let (mut reads, mut last) = (0, None);
            while !done.load(std::sync::atomic::Ordering::Relaxed) {
                let Some(f) = trio.dbs[1].follower_read_ts() else {
                    continue;
                };
                let txn = trio.dbs[1].begin(&read_only);
                txn.read_at(f).unwrap();
                let pair = (
                    n_of(txn.get("shop", "items", &a).unwrap()),
                    n_of(txn.get("shop", "items", &b).unwrap()),
                );
                assert_eq!(pair.0, pair.1, "a partial transaction at {f:?}");
                assert!(pair.0 >= last, "went back from {last:?} to {:?}", pair.0);
                last = pair.0;
                reads += 1;
            }
            eprintln!("TC-CON-006: {reads} follower reads, last value {last:?}");
            assert!(reads > 0 && last.is_some(), "{reads} reads, last {last:?}");
        });
        assert!(trio.stores.iter().all(|s| s.closed_violations() == 0));
    }

    /// PD-750 (query-engine.md §6, increment 1): on a split store, a query with a pushable
    /// `WHERE` run through node 2 reads every range as a fragment: the leaseholders drop the
    /// documents the filter rejects (the process's counter grows by at least their number) and
    /// the result is exactly the unfiltered answer filtered; a query without `WHERE` pushes
    /// nothing.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn pd_750_where_is_pushed_to_range_fragments_with_the_same_result() {
        let trio = Trio::start_alone([Duration::ZERO; 3]);
        trio.tick_only(EVERYONE);
        trio.connect();
        for i in 0..60 {
            let mut d = doc(i);
            d.insert("n", Value::Int64(i % 10));
            put(&trio.dbs[0], &d);
        }
        trio.split_at_doc(30);
        trio.until_node_2_reads_items();
        let p = rustegon_query::Params::new();
        // Rows, not an aggregate: aggregates are computed in the fragments (increment 2).
        let count = |text: &str| trio.dbs[1].query("shop", text, &p).unwrap().rows.len();
        let before = rustegon_txn::fragment::rows_dropped();
        assert_eq!(count("FROM shop.items WHERE n >= 7 SELECT _id"), 18);
        let dropped = rustegon_txn::fragment::rows_dropped() - before;
        assert!(
            dropped >= 42,
            "the leaseholders dropped {dropped} rows, 42 expected"
        );
        let before = rustegon_txn::fragment::rows_dropped();
        assert_eq!(count("FROM shop.items SELECT _id"), 60);
        assert_eq!(
            rustegon_txn::fragment::rows_dropped(),
            before,
            "nothing pushed without WHERE"
        );
    }

    /// PD-750 increment 2 (query-engine.md §6): on a collection with TTL on, counters and
    /// `int64`, `float64` (whose sums depend on the association), `decimal128` and non-numeric
    /// values, grouped queries run through node 2 give the same rows on one range and split in
    /// two, every range part answering partial aggregates (the process's counter grows by the
    /// parts read), and the same rows as the gateway grouping the documents itself (the same
    /// query with a trailing `|> LIMIT`, which pushes nothing): expired documents and counter
    /// keys are left out by the leaseholders as by the gateway.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn pd_750_partial_aggregates_equal_one_range_and_the_gateway_grouping() {
        let trio = Trio::start_alone([Duration::ZERO; 3]);
        trio.tick_only(EVERYONE);
        trio.connect();
        let third =
            rustegon_doc::decimal::Decimal128::parse("0.3333333333333333333333333333333333")
                .unwrap();
        for i in 0..60 {
            let mut d = doc(i);
            d.insert("g", Value::Int64(i % 3));
            d.insert("n", Value::Int64(i % 10));
            let f = [1e16, 1.0, 0.1][usize::try_from(i % 3).unwrap()];
            d.insert("f", Value::Float64(f));
            if i % 5 == 0 {
                d.insert("d", Value::Decimal(third));
            }
            if i % 7 == 0 {
                d.insert("s", Value::String("text".into()));
            }
            if i % 11 == 0 {
                // Long past: expired once TTL is on.
                d.insert("_expiresAt", Value::DateTime(0));
            }
            put(&trio.dbs[0], &d);
        }
        let p = rustegon_query::Params::new();
        retried(|| trio.dbs[0].increment_counter("shop", "items", &Value::Int64(4), "views", 3));
        retried(|| trio.dbs[0].query("shop", "ALTER COLLECTION shop.items SET (ttl = true)", &p));
        let queries = [
            "FROM shop.items SELECT count(*) AS c, sum(n) AS sn, sum(f) AS sf, avg(f) AS af, \
             sum(d) AS sd, min(n) AS lo, max(f) AS hi, count(s) AS cs, sum(s) AS ss",
            "FROM shop.items WHERE n >= 3 GROUP BY g SELECT g, count(*) AS c, sum(f) AS sf, \
             avg(n) AS an, min(d) AS md, max(s) AS ms ORDER BY g",
            "FROM shop.items WHERE n > 100 SELECT count(*) AS c, sum(n) AS s",
            // The sketches (DEC-029 merges): exact counts per value, buckets, registers.
            "FROM shop.items GROUP BY g SELECT g, count_distinct_approx(n) AS d, \
             percentile(f, 0.9) AS pf, percentile(n, 0.5) AS pn, top_k(s, 2) AS ts, \
             top_k(n, 3) AS tn ORDER BY g",
        ];
        let run = |text: &str| trio.dbs[1].query("shop", text, &p).unwrap().rows;
        let merged = rustegon_query::fragment::groups_merged;
        let pushed_parts = |text: &str| {
            let (before, used) = (rustegon_txn::fragment::parts_reduced(), merged());
            let rows = run(text);
            assert_eq!(merged() - used, 1, "the gateway used the partials: {text}");
            (rows, rustegon_txn::fragment::parts_reduced() - before)
        };
        let gateway = |text: &str| {
            let (before, used) = (rustegon_txn::fragment::parts_reduced(), merged());
            let rows = run(&format!("{text} |> LIMIT 1000"));
            assert_eq!(rustegon_txn::fragment::parts_reduced(), before, "{text}");
            assert_eq!(merged(), used, "{text}");
            rows
        };
        let mut one_range = Vec::new();
        for q in queries {
            let (rows, parts) = pushed_parts(q);
            assert_eq!(parts, 1, "one range: {q}");
            assert_eq!(rows, gateway(q), "one range: {q}");
            one_range.push(rows);
        }
        // 6 of the 60 documents are expired.
        match &one_range[0][..] {
            [Value::Object(row)] => assert_eq!(row.get("c"), Some(&Value::Int64(54))),
            other => panic!("{other:?}"),
        }
        trio.split_at_doc(30);
        trio.until_node_2_reads_items();
        for (q, single) in queries.iter().zip(&one_range) {
            // At least both parts (a read restarted after the split reads them again).
            let (rows, parts) = pushed_parts(q);
            assert!(parts >= 2, "split: {parts} parts reduced for {q}");
            assert_eq!(&rows, single, "split vs one range: {q}");
            assert_eq!(rows, gateway(q), "split: {q}");
        }
    }

    /// PD-750 increment 5 (query-engine.md §6): a `|> GROUP BY` reached through `|> UNWIND` and
    /// `|> MATCH` stages is computed by the range fragments, which unwind and filter with the
    /// gateway's own row stages. On a collection with TTL on, counters, arrays, empty arrays,
    /// single values, missing fields and `float64` weights (whose sums depend on the order),
    /// queries run through node 2 give the same rows on one range and split in two, the
    /// gateway using the partials, and the same rows as the gateway unwinding the documents
    /// itself (`|> SKIP 0` before the first stage, which pushes nothing).
    #[test]
    #[allow(clippy::disallowed_methods, clippy::too_many_lines)] // One scenario: two layouts.
    fn pd_750_unwind_before_a_pipeline_group_equals_one_range_and_the_gateway() {
        let trio = Trio::start_alone([Duration::ZERO; 3]);
        trio.tick_only(EVERYONE);
        trio.connect();
        for i in 0..60 {
            let mut d = doc(i);
            d.insert("n", Value::Int64(i % 10));
            let item = |k: i64| {
                let mut it = Document::new();
                it.insert(
                    "sku",
                    Value::String(["a", "b", "c"][usize::try_from(k % 3).unwrap()].into()),
                );
                it.insert("qty", Value::Int64(k % 4));
                it.insert(
                    "w",
                    Value::Float64([1e16, 1.0, 0.1][usize::try_from(k % 3).unwrap()]),
                );
                Value::Object(it)
            };
            let items = match i % 6 {
                // No array: one row; an empty array: none; a missing field: none.
                0 => item(i),
                1 => Value::Array(Vec::new()),
                2 => Value::Null,
                _ => Value::Array((0..=(i % 4)).map(|k| item(i + k)).collect()),
            };
            if i % 6 != 2 {
                d.insert("items", items);
            }
            if i % 11 == 0 {
                // Long past: expired once TTL is on.
                d.insert("_expiresAt", Value::DateTime(0));
            }
            put(&trio.dbs[0], &d);
        }
        let p = rustegon_query::Params::new();
        retried(|| trio.dbs[0].increment_counter("shop", "items", &Value::Int64(4), "views", 3));
        retried(|| trio.dbs[0].query("shop", "ALTER COLLECTION shop.items SET (ttl = true)", &p));
        let queries = [
            "FROM shop.items |> UNWIND items AS it \
             |> GROUP BY it.sku AGG q = sum(it.qty), n = count(*), lo = min(it.qty), w = sum(it.w)",
            "FROM shop.items WHERE n >= 3 |> UNWIND items |> MATCH items.qty > 1 \
             |> GROUP BY items.sku AGG w = sum(items.w), a = avg(items.qty)",
            "FROM shop.items |> UNWIND items AS it WITH INDEX i PRESERVE EMPTY \
             |> GROUP BY i AGG c = count(*), c2 = count(it) |> SORT c DESC",
        ];
        let run = |text: &str| trio.dbs[1].query("shop", text, &p).unwrap().rows;
        let merged = rustegon_query::fragment::groups_merged;
        let pushed_parts = |text: &str| {
            let (before, used) = (rustegon_txn::fragment::parts_reduced(), merged());
            let rows = run(text);
            assert_eq!(merged() - used, 1, "the gateway used the partials: {text}");
            (rows, rustegon_txn::fragment::parts_reduced() - before)
        };
        let gateway = |text: &str| {
            let (before, used) = (rustegon_txn::fragment::parts_reduced(), merged());
            let rows = run(&text.replacen(" |> ", " |> SKIP 0 |> ", 1));
            assert_eq!(rustegon_txn::fragment::parts_reduced(), before, "{text}");
            assert_eq!(merged(), used, "{text}");
            rows
        };
        let mut one_range = Vec::new();
        for q in queries {
            let (rows, parts) = pushed_parts(q);
            assert_eq!(parts, 1, "one range: {q}");
            assert!(!rows.is_empty(), "{q}");
            assert_eq!(rows, gateway(q), "one range: {q}");
            one_range.push(rows);
        }
        trio.split_at_doc(30);
        trio.until_node_2_reads_items();
        for (q, single) in queries.iter().zip(&one_range) {
            let (rows, parts) = pushed_parts(q);
            assert!(parts >= 2, "split: {parts} parts reduced for {q}");
            assert_eq!(&rows, single, "split vs one range: {q}");
            assert_eq!(rows, gateway(q), "split: {q}");
        }
        // `EXPLAIN` marks the stages the fragments run (query-language.md §5.1 `fragment`).
        let fragments = |text: &str| {
            fn walk(node: &Value, out: &mut Vec<String>) {
                let Value::Object(n) = node else { return };
                if let Some(Value::String(f)) = n.get("fragment") {
                    out.push(f.clone());
                }
                if let Some(Value::Array(children)) = n.get("children") {
                    for c in children {
                        walk(c, out);
                    }
                }
            }
            let mut out = Vec::new();
            if let [Value::Object(e)] = &run(&format!("EXPLAIN {text}"))[..] {
                walk(e.get("plan").unwrap_or(&Value::Null), &mut out);
            }
            out.sort();
            out
        };
        assert_eq!(
            fragments(queries[1]),
            ["filter", "filter", "partial group", "unwind"],
            "{}",
            queries[1]
        );
        assert_eq!(
            fragments(&queries[1].replacen(" |> ", " |> SKIP 0 |> ", 1)),
            Vec::<String>::new()
        );
    }

    /// PD-750 increment 3 (query-engine.md §6): `ORDER BY … LIMIT` run through node 2 on a
    /// collection with TTL on reads only the best rows of each range part — the expired
    /// documents rank first and must not take their places — and gives the same rows on one
    /// range, split in two, and with the gateway reading every document (a trailing `|> LIMIT`,
    /// which pushes nothing).
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn pd_750_top_rows_equal_one_range_and_the_gateway_sort() {
        let trio = Trio::start_alone([Duration::ZERO; 3]);
        trio.tick_only(EVERYONE);
        trio.connect();
        for i in 0..60 {
            let mut d = doc(i);
            d.insert("n", Value::Int64(i % 10));
            d.insert("a", Value::Int64((i * 7) % 13));
            if i % 11 == 0 {
                // Expired once TTL is on, and first in `ORDER BY rank`.
                d.insert("_expiresAt", Value::DateTime(0));
                d.insert("rank", Value::Int64(-1));
            } else {
                d.insert("rank", Value::Int64(i % 7));
            }
            put(&trio.dbs[0], &d);
        }
        let p = rustegon_query::Params::new();
        retried(|| trio.dbs[0].increment_counter("shop", "items", &Value::Int64(3), "views", 1));
        retried(|| trio.dbs[0].query("shop", "ALTER COLLECTION shop.items SET (ttl = true)", &p));
        let queries = [
            "FROM shop.items ORDER BY rank, n DESC LIMIT 5",
            "FROM shop.items WHERE n >= 3 SELECT _id, a ORDER BY a DESC LIMIT 4 OFFSET 2",
            "FROM shop.items ORDER BY absent LIMIT 3",
        ];
        let tops = rustegon_query::fragment::tops_merged;
        let run = |text: &str| trio.dbs[1].query("shop", text, &p).unwrap().rows;
        let pushed = |text: &str| {
            let (before, used) = (rustegon_txn::fragment::parts_reduced(), tops());
            let rows = run(text);
            assert_eq!(tops() - used, 1, "the gateway used the fragments: {text}");
            (rows, rustegon_txn::fragment::parts_reduced() - before)
        };
        let gateway = |text: &str| {
            let used = tops();
            let rows = run(&format!("{text} |> LIMIT 1000"));
            assert_eq!(tops(), used, "{text}");
            rows
        };
        let mut one_range = Vec::new();
        for q in queries {
            let (rows, parts) = pushed(q);
            assert_eq!(parts, 1, "one range: {q}");
            assert_eq!(rows, gateway(q), "one range: {q}");
            one_range.push(rows);
        }
        // No expired document (rank -1) among the first rows.
        let ranks: Vec<_> = one_range[0]
            .iter()
            .map(|r| match r {
                Value::Object(d) => d.get("rank").cloned(),
                _ => None,
            })
            .collect();
        assert_eq!(ranks.len(), 5);
        assert!(
            ranks.iter().all(|r| r == &Some(Value::Int64(0))),
            "{ranks:?}"
        );
        trio.split_at_doc(30);
        trio.until_node_2_reads_items();
        for (q, single) in queries.iter().zip(&one_range) {
            let (rows, parts) = pushed(q);
            assert!(parts >= 2, "split: {parts} parts reduced for {q}");
            assert_eq!(&rows, single, "split vs one range: {q}");
            assert_eq!(rows, gateway(q), "split: {q}");
        }
    }

    /// TC-AGG-020 (AC-AGG-003, FR-AGG-003; PD-750 increment 4): on a collection split in two,
    /// `EXPLAIN` through node 2 shows the filter, the projection, the partial group and the
    /// top-K running in the range fragments, and the results equal those on one range and those
    /// of the gateway reading whole documents (a trailing `|> LIMIT` pushes nothing). The
    /// projected rows come back trimmed (the 2 KB field nobody reads stays on the leaseholders)
    /// and without the expired documents.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn tc_agg_020_explain_shows_pushdown_and_results_equal_one_range() {
        let trio = Trio::start_alone([Duration::ZERO; 3]);
        trio.tick_only(EVERYONE);
        trio.connect();
        let blob = "x".repeat(2048);
        for i in 0..60 {
            let mut d = doc(i);
            d.insert("g", Value::Int64(i % 3));
            d.insert("n", Value::Int64(i % 10));
            d.insert("blob", Value::String(blob.clone()));
            if i % 11 == 0 {
                d.insert("_expiresAt", Value::DateTime(0));
            }
            put(&trio.dbs[0], &d);
        }
        let p = rustegon_query::Params::new();
        retried(|| trio.dbs[0].query("shop", "ALTER COLLECTION shop.items SET (ttl = true)", &p));
        let cases: [(&str, &[&str]); 3] = [
            (
                "FROM shop.items WHERE n >= 3 GROUP BY g \
                 SELECT g, count(*) AS c, sum(n) AS s ORDER BY g",
                &["filter", "partial group"],
            ),
            (
                "FROM shop.items WHERE n >= 3 SELECT _id, n ORDER BY n DESC LIMIT 4",
                &["filter", "top-k", "project"],
            ),
            (
                "FROM shop.items WHERE n >= 3 SELECT _id, n",
                &["filter", "project"],
            ),
        ];
        let run = |text: &str| trio.dbs[1].query("shop", text, &p).unwrap().rows;
        let fragments = |text: &str| {
            fn walk(node: &Value, out: &mut Vec<String>) {
                let Value::Object(n) = node else { return };
                if let Some(Value::String(f)) = n.get("fragment") {
                    out.push(f.clone());
                }
                if let Some(Value::Array(children)) = n.get("children") {
                    for c in children {
                        walk(c, out);
                    }
                }
            }
            let rows = run(&format!("EXPLAIN {text}"));
            let mut out = Vec::new();
            if let [Value::Object(e)] = &rows[..] {
                walk(e.get("plan").unwrap_or(&Value::Null), &mut out);
            }
            out.sort();
            out
        };
        let one_range: Vec<_> = cases.iter().map(|(q, _)| run(q)).collect();
        // 42 documents with n >= 3, 3 of them expired (33, 44, 55).
        let total: i64 = one_range[0]
            .iter()
            .map(|r| match r {
                Value::Object(d) => match d.get("c") {
                    Some(Value::Int64(c)) => *c,
                    _ => 0,
                },
                _ => 0,
            })
            .sum();
        assert_eq!(total, 39);
        trio.split_at_doc(30);
        trio.until_node_2_reads_items();
        for ((q, expected), single) in cases.iter().zip(&one_range) {
            let mut expected: Vec<String> = expected.iter().map(|s| (*s).to_owned()).collect();
            expected.sort();
            assert_eq!(fragments(q), expected, "EXPLAIN {q}");
            assert!(fragments(&format!("{q} |> LIMIT 1000")).is_empty(), "{q}");
            let trimmed = rustegon_txn::fragment::rows_trimmed();
            let rows = run(q);
            assert_eq!(&rows, single, "split vs one range: {q}");
            assert_eq!(rows, run(&format!("{q} |> LIMIT 1000")), "gateway: {q}");
            if expected.contains(&"project".to_owned()) && !expected.contains(&"top-k".to_owned()) {
                assert!(
                    rustegon_txn::fragment::rows_trimmed() > trimmed,
                    "rows answered trimmed: {q}"
                );
            }
        }
    }

    /// TC-QL-008 (AC-QL-008; PD-750 increment 4b): a cancel stops the range fragments of a
    /// running query within 200 ms. With a small key budget every range part takes many
    /// fragment requests; the gateway checks its interrupt between them, so a query cancelled a
    /// third of the way through returns `RGN-5005` long before it would have finished.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn tc_ql_008_cancel_stops_range_fragments_within_200_ms() {
        use std::{
            sync::atomic::{AtomicBool, Ordering},
            time::Instant,
        };

        // The budget is process-wide: set while this trio is the only one running and put back
        // before it ends. Left at 16, it made the fragment tests after this one in the same
        // process (`cargo test`) count four reductions where one is expected
        // (`gate-m14-lx-1.log`).
        struct DefaultBudget;
        impl Drop for DefaultBudget {
            fn drop(&mut self) {
                rustegon_txn::fragment::set_fragment_budget(
                    rustegon_txn::fragment::DEFAULT_FRAGMENT_BUDGET,
                );
            }
        }
        let trio = Trio::start_alone([Duration::ZERO; 3]);
        let _budget = DefaultBudget;
        rustegon_txn::fragment::set_fragment_budget(16);
        trio.tick_only(EVERYONE);
        trio.connect();
        let text = "y".repeat(8192);
        for batch in 0..8 {
            let docs: Vec<Value> = (0..500)
                .map(|j| {
                    let mut d = doc(batch * 500 + j);
                    d.insert("s", Value::String(text.clone()));
                    Value::Object(d)
                })
                .collect();
            let p = rustegon_query::Params::new().with("docs", Value::Array(docs));
            // Setup only: a leader change under a loaded host refuses the batch before it is
            // written (retryable); the cancel below is what the test measures.
            let started = Instant::now();
            loop {
                match trio.dbs[0].query("shop", "INSERT INTO shop.items VALUES $docs", &p) {
                    Ok(_) => break,
                    Err(e)
                        if e.code() == ErrorCode::NotLeaseholder
                            && started.elapsed() < Duration::from_secs(60) =>
                    {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    Err(e) => panic!("{e}"),
                }
            }
        }
        trio.split_at_doc(2000);
        trio.until_node_2_reads_items();
        let p = rustegon_query::Params::new();
        // Four patterns that never match: every one is evaluated on every document.
        let slow = "s LIKE '%za%' OR s LIKE '%zb%' OR s LIKE '%zc%' OR s LIKE '%zd%'";
        let queries = [
            format!("FROM shop.items WHERE {slow} SELECT count(*) AS c"),
            format!("FROM shop.items WHERE {slow} SELECT _id"),
        ];
        for q in &queries {
            let q = q.as_str();
            let started = Instant::now();
            trio.dbs[1].query("shop", q, &p).unwrap();
            let full = started.elapsed();
            assert!(
                full >= Duration::from_millis(600),
                "{q}: {full:?}, too short to cancel in the middle"
            );
            let flag = Arc::new(AtomicBool::new(false));
            let opts = rustegon_query::ExecOptions {
                interrupt: rustegon_query::Interrupt::none().with_cancel(Arc::clone(&flag)),
                ..rustegon_query::ExecOptions::default()
            };
            let (outcome, stopped_after) = std::thread::scope(|s| {
                let running = s.spawn(|| {
                    let r = trio.dbs[1].query_with("shop", q, &p, &opts);
                    (r, Instant::now())
                });
                std::thread::sleep(full / 3);
                let cancelled_at = Instant::now();
                flag.store(true, Ordering::SeqCst);
                let (r, done) = running.join().unwrap();
                (r, done.saturating_duration_since(cancelled_at))
            });
            let e = outcome.expect_err(q);
            assert_eq!(e.code(), ErrorCode::Cancelled, "{q}: {e}");
            println!(
                "TC-QL-008 fragments: {q}: full {full:?}, stopped {stopped_after:?} after the cancel"
            );
            assert!(
                stopped_after <= Duration::from_millis(200),
                "{q}: stopped {stopped_after:?} after the cancel"
            );
        }
    }

    /// PD-540 (d), PD-620, PD-621 at the engine level: the split queue writes the split's
    /// descriptors to meta1 in range 1, every node reads them (its local replica and range 1's
    /// leaseholder); with range 1's lease on another node a split whose meta1 update was lost
    /// (a crash right after it: here a split without the update) leaves meta1 behind until the
    /// splitting node's next queue pass re-asserts it through range 1's remote leaseholder.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn pd_540_meta1_in_range_1_follows_splits_and_is_reasserted_remotely() {
        use rustegon_cluster::split_queue::{BlockingWaiter, QueueOptions, Tracker};

        let trio = Trio::start([Duration::ZERO; 3]);
        trio.tick_only(EVERYONE);
        trio.connect();
        for i in 0..60 {
            put(&trio.dbs[0], &doc(i));
        }
        let layout = |i: usize| {
            let mut d = trio.stores[i].descriptors();
            d.sort_by(|a, b| a.start.cmp(&b.start));
            d
        };
        let views = |want: &[rustegon_cluster::range_desc::RangeDescriptor]| {
            trio.dbs.iter().all(|db| {
                let meta = db.meta1().unwrap();
                meta.scan_meta(&[], 100).unwrap() == want
                    && meta.scan_meta_fresh(&[], 100).unwrap() == want
            })
        };
        trio.split_at_doc(30);
        Trio::until("meta1 on every node to show the split", || {
            views(&layout(0))
        });
        // Range 1's lease to node 2: node 1 reaches meta1 remotely from now on.
        Trio::until("range 1's lease to move to node 2", || {
            let _ = trio.stores[0].transfer_lease(RANGE_ID, 2);
            std::thread::sleep(Duration::from_millis(20));
            trio.stores[1].serves(RANGE_ID)
        });
        let db = &trio.dbs[0];
        let right = trio.stores[0]
            .descriptors()
            .into_iter()
            .find(|d| d.range_id != RANGE_ID)
            .unwrap();
        Trio::until("node 1 to serve the right range", || {
            trio.stores[0].serves(right.range_id)
        });
        let id = db.allocate_range_id().unwrap();
        let key = trio.doc_key(trio.id_on(true, 30, 100));
        assert!(key > right.start);
        let waiter = BlockingWaiter {
            store: &trio.stores[0],
            clock: db.clock.as_ref(),
            deadline: db.clock.monotonic() + Duration::from_secs(30),
        };
        trio.stores[0]
            .split_range(right.range_id, &key, id, &waiter)
            .unwrap();
        Trio::until("every node to apply the split", || {
            trio.stores.iter().all(|s| s.descriptors().len() == 3)
        });
        Trio::until("node 1 to serve the new range", || {
            trio.stores[0].serves(id)
        });
        // Negative control: the split command wrote no meta1 entry.
        let meta = db.meta1().unwrap();
        assert_eq!(meta.scan_meta_fresh(&[], 100).unwrap().len(), 2);
        // Node 1's next queue pass re-asserts both halves through node 2.
        let mut tracker = Tracker::default();
        assert_eq!(
            db.run_split_queue(&mut tracker, &QueueOptions::default())
                .unwrap(),
            None
        );
        Trio::until("meta1 on every node to show the lost split", || {
            views(&layout(0))
        });

        assert_eq!(meta.reassert().unwrap(), 0, "nothing left to write");
    }

    /// TC-SHD-001 at the engine level (FR-SHD-001; PD-570…PD-573): on three nodes, the split
    /// queue of the leaseholder splits by load (small thresholds) at a document key and the
    /// other nodes apply it; the new range's id is the first of the range id sequence; the
    /// documents stay readable on both sides of the split.
    #[test]
    fn tc_shd_001_split_queue_splits_by_load_at_a_document_key() {
        use rustegon_cluster::split_queue::{QueueOptions, SplitTrigger, Tracker};

        let trio = Trio::start([Duration::ZERO; 3]);
        let db = &trio.dbs[0];
        for i in 0..50 {
            put(db, &doc(i));
        }
        let options = QueueOptions {
            split_qps: 1,
            split_qps_duration: Duration::ZERO,
            ..QueueOptions::default()
        };
        let mut tracker = Tracker::default();
        // First pass: no rate yet.
        assert_eq!(db.run_split_queue(&mut tracker, &options).unwrap(), None);
        for i in 50..100 {
            put(db, &doc(i));
        }
        Trio::until("a measurable interval", || {
            db.clock.monotonic() > Duration::ZERO
        });
        let done = db
            .run_split_queue(&mut tracker, &options)
            .unwrap()
            .expect("a load split");
        assert_eq!(done.trigger, SplitTrigger::Load);
        assert_eq!(done.range_id, RANGE_ID);
        assert_eq!(done.new_range_id, 2, "first id of the range id sequence");
        assert!(rustegon_doc::keyspace::is_valid_split(&done.key));
        Trio::until("every node to apply the split", || {
            trio.stores.iter().all(|s| s.descriptors().len() == 2)
        });
        Trio::until("node 1 to serve the new range", || trio.stores[0].serves(2));
        for i in 0..100 {
            assert!(
                db.get("shop", "items", &Value::Int64(i)).unwrap().is_some(),
                "{i}"
            );
        }
        assert_eq!(db.split_stats().splits()[1], ("load", 1));
        assert_eq!(db.range_count(), 2);
        assert!(db.is_split());
    }

    /// A load split of range 1 by node 1's queue (as the test above): not a requested split
    /// point, so a merge may undo it. Returns the split.
    #[allow(clippy::disallowed_methods)]
    fn load_split(trio: &Trio) -> super::super::splits::SplitDone {
        use rustegon_cluster::split_queue::{QueueOptions, Tracker};

        let db = &trio.dbs[0];
        let options = QueueOptions {
            split_qps: 1,
            split_qps_duration: Duration::ZERO,
            merge_enabled: false,
            ..QueueOptions::default()
        };
        let mut tracker = Tracker::default();
        for i in 0..40 {
            put(db, &doc(i));
        }
        assert_eq!(db.run_split_queue(&mut tracker, &options).unwrap(), None);
        for i in 40..80 {
            put(db, &doc(i));
        }
        std::thread::sleep(Duration::from_millis(5));
        let done = db
            .run_split_queue(&mut tracker, &options)
            .unwrap()
            .expect("a load split");
        Trio::until("every node to apply the split", || {
            trio.stores.iter().all(|s| s.descriptors().len() == 2)
        });
        done
    }

    /// The merge queue's options of the tests: merges as soon as a rate was seen, no splits.
    fn merging() -> rustegon_cluster::split_queue::QueueOptions {
        rustegon_cluster::split_queue::QueueOptions {
            merge_duration: Duration::ZERO,
            merge_qps: 1_000_000,
            merge_enabled: true,
            auto_split: false,
            ..rustegon_cluster::split_queue::QueueOptions::default()
        }
    }

    /// Runs the queue of every node in `nodes` once per round until `done` holds (pass errors
    /// are those of lease moves in flight: the next pass tries again).
    #[allow(clippy::disallowed_methods)]
    fn run_queues(
        trio: &Trio,
        nodes: &[usize],
        options: &rustegon_cluster::split_queue::QueueOptions,
        what: &str,
        mut done: impl FnMut() -> bool,
    ) {
        let mut trackers: Vec<_> = (0..3)
            .map(|_| rustegon_cluster::split_queue::Tracker::default())
            .collect();
        Trio::until(what, || {
            for &n in nodes {
                let _ = trio.dbs[n].run_split_queue(&mut trackers[n], options);
            }
            std::thread::sleep(Duration::from_millis(5));
            done()
        });
    }

    /// TC-SHD-002 at the engine level (FR-SHD-001, AC-SHD-002; PD-574 (a), PD-590): after a
    /// load split, the right range's lease is on node 2 and the left one's on node 1. Node 2's
    /// queue, the right range being small and cold, moves its lease to node 1; node 1's queue
    /// merges the two. Every node then holds one range, every document is readable and new
    /// writes land, and node 1 counted the merge.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn tc_shd_002_merge_queue_colocates_the_leases_and_merges() {
        let trio = Trio::start([Duration::ZERO; 3]);
        trio.tick_only(EVERYONE);
        let done = load_split(&trio);
        let right = done.new_range_id;
        Trio::until("node 1 to serve the new range", || {
            trio.stores[0].serves(right)
        });
        Trio::until("the lease of the new range to move to node 2", || {
            let _ = trio.stores[0].transfer_lease(right, 2);
            std::thread::sleep(Duration::from_millis(20));
            trio.stores[1].serves(right)
        });
        // Node 1's queue keeps range 1, ready on its side, out of lease balancing (PD-590).
        let ready_targets = |store: &RaftStore, range: u64| {
            store
                .lease_view()
                .into_iter()
                .find(|r| r.range_id == range)
                .map(|r| r.ready_targets)
                .unwrap_or_default()
        };
        run_queues(
            &trio,
            &[0],
            &merging(),
            "range 1 held for the merge",
            || ready_targets(&trio.stores[0], RANGE_ID).is_empty(),
        );
        run_queues(&trio, &[0, 1], &merging(), "the merge", || {
            trio.stores.iter().all(|s| s.descriptors().len() == 1)
        });
        assert_eq!(trio.dbs[0].split_stats().merges(), 1);
        assert_eq!(trio.dbs[1].split_stats().merges(), 0);
        let db = &trio.dbs[0];
        for i in 0..80 {
            assert!(
                db.get("shop", "items", &Value::Int64(i)).unwrap().is_some(),
                "{i}"
            );
        }
        put(db, &doc(1000));
        assert!(
            db.get("shop", "items", &Value::Int64(1000))
                .unwrap()
                .is_some()
        );
        assert!(!db.is_split());
    }

    /// PD-592 (sticky split points; TC-SHD-002 negative control): a boundary made a requested
    /// split point (`ALTER COLLECTION … SPLIT AT` on an existing boundary records it) is never
    /// merged, however small and cold both ranges are; once `ALTER COLLECTION … UNSPLIT AT`
    /// removed the point, the same queue merges them.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn pd_592_requested_split_point_is_never_merged_until_removed() {
        let trio = Trio::start([Duration::ZERO; 3]);
        trio.tick_only(EVERYONE);
        let done = load_split(&trio);
        let db = &trio.dbs[0];
        // The load split cut at one of the 80 documents: find its `_id`, so that the
        // statements name the boundary as an operator would.
        let coll = db.collection("shop", "items").unwrap().unwrap();
        let id = (0..80)
            .find(|&i| {
                rustegon_doc::keyspace::document_key(
                    coll.database_id,
                    coll.id,
                    coll.shard_key.shard_hash(),
                    &Value::Int64(i),
                )
                .is_ok_and(|k| k == done.key)
            })
            .expect("the load split cut at a document");
        let p = rustegon_query::Params::new();
        retried(|| {
            db.query(
                "shop",
                format!("ALTER COLLECTION shop.items SPLIT AT ({id})").as_str(),
                &p,
            )
        });
        let mut tracker = rustegon_cluster::split_queue::Tracker::default();
        for _ in 0..20 {
            db.run_split_queue(&mut tracker, &merging()).unwrap();
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(db.range_count(), 2, "merged across a requested split point");
        assert_eq!(db.split_stats().merges(), 0);
        // Nor held for a merge: lease balancing may move either lease (PD-590). Readiness is
        // instantaneous (followers matched the applied index, no lease extension pending): a
        // range 1 write (a liveness heartbeat, a meta1 update) makes it false for a moment.
        Trio::until("both leases movable", || {
            trio.stores[0]
                .lease_view()
                .iter()
                .all(|r| !r.ready_targets.is_empty())
        });
        // Idempotent: forgetting a point twice (a retried statement) succeeds.
        for _ in 0..2 {
            retried(|| {
                db.query(
                    "shop",
                    format!("ALTER COLLECTION shop.items UNSPLIT AT ({id})").as_str(),
                    &p,
                )
            });
        }
        run_queues(&trio, &[0], &merging(), "the merge", || {
            trio.stores.iter().all(|s| s.descriptors().len() == 1)
        });
        assert_eq!(db.split_stats().merges(), 1);
    }

    /// PD-756: once both leases of a mergeable pair are on one node, that node keeps them out
    /// of lease balancing even before the left range is ready (cold here for
    /// `merge_duration`): its record of the left range starts when that lease arrives, and
    /// balancing moving it on earlier sent the right range chasing it (a merge that never
    /// started in `tc_shd_004_restart_after_a_merge_*`). The hold ends as soon as the left
    /// range is busy, so a hot range stays free to move. Negative control: the previous rule
    /// held the pair only once the left range was ready, so neither range is held here.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn pd_756_a_colocated_pair_is_held_before_the_left_range_is_ready() {
        use rustegon_cluster::split_queue::{QueueOptions, Tracker};

        let trio = Trio::start([Duration::ZERO; 3]);
        trio.tick_only(EVERYONE);
        let right = load_split(&trio).new_range_id;
        Trio::until("node 1 to serve the new range", || {
            trio.stores[0].serves(right)
        });
        // Never ready within the test: an hour of cold before a merge; busy above 500 QPS.
        let options = QueueOptions {
            merge_duration: Duration::from_secs(3600),
            merge_qps: 1_000,
            ..merging()
        };
        let mut tracker = Tracker::default();
        let db = &trio.dbs[0];
        for _ in 0..3 {
            db.run_split_queue(&mut tracker, &options).unwrap();
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(trio.stores[0].held_for_merge(RANGE_ID), "left range held");
        assert!(trio.stores[0].held_for_merge(right), "right range held");
        assert_eq!(
            db.range_count(),
            2,
            "not merged: the left range is not ready"
        );

        // The left range turns busy: released, balancing may move it again.
        let split = trio.stores[0]
            .descriptors()
            .into_iter()
            .find(|d| d.range_id == right)
            .unwrap()
            .start;
        let left_ids: Vec<i64> = (1000..2000)
            .filter(|&i| trio.doc_key(i) < split)
            .take(50)
            .collect();
        for &i in &left_ids {
            put(db, &doc(i));
        }
        // Busy above 5 QPS: the inserts since the last pass are well above it.
        let busy = QueueOptions {
            merge_qps: 10,
            ..options
        };
        db.run_split_queue(&mut tracker, &busy).unwrap();
        assert!(
            !trio.stores[0].held_for_merge(RANGE_ID),
            "busy left range released"
        );
    }

    /// ADR-049 points 2, 5, 6, 9 on two clusters of three in-process nodes (the transport
    /// between them is the test calling `xdc_pull` on the source and `xdc_apply_step` on the
    /// target): a bootstrap in pages of 7 keys copies the source database; a step after a
    /// replace, a delete and an insert brings exactly those; the next step's source history
    /// hold moves up to that step's `from`; the target refuses user writes until the failover, which
    /// answers the frontier; releasing the source drops its hold and its flag.
    #[test]
    #[allow(clippy::disallowed_methods, clippy::too_many_lines)]
    fn adr_049_steps_copy_a_database_and_the_failover_reports_the_cut() {
        use rustegon_catalog::{DatabaseOptions, XdcRole};
        use rustegon_common::Redacted;

        use crate::embedded::xdc::{StreamRecord, StreamState, XDC_OWNER_KIND};

        let src = Trio::start([Duration::ZERO; 3]);
        let dst = Trio::start([Duration::ZERO; 3]);
        for t in [&src, &dst] {
            t.tick_only(EVERYONE);
            t.connect();
        }
        let item = |id: i64, v: i64| {
            let mut d = Document::new();
            d.insert("_id", Value::Int64(id));
            d.insert("v", Value::Int64(v));
            d
        };
        Trio::until("the source database to be created", || {
            src.dbs[0]
                .create_database("orders", &DatabaseOptions::default())
                .is_ok()
        });
        for id in 0..20 {
            retried(|| src.dbs[0].insert("orders", "items", &item(id, 0)));
        }
        retried(|| src.dbs[0].insert("orders", "notes", &item(1, 9)));
        let closed_now = || {
            let written = src.dbs[0].hlc_now();
            Trio::until("closed timestamps past the writes", || {
                for db in &src.dbs {
                    let _ = db.publish_closed_timestamp();
                }
                src.dbs[0].consistent_timestamp().is_ok_and(|t| t > written)
            });
        };
        let mut record = StreamRecord {
            name: "s1".into(),
            id: "00112233445566778899aabbccddeeff".into(),
            source_addresses: vec!["in-process".into()],
            source_server_name: "src".into(),
            source_ca_pem: String::new(),
            source_api_key: Redacted::new("k".into()),
            source_database: "orders".into(),
            target_database: "dr".into(),
            state: StreamState::Bootstrapping,
            frontier: None,
            bootstrap: None,
            error: None,
        };
        Trio::until("the stream to be created", || {
            dst.dbs[0].xdc_create_stream(&record).is_ok()
        });
        // A step: every page at the first page's `to`, applied in one transaction.
        let step = |record: &mut StreamRecord| {
            let before = record.clone();
            let from = record.frontier;
            let mut first = src.dbs[0]
                .xdc_pull(&record.id, "orders", from, None, None, 7)
                .unwrap();
            let to = first.to;
            let mut changes = std::mem::take(&mut first.changes);
            let mut resume = first.resume.clone();
            while let Some(r) = resume {
                let page = src.dbs[0]
                    .xdc_pull(&record.id, "orders", from, Some(to), Some(&r), 7)
                    .unwrap();
                assert_eq!(page.to, to);
                changes.extend(page.changes);
                resume = page.resume;
            }
            record.frontier = Some(to);
            record.state = StreamState::Running;
            dst.dbs[1]
                .xdc_apply_step(&first.collections, &changes, &before, record)
                .unwrap();
            changes.len()
        };
        closed_now();
        assert!(step(&mut record) >= 21, "the bootstrap reads every key");
        let read = |db: &EmbeddedDb, coll: &str, id: i64| {
            db.get("dr", coll, &Value::Int64(id))
                .unwrap()
                .and_then(|d| d.get("v").cloned())
        };
        for id in 0..20 {
            assert_eq!(
                read(&dst.dbs[2], "items", id),
                Some(Value::Int64(0)),
                "{id}"
            );
        }
        assert_eq!(read(&dst.dbs[2], "notes", 1), Some(Value::Int64(9)));
        let first_frontier = record.frontier.unwrap();
        assert_eq!(
            src.dbs[1].database("orders").unwrap().unwrap().options.xdc,
            Some(XdcRole::Source)
        );
        // A replace, a delete, an insert.
        src.dbs[1]
            .replace("orders", "items", &Value::Int64(3), &item(3, 33))
            .unwrap();
        src.dbs[2]
            .delete("orders", "items", &Value::Int64(4))
            .unwrap();
        retried(|| src.dbs[0].insert("orders", "items", &item(100, 1)));
        closed_now();
        let changed = step(&mut record);
        assert_eq!(changed, 3, "only the changed keys");
        assert_eq!(read(&dst.dbs[0], "items", 3), Some(Value::Int64(33)));
        assert_eq!(read(&dst.dbs[0], "items", 4), None);
        assert_eq!(read(&dst.dbs[0], "items", 100), Some(Value::Int64(1)));
        // The hold moved up to the step's `from`.
        let holds: Vec<_> = src.dbs[0]
            .protection_records()
            .unwrap()
            .into_iter()
            .filter(|r| r.owner_kind == XDC_OWNER_KIND)
            .collect();
        assert_eq!(holds.len(), 1, "{holds:?}");
        assert_eq!(holds[0].ts, first_frontier);
        // A third step starts above the bootstrap's hold: the hold moves up to its `from`.
        let second_frontier = record.frontier.unwrap();
        retried(|| src.dbs[0].insert("orders", "items", &item(101, 1)));
        closed_now();
        assert_eq!(step(&mut record), 1);
        let holds: Vec<_> = src.dbs[0]
            .protection_records()
            .unwrap()
            .into_iter()
            .filter(|r| r.owner_kind == XDC_OWNER_KIND)
            .collect();
        assert_eq!(holds.len(), 1, "{holds:?}");
        assert_eq!(holds[0].ts, second_frontier, "the hold moved up");
        // Fenced until the failover, which answers the frontier.
        let e = dst.dbs[2].insert("dr", "items", &item(500, 0)).unwrap_err();
        assert_eq!(e.code(), ErrorCode::PreconditionFailed, "{e}");
        let cut = dst.dbs[1].xdc_failover("s1").unwrap();
        assert_eq!(Some(cut), record.frontier);
        // A step that commits after the failover is refused: nothing lands past the cut.
        let late = dst.dbs[0]
            .xdc_apply_step(&[], &[], &record, &record)
            .unwrap_err();
        assert_eq!(late.code(), ErrorCode::Cancelled, "{late}");
        retried(|| dst.dbs[2].insert("dr", "items", &item(500, 0)));
        assert_eq!(
            dst.dbs[0].xdc_stream("s1").unwrap().unwrap().state,
            StreamState::FailedOver
        );
        assert!(src.dbs[2].xdc_release_source(&record.id, "orders").unwrap());
        assert_eq!(
            src.dbs[0].database("orders").unwrap().unwrap().options.xdc,
            None
        );
    }

    /// PD-774 (ADR-049 point 2): two runners read the stream at the same position (the job
    /// lease does not keep a second one away for the whole of a step). The step of the one
    /// that commits second is refused and leaves the record where the first put it, so the
    /// frontier never goes back; its fatal error does not stop the stream either, while the
    /// error of a step from the current position does.
    #[test]
    fn pd_774_a_step_from_an_overtaken_position_is_refused_and_fails_nothing() {
        use rustegon_common::Redacted;
        use rustegon_mvcc::Timestamp;

        use crate::embedded::xdc::{StreamRecord, StreamState};

        let trio = Trio::start([Duration::ZERO; 3]);
        trio.tick_only(EVERYONE);
        trio.connect();
        let db = &trio.dbs[0];
        let read = StreamRecord {
            name: "s1".into(),
            id: "00112233445566778899aabbccddeeff".into(),
            source_addresses: vec!["in-process".into()],
            source_server_name: "src".into(),
            source_ca_pem: String::new(),
            source_api_key: Redacted::new("k".into()),
            source_database: "orders".into(),
            target_database: "dr".into(),
            state: StreamState::Bootstrapping,
            frontier: None,
            bootstrap: None,
            error: None,
        };
        Trio::until("the stream to be created", || {
            db.xdc_create_stream(&read).is_ok()
        });
        let at = |wall: u64| StreamRecord {
            state: StreamState::Running,
            frontier: Some(Timestamp::new(wall, 0)),
            ..read.clone()
        };
        // The newer step commits first.
        db.xdc_apply_step(&[], &[], &read, &at(2_000)).unwrap();
        let stale = db.xdc_apply_step(&[], &[], &read, &at(1_000)).unwrap_err();
        assert_eq!(stale.code(), ErrorCode::Cancelled, "{stale}");
        let stored = || trio.dbs[1].xdc_stream("s1").unwrap().unwrap();
        assert_eq!(stored().frontier, Some(Timestamp::new(2_000, 0)));
        // The overtaken runner's fatal error says nothing about the stream.
        assert!(!db.xdc_fail_stream(&read, "RGN-2007: stale").unwrap());
        assert_eq!(stored().state, StreamState::Running);
        assert!(db.xdc_fail_stream(&at(2_000), "RGN-2007: gone").unwrap());
        assert_eq!(stored().state, StreamState::Failed);
        assert_eq!(stored().error.as_deref(), Some("RGN-2007: gone"));
        assert_eq!(stored().frontier, Some(Timestamp::new(2_000, 0)));
    }

    /// PD-774 (ADR-049 points 5, 6): a second runner starts the bootstrap of a stream anew
    /// while the first still reads at its snapshot; the first's next page is served (its hold
    /// was released before, and the stream stopped with `RGN-2007`). Once a change step moves
    /// the hold, the bootstrap holds below it are gone.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn pd_774_a_second_fresh_bootstrap_keeps_the_first_snapshots_hold() {
        use rustegon_catalog::DatabaseOptions;

        use crate::embedded::xdc::XDC_OWNER_KIND;

        const STREAM: &str = "00112233445566778899aabbccddeeff";
        let trio = Trio::start([Duration::ZERO; 3]);
        trio.tick_only(EVERYONE);
        trio.connect();
        let db = &trio.dbs[0];
        Trio::until("the database to be created", || {
            db.create_database("orders", &DatabaseOptions::default())
                .is_ok()
        });
        for id in 1..=3 {
            retried(|| db.insert("orders", "items", &doc(id)));
        }
        // A consistent timestamp above `floor`, then a pull.
        let closed_above = |floor: rustegon_mvcc::Timestamp| {
            Trio::until("closed timestamps to advance", || {
                for d in &trio.dbs {
                    let _ = d.publish_closed_timestamp();
                }
                db.consistent_timestamp().is_ok_and(|t| t > floor)
            });
        };
        closed_above(db.hlc_now());
        let first = db.xdc_pull(STREAM, "orders", None, None, None, 1).unwrap();
        let resume = first.resume.clone().expect("three documents, pages of one");
        retried(|| db.insert("orders", "items", &doc(4)));
        closed_above(db.hlc_now());
        let second = db.xdc_pull(STREAM, "orders", None, None, None, 1).unwrap();
        assert!(second.to > first.to, "a snapshot of its own");
        // The first runner goes on at its snapshot.
        let page = db
            .xdc_pull(STREAM, "orders", None, Some(first.to), Some(&resume), 1)
            .unwrap();
        assert_eq!(page.to, first.to);
        let holds = || -> Vec<rustegon_mvcc::Timestamp> {
            let mut ts: Vec<_> = db
                .protection_records()
                .unwrap()
                .into_iter()
                .filter(|r| r.owner_kind == XDC_OWNER_KIND)
                .map(|r| r.ts)
                .collect();
            ts.sort();
            ts
        };
        assert_eq!(holds(), vec![first.to, second.to]);
        // Change steps from the second snapshot: the one that moves the hold drops the rest.
        let step = db
            .xdc_pull(STREAM, "orders", Some(second.to), None, None, 10)
            .unwrap();
        retried(|| db.insert("orders", "items", &doc(5)));
        closed_above(step.to.max(db.hlc_now()));
        let next = step.to.max(second.to);
        db.xdc_pull(STREAM, "orders", Some(next), None, None, 10)
            .unwrap();
        if next > second.to {
            assert_eq!(holds(), vec![next]);
        } else {
            let from = db.consistent_timestamp().unwrap();
            db.xdc_pull(STREAM, "orders", Some(from), None, None, 10)
                .unwrap();
            assert_eq!(holds(), vec![from]);
        }
    }

    /// DEC-050 (3), ADR-049 point 7: the TTL job leaves an XDC target database alone (its
    /// source's deletes arrive by the stream) and does not fail on it; once the target fails
    /// over, the job deletes its expired documents.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn adr_049_ttl_sweep_skips_an_xdc_target() {
        use rustegon_catalog::{
            CollectionOptions, CollectionSpec, DatabaseOptions, TtlOptions, XdcRole,
        };

        let trio = Trio::start([Duration::ZERO; 3]);
        trio.connect();
        let db = &trio.dbs[0];
        Trio::until("the database to be created", || {
            db.create_database("dr", &DatabaseOptions::default())
                .is_ok()
        });
        db.create_collection(
            "dr",
            &CollectionSpec {
                options: CollectionOptions {
                    ttl: Some(TtlOptions {
                        expire_after_secs: Some(1),
                        ..TtlOptions::default()
                    }),
                    ..CollectionOptions::default()
                },
                ..CollectionSpec::document("items")
            },
        )
        .unwrap();
        retried(|| db.insert("dr", "items", &doc(1)));
        db.set_database_xdc(
            "dr",
            Some(&XdcRole::Target {
                stream: "s1".into(),
            }),
        )
        .unwrap();
        std::thread::sleep(Duration::from_millis(1500));
        let swept = db.ttl_sweep(100).unwrap();
        // Reads hide an expired document (FR-TTL-002): the later sweep proves it stayed.
        assert_eq!(swept.deleted, 0, "the target's document stays");
        db.set_database_xdc("dr", None).unwrap();
        assert_eq!(
            db.ttl_sweep(100).unwrap().deleted,
            1,
            "deleted once failed over"
        );
    }

    /// DEC-050 (3), ADR-049 point 6: the source's history hold lasts `xdc.max_retention_secs`
    /// (here 120 s), not the 24 h default, from the pull that set it.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn adr_049_source_hold_lasts_the_configured_retention() {
        use rustegon_catalog::DatabaseOptions;

        use crate::embedded::xdc::XDC_OWNER_KIND;

        let trio = Trio::start([Duration::ZERO; 3]);
        trio.tick_only(EVERYONE);
        trio.connect();
        let db = &trio.dbs[0];
        Trio::until("the database to be created", || {
            db.create_database("orders", &DatabaseOptions::default())
                .is_ok()
        });
        retried(|| db.insert("orders", "items", &doc(1)));
        db.set_xdc_max_retention(Duration::from_secs(120));
        Trio::until("a bootstrap pull", || {
            // The bootstrap reads at a cluster snapshot: every range needs a closed timestamp.
            for d in &trio.dbs {
                let _ = d.publish_closed_timestamp();
            }
            db.xdc_pull(
                "00112233445566778899aabbccddeeff",
                "orders",
                None,
                None,
                None,
                10,
            )
            .is_ok()
        });
        let hold = db
            .protection_records()
            .unwrap()
            .into_iter()
            .find(|r| r.owner_kind == XDC_OWNER_KIND)
            .expect("the stream's hold");
        let lease = hold.expires_at_ms - hold.created_at_ms;
        assert!(
            (119_000..=121_000).contains(&lease),
            "hold lease {lease} ms"
        );
    }

    /// ADR-049 point 7 on three nodes: once node 1 flags a database as an XDC target, user
    /// document writes through every node are refused (`RGN-2009 reason = xdc_target`); an
    /// index build there runs; a transaction bypassing the fence writes; cleared (failover),
    /// the database takes writes again.
    #[test]
    fn adr_049_target_database_refuses_user_writes_on_every_node() {
        use rustegon_catalog::{DatabaseOptions, IndexField, IndexSpec, XdcRole};

        let trio = Trio::start([Duration::ZERO; 3]);
        trio.connect();
        let item = |id: i64| {
            let mut d = Document::new();
            d.insert("_id", Value::Int64(id));
            d.insert("n", Value::Int64(id));
            d
        };
        let db1 = &trio.dbs[0];
        Trio::until("the database to be created", || {
            db1.create_database("dr", &DatabaseOptions::default())
                .is_ok()
        });
        retried(|| db1.insert("dr", "items", &item(1)));
        db1.set_database_xdc(
            "dr",
            Some(&XdcRole::Target {
                stream: "s1".into(),
            }),
        )
        .unwrap();
        for (i, db) in trio.dbs.iter().enumerate() {
            let id = 10 + i64::try_from(i).unwrap();
            for e in [
                db.insert("dr", "items", &item(id)).unwrap_err(),
                db.replace("dr", "items", &Value::Int64(1), &item(1))
                    .unwrap_err(),
                db.delete("dr", "items", &Value::Int64(1)).unwrap_err(),
            ] {
                assert_eq!(e.code(), ErrorCode::PreconditionFailed, "node {i}: {e}");
                assert_eq!(
                    e.details().get("reason").map(String::as_str),
                    Some("xdc_target"),
                    "node {i}: {e}"
                );
            }
        }
        db1.create_index(
            "dr",
            "items",
            &IndexSpec::new("by_n", vec![IndexField::asc("n")]),
        )
        .unwrap();
        db1.run(|txn| {
            txn.bypass_write_fence();
            db1.insert_in(txn, "dr", "items", &item(3), &Value::Int64(3))
        })
        .unwrap();
        db1.set_database_xdc("dr", None).unwrap();
        assert!(
            trio.dbs[1]
                .delete("dr", "items", &Value::Int64(1))
                .unwrap()
                .is_some()
        );
        retried(|| trio.dbs[2].insert("dr", "items", &item(20)));
    }

    /// TC-MDC-001 at the engine level (FR-MDC-001, PD-770): each of three nodes publishes the
    /// locality it declares as its locality record, through range 1's leaseholder from any
    /// node, and every node reads all three; publishing the same locality again changes
    /// nothing and another one replaces the record.
    #[test]
    fn tc_mdc_001_nodes_publish_their_locality_and_every_node_reads_it() {
        let trio = Trio::start([Duration::ZERO; 3]);
        trio.connect();
        let tiers = |zone: &str| {
            vec![
                ("region".to_owned(), "eu".to_owned()),
                ("zone".to_owned(), zone.to_owned()),
            ]
        };
        for (node, zone) in (1u64..).zip(["a", "b", "c"]) {
            let db = &trio.dbs[usize::try_from(node - 1).unwrap()];
            Trio::until("the locality record to be written", || {
                db.publish_locality(node, &tiers(zone)).is_ok()
            });
        }
        for db in &trio.dbs {
            let read = db.localities();
            assert_eq!(read.len(), 3, "{read:?}");
            assert_eq!(read[&1], tiers("a"));
            assert_eq!(read[&2], tiers("b"));
            assert_eq!(read[&3], tiers("c"));
        }
        trio.dbs[0].publish_locality(1, &tiers("a")).unwrap();
        assert_eq!(trio.dbs[2].localities()[&1], tiers("a"));
        trio.dbs[0].publish_locality(1, &tiers("z")).unwrap();
        assert_eq!(trio.dbs[2].localities()[&1], tiers("z"));
        assert_eq!(trio.dbs[2].localities().len(), 3);
    }

    /// DEC-067 (AC-DRV-003): every node reads the addresses the nodes announce, and one that
    /// stops announcing its own disappears from the list.
    #[test]
    fn ac_drv_003_nodes_publish_their_address_and_every_node_reads_it() {
        let trio = Trio::start([Duration::ZERO; 3]);
        trio.connect();
        let publish = |node: u64, address: &str| {
            let db = &trio.dbs[usize::try_from(node - 1).unwrap()];
            Trio::until("the advertised address record to be written", || {
                db.publish_advertised(node, address).is_ok()
            });
        };
        publish(1, "db1:7700");
        publish(2, "");
        publish(3, "db3:7700");
        for db in &trio.dbs {
            let read = db.advertised().unwrap();
            assert_eq!(
                read,
                [(1, "db1:7700".into()), (3, "db3:7700".into())].into()
            );
        }
        publish(1, "");
        let read = trio.dbs[1].advertised().unwrap();
        assert_eq!(read, [(3, "db3:7700".into())].into());
    }

    /// TC-ENG-005 / TC-ENG-006 (PD-777; database-engine.md §8.1) at the engine: the first
    /// node adopts the store at its version; nodes on N+1 serve the cluster at N; a
    /// finalization waits for every node, a node may go back to N before it and none after it.
    #[test]
    fn tc_eng_005_006_node_versions_finalization_and_rollback() {
        use rustegon_cluster::version::Version;
        use rustegon_common::ErrorCode;

        // The verdict of `op`, tried again while range 1 is not served yet.
        fn settled<T>(mut op: impl FnMut() -> Result<T, Error>) -> Result<T, Error> {
            let mut verdict = None;
            Trio::until("the version transaction to settle", || match op() {
                Err(e)
                    if !matches!(
                        e.code(),
                        ErrorCode::VersionIncompatible | ErrorCode::PreconditionFailed
                    ) =>
                {
                    false
                }
                other => {
                    verdict = Some(other);
                    true
                }
            });
            verdict.unwrap()
        }
        let old = Version { major: 0, minor: 3 };
        let new = Version { major: 0, minor: 4 };
        let trio = Trio::start([Duration::ZERO; 3]);
        trio.connect();
        let publish = |node: u64, version| {
            let db = &trio.dbs[usize::try_from(node - 1).unwrap()];
            settled(|| db.publish_node_version(node, version))
        };
        for node in 1..=3 {
            assert_eq!(publish(node, old).unwrap(), old);
        }
        let read = trio.dbs[2].cluster_versions().unwrap();
        assert_eq!(read.cluster.unwrap().version, old);
        assert_eq!(read.member_versions().len(), 3, "{read:?}");
        assert!(read.member_versions().iter().all(|(_, v)| *v == Some(old)));

        // Two nodes upgraded: they serve the cluster at the old version, which stays.
        assert_eq!(publish(1, new).unwrap(), old);
        assert_eq!(publish(2, new).unwrap(), old);
        let err = settled(|| trio.dbs[0].finalize_cluster_version(new)).unwrap_err();
        assert_eq!(err.code(), ErrorCode::PreconditionFailed);
        assert_eq!(
            err.details().get("blocked_by").map(String::as_str),
            Some("3")
        );
        assert_eq!(
            trio.dbs[1]
                .cluster_versions()
                .unwrap()
                .cluster
                .unwrap()
                .version,
            old
        );

        // Rollback before the finalization: node 2 goes back and comes forward again.
        assert_eq!(publish(2, old).unwrap(), old);
        assert_eq!(publish(2, new).unwrap(), old);
        assert_eq!(publish(3, new).unwrap(), old);
        assert_eq!(
            settled(|| trio.dbs[2].finalize_cluster_version(new)).unwrap(),
            new
        );
        assert_eq!(
            settled(|| trio.dbs[0].finalize_cluster_version(new)).unwrap(),
            new
        );

        // After it the old binary is refused and its record stays as it was.
        let err = publish(2, old).unwrap_err();
        assert_eq!(err.code(), ErrorCode::VersionIncompatible);
        let read = trio.dbs[0].cluster_versions().unwrap();
        assert_eq!(read.cluster.unwrap().version, new);
        assert!(
            read.member_versions().iter().all(|(_, v)| *v == Some(new)),
            "{read:?}"
        );
        // The same version again writes nothing and reports the cluster version.
        assert_eq!(publish(2, new).unwrap(), new);
    }

    /// PD-773: a node that moved a right range's lease to the left range's holder for a merge
    /// does not move it there again within ten merge durations. Node 2 colocates the right
    /// range with range 1 on node 1; node 1 never merges (its queue does not run, as a left
    /// range too busy would not) and the lease comes back to node 2, as it does when lease
    /// balancing moves the left range on and the right one follows. Node 2's queue then leaves
    /// it alone for the pause, and colocates again once the pause ended.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn pd_773_a_right_range_is_not_colocated_twice_within_the_pause() {
        use rustegon_cluster::split_queue::{QueueOptions, Tracker};

        let trio = Trio::start([Duration::ZERO; 3]);
        trio.tick_only(EVERYONE);
        let right = load_split(&trio).new_range_id;
        Trio::until("node 1 to serve the new range", || {
            trio.stores[0].serves(right)
        });
        let to_node_2 = || {
            Trio::until("the lease of the right range to move to node 2", || {
                let _ = trio.stores[0].transfer_lease(right, 2);
                std::thread::sleep(Duration::from_millis(20));
                trio.stores[1].serves(right)
            });
        };
        to_node_2();
        // Cold for 300 ms before a colocation, so the pause is 3 s.
        let options = QueueOptions {
            merge_duration: Duration::from_millis(300),
            ..merging()
        };
        let mut tracker = Tracker::default();
        let db = &trio.dbs[1];
        let pass = |tracker: &mut Tracker| {
            let _ = db.run_split_queue(tracker, &options);
            std::thread::sleep(Duration::from_millis(10));
        };
        Trio::until("node 2 to colocate the right range", || {
            pass(&mut tracker);
            trio.stores[0].serves(right)
        });
        // Taken after the move the queue recorded: the pause ends before `colocated + 3 s`, by
        // as much as the lease took to arrive (2 s of margin on a loaded host).
        let colocated = std::time::Instant::now();
        to_node_2();
        // Well past the 300 ms of cold, well within the pause.
        while colocated.elapsed() < Duration::from_secs(1) {
            pass(&mut tracker);
            assert!(
                trio.stores[1].serves(right),
                "colocated again {:?} after the first time",
                colocated.elapsed()
            );
        }
        Trio::until("node 2 to colocate again after the pause", || {
            pass(&mut tracker);
            trio.stores[0].serves(right)
        });
    }

    /// PD-543, PD-591 (roll forward): node 2 holds the right range's lease and froze it for a
    /// merge into range 1, whose lease node 1 holds, and stopped there (as a crash would). Its
    /// lease cannot move elsewhere than to node 1 and lease balancing does not offer it; with
    /// merges turned off, the queues still complete the merge: node 2 moves the lease to node
    /// 1, which merges.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn pd_591_frozen_range_rolls_forward_whatever_the_settings() {
        let trio = Trio::start([Duration::ZERO; 3]);
        trio.tick_only(EVERYONE);
        let right = load_split(&trio).new_range_id;
        Trio::until("node 1 to serve the new range", || {
            trio.stores[0].serves(right)
        });
        Trio::until("the lease of the new range to move to node 2", || {
            let _ = trio.stores[0].transfer_lease(right, 2);
            std::thread::sleep(Duration::from_millis(20));
            trio.stores[1].serves(right)
        });
        let ticket = trio.stores[1].start_freeze(right, RANGE_ID).unwrap();
        trio.stores[1].wait(&ticket).unwrap();
        assert_eq!(trio.stores[1].frozen_into(right), Some(RANGE_ID));
        let err = trio.stores[1].transfer_lease(right, 3).unwrap_err();
        assert_eq!(
            err.details().get("reason").map(String::as_str),
            Some("merge_in_progress"),
            "{err}"
        );
        let view = trio.stores[1].lease_view();
        let frozen = view.iter().find(|r| r.range_id == right).unwrap();
        assert!(frozen.ready_targets.is_empty(), "{frozen:?}");
        let off = rustegon_cluster::split_queue::QueueOptions {
            merge_enabled: false,
            auto_split: false,
            ..rustegon_cluster::split_queue::QueueOptions::default()
        };
        run_queues(&trio, &[0, 1], &off, "the merge to roll forward", || {
            trio.stores.iter().all(|s| s.descriptors().len() == 1)
        });
        assert_eq!(trio.dbs[0].split_stats().merges(), 1);
        for i in 0..80 {
            assert!(
                trio.dbs[0]
                    .get("shop", "items", &Value::Int64(i))
                    .unwrap()
                    .is_some(),
                "{i}"
            );
        }
    }

    /// TC-REP-006 / FR-CON-001: a transaction writes on node 1 under its lease; the lease
    /// moves to node 2, which publishes a closed timestamp above that write, then comes back
    /// to node 1. The transaction's commit there would put its writes below that closed
    /// timestamp (and below any read node 2 served): it is refused with a retryable conflict
    /// (`RGN-2001`) and nothing below the closed timestamp is applied anywhere.
    #[test]
    fn tc_rep_006_commit_of_writes_made_under_an_earlier_lease_is_refused() {
        let trio = Trio::start([Duration::ZERO; 3]);
        let txn = trio.dbs[0].begin(&crate::TxnOptions::default());
        txn.insert("shop", "items", &doc(1)).unwrap();
        trio.move_leadership(0, 1);
        Trio::until("node 2 to serve", || trio.stores[1].serves(RANGE_ID));
        trio.dbs[1].set_cdc_lag(Duration::ZERO);
        let ct = trio.dbs[1].publish_closed_timestamp().unwrap().unwrap();
        Trio::until("node 1 to apply it", || closed(&trio, 0) == Some(ct));
        trio.move_leadership(1, 0);
        Trio::until("node 1 to serve again", || trio.stores[0].serves(RANGE_ID));
        let result = txn.commit();
        put(&trio.dbs[0], &doc(2));
        Trio::until("node 2 to apply the write", || {
            trio.stores[1].applied_state(RANGE_ID) == trio.stores[0].applied_state(RANGE_ID)
        });
        let violations: Vec<u64> = trio.stores.iter().map(|s| s.closed_violations()).collect();
        assert_eq!(violations, [0, 0, 0], "{result:?}");
        let err = result.unwrap_err();
        assert_eq!(err.code(), ErrorCode::TransactionConflict, "{err}");
        assert!(err.retryable(), "{err}");
    }

    /// FR-CON-001 / PD-362 (replication.md §4 "Reads on another replica", "Local reads"): a
    /// replica without the lease refuses a document read (`RGN-3001`), serves the system
    /// keyspace from its applied state, and refuses to commit a system write based on such a
    /// read.
    #[test]
    fn fr_con_001_replica_without_the_lease_refuses_reads_but_serves_system_state() {
        use rustegon_catalog::{CatalogRead as _, Mutation};

        let trio = Trio::start([Duration::ZERO; 3]);
        put(&trio.dbs[0], &doc(1));
        let key = b"\x02zlease".to_vec();
        let put = |db: &EmbeddedDb| {
            db.system_transaction(|t| {
                let seen = t.get(&key)?;
                t.apply(vec![Mutation::Put {
                    key: key.clone(),
                    value: b"1".to_vec(),
                }])?;
                Ok(seen)
            })
        };
        assert_eq!(put(&trio.dbs[0]).unwrap(), None);
        let err = trio.dbs[1]
            .get("shop", "items", &Value::Int64(1))
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::NotLeaseholder, "{err}");
        Trio::until("node 2 to apply the system write", || {
            matches!(trio.dbs[1].system_transaction(|t| t.get(&key)), Ok(Some(_)))
        });
        let err = put(&trio.dbs[1]).unwrap_err();
        assert_eq!(err.code(), ErrorCode::NotLeaseholder, "{err}");
    }

    /// TC-CDC-011 (FR-CDC-001/003, PD-311): a change stream is served by the Raft leader from
    /// its applied commands, refused on a follower (`RGN-3001`), and resumed on the next leader
    /// from the old leader's token without a gap or a duplicate, with the cluster lag of 3 s.
    #[test]
    fn tc_cdc_011_change_stream_on_the_raft_leader_resumes_on_the_next_leader() {
        use rustegon_cdc::{ChangeStream, Position, Scope, StreamItem};
        use rustegon_mvcc::Timestamp;

        use crate::embedded::EngineChangeSource;

        let trio = Trio::start([Duration::ZERO; 3]);
        let ids = |items: &[StreamItem]| -> Vec<Value> {
            items
                .iter()
                .filter_map(|i| match i {
                    StreamItem::Change(e) => Some(e.id.clone()),
                    StreamItem::Resolved { .. } => None,
                })
                .collect()
        };
        // Polls until `n` events arrived (the resolved timestamp trails the clock by 3 s).
        let collect = |stream: &mut ChangeStream, db: &Arc<EmbeddedDb>, n: usize| {
            let src = EngineChangeSource::new(Arc::clone(db));
            let mut got = Vec::new();
            Trio::until("the events", || {
                got.extend(ids(&stream.poll(&src, 100).unwrap()));
                got.len() >= n
            });
            got
        };
        for id in 1..=3 {
            put(&trio.dbs[0], &doc(id));
        }
        let scope = Scope::Collection("shop".into(), "items".into());
        let mut s = ChangeStream::new(scope.clone(), None, Position::resolved(Timestamp::MIN));
        let first = collect(&mut s, &trio.dbs[0], 3);
        assert_eq!(first, (1..=3).map(Value::Int64).collect::<Vec<_>>());
        // A follower does not serve streams.
        let follower = EngineChangeSource::new(Arc::clone(&trio.dbs[1]));
        let err = ChangeStream::new(scope.clone(), None, s.position().clone())
            .poll(&follower, 10)
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::NotLeaseholder, "{err}");
        // The leadership moves; the consumer resumes on node 2 with node 1's token.
        let token = s.position().to_text();
        trio.move_leadership(0, 1);
        Trio::until("node 2 to serve", || trio.stores[1].serves(RANGE_ID));
        put(&trio.dbs[1], &doc(4));
        let mut resumed = ChangeStream::new(scope, None, Position::from_text(&token).unwrap());
        assert_eq!(
            collect(&mut resumed, &trio.dbs[1], 1),
            vec![Value::Int64(4)]
        );
    }

    /// FR-CON-004 / PD-301: the commit proposal of a transaction on a leader cut off from its
    /// peers (its intents were replicated before the cut) ends at the request deadline with
    /// the commit outcome unknown (`RGN-2006`), not with a hang and not as a retryable error.
    #[test]
    fn fr_con_004_commit_past_the_deadline_on_a_cut_off_leader_is_outcome_unknown() {
        let trio = Trio::start([Duration::ZERO; 3]);
        put(&trio.dbs[0], &doc(1));
        let txn = trio.dbs[0].begin(&crate::TxnOptions::default());
        txn.insert("shop", "items", &doc(2)).unwrap();
        // Nothing reaches the peers any more and nothing ticks: the leader keeps its leadership
        // (no check-quorum step-down) and its commit proposal waits for a quorum.
        trio.net
            .cut
            .store(true, std::sync::atomic::Ordering::Relaxed);
        trio.tick_only(NOBODY);
        let clock = &trio.clocks[0];
        let started = clock.monotonic();
        let deadline = started + Duration::from_millis(300);
        let err = rustegon_txn::with_deadline(Some(deadline), || txn.commit()).unwrap_err();
        let waited = clock.monotonic().saturating_sub(started);
        assert_eq!(err.code(), ErrorCode::CommitOutcomeUnknown, "{err}");
        assert!(!err.retryable(), "{err}");
        assert!(
            waited >= Duration::from_millis(300) && waited < Duration::from_secs(10),
            "{waited:?}"
        );
    }

    /// TC-REP-006 on a split store (PD-578 (a), PD-580): node 2, a gateway, writes a document
    /// of range 2 through node 1, its leaseholder; node 1's registry never sees the
    /// transaction. Node 1 publishes a closed timestamp per range: range 2's stays below the
    /// intent, range 1's (no intent) passes it. Negative control: node 1's node-wide resolved
    /// timestamp, the computation used before (PD-578 (b)), passes the intent too — published
    /// for range 2 it would be broken by the commit. The commit lands above range 2's closed
    /// timestamp and no replica sees a promise broken.
    #[test]
    fn tc_rep_006_intent_of_a_remote_gateway_holds_its_range_closed_timestamp_below_it() {
        let trio = Trio::start([Duration::ZERO; 3]);
        trio.connect();
        for i in 0..10 {
            put(&trio.dbs[0], &doc(i));
        }
        trio.split_at_doc(5);
        Trio::until("node 1 to serve range 2", || trio.stores[0].serves(2));
        let right = trio.id_on(true, 5, 100);
        let txn = trio.dbs[1].begin(&crate::TxnOptions::default());
        txn.insert("shop", "items", &doc(right)).unwrap();
        let w = trio.intent_ts(right);
        trio.dbs[0].set_cdc_lag(Duration::ZERO);
        let published = trio.dbs[0].publish_closed_timestamp().unwrap().unwrap();
        let (ct1, ct2) = (
            trio.closed_of(0, RANGE_ID).unwrap(),
            trio.closed_of(0, 2).unwrap(),
        );
        assert_eq!(published, ct1.min(ct2));
        assert!(ct2 < w, "range 2 closed at {ct2:?}, its intent at {w:?}");
        assert!(ct1 >= w, "range 1 holds no intent: {ct1:?} {w:?}");
        let node_wide = trio.dbs[0]
            .coord
            .resolved_timestamp(Duration::ZERO)
            .unwrap();
        assert!(node_wide >= w, "negative control: {node_wide:?} {w:?}");
        // Not the leaseholder of any range: nothing published.
        assert_eq!(trio.dbs[1].publish_closed_timestamp().unwrap(), None);
        let commit_ts = txn.commit().unwrap().commit_ts;
        assert!(commit_ts > ct2, "commit at {commit_ts:?}, closed {ct2:?}");
        trio.assert_promises_kept();
    }

    /// ADR-048 point 1: the GC floor travels with the deletions. Node 1's GC of range 1
    /// reaches every replica, and a follower refuses a read below it (`RGN-2007`) where it
    /// would have read a history with versions missing; a split gives the right range the
    /// left one's floor; after node 2 collects range 2 at a later threshold, the merge back
    /// keeps the larger floor on every node.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn adr_048_gc_floor_is_replicated_inherited_by_a_split_and_kept_by_a_merge() {
        use rustegon_mvcc::{MvccError, ReadOptions, Timestamp};

        let trio = Trio::start([Duration::ZERO; 3]);
        trio.tick_only(EVERYONE);
        trio.connect();
        // Ids 100.. : the load split below inserts 0..80.
        for i in 100..110 {
            put(&trio.dbs[0], &doc(i));
        }
        let now = |i: usize| {
            let wall = trio.clocks[i]
                .wall()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap();
            Timestamp::new(u64::try_from(wall.as_nanos()).unwrap(), 0)
        };
        let floor_everywhere = |range: u64, floor: Timestamp| {
            trio.stores.iter().all(|s| s.gc_floor(range).get() == floor)
        };
        let key = trio.doc_key(103);
        let below = |floor: Timestamp| Timestamp::new(floor.wall - 1, 0);

        // Negative control: before any GC a follower reads below what will be the floor.
        let first = now(0);
        let follower = RaftReplica::new(Arc::clone(&trio.stores[2]), RANGE_ID, None);
        assert!(
            follower
                .reader()
                .get(&key, &ReadOptions::at(below(first)))
                .is_ok()
        );

        let used = trio.dbs[0].collect_garbage(first).unwrap().threshold;
        assert_eq!(used, first);
        Trio::until("every node to apply range 1's floor", || {
            floor_everywhere(RANGE_ID, used)
        });
        let err = follower
            .reader()
            .get(&key, &ReadOptions::at(below(used)))
            .unwrap_err();
        assert!(matches!(err, MvccError::BelowGcThreshold { .. }), "{err:?}");

        // A load split (a manual split point would keep the ranges from merging, PD-573).
        let right = load_split(&trio).new_range_id;
        Trio::until("every node to hold the right range's floor", || {
            floor_everywhere(right, used)
        });

        // Range 2 on node 2, collected there at a later threshold.
        Trio::until("the lease of the right range to move to node 2", || {
            let _ = trio.stores[0].transfer_lease(right, 2);
            std::thread::sleep(Duration::from_millis(20));
            trio.stores[1].serves(right)
        });
        std::thread::sleep(Duration::from_millis(5));
        let later = trio.dbs[1].collect_garbage(now(1)).unwrap().threshold;
        assert!(later > used);
        Trio::until("every node to apply the right range's later floor", || {
            floor_everywhere(right, later)
        });

        // Merged back (node 2's queue hands the cold range's lease to node 1, node 1's queue
        // merges, as in `tc_shd_002_*`): the merged range keeps the larger floor.
        let ready_targets = |store: &RaftStore, range: u64| {
            store
                .lease_view()
                .into_iter()
                .find(|r| r.range_id == range)
                .map(|r| r.ready_targets)
                .unwrap_or_default()
        };
        run_queues(
            &trio,
            &[0],
            &merging(),
            "range 1 held for the merge",
            || ready_targets(&trio.stores[0], RANGE_ID).is_empty(),
        );
        run_queues(&trio, &[0, 1], &merging(), "the merge", || {
            trio.stores.iter().all(|s| s.descriptors().len() == 1)
        });
        Trio::until("every node to keep the larger floor", || {
            floor_everywhere(RANGE_ID, later)
        });
        let merged = RaftReplica::new(Arc::clone(&trio.stores[2]), RANGE_ID, None);
        let err = merged
            .reader()
            .get(&key, &ReadOptions::at(below(later)))
            .unwrap_err();
        assert!(matches!(err, MvccError::BelowGcThreshold { .. }), "{err:?}");
    }

    /// ADR-048 points 3, 4 and 7 across nodes: node 1 chooses `T` (the smallest closed
    /// timestamp it applied) and protects it with a record in range 1; node 2, which serves
    /// only the right range, reads the record through range 1's leaseholder in its GC pass and
    /// holds its threshold at `T`. Negative control: once node 1 releases the record, node 2's
    /// next pass moves past `T`.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn adr_048_protected_timestamp_on_node_1_holds_the_gc_of_node_2() {
        use crate::embedded::DEFAULT_PROTECTION_LEASE;

        let trio = Trio::start([Duration::ZERO; 3]);
        trio.tick_only(EVERYONE);
        trio.connect();
        let right = load_split(&trio).new_range_id;
        Trio::until("the lease of the right range to move to node 2", || {
            let _ = trio.stores[0].transfer_lease(right, 2);
            std::thread::sleep(Duration::from_millis(20));
            trio.stores[1].serves(right)
        });
        Trio::until("node 1 to apply a closed timestamp of every range", || {
            let _ = trio.dbs[0].publish_closed_timestamp();
            let _ = trio.dbs[1].publish_closed_timestamp();
            [RANGE_ID, right]
                .iter()
                .all(|&r| trio.stores[0].closed_timestamp(r).is_some())
        });
        let record = trio.dbs[0]
            .protect_consistent_snapshot("backup_job", "job-1", DEFAULT_PROTECTION_LEASE)
            .unwrap();
        let t = record.ts;
        let start = trio.stores[1]
            .descriptors()
            .into_iter()
            .find(|d| d.range_id == right)
            .unwrap()
            .start;
        let id = (0..80).find(|&i| trio.doc_key(i) >= start).unwrap();
        for n in 1..=3_i64 {
            let mut d = Document::new();
            d.insert("n", Value::Int64(n));
            trio.dbs[1]
                .replace("shop", "items", &Value::Int64(id), &d)
                .unwrap();
        }
        // A zero TTL (test only): without the record the pass would collect up to now.
        let held = trio.dbs[1]
            .collect_garbage_protected(Duration::ZERO, Duration::ZERO)
            .unwrap();
        assert_eq!(held.threshold, t, "held at the protected timestamp");

        assert!(trio.dbs[0].release_protection(&record.id).unwrap());
        let free = trio.dbs[1]
            .collect_garbage_protected(Duration::ZERO, Duration::ZERO)
            .unwrap();
        assert!(free.threshold > t);
        assert!(free.versions_removed >= 2, "{free:?}");
    }

    /// PD-303 lifted for a cluster snapshot (ADR-048 point 7): node 3, which leads no range
    /// but holds a replica of each, reads the whole collection at `T` from its own engine
    /// while the ranges are led by nodes 1 and 2: every document written before `T`, each at
    /// its value at `T`, none written after; meanwhile node 2's GC pass stays at `T`, and
    /// dropping the snapshot releases its protected timestamp. A plain snapshot is still
    /// refused (`fr_rep_001_cluster_store_serves_documents_and_refuses_backup_*`).
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn pd_303_cluster_snapshot_reads_every_range_at_t_on_a_node_leading_none() {
        use crate::embedded::{DEFAULT_PROTECTION_LEASE, ScanOptions};

        let trio = Trio::start([Duration::ZERO; 3]);
        trio.tick_only(EVERYONE);
        trio.connect();
        let right = load_split(&trio).new_range_id;
        Trio::until("the lease of the right range to move to node 2", || {
            let _ = trio.stores[0].transfer_lease(right, 2);
            std::thread::sleep(Duration::from_millis(20));
            trio.stores[1].serves(right)
        });
        // Closed timestamps without the default 3 s lag, so `T` is after the documents.
        for db in &trio.dbs[..2] {
            db.set_cdc_lag(Duration::ZERO);
        }
        let written = {
            let wall = trio.clocks[0]
                .wall()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap();
            rustegon_mvcc::Timestamp::new(u64::try_from(wall.as_nanos()).unwrap(), 0)
        };
        Trio::until(
            "node 3 to apply closed timestamps past the documents",
            || {
                let _ = trio.dbs[0].publish_closed_timestamp();
                let _ = trio.dbs[1].publish_closed_timestamp();
                [RANGE_ID, right]
                    .iter()
                    .all(|&r| trio.closed_of(2, r).is_some_and(|c| c > written))
            },
        );
        let snapshot = Arc::new(
            trio.dbs[2]
                .pin_cluster_snapshot("dump", "t", DEFAULT_PROTECTION_LEASE)
                .unwrap(),
        );
        let t = snapshot.ts();
        assert_eq!(trio.dbs[0].protection_records().unwrap().len(), 1);

        // After T: new documents and a new value of document 0.
        for i in 200..210 {
            put(&trio.dbs[0], &doc(i));
        }
        let mut changed = Document::new();
        changed.insert("n", Value::Int64(1));
        trio.dbs[1]
            .replace("shop", "items", &Value::Int64(0), &changed)
            .unwrap();
        let held = trio.dbs[1]
            .collect_garbage_protected(Duration::ZERO, Duration::ZERO)
            .unwrap();
        assert_eq!(held.threshold, t, "node 2's GC held at T");

        let mut scan = trio.dbs[2]
            .scan_at(&snapshot, "shop", "items", ScanOptions::default())
            .unwrap();
        let mut ids = Vec::new();
        while let Some(batch) = scan.next_batch().unwrap() {
            for d in batch {
                if d.get("_id") == Some(&Value::Int64(0)) {
                    assert_eq!(d.get("n"), None, "document 0 as it was at T");
                }
                ids.push(d.get("_id").cloned().unwrap());
            }
        }
        ids.sort_by_key(|v| match v {
            Value::Int64(i) => *i,
            _ => i64::MAX,
        });
        assert_eq!(ids, (0..80).map(Value::Int64).collect::<Vec<_>>());

        drop(scan);
        drop(snapshot);
        assert_eq!(
            trio.dbs[0].protection_records().unwrap(),
            vec![],
            "released"
        );
    }

    /// PD-303 / ADR-048 point 7 on a node **without a replica** of a range: node 3 is removed
    /// from the right range (its replica destroyed), then pins a cluster snapshot and reads the
    /// whole collection at `T`, the right half through node 2's `ExportAt`: every document
    /// written before `T`, none after.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn pd_303_cluster_snapshot_reads_a_range_this_node_holds_no_replica_of() {
        use rustegon_cluster::split_queue::BlockingWaiter;

        use crate::embedded::{DEFAULT_PROTECTION_LEASE, ScanOptions};

        let trio = Trio::start([Duration::ZERO; 3]);
        trio.tick_only(EVERYONE);
        trio.connect();
        let right = load_split(&trio).new_range_id;
        Trio::until("the lease of the right range to move to node 2", || {
            let _ = trio.stores[0].transfer_lease(right, 2);
            std::thread::sleep(Duration::from_millis(20));
            trio.stores[1].serves(right)
        });
        let start = trio.stores[1].descriptor(right).unwrap().start;
        let remote = (0..80).filter(|&i| trio.doc_key(i) >= start).count();
        assert!(
            remote > 0,
            "the right range holds documents to read remotely"
        );
        // Right after the lease moved, the leader may not have heard node 1 recently enough
        // for the quorum check (retryable, reason `quorum`): retry as the allocator would.
        Trio::until("node 3 to be removed from the right range", || {
            let waiter = BlockingWaiter {
                store: &trio.stores[1],
                clock: trio.dbs[1].clock.as_ref(),
                deadline: trio.dbs[1].clock.monotonic() + Duration::from_secs(5),
            };
            let removed = trio.stores[1].remove_replica(right, 3, &waiter).is_ok();
            if !removed {
                std::thread::sleep(Duration::from_millis(50));
            }
            removed
        });
        Trio::until("node 3 to drop its replica of the right range", || {
            let _ = trio.dbs[2].run_replica_gc();
            std::thread::sleep(Duration::from_millis(20));
            trio.stores[2].descriptor(right).is_none()
        });
        for db in &trio.dbs[..2] {
            db.set_cdc_lag(Duration::ZERO);
        }
        let written = {
            let wall = trio.clocks[0]
                .wall()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap();
            rustegon_mvcc::Timestamp::new(u64::try_from(wall.as_nanos()).unwrap(), 0)
        };
        Trio::until(
            "node 3 to apply closed timestamps past the documents",
            || {
                let _ = trio.dbs[0].publish_closed_timestamp();
                let _ = trio.dbs[1].publish_closed_timestamp();
                trio.closed_of(2, RANGE_ID).is_some_and(|c| c > written)
            },
        );
        let snapshot = Arc::new(
            trio.dbs[2]
                .pin_cluster_snapshot("dump", "t", DEFAULT_PROTECTION_LEASE)
                .unwrap(),
        );
        for i in 200..210 {
            put(&trio.dbs[0], &doc(i));
        }
        let mut scan = trio.dbs[2]
            .scan_at(&snapshot, "shop", "items", ScanOptions::default())
            .unwrap();
        let mut ids = Vec::new();
        while let Some(batch) = scan.next_batch().unwrap() {
            ids.extend(batch.into_iter().map(|d| match d.get("_id") {
                Some(Value::Int64(i)) => *i,
                other => panic!("unexpected _id {other:?}"),
            }));
        }
        ids.sort_unstable();
        assert_eq!(ids, (0..80).collect::<Vec<_>>());
        assert!(
            trio.stores[2].descriptor(right).is_none(),
            "read without a local replica"
        );
    }

    /// `RangeRequest::ExportAt` (PD-303, ADR-048 point 7): a range answers a read at `ts`
    /// only once its applied closed timestamp reached it (its state at `ts` is final); above
    /// it the answer is the retryable `RGN-3007`, and the same range serves a closed `ts`.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn pd_303_export_at_waits_for_the_closed_timestamp() {
        use rustegon_mvcc::Timestamp;
        use rustegon_txn::eval::{RangeRequest, RangeResponse};

        let trio = Trio::start([Duration::ZERO; 3]);
        trio.connect();
        put(&trio.dbs[0], &doc(1));
        trio.dbs[0].set_cdc_lag(Duration::ZERO);
        Trio::until("node 1 to apply a closed timestamp", || {
            let _ = trio.dbs[0].publish_closed_timestamp();
            trio.closed_of(0, RANGE_ID).is_some()
        });
        let closed = trio.closed_of(0, RANGE_ID).unwrap();
        let key = trio.doc_key(1);
        let range = trio.dbs[1].coord.router().range_for(&key).unwrap();
        let export = |ts: Timestamp| RangeRequest::ExportAt {
            start: Vec::new(),
            end: vec![0xFF],
            ts,
            max_keys: 1000,
        };
        let config = trio.dbs[1].coord.config();
        let ahead = Timestamp::new(closed.wall + 3_600_000_000_000, 0);
        let err = rustegon_common::Error::from(range.eval(&export(ahead), config).unwrap_err());
        assert_eq!(err.code(), ErrorCode::StaleReadUnavailable, "{err}");
        assert!(err.retryable());
        match range.eval(&export(closed), config).unwrap() {
            RangeResponse::Rows { rows, .. } => {
                assert!(rows.iter().any(|(k, _)| k == &key), "the document at T");
            }
            other => panic!("{other:?}"),
        }
    }

    /// `RangeRequest::ExportChanges` through `EmbeddedDb::export_changes` (PD-757, the
    /// incremental export of a cluster backup), on node 3, which leads no range, across a
    /// split whose right range node 2 leads: between a closed timestamp `from` and a cluster
    /// snapshot `T`, a replaced, a deleted and a new document come back (the deleted one as
    /// `None`), an untouched document does not, a budget of one key resumes where it stopped,
    /// and `from` at or above `T` reports nothing.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn pd_757_export_changes_reports_updates_deletes_and_inserts_since_from() {
        use crate::embedded::DEFAULT_PROTECTION_LEASE;

        let trio = Trio::start([Duration::ZERO; 3]);
        trio.tick_only(EVERYONE);
        trio.connect();
        let right = load_split(&trio).new_range_id;
        Trio::until("the lease of the right range to move to node 2", || {
            let _ = trio.stores[0].transfer_lease(right, 2);
            std::thread::sleep(Duration::from_millis(20));
            trio.stores[1].serves(right)
        });
        for db in &trio.dbs[..2] {
            db.set_cdc_lag(Duration::ZERO);
        }
        let closed_past = |written: rustegon_mvcc::Timestamp| {
            Trio::until("closed timestamps past the writes", || {
                let _ = trio.dbs[0].publish_closed_timestamp();
                let _ = trio.dbs[1].publish_closed_timestamp();
                [RANGE_ID, right]
                    .iter()
                    .all(|&r| trio.closed_of(2, r).is_some_and(|c| c > written))
            });
        };
        let now = || {
            let wall = trio.clocks[0]
                .wall()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap();
            rustegon_mvcc::Timestamp::new(u64::try_from(wall.as_nanos()).unwrap(), 0)
        };
        // `from`: after every document of `load_split` (ids 0..80).
        let from = now();
        closed_past(from);
        let mut changed = Document::new();
        changed.insert("n", Value::Int64(1));
        trio.dbs[1]
            .replace("shop", "items", &Value::Int64(3), &changed)
            .unwrap();
        trio.dbs[0]
            .delete("shop", "items", &Value::Int64(4))
            .unwrap();
        put(&trio.dbs[0], &doc(500));
        closed_past(now());
        let snapshot = trio.dbs[2]
            .pin_cluster_snapshot("backup_job", "t", DEFAULT_PROTECTION_LEASE)
            .unwrap();
        let (span_start, span_end) = (vec![0x03], vec![0x04]);

        let (rows, resume) = trio.dbs[2]
            .export_changes(&snapshot, &span_start, &span_end, from, 10_000)
            .unwrap();
        assert_eq!(resume, None);
        let value_of = |id: i64| {
            let key = trio.doc_key(id);
            rows.iter().find(|(k, _)| *k == key).map(|(_, v)| v.clone())
        };
        assert!(value_of(3).is_some_and(|v| v.is_some()), "replaced");
        assert_eq!(value_of(4), Some(None), "deleted");
        assert!(value_of(500).is_some_and(|v| v.is_some()), "inserted");
        assert_eq!(value_of(5), None, "untouched");

        // A budget of one key: every key comes back once, in order, through the resume keys.
        let mut one_by_one = Vec::new();
        let mut next = span_start.clone();
        loop {
            let (got, resume) = trio.dbs[2]
                .export_changes(&snapshot, &next, &span_end, from, 1)
                .unwrap();
            one_by_one.extend(got.into_iter().map(|(k, _)| k));
            match resume {
                Some(k) => next = k,
                None => break,
            }
        }
        let all: Vec<_> = rows.iter().map(|(k, _)| k.clone()).collect();
        assert_eq!(one_by_one, all);
        // Nothing changed after T.
        let (none, _) = trio.dbs[2]
            .export_changes(&snapshot, &span_start, &span_end, snapshot.ts(), 10_000)
            .unwrap();
        assert_eq!(none, Vec::new());
    }

    /// PD-754 (2): MVCC GC of a range whose lease is on a node that does not serve range 1.
    /// `rustegond` ran the GC pass only where range 1 was served, so such a range was never
    /// collected. Node 2 holds range 2's lease only: it serves a range (the GC gate now), its
    /// pass deletes the shadowed versions of range 2, and the latest value stays readable.
    /// Negative controls: node 3 serves nothing, and node 2's pass before the transfer deletes
    /// nothing (it collects only the ranges it serves).
    #[test]
    fn pd_754_gc_collects_a_range_leased_away_from_range_1() {
        use rustegon_mvcc::Timestamp;

        let trio = Trio::start([Duration::ZERO; 3]);
        trio.connect();
        for i in 0..10 {
            put(&trio.dbs[0], &doc(i));
        }
        trio.split_at_doc(5);
        Trio::until("node 1 to serve range 2", || trio.stores[0].serves(2));
        let id = Value::Int64(trio.id_on(true, 5, 100));
        let mut first = Document::new();
        first.insert("_id", id.clone());
        put(&trio.dbs[0], &first);
        for n in 1..=5_i64 {
            let mut d = Document::new();
            d.insert("n", Value::Int64(n));
            trio.dbs[0].replace("shop", "items", &id, &d).unwrap();
        }
        let now = |i: usize| {
            let wall = trio.clocks[i]
                .wall()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap();
            Timestamp::new(u64::try_from(wall.as_nanos()).unwrap(), 0)
        };
        assert!(!trio.dbs[1].serves_any_range(), "node 2 serves nothing yet");
        let before = trio.dbs[1].collect_garbage(now(1)).unwrap();
        assert_eq!(
            before.versions_removed, 0,
            "node 2 collects only served ranges"
        );

        Trio::until("the transfer of range 2 to node 2 to start", || {
            trio.stores[0].transfer_lease(2, 2).is_ok()
        });
        Trio::until("node 2 to serve range 2", || trio.stores[1].serves(2));
        assert!(!trio.stores[1].serves(RANGE_ID), "range 1 stays on node 1");
        assert!(trio.dbs[1].serves_any_range());
        assert!(!trio.dbs[2].serves_any_range(), "node 3 serves nothing");

        let after = trio.dbs[1].collect_garbage(now(1)).unwrap();
        assert!(
            after.versions_removed >= 5,
            "range 2's shadowed versions: {}",
            after.versions_removed
        );
        let latest = trio.dbs[1].get("shop", "items", &id).unwrap().unwrap();
        assert_eq!(latest.get("n"), Some(&Value::Int64(5)));
    }

    /// FR-CDC-004 / TC-CDC-011 on a split store (PD-578 (a), PD-583): a change stream served by
    /// node 3, which leads no range, delivers the documents of both ranges; while node 2's
    /// transaction holds an intent in range 2 every resolved checkpoint stays below it, and
    /// its document arrives once it commits, above every checkpoint before it. Durable
    /// subscriptions are no longer refused on a split store.
    #[test]
    fn fr_cdc_004_change_stream_on_a_split_store_resolves_per_range() {
        use rustegon_cdc::{ChangeStream, Position, Scope, StreamItem};
        use rustegon_mvcc::Timestamp;

        use crate::embedded::EngineChangeSource;

        let trio = Trio::start([Duration::ZERO; 3]);
        trio.connect();
        for i in 0..10 {
            put(&trio.dbs[0], &doc(i));
        }
        trio.split_at_doc(5);
        let split = trio.doc_key(5);
        assert!((0..10).any(|i| trio.doc_key(i) < split), "a document left");
        assert!(
            (0..10).any(|i| trio.doc_key(i) >= split),
            "a document right"
        );
        Trio::until("node 1 to serve range 2", || trio.stores[0].serves(2));
        trio.dbs[0].set_cdc_lag(Duration::ZERO);
        let src = EngineChangeSource::new(Arc::clone(&trio.dbs[2])).with_lag(Duration::ZERO);
        let scope = Scope::Collection("shop".into(), "items".into());
        let mut stream = ChangeStream::new(scope, None, Position::resolved(Timestamp::MIN));
        let mut ids: Vec<(Value, Timestamp)> = Vec::new();
        let mut resolved: Vec<Timestamp> = Vec::new();
        // No periodic publisher here: node 1 publishes before each poll.
        let mut poll = |ids: &mut Vec<(Value, Timestamp)>, resolved: &mut Vec<Timestamp>| {
            trio.dbs[0].publish_closed_timestamp().unwrap();
            // A range without a closed timestamp on node 3 yet is a retryable refusal.
            Trio::until("node 3 to apply the closed timestamps", || {
                [RANGE_ID, 2].iter().all(|&r| {
                    trio.closed_of(2, r).is_some() && trio.closed_of(2, r) >= trio.closed_of(0, r)
                })
            });
            for item in stream.poll(&src, 100).unwrap() {
                match item {
                    StreamItem::Change(e) => ids.push((e.id.clone(), e.commit_ts)),
                    StreamItem::Resolved { ts, .. } => resolved.push(ts),
                }
            }
        };
        Trio::until("the ten documents", || {
            poll(&mut ids, &mut resolved);
            ids.len() >= 10
        });
        let got: Vec<Value> = ids.iter().map(|(id, _)| id.clone()).collect();
        assert_eq!(got, (0..10).map(Value::Int64).collect::<Vec<_>>());
        let right = trio.id_on(true, 5, 100);
        let txn = trio.dbs[1].begin(&crate::TxnOptions::default());
        txn.insert("shop", "items", &doc(right)).unwrap();
        let w = trio.intent_ts(right);
        resolved.clear();
        for _ in 0..5 {
            poll(&mut ids, &mut resolved);
        }
        assert!(
            !resolved.is_empty() && resolved.iter().all(|r| *r < w),
            "{resolved:?} {w:?}"
        );
        assert_eq!(ids.len(), 10, "nothing new while the intent is held");
        let held = resolved.iter().copied().max().unwrap();
        // The other range resolves past the intent: the stream's checkpoint is the smallest.
        assert!(trio.closed_of(2, RANGE_ID).unwrap() >= w);
        let commit_ts = txn.commit().unwrap().commit_ts;
        Trio::until("the transaction's document", || {
            poll(&mut ids, &mut resolved);
            ids.len() >= 11
        });
        assert_eq!(ids[10], (Value::Int64(right), commit_ts));
        assert!(commit_ts > held);
        let spec = rustegon_cdc::subscription::SubscriptionSpec {
            name: "split".into(),
            scope: Scope::Collection("shop".into(), "items".into()),
            filter: None,
            full_document: false,
            before: false,
            mode: rustegon_cdc::subscription::Mode::Single,
            ack_timeout: rustegon_cdc::subscription::DEFAULT_ACK_TIMEOUT,
            batch_max: 10,
        };
        trio.dbs[2].create_change_subscription(spec, None).unwrap();
        trio.assert_promises_kept();
    }

    /// TC-SHD-004 / TC-REP-006 (PD-582): a split's right range inherits the left range's
    /// closed timestamp; a merge keeps the smaller of the two. Node 2's transaction holds an
    /// intent in range 1, so range 1 closes below it while range 2 closes above it (negative
    /// control: the larger one, what merges carried before, is above the intent). After the
    /// merge every node holds range 1's, an old transaction writing the right range's keys
    /// lands above range 2's (the merge's write floor), and no promise is broken.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn tc_shd_004_split_and_merge_carry_the_per_range_closed_timestamp() {
        use rustegon_cluster::raft_replica::PumpWaiter;

        let trio = Trio::start([Duration::ZERO; 3]);
        trio.connect();
        for i in [1, 2, 7, 8] {
            put(&trio.dbs[0], &doc(i));
        }
        trio.dbs[0].set_cdc_lag(Duration::ZERO);
        trio.dbs[0].publish_closed_timestamp().unwrap().unwrap();
        let before = trio.closed_of(0, RANGE_ID);
        trio.split_at_doc(5);
        for i in 0..3 {
            assert_eq!(trio.closed_of(i, 2), before, "node {}", i + 1);
        }
        Trio::until("node 1 to serve range 2", || trio.stores[0].serves(2));
        let old = trio.dbs[0].begin(&crate::TxnOptions::default());
        assert!(
            old.get("shop", "items", &Value::Int64(1))
                .unwrap()
                .is_some()
        );
        let left = trio.id_on(false, 5, 100);
        let txn = trio.dbs[1].begin(&crate::TxnOptions::default());
        txn.insert("shop", "items", &doc(left)).unwrap();
        let w = trio.intent_ts(left);
        trio.dbs[0].publish_closed_timestamp().unwrap().unwrap();
        let (ct1, ct2) = (
            trio.closed_of(0, RANGE_ID).unwrap(),
            trio.closed_of(0, 2).unwrap(),
        );
        assert!(ct1 < w && ct2 >= w, "{ct1:?} {ct2:?} {w:?}");
        let pump = || std::thread::sleep(Duration::from_millis(2));
        let waiter = PumpWaiter {
            idle: &pump,
            max_pauses: 10_000,
            pauses: std::cell::Cell::new(0),
        };
        trio.stores[0].merge_ranges(RANGE_ID, 2, &waiter).unwrap();
        Trio::until("every node to apply the merge", || {
            trio.stores.iter().all(|s| s.descriptors().len() == 1)
        });
        for i in 0..3 {
            assert_eq!(trio.closed_of(i, RANGE_ID), Some(ct1), "node {}", i + 1);
            // What keeps the larger one a write floor after a restart, when the in-memory
            // `merge_floor` is gone: the persisted applied state of the merged range is above
            // it, and a reopening node's HLC (hence every new timestamp cache) starts there.
            let max_ts = trio.stores[i].applied_state(RANGE_ID).max_ts;
            assert!(max_ts >= ct2, "node {}: {max_ts:?} {ct2:?}", i + 1);
            let persisted =
                rustegon_mvcc::replica::read_applied_state(trio.stores[i].engine(), RANGE_ID)
                    .unwrap();
            assert!(persisted.max_ts >= ct2, "node {}: {persisted:?}", i + 1);
        }
        // Its intent is above the merged closed timestamp, so its commit can break nothing; it
        // is either refused (retryable: at or below the merge's write floor, the larger of the
        // two closed timestamps, which a commit evaluated under this lease may not go below)
        // or lands above that floor.
        match txn.commit() {
            Ok(info) => assert!(info.commit_ts > ct2, "{:?} {ct2:?}", info.commit_ts),
            Err(e) => {
                assert_eq!(e.code(), ErrorCode::TransactionConflict, "{e}");
                assert!(e.retryable(), "{e}");
            }
        }
        old.insert("shop", "items", &doc(trio.id_on(true, 5, 200)))
            .unwrap();
        let old_ts = old.commit().unwrap().commit_ts;
        assert!(old_ts > ct2, "{old_ts:?} {ct2:?}");
        trio.assert_promises_kept();
    }

    /// Node `i + 1`'s liveness view over its clock, records expiring `expiry` after a heartbeat.
    fn liveness_of(
        trio: &Trio,
        i: usize,
        expiry: Duration,
    ) -> rustegon_cluster::liveness::NodeLiveness {
        rustegon_cluster::liveness::NodeLiveness::new(
            u64::try_from(i + 1).unwrap(),
            rustegon_cluster::liveness::LivenessOptions {
                expiry,
                ..rustegon_cluster::liveness::LivenessOptions::default()
            },
            Arc::clone(&trio.clocks[i]) as Arc<dyn Clock>,
        )
    }

    /// ADR-047 point 3: drains leave out the members whose record says `decommissioned`, and
    /// keep the others, those without a record, and everyone without a liveness view.
    #[test]
    fn adr_047_drain_targets_skip_decommissioned_members() {
        use rustegon_cluster::liveness::{LivenessRecord, NodeLiveness, NodeMembership};

        let view = NodeLiveness::new(
            1,
            rustegon_cluster::liveness::LivenessOptions::default(),
            Arc::new(rustegon_sim_api::SystemClock::new()) as Arc<dyn Clock>,
        );
        let record = |node_id, membership| LivenessRecord {
            node_id,
            epoch: 1,
            expiration: rustegon_mvcc::Timestamp::new(u64::MAX / 2, 0),
            draining: false,
            membership,
        };
        view.observe([
            record(2, NodeMembership::Active),
            record(3, NodeMembership::Decommissioned),
            record(4, NodeMembership::Decommissioning),
        ]);
        let targets: std::collections::BTreeSet<u64> = [2, 3, 4, 5].into();
        assert_eq!(
            skip_decommissioned(targets.clone(), Some(&view)),
            [2, 4, 5].into()
        );
        assert_eq!(skip_decommissioned(targets.clone(), None), targets);
    }

    fn reason(e: &Error) -> Option<&str> {
        e.details().get("reason").map(String::as_str)
    }

    /// TC-REP-020 (distributed-architecture.md §2 "Liveness", PD-630, PD-631): every node
    /// heartbeats its record in range 1 through the leaseholder (nodes 2 and 3 hold no lease),
    /// every node reads every record, live, epoch 1; range 1's lease moves to node 2 and the
    /// heartbeats go on under the same epochs, each extending its record.
    #[test]
    fn tc_rep_020_heartbeats_from_every_node_reach_range_1_and_follow_its_lease() {
        let trio = Trio::start([Duration::ZERO; 3]);
        trio.connect();
        let views: Vec<_> = (0..3)
            .map(|i| liveness_of(&trio, i, rustegon_cluster::liveness::LIVENESS_EXPIRY))
            .collect();
        let first: Vec<_> = (0..3)
            .map(|i| trio.dbs[i].liveness_heartbeat(&views[i]).unwrap())
            .collect();
        assert!(first.iter().all(|r| r.epoch == 1), "{first:?}");
        for (i, db) in trio.dbs.iter().enumerate() {
            db.liveness_refresh(&views[i]).unwrap();
            let list = views[i].list();
            assert_eq!(list.len(), 3, "node {}", i + 1);
            assert!(
                list.iter().all(
                    |n| n.status == rustegon_cluster::liveness::LivenessStatus::Live
                        && n.record.epoch == 1
                ),
                "node {}: {list:?}",
                i + 1
            );
            assert!((1..=3).all(|n| views[i].is_live(n) && views[i].epoch(n) == Some(1)));
        }
        trio.move_leadership(0, 1);
        Trio::until("node 2 to serve", || trio.stores[1].serves(RANGE_ID));
        for i in [2, 0, 1] {
            let again = trio.dbs[i].liveness_heartbeat(&views[i]).unwrap();
            assert_eq!(again.epoch, 1);
            assert!(again.expiration >= first[i].expiration);
            assert!(views[i].check_epoch(1).is_ok());
        }
    }

    /// TC-REP-020 (PD-631): a live node's epoch is not incremented; once its record expired
    /// (a short expiry here, 3 s in `rustegond`) another node increments it, once: a second
    /// increment from the same epoch is refused. The node then cannot heartbeat under its old
    /// epoch (refused, the epoch dropped, `check_epoch` refuses), its next heartbeat starts a
    /// new incarnation above the increment, live again and no longer incrementable; a restart
    /// (a new view, no epoch held) starts the next one.
    #[test]
    fn tc_rep_020_expired_node_loses_its_epoch_and_starts_a_new_incarnation() {
        let trio = Trio::start([Duration::ZERO; 3]);
        trio.connect();
        // Long enough for a heartbeat and the next call on a loaded host (two of twelve loaded
        // runs of the engine tests failed at 400 ms, PD-661); the test waits it out once.
        let expiry = Duration::from_secs(2);
        let observer = liveness_of(&trio, 0, expiry);
        let node3 = liveness_of(&trio, 2, expiry);
        let first = trio.dbs[2].liveness_heartbeat(&node3).unwrap();
        assert_eq!(first.epoch, 1);
        let live = trio.dbs[0]
            .liveness_increment_epoch(&observer, 3, 1)
            .unwrap_err();
        assert_eq!(reason(&live), Some("node_live"), "{live}");
        Trio::until("node 3's record to expire", || {
            !first.is_live(observer.now())
        });
        let bumped = trio.dbs[0]
            .liveness_increment_epoch(&observer, 3, 1)
            .unwrap();
        assert_eq!(bumped.epoch, 2);
        assert_eq!(observer.epoch(3), Some(2));
        assert!(!observer.is_live(3));
        let twice = trio.dbs[1]
            .liveness_increment_epoch(&liveness_of(&trio, 1, expiry), 3, 1)
            .unwrap_err();
        assert_eq!(reason(&twice), Some("liveness_epoch_changed"), "{twice}");
        // The old incarnation is refused and drops its epoch.
        let stale = trio.dbs[2].liveness_heartbeat(&node3).unwrap_err();
        assert_eq!(stale.code(), ErrorCode::PreconditionFailed, "{stale}");
        assert_eq!(reason(&stale), Some("liveness_epoch_changed"));
        assert_eq!(node3.held_epoch(), None);
        assert!(node3.check_epoch(1).is_err());
        // Its next heartbeat is a new incarnation.
        let back = trio.dbs[2].liveness_heartbeat(&node3).unwrap();
        assert_eq!(back.epoch, 3);
        assert!(node3.check_epoch(3).is_ok());
        let live_again = trio.dbs[0]
            .liveness_increment_epoch(&observer, 3, 3)
            .unwrap_err();
        assert_eq!(reason(&live_again), Some("node_live"));
        // A restart holds no epoch: its first heartbeat starts the next incarnation.
        let restarted = liveness_of(&trio, 2, expiry);
        assert_eq!(trio.dbs[2].liveness_heartbeat(&restarted).unwrap().epoch, 4);
        let old = trio.dbs[2].liveness_heartbeat(&node3).unwrap_err();
        assert_eq!(reason(&old), Some("liveness_epoch_changed"));
        trio.dbs[1]
            .liveness_refresh(&liveness_of(&trio, 1, expiry))
            .unwrap();
        let records = trio.dbs[1].liveness_records().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!((records[0].node_id, records[0].epoch), (3, 4));
    }
}
