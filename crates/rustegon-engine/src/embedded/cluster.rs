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
}

impl RaftRangeTransport {
    pub(crate) fn new(store: Arc<RaftStore>, node_id: u64) -> Self {
        Self {
            store,
            node_id,
            hints: Mutex::new(BTreeMap::new()),
            sender: OnceLock::new(),
            replicas: Mutex::new(BTreeMap::new()),
        }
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
            db.insert("shop", "items", &doc).unwrap();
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
    /// them; while `cut` is set they are dropped.
    #[derive(Default)]
    struct Net {
        queue: std::sync::Mutex<std::collections::VecDeque<(u64, PeerMessage)>>,
        cut: std::sync::atomic::AtomicBool,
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
    struct Trio {
        dbs: Vec<Arc<EmbeddedDb>>,
        stores: Vec<Arc<RaftStore>>,
        clocks: Vec<Arc<Skewed>>,
        net: Arc<Net>,
        ticking: Arc<std::sync::atomic::AtomicUsize>,
        stop: Arc<std::sync::atomic::AtomicBool>,
        pump: Option<std::thread::JoinHandle<()>>,
        _dirs: Vec<tempfile::TempDir>,
    }

    impl Trio {
        /// Node `i + 1` runs `offsets[i]` ahead; node 1 leads on return.
        #[allow(clippy::disallowed_methods)]
        fn start(offsets: [Duration; 3]) -> Self {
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
            let ticking = Arc::new(AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let pump = {
                let (net, stores, ticking, stop) = (
                    Arc::clone(&net),
                    stores.clone(),
                    Arc::clone(&ticking),
                    Arc::clone(&stop),
                );
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        // Only what is queued now: a steady stream of proposals (a change
                        // stream publishes a closed timestamp at each poll) would otherwise keep
                        // the queue from emptying and starve the ticks, hence the lease
                        // extensions, for seconds (a 3 s lease then lapses mid-test).
                        let queued_now = net.queue.lock().unwrap().len();
                        for _ in 0..queued_now {
                            let queued = net.queue.lock().unwrap().pop_front();
                            let Some((range, message)) = queued else {
                                break;
                            };
                            if net.cut.load(Ordering::Relaxed) {
                                continue;
                            }
                            let to = usize::try_from(message.to()).unwrap() - 1;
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
                _dirs: dirs,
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
        trio.dbs[0].insert("shop", "items", &doc(1)).unwrap();
        trio.stores[0].transfer_leader(RANGE_ID, 2).unwrap();
        trio.tick_only(1);
        Trio::until("node 2 to serve", || trio.stores[1].serves(RANGE_ID));
        let read = trio.dbs[1].get("shop", "items", &Value::Int64(1));
        assert!(
            matches!(read, Ok(Some(_))),
            "the new leader missed the acknowledged write: {read:?}"
        );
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
        trio.stores[0].transfer_leader(RANGE_ID, 2).unwrap();
        trio.tick_only(1);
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
        trio.dbs[0].insert("shop", "items", &doc(1)).unwrap();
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
        trio.stores[0].transfer_leader(RANGE_ID, 2).unwrap();
        trio.tick_only(1);
        Trio::until("node 2 to serve", || trio.stores[1].serves(RANGE_ID));
        writer.insert("shop", "items", &doc(2)).unwrap();
        let commit_ts = writer.commit().unwrap().commit_ts;
        assert!(commit_ts > ct, "commit at {commit_ts:?}, closed {ct:?}");
        // Node 2 publishes from where node 1 left: never below it.
        let next = trio.dbs[1].publish_closed_timestamp().unwrap().unwrap();
        assert!(next >= ct, "{next:?} {ct:?}");
        assert!(trio.stores.iter().all(|s| s.closed_violations() == 0));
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
            trio.dbs[0].insert("shop", "items", &doc(i)).unwrap();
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
            db.insert("shop", "items", &doc(i)).unwrap();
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
            db.insert("shop", "items", &doc(i)).unwrap();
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
            db.insert("shop", "items", &doc(i)).unwrap();
        }
        assert_eq!(db.run_split_queue(&mut tracker, &options).unwrap(), None);
        for i in 40..80 {
            db.insert("shop", "items", &doc(i)).unwrap();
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
        db.insert("shop", "items", &doc(1000)).unwrap();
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
        db.query(
            "shop",
            format!("ALTER COLLECTION shop.items SPLIT AT ({id})").as_str(),
            &p,
        )
        .unwrap();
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
            db.query(
                "shop",
                format!("ALTER COLLECTION shop.items UNSPLIT AT ({id})").as_str(),
                &p,
            )
            .unwrap();
        }
        run_queues(&trio, &[0], &merging(), "the merge", || {
            trio.stores.iter().all(|s| s.descriptors().len() == 1)
        });
        assert_eq!(db.split_stats().merges(), 1);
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
        trio.stores[0].transfer_leader(RANGE_ID, 2).unwrap();
        trio.tick_only(1);
        Trio::until("node 2 to serve", || trio.stores[1].serves(RANGE_ID));
        trio.dbs[1].set_cdc_lag(Duration::ZERO);
        let ct = trio.dbs[1].publish_closed_timestamp().unwrap().unwrap();
        Trio::until("node 1 to apply it", || closed(&trio, 0) == Some(ct));
        trio.stores[1].transfer_leader(RANGE_ID, 1).unwrap();
        trio.tick_only(0);
        Trio::until("node 1 to serve again", || trio.stores[0].serves(RANGE_ID));
        let result = txn.commit();
        trio.dbs[0].insert("shop", "items", &doc(2)).unwrap();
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
        trio.dbs[0].insert("shop", "items", &doc(1)).unwrap();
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
            trio.dbs[0].insert("shop", "items", &doc(id)).unwrap();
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
        trio.stores[0].transfer_leader(RANGE_ID, 2).unwrap();
        trio.tick_only(1);
        Trio::until("node 2 to serve", || trio.stores[1].serves(RANGE_ID));
        trio.dbs[1].insert("shop", "items", &doc(4)).unwrap();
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
        trio.dbs[0].insert("shop", "items", &doc(1)).unwrap();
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
            trio.dbs[0].insert("shop", "items", &doc(i)).unwrap();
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
            trio.dbs[0].insert("shop", "items", &doc(i)).unwrap();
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
            trio.dbs[0].insert("shop", "items", &doc(i)).unwrap();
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
        trio.stores[0].transfer_leader(RANGE_ID, 2).unwrap();
        trio.tick_only(1);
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
