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

use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use rustegon_cluster::{
    lease::LeaseOptions,
    raft_replica::{RaftReplica, RaftStore, RangeOptions, Transport},
    range_desc::init_descriptors,
};
use rustegon_common::{Error, ErrorCode};
use rustegon_mvcc::{GcThreshold, Hlc, Replica, replica::read_applied_state};
use rustegon_raft::{LogStore, LogStoreOptions, group::Membership};
use rustegon_sim_api::{Clock, FileSystem, Rng};
use rustegon_storage::{EngineOptions, LsmEngine};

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
) -> Result<(Arc<dyn Replica>, Arc<RaftStore>), Error> {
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
    let store = Arc::new(
        RaftStore::new(engine, Arc::clone(&log), cluster.transport)
            .with_leases(Arc::clone(hlc), leases)
            .with_max_inflight_bytes(cluster.max_inflight_bytes)
            .with_workers(cluster.workers),
    );
    // The store is not split: one range over the whole key space, whose descriptor is fixed
    // at the first open and checked at every later one (replication.md §2 "Static multi-range
    // placement"; transactions over several ranges need the M6 coordinator, PD-345).
    for descriptor in init_descriptors(store.engine(), &[])? {
        debug_assert_eq!(descriptor.range_id, RANGE_ID);
        if cluster.init {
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
    let replica = RaftReplica::new(Arc::clone(&store), RANGE_ID, Some(Arc::clone(gc)));
    let replica = match cluster.wait_limit {
        Some(limit) => replica.with_wait_limit(Arc::clone(clock), limit),
        None => replica.with_clock(Arc::clone(clock)),
    };
    Ok((Arc::new(replica), store))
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

    /// Publishes the range's closed timestamp, [`EmbeddedDb::cdc_lag`] behind the clock
    /// (`closed_ts.target_duration_ms`; replication.md §5, TC-REP-006), when this node holds
    /// the range's lease; returns the closed timestamp its replica applied then. `None` on a
    /// single node and on a node that does not serve the range. `rustegond` runs it
    /// periodically; change streams also run it at each poll ([`EmbeddedDb::cdc_resolved`]).
    ///
    /// # Errors
    /// `RGN-3001` when the lease or the leadership moved meanwhile; proposal errors.
    pub fn publish_closed_timestamp(&self) -> Result<Option<rustegon_mvcc::Timestamp>, Error> {
        if !self.raft.as_ref().is_some_and(|r| r.serves(RANGE_ID)) {
            return Ok(None);
        }
        Ok(Some(self.coord.publish_closed_timestamp(self.cdc_lag())?))
    }

    /// Whether the store runs in cluster mode.
    #[must_use]
    pub fn is_cluster(&self) -> bool {
        self.raft.is_some()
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
                        if let Some(store) = stores.get(ticking.load(Ordering::Relaxed)) {
                            store.tick();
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
}
