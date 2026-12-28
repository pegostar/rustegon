// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The system under test of the transaction workloads: one range and the single-range
//! [`TxnCoordinator`] over it (M2), on a [`SimFileSystem`]. The range is served by the
//! Raft-less [`LocalReplica`] (LSM engine + local log) or, with [`Peers`], by a Raft group
//! ([`RaftReplica`], M5) whose other replicas live on simulated disks of their own.

use std::{
    collections::{BTreeMap, VecDeque},
    error::Error,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rustegon_cluster::{
    LocalReplica, LocalReplicaConfig,
    lease::LeaseOptions,
    liveness::{
        LivenessOptions, LivenessRecord, NodeLiveness, heartbeat_record, increment_epoch_record,
    },
    raft_replica::{RaftReplica, RaftStore, RangeOptions, SnapshotStaging, Transport},
    range_desc::RangeDescriptor,
};
use rustegon_mvcc::{Hlc, Replica, mvcc_filter_options};
use rustegon_raft::{
    LogStore, LogStoreOptions, SnapshotStatus,
    group::{Membership, PeerMessage},
    settings::DEFAULT_LOG_RETENTION_ENTRIES,
    wire::SnapshotHead,
};
use rustegon_sim_api::{BoxFuture, Clock, FileSystem};
use rustegon_storage::{EngineOptions, LsmEngine, compaction::CompactionOptions};
use rustegon_txn::{TxnConfig, TxnCoordinator};

use super::{clock::SimClock, rng::SimRng};
use crate::{CrashMode, SimFileSystem};

mod reconfig;

pub(super) use reconfig::Reconfig;

/// Engine directory.
pub(super) const LSM_DIR: &str = "/store/lsm";
/// Log store directory.
pub(super) const LOG_DIR: &str = "/store/raft-log";
/// The range under test.
const RANGE: u64 = 3;
/// The replica that holds the coordinator first. Its disk is the one the workload injects its
/// faults into; with failover the coordinator (and the faulted disk) moves to whichever replica
/// leads after a reopen.
const HOME: u64 = 1;
/// Passes of [`Peers::pump`] allowed for the home replica to lead after an open.
const LEAD_PUMPS: usize = 5000;
/// Messages lost by the faulty network, per mille.
const LOSS_PER_MILLE: u64 = 30;
/// Chance, per mille and per pump, that one of the other replicas loses power and restarts.
const PEER_CRASH_PER_MILLE: u64 = 2;
/// Chance, per mille and per pump, that the home replica is cut off from the others.
const PARTITION_PER_MILLE: u64 = 1;
/// Longest partition, in pumps; elections of the other replicas take 20 to 30 ticks, so most
/// partitions move the leadership away from the coordinator's node.
const PARTITION_PUMPS: u64 = 200;
/// Entries a leader keeps for a lagging follower in the snapshot scenario: few, so that an
/// outage outlasts them (TC-REP-004).
const SNAPSHOT_RETENTION: u64 = 16;
/// Chance, per mille and per pump, that a replica other than the home one goes down for a long
/// outage (snapshot scenario).
const OUTAGE_PER_MILLE: u64 = 3;
/// Shortest outage, in pumps: long enough for many proposals and a maintenance flush.
const OUTAGE_MIN_PUMPS: u64 = 200;
/// Longest outage beyond the shortest, in pumps.
const OUTAGE_EXTRA_PUMPS: u64 = 600;
/// Snapshot size past which a leader generates it into an encrypted staging file (snapshot
/// scenario): small, so that most snapshots take the staged path (PD-296).
const SNAPSHOT_STAGING_THRESHOLD: u64 = 1 << 10;
/// Raft flow control bound (`raft.max_inflight_bytes`, replication.md §7 "Flow control"): a few
/// commands of the workload, so that a lagging or restarted follower is throttled, entries are
/// taken out of appends and resent after its rejections, under every fault (TC-REP-015).
const SIM_MAX_INFLIGHT_BYTES: u64 = 1 << 10;
/// Directory of those staging files.
const SNAPSHOT_STAGING_DIR: &str = "/store/snapshot-staging";
/// Chance, per mille, that a snapshot install fails on the receiver's disk (snapshot scenario
/// with faults; PD-310 (c)).
const INSTALL_FAULT_PER_MILLE: u64 = 300;
/// Raft workers of every simulated store (replication.md §2 "Raft workers").
const SIM_RAFT_WORKERS: usize = 2;

/// Under leases, the simulated time of one pump (one tick of every node).
pub(super) const PUMP_STEP: Duration = Duration::from_millis(1);
/// Lease duration under leases: well above what one client action can move the clock by (a
/// wait stalls it by about the liveness timeout, a pause by twice that), so that a lease
/// lapses by a stalled holder, not by the workload's own clock.
pub(super) const SIM_LEASE: Duration = Duration::from_millis(400);
/// The bound on the offset between two nodes' clocks under leases (a twentieth of the lease).
pub(super) const SIM_CLOCK_OFFSET: Duration = Duration::from_millis(20);
/// Node `id` runs `(id % 3) * NODE_OFFSET_STEP` ahead: at most 16 ms apart, within the bound.
pub(super) const NODE_OFFSET_STEP: Duration = Duration::from_millis(8);
/// Chance, per mille, that a cut-off home replica is stalled as well (leases only).
const STALL_PER_MILLE: u64 = 500;
/// Pumps a partition must have left for the deposed-leader probe to start: an election (20 to
/// 30 ticks), the lease take-over and the probe's own write.
const PROBE_MIN_PUMPS: u64 = 80;
/// Pumps a partition must have left for the probe's write to start.
const PROBE_MARGIN_PUMPS: u64 = 10;

/// A node's physical clock under leases: the simulated clock plus the node's constant offset,
/// read without advancing it (the stores read their clocks on every tick; readings that
/// advance would change the pace of the workload's clock, `clock.rs`).
pub(super) struct NodeClock {
    pub(super) sim: Arc<SimClock>,
    pub(super) offset: Duration,
}

impl Clock for NodeClock {
    fn monotonic(&self) -> Duration {
        self.sim.peek() + self.offset
    }

    fn wall(&self) -> SystemTime {
        UNIX_EPOCH + self.sim.peek() + self.offset
    }

    fn sleep(&self, duration: Duration) -> BoxFuture<'static, ()> {
        self.sim.sleep(duration)
    }
}

pub(super) fn open_engine(fs: &Arc<SimFileSystem>) -> Result<Arc<LsmEngine>, Box<dyn Error>> {
    open_engine_with(fs, EngineOptions::default().compaction)
}

pub(super) fn open_engine_with(
    fs: &Arc<SimFileSystem>,
    compaction: CompactionOptions,
) -> Result<Arc<LsmEngine>, Box<dyn Error>> {
    Ok(Arc::new(LsmEngine::open(
        fs.clone(),
        Path::new(LSM_DIR),
        // Filters on logical keys, as in `EmbeddedDb`: point reads go through them.
        mvcc_filter_options(EngineOptions {
            // Small memtables: flushes (and SST reads after recovery) happen in short runs.
            memtable_size: 256 << 10,
            compaction,
            ..EngineOptions::default()
        }),
    )?))
}

/// Liveness under epoch leases, sim-scaled like the lease: records expire after the lease
/// duration, heartbeats every half of it (ADR-045, DEC-038's ratio).
pub(super) const SIM_LIVENESS: LivenessOptions = LivenessOptions {
    expiry: SIM_LEASE,
    heartbeat_interval: Duration::from_millis(200),
    dead_after: Duration::from_secs(300),
};

/// The liveness state of the epoch-lease runs ([`Peers::liveness_step`]).
#[derive(Default)]
pub(super) struct Epochs {
    /// The records, as range 1 would hold them.
    pub(super) table: BTreeMap<u64, LivenessRecord>,
    /// The view of every node opened so far (the latest open's).
    pub(super) views: BTreeMap<u64, Arc<NodeLiveness>>,
    /// Simulated time of each node's next heartbeat.
    pub(super) next: BTreeMap<u64, Duration>,
}

/// One pump of liveness traffic over the table standing for range 1 (PD-682, PD-740), shared
/// by the register and multi-range harnesses: every node in `nodes` that `reaches` range 1
/// heartbeats when due (by `now`), then runs the epoch increments its store asked for, each
/// decided by the production rule functions over the table, as range 1's serializable
/// transactions would; a heartbeat refused for a changed epoch drops the node's epoch. A node
/// that does not reach range 1 loses the increments it asked for (its store asks again).
/// Returns the increments committed.
pub(super) fn liveness_step(
    epochs: &mut Epochs,
    now: Duration,
    nodes: &BTreeMap<u64, Arc<RaftStore>>,
    reaches: impl Fn(u64) -> bool,
) -> u64 {
    let mut increments = 0;
    let Epochs { table, views, next } = epochs;
    for (id, node) in nodes {
        let wanted = node.take_epoch_increments();
        let Some(view) = views.get(id).filter(|_| reaches(*id)) else {
            continue;
        };
        if next.get(id).is_none_or(|due| now >= *due) {
            let record = heartbeat_record(
                table.get(id),
                *id,
                view.held_epoch(),
                view.now(),
                SIM_LIVENESS.expiry,
            );
            let wait = if let Ok(record) = record {
                table.insert(*id, record);
                view.heartbeat_committed(record);
                view.observe(table.values().copied());
                SIM_LIVENESS.heartbeat_interval
            } else {
                view.lose_epoch();
                PUMP_STEP
            };
            next.insert(*id, now + wait);
        }
        for (target, epoch) in wanted {
            match increment_epoch_record(table.get(&target), target, epoch, view.now()) {
                Ok(record) => {
                    table.insert(target, record);
                    view.observe([record]);
                    increments += 1;
                }
                Err(_) => view.observe(table.values().copied()),
            }
        }
    }
    increments
}

/// The messages in flight between the nodes.
#[derive(Default)]
struct Wire(Mutex<VecDeque<PeerMessage>>);

impl Transport for Wire {
    fn send(&self, _range_id: u64, message: PeerMessage) {
        lock(&self.0).push_back(message);
    }
}

pub(super) fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The Raft group of the range under test: its replicas other than [`HOME`] (each on a disk of
/// its own, never crashed), the network, and the home replica while its store is open.
///
/// Everything runs on the caller's thread: [`Peers::pump`] is one unit of simulated time
/// (every node ticks, every queued message is delivered), called while a proposal waits for
/// its majority and while the home replica waits to lead. Messages for a node that is down are
/// lost.
///
/// The *home* replica is the one holding the coordinator: [`HOME`] at first, and without
/// failover always; with failover, after the home node goes down the coordinator reopens on
/// whichever replica leads, and the restarted node becomes one of the others (TC-REP-001/002).
///
/// With faults, the network loses a share of the messages, the other replicas lose power
/// (unsynced bytes torn by the seed) and restart at once, one at a time (a majority stays up),
/// and the home replica is cut off for a while: the others elect a leader of a later term while
/// the coordinator keeps proposing on its deposed node. The partition always heals: a leader
/// that stepped down for lack of a quorum keeps its term, and its waiting proposals learn their
/// outcome only from a later term (replication.md §2 "Raft replica").
///
/// In the snapshot scenario (TC-REP-004) a replica other than the home one also goes down for
/// a long outage while the writes go on; snapshots travel in memory, and the sender learns
/// whether each was delivered. After every pump each node's log is checked against what its
/// engine holds in SSTs (TC-REP-007).
///
/// Replicas are replaced, leaderships handed over and whole disks lost by the nemeses of the
/// `reconfig` module (TC-REP-003/008/009, AC-REP-001).
pub(super) struct Peers {
    voters: Vec<u64>,
    wire: Arc<Wire>,
    nodes: Mutex<BTreeMap<u64, Arc<RaftStore>>>,
    /// The disk of every replica (replicas come and go with the membership nemeses).
    disks: Mutex<BTreeMap<u64, Arc<SimFileSystem>>>,
    /// The membership, leadership and disk-loss nemeses.
    reconfig: Reconfig,
    /// The replica holding the coordinator (type docs).
    home: AtomicU64,
    /// After the home node goes down, the coordinator moves to the leader instead of the
    /// leadership coming back.
    failover: bool,
    /// The source of the network and peer faults; `None` without faults.
    nemesis: Option<SimRng>,
    /// Faults are suspended (while the run checks that the replicas converge).
    calm: AtomicBool,
    /// The first failure of a peer restart: the run reports it at its next maintenance.
    broken: Mutex<Option<String>>,
    /// Pumps left until the partition of the home replica heals (0 = connected).
    cut: AtomicU64,
    /// A partition began since the home store was last opened: errors of its proposals are
    /// expected.
    disturbed: AtomicBool,
    /// Partitions so far.
    partitions: AtomicU64,
    /// Opens of the home store that found another replica leading.
    leader_moves: AtomicU64,
    /// No partition begins (from an open of the home store until the run checked the recovery,
    /// whose reads and status checks are not retried on another leader).
    steady: AtomicBool,
    /// The snapshot scenario (type docs).
    snapshot: bool,
    /// The replica in a long outage and the pumps until it restarts.
    outage: Mutex<Option<(u64, u64)>>,
    /// Long outages so far.
    outages: AtomicU64,
    /// Snapshots installed so far, on any node.
    snapshots: AtomicU64,
    /// Snapshots generated into a staging file and installed from it, on any node (PD-296).
    staged_snapshots: AtomicU64,
    /// Snapshot installs failed by an injected fault, then recovered by reopening the range
    /// alone (PD-310 (c)).
    failed_installs: AtomicU64,
    /// The clock the leases run on (`RegisterConfig::leases`; replication.md §4); `None`: the
    /// stores run without leases, as before them.
    leases: Option<Arc<SimClock>>,
    /// The HLC of every open node (leases only): its store and its coordinator share it.
    hlcs: Mutex<BTreeMap<u64, Arc<Hlc>>>,
    /// The cut-off home replica is stalled as well: it does not tick, so it never learns that
    /// it lost its quorum, and only its clock tells it that its lease ran out (leases only).
    stalled: AtomicBool,
    /// The current partition was probed ([`Peers::guest`]).
    probed: AtomicBool,
    /// Epoch leases (ADR-045): the liveness table standing for range 1 (PD-682), every open
    /// node's view, and when each node heartbeats next; `None` without them.
    epochs: Option<Mutex<Epochs>>,
    /// Epoch increments committed so far.
    epoch_increments: AtomicU64,
    /// The replica holding the second coordinator, which does not lose power meanwhile
    /// (0 = none).
    guest: AtomicU64,
}

/// The second coordinator of the deposed-leader probe ([`Peers::guest`]), on a replica other
/// than the home one.
pub(super) struct Guest {
    pub co: TxnCoordinator,
    peers: Arc<Peers>,
}

impl Drop for Guest {
    fn drop(&mut self) {
        self.peers.guest.store(0, Ordering::Relaxed);
    }
}

impl Peers {
    /// A group of `replicas` voters whose first home replica lives on `home_disk`; the replicas
    /// other than the home one start now. `fault_seed` turns the network and peer faults on.
    // One flag per scenario of the register workload, as `RegisterConfig` has them.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        replicas: u64,
        fault_seed: Option<u64>,
        failover: bool,
        snapshot: bool,
        reconfig: Reconfig,
        home_disk: &Arc<SimFileSystem>,
        leases: Option<&Arc<SimClock>>,
        epoch_leases: bool,
    ) -> Result<Arc<Self>, Box<dyn Error>> {
        let voters: Vec<u64> = (HOME..HOME + replicas.max(1)).collect();
        let disks: BTreeMap<u64, Arc<SimFileSystem>> = voters
            .iter()
            .map(|id| {
                let disk = if *id == HOME {
                    Arc::clone(home_disk)
                } else {
                    Arc::new(SimFileSystem::new())
                };
                (*id, disk)
            })
            .collect();
        let peers = Arc::new(Self {
            voters,
            wire: Arc::new(Wire::default()),
            nodes: Mutex::new(BTreeMap::new()),
            disks: Mutex::new(disks.clone()),
            reconfig,
            home: AtomicU64::new(HOME),
            failover,
            nemesis: fault_seed.map(SimRng::new),
            calm: AtomicBool::new(false),
            broken: Mutex::new(None),
            cut: AtomicU64::new(0),
            disturbed: AtomicBool::new(false),
            partitions: AtomicU64::new(0),
            leader_moves: AtomicU64::new(0),
            steady: AtomicBool::new(false),
            snapshot,
            outage: Mutex::new(None),
            outages: AtomicU64::new(0),
            snapshots: AtomicU64::new(0),
            staged_snapshots: AtomicU64::new(0),
            failed_installs: AtomicU64::new(0),
            leases: leases.cloned(),
            hlcs: Mutex::new(BTreeMap::new()),
            stalled: AtomicBool::new(false),
            probed: AtomicBool::new(false),
            guest: AtomicU64::new(0),
            epoch_increments: AtomicU64::new(0),
            epochs: (epoch_leases && leases.is_some()).then(|| Mutex::new(Epochs::default())),
        });
        for (id, fs) in disks.iter().filter(|(id, _)| **id != HOME) {
            peers.open_node(fs, *id, open_engine(fs)?)?;
        }
        Ok(peers)
    }

    /// The replica holding the coordinator.
    fn home(&self) -> u64 {
        self.home.load(Ordering::Relaxed)
    }

    /// The fault source, unless faults are off or suspended.
    fn nemesis(&self) -> Option<&SimRng> {
        self.nemesis
            .as_ref()
            .filter(|_| !self.calm.load(Ordering::Relaxed))
    }

    /// Power loss and immediate restart of one replica other than the home one.
    fn crash_a_peer(&self, rng: &SimRng) {
        let home = self.home();
        let down = self.down();
        let guest = self.guest.load(Ordering::Relaxed);
        let others: Vec<_> = lock(&self.disks)
            .keys()
            .filter(|id| **id != home && Some(**id) != down && **id != guest)
            .copied()
            .collect();
        let Some(id) = others.get(rng.index(others.len().max(1))).copied() else {
            return;
        };
        // Its files are released before the disk loses power.
        lock(&self.nodes).remove(&id);
        self.restart(id, rng.next());
    }

    /// Power loss of replica `id`'s disk (unsynced bytes torn by `seed`), then a restart. The
    /// node must already be out of `nodes`.
    fn restart(&self, id: u64, seed: u64) {
        let Some(fs) = &self.disk(id) else {
            return;
        };
        fs.crash(seed, CrashMode::ALL[usize::from(seed.to_le_bytes()[0] % 4)]);
        // A restart takes time: the node's new HLC starts above every timestamp its old one
        // issued (the node clocks do not advance by being read).
        if let Some(sim) = &self.leases {
            sim.advance(PUMP_STEP);
        }
        // A log purged past the engine is refused here (TC-REP-007, end to end).
        let reopened = open_engine(fs).and_then(|engine| self.open_node(fs, id, engine));
        if let Err(e) = reopened {
            lock(&self.broken).get_or_insert(format!("replica {id} did not reopen: {e}"));
        }
    }

    /// The disk of replica `id`, while the group has it.
    fn disk(&self, id: u64) -> Option<Arc<SimFileSystem>> {
        lock(&self.disks).get(&id).cloned()
    }

    /// The replica in a long outage, if any.
    fn down(&self) -> Option<u64> {
        lock(&self.outage).map(|(id, _)| id)
    }

    /// Starts, runs down or ends the long outage of the snapshot scenario. A calm group (the
    /// run checks convergence) ends it at once: the replica must catch up, by snapshot if the
    /// log moved on without it.
    fn outage_step(&self) {
        if !self.snapshot {
            return;
        }
        let mut outage = lock(&self.outage);
        match *outage {
            Some((id, left)) if left == 0 || self.calm.load(Ordering::Relaxed) => {
                *outage = None;
                drop(outage);
                let seed = self.nemesis.as_ref().map_or(id, SimRng::next);
                self.restart(id, seed);
            }
            Some((id, left)) => *outage = Some((id, left - 1)),
            None => {
                let Some(rng) = self.nemesis() else {
                    return;
                };
                // One replica short at a time: none goes down while one is being replaced.
                if self.reconfig.busy() || !rng.chance(OUTAGE_PER_MILLE) {
                    return;
                }
                let home = self.home();
                let others: Vec<u64> = lock(&self.disks)
                    .keys()
                    .filter(|id| **id != home)
                    .copied()
                    .collect();
                let Some(id) = others.get(rng.index(others.len().max(1))).copied() else {
                    return;
                };
                lock(&self.nodes).remove(&id);
                *outage = Some((id, OUTAGE_MIN_PUMPS + rng.below(OUTAGE_EXTRA_PUMPS)));
                self.outages.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// TC-REP-007 and TC-REP-006 on every node after a pump: no purge removed an entry whose
    /// effects are not in the engine's SSTs, no purge was refused, no closed timestamp broken.
    fn check_purges(&self, nodes: &BTreeMap<u64, Arc<RaftStore>>) {
        for (id, node) in nodes {
            let (first, _) = node.log_bounds(RANGE);
            let durable = node.durable_index(RANGE);
            let violations = node.purge_violations();
            if first > durable + 1 || violations > 0 {
                lock(&self.broken).get_or_insert(format!(
                    "replica {id}: log starts at {first} with {durable} durable, {violations} \
                     purges refused (TC-REP-007)"
                ));
            }
            // TC-REP-006: no write at or below a closed timestamp after it, none goes back.
            let broken = node.closed_violations();
            if broken > 0 {
                lock(&self.broken).get_or_insert(format!(
                    "replica {id}: {broken} closed-timestamp promises broken (TC-REP-006)"
                ));
            }
        }
    }

    /// Broken closed-timestamp promises counted by the open replicas (TC-REP-006).
    pub fn closed_violations(&self) -> u64 {
        lock(&self.nodes)
            .values()
            .map(|n| n.closed_violations())
            .sum()
    }

    /// Long outages so far (snapshot scenario).
    pub fn outages(&self) -> u64 {
        self.outages.load(Ordering::Relaxed)
    }

    /// Snapshots installed so far.
    pub fn snapshots(&self) -> u64 {
        self.snapshots.load(Ordering::Relaxed)
    }

    fn open_node(
        &self,
        fs: &Arc<SimFileSystem>,
        id: u64,
        engine: Arc<LsmEngine>,
    ) -> Result<Arc<RaftStore>, Box<dyn Error>> {
        let log = LogStore::open(fs.clone(), Path::new(LOG_DIR), LogStoreOptions::default())?;
        let wire: Arc<dyn Transport> = self.wire.clone();
        let mut store = RaftStore::new(engine, Arc::new(Mutex::new(log)), wire)
            .with_max_inflight_bytes(SIM_MAX_INFLIGHT_BYTES)
            // Sharded as a node runs it (PD-420): the range on one worker, the other empty;
            // the simulation ticks the workers one after the other, so it stays deterministic.
            .with_workers(SIM_RAFT_WORKERS);
        if let Some(sim) = &self.leases {
            let clock: Arc<dyn Clock> = Arc::new(NodeClock {
                sim: Arc::clone(sim),
                offset: NODE_OFFSET_STEP * u32::try_from(id % 3)?,
            });
            let hlc = Arc::new(Hlc::new(Arc::clone(&clock)));
            store = store.with_leases(
                Arc::clone(&hlc),
                LeaseOptions {
                    clock: Arc::clone(&clock),
                    duration: SIM_LEASE,
                    max_clock_offset: SIM_CLOCK_OFFSET,
                },
            );
            lock(&self.hlcs).insert(id, hlc);
            if let Some(epochs) = &self.epochs {
                // A new view at every open: a restarted node starts a new incarnation.
                let view = Arc::new(NodeLiveness::new(id, SIM_LIVENESS, clock));
                store = store.with_liveness(Arc::clone(&view));
                let mut epochs = lock(epochs);
                epochs.views.insert(id, view);
                epochs.next.remove(&id);
            }
        }
        let store = Arc::new(store);
        if self.snapshot {
            // As the peer transport does: the directory is emptied at start (a crash may leave
            // files behind, whose keys died with the process), then the leader stages what it
            // generates past a threshold small enough that most snapshots are staged (PD-296).
            let dir = Path::new(SNAPSHOT_STAGING_DIR);
            fs.create_dir_all(dir)?;
            for file in fs.read_dir(dir)? {
                fs.remove_file(&file)?;
            }
            store.set_snapshot_staging(SnapshotStaging {
                fs: fs.clone(),
                rng: Arc::new(SimRng::new(id)),
                dir: dir.to_path_buf(),
                threshold: SNAPSHOT_STAGING_THRESHOLD,
            });
        }
        // Under epoch leases the range must not hold the liveness records (ADR-045 "Scope"):
        // it starts at the registers' namespace.
        let descriptor = if self.epochs.is_some() {
            RangeDescriptor::bounded(RANGE, vec![0x03], Vec::new())
        } else {
            RangeDescriptor::whole(RANGE)
        };
        store.open_range_with(
            &RangeOptions {
                range_id: RANGE,
                replica_id: id,
                bootstrap: Membership::voters(self.voters.clone()),
                // Constant per node and smallest at home: the home replica times out first.
                election_ticks: 10 * usize::try_from(id)?,
                heartbeat_ticks: 2,
                election_jitter_ticks: 1,
                log_retention_entries: if self.snapshot {
                    SNAPSHOT_RETENTION
                } else {
                    DEFAULT_LOG_RETENTION_ENTRIES
                },
            },
            descriptor,
        )?;
        lock(&self.nodes).insert(id, Arc::clone(&store));
        Ok(store)
    }

    /// One unit of simulated time (type docs).
    pub fn pump(&self) {
        if let Some(sim) = &self.leases {
            sim.advance(PUMP_STEP);
        }
        if let Some(rng) = self.nemesis() {
            if rng.chance(PEER_CRASH_PER_MILLE) {
                self.crash_a_peer(rng);
            }
            if self.cut.load(Ordering::Relaxed) == 0
                && !self.steady.load(Ordering::Relaxed)
                && rng.chance(PARTITION_PER_MILLE)
            {
                self.cut
                    .store(1 + rng.below(PARTITION_PUMPS), Ordering::Relaxed);
                self.disturbed.store(true, Ordering::Relaxed);
                self.partitions.fetch_add(1, Ordering::Relaxed);
                self.probed.store(false, Ordering::Relaxed);
                // Drawn under leases only: runs without them keep their sequence of faults.
                if self.leases.is_some() {
                    self.stalled
                        .store(rng.chance(STALL_PER_MILLE), Ordering::Relaxed);
                }
            }
        } else {
            self.cut.store(0, Ordering::Relaxed);
        }
        self.outage_step();
        self.reconfig_step();
        let isolated = self.cut.load(Ordering::Relaxed) > 0;
        let home = self.home();
        if isolated {
            self.cut.fetch_sub(1, Ordering::Relaxed);
        }
        let nodes = lock(&self.nodes).clone();
        let stalled = isolated && self.stalled.load(Ordering::Relaxed);
        // The majority side reaches range 1; the cut-off home replica does not.
        self.liveness_step(&nodes, |id| !(isolated && id == home));
        for (id, node) in &nodes {
            if !(stalled && *id == home) {
                node.tick();
            }
        }
        loop {
            let Some(message) = lock(&self.wire.0).pop_front() else {
                break;
            };
            let lost = self.nemesis().is_some_and(|rng| rng.chance(LOSS_PER_MILLE))
                || (isolated && (message.from() == home || message.to() == home));
            let to = nodes.get(&message.to()).filter(|_| !lost);
            let (from, dest, snapshot) = (message.from(), message.to(), message.is_snapshot());
            let mut delivered = to.is_some();
            if let Some(node) = to {
                let installed = node.snapshots_installed();
                let failed = node.snapshot_installs_failed();
                if snapshot {
                    delivered = self.deliver_snapshot(&nodes, node, message);
                } else {
                    node.step(RANGE, message);
                }
                let more = node.snapshots_installed().saturating_sub(installed);
                self.snapshots.fetch_add(more, Ordering::Relaxed);
                let more = node.snapshot_installs_failed().saturating_sub(failed);
                self.failed_installs.fetch_add(more, Ordering::Relaxed);
            }
            // The transport's half of a snapshot: raft-rs sends nothing more to the follower
            // until its leader hears what became of the snapshot.
            let report = snapshot.then_some((from, dest, delivered));
            if let Some((from, to, delivered)) = report
                && let Some(sender) = nodes.get(&from)
            {
                let status = if delivered {
                    SnapshotStatus::Delivered
                } else {
                    SnapshotStatus::Failed
                };
                sender.report_snapshot(RANGE, to, status);
            }
        }
        self.check_purges(&nodes);
    }

    /// The liveness traffic of one pump under epoch leases (PD-682): every open node that
    /// `reaches` range 1 heartbeats when due, then runs the epoch increments its store asked
    /// for, each decided by the production rules over the table, as range 1's serializable
    /// transactions would; a heartbeat refused for a changed epoch drops it. A node that does
    /// not reach range 1 loses the increments it asked for (its store asks again).
    fn liveness_step(&self, nodes: &BTreeMap<u64, Arc<RaftStore>>, reaches: impl Fn(u64) -> bool) {
        let (Some(epochs), Some(sim)) = (&self.epochs, &self.leases) else {
            return;
        };
        let increments = liveness_step(&mut lock(epochs), sim.peek(), nodes, reaches);
        self.epoch_increments
            .fetch_add(increments, Ordering::Relaxed);
    }

    /// Epoch increments committed so far (epoch leases).
    pub fn epoch_increments(&self) -> u64 {
        self.epoch_increments.load(Ordering::Relaxed)
    }

    /// Delivers a snapshot message to `node`, as the peer transport does: a payload its leader
    /// generated into a staging file is taken from the leader and installed from that file
    /// (PD-296); returns whether it was delivered (a payload that is gone is not).
    ///
    /// With faults, an install that will run (the snapshot lies past the receiver's log) fails
    /// now and then on the receiver's disk: its next append fails with `EIO`, which the ingest
    /// meets first (the install runs before the pass writes its batch). The range must reopen
    /// alone and catch up by a later snapshot (PD-310 (c)); the final convergence checks it.
    fn deliver_snapshot(
        &self,
        nodes: &BTreeMap<u64, Arc<RaftStore>>,
        node: &RaftStore,
        message: PeerMessage,
    ) -> bool {
        let staged = nodes.get(&message.from()).map_or(Ok(None), |leader| {
            leader.take_staged_snapshot(RANGE, &message)
        });
        let Ok(staged) = staged else {
            return false;
        };
        let Some((head, _)) = message.snapshot_parts() else {
            return false;
        };
        // Never the home disk: the workload injects its own faults there.
        let disk = self
            .disk(message.to())
            .filter(|_| message.to() != self.home());
        let fault = disk.as_ref().filter(|_| {
            head.index > node.log_bounds(RANGE).1
                && self
                    .nemesis()
                    .is_some_and(|rng| rng.chance(INSTALL_FAULT_PER_MILLE))
        });
        if let Some(disk) = fault {
            disk.fail_next_appends(1);
        }
        match staged {
            None => node.step(RANGE, message),
            Some(payload) => {
                let head = SnapshotHead {
                    data_len: 0,
                    ..head
                };
                match PeerMessage::from_snapshot(&head, Vec::new()) {
                    Ok(bare) => {
                        node.step_staged(RANGE, bare, payload);
                        self.staged_snapshots.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) => {
                        lock(&self.broken).get_or_insert(format!("staged snapshot head: {e}"));
                    }
                }
            }
        }
        // A fault the install did not meet (a stale snapshot) must not hit anything else.
        if let Some(disk) = fault {
            disk.fail_next_appends(0);
        }
        true
    }

    /// Snapshots generated into a staging file and installed from it so far (PD-296).
    pub fn staged_snapshots(&self) -> u64 {
        self.staged_snapshots.load(Ordering::Relaxed)
    }

    /// Snapshot installs failed by an injected fault so far (PD-310 (c)).
    pub fn failed_installs(&self) -> u64 {
        self.failed_installs.load(Ordering::Relaxed)
    }

    /// Whether the coordinator may open on `node` now: it leads with its own term applied
    /// (PD-271) and, under leases, holds a lease its clock still honours.
    fn ready(&self, id: u64, node: &RaftStore) -> bool {
        if !node.leads_applied(RANGE) {
            return false;
        }
        if self.leases.is_none() {
            return true;
        }
        let hlc = lock(&self.hlcs).get(&id).cloned();
        hlc.is_some_and(|hlc| node.read_fence(RANGE, hlc.now()).is_ok())
    }

    /// Whether the group runs under leases.
    pub fn leased(&self) -> bool {
        self.leases.is_some()
    }

    /// The deposed-leader probe (register.rs module docs), once per partition: when the home
    /// replica holds the lease and is cut off and stalled for long enough, the time of a whole
    /// lease passes (the stalled node's ticks stop, its clock does not), the others are run
    /// until one of them took the lease over, and a second coordinator opens on that replica.
    /// The home replica's own coordinator is still open on the deposed leaseholder. `None`
    /// when the probe does not apply or no replica took over before the partition ends.
    pub fn guest(self: &Arc<Self>, config: TxnConfig, rng_seed: u64) -> Option<Guest> {
        let sim = self.leases.clone()?;
        let home = self.home();
        let holds = || {
            let node = lock(&self.nodes).get(&home).cloned();
            node.and_then(|n| n.lease(RANGE))
                .is_some_and(|l| l.holder == home)
        };
        if self.cut.load(Ordering::Relaxed) < PROBE_MIN_PUMPS
            || !self.stalled.load(Ordering::Relaxed)
            || !holds()
            || self.probed.swap(true, Ordering::Relaxed)
        {
            return None;
        }
        sim.advance(SIM_LEASE);
        while self.cut.load(Ordering::Relaxed) > PROBE_MARGIN_PUMPS {
            let nodes = lock(&self.nodes).clone();
            let taker = nodes
                .iter()
                .find(|(id, n)| **id != home && self.ready(**id, n))
                .map(|(id, n)| (*id, Arc::clone(n)));
            // No store may outlive a power loss of its disk: release them before the pump.
            drop(nodes);
            if let Some((id, store)) = taker {
                let hlc = lock(&self.hlcs).get(&id).cloned()?;
                self.guest.store(id, Ordering::Relaxed);
                let pump = Arc::clone(self);
                let replica =
                    RaftReplica::new(store, RANGE, None).with_idle(Arc::new(move || pump.pump()));
                let clock: Arc<dyn Clock> = sim;
                let co = TxnCoordinator::new(
                    Arc::new(replica),
                    hlc,
                    clock,
                    Arc::new(SimRng::new(rng_seed)),
                    config,
                );
                return Some(Guest {
                    co,
                    peers: Arc::clone(self),
                });
            }
            self.pump();
        }
        None
    }

    /// Pumps until the home replica leads. Another replica may lead first (the home log can be
    /// behind after a crash); it hands the leadership over once the home replica caught up.
    fn lead_at_home(&self) -> Result<(), Box<dyn Error>> {
        let mut moved = false;
        let id = self.home();
        for _ in 0..LEAD_PUMPS {
            // A transfer still in flight would depose the leader this wait settles on.
            if self.reconfig.transfer_pending() {
                self.pump();
                continue;
            }
            let nodes = lock(&self.nodes).clone();
            let home = nodes.get(&id).ok_or("home replica is not open")?;
            // Leading is not enough: the coordinator's first reads (the status of the ended
            // epoch's attempts) must see every entry earlier leaders left in the log (PD-271).
            if self.ready(id, home) {
                if moved {
                    self.leader_moves.fetch_add(1, Ordering::Relaxed);
                }
                return Ok(());
            }
            if let Some(leader) = nodes.values().find(|n| n.is_leader(RANGE))
                && leader.applied_state(RANGE) == home.applied_state(RANGE)
            {
                moved = true;
                // Refused while a transfer is in flight: the next round asks again.
                let _ = leader.transfer_leader(RANGE, id);
            }
            // No store may outlive a power loss of its disk: release them before the pump.
            drop(nodes);
            self.pump();
        }
        Err("the home replica never became the leader".into())
    }

    /// Pumps until some replica leads and applied its own term (PD-271), and makes it the home
    /// replica (failover). Returns whether the home replica changed.
    fn follow_leader(&self) -> Result<bool, Box<dyn Error>> {
        for _ in 0..LEAD_PUMPS {
            // As in `lead_at_home`.
            if self.reconfig.transfer_pending() {
                self.pump();
                continue;
            }
            // Not a leader on its way out: in a joint configuration a voter of the outgoing
            // half only may lead, and it is removed when the group leaves the joint state.
            let leader = lock(&self.nodes)
                .iter()
                .find(|(id, n)| {
                    self.ready(**id, n)
                        && n.membership(RANGE).is_some_and(|m| m.voters.contains(id))
                })
                .map(|(id, _)| *id);
            if let Some(leader) = leader {
                let moved = self.home.swap(leader, Ordering::Relaxed) != leader;
                if moved {
                    self.leader_moves.fetch_add(1, Ordering::Relaxed);
                }
                return Ok(moved);
            }
            self.pump();
        }
        Err("no replica became the leader".into())
    }

    /// Without faults, runs the group until every replica that is up applied the same log
    /// position, then compares their data: the replicas hold the same registers.
    pub fn converge(&self) -> Result<(), String> {
        self.calm.store(true, Ordering::Relaxed);
        for _ in 0..LEAD_PUMPS {
            if let Some(broken) = lock(&self.broken).clone() {
                return Err(broken);
            }
            let nodes = lock(&self.nodes).clone();
            let mut states = nodes.values().map(|n| n.applied_state(RANGE));
            let first = states.next();
            // A replica in a long outage restarts at the next calm pump and must catch up.
            if self.down().is_none() && states.all(|s| Some(s) == first) {
                let mut data = nodes.values().map(|n| user_keys(n));
                let Some(expected) = data.next().transpose()? else {
                    return Ok(());
                };
                for other in data {
                    if other? != expected {
                        return Err("replicas at the same log position hold different data".into());
                    }
                }
                return Ok(());
            }
            drop(nodes);
            self.pump();
        }
        Err("the replicas never reached the same log position".into())
    }

    /// Lets partitions begin again (the run checked the recovery of the last open).
    pub fn unsteady(&self) {
        self.steady.store(false, Ordering::Relaxed);
    }

    /// Whether a partition began since the home store was last opened.
    pub fn disturbed(&self) -> bool {
        self.disturbed.load(Ordering::Relaxed)
    }

    /// Opens of the home store that found another replica leading.
    pub fn leader_moves(&self) -> u64 {
        self.leader_moves.load(Ordering::Relaxed)
    }

    /// Partitions of the home replica so far.
    pub fn partitions(&self) -> u64 {
        self.partitions.load(Ordering::Relaxed)
    }

    /// Flush and compaction of the replicas other than the home one.
    fn maintain(&self) -> Result<(), Box<dyn Error>> {
        if let Some(broken) = lock(&self.broken).clone() {
            return Err(broken.into());
        }
        let nodes = lock(&self.nodes).clone();
        let home = self.home();
        for (_, node) in nodes.iter().filter(|(id, _)| **id != home) {
            node.engine().flush()?;
            node.engine().compact()?;
        }
        Ok(())
    }
}

/// Keys and values.
pub(super) type KeyValues = Vec<(Vec<u8>, Vec<u8>)>;

/// The user keys and values of a node's engine.
pub(super) fn user_keys(node: &RaftStore) -> Result<KeyValues, String> {
    let mut out = Vec::new();
    let mut it = node.engine().iterator(None).map_err(|e| e.to_string())?;
    it.seek(&[0x03]).map_err(|e| e.to_string())?;
    while it.valid() {
        out.push((it.key().to_vec(), it.value().to_vec()));
        it.next().map_err(|e| e.to_string())?;
    }
    Ok(out)
}

/// An open store: the replica and the coordinator serving it.
pub(super) struct Store {
    engine: Arc<LsmEngine>,
    /// The Raft-less replica, whose flushed log prefix the maintenance purges; `None` for a
    /// Raft replica (its log is not purged yet, replication.md §2).
    local: Option<Arc<LocalReplica>>,
    peers: Option<Arc<Peers>>,
    pub co: TxnCoordinator,
    /// The disk of the coordinator's node: the one the workload injects its faults into.
    pub disk: Arc<SimFileSystem>,
}

impl Store {
    /// Opens (or recovers) the store on `fs`, with a fresh coordinator: its registry, timestamp
    /// cache and HLC start empty, as after a process restart. With `peers`, `fs` is the disk of
    /// the home replica, which restarts; the coordinator opens on the home replica once it leads,
    /// or with failover on whichever replica leads (see [`Store::disk`]).
    pub fn open(
        fs: &Arc<SimFileSystem>,
        clock: &Arc<SimClock>,
        config: TxnConfig,
        rng_seed: u64,
        peers: Option<&Arc<Peers>>,
    ) -> Result<Self, Box<dyn Error>> {
        let mut engine = open_engine(fs)?;
        let mut disk = Arc::clone(fs);
        let (local, as_replica): (_, Arc<dyn Replica>) = if let Some(peers) = peers {
            // The node restarts connected; no partition until the run checked its recovery.
            peers.steady.store(true, Ordering::Relaxed);
            peers.cut.store(0, Ordering::Relaxed);
            let mut store = peers.open_node(fs, peers.home(), Arc::clone(&engine))?;
            if peers.failover {
                if peers.follow_leader()? {
                    let home = peers.home();
                    store = lock(&peers.nodes)
                        .get(&home)
                        .cloned()
                        .ok_or("the leader is not open")?;
                    engine = Arc::clone(store.engine());
                    disk = peers.disk(home).ok_or("no disk for the leader")?;
                }
            } else {
                peers.lead_at_home()?;
            }
            peers.disturbed.store(false, Ordering::Relaxed);
            let pump = Arc::clone(peers);
            // A proposal waits for its majority by running the other nodes.
            let replica =
                RaftReplica::new(store, RANGE, None).with_idle(Arc::new(move || pump.pump()));
            (None, Arc::new(replica))
        } else {
            let replica = Arc::new(LocalReplica::open(LocalReplicaConfig {
                fs: fs.clone(),
                log_dir: PathBuf::from(LOG_DIR),
                log_options: LogStoreOptions::default(),
                engine: Arc::clone(&engine),
                gc: None,
                range_id: RANGE,
                sideload: None,
            })?);
            (Some(Arc::clone(&replica)), replica)
        };
        let clock: Arc<dyn Clock> = clock.clone();
        // Under leases the coordinator shares its node's HLC (`RaftStore::with_leases`).
        let hlc = peers
            .and_then(|p| lock(&p.hlcs).get(&p.home()).cloned())
            .unwrap_or_else(|| Arc::new(Hlc::new(Arc::clone(&clock))));
        let co = TxnCoordinator::new(
            as_replica,
            hlc,
            clock,
            Arc::new(SimRng::new(rng_seed)),
            config,
        );
        Ok(Self {
            engine,
            local,
            peers: peers.cloned(),
            co,
            disk,
        })
    }

    /// What the server's background jobs do (storage-engine.md §3): flush the memtable, compact,
    /// purge the flushed log prefix. Run by the driver at deterministic steps instead of on a
    /// background thread, so that file-system operation counts (crash points) are reproducible.
    pub fn maintain(&self) -> Result<(), Box<dyn Error>> {
        self.engine.flush()?;
        self.engine.compact()?;
        if let Some(local) = &self.local {
            local.purge_flushed()?;
        }
        if let Some(peers) = &self.peers {
            peers.maintain()?;
        }
        Ok(())
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        // The home node is down: its files are released before the disk loses power, and
        // messages for it are lost.
        if let Some(peers) = &self.peers {
            lock(&peers.nodes).remove(&peers.home());
        }
    }
}

/// The user key of register `n` (outside the range-local `0x01` namespace).
pub(super) fn register_key(n: u64) -> Vec<u8> {
    let mut k = vec![0x03, b'r'];
    k.extend_from_slice(&n.to_be_bytes());
    k
}
