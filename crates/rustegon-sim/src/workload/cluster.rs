// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Deterministic multi-range cluster harness (PD-446 (a), PD-490; prepares AC-TXN-002 and
//! TC-TXN-004): `nodes` nodes (3 to 5), each a [`RaftStore`] on a [`SimFileSystem`] of its own
//! holding one replica of every range of a static pre-split (`range_desc::pre_split` /
//! `init_descriptors`, replication.md §2 "Static multi-range placement"), over a seeded
//! simulated network.
//!
//! # Time and determinism
//! Everything runs on the caller's thread. [`Cluster::pump`] is one unit of simulated time:
//! every node ticks, then every message due by now is delivered, earliest first (ties in send
//! order); a delivery may queue new messages, which are delivered in the same pump when they
//! are due. A coordinator's proposal waits by pumping ([`RaftReplica::with_idle`](rustegon_cluster::raft_replica::RaftReplica::with_idle)). Random
//! choices come from seeded streams, so one seed gives one history; every event (deliveries,
//! losses, faults, fault-point hits) is folded into [`Cluster::digest`], which the
//! determinism self-test compares across two runs of one seed.
//!
//! # Faults (with `faults`)
//! - **Network**: a share of the messages is lost, another share delayed by a few pumps
//!   (which reorders them), and now and then a minority of the nodes is cut off from the
//!   others for a bounded number of pumps, then healed.
//! - **Leader transfers**: the leader of a random range hands its leadership to another node.
//! - **Crashes** ([`Cluster::restart`], called by the workload between transactions): power
//!   loss of a node's disk in a seeded [`CrashMode`], then a restart that reopens every range.
//! - **Fault points** (`rustegon_sim_api::fault`): [`Cluster::install_hook`] makes the k-th hit
//!   of an armed point crash the node that hit it: its disk halts at once (nothing it does
//!   later becomes durable), every message it sends from then on is lost, and it is *doomed*
//!   until the workload restarts it ([`Cluster::doomed`]). It keeps ticking and receiving, so
//!   a proposal waiting on it ends (its next log write fails and the store fails the range)
//!   instead of waiting forever.
//!
//! - **Stalls** (epoch leases only): half of the partitions also stall the cut-off nodes, which
//!   stop ticking (a paused process) while their clocks go on, so a leaseholder among them never
//!   learns through Raft that it was deposed; only its clock ends its lease. While such a
//!   partition lasts, every range a stalled node still holds by its applied state and another
//!   node serves is probed once: the stalled holder must refuse a read at its clock's now
//!   ([`RaftStore::read_fence`]; the deposed-holder probe of TC-REP-016, as the register sim).
//!   A read it would serve fails the run.
//!
//! A run that pumps more than [`STUCK_PUMPS`] times within one workload step turns calm (no
//! new faults, partitions healed), so that every wait ends; the step count is reported.

use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    io,
    path::Path,
    rc::Rc,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use rustegon_cluster::{
    lease::LeaseOptions,
    liveness::{NodeLiveness, holds_liveness},
    raft_replica::{RaftStore, RangeOptions, Transport},
    range_desc::{RangeDescriptor, init_descriptors, pre_split},
};
use rustegon_mvcc::{Hlc, mvcc_filter_options};
use rustegon_raft::{
    LogStore, LogStoreOptions, SnapshotStatus,
    group::{Membership, PeerMessage},
    settings::DEFAULT_LOG_RETENTION_ENTRIES,
};
use rustegon_sim_api::{Clock, FaultAction, FaultHook, FileSystem, OpenMode, fault::FaultGuard};
use rustegon_storage::{
    EngineOptions, LsmEngine, StorageError,
    compaction::CompactionOptions,
    ingest::MemFile,
    sst::{SstReader, SstReaderOptions},
};

use super::{
    clock::SimClock,
    rng::{SimRng, mix},
    store::{
        Epochs, LOG_DIR, LSM_DIR, NODE_OFFSET_STEP, NodeClock, PUMP_STEP, SIM_CLOCK_OFFSET,
        SIM_LEASE, SIM_LIVENESS, liveness_step, lock, open_engine_with, user_keys,
    },
};
use crate::{CrashMode, SimFileSystem};

/// Messages lost by the faulty network, per mille.
const LOSS_PER_MILLE: u64 = 20;
/// Messages delayed (hence reordered), per mille.
const DELAY_PER_MILLE: u64 = 100;
/// Longest delay, in pumps.
const MAX_DELAY_PUMPS: u64 = 5;
/// Chance, per mille and per pump, that a partition starts.
const PARTITION_PER_MILLE: u64 = 8;
/// Longest partition, in pumps (elections take 10 to 25 ticks: most partitions move leaders).
const MAX_PARTITION_PUMPS: u64 = 150;
/// Longest partition under epoch leases, in pumps (1 ms each): past the 400 ms liveness
/// expiry, so a cut-off node's record expires and the majority increments its epoch to take
/// its leases over (PD-740); shorter cuts only stall the ranges it holds.
const MAX_PARTITION_PUMPS_LEASES: u64 = 1200;
/// Chance, per mille, that a partition under epoch leases stalls its cut-off nodes too.
const STALL_PER_MILLE: u64 = 500;
/// Chance, per mille and per pump, of a leader transfer.
const TRANSFER_PER_MILLE: u64 = 8;
/// Pumps allowed for a range to elect a leader with its own term applied, or for the replicas
/// to converge.
pub const LEAD_PUMPS: u64 = 20_000;
/// Pumps within one workload step past which the cluster turns calm (module docs).
pub const STUCK_PUMPS: u64 = 50_000;
/// Raft workers of every store: ranges are spread over them as on a node (PD-420); the
/// simulation ticks them one after the other.
const SIM_RAFT_WORKERS: usize = 2;

/// Shape of a simulated cluster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterConfig {
    /// Seed of the network faults (the workload has streams of its own).
    pub seed: u64,
    /// Nodes, every one a voter of every range (3 to 5).
    pub nodes: u64,
    /// Ranges of the pre-split (1 to 200).
    pub ranges: u64,
    /// Whether the network loses, delays and partitions, and leaders are transferred.
    pub faults: bool,
    /// Replicas may move (`--workload rebalance`, PD-670): every store creates a replica for
    /// the first message of a range it does not hold, as `rustegond` does, and the checks
    /// compare each range on its members only.
    pub placement: bool,
    /// Bits of SST blocks may flip ([`Cluster::damage`]; NFR-REL-003, ADR-052): blocks are a
    /// few entries long, so that one holds user data only.
    pub bit_flips: bool,
}

/// The split key at database `db` (`0x03 ‖ tenant ‖ db_id`, a database boundary of the user
/// namespace, `range_desc::pre_split`).
#[must_use]
pub fn db_boundary(db: u8) -> Vec<u8> {
    vec![0x03, 0, 0, 0, 0, db]
}

/// Key `n` of range `range` (1-based): a document key of the first database of the range.
#[must_use]
pub fn range_key(range: u64, n: u64) -> Vec<u8> {
    let db = u8::try_from(range.saturating_sub(1)).unwrap_or(u8::MAX);
    let mut key = db_boundary(db);
    key.extend([0, 0, 0, 1, b'D']);
    key.extend(n.to_be_bytes());
    key
}

/// A message on the wire: its range and the message.
type Envelope = (u64, PeerMessage);

/// The network: messages sent during the current node operation, then in flight by due pump.
#[derive(Default)]
struct Net {
    outbox: Mutex<Vec<Envelope>>,
    /// Keyed by `(due pump, send sequence)`: delivered earliest first, ties in send order.
    flight: Mutex<BTreeMap<(u64, u64), Envelope>>,
}

impl Transport for Net {
    fn send(&self, range_id: u64, message: PeerMessage) {
        lock(&self.outbox).push((range_id, message));
    }
}

/// Counters of a run.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ClusterStats {
    /// Pumps run.
    pub pumps: u64,
    /// Messages delivered.
    pub delivered: u64,
    /// Messages lost (loss, partition, dead sender or receiver).
    pub lost: u64,
    /// Messages delayed.
    pub delayed: u64,
    /// Partitions started.
    pub partitions: u64,
    /// Leader transfers asked for.
    pub transfers: u64,
    /// Power losses and restarts of a node.
    pub restarts: u64,
    /// Nodes crashed by a fault point.
    pub fault_crashes: u64,
    /// SST blocks damaged ([`Cluster::damage`]).
    pub damaged_blocks: u64,
    /// Snapshots installed by the stores of the end of the run (`bit_flips`).
    pub rebuilt: u64,
    /// Steps that turned the cluster calm because they pumped too long.
    pub stuck_steps: u64,
    /// Stale replicas destroyed by replica GC (`placement`, PD-700).
    pub replicas_collected: u64,
    /// Liveness epochs incremented to take an epoch lease over (epoch leases, PD-740).
    pub epoch_increments: u64,
    /// Partitions that stalled their cut-off nodes (epoch leases).
    pub stalls: u64,
    /// Deposed-holder probes: a stalled node still held a range another node served
    /// (module docs, "Stalls"); every one of them refused the read, or the run failed.
    pub deposed_probes: u64,
    /// Ranges served under an epoch lease at the end of the run (epoch leases).
    pub epoch_leased_ranges: u64,
    /// Ranges served under a v1 lease at the end of the run (epoch leases: range 1 and the
    /// ranges its span still holds).
    pub v1_leased_ranges: u64,
}

/// Network state that changes per pump.
#[derive(Default)]
struct NetState {
    seq: u64,
    /// Nodes cut off from the others, and the pump at which the partition heals.
    partition: Option<(BTreeSet<u64>, u64)>,
    /// The cut-off nodes of the current partition are stalled too (epoch leases).
    stalled: bool,
    /// Ranges probed in the current partition (one deposed-holder probe each).
    probed: BTreeSet<u64>,
    /// Pumps at the start of the current workload step.
    step_start: u64,
}

/// The fault point armed by [`Cluster::arm`]: crash at hit `k` of `point`.
struct Armed {
    point: String,
    k: u64,
}

/// A simulated cluster (module docs).
pub struct Cluster {
    config: ClusterConfig,
    split_keys: Vec<Vec<u8>>,
    voters: Vec<u64>,
    disks: BTreeMap<u64, Arc<SimFileSystem>>,
    /// The nodes that are up (a node being restarted is absent).
    stores: Mutex<BTreeMap<u64, Arc<RaftStore>>>,
    /// Nodes a fault point crashed, until their restart (module docs).
    doomed: Mutex<BTreeSet<u64>>,
    net: Arc<Net>,
    rng: SimRng,
    state: Mutex<NetState>,
    calm: AtomicBool,
    trace: AtomicU64,
    stats: Mutex<ClusterStats>,
    armed: Mutex<Option<Armed>>,
    /// Outcomes lost by a node that lives on ([`Cluster::lose_outcomes`]).
    losing: Mutex<Option<SimRng>>,
    /// Hits of every fault point so far (enumeration for reports).
    hits: Mutex<BTreeMap<&'static str, u64>>,
    /// Epoch leases (PD-740): the workload's clock, which every pump advances and every node
    /// reads with its own offset; `None` runs without leases, as before them.
    leases: Option<Arc<SimClock>>,
    /// The HLC of every open node (epoch leases only).
    hlcs: Mutex<BTreeMap<u64, Arc<Hlc>>>,
    /// The liveness table standing for range 1's records (PD-682, PD-740), the views of the
    /// nodes and their heartbeat schedule (epoch leases only).
    epochs: Mutex<Epochs>,
    /// The term every replica reported applied at `(range, index)`: two
    /// terms at one index mean two replicas applied different entries there (PD-740).
    applied_terms: Mutex<BTreeMap<(u64, u64), (u64, u64)>>,
    /// The first such divergence, with its pump.
    divergence: Mutex<Option<String>>,
}

impl Cluster {
    /// Starts every node on an empty disk with one replica of every range.
    ///
    /// # Errors
    /// A configuration out of bounds; storage errors opening a node.
    pub fn new(config: ClusterConfig) -> Result<Arc<Self>, Box<dyn Error>> {
        Self::start(config, None)
    }

    /// [`Cluster::new`] under epoch leases (ADR-045, PD-740) on `clock`, the workload's clock:
    /// every pump advances it by `PUMP_STEP`, every node runs leases on its own reading of
    /// it and heartbeats into the liveness table ([`Cluster::pump`]).
    ///
    /// # Errors
    /// As [`Cluster::new`].
    pub fn with_epoch_leases(
        config: ClusterConfig,
        clock: Arc<SimClock>,
    ) -> Result<Arc<Self>, Box<dyn Error>> {
        Self::start(config, Some(clock))
    }

    fn start(
        config: ClusterConfig,
        leases: Option<Arc<SimClock>>,
    ) -> Result<Arc<Self>, Box<dyn Error>> {
        if !(3..=5).contains(&config.nodes) || !(1..=200).contains(&config.ranges) {
            return Err(format!(
                "{} nodes and {} ranges: the harness runs 3 to 5 nodes and 1 to 200 ranges",
                config.nodes, config.ranges
            )
            .into());
        }
        let split_keys = (1..config.ranges)
            .map(|db| u8::try_from(db).map(db_boundary))
            .collect::<Result<Vec<_>, _>>()?;
        let voters: Vec<u64> = (1..=config.nodes).collect();
        let disks = voters
            .iter()
            .map(|id| (*id, Arc::new(SimFileSystem::new())))
            .collect();
        let cluster = Arc::new(Self {
            rng: SimRng::new(mix(config.seed ^ 0x6e65_7477)),
            config,
            split_keys,
            voters,
            disks,
            stores: Mutex::new(BTreeMap::new()),
            doomed: Mutex::new(BTreeSet::new()),
            net: Arc::new(Net::default()),
            state: Mutex::new(NetState::default()),
            calm: AtomicBool::new(false),
            trace: AtomicU64::new(0),
            stats: Mutex::new(ClusterStats::default()),
            armed: Mutex::new(None),
            losing: Mutex::default(),
            hits: Mutex::new(BTreeMap::new()),
            leases,
            hlcs: Mutex::new(BTreeMap::new()),
            epochs: Mutex::new(Epochs::default()),
            applied_terms: Mutex::new(BTreeMap::new()),
            divergence: Mutex::new(None),
        });
        for id in cluster.voters.clone() {
            cluster.open_node(id)?;
        }
        Ok(cluster)
    }

    /// The ranges of the pre-split.
    ///
    /// # Errors
    /// As `range_desc::pre_split`.
    pub fn descriptors(&self) -> Result<Vec<RangeDescriptor>, Box<dyn Error>> {
        Ok(pre_split(&self.split_keys)?)
    }

    /// The ranges now (they change with splits and merges, PD-547), in key order: the newest
    /// the nodes that are up know of. Of two overlapping descriptors the higher generation is
    /// the newer (`range_desc`); nodes apply splits and merges at different times, so the
    /// newest view of each key may come from different nodes.
    #[must_use]
    pub fn current_descriptors(&self) -> Vec<RangeDescriptor> {
        let doomed = lock(&self.doomed).clone();
        let stores: Vec<Arc<RaftStore>> = lock(&self.stores)
            .iter()
            .filter(|(id, _)| !doomed.contains(id))
            .map(|(_, s)| Arc::clone(s))
            .collect();
        let mut all: Vec<RangeDescriptor> = stores.iter().flat_map(|s| s.descriptors()).collect();
        all.sort_by(|a, b| {
            b.generation
                .cmp(&a.generation)
                .then(a.range_id.cmp(&b.range_id))
        });
        let overlaps = |a: &RangeDescriptor, b: &RangeDescriptor| {
            (a.end.is_empty() || b.start < a.end) && (b.end.is_empty() || a.start < b.end)
        };
        let mut newest: Vec<RangeDescriptor> = Vec::new();
        for d in all {
            if !newest
                .iter()
                .any(|n| n.range_id == d.range_id || overlaps(n, &d))
            {
                newest.push(d);
            }
        }
        newest.sort_by(|a, b| a.start.cmp(&b.start));
        newest
    }

    /// The ids of [`Cluster::current_descriptors`].
    #[must_use]
    pub fn range_ids(&self) -> Vec<u64> {
        self.current_descriptors()
            .iter()
            .map(|d| d.range_id)
            .collect()
    }

    /// The nodes.
    #[must_use]
    pub fn nodes(&self) -> &[u64] {
        &self.voters
    }

    /// Counts the current ranges by the kind of lease their serving node holds
    /// ([`ClusterStats::epoch_leased_ranges`]); fails if the range holding the liveness keys
    /// is served under an epoch lease (ADR-045 "Scope", PD-735).
    ///
    /// # Errors
    /// Range 1 under an epoch lease.
    pub fn count_lease_kinds(&self) -> Result<(), String> {
        let (mut epoch, mut v1) = (0, 0);
        for d in self.current_descriptors() {
            let Some(lease) = self
                .leader(d.range_id)
                .and_then(|(_, s)| s.lease(d.range_id))
            else {
                continue;
            };
            if lease.epoch().is_some() {
                if holds_liveness(&d.start, &d.end) {
                    return Err(format!(
                        "range {} holds the liveness keys but serves under an epoch lease",
                        d.range_id
                    ));
                }
                epoch += 1;
            } else {
                v1 += 1;
            }
        }
        let mut stats = lock(&self.stats);
        stats.epoch_leased_ranges = epoch;
        stats.v1_leased_ranges = v1;
        Ok(())
    }

    /// The HLC node `id` runs its leases on (epoch leases only, PD-740).
    #[must_use]
    pub fn hlc(&self, id: u64) -> Option<Arc<Hlc>> {
        lock(&self.hlcs).get(&id).cloned()
    }

    fn open_node(&self, id: u64) -> Result<(), Box<dyn Error>> {
        let fs = self.disks.get(&id).ok_or("no such node")?;
        let mut compaction = CompactionOptions::default();
        if self.config.bit_flips {
            compaction.writer.block_size = 64;
        }
        let engine = open_engine_with(fs, compaction)?;
        let log = LogStore::open(fs.clone(), Path::new(LOG_DIR), LogStoreOptions::default())?;
        let descriptors = init_descriptors(
            &engine,
            &self.split_keys,
            &Membership::voters(self.voters.clone()),
        )?;
        let net: Arc<dyn Transport> = self.net.clone();
        let mut store =
            RaftStore::new(engine, Arc::new(Mutex::new(log)), net).with_workers(SIM_RAFT_WORKERS);
        if let Some(sim) = &self.leases {
            // As the register sim (`Peers::open_node`): node clocks apart by up to 16 ms,
            // within the 20 ms bound; a new liveness view at every open, i.e. a new
            // incarnation after a restart. Range 1 holds the liveness keys and keeps v1 leases
            // (ADR-045 "Scope", PD-735); every other range runs epoch leases.
            let clock: Arc<dyn Clock> = Arc::new(NodeClock {
                sim: Arc::clone(sim),
                offset: NODE_OFFSET_STEP * u32::try_from(id % 3)?,
            });
            let hlc = Arc::new(Hlc::new(Arc::clone(&clock)));
            let view = Arc::new(NodeLiveness::new(id, SIM_LIVENESS, Arc::clone(&clock)));
            store = store
                .with_leases(
                    Arc::clone(&hlc),
                    LeaseOptions {
                        clock,
                        duration: SIM_LEASE,
                        max_clock_offset: SIM_CLOCK_OFFSET,
                    },
                )
                .with_liveness(Arc::clone(&view));
            lock(&self.hlcs).insert(id, hlc);
            let mut epochs = lock(&self.epochs);
            epochs.views.insert(id, view);
            epochs.next.remove(&id);
        }
        // Always, as in `rustegond`: a node that lost a range (a merge it missed, collected by
        // replica GC) gets it back from its leader's messages (PD-776).
        store = store.with_replica_template(RangeOptions {
            range_id: 0,
            replica_id: id,
            bootstrap: Membership::default(),
            // One off the ticks of `open_range_with` below: a split hands them on, and two
            // replicas with equal ones, without jitter, split every vote for good.
            election_ticks: 11 + 3 * usize::try_from(id % self.config.nodes)?,
            heartbeat_ticks: 2,
            election_jitter_ticks: 1,
            log_retention_entries: DEFAULT_LOG_RETENTION_ENTRIES,
        });
        let store = Arc::new(store);
        let n = self.config.nodes;
        for descriptor in descriptors {
            let range_id = descriptor.range_id;
            store.open_range_with(
                &RangeOptions {
                    range_id,
                    replica_id: id,
                    bootstrap: Membership::voters(self.voters.clone()),
                    // Distinct per node within a range, rotating with the range: the first
                    // leaders are spread over the nodes.
                    election_ticks: 10 + 3 * usize::try_from((id + range_id) % n)?,
                    heartbeat_ticks: 2,
                    election_jitter_ticks: 1,
                    log_retention_entries: DEFAULT_LOG_RETENTION_ENTRIES,
                },
                descriptor,
            )?;
        }
        lock(&self.stores).insert(id, store);
        Ok(())
    }

    /// Folds an event into the trace digest.
    fn record(&self, kind: u64, a: u64, b: u64) {
        let d = self.trace.load(Ordering::Relaxed);
        let d = mix(d.rotate_left(7) ^ kind ^ mix(a.wrapping_mul(31) ^ b));
        self.trace.store(d, Ordering::Relaxed);
    }

    /// Folds an event of the workload into the trace digest.
    pub fn record_event(&self, a: u64, b: u64) {
        self.record(9, a, b);
    }

    /// The digest of every event so far (module docs).
    #[must_use]
    pub fn digest(&self) -> u64 {
        self.trace.load(Ordering::Relaxed)
    }

    /// The counters so far.
    #[must_use]
    pub fn stats(&self) -> ClusterStats {
        lock(&self.stats).clone()
    }

    /// Hits of every fault point so far, by name.
    #[must_use]
    pub fn fault_hits(&self) -> BTreeMap<&'static str, u64> {
        lock(&self.hits).clone()
    }

    /// No more faults from now on: partitions heal, nothing is lost, delayed or crashed.
    pub fn calm(&self) {
        self.calm.store(true, Ordering::Relaxed);
        lock(&self.state).partition = None;
        *lock(&self.armed) = None;
    }

    fn nemesis(&self) -> Option<&SimRng> {
        (self.config.faults && !self.calm.load(Ordering::Relaxed)).then_some(&self.rng)
    }

    /// Starts a workload step (resets the stuck guard of the module docs).
    pub fn begin_step(&self) {
        let mut st = lock(&self.state);
        st.step_start = lock(&self.stats).pumps;
    }

    /// Arms fault point `point` to crash the node of its `k`-th hit (counted from now on, over
    /// all nodes); effective once [`Cluster::install_hook`] is in force.
    pub fn arm(&self, point: &str, k: u64) {
        *lock(&self.armed) = Some(Armed {
            point: point.to_owned(),
            k: lock(&self.hits)
                .iter()
                .find(|(name, _)| **name == point)
                .map_or(0, |(_, hits)| *hits)
                .saturating_add(k.max(1)),
        });
    }

    /// From now until [`Cluster::calm`], a coordinator now and then does not learn what became of
    /// a step of its commit or cleanup (`LOST_OUTCOMES`), as past a request's deadline: its
    /// node lives on, and has to settle the transaction itself (PD-825).
    pub fn lose_outcomes(&self, rng: SimRng) {
        *lock(&self.losing) = Some(rng);
    }

    /// Installs this cluster as the fault hook of the current thread.
    pub fn install_hook(self: &Arc<Self>) -> FaultGuard {
        rustegon_sim_api::fault::install(Rc::new(Hook(Arc::clone(self))))
    }

    /// Nodes a fault point crashed that wait for their restart.
    #[must_use]
    pub fn doomed(&self) -> Vec<u64> {
        lock(&self.doomed).iter().copied().collect()
    }

    /// The store of node `id` while it is up and not doomed.
    #[must_use]
    pub fn store(&self, id: u64) -> Option<Arc<RaftStore>> {
        if lock(&self.doomed).contains(&id) {
            return None;
        }
        lock(&self.stores).get(&id).cloned()
    }

    /// Whether node `id` serves `range` now: up, not doomed, leading with its own term applied.
    #[must_use]
    pub fn serves(&self, id: u64, range: u64) -> bool {
        self.store(id).is_some_and(|s| s.serves(range))
    }

    /// The node serving `range` in the highest term, if any.
    #[must_use]
    pub fn leader(&self, range: u64) -> Option<(u64, Arc<RaftStore>)> {
        let doomed = lock(&self.doomed).clone();
        lock(&self.stores)
            .iter()
            .filter(|(id, _)| !doomed.contains(id))
            .filter_map(|(id, s)| {
                // Under leases a leader serves only while it holds a valid lease.
                let term = if self.leases.is_some() {
                    s.fence_lease(range).map(|(t, _)| t)
                } else {
                    s.fence_term(range)
                };
                term.map(|t| (t, *id, s))
            })
            .max_by_key(|(t, id, _)| (*t, *id))
            .map(|(_, id, s)| (id, Arc::clone(s)))
    }

    /// Pumps until a node serves `range` ([`Cluster::leader`]).
    ///
    /// # Errors
    /// No leader within [`LEAD_PUMPS`].
    pub fn wait_leader(&self, range: u64) -> Result<(u64, Arc<RaftStore>), String> {
        for _ in 0..LEAD_PUMPS {
            if let Some(found) = self.leader(range) {
                return Ok(found);
            }
            self.pump();
        }
        Err(format!(
            "range {range} elected no leader in {LEAD_PUMPS} pumps"
        ))
    }

    /// As [`Cluster::wait_leader`], but `Ok(None)` once `range` is gone from the layout (merged
    /// away while waiting): a caller iterating over a snapshot of the descriptors takes a new one.
    ///
    /// # Errors
    /// No leader within [`LEAD_PUMPS`] for a range that still exists.
    pub fn wait_leader_or_gone(&self, range: u64) -> Result<Option<(u64, Arc<RaftStore>)>, String> {
        for _ in 0..LEAD_PUMPS {
            if let Some(found) = self.leader(range) {
                return Ok(Some(found));
            }
            if !self
                .current_descriptors()
                .iter()
                .any(|d| d.range_id == range)
            {
                return Ok(None);
            }
            self.pump();
        }
        Err(format!(
            "range {range} elected no leader in {LEAD_PUMPS} pumps"
        ))
    }

    /// Power loss of node `id` (unsynced bytes torn by `seed` in `mode`) and its restart. The
    /// caller must hold no reference to its store (coordinators on it are dropped first): a
    /// store must not outlive the power loss of its disk.
    ///
    /// # Errors
    /// The node does not reopen (a recovery bug).
    pub fn restart(&self, id: u64, seed: u64, mode: CrashMode) -> Result<(), String> {
        let fs = self.disks.get(&id).ok_or("no such node")?;
        lock(&self.stores).remove(&id);
        lock(&self.doomed).remove(&id);
        fs.crash(seed, mode);
        lock(&self.stats).restarts += 1;
        self.record(1, id, seed);
        self.open_node(id)
            .map_err(|e| format!("node {id} did not reopen after a power loss: {e}"))
    }

    /// Flips one bit in a flushed SST of node `id`, in a block of replicated system or user
    /// data, under the running store; `false` when no such block was found. A node whose own
    /// range-id-local keys are damaged does not reopen, which is another failure: the operator
    /// replaces it.
    pub fn damage(&self, id: u64, rng: &SimRng) -> bool {
        let (Some(fs), Some(store)) = (self.disks.get(&id), self.store(id)) else {
            return false;
        };
        if store.engine().flush().is_err() {
            return false;
        }
        let Ok(paths) = fs.read_dir(Path::new(LSM_DIR)) else {
            return false;
        };
        let ssts: Vec<_> = paths
            .into_iter()
            .filter(|p| p.extension().is_some_and(|e| e == "sst"))
            .collect();
        for _ in 0..20 {
            if ssts.is_empty() {
                return false;
            }
            let path = &ssts[rng.index(ssts.len())];
            let Ok(mut bytes) = read_file(fs, path) else {
                return false;
            };
            let at = rng.index(bytes.len());
            bytes[at] ^= 1 << rng.below(8);
            if only_replicated_data_lost(&bytes) {
                let written = fs
                    .open(path, OpenMode::Truncate)
                    .and_then(|mut f| f.append(&bytes).and_then(|()| f.sync_data()));
                if written.is_err() {
                    // Only a halted disk refuses: the node is about to lose power.
                    return false;
                }
                lock(&self.stats).damaged_blocks += 1;
                self.record(11, id, at as u64);
                return true;
            }
        }
        false
    }

    /// Reads every key of every node, as a scrub would, until no node meets a corrupt block and
    /// every range is back in service.
    fn scrub(&self) -> Result<(), String> {
        for _ in 0..LEAD_PUMPS / 10 {
            // A replica of a range that moved away waits for no snapshot, but for its removal.
            self.collect_replica_garbage();
            let stores = lock(&self.stores).clone();
            let healthy = stores.values().all(|s| {
                s.quarantined_ranges() == 0
                    && read_everything(s.engine()).is_ok()
                    && s.engine().corrupt_spans().is_ok_and(|c| c.is_empty())
            });
            if healthy {
                lock(&self.stats).rebuilt = stores.values().map(|s| s.snapshots_installed()).sum();
                return Ok(());
            }
            drop(stores);
            for _ in 0..10 {
                self.pump();
            }
        }
        let needed: Vec<_> = lock(&self.stores)
            .iter()
            .map(|(id, s)| {
                (
                    *id,
                    read_everything(s.engine()).err(),
                    s.engine().corrupt_spans(),
                    s.engine().metrics().corrupt_blocks,
                )
            })
            .collect();
        Err(format!(
            "a corrupt block was not recovered in {LEAD_PUMPS} pumps: {needed:?}:{}",
            self.unsettled()
        ))
    }

    /// One unit of simulated time (module docs).
    pub fn pump(&self) {
        let now = {
            let mut stats = lock(&self.stats);
            stats.pumps += 1;
            stats.pumps
        };
        self.stuck_guard(now);
        self.nemesis_step(now);
        let stores = lock(&self.stores).clone();
        if let Some(sim) = &self.leases {
            sim.advance(PUMP_STEP);
            // PD-740: a node reaches range 1's records while it is up, not doomed and not
            // on the minority side of a partition (partitions always cut a minority off).
            let doomed = lock(&self.doomed).clone();
            let cut = lock(&self.state)
                .partition
                .as_ref()
                .map(|(cut, _)| cut.clone())
                .unwrap_or_default();
            let increments = liveness_step(&mut lock(&self.epochs), sim.peek(), &stores, |id| {
                !doomed.contains(&id) && !cut.contains(&id)
            });
            if increments > 0 {
                lock(&self.stats).epoch_increments += increments;
                self.record(10, now, increments);
            }
        }
        // With or without leases (PD-742 was found without them, seed 0x4f).
        self.check_applied_terms(now, &stores);
        let stalled = {
            let st = lock(&self.state);
            match &st.partition {
                Some((cut, _)) if st.stalled => cut.clone(),
                _ => BTreeSet::new(),
            }
        };
        self.probe_deposed(now, &stores, &stalled);
        for (id, store) in &stores {
            // A stalled node's clock goes on; only its ticks stop (module docs, "Stalls").
            if !stalled.contains(id) {
                store.tick();
            }
            self.collect(now);
        }
        loop {
            let next = {
                let mut flight = lock(&self.net.flight);
                match flight.first_key_value() {
                    Some(((due, _), _)) if *due <= now => flight.pop_first(),
                    _ => None,
                }
            };
            let Some((_, (range, message))) = next else {
                break;
            };
            self.deliver(now, &stores, range, message);
        }
    }

    /// The deposed-holder probe (module docs, "Stalls"; TC-REP-016): once per partition and
    /// range, when a stalled node still holds the range's lease by its applied state while
    /// another node serves the range, the stalled node must refuse a read at its clock's now.
    /// Serving it would let two holders serve one range at once (a stale read).
    fn probe_deposed(
        &self,
        now: u64,
        stores: &BTreeMap<u64, Arc<RaftStore>>,
        stalled: &BTreeSet<u64>,
    ) {
        if stalled.is_empty() || lock(&self.divergence).is_some() {
            return;
        }
        let doomed = lock(&self.doomed).clone();
        for id in stalled.iter().filter(|id| !doomed.contains(id)) {
            let (Some(store), Some(hlc)) = (stores.get(id), self.hlc(*id)) else {
                continue;
            };
            for d in store.descriptors() {
                let range = d.range_id;
                if lock(&self.state).probed.contains(&range)
                    || store.lease(range).is_none_or(|l| l.holder != *id)
                {
                    continue;
                }
                let Some(taker) = stores
                    .iter()
                    .find(|(o, s)| *o != id && !doomed.contains(o) && s.serves(range))
                    .map(|(o, _)| *o)
                else {
                    continue;
                };
                lock(&self.state).probed.insert(range);
                lock(&self.stats).deposed_probes += 1;
                self.record(11, range, *id);
                if store.read_fence(range, hlc.now()).is_ok() {
                    *lock(&self.divergence) = Some(format!(
                        "pump {now}: range {range}: deposed holder node {id} (stalled) served a \
                         read while node {taker} serves the range"
                    ));
                    return;
                }
            }
        }
    }

    /// Records the applied `(index, term)` of every replica and keeps the first index at
    /// which two replicas of one range report different terms (PD-740's open divergence):
    /// Raft's state machine safety says this never happens. Range ids are never reused.
    fn check_applied_terms(&self, now: u64, stores: &BTreeMap<u64, Arc<RaftStore>>) {
        if lock(&self.divergence).is_some() {
            return;
        }
        let mut seen = lock(&self.applied_terms);
        for (id, store) in stores {
            for d in store.descriptors() {
                let state = store.applied_state(d.range_id);
                if state.applied_index == 0 {
                    continue;
                }
                let key = (d.range_id, state.applied_index);
                match seen.get(&key) {
                    Some((term, node)) if *term != state.applied_term => {
                        *lock(&self.divergence) = Some(format!(
                            "pump {now}: range {} index {}: node {node} applied term {term}, node {id} term {} \
                             (gen {}, voters {:?})",
                            d.range_id,
                            state.applied_index,
                            state.applied_term,
                            d.generation,
                            store.membership(d.range_id).map(|m| m.voters)
                        ));
                        return;
                    }
                    Some(_) => {}
                    None => {
                        seen.insert(key, (state.applied_term, *id));
                    }
                }
            }
        }
    }

    /// The first safety failure `Cluster::check_applied_terms` or the deposed-holder probe
    /// found.
    ///
    /// # Errors
    /// Two replicas of a range applied different terms at one index, or a deposed holder
    /// served a read.
    pub fn check_divergence(&self) -> Result<(), String> {
        lock(&self.divergence)
            .as_ref()
            .map_or(Ok(()), |d| Err(format!("safety check failed: {d}")))
    }

    fn stuck_guard(&self, now: u64) {
        let start = lock(&self.state).step_start;
        if now.saturating_sub(start) == STUCK_PUMPS {
            lock(&self.stats).stuck_steps += 1;
            self.record(2, now, 0);
            self.calm();
        }
    }

    /// Starts and heals partitions, asks for leader transfers.
    fn nemesis_step(&self, now: u64) {
        let Some(rng) = self.nemesis() else {
            return;
        };
        let mut st = lock(&self.state);
        match &st.partition {
            Some((_, heal)) if *heal <= now => {
                st.partition = None;
                self.record(3, now, 0);
            }
            None if rng.chance(PARTITION_PER_MILLE) => {
                // A minority, so a majority can still elect leaders.
                let n = self.voters.len();
                let size = 1 + rng.index((n - 1) / 2);
                let mut cut = BTreeSet::new();
                while cut.len() < size {
                    cut.insert(self.voters[rng.index(n)]);
                }
                // Drawn with the longer bound under leases only: runs without them keep their
                // sequence of faults.
                let longest = if self.leases.is_some() {
                    MAX_PARTITION_PUMPS_LEASES
                } else {
                    MAX_PARTITION_PUMPS
                };
                let heal = now + 1 + rng.below(longest);
                self.record(4, cut.iter().fold(0, |a, id| a | (1 << id)), heal);
                st.partition = Some((cut, heal));
                st.probed.clear();
                // Drawn under leases only, after the partition: runs without them keep their
                // sequence of faults.
                st.stalled = self.leases.is_some() && rng.chance(STALL_PER_MILLE);
                let mut stats = lock(&self.stats);
                stats.partitions += 1;
                stats.stalls += u64::from(st.stalled);
            }
            _ => {}
        }
        drop(st);
        if rng.chance(TRANSFER_PER_MILLE) {
            let ranges = self.range_ids();
            let range = ranges
                .get(rng.index(ranges.len().max(1)))
                .copied()
                .unwrap_or(1);
            let to = self.voters[rng.index(self.voters.len())];
            if let Some((from, store)) = self.leader(range)
                && from != to
            {
                // Refused while another transfer is in flight: nothing to do then.
                let _ = store.transfer_leader(range, to);
                lock(&self.stats).transfers += 1;
                self.record(5, range, to);
            }
        }
    }

    /// Moves what the last node operation sent into flight, delayed by the nemesis; what a
    /// doomed node sends is lost.
    fn collect(&self, now: u64) {
        let sent = std::mem::take(&mut *lock(&self.net.outbox));
        for (range, message) in sent {
            if lock(&self.doomed).contains(&message.from()) {
                lock(&self.stats).lost += 1;
                continue;
            }
            let delay = match self.nemesis() {
                Some(rng) if rng.chance(DELAY_PER_MILLE) => {
                    lock(&self.stats).delayed += 1;
                    1 + rng.below(MAX_DELAY_PUMPS)
                }
                _ => 0,
            };
            let mut st = lock(&self.state);
            st.seq += 1;
            let key = (now + delay, st.seq);
            drop(st);
            lock(&self.net.flight).insert(key, (range, message));
        }
    }

    fn cut(&self, from: u64, to: u64) -> bool {
        lock(&self.state)
            .partition
            .as_ref()
            .is_some_and(|(cut, _)| cut.contains(&from) != cut.contains(&to))
    }

    fn deliver(
        &self,
        now: u64,
        stores: &BTreeMap<u64, Arc<RaftStore>>,
        range: u64,
        message: PeerMessage,
    ) {
        let (from, to, snapshot) = (message.from(), message.to(), message.is_snapshot());
        let lost = self.nemesis().is_some_and(|rng| rng.chance(LOSS_PER_MILLE))
            || self.cut(from, to)
            || lock(&self.doomed).contains(&from);
        let dest = stores.get(&to).filter(|_| !lost);
        self.record(6, from << 32 | to, range << 1 | u64::from(dest.is_some()));
        match dest {
            Some(node) => {
                node.step(range, message);
                lock(&self.stats).delivered += 1;
                self.collect(now);
            }
            None => lock(&self.stats).lost += 1,
        }
        // The transport's half of a snapshot: the leader sends nothing more to the follower
        // until it hears what became of it.
        if snapshot && let Some(sender) = stores.get(&from) {
            let status = if dest.is_some() {
                SnapshotStatus::Delivered
            } else {
                SnapshotStatus::Failed
            };
            sender.report_snapshot(range, to, status);
            self.collect(now);
        }
    }

    /// Calm (no more faults), pumps until every range has a leader and every replica of every
    /// range applied the same log position, then compares the user data of all nodes.
    ///
    /// # Errors
    /// No convergence within [`LEAD_PUMPS`], or replicas at one position with other data.
    pub fn converge(&self) -> Result<(), String> {
        self.calm();
        if self.config.bit_flips {
            self.scrub()?;
        }
        if self.config.placement {
            return self.converge_members();
        }
        for pump in 0..LEAD_PUMPS {
            // As `rustegond` runs replica GC beside its split queue (PD-700): a node that missed
            // a merge keeps the subsumed range, which blocks the range that took its keys
            // (PD-776, seed 0x27).
            if pump % GC_PUMPS == 0 {
                self.collect_replica_garbage();
            }
            let stores = lock(&self.stores).clone();
            // The same ranges everywhere (splits and merges, PD-547), each at one position.
            let mut layouts = stores.values().map(|s| {
                let mut d = s.descriptors();
                d.sort_by_key(|d| d.range_id);
                d
            });
            let layout = layouts.next().unwrap_or_default();
            let same_layout = layouts.all(|l| l == layout);
            let settled = same_layout
                && layout.iter().all(|d| {
                    let range = d.range_id;
                    let mut states = stores.values().map(|s| s.applied_state(range));
                    let first = states.next();
                    self.leader(range).is_some() && states.all(|s| Some(s) == first)
                });
            if settled && stores.len() == self.voters.len() {
                let mut data = stores.values().map(|s| user_keys(s));
                if let Some(expected) = data.next().transpose()? {
                    for other in data {
                        if other? != expected {
                            return Err("replicas at the same log positions hold different \
                                        data"
                                .into());
                        }
                    }
                }
                return Ok(());
            }
            drop(stores);
            self.pump();
        }
        Err(format!(
            "the replicas did not converge in {LEAD_PUMPS} pumps:{}",
            self.unsettled()
        ))
    }
}

/// Reads every key of `engine`, replicated or not.
fn read_everything(engine: &LsmEngine) -> Result<(), StorageError> {
    let mut it = engine.iterator(None)?;
    it.seek_to_first()?;
    while it.valid() {
        it.next()?;
    }
    Ok(())
}

fn read_file(fs: &SimFileSystem, path: &Path) -> io::Result<Vec<u8>> {
    let file = fs.open(path, OpenMode::Read)?;
    let mut bytes = vec![0; usize::try_from(file.size()?).map_err(io::Error::other)?];
    file.read_exact_at(&mut bytes, 0)?;
    Ok(bytes)
}

/// Whether the SST `bytes` opens, reads up to replicated system data (`0x02`) or further, and
/// fails there: exactly one damaged block, past every range-id-local key.
fn only_replicated_data_lost(bytes: &[u8]) -> bool {
    let file = Box::new(MemFile::from_bytes(bytes.to_vec()));
    // The engine's own reader options: a filter it would load is checked too.
    let options = SstReaderOptions {
        block_cache: None,
        ..mvcc_filter_options(EngineOptions::default()).reader
    };
    let Ok(reader) = SstReader::open(file, options) else {
        return false;
    };
    let mut it = reader.new_iterator();
    let mut past_local = false;
    let mut step = it.seek_to_first();
    while step.is_ok() && it.valid() {
        past_local = it.key().first().is_some_and(|b| *b >= 0x02);
        step = it.next();
    }
    past_local && step.is_err_and(|e| e.is_corruption())
}

/// Pumps between two replica GC passes while converging (`placement`).
const GC_PUMPS: u64 = 20;

impl Cluster {
    /// One replica GC pass on every node that is up (PD-700), against the applied descriptors
    /// of the ranges' replicas ([`Cluster::current_descriptors`]: committed states only, the
    /// newest the nodes know of). The workload also runs it between its steps.
    pub fn collect_replica_garbage(&self) {
        let layout = self.current_descriptors();
        let doomed = lock(&self.doomed).clone();
        let stores: Vec<(u64, Arc<RaftStore>)> = lock(&self.stores)
            .iter()
            .filter(|(id, _)| !doomed.contains(id))
            .map(|(id, s)| (*id, Arc::clone(s)))
            .collect();
        for (id, store) in stores {
            let done = store.collect_replica_garbage(&layout);
            for (range, _) in &done {
                self.record(8, id, *range);
            }
            lock(&self.stats).replicas_collected += done.len() as u64;
        }
    }

    /// [`Cluster::converge`] when replicas move (`placement`): every range of the newest
    /// layout has a leader, each of its members holds its descriptor at one applied position
    /// and the same user data of its span; a node outside it may keep a stale replica it was
    /// removed from without learning it (replica GC's work, not checked).
    fn converge_members(&self) -> Result<(), String> {
        for pump in 0..LEAD_PUMPS {
            if pump % GC_PUMPS == 0 {
                self.collect_replica_garbage();
            }
            let stores = lock(&self.stores).clone();
            let layout = self.current_descriptors();
            let settled = stores.len() == self.voters.len()
                && layout.iter().all(|d| {
                    let members: Vec<&Arc<RaftStore>> = d
                        .replicas
                        .iter()
                        .filter_map(|r| stores.get(&r.node_id))
                        .collect();
                    let first = members.first().map(|s| s.applied_state(d.range_id));
                    self.leader(d.range_id).is_some()
                        && members.len() == d.replicas.len()
                        && members.iter().all(|s| {
                            s.descriptor(d.range_id).as_ref() == Some(d)
                                && Some(s.applied_state(d.range_id)) == first
                        })
                });
            if settled {
                for d in &layout {
                    let mut data = d
                        .replicas
                        .iter()
                        .filter_map(|r| stores.get(&r.node_id))
                        .map(|s| span_keys(s, d));
                    if let Some(expected) = data.next().transpose()? {
                        for other in data {
                            if other? != expected {
                                return Err(format!(
                                    "range {}: members at one position hold different data",
                                    d.range_id
                                ));
                            }
                        }
                    }
                }
                return Ok(());
            }
            drop(stores);
            self.pump();
        }
        Err(format!(
            "the replicas did not converge in {LEAD_PUMPS} pumps:{}",
            self.unsettled()
        ))
    }

    /// What did not settle, for the failure report of a convergence check.
    fn unsettled(&self) -> String {
        let stores = lock(&self.stores).clone();
        let mut why = String::new();
        for d in self.current_descriptors() {
            let _ = std::fmt::Write::write_fmt(
                &mut why,
                format_args!(
                    "
  range {} gen {} replicas {:?} leader {:?}:",
                    d.range_id,
                    d.generation,
                    d.replicas.iter().map(|r| r.node_id).collect::<Vec<_>>(),
                    self.leader(d.range_id).map(|(n, _)| n)
                ),
            );
            for (id, s) in &stores {
                let _ = std::fmt::Write::write_fmt(
                    &mut why,
                    format_args!(
                        " n{id}: gen {:?} applied {} term {} uninit {} healthy {} m {:?};",
                        s.descriptor(d.range_id).map(|x| x.generation),
                        s.applied_state(d.range_id).applied_index,
                        s.applied_state(d.range_id).applied_term,
                        s.is_uninitialized(d.range_id),
                        s.is_healthy(d.range_id),
                        s.membership(d.range_id).map(|m| (m.voters, m.learners))
                    ),
                );
            }
        }
        for (id, s) in &stores {
            let _ = std::fmt::Write::write_fmt(
                &mut why,
                format_args!(
                    "
  node {id} holds {:?}",
                    s.descriptors()
                        .iter()
                        .map(|d| (d.range_id, d.generation, d.start.clone(), d.end.clone()))
                        .collect::<Vec<_>>()
                ),
            );
        }
        let _ = std::fmt::Write::write_fmt(
            &mut why,
            format_args!(
                "
  layout {:?}",
                self.current_descriptors()
                    .iter()
                    .map(|d| (d.range_id, d.start.clone(), d.end.clone()))
                    .collect::<Vec<_>>()
            ),
        );
        why
    }
}

/// The user keys of `store` in the span of `d`.
fn span_keys(store: &RaftStore, d: &RangeDescriptor) -> Result<super::store::KeyValues, String> {
    let [_, _, (start, end)] = d.spans().map_err(|e| e.to_string())?;
    Ok(user_keys(store)?
        .into_iter()
        .filter(|(k, _)| *k >= start && *k < end)
        .collect())
}

/// Where a proposal or a request between nodes can end without an answer.
const LOST_OUTCOMES: &[&str] = &[
    "txn.commit1pc.after_propose",
    "txn.pc.before_staging",
    "txn.pc.after_staging",
    "txn.pc.before_prove",
    "txn.pc.after_prove",
    "txn.rollback.before_range",
];
/// Chance that it does, at each hit.
const LOST_PER_MILLE: u64 = 30;

/// The fault hook of a cluster (module docs, "Fault points").
struct Hook(Arc<Cluster>);

impl FaultHook for Hook {
    fn hit(&self, point: &'static str, node: u64) -> FaultAction {
        let cluster = &self.0;
        let hits = {
            let mut hits = lock(&cluster.hits);
            let n = hits.entry(point).or_default();
            *n += 1;
            *n
        };
        let fire = lock(&cluster.armed)
            .as_ref()
            .is_some_and(|a| a.point == point && a.k == hits);
        let Some(disk) = cluster.disks.get(&node).filter(|_| fire) else {
            let lost = LOST_OUTCOMES.contains(&point)
                && !cluster.calm.load(Ordering::Relaxed)
                && lock(&cluster.losing)
                    .as_ref()
                    .is_some_and(|rng| rng.chance(LOST_PER_MILLE));
            return if lost {
                FaultAction::Crash
            } else {
                FaultAction::Continue
            };
        };
        *lock(&cluster.armed) = None;
        disk.halt_after_ops(0);
        lock(&cluster.doomed).insert(node);
        lock(&cluster.stats).fault_crashes += 1;
        cluster.record(7, node, hits);
        FaultAction::Crash
    }
}
