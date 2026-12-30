// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Multi-range list-append workload on the [`cluster`](super::cluster) harness (PD-446 (a),
//! PD-490; prepares AC-TXN-002 and TC-TXN-004; FR-TXN-001/002, FR-REP-001).
//!
//! # Workload
//! `ranges` ranges of a static pre-split over `nodes` nodes, `keys` list keys per range. Each
//! step picks a range at random and runs one transaction of 1 to 3 operations on its keys
//! (append a unique element, or read the list) through the single-range coordinator of that
//! range (`TxnCoordinator::new(Arc<dyn Replica>)` over the [`RaftReplica`] of the node that
//! serves the range). The ranges' transactions interleave step by step, and every proposal
//! pumps the whole cluster, so the Raft traffic of all ranges, their elections and their faults
//! run together. A coordinator lives on its range's leader; when that node stops serving the
//! range (leader change, crash) the next transaction opens a fresh coordinator on the new
//! leader, with an HLC on the shared virtual clock that has moved past every timestamp the old
//! one gave out.
//!
//! shortcut: transactions run one after the other (no two open at once), so intent waits only
//! meet orphans of crashed or failed attempts; concurrent clients need the non-blocking
//! scheduler of `register.rs` (PD-504).
//!
//! # Cross-range transactions (`cross_range`; FR-TXN-004, TC-TXN-004, AC-TXN-002, PD-504)
//! A share of the plans also touches a key of another range. Every transaction of such a run
//! goes through **one** coordinator over all ranges (`TxnCoordinator::with_router`, a
//! `StaticRouter` over the pre-split's descriptors, each range's evaluator over the
//! [`RaftReplica`] of the node serving it): a plan over two ranges commits with parallel
//! commit. The coordinator runs on a gateway node (the one serving range 1 when it was opened,
//! its `TxnConfig::fault_node`) with one HLC for the whole run, and is reopened whenever a
//! range's leader changed or a node restarted (its registry is lost: what it left is decided
//! by status recovery). The fault points of `rustegon_txn::FAULT_POINTS` join the armed ones,
//! a crash there taking the gateway down; Elle then checks the whole history at once instead of
//! per range.
//!
//! # Splits and merges (`split_merge`; TC-SHD-001…004, PD-547)
//! The ranges split and merge while the transactions run (cross-range mode, so every
//! transaction goes through one coordinator): keys are document keys of the `D` family, a
//! split cuts a range at one of them (`RaftStore::split_range`, new range ids from 1000 on, as
//! the split queue of lane ST would allocate them), a merge joins a range with its left
//! neighbour (`RaftStore::merge_ranges`, after moving the right range's leadership to the
//! left range's leader; the harness runs without leases). The coordinator routes through a [`DynamicRouter`] over the most advanced
//! layout of the nodes, so a transaction open across a split or merge meets `RGN-3003` and is
//! routed again. A merge interrupted after its freeze (a crash, a lease lost) is completed at
//! a later step (roll forward), at the latest before the final reads. With faults the fault
//! points of splits and merges (`rustegon_cluster::SPLIT_FAULT_POINTS`) join the armed ones.
//!
//! # Replica moves (`rebalance`; FR-SHD-003, PD-670, PD-671)
//! The split/merge workload on 4 nodes whose ranges split off also change replicas at random
//! steps on the range's leader (`RaftStore::remove_replica`, and `move_replica`: a learner, then
//! one joint change, ADR-051): a range on all 4 nodes loses one, a range on 3 moves a voter to the
//! fourth node (created there for its leader's message, filled by a snapshot), a learner left
//! by an interrupted move is removed. Merges of ranges on different replicas are refused
//! before any freeze (counted as failed admin steps). The convergence and leftover checks
//! compare each range on its members only.
//!
//! # Deferred resolution and record GC (`cross_range`; PD-640, PD-641)
//! The global coordinator acknowledges a parallel commit once its record is durably
//! `COMMITTED` and queues its intent resolution (`TxnConfig::deferred_resolution`); after an
//! acknowledged commit the queue is drained with a seeded chance (a background drainer that
//! lags behind), so later transactions often meet intents only the record resolves, and a
//! reopened coordinator loses what was queued. After the final reads the run collects the
//! transaction records and dead intents (`TxnCoordinator::collect_txn_records`) past the
//! liveness timeout and checks that **no record and no intent is left** on any replica.
//! Between steps the running coordinator now and then publishes closed timestamps, as `rustegond`
//! does: past the liveness timeout that settles its own commits of unknown outcome (PD-825,
//! counted in `MultiRangeStats::settled`), and the histories check that it settled them right.
//!
//! # Epoch leases (`epoch_leases`; ADR-045, PD-736, PD-740)
//! The nodes run leases on their own reading of the workload's clock (offsets up to 16 ms,
//! bound 20 ms; every pump advances it by 1 ms) and epoch leases over a liveness table that
//! stands for range 1's records (PD-682's model, `store::liveness_step`): every pump, each
//! node that is up, not doomed and not cut off on the minority side heartbeats into it and
//! runs the epoch increments its store asked for. Range 1 keeps v1 leases (it holds the
//! liveness keys); the others, split-off ones included, run epoch leases, so replica moves,
//! replica GC, merges and leader transfers all meet them. Half of the partitions also stall
//! the cut-off nodes, and a stalled node that still holds a range another node serves must
//! refuse a read (the harness's deposed-holder probe, `cluster.rs` "Stalls").
//!
//! shortcut: the global coordinator and its evaluators keep one HLC on the workload's clock
//! (a gateway at offset 0), so the probe reads through the deposed store, not through a
//! coordinator of its own; upgrade per PD-740 if a coordinator-level probe is wanted.
//!
//! # Faults (`faults`)
//! The network nemeses and leader transfers of the harness; between steps, a seeded power loss
//! and restart of a random node; and one armed fault point (`crash_point`, or one of
//! `rustegon_cluster::FAULT_POINTS` at a seeded hit count) that crashes the node hitting it.
//!
//! # Recording (Elle list-append)
//! One history transaction per attempt, on one logical clock ticking at every begin and
//! acknowledgement: `Ok` when `commit` returned; `Fail` when the attempt ended before its
//! commit proposal, or the commit was a definite abort (conflict, abort, deadlock, timeout,
//! write too old, too large); `Info` for any other commit error (the commit may have been
//! logged, `RGN-2006` and the like).
//!
//! # Checks
//! - The replicas converge: once calm, every replica of every range reaches the same applied
//!   position and all nodes hold the same user data.
//! - A final read of every key on each range's leader, recorded as a committed transaction
//!   after all others.
//! - **Per range** (with `cross_range`: over all ranges at once), the history of its keys
//!   passes the Elle checker at the models of the isolation level (`register::models`: strict
//!   serializable at SERIALIZABLE).
//! - **No lost or phantom write**, per key: the final list holds every acknowledged append, no
//!   failed append, nothing that was never appended, no element twice.
//! - With `cross_range`: no transaction record and no intent left once record GC ran past the
//!   liveness timeout (records and intents do not accumulate, PD-641).
//! - With `schema_changes`: the two-version invariant of the schema leases (ADR-046, ADR-047,
//!   [`super::schema`]).

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::{self, Write as _},
    sync::Arc,
    time::Duration,
};

use rustegon_cluster::{
    FAULT_POINTS, SPLIT_FAULT_POINTS,
    raft_replica::{PumpWaiter, RaftReplica},
    range_desc::{FIRST_RANGE_ID, MetaReader, RangeDescriptor},
};
use rustegon_doc::{
    keyspace::{ShardHash, document_key},
    value::Value as DocValue,
};
use rustegon_mvcc::{Hlc, Replica};
use rustegon_txn::{
    DynamicRouter, Isolation, RangeEvaluator, RangeLayout, StaticRouter, TxnConfig, TxnCoordinator,
    TxnError, TxnOptions,
};

use super::{
    clock::SimClock,
    cluster::{Cluster, ClusterConfig, ClusterStats, range_key},
    isolation_name, models,
    rng::{SimRng, mix},
    schema::{SchemaSim, decode_version, schema_key},
};
use crate::{
    CrashMode,
    checker::{self, CheckOptions, History, Op, Outcome, Txn, Value},
};

/// Steps that are schema changes, per mille (`schema_changes`).
const DDL_PER_MILLE: u64 = 100;

/// Virtual start time: 2026-01-01T00:00:00Z.
const START: Duration = Duration::from_hours(490_896);
/// Base clock tick per reading (`clock.rs`).
const TICK: Duration = Duration::from_micros(10);
/// `txn.liveness_timeout`: an orphan intent of a crashed attempt expires after a few stalled
/// clock readings (`clock.rs`).
const LIVENESS: Duration = Duration::from_millis(50);
/// Clock advance per reading past the free readings of a step (`clock.rs`).
const STALL_TICK: Duration = Duration::from_millis(10);
/// Chance, per mille and per step, of a power loss and restart of a random node.
const RESTART_PER_MILLE: u64 = 15;
/// Chance, per mille and per step, of a flipped bit (`bit_flips`).
const BIT_FLIP_PER_MILLE: u64 = 40;
/// Chance, per mille, that a plan touches another range (`cross_range`).
const CROSS_PER_MILLE: u64 = 150;
/// Largest hit count a seeded fault-point crash is armed at.
const MAX_ARMED_HIT: u64 = 60;
/// Attempts of the final read of a range.
const FINAL_READ_ATTEMPTS: u32 = 20;
/// Pumps at the start of every step of a split-merge run.
const STEP_PUMPS: u32 = 5;
/// Pumps between two attempts of the final read.
const FINAL_READ_PUMPS: u32 = 50;
/// Chance, per mille and per step, of a split or a merge (`split_merge`).
const ADMIN_PER_MILLE: u64 = 120;
/// Chance, per mille, that a multi-operation transaction has a split or merge in its middle.
const MID_PER_MILLE: u64 = 200;
/// First id of a range made by a split (above every pre-split id).
const FIRST_SPLIT_RANGE_ID: u64 = 1000;
/// Pumps a split or merge may wait for replicas or a lease move.
const ADMIN_PUMPS: usize = 3000;
/// Chance (per mille) that the deferred resolutions are drained after an acknowledged commit.
const DRAIN_PER_MILLE: u64 = 500;
/// Chance per step that the global coordinator publishes closed timestamps.
const CLOSE_PER_MILLE: u64 = 200;

/// Parameters of one run.
#[derive(Debug, Clone, PartialEq, Eq)]
// One switch per workload variant (CLI flags).
#[allow(clippy::struct_excessive_bools)]
pub struct MultiRangeConfig {
    /// Seed of every random choice of the run.
    pub seed: u64,
    /// Isolation level of every transaction.
    pub isolation: Isolation,
    /// Nodes (3 to 5).
    pub nodes: u64,
    /// Ranges of the pre-split.
    pub ranges: u64,
    /// List keys per range.
    pub keys: u64,
    /// Planned transactions.
    pub txns: usize,
    /// Network faults, leader transfers, node restarts and a fault-point crash.
    pub faults: bool,
    /// Plans that touch two ranges (module docs).
    pub cross_range: bool,
    /// The fault point to arm and its hit count; `None`: seeded among
    /// `rustegon_cluster::FAULT_POINTS` (with faults only).
    pub crash_point: Option<(String, u64)>,
    /// Ranges split and merge during the run (module docs; implies `cross_range`).
    pub split_merge: bool,
    /// Replicas of the ranges split off move between nodes too (module docs, "Replica
    /// moves"; implies `split_merge`).
    pub rebalance: bool,
    /// The nodes run epoch leases over a liveness table (module docs, "Epoch leases";
    /// ADR-045, PD-740).
    pub epoch_leases: bool,
    /// Two gateways with schema lease caches and schema changes during the run
    /// ([`super::schema`]; implies `cross_range`).
    pub schema_changes: bool,
    /// Bits flip in the SSTs of one node, chosen by the seed (NFR-REL-003, ADR-052): the
    /// others keep a healthy copy, as nothing repairs a range whose every copy is damaged.
    pub bit_flips: bool,
    /// A lost schema drain is waited out (`false` only in the checker's negative control).
    pub schema_drain_waits: bool,
}

impl MultiRangeConfig {
    /// The defaults for `seed`: 3 nodes, 4 ranges, 3 keys per range, 120 transactions.
    #[must_use]
    pub fn new(seed: u64, isolation: Isolation, faults: bool) -> Self {
        Self {
            seed,
            isolation,
            nodes: 3,
            ranges: 4,
            keys: 3,
            txns: 120,
            faults,
            cross_range: false,
            crash_point: None,
            split_merge: false,
            rebalance: false,
            epoch_leases: false,
            schema_changes: false,
            bit_flips: false,
            schema_drain_waits: true,
        }
    }

    /// The defaults of the schema-change workload ([`super::schema`]): the multi-range
    /// workload across ranges with two gateways and schema changes, 150 transactions.
    #[must_use]
    pub fn schema_changes(seed: u64, isolation: Isolation, faults: bool) -> Self {
        Self {
            txns: 150,
            cross_range: true,
            schema_changes: true,
            ..Self::new(seed, isolation, faults)
        }
    }

    /// The defaults of the rebalance workload (module docs, "Replica moves"): the split/merge
    /// workload on 4 nodes, 3 voters wanted per range split off.
    #[must_use]
    pub fn rebalance(seed: u64, isolation: Isolation, faults: bool) -> Self {
        Self {
            nodes: 4,
            rebalance: true,
            ..Self::split_merge(seed, isolation, faults)
        }
    }

    /// The defaults of the split/merge workload (module docs): 3 nodes, 3 ranges, 6 keys per
    /// range, 150 transactions, across ranges.
    #[must_use]
    pub fn split_merge(seed: u64, isolation: Isolation, faults: bool) -> Self {
        Self {
            ranges: 3,
            keys: 6,
            txns: 150,
            cross_range: true,
            split_merge: true,
            ..Self::new(seed, isolation, faults)
        }
    }

    /// The CLI workload name.
    #[must_use]
    pub fn workload_name(&self) -> &'static str {
        if self.schema_changes {
            return if self.faults {
                "schema-changes-faults"
            } else {
                "schema-changes"
            };
        }
        if self.rebalance {
            return if self.faults {
                "rebalance-faults"
            } else {
                "rebalance"
            };
        }
        if self.split_merge {
            return if self.faults {
                "split-merge-faults"
            } else {
                "split-merge"
            };
        }
        if self.faults {
            "multi-range-faults"
        } else {
            "multi-range"
        }
    }

    /// The command that reruns this configuration.
    #[must_use]
    pub fn reproduce(&self) -> String {
        let mut cmd = format!(
            "cargo run -p rustegon-sim -- --workload {} --isolation {} --seed {:#x} --nodes {} \
             --ranges {} --keys {} --txns {}",
            self.workload_name(),
            isolation_name(self.isolation),
            self.seed,
            self.nodes,
            self.ranges,
            self.keys,
            self.txns
        );
        if self.cross_range && !self.split_merge && !self.schema_changes {
            cmd.push_str(" --cross-range");
        }
        if let Some((point, k)) = &self.crash_point {
            let _ = write!(cmd, " --crash-point {point}:{k}");
        }
        if self.epoch_leases {
            cmd.push_str(" --epoch-leases");
        }
        cmd
    }
}

/// Counters of a run.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MultiRangeStats {
    /// Attempts acknowledged.
    pub committed: u64,
    /// Attempts definitely not committed.
    pub failed: u64,
    /// Attempts of unknown outcome.
    pub info: u64,
    /// Cross-range plans acknowledged (parallel commits).
    pub cross_range_committed: u64,
    /// Deferred intent resolutions drained (PD-640).
    pub deferred_resolved: u64,
    /// Transactions left unfinished that a coordinator still running settled (PD-825).
    pub settled: u64,
    /// Transaction records deleted by the final record GC (PD-641).
    pub records_collected: u64,
    /// Coordinators opened on a new leader of their range.
    pub leader_changes: u64,
    /// Splits applied (`split_merge`).
    pub splits: u64,
    /// Merges applied (`split_merge`).
    pub merges: u64,
    /// Splits and merges refused or interrupted (leases moving, replicas behind, crashes).
    pub admin_failed: u64,
    /// Meta1 entries the final re-assertion wrote: updates lost to faults (PD-540 (d)).
    pub meta1_reasserted: u64,
    /// Replica changes applied (`rebalance`): adds, removals, moves.
    pub replica_changes: u64,
    /// Schema changes acknowledged (`schema_changes`).
    pub schema_changes: u64,
    /// Transactions checked against the schema versions (`schema_changes`).
    pub schema_checked: u64,
    /// The harness counters.
    pub cluster: ClusterStats,
}

impl MultiRangeStats {
    /// Adds `other` (totals over seeds).
    pub fn add(&mut self, other: &Self) {
        self.committed += other.committed;
        self.failed += other.failed;
        self.info += other.info;
        self.cross_range_committed += other.cross_range_committed;
        self.deferred_resolved += other.deferred_resolved;
        self.settled += other.settled;
        self.records_collected += other.records_collected;
        self.leader_changes += other.leader_changes;
        self.splits += other.splits;
        self.meta1_reasserted += other.meta1_reasserted;
        self.replica_changes += other.replica_changes;
        self.merges += other.merges;
        self.admin_failed += other.admin_failed;
        self.schema_changes += other.schema_changes;
        self.schema_checked += other.schema_checked;
        let (a, b) = (&mut self.cluster, &other.cluster);
        a.pumps += b.pumps;
        a.delivered += b.delivered;
        a.lost += b.lost;
        a.delayed += b.delayed;
        a.partitions += b.partitions;
        a.transfers += b.transfers;
        a.restarts += b.restarts;
        a.fault_crashes += b.fault_crashes;
        a.damaged_blocks += b.damaged_blocks;
        a.rebuilt += b.rebuilt;
        a.stuck_steps += b.stuck_steps;
        a.replicas_collected += b.replicas_collected;
        a.stalls += b.stalls;
        a.deposed_probes += b.deposed_probes;
        a.epoch_increments += b.epoch_increments;
        a.epoch_leased_ranges += b.epoch_leased_ranges;
        a.v1_leased_ranges += b.v1_leased_ranges;
    }
}

/// What a passing run reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiRangeReport {
    /// The counters.
    pub stats: MultiRangeStats,
    /// Digest of the event trace (the determinism self-test compares it).
    pub digest: u64,
    /// Hits of every fault point, by name.
    pub fault_hits: BTreeMap<&'static str, u64>,
    /// The recorded history.
    pub history: History,
}

/// A failed run: the seed, what failed and how to reproduce it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiRangeFailure {
    /// The seed.
    pub seed: u64,
    /// What failed.
    pub what: String,
    /// The command that reproduces it.
    pub reproduce: String,
}

impl fmt::Display for MultiRangeFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "seed {:#x}: {}\n  reproduce: {}",
            self.seed, self.what, self.reproduce
        )
    }
}

impl std::error::Error for MultiRangeFailure {}

/// The coordinator of a range and the node it runs on.
struct Coord {
    node: u64,
    co: TxnCoordinator,
}

/// The coordinator over every range and the nodes serving them when it was opened.
struct Global {
    leaders: Vec<(u64, u64)>,
    co: TxnCoordinator,
    /// The second gateway (`schema_changes`): the same router, its own HLC and cache.
    co_b: Option<TxnCoordinator>,
}

/// One planned operation: append to (or read) key `n` of `range`.
#[derive(Clone, Copy)]
struct Step {
    range: u64,
    n: u64,
    append: bool,
}

struct Driver {
    config: MultiRangeConfig,
    cluster: Arc<Cluster>,
    clock: Arc<SimClock>,
    txn_config: TxnConfig,
    /// Plans.
    rng: SimRng,
    /// Node restarts and the armed fault point.
    faults: SimRng,
    /// Splits and merges.
    admin: SimRng,
    /// Drains of the deferred resolutions.
    drain: SimRng,
    /// Decides when closed timestamps are published; a stream of its own.
    closer: SimRng,
    /// Id of the next range a split makes.
    next_range_id: u64,
    coords: BTreeMap<u64, Coord>,
    /// The coordinator over every range (`cross_range`, module docs).
    global: Option<Global>,
    /// The HLC of every global coordinator of the run.
    hlc: Arc<Hlc>,
    /// The schema side of a `schema_changes` run.
    schema: Option<SchemaSim>,
    coordinators_opened: u64,
    history: Vec<Txn>,
    /// Logical clock of the history intervals.
    now: u64,
    next_value: Value,
    stats: MultiRangeStats,
}

/// Elle key of key `n` of `range`.
fn elle_key(keys: u64, range: u64, n: u64) -> u64 {
    (range - 1) * keys + n
}

fn decode_list(bytes: Option<&[u8]>) -> Result<Vec<Value>, String> {
    let bytes = bytes.unwrap_or_default();
    if !bytes.len().is_multiple_of(8) {
        return Err(format!("a list of {} bytes", bytes.len()));
    }
    Ok(bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|c| u64::from_be_bytes(*c))
        .collect())
}

fn encode_list(list: &[Value]) -> Vec<u8> {
    list.iter().flat_map(|v| v.to_be_bytes()).collect()
}

/// Whether a commit error means the transaction definitely did not commit.
fn definite_abort(e: &TxnError) -> bool {
    matches!(
        e,
        TxnError::Conflict(_)
            | TxnError::Aborted { .. }
            | TxnError::Deadlock
            | TxnError::Timeout { .. }
            | TxnError::TooLarge { .. }
            | TxnError::WriteTooOld { .. }
    )
}

impl Driver {
    fn new(config: MultiRangeConfig) -> Result<Self, String> {
        let clock = Arc::new(SimClock::new(START, TICK, STALL_TICK));
        let cluster_config = ClusterConfig {
            seed: config.seed,
            nodes: config.nodes,
            ranges: config.ranges,
            faults: config.faults,
            placement: config.rebalance,
            bit_flips: config.bit_flips,
        };
        let cluster = if config.epoch_leases {
            Cluster::with_epoch_leases(cluster_config, Arc::clone(&clock))
        } else {
            Cluster::new(cluster_config)
        }
        .map_err(|e| format!("cluster start: {e}"))?;
        let faults = SimRng::new(mix(config.seed ^ 0x6661_756c));
        if config.faults || config.crash_point.is_some() {
            if let Some((point, k)) = &config.crash_point {
                cluster.arm(point, *k);
            } else {
                // With cross-range transactions, the transaction layer's points too.
                let txn_points = if config.cross_range {
                    rustegon_txn::FAULT_POINTS
                } else {
                    &[]
                };
                let split_points = if config.split_merge {
                    SPLIT_FAULT_POINTS
                } else {
                    &[]
                };
                let all: Vec<&str> = FAULT_POINTS
                    .iter()
                    .chain(txn_points)
                    .chain(split_points)
                    .copied()
                    .collect();
                let point = all[faults.index(all.len())];
                cluster.arm(point, 1 + faults.below(MAX_ARMED_HIT));
            }
        }
        if config.faults && config.cross_range {
            cluster.lose_outcomes(SimRng::new(mix(config.seed ^ 0x6c6f_7374)));
        }
        let mut driver = Self {
            rng: SimRng::new(mix(config.seed)),
            faults,
            admin: SimRng::new(mix(config.seed ^ 0x7370_6c69)),
            drain: SimRng::new(mix(config.seed ^ 0x6472_6169)),
            closer: SimRng::new(mix(config.seed ^ 0x636c_6f73)),
            next_range_id: FIRST_SPLIT_RANGE_ID,
            cluster,
            hlc: Arc::new(Hlc::new(clock.clone())),
            schema: None,
            clock,
            txn_config: TxnConfig {
                liveness_timeout: LIVENESS,
                heartbeat_interval: LIVENESS / 5,
                // Waits spin on the virtual clock (`register.rs`, `WAIT_SLICE`).
                wait_slice: Duration::ZERO,
                // One coordinator over every range: its parallel commits defer their
                // resolution (module docs).
                deferred_resolution: config.cross_range,
                ..TxnConfig::default()
            },
            config,
            coords: BTreeMap::new(),
            global: None,
            coordinators_opened: 0,
            history: Vec::new(),
            now: 0,
            next_value: 0,
            stats: MultiRangeStats::default(),
        };
        if driver.config.schema_changes {
            driver.schema = Some(SchemaSim::new(
                driver.config.seed,
                Arc::clone(&driver.hlc),
                &driver.clock,
                driver.config.schema_drain_waits,
            ));
        }
        Ok(driver)
    }

    fn tick(&mut self) -> u64 {
        self.now += 1;
        self.now
    }

    /// Restarts `node` after a power loss in a seeded mode; its coordinators go first.
    fn restart(&mut self, node: u64) -> Result<(), String> {
        self.coords.retain(|_, c| c.node != node);
        // It may hold a replica of that node.
        self.global = None;
        let seed = self.faults.next();
        let mode = CrashMode::ALL[self.faults.index(CrashMode::ALL.len())];
        self.cluster.restart(node, seed, mode)
    }

    /// The coordinator of `range` on the node serving it, opened there if needed.
    fn coordinator(&mut self, range: u64) -> Result<&Coord, String> {
        let stale = self
            .coords
            .get(&range)
            .is_some_and(|c| !self.cluster.serves(c.node, range));
        if stale {
            self.coords.remove(&range);
            self.stats.leader_changes += 1;
        }
        if !self.coords.contains_key(&range) {
            let (node, store) = self.cluster.wait_leader(range)?;
            let pump = Arc::clone(&self.cluster);
            // A proposal waits for its majority by running the cluster.
            let replica =
                RaftReplica::new(store, range, None).with_idle(Arc::new(move || pump.pump()));
            // A fresh HLC, as after a coordinator move: the virtual clock only moves forward,
            // so its timestamps are above every one the old coordinator gave out. Under epoch
            // leases the coordinator runs on its node's HLC (its clock offset included).
            let hlc = self
                .cluster
                .hlc(node)
                .unwrap_or_else(|| Arc::new(Hlc::new(self.clock.clone())));
            self.coordinators_opened += 1;
            let co = TxnCoordinator::new(
                Arc::new(replica),
                hlc,
                self.clock.clone(),
                Arc::new(SimRng::new(
                    mix(self.config.seed ^ self.coordinators_opened),
                )),
                self.txn_config.clone(),
            );
            self.cluster.record_event(range, node);
            self.coords.insert(range, Coord { node, co });
        }
        self.coords
            .get(&range)
            .ok_or_else(|| format!("range {range}: no coordinator"))
    }

    fn plan(&self, range: u64) -> Vec<Step> {
        let ops = 1 + self.rng.below(3);
        let mut plan: Vec<Step> = (0..ops)
            .map(|_| Step {
                range,
                n: self.rng.below(self.config.keys),
                append: self.rng.chance(600),
            })
            .collect();
        if self.config.cross_range && self.config.ranges > 1 && self.rng.chance(CROSS_PER_MILLE) {
            let other = 1 + (range + self.rng.below(self.config.ranges - 1)) % self.config.ranges;
            plan.push(Step {
                range: other,
                n: self.rng.below(self.config.keys),
                append: true,
            });
        }
        plan
    }

    /// The coordinator over every range (module docs), opened on the current leaders if
    /// needed.
    fn global(&mut self) -> Result<TxnCoordinator, String> {
        let stale = self.global.as_ref().is_some_and(|g| {
            g.leaders
                .iter()
                .any(|(range, node)| !self.cluster.serves(*node, *range))
                // With splits and merges, also a new range or a leader moved since.
                || (self.config.split_merge && g.leaders != self.current_leaders())
        });
        if stale {
            self.global = None;
            self.stats.leader_changes += 1;
        }
        if let Some(g) = &self.global {
            return Ok(g.co.clone());
        }
        if self.config.split_merge {
            return self.global_dynamic();
        }
        let descriptors = self
            .cluster
            .descriptors()
            .map_err(|e| format!("descriptors: {e}"))?;
        let mut leaders = Vec::new();
        let mut ranges = Vec::new();
        for d in descriptors {
            let (node, store) = self.cluster.wait_leader(d.range_id)?;
            let pump = Arc::clone(&self.cluster);
            let replica =
                RaftReplica::new(store, d.range_id, None).with_idle(Arc::new(move || pump.pump()));
            let range = RangeEvaluator::new(
                Arc::new(replica),
                Arc::clone(&self.hlc),
                self.txn_config.ts_cache_capacity,
            );
            self.cluster.record_event(d.range_id, node);
            leaders.push((d.range_id, node));
            ranges.push((d.start, Arc::new(range)));
        }
        let router = Arc::new(StaticRouter::new(ranges).map_err(|e| format!("router: {e}"))?);
        Ok(self.open_global(leaders, &router))
    }

    /// The coordinator over every range of a run that splits and merges (module docs): a
    /// [`DynamicRouter`] over [`SimLayout`].
    fn global_dynamic(&mut self) -> Result<TxnCoordinator, String> {
        // A range of the snapshot may be merged away while its leader is awaited (the merge
        // applies during the pumps): then a new snapshot (seed 0x162 waited for it for good).
        let mut leaders = Vec::new();
        'snapshot: for _ in 0..FINAL_READ_ATTEMPTS {
            leaders.clear();
            for d in self.cluster.current_descriptors() {
                let Some((node, _)) = self.cluster.wait_leader_or_gone(d.range_id)? else {
                    continue 'snapshot;
                };
                self.cluster.record_event(d.range_id, node);
                leaders.push((d.range_id, node));
            }
            break;
        }
        let layout = SimLayout(Arc::clone(&self.cluster));
        let router = DynamicRouter::new(
            Arc::new(layout),
            Arc::clone(&self.hlc),
            self.txn_config.ts_cache_capacity,
        )
        .map_err(|e| format!("router: {e}"))?;
        Ok(self.open_global(leaders, &Arc::new(router)))
    }

    /// The global coordinator over `router` (and, with `schema_changes`, the second gateway
    /// over the same router, its own HLC and cache).
    fn open_global<R: rustegon_txn::RangeRouter + 'static>(
        &mut self,
        leaders: Vec<(u64, u64)>,
        router: &Arc<R>,
    ) -> TxnCoordinator {
        let config = TxnConfig {
            fault_node: leaders.first().map_or(0, |(_, node)| *node),
            ..self.txn_config.clone()
        };
        let mut open = |hlc: Arc<Hlc>| {
            self.coordinators_opened += 1;
            TxnCoordinator::with_router(
                Arc::clone(router) as Arc<dyn rustegon_txn::RangeRouter>,
                hlc,
                self.clock.clone(),
                Arc::new(SimRng::new(
                    mix(self.config.seed ^ self.coordinators_opened),
                )),
                config.clone(),
            )
        };
        let co = open(Arc::clone(&self.hlc));
        let co_b = self
            .schema
            .as_ref()
            .map(|s| Arc::clone(&s.hlcs[1]))
            .map(&mut open);
        if let Some(schema) = &self.schema {
            co.set_schema_leases(Arc::clone(&schema.caches[0]));
            if let Some(b) = &co_b {
                b.set_schema_leases(Arc::clone(&schema.caches[1]));
            }
        }
        self.global = Some(Global {
            leaders,
            co: co.clone(),
            co_b,
        });
        co
    }

    /// The current ranges with the node serving each (`cluster.leader`).
    fn current_leaders(&self) -> Vec<(u64, u64)> {
        self.cluster
            .current_descriptors()
            .iter()
            .filter_map(|d| {
                self.cluster
                    .leader(d.range_id)
                    .map(|(n, _)| (d.range_id, n))
            })
            .collect()
    }

    /// Key `n` of group `group` (a pre-split range): with splits and merges a document key
    /// (a split point, `rustegon_doc::keyspace::is_valid_split`), else the harness's key.
    fn data_key(&self, group: u64, n: u64) -> Vec<u8> {
        if !self.config.split_merge {
            return range_key(group, n);
        }
        let db = u32::try_from(group.saturating_sub(1)).unwrap_or(u32::MAX);
        let id = DocValue::Int64(i64::try_from(n).unwrap_or(i64::MAX));
        // An Int64 `_id` always encodes.
        document_key(db, 1, ShardHash::Unhashed, &id).unwrap_or_else(|_| range_key(group, n))
    }

    /// Now and then (always with `force`) one split or merge (module docs), refusals counted,
    /// never an error of the run.
    fn admin_step(&mut self, force: bool) {
        if let Some((left, right)) = self.frozen_pair() {
            self.merge(left, right);
            return;
        }
        if !force && !self.admin.chance(ADMIN_PER_MILLE) {
            return;
        }
        if self.config.rebalance && self.admin.chance(500) {
            self.move_replica();
            self.cluster.collect_replica_garbage();
            return;
        }
        let descriptors = self.cluster.current_descriptors();
        // Merges keep the range count around its start.
        let more = descriptors.len() as u64 > self.config.ranges + self.admin.below(4);
        if more || self.admin.chance(400) {
            if descriptors.len() > 1 {
                let i = 1 + self.admin.index(descriptors.len() - 1);
                let (left, right) = (descriptors[i - 1].range_id, descriptors[i].range_id);
                self.merge(left, right);
            }
        } else {
            self.split();
        }
    }

    fn split(&mut self) {
        let group = 1 + self.admin.below(self.config.ranges);
        let n = self.admin.below(self.config.keys);
        let key = self.data_key(group, n);
        let Some(d) = self
            .cluster
            .current_descriptors()
            .into_iter()
            .find(|d| d.contains_key(&key))
        else {
            return;
        };
        let Some((node, store)) = self.cluster.leader(d.range_id) else {
            self.stats.admin_failed += 1;
            return;
        };
        let id = self.next_range_id;
        self.next_range_id += 1;
        let pump = || self.cluster.pump();
        let waiter = PumpWaiter {
            idle: &pump,
            max_pauses: ADMIN_PUMPS,
            pauses: std::cell::Cell::new(0),
        };
        match store.split_range(d.range_id, &key, id, &waiter) {
            Ok((left, right)) => {
                self.stats.splits += 1;
                drop(store);
                self.publish_meta1(&[left, right]);
            }
            Err(_) => self.stats.admin_failed += 1,
        }
        self.cluster.record_event(id, node);
    }

    /// The meta1 update after a split or merge (PD-540 (d)), proposed on range 1's leader. A
    /// failure (a fault, a leader change) leaves it to the re-assertion of `finish`.
    fn publish_meta1(&self, descriptors: &[RangeDescriptor]) {
        let Some((_, meta)) = self.cluster.leader(FIRST_RANGE_ID) else {
            return;
        };
        let pump = || self.cluster.pump();
        let waiter = PumpWaiter {
            idle: &pump,
            max_pauses: ADMIN_PUMPS,
            pauses: std::cell::Cell::new(0),
        };
        let _ = meta.write_meta1(descriptors, &waiter);
    }

    /// The meta1 check of `finish` (PD-540 (d), PD-621): one re-assertion round by every node
    /// for the ranges it leads (what updates lost to faults left behind), then meta1 must hold
    /// exactly the layout on every replica of range 1.
    fn check_meta1(&mut self) -> Result<(), String> {
        for _ in 0..FINAL_READ_ATTEMPTS {
            let (_, meta) = self.cluster.wait_leader(FIRST_RANGE_ID)?;
            let mut stale = Vec::new();
            for node in self.cluster.nodes().to_vec() {
                if let Some(store) = self.cluster.store(node) {
                    stale.extend(
                        store
                            .meta1_stale(&**meta.engine())
                            .map_err(|e| format!("meta1 re-assertion: {e}"))?,
                    );
                }
            }
            self.stats.meta1_reasserted += stale.len() as u64;
            self.publish_meta1(&stale);
            drop(meta);
            for node in self.cluster.doomed() {
                self.restart(node)?;
            }
            self.cluster.converge()?;
            let layout = self.cluster.current_descriptors();
            let mut views = Vec::new();
            for node in self.cluster.nodes().to_vec() {
                if let Some(store) = self.cluster.store(node) {
                    views.push(
                        store
                            .engine()
                            .scan_meta(&[], usize::MAX)
                            .map_err(|e| format!("meta1 read: {e}"))?,
                    );
                }
            }
            if views.iter().all(|v| *v == layout) {
                return Ok(());
            }
            // Time moves between attempts, as between the final reads: `converge` returns
            // without a pump once the replicas agree, and a leader of range 1 left handing its
            // leadership to a replica that never got the `MsgTimeoutNow` refuses every meta1
            // write until raft-rs aborts the transfer, an election timeout later (seed 0x16).
            for _ in 0..FINAL_READ_PUMPS {
                self.cluster.pump();
            }
        }
        Err("meta1 in range 1 does not converge to the layout".into())
    }

    /// One replica change of a range split off (module docs, "Replica moves"): a learner left
    /// by an interrupted move is removed; a range on more than 3 voters loses one that does not
    /// lead; otherwise a voter moves to a node outside the range (add, then remove). Refusals
    /// and interruptions are counted, never an error of the run.
    fn move_replica(&mut self) {
        let ranges: Vec<RangeDescriptor> = self
            .cluster
            .current_descriptors()
            .into_iter()
            .filter(|d| d.range_id >= FIRST_SPLIT_RANGE_ID)
            .collect();
        if ranges.is_empty() {
            return;
        }
        let range = ranges[self.admin.index(ranges.len())].range_id;
        let Some((node, store)) = self.cluster.leader(range) else {
            self.stats.admin_failed += 1;
            return;
        };
        let Some(m) = store.membership(range) else {
            return;
        };
        let pump = || self.cluster.pump();
        let waiter = PumpWaiter {
            idle: &pump,
            max_pauses: ADMIN_PUMPS,
            pauses: std::cell::Cell::new(0),
        };
        let others: Vec<u64> = m.voters.iter().copied().filter(|v| *v != node).collect();
        let outside: Vec<u64> = self
            .cluster
            .nodes()
            .iter()
            .copied()
            .filter(|n| !m.voters.contains(n) && !m.learners.contains(n))
            .collect();
        let done = if let Some(learner) = m.learners.first() {
            store.remove_replica(range, *learner, &waiter)
        } else if m.voters.len() > 3 && !others.is_empty() {
            let victim = others[self.admin.index(others.len())];
            store.remove_replica(range, victim, &waiter)
        } else if !outside.is_empty() && !others.is_empty() {
            let to = outside[self.admin.index(outside.len())];
            let from = others[self.admin.index(others.len())];
            // A move is one joint change (ADR-051), as the allocator makes it.
            store.move_replica(range, from, to, &waiter)
        } else {
            return;
        };
        drop(store);
        match done {
            Ok(descriptor) => {
                self.stats.replica_changes += 1;
                self.publish_meta1(&[descriptor]);
            }
            Err(_) => self.stats.admin_failed += 1,
        }
        self.cluster.record_event(range, node);
    }

    fn merge(&mut self, left: u64, right: u64) {
        let fail = |driver: &mut Self| {
            driver.stats.admin_failed += 1;
        };
        let Some((node, store)) = self.cluster.leader(left) else {
            return fail(self);
        };
        // The right range goes to the left range's holder first: its leadership (the harness
        // runs without leases; with leases `transfer_leader` hands the lease over with it).
        if !self.cluster.serves(node, right) {
            if let Some((_, from)) = self.cluster.leader(right)
                && from.transfer_leader(right, node).is_err()
            {
                return fail(self);
            }
            for _ in 0..ADMIN_PUMPS {
                if self.cluster.serves(node, right) {
                    break;
                }
                self.cluster.pump();
            }
        }
        let pump = || self.cluster.pump();
        let waiter = PumpWaiter {
            idle: &pump,
            max_pauses: ADMIN_PUMPS,
            pauses: std::cell::Cell::new(0),
        };
        let merged = store.merge_ranges(left, right, &waiter);
        drop(store);
        if let Ok(merged) = merged {
            self.stats.merges += 1;
            self.publish_meta1(&[merged]);
        } else {
            // A range left frozen is rolled forward by a later step (`frozen_pair`).
            fail(self);
        }
        self.cluster.record_event(left, right);
    }

    /// A frozen range and its left neighbour of now, `(left, right)`: a merge to complete
    /// (roll forward, PD-543), as the merge queue of `rustegond` does. Found by looking, not
    /// remembered from the failed attempt: the freeze may apply only after that attempt
    /// gave up (a crash), and the left range may have split or merged since (PD-650).
    fn frozen_pair(&self) -> Option<(u64, u64)> {
        let descriptors = self.cluster.current_descriptors();
        descriptors.windows(2).find_map(|w| {
            let (left, right) = (w[0].range_id, w[1].range_id);
            let (_, store) = self.cluster.leader(right)?;
            (store.frozen_into(right) == Some(left)).then_some((left, right))
        })
    }

    /// The coordinator a transaction of `range` runs on.
    fn txn_coordinator(&mut self, range: u64) -> Result<TxnCoordinator, String> {
        if self.config.cross_range {
            self.global()
        } else {
            Ok(self.coordinator(range)?.co.clone())
        }
    }

    /// The coordinator and gateway (0, or 1 with `schema_changes`, chosen at random) a
    /// transaction of `range` runs on.
    fn gateway(&mut self, range: u64) -> Result<(TxnCoordinator, usize), String> {
        let co = self.txn_coordinator(range)?;
        let second = self.schema.as_mut().is_some_and(|s| s.rng.below(2) == 1);
        if second && let Some(b) = self.global.as_ref().and_then(|g| g.co_b.clone()) {
            return Ok((b, 1));
        }
        Ok((co, 0))
    }

    /// One schema change ([`super::schema`]): the next version written at the schema key,
    /// through a random gateway; its commit drains.
    fn run_ddl(&mut self) -> Result<(), String> {
        let (co, gateway) = self.gateway(1)?;
        let key = schema_key();
        let mut txn = co.begin(TxnOptions::with_isolation(Isolation::Serializable));
        let Ok(current) = txn.get(&key) else {
            let _ = txn.rollback();
            return Ok(());
        };
        let next = decode_version(current.as_deref()) + 1;
        if txn.put(&key, next.to_be_bytes().to_vec()).is_err() {
            let _ = txn.rollback();
            return Ok(());
        }
        let outcome = txn.commit();
        let Some(schema) = &mut self.schema else {
            return Ok(());
        };
        match outcome {
            Ok(info) => {
                schema.ddl_committed(gateway, next, info.commit_ts);
                self.stats.schema_changes += 1;
            }
            Err(e) if definite_abort(&e) => {}
            Err(_) => schema.ddl_unknown(next),
        }
        Ok(())
    }

    /// Runs one attempt of `plan` on `range` and records it.
    fn run_txn(&mut self, range: u64, plan: &[Step]) -> Result<(), String> {
        let keys = self.config.keys;
        let isolation = self.config.isolation;
        let start = self.tick();
        let mut ops = Vec::new();
        let mut values = Vec::new();
        for step in plan {
            if step.append {
                self.next_value += 1;
                values.push(self.next_value);
            }
        }
        let (co, gateway) = self.gateway(range)?;
        let keys_of: BTreeMap<(u64, u64), Vec<u8>> = plan
            .iter()
            .map(|s| ((s.range, s.n), self.data_key(s.range, s.n)))
            .collect();
        let mut txn = co.begin(TxnOptions::with_isolation(isolation));
        // Buffered writes (ADR-056) against writes sent at once, in one history.
        if self.next_value.is_multiple_of(2) {
            txn.buffer_writes();
        }
        let mut values = values.into_iter();
        // With splits and merges, now and then one while this transaction is open (between
        // its first and second operation): it then meets `RGN-3003` and is routed again.
        let mid = self.config.split_merge && plan.len() > 1 && self.admin.chance(MID_PER_MILLE);
        let mut body_ok = true;
        // With schema changes, the version this transaction acts under, read through its
        // gateway's schema lease cache.
        let version = if self.schema.is_some() {
            let read = txn.leased_get(&schema_key());
            body_ok = read.is_ok();
            read.ok().map(|v| decode_version(v.as_deref()))
        } else {
            None
        };
        for (i, step) in plan.iter().enumerate() {
            if !body_ok {
                break;
            }
            if mid && i == 1 {
                self.admin_step(true);
            }
            let mut op = || -> Result<(), TxnError> {
                let key = keys_of[&(step.range, step.n)].clone();
                let read = txn.get(&key)?;
                let mut list = decode_list(read.as_deref())
                    .map_err(|e| TxnError::Internal(format!("key {key:02x?}: {e}")))?;
                let k = elle_key(keys, step.range, step.n);
                if step.append {
                    let v = values.next().unwrap_or_default();
                    list.push(v);
                    // Recorded before the write: an attempt that fails after it may have left
                    // an intent, which must never become visible.
                    ops.push(Op::append(k, v));
                    txn.put(&key, encode_list(&list))?;
                } else {
                    ops.push(Op::read_list(k, &list));
                }
                Ok(())
            };
            if op().is_err() {
                body_ok = false;
                break;
            }
        }
        let outcome = if body_ok {
            match txn.commit() {
                Ok(info) => {
                    if let (Some(schema), Some(v)) = (&mut self.schema, version) {
                        schema.committed(gateway, v, info.commit_ts);
                        self.stats.schema_checked += 1;
                    }
                    if self.config.cross_range && self.drain.chance(DRAIN_PER_MILLE) {
                        // A crash at a resolution fault point dooms the gateway (next step).
                        if let Ok(n) = co.resolve_deferred() {
                            self.stats.deferred_resolved += n as u64;
                        }
                    }
                    Outcome::Ok
                }
                Err(e) if definite_abort(&e) => Outcome::Fail,
                Err(_) => Outcome::Info,
            }
        } else {
            // Best effort: a failed rollback leaves an orphan that expires (`LIVENESS`).
            let _ = txn.rollback();
            Outcome::Fail
        };
        drop(txn);
        let end = self.tick();
        let id = self.history.len() as u64;
        if outcome == Outcome::Ok && plan.iter().any(|s| s.range != range) {
            self.stats.cross_range_committed += 1;
        }
        let (time_end, counter) = match outcome {
            Outcome::Ok => (Some(end), &mut self.stats.committed),
            Outcome::Fail => (Some(end), &mut self.stats.failed),
            Outcome::Info => (None, &mut self.stats.info),
        };
        *counter += 1;
        // Info reads are unknown to the checker; only appends of an Info attempt matter.
        if outcome == Outcome::Info {
            ops.retain(|op| matches!(op, Op::Append { .. }));
        }
        self.cluster.record_event(id, outcome as u64);
        self.history
            .push(Txn::new(id, outcome, ops).with_time(start, time_end));
        Ok(())
    }

    /// The closed-timestamp publisher of the global coordinator, if one runs (module docs).
    /// Refusals are expected: no lease, a leader change, a fault.
    fn publish_closed(&mut self) {
        if !self.config.cross_range || !self.closer.chance(CLOSE_PER_MILLE) {
            return;
        }
        let Some(co) = self.global.as_ref().map(|g| g.co.clone()) else {
            return;
        };
        // No transaction runs between steps: what leaves the registry was left unfinished.
        let before = co.live_transactions();
        co.publish_closed_timestamps(LIVENESS, &|_| true);
        self.stats.settled += before.saturating_sub(co.live_transactions()) as u64;
    }

    fn step(&mut self) -> Result<(), String> {
        self.clock.begin_step();
        self.cluster.begin_step();
        for node in self.cluster.doomed() {
            self.restart(node)?;
        }
        if self.config.faults && self.faults.chance(RESTART_PER_MILLE) {
            let nodes = self.cluster.nodes();
            let node = nodes[self.faults.index(nodes.len())];
            self.restart(node)?;
        }
        if self.config.bit_flips && self.faults.chance(BIT_FLIP_PER_MILLE) {
            let nodes = self.cluster.nodes();
            let node = nodes[usize::try_from(self.config.seed).unwrap_or(0) % nodes.len()];
            self.cluster.damage(node, &self.faults);
        }
        if self.config.split_merge {
            // Time passes at every step, not only while a proposal waits: a step whose
            // transaction is refused at once (a leader transfer in flight drops proposals)
            // must not freeze the cluster's clocks.
            for _ in 0..STEP_PUMPS {
                self.cluster.pump();
            }
        }
        if self
            .schema
            .as_mut()
            .is_some_and(|s| s.rng.chance(DDL_PER_MILLE))
        {
            return self.run_ddl();
        }
        self.publish_closed();
        let range = 1 + self.rng.below(self.config.ranges);
        let plan = self.plan(range);
        self.run_txn(range, &plan)?;
        if self.config.split_merge {
            self.admin_step(false);
        }
        Ok(())
    }

    /// The final read of every key of `range`, recorded as a committed transaction.
    fn final_read(&mut self, range: u64) -> Result<(), String> {
        let keys = self.config.keys;
        let mut last_error = String::new();
        for _ in 0..FINAL_READ_ATTEMPTS {
            self.clock.begin_step();
            self.cluster.begin_step();
            let start = self.tick();
            let co = self.txn_coordinator(range)?;
            let keys_of: Vec<Vec<u8>> = (0..keys).map(|n| self.data_key(range, n)).collect();
            let mut txn = co.begin(TxnOptions::with_isolation(Isolation::Serializable));
            let mut ops = Vec::new();
            let mut read = || -> Result<(), TxnError> {
                for n in 0..keys {
                    let bytes = txn.get(&keys_of[usize::try_from(n).unwrap_or(0)])?;
                    let list = decode_list(bytes.as_deref()).map_err(TxnError::Internal)?;
                    ops.push(Op::read_list(elle_key(keys, range, n), &list));
                }
                txn.commit().map(|_| ())
            };
            match read() {
                Ok(()) => {
                    let end = self.tick();
                    let id = self.history.len() as u64;
                    self.history
                        .push(Txn::new(id, Outcome::Ok, ops).with_time(start, Some(end)));
                    return Ok(());
                }
                Err(e) => {
                    last_error = e.to_string();
                    let _ = txn.rollback();
                    drop(txn);
                    self.coords.remove(&range);
                    self.global = None;
                    // Time passes before the next attempt: a leader transfer in flight (which
                    // drops proposals, the resolution of an intent met, say) ends or aborts.
                    for _ in 0..FINAL_READ_PUMPS {
                        self.cluster.pump();
                    }
                }
            }
        }
        Err(format!(
            "range {range}: the final read failed: {last_error}"
        ))
    }

    fn finish(&mut self) -> Result<(), String> {
        for node in self.cluster.doomed() {
            self.restart(node)?;
        }
        self.cluster.converge()?;
        // A merge left frozen is completed before the final reads (its keys refuse reads
        // until then).
        for _ in 0..FINAL_READ_ATTEMPTS {
            let Some((left, right)) = self.frozen_pair() else {
                break;
            };
            self.global = None;
            self.merge(left, right);
            for node in self.cluster.doomed() {
                self.restart(node)?;
            }
        }
        if let Some((left, right)) = self.frozen_pair() {
            return Err(format!(
                "the merge of range {right} into {left} did not complete"
            ));
        }
        self.cluster.converge()?;
        if self.config.split_merge {
            self.check_meta1()?;
        }
        for range in 1..=self.config.ranges {
            self.final_read(range)?;
        }
        check_history(&self.config, &self.history)?;
        if self.config.cross_range {
            self.collect_leftovers()?;
        }
        Ok(())
    }

    /// Record GC past the liveness timeout by a fresh global coordinator (empty registry,
    /// empty queue), then no transaction record and no intent may be left (module docs).
    fn collect_leftovers(&mut self) -> Result<(), String> {
        let mut last = String::new();
        for _ in 0..FINAL_READ_ATTEMPTS {
            for node in self.cluster.doomed() {
                self.restart(node)?;
            }
            self.clock.begin_step();
            self.cluster.begin_step();
            self.clock.advance(LIVENESS * 4);
            self.global = None;
            let co = self.global()?;
            let gc = co.collect_txn_records(Duration::ZERO);
            if let Ok(stats) = &gc {
                self.stats.records_collected += stats.records_deleted;
            }
            self.cluster.converge()?;
            let (records, intents) = self.leftovers()?;
            if records == 0 && intents == 0 {
                return Ok(());
            }
            last = format!("{records} transaction records and {intents} intents left ({gc:?})");
            for _ in 0..FINAL_READ_PUMPS {
                self.cluster.pump();
            }
        }
        Err(format!("record GC: {last}"))
    }

    /// Transaction records and intents on the first node's engine (every node holds every
    /// range once converged).
    fn leftovers(&self) -> Result<(usize, usize), String> {
        if self.config.rebalance {
            // Replicas moved: each range on its leader (a member), within its span.
            let (mut records, mut intents) = (0, 0);
            for d in self.cluster.current_descriptors() {
                let (_, store) = self.cluster.wait_leader(d.range_id)?;
                let engine = store.engine();
                records += rustegon_mvcc::MvccReader::new(engine, None)
                    .scan_txn_records(&d.start, &d.end)
                    .map_err(|e| format!("records: {e}"))?
                    .len();
                intents += rustegon_mvcc::intents::scan_intents(engine, &d.start, &d.end)
                    .map_err(|e| format!("intents: {e}"))?
                    .iter()
                    .filter(|(k, _)| d.contains_key(k))
                    .count();
            }
            return Ok((records, intents));
        }
        let node = self.cluster.nodes().first().copied().unwrap_or(1);
        let store = self
            .cluster
            .store(node)
            .ok_or_else(|| format!("node {node}: no store"))?;
        let engine = store.engine();
        let records = rustegon_mvcc::MvccReader::new(engine, None)
            .scan_txn_records(&[], &[])
            .map_err(|e| format!("records: {e}"))?
            .len();
        let intents = rustegon_mvcc::intents::scan_intents(engine, &[], &[])
            .map_err(|e| format!("intents: {e}"))?
            .len();
        Ok((records, intents))
    }
}

/// The checks of a finished run (module docs): per range, Elle at the models of the isolation
/// level; per key, no lost or phantom write. `history` must end with the final reads.
///
/// # Errors
/// The first violation found.
pub fn check_history(config: &MultiRangeConfig, history: &[Txn]) -> Result<(), String> {
    let keys = config.keys;
    // Cross-range transactions tie the ranges together: one check over all of them.
    let groups = if config.cross_range {
        vec![(1, config.ranges)]
    } else {
        (1..=config.ranges).map(|r| (r, r)).collect()
    };
    for (range, last) in groups {
        let own = |k: u64| (range - 1) * keys <= k && k < last * keys;
        let txns: Vec<Txn> = history
            .iter()
            .filter(|t| {
                t.ops.iter().any(|op| match op {
                    Op::Append { key, .. } | Op::ReadList { key, .. } => own(*key),
                    _ => false,
                })
            })
            .cloned()
            .collect();
        let history = History::new(txns);
        for &model in models(config.isolation) {
            let report = checker::check(&history, &CheckOptions::new(model))
                .map_err(|e| format!("range {range}: malformed history: {e}"))?;
            if !report.is_valid() {
                return Err(format!(
                    "range {range}: {model:?} violated: {:?}",
                    report.forbidden
                ));
            }
        }
    }
    check_no_lost_writes(config, history)?;
    check_whole(config, history)
}

/// The appends of a transaction of unknown outcome are in the final lists all or not at all:
/// the anomaly checks cannot see one that is half there, since nothing orders an append that
/// nobody read. Not at READ COMMITTED, where a later append may lose one (PD-825).
fn check_whole(config: &MultiRangeConfig, history: &[Txn]) -> Result<(), String> {
    if config.isolation == Isolation::ReadCommitted {
        return Ok(());
    }
    let mut last_read: BTreeMap<u64, &Vec<Value>> = BTreeMap::new();
    for txn in history.iter().filter(|t| t.outcome == Outcome::Ok) {
        for op in &txn.ops {
            if let Op::ReadList {
                key,
                value: Some(list),
            } = op
            {
                last_read.insert(*key, list);
            }
        }
    }
    for txn in history.iter().filter(|t| t.outcome == Outcome::Info) {
        let mut seen = txn.ops.iter().filter_map(|op| match op {
            Op::Append { key, value } => {
                Some(last_read.get(key).is_some_and(|l| l.contains(value)))
            }
            _ => None,
        });
        let first = seen.next();
        if seen.any(|s| Some(s) != first) {
            return Err(format!(
                "transaction {} of unknown outcome is half applied: {:?}",
                txn.id, txn.ops
            ));
        }
    }
    Ok(())
}

fn check_no_lost_writes(config: &MultiRangeConfig, history: &[Txn]) -> Result<(), String> {
    // Per key: appends by outcome, and the final list (the last committed read).
    let mut appends: BTreeMap<u64, BTreeMap<Value, Outcome>> = BTreeMap::new();
    let mut last_read: BTreeMap<u64, &Vec<Value>> = BTreeMap::new();
    for txn in history {
        for op in &txn.ops {
            match op {
                Op::Append { key, value } => {
                    appends.entry(*key).or_default().insert(*value, txn.outcome);
                }
                Op::ReadList {
                    key,
                    value: Some(list),
                } if txn.outcome == Outcome::Ok => {
                    last_read.insert(*key, list);
                }
                _ => {}
            }
        }
    }
    for key in 0..config.ranges * config.keys {
        let list = last_read.get(&key).map_or(&[][..], |l| l.as_slice());
        let written = appends.get(&key);
        let unique: BTreeSet<_> = list.iter().collect();
        if unique.len() != list.len() {
            return Err(format!("key {key}: an element appears twice in {list:?}"));
        }
        for v in list {
            match written.and_then(|w| w.get(v)) {
                Some(Outcome::Ok | Outcome::Info) => {}
                Some(Outcome::Fail) => {
                    return Err(format!("key {key}: failed append {v} is visible"));
                }
                None => return Err(format!("key {key}: {v} was never appended")),
            }
        }
        for (v, outcome) in written.into_iter().flatten() {
            if *outcome == Outcome::Ok && !unique.contains(v) {
                return Err(format!(
                    "key {key}: acknowledged append {v} is lost (final list {list:?})"
                ));
            }
        }
    }
    Ok(())
}

/// Runs the multi-range workload described by `config` and checks it.
///
/// # Errors
/// A [`MultiRangeFailure`] naming the seed and the reproduction command.
pub fn run_multi_range(config: &MultiRangeConfig) -> Result<MultiRangeReport, MultiRangeFailure> {
    let fail = |what: String| MultiRangeFailure {
        seed: config.seed,
        what,
        reproduce: config.reproduce(),
    };
    let mut driver = Driver::new(config.clone()).map_err(fail)?;
    let guard = driver.cluster.install_hook();
    let mut result = Ok(());
    for _ in 0..config.txns {
        result = driver.step();
        if result.is_err() {
            break;
        }
    }
    // A divergence is the first thing to report: it explains what fails after it.
    let result = result
        .and_then(|()| driver.finish())
        .and_then(|()| driver.schema.as_ref().map_or(Ok(()), SchemaSim::check));
    let result = driver
        .cluster
        .check_divergence()
        .and(result)
        .and_then(|()| {
            if config.epoch_leases {
                driver.cluster.count_lease_kinds()
            } else {
                Ok(())
            }
        });
    drop(guard);
    result.map_err(fail)?;
    let mut stats = driver.stats.clone();
    stats.cluster = driver.cluster.stats();
    Ok(MultiRangeReport {
        stats,
        digest: driver.cluster.digest(),
        fault_hits: driver.cluster.fault_hits(),
        history: History::new(std::mem::take(&mut driver.history)),
    })
}

/// The ranges of a simulated cluster as a [`DynamicRouter`] sees them (module docs, "Splits
/// and merges"): the newest layout the nodes know (`Cluster::current_descriptors`), each
/// range evaluated on its current leader.
struct SimLayout(Arc<Cluster>);

impl SimLayout {
    fn layout(&self) -> Vec<rustegon_cluster::range_desc::RangeDescriptor> {
        self.0.current_descriptors()
    }
}

impl RangeLayout for SimLayout {
    fn version(&self) -> u64 {
        self.layout().iter().fold(0, |h, d| {
            mix(h ^ d.range_id.rotate_left(17) ^ d.generation.rotate_left(41))
        })
    }

    fn ranges(&self) -> rustegon_txn::Result<Vec<(u64, Vec<u8>)>> {
        Ok(self
            .layout()
            .into_iter()
            .map(|d| (d.range_id, d.start))
            .collect())
    }

    fn replica(&self, range_id: u64) -> rustegon_txn::Result<Arc<dyn Replica>> {
        let (_, store) = self.0.wait_leader(range_id).map_err(TxnError::Internal)?;
        let pump = Arc::clone(&self.0);
        Ok(Arc::new(
            RaftReplica::new(store, range_id, None).with_idle(Arc::new(move || pump.pump())),
        ))
    }
}
