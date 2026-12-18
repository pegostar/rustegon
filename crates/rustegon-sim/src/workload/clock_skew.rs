// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Clock skew within the bound across a lease transfer (TC-TXN-009 "within the bound: no
//! anomalies"; transaction-management.md §1.1, §4.2; consistency.md §6; PD-452, PD-510).
//!
//! # Cluster
//! Three nodes, each a [`RaftStore`] with leases on a [`SimFileSystem`] of its own, holding one
//! replica of one range, over an in-memory network; every node's physical clock is the
//! simulated time plus a constant offset of its own, at most [`MAX_SKEW_MS`] from zero, so
//! every two nodes are less than `max_clock_offset` ([`MAX_CLOCK_OFFSET`]) apart. Each node
//! runs its own transaction coordinator on its node's HLC (the one its store merges applied
//! timestamps into and takes leases with), as `rustegond` does. Everything runs on the caller's
//! thread; a proposal waits by pumping the cluster (one pump = one tick of every node and every
//! message delivered), so one seed gives one history.
//!
//! # The hazard, every round
//! 1. A *reader* node other than the leaseholder is cut off from the others.
//! 2. The leaseholder's coordinator writes one key and commits; the commit is acknowledged (a
//!    majority without the reader).
//! 3. **After** the acknowledgement, a transaction T begins on the reader's coordinator. The
//!    reader has not applied the commit, so its HLC may be below the commit timestamp when the
//!    writer's clock runs ahead: T's read timestamp can be below a commit that precedes it in
//!    real time.
//! 4. The reader is reconnected and the lease is transferred to it; T then reads (a point read
//!    or a scan of every key) on its own node, now the leaseholder.
//!
//! The real-time guarantee (§4.2) requires T to observe every acknowledged write. Without the
//! uncertainty interval T reads the previous value whenever its read timestamp is below the
//! commit (the negative control, [`ClockSkewConfig::uncertainty`] off); with it, the commit lies
//! in `(read_ts, read_ts + max_clock_offset]` and below the new lease's start, so the read
//! restarts above it. Restarts of T (retryable errors) are retried up to
//! [`READ_ATTEMPTS`] times, as a client would. Under READ COMMITTED the statement takes a
//! fresh timestamp at the read, which is above the commit already (the new leaseholder applied
//! it), so it never needs the interval.
//!
//! # Checks
//! Every read of T returns, for every key read, the last acknowledged value. A round in which
//! the lease does not reach the reader in time is skipped (counted). The run reports how many
//! rounds had T's read timestamp below the commit (`hazards`) and the uncertainty restarts.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fmt,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rustegon_cluster::{
    lease::LeaseOptions,
    raft_replica::{RaftReplica, RaftStore, RangeOptions, Transport},
};
use rustegon_common::ErrorCode;
use rustegon_mvcc::Hlc;
use rustegon_raft::{
    LogStore, LogStoreOptions,
    group::{Membership, PeerMessage},
};
use rustegon_sim_api::{BoxFuture, Clock};
use rustegon_txn::{
    Isolation, RestartReason, Txn, TxnConfig, TxnCoordinator, TxnError, TxnOptions,
};

use super::{
    isolation_name,
    rng::{SimRng, mix},
    store::{LOG_DIR, lock, open_engine},
};
use crate::SimFileSystem;

/// The range of the cluster.
const RANGE: u64 = 1;
/// Nodes of the cluster.
const NODES: u64 = 3;
/// `cluster.max_clock_offset_ms` (consistency.md §6 default).
pub const MAX_CLOCK_OFFSET: Duration = Duration::from_millis(500);
/// Largest offset of a node's clock from the simulated time: two nodes are then at most
/// `2 × MAX_SKEW_MS` = 480 ms apart, within [`MAX_CLOCK_OFFSET`].
pub const MAX_SKEW_MS: i64 = 240;
/// Lease duration: the smallest `raft.lease_duration_ms` the clock rule allows (4 × bound).
const LEASE: Duration = Duration::from_secs(2);
/// Simulated time of one pump (one Raft tick).
const STEP: Duration = Duration::from_millis(20);
/// Virtual start time: 2026-01-01T00:00:00Z.
const START: Duration = Duration::from_hours(490_896);
/// Pumps allowed for a lease to appear or move.
const LEASE_PUMPS: u64 = 2_000;
/// Keys written and read.
const KEYS: u64 = 3;
/// Attempts of T's read (the first and its restarts).
pub const READ_ATTEMPTS: u32 = 3;

/// Parameters of one run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClockSkewConfig {
    /// Seed of every random choice.
    pub seed: u64,
    /// Isolation level of every transaction.
    pub isolation: Isolation,
    /// Rounds (one write, one transfer, one checked read each).
    pub rounds: usize,
    /// The nodes' clock offsets in milliseconds (each within `±MAX_SKEW_MS`); `None`: seeded.
    /// Given, the reader of a round is the non-holder with the slowest clock.
    pub offsets_ms: Option<[i64; 3]>,
    /// Whether the coordinators use the uncertainty interval (`TxnConfig::max_clock_offset`);
    /// off only for the negative control.
    pub uncertainty: bool,
}

impl ClockSkewConfig {
    /// The defaults for `seed`: 12 rounds, seeded offsets, the interval on.
    #[must_use]
    pub fn new(seed: u64, isolation: Isolation) -> Self {
        Self {
            seed,
            isolation,
            rounds: 12,
            offsets_ms: None,
            uncertainty: true,
        }
    }

    /// The command that reruns this configuration.
    #[must_use]
    pub fn reproduce(&self) -> String {
        format!(
            "cargo run -p rustegon-sim -- --workload clock-skew --isolation {} --seed {:#x} \
             --txns {}",
            isolation_name(self.isolation),
            self.seed,
            self.rounds
        )
    }
}

/// Counters of a run.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ClockSkewStats {
    /// Rounds whose read was checked.
    pub checked: u64,
    /// Rounds skipped (the lease did not reach the reader in time).
    pub skipped: u64,
    /// Checked rounds where T's first read timestamp was below the commit it must observe.
    pub hazards: u64,
    /// Uncertainty restarts of all coordinators.
    pub uncertainty_restarts: u64,
    /// Reads that missed an acknowledged write (must stay 0 with the interval).
    pub stale: u64,
    /// Pumps of the cluster.
    pub pumps: u64,
}

impl ClockSkewStats {
    /// Adds `other` (totals over seeds).
    pub fn add(&mut self, other: &Self) {
        self.checked += other.checked;
        self.skipped += other.skipped;
        self.hazards += other.hazards;
        self.uncertainty_restarts += other.uncertainty_restarts;
        self.stale += other.stale;
        self.pumps += other.pumps;
    }
}

/// A failed run: the reason and the command that reproduces it.
#[derive(Debug, Clone)]
pub struct ClockSkewFailure {
    /// What went wrong.
    pub reason: String,
    /// The command that reruns the configuration.
    pub reproduce: String,
}

impl fmt::Display for ClockSkewFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (reproduce: {})", self.reason, self.reproduce)
    }
}

/// A node's physical clock: the simulated time plus the node's offset; reading it does not
/// advance it (time moves by pumps only).
struct NodeClock {
    time: Arc<AtomicU64>,
    offset_ns: i64,
}

impl NodeClock {
    fn now(&self) -> Duration {
        let t = i128::from(self.time.load(Ordering::SeqCst)) + i128::from(self.offset_ns);
        Duration::from_nanos(u64::try_from(t).unwrap_or(0))
    }
}

impl Clock for NodeClock {
    fn monotonic(&self) -> Duration {
        self.now()
    }

    fn wall(&self) -> SystemTime {
        UNIX_EPOCH + self.now()
    }

    fn sleep(&self, _duration: Duration) -> BoxFuture<'static, ()> {
        // Only time moves the cluster; nothing here sleeps.
        Box::pin(std::future::ready(()))
    }
}

/// The network and the pump, shared with the replicas' idle callbacks.
struct Net {
    time: Arc<AtomicU64>,
    queue: Mutex<VecDeque<(u64, PeerMessage)>>,
    /// Nodes cut off from the others.
    cut: Mutex<BTreeSet<u64>>,
    stores: Mutex<BTreeMap<u64, Arc<RaftStore>>>,
    pumps: AtomicU64,
}

impl Transport for Net {
    fn send(&self, range_id: u64, message: PeerMessage) {
        lock(&self.queue).push_back((range_id, message));
    }
}

impl Net {
    /// One unit of simulated time: every node ticks, then every message is delivered (those
    /// a delivery sends too), in send order; messages from or to a cut-off node are lost.
    fn pump(&self) {
        self.pumps.fetch_add(1, Ordering::SeqCst);
        self.time.fetch_add(nanos(STEP), Ordering::SeqCst);
        let stores: Vec<Arc<RaftStore>> = lock(&self.stores).values().cloned().collect();
        for store in &stores {
            store.tick();
        }
        loop {
            let Some((range, message)) = lock(&self.queue).pop_front() else {
                break;
            };
            let lost = {
                let cut = lock(&self.cut);
                cut.contains(&message.from()) || cut.contains(&message.to())
            };
            if lost {
                continue;
            }
            let to = lock(&self.stores).get(&message.to()).cloned();
            if let Some(store) = to {
                store.step(range, message);
            }
        }
    }
}

fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

struct Node {
    store: Arc<RaftStore>,
    co: TxnCoordinator,
    /// Kept for the run: the node's disk.
    _disk: Arc<SimFileSystem>,
}

struct Driver {
    config: ClockSkewConfig,
    rng: SimRng,
    net: Arc<Net>,
    offsets_ms: [i64; 3],
    nodes: BTreeMap<u64, Node>,
    /// The last acknowledged value of every key written.
    expected: BTreeMap<u64, u64>,
    stats: ClockSkewStats,
}

fn key(n: u64) -> Vec<u8> {
    format!("skew/{n}").into_bytes()
}

fn encode(v: u64) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

fn decode(bytes: &[u8]) -> Result<u64, String> {
    let raw: [u8; 8] = bytes
        .try_into()
        .map_err(|_| format!("a value of {} bytes", bytes.len()))?;
    Ok(u64::from_be_bytes(raw))
}

impl Driver {
    fn new(config: ClockSkewConfig) -> Result<Self, String> {
        let rng = SimRng::new(mix(config.seed ^ 0x736b_6577));
        let span = u64::try_from(2 * MAX_SKEW_MS + 1).unwrap_or(1);
        let offsets_ms = config.offsets_ms.unwrap_or_else(|| {
            std::array::from_fn(|_| i64::try_from(rng.below(span)).unwrap_or(0) - MAX_SKEW_MS)
        });
        if offsets_ms.iter().any(|o| o.abs() > MAX_SKEW_MS) {
            return Err(format!("offsets {offsets_ms:?} beyond ±{MAX_SKEW_MS} ms"));
        }
        let net = Arc::new(Net {
            time: Arc::new(AtomicU64::new(nanos(START))),
            queue: Mutex::new(VecDeque::new()),
            cut: Mutex::new(BTreeSet::new()),
            stores: Mutex::new(BTreeMap::new()),
            pumps: AtomicU64::new(0),
        });
        let txn_config = TxnConfig {
            max_clock_offset: if config.uncertainty {
                MAX_CLOCK_OFFSET
            } else {
                Duration::ZERO
            },
            ..TxnConfig::default()
        };
        let mut nodes = BTreeMap::new();
        for (id, offset_ms) in (1..=NODES).zip(offsets_ms) {
            let node = open_node(&net, id, offset_ms, &txn_config, config.seed)
                .map_err(|e| format!("node {id}: {e}"))?;
            lock(&net.stores).insert(id, Arc::clone(&node.store));
            nodes.insert(id, node);
        }
        Ok(Self {
            config,
            rng,
            net,
            offsets_ms,
            nodes,
            expected: BTreeMap::new(),
            stats: ClockSkewStats::default(),
        })
    }

    fn node(&self, id: u64) -> Result<&Node, String> {
        self.nodes.get(&id).ok_or_else(|| format!("no node {id}"))
    }

    fn serving(&self) -> Option<u64> {
        self.nodes
            .iter()
            .find(|(_, n)| n.store.serves(RANGE))
            .map(|(id, _)| *id)
    }

    /// Pumps until some node serves the range; returns it.
    fn holder(&self) -> Result<u64, String> {
        for _ in 0..LEASE_PUMPS {
            if let Some(id) = self.serving() {
                return Ok(id);
            }
            self.net.pump();
        }
        Err(format!("no leaseholder after {LEASE_PUMPS} pumps"))
    }

    fn offset_of(&self, id: u64) -> i64 {
        usize::try_from(id - 1)
            .ok()
            .and_then(|i| self.offsets_ms.get(i))
            .copied()
            .unwrap_or(0)
    }

    /// The reader of a round: with given offsets the non-holder with the slowest clock (the
    /// worst case), otherwise a seeded one.
    fn pick_reader(&self, holder: u64) -> u64 {
        let others: Vec<u64> = (1..=NODES).filter(|id| *id != holder).collect();
        if self.config.offsets_ms.is_some() {
            others
                .iter()
                .copied()
                .min_by_key(|id| (self.offset_of(*id), *id))
                .unwrap_or(holder)
        } else {
            others[self.rng.index(others.len())]
        }
    }

    fn run(&mut self) -> Result<(), String> {
        let mut holder = self.holder()?;
        for round in 0..self.config.rounds {
            holder = self.round(holder, round as u64)?;
        }
        self.stats.pumps = self.net.pumps.load(Ordering::SeqCst);
        self.stats.uncertainty_restarts = self
            .nodes
            .values()
            .map(|n| {
                let stats = n.co.stats();
                RestartReason::ALL
                    .iter()
                    .zip(stats.restarts)
                    .filter(|(r, _)| **r == RestartReason::Uncertainty)
                    .map(|(_, n)| n)
                    .sum::<u64>()
            })
            .sum();
        Ok(())
    }

    /// One round (module docs); returns the leaseholder after it.
    fn round(&mut self, holder: u64, round: u64) -> Result<u64, String> {
        let isolation = self.config.isolation;
        let reader = self.pick_reader(holder);
        let n = round % KEYS;
        let value = round + 1;
        lock(&self.net.cut).insert(reader);
        let commit_ts = {
            let co = &self.node(holder)?.co;
            let mut w = co.begin(TxnOptions::with_isolation(isolation));
            w.put(&key(n), encode(value))
                .and_then(|()| w.commit())
                .map_err(|e| format!("round {round}: the write on node {holder} failed: {e}"))?
                .commit_ts
        };
        self.expected.insert(n, value);
        // After the acknowledgement, on the cut-off reader (module docs, step 3).
        let mut txn = self
            .node(reader)?
            .co
            .begin(TxnOptions::with_isolation(isolation));
        let hazard = isolation != Isolation::ReadCommitted && txn.read_ts() < commit_ts;
        lock(&self.net.cut).clear();
        self.node(holder)?
            .store
            .transfer_leader(RANGE, reader)
            .map_err(|e| format!("round {round}: transfer to {reader}: {e}"))?;
        let mut moved = false;
        for _ in 0..LEASE_PUMPS {
            if self.node(reader)?.store.serves(RANGE) {
                moved = true;
                break;
            }
            self.net.pump();
        }
        if !moved {
            let _ = txn.rollback();
            self.stats.skipped += 1;
            return self.holder();
        }
        let scan = self.rng.chance(500);
        let read = read_with_restarts(&mut txn, scan, n);
        let rows = match read {
            Ok(rows) => rows,
            Err(e) if e.code() == ErrorCode::NotLeaseholder => {
                let _ = txn.rollback();
                self.stats.skipped += 1;
                return self.holder();
            }
            Err(e) => return Err(format!("round {round}: the read on node {reader}: {e}")),
        };
        txn.commit()
            .map_err(|e| format!("round {round}: commit of the read: {e}"))?;
        self.stats.checked += 1;
        self.stats.hazards += u64::from(hazard);
        let expected: BTreeMap<u64, u64> = if scan {
            self.expected.clone()
        } else {
            self.expected
                .iter()
                .filter(|(k, _)| **k == n)
                .map(|(k, v)| (*k, *v))
                .collect()
        };
        if rows != expected {
            self.stats.stale += 1;
            if self.config.uncertainty {
                return Err(format!(
                    "round {round}: stale read on node {reader} (offset {} ms) after a commit \
                     at {commit_ts} on node {holder} (offset {} ms): read {rows:?}, \
                     acknowledged {expected:?}",
                    self.offset_of(reader),
                    self.offset_of(holder)
                ));
            }
        }
        Ok(reader)
    }
}

/// T's read: key `n`, or every key with a scan; restarts (retryable errors) are retried up to
/// [`READ_ATTEMPTS`] times in all.
fn read_with_restarts(txn: &mut Txn, scan: bool, n: u64) -> Result<BTreeMap<u64, u64>, TxnError> {
    let mut attempt = 1;
    loop {
        let read = if scan {
            txn.scan(&key(0), &key(KEYS), usize::MAX)
        } else {
            txn.get(&key(n))
                .map(|v| v.map(|v| (key(n), v)).into_iter().collect())
        };
        match read {
            Ok(rows) => {
                let mut out = BTreeMap::new();
                for (k, v) in rows {
                    let n = (0..KEYS)
                        .find(|i| key(*i) == k)
                        .ok_or_else(|| TxnError::Internal(format!("unexpected key {k:02x?}")))?;
                    out.insert(n, decode(&v).map_err(TxnError::Internal)?);
                }
                return Ok(out);
            }
            Err(e) if e.is_retryable() && attempt < READ_ATTEMPTS => {
                attempt += 1;
                txn.restart()?;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Opens node `id`: its disk, engine, log, a store with leases on its own clock and HLC, the
/// range, and a coordinator on that HLC whose proposals wait by pumping the cluster.
fn open_node(
    net: &Arc<Net>,
    id: u64,
    offset_ms: i64,
    txn_config: &TxnConfig,
    seed: u64,
) -> Result<Node, Box<dyn std::error::Error>> {
    let disk = Arc::new(SimFileSystem::new());
    let engine = open_engine(&disk)?;
    let log = LogStore::open(disk.clone(), Path::new(LOG_DIR), LogStoreOptions::default())?;
    let clock: Arc<dyn Clock> = Arc::new(NodeClock {
        time: Arc::clone(&net.time),
        offset_ns: offset_ms * 1_000_000,
    });
    let hlc = Arc::new(Hlc::new(Arc::clone(&clock)));
    let transport: Arc<dyn Transport> = net.clone();
    let store = Arc::new(
        RaftStore::new(engine, Arc::new(Mutex::new(log)), transport).with_leases(
            Arc::clone(&hlc),
            LeaseOptions {
                clock: Arc::clone(&clock),
                duration: LEASE,
                max_clock_offset: MAX_CLOCK_OFFSET,
            },
        ),
    );
    store.open_range(&RangeOptions {
        range_id: RANGE,
        replica_id: id,
        bootstrap: Membership::voters((1..=NODES).collect::<Vec<u64>>()),
        // Constant per node: node 1 times out first; no jitter keeps the run deterministic.
        election_ticks: 10 + 3 * usize::try_from(id)?,
        heartbeat_ticks: 2,
        election_jitter_ticks: 1,
        log_retention_entries: 1000,
    })?;
    let pump = Arc::clone(net);
    let replica =
        RaftReplica::new(Arc::clone(&store), RANGE, None).with_idle(Arc::new(move || pump.pump()));
    let co = TxnCoordinator::new(
        Arc::new(replica),
        hlc,
        clock,
        Arc::new(SimRng::new(mix(seed ^ id))),
        txn_config.clone(),
    );
    Ok(Node {
        store,
        co,
        _disk: disk,
    })
}

/// Runs one configuration (module docs).
///
/// # Errors
/// A [`ClockSkewFailure`]: a stale read with the interval on, or an unexpected error.
pub fn run_clock_skew(config: &ClockSkewConfig) -> Result<ClockSkewStats, ClockSkewFailure> {
    let fail = |reason: String| ClockSkewFailure {
        reason,
        reproduce: config.reproduce(),
    };
    let mut driver = Driver::new(config.clone()).map_err(fail)?;
    driver.run().map_err(fail)?;
    Ok(driver.stats)
}
