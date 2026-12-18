// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! TC-MM-008 (AC-MM-003, FR-MM-002; distributed-architecture.md §11, replication.md §4 "Lease
//! balancing", PD-520, PD-521): lease balancing and explicit lease transfers on a multi-range
//! cluster of three `RaftStore`s with leases, on a simulated network, each node with a clock
//! of its own that the test moves.
//!
//! The invariant checked at **every** step of every test: for every range, at most one node
//! would serve a read now (each by its own clock). Balancing moves many leases; none of the
//! moves may ever let two nodes serve one range.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::{
    collections::{BTreeMap, VecDeque},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use common::{LOG_DIR, LSM_DIR, engine_options};
use rustegon_cluster::{
    lease::LeaseOptions,
    lease_balance::lease_counts,
    raft_replica::{RaftStore, RangeOptions, Transport},
    range_desc::init_descriptors,
};
use rustegon_common::ErrorCode;
use rustegon_mvcc::{Hlc, ReplicaCommand, Timestamp};
use rustegon_raft::{
    LogStore, LogStoreOptions,
    group::{Membership, PeerMessage},
};
use rustegon_sim::SimFileSystem;
use rustegon_sim_api::{BoxFuture, Clock};
use rustegon_storage::{LsmEngine, WriteBatch};

/// One step of simulated time: the Raft tick.
const STEP: Duration = Duration::from_millis(100);
/// `raft.lease_duration_ms` default (replication.md §4).
const LEASE: Duration = Duration::from_secs(3);
/// `cluster.max_clock_offset_ms` default.
const OFFSET: Duration = Duration::from_millis(500);
/// Where every clock starts.
const EPOCH: Duration = Duration::from_secs(1_000_000);
/// Ranges of the pre-split: a mean of 4 leases per node.
const RANGES: u64 = 12;
/// Steps between two balancing rounds of a node (`rustegond` runs one per second).
const BALANCE_EVERY: usize = 10;

fn ns(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap()
}

/// A node's clock: the test's time plus the node's offset.
struct NodeClock {
    time: Arc<AtomicU64>,
    /// Nanoseconds this node runs ahead of the test's time, plus `ns(OFFSET)`.
    ahead: u64,
}

impl NodeClock {
    fn now(&self) -> Duration {
        Duration::from_nanos(self.time.load(Ordering::SeqCst) + self.ahead - ns(OFFSET))
    }
}

impl Clock for NodeClock {
    fn monotonic(&self) -> Duration {
        self.now()
    }
    fn wall(&self) -> SystemTime {
        UNIX_EPOCH + self.now()
    }
    fn sleep(&self, _: Duration) -> BoxFuture<'static, ()> {
        Box::pin(std::future::ready(()))
    }
}

#[derive(Default)]
struct Net {
    queue: Mutex<VecDeque<(u64, PeerMessage)>>,
}

impl Transport for Net {
    fn send(&self, range_id: u64, message: PeerMessage) {
        self.queue.lock().unwrap().push_back((range_id, message));
    }
}

/// The split key at database `db` (a database boundary of the user namespace).
fn boundary(db: u64) -> Vec<u8> {
    vec![0x03, 0, 0, 0, 0, u8::try_from(db).unwrap()]
}

/// Key `n` of range `range` (1-based): a key of the first database of the range.
fn range_key(range: u64, n: u8) -> Vec<u8> {
    let mut key = boundary(range - 1);
    key.extend([0, 0, 0, 1, b'D', n]);
    key
}

struct Cluster {
    net: Arc<Net>,
    time: Arc<AtomicU64>,
    stores: BTreeMap<u64, Arc<RaftStore>>,
    /// Nodes cut off from the others.
    cut: Vec<u64>,
    /// Whether nodes run their balancing rounds.
    balancing: bool,
    /// Lease transfers started by the balancers.
    transfers: usize,
    steps: usize,
}

fn open(net: &Arc<Net>, id: u64, clock: Arc<NodeClock>) -> Arc<RaftStore> {
    let disk = Arc::new(SimFileSystem::new());
    let engine =
        Arc::new(LsmEngine::open(disk.clone(), Path::new(LSM_DIR), engine_options()).unwrap());
    let log = LogStore::open(disk, Path::new(LOG_DIR), LogStoreOptions::default()).unwrap();
    let hlc = Arc::new(Hlc::new(clock.clone()));
    let options = LeaseOptions {
        clock,
        duration: LEASE,
        max_clock_offset: OFFSET,
    };
    assert!(options.is_valid());
    let store = Arc::new(
        RaftStore::new(engine, Arc::new(Mutex::new(log)), net.clone())
            .with_leases(hlc, options)
            .with_workers(2),
    );
    let split_keys: Vec<Vec<u8>> = (1..RANGES).map(boundary).collect();
    let voters = Membership::voters([1, 2, 3]);
    for descriptor in init_descriptors(store.engine(), &split_keys, &voters).unwrap() {
        store
            .open_range_with(
                &RangeOptions {
                    range_id: descriptor.range_id,
                    replica_id: id,
                    bootstrap: voters.clone(),
                    // Constant per node and the same in every range: node 1 times out first
                    // everywhere, so it starts with every lease (the worst start for balance).
                    election_ticks: 10 + 3 * usize::try_from(id).unwrap(),
                    heartbeat_ticks: 2,
                    election_jitter_ticks: 1,
                    log_retention_entries: 1000,
                },
                descriptor,
            )
            .unwrap();
    }
    store
}

impl Cluster {
    /// Three nodes; node `i`'s clock runs `offsets_ms[i - 1]` ms ahead of the test's time.
    fn new(offsets_ms: [i64; 3]) -> Self {
        let net = Arc::new(Net::default());
        let time = Arc::new(AtomicU64::new(ns(EPOCH)));
        let stores = (1u64..)
            .zip(offsets_ms)
            .map(|(id, ms)| {
                let ahead = i64::try_from(ns(OFFSET)).unwrap() + ms * 1_000_000;
                let clock = Arc::new(NodeClock {
                    time: Arc::clone(&time),
                    ahead: u64::try_from(ahead).unwrap(),
                });
                (id, open(&net, id, clock))
            })
            .collect();
        Self {
            net,
            time,
            stores,
            cut: Vec::new(),
            balancing: false,
            transfers: 0,
            steps: 0,
        }
    }

    fn store(&self, id: u64) -> &Arc<RaftStore> {
        &self.stores[&id]
    }

    fn serves(&self, id: u64, range: u64) -> bool {
        self.store(id).read_fence(range, Timestamp::MIN).is_ok()
    }

    /// The node serving `range` now, if any.
    fn holder(&self, range: u64) -> Option<u64> {
        self.stores
            .keys()
            .copied()
            .find(|id| self.serves(*id, range))
    }

    /// Valid leases per node as the nodes serve them now.
    fn served_counts(&self) -> BTreeMap<u64, usize> {
        let mut counts: BTreeMap<u64, usize> = self.stores.keys().map(|id| (*id, 0)).collect();
        for range in 1..=RANGES {
            if let Some(h) = self.holder(range) {
                *counts.get_mut(&h).unwrap() += 1;
            }
        }
        counts
    }

    /// One step: time moves, every node ticks (and balances every [`BALANCE_EVERY`] steps),
    /// messages between nodes that are not cut off are delivered; then the invariant (module
    /// docs).
    fn step(&mut self) {
        self.steps += 1;
        self.time.fetch_add(ns(STEP), Ordering::SeqCst);
        for store in self.stores.values() {
            store.tick();
        }
        if self.balancing && self.steps.is_multiple_of(BALANCE_EVERY) {
            for (id, store) in &self.stores {
                if !self.cut.contains(id) && store.balance_leases(*id).is_some() {
                    self.transfers += 1;
                }
            }
        }
        loop {
            let Some((range, message)) = self.net.queue.lock().unwrap().pop_front() else {
                break;
            };
            if self.cut.contains(&message.from()) || self.cut.contains(&message.to()) {
                continue;
            }
            if let Some(store) = self.stores.get(&message.to()) {
                store.step(range, message);
            }
        }
        for range in 1..=RANGES {
            let serving: Vec<u64> = self
                .stores
                .keys()
                .copied()
                .filter(|id| self.serves(*id, range))
                .collect();
            assert!(
                serving.len() <= 1,
                "range {range}: two leaseholders at once: {serving:?} (step {})",
                self.steps
            );
        }
    }

    fn run_until(&mut self, what: &str, mut done: impl FnMut(&Self) -> bool) {
        for _ in 0..5000 {
            if done(self) {
                return;
            }
            self.step();
        }
        panic!("never happened: {what}");
    }

    /// Proposes a put of key `n` of `range` on its holder and runs until it is acknowledged.
    fn put(&mut self, range: u64, n: u8) {
        self.run_until("a holder of the range", |c| c.holder(range).is_some());
        let holder = self.holder(range).unwrap();
        let mut batch = WriteBatch::new();
        batch.put(&range_key(range, n), vec![n]);
        let cmd = ReplicaCommand::new(Timestamp::new(1, 0), batch);
        let ticket = self.store(holder).start(range, &cmd).unwrap();
        let mut outcome = None;
        self.run_until("the outcome of a proposal", |c| {
            outcome = outcome.take().or_else(|| c.store(holder).poll(&ticket));
            outcome.is_some()
        });
        outcome.unwrap().unwrap();
    }

    fn has(&self, id: u64, range: u64, n: u8) -> bool {
        self.store(id)
            .engine()
            .get(&range_key(range, n), None)
            .unwrap()
            .is_some()
    }

    /// Runs until every range is served, then until no balancer moved a lease for
    /// `quiet` steps; returns the steps it took.
    fn settle(&mut self, quiet: usize) -> usize {
        let start = self.steps;
        self.run_until("every range served", |c| {
            (1..=RANGES).all(|r| c.holder(r).is_some())
        });
        let mut last = (self.transfers, self.steps);
        for _ in 0..20_000 {
            self.step();
            if self.transfers != last.0 {
                last = (self.transfers, self.steps);
            } else if self.steps - last.1 >= quiet && (1..=RANGES).all(|r| self.holder(r).is_some())
            {
                return self.steps - start;
            }
        }
        panic!("the leases never settled: {:?}", self.served_counts());
    }
}

/// AC-MM-003's bound: every node within mean ± 20 %.
fn assert_balanced(counts: &BTreeMap<u64, usize>) {
    let total: usize = counts.values().sum();
    assert_eq!(total, usize::try_from(RANGES).unwrap(), "{counts:?}");
    #[allow(clippy::cast_precision_loss)]
    let mean = total as f64 / counts.len() as f64;
    for (node, n) in counts {
        #[allow(clippy::cast_precision_loss)]
        let n = *n as f64;
        assert!(
            n <= mean * 1.2 && n >= mean * 0.8,
            "node {node} holds {n} leases, mean {mean}: {counts:?}"
        );
    }
}

/// TC-MM-008 (AC-MM-003): node 1 starts with every lease (it times out first in every range);
/// with balancing on, the leases spread until every node holds the mean ± 20 %, with no two
/// leaseholders of a range at any step, writes acknowledged before, during and after the moves
/// all present on every node, and no further transfer at steady state.
#[test]
fn tc_mm_008_leases_spread_evenly_and_stay_put_at_steady_state() {
    for offsets in [[0, 0, 0], [-250, 250, 0]] {
        let mut cluster = Cluster::new(offsets);
        cluster.run_until("node 1 serves every range", |c| {
            (1..=RANGES).all(|r| c.serves(1, r))
        });
        assert_eq!(cluster.served_counts()[&1], 12);
        for range in 1..=RANGES {
            cluster.put(range, 1);
        }

        cluster.balancing = true;
        // Writes while leases move: each goes to whoever serves its range at that step.
        for range in 1..=RANGES {
            cluster.put(range, 2);
            for _ in 0..BALANCE_EVERY {
                cluster.step();
            }
        }
        cluster.settle(100);
        let counts = cluster.served_counts();
        assert_balanced(&counts);
        assert!(cluster.transfers >= 8, "{} transfers", cluster.transfers);
        // Every node's own view agrees with what the nodes serve.
        for store in cluster.stores.values() {
            let view = lease_counts(&store.lease_view());
            assert_eq!(view, counts, "a node's view of the leases");
        }

        // Steady state: leases are extended in place, nothing moves.
        let (transfers, holders) = (
            cluster.transfers,
            (1..=RANGES).map(|r| cluster.holder(r)).collect::<Vec<_>>(),
        );
        for _ in 0..300 {
            cluster.step();
        }
        assert_eq!(
            cluster.transfers, transfers,
            "a lease moved at steady state"
        );
        assert_eq!(
            (1..=RANGES).map(|r| cluster.holder(r)).collect::<Vec<_>>(),
            holders
        );

        for range in 1..=RANGES {
            cluster.put(range, 3);
        }
        cluster.run_until("every write on every node", |c| {
            c.stores
                .keys()
                .all(|id| (1..=RANGES).all(|r| (1..=3).all(|n| c.has(*id, r, n))))
        });
    }
}

/// TC-MM-008: after a node is cut off, its leases expire and the others take them; once it is
/// back, balancing gives it its share again (FR-MM-002 "at steady state").
#[test]
fn tc_mm_008_leases_rebalance_after_a_node_returns() {
    let mut cluster = Cluster::new([0, 0, 0]);
    cluster.balancing = true;
    cluster.settle(50);
    assert_balanced(&cluster.served_counts());

    cluster.cut.push(3);
    cluster.run_until("nodes 1 and 2 serve every range", |c| {
        (1..=RANGES).all(|r| c.holder(r).is_some_and(|h| h != 3))
    });
    for range in 1..=RANGES {
        cluster.put(range, 4);
    }
    let without = cluster.served_counts();
    assert_eq!(without[&3], 0, "{without:?}");
    assert_eq!(without[&1] + without[&2], 12, "{without:?}");

    cluster.cut.clear();
    cluster.settle(100);
    assert_balanced(&cluster.served_counts());
    cluster.run_until("node 3 caught up", |c| (1..=RANGES).all(|r| c.has(3, r, 4)));
}

/// TC-MM-008 / FR-MM-002, the transfer API's refusals and a completed transfer: the old holder
/// stops serving the moment the transfer starts (before the entry is even committed), the new
/// holder serves once it leads, under a higher sequence that starts above every read the old
/// holder served.
#[test]
fn tc_mm_008_lease_transfer_moves_one_lease_safely_and_refuses_what_cannot_complete() {
    let mut cluster = Cluster::new([0, 0, 0]);
    cluster.run_until("node 1 serves every range", |c| {
        (1..=RANGES).all(|r| c.serves(1, r))
    });
    let range = 5;
    cluster.put(range, 1);

    // Not the holder: RGN-3001 naming the holder.
    let e = cluster.store(2).transfer_lease(range, 3).unwrap_err();
    assert_eq!(e.code(), ErrorCode::NotLeaseholder, "{e}");
    assert_eq!(e.details().get("leader").map(String::as_str), Some("1"));
    // Not another voter.
    for to in [1, 9] {
        let e = cluster.store(1).transfer_lease(range, to).unwrap_err();
        assert_eq!(e.code(), ErrorCode::InvalidArgument, "{e}");
        assert_eq!(
            e.details().get("field").map(String::as_str),
            Some("target_node")
        );
    }
    // A target cut off for longer than an election timeout is not ready.
    cluster.cut.push(3);
    for _ in 0..60 {
        cluster.step();
    }
    let e = cluster.store(1).transfer_lease(range, 3).unwrap_err();
    assert_eq!(e.code(), ErrorCode::Unavailable, "{e}");
    assert_eq!(
        e.details().get("reason").map(String::as_str),
        Some("target_not_ready")
    );
    assert!(
        cluster.serves(1, range),
        "a refused transfer changes nothing"
    );
    cluster.cut.clear();
    cluster.run_until("node 3 ready", |c| {
        c.store(1)
            .lease_view()
            .iter()
            .find(|r| r.range_id == range)
            .is_some_and(|r| r.ready_targets.contains(&3))
    });

    // A read served by the old holder just before the transfer, half a second ahead of the
    // clocks (still covered by its lease, which keeps more than half its duration).
    let read_at = Timestamp::new(cluster.time.load(Ordering::SeqCst) + ns(OFFSET), 0);
    let before = cluster.store(1).lease(range).unwrap();
    cluster.store(1).read_fence(range, read_at).unwrap();
    cluster.store(1).transfer_lease(range, 3).unwrap();
    // It stopped at once, before anything replicated.
    assert!(!cluster.serves(1, range));
    // A second transfer meanwhile is refused (it no longer holds a usable lease).
    let e = cluster.store(1).transfer_lease(range, 2).unwrap_err();
    assert_eq!(e.code(), ErrorCode::NotLeaseholder, "{e}");
    cluster.run_until("node 3 serves the range", |c| c.serves(3, range));
    let after = cluster.store(3).lease(range).unwrap();
    assert_eq!(
        (after.holder, after.sequence),
        (3, before.sequence + 1),
        "{after:?}"
    );
    assert!(
        after.start > read_at,
        "{after:?} starts at or below a served read"
    );
    assert_eq!(cluster.store(1).leaseholder(range), Some(3));
    // The other ranges did not move.
    assert!(
        (1..=RANGES)
            .filter(|r| *r != range)
            .all(|r| cluster.serves(1, r))
    );
    // The new holder writes; everyone gets it.
    cluster.put(range, 2);
    cluster.run_until("the write on every node", |c| {
        c.stores
            .keys()
            .all(|id| c.has(*id, range, 1) && c.has(*id, range, 2))
    });
}
