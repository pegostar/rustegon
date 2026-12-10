// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Epoch leases on a `RaftStore` (ADR-045, DEC-038; replication.md §4 "Epoch leases";
//! FR-CON-001, FR-REP-004): three nodes on a simulated network, each with a clock of its own
//! and a liveness view, heartbeating into an in-memory liveness table that stands for range 1
//! (the production rule functions decide every write, PD-682). The data range starts at `0x03`,
//! so it does not hold liveness records and runs v2 leases.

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

use common::{LOG_DIR, LSM_DIR, Op, RANGE, command, engine_options};
use rustegon_cluster::{
    lease::{Lease, LeaseOptions, LeaseTerm},
    liveness::{
        LivenessOptions, LivenessRecord, NodeLiveness, heartbeat_record, increment_epoch_record,
    },
    raft_replica::{RaftStore, RangeOptions, Ticket, Transport},
    range_desc::RangeDescriptor,
};
use rustegon_mvcc::{Hlc, ReplicaError, Timestamp};
use rustegon_raft::{
    LogStore, LogStoreOptions,
    group::{Membership, PeerMessage},
};
use rustegon_sim::SimFileSystem;
use rustegon_sim_api::{BoxFuture, Clock};
use rustegon_storage::LsmEngine;

/// One step of simulated time: the Raft tick.
const STEP: Duration = Duration::from_millis(100);
/// `raft.lease_duration_ms` (v1 leases: the fallback, ADR-045 point 7).
const LEASE: Duration = Duration::from_secs(3);
/// The clock bound of consistency.md §6.
const OFFSET: Duration = Duration::from_millis(500);
/// Where every clock starts.
const EPOCH: Duration = Duration::from_secs(1_000_000);
/// A failed heartbeat is tried again after this long, as `rustegond` does.
const RETRY: Duration = Duration::from_millis(500);

fn ns(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap()
}

/// A node's clock: the test's time plus the node's offset.
struct NodeClock {
    time: Arc<AtomicU64>,
    /// Nanoseconds ahead of the test's time, plus `ns(OFFSET)`.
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
    queue: Mutex<VecDeque<PeerMessage>>,
}

impl Transport for Net {
    fn send(&self, _range_id: u64, message: PeerMessage) {
        self.queue.lock().unwrap().push_back(message);
    }
}

struct Node {
    store: Arc<RaftStore>,
    liveness: Arc<NodeLiveness>,
    /// Test time of the next heartbeat.
    next_heartbeat: u64,
}

struct Cluster {
    net: Arc<Net>,
    time: Arc<AtomicU64>,
    nodes: BTreeMap<u64, Node>,
    /// The liveness records (range 1).
    table: BTreeMap<u64, LivenessRecord>,
    /// Range 1 serves nothing (heartbeats and increments fail).
    range1_down: bool,
    /// Nodes cut off from the data range's other replicas.
    cut: Vec<u64>,
    /// Nodes that cannot reach range 1.
    unreachable: Vec<u64>,
    /// Nodes that do not tick and do not heartbeat (a stalled process).
    paused: Vec<u64>,
    /// The nodes that could serve a read, at every step so far.
    served: Vec<Vec<u64>>,
    /// Increments committed: (node, new epoch, the incrementer's clock).
    increments: Vec<(u64, u64, Timestamp)>,
}

fn open(net: &Arc<Net>, id: u64, clock: &Arc<NodeClock>) -> (Arc<RaftStore>, Arc<NodeLiveness>) {
    let disk = Arc::new(SimFileSystem::new());
    let engine =
        Arc::new(LsmEngine::open(disk.clone(), Path::new(LSM_DIR), engine_options()).unwrap());
    let log = LogStore::open(disk, Path::new(LOG_DIR), LogStoreOptions::default()).unwrap();
    let hlc = Arc::new(Hlc::new(clock.clone()));
    let liveness = Arc::new(NodeLiveness::new(
        id,
        LivenessOptions::default(),
        clock.clone(),
    ));
    let store = Arc::new(
        RaftStore::new(engine, Arc::new(Mutex::new(log)), net.clone())
            .with_leases(
                Arc::clone(&hlc),
                LeaseOptions {
                    clock: clock.clone(),
                    duration: LEASE,
                    max_clock_offset: OFFSET,
                },
            )
            .with_liveness(Arc::clone(&liveness)),
    );
    store
        .open_range_with(
            &RangeOptions {
                range_id: RANGE,
                replica_id: id,
                bootstrap: Membership::voters([1, 2, 3]),
                election_ticks: 10 + 3 * usize::try_from(id).unwrap(),
                heartbeat_ticks: 2,
                election_jitter_ticks: 1,
                log_retention_entries: 1000,
            },
            RangeDescriptor::bounded(RANGE, vec![0x03], Vec::new()),
        )
        .unwrap();
    (store, liveness)
}

impl Cluster {
    fn new(offsets_ms: [i64; 3]) -> Self {
        let net = Arc::new(Net::default());
        let time = Arc::new(AtomicU64::new(ns(EPOCH)));
        let nodes = (1u64..)
            .zip(offsets_ms)
            .map(|(id, ms)| {
                let ahead = i64::try_from(ns(OFFSET)).unwrap() + ms * 1_000_000;
                let clock = Arc::new(NodeClock {
                    time: Arc::clone(&time),
                    ahead: u64::try_from(ahead).unwrap(),
                });
                let (store, liveness) = open(&net, id, &clock);
                let node = Node {
                    store,
                    liveness,
                    next_heartbeat: 0,
                };
                (id, node)
            })
            .collect();
        Self {
            net,
            time,
            nodes,
            table: BTreeMap::new(),
            range1_down: false,
            cut: Vec::new(),
            unreachable: Vec::new(),
            paused: Vec::new(),
            served: Vec::new(),
            increments: Vec::new(),
        }
    }

    fn store(&self, id: u64) -> &Arc<RaftStore> {
        &self.nodes[&id].store
    }

    fn lease(&self, id: u64) -> Lease {
        self.store(id).lease(RANGE).unwrap()
    }

    fn serves(&self, id: u64) -> bool {
        self.store(id).read_fence(RANGE, Timestamp::MIN).is_ok()
    }

    fn reaches_range1(&self, id: u64) -> bool {
        !self.range1_down && !self.unreachable.contains(&id) && !self.paused.contains(&id)
    }

    /// The liveness traffic of one step: due heartbeats, then the increments the stores
    /// asked for, each applied to the table by the production rules, as range 1's
    /// serializable transactions would.
    fn liveness_round(&mut self) {
        let now = self.time.load(Ordering::SeqCst);
        let ids: Vec<u64> = self.nodes.keys().copied().collect();
        for id in &ids {
            if !self.reaches_range1(*id) || now < self.nodes[id].next_heartbeat {
                continue;
            }
            let node = &self.nodes[id];
            let view = Arc::clone(&node.liveness);
            let result = heartbeat_record(
                self.table.get(id),
                *id,
                view.held_epoch(),
                view.now(),
                view.options().expiry,
            );
            let wait = if let Ok(record) = result {
                self.table.insert(*id, record);
                view.heartbeat_committed(record);
                view.observe(self.table.values().copied());
                view.options().heartbeat_interval
            } else {
                view.lose_epoch();
                RETRY
            };
            self.nodes.get_mut(id).unwrap().next_heartbeat = now + ns(wait);
        }
        for id in &ids {
            let wanted = self.store(*id).take_epoch_increments();
            if !self.reaches_range1(*id) {
                continue;
            }
            let view = Arc::clone(&self.nodes[id].liveness);
            for (target, epoch) in wanted {
                let at = view.now();
                match increment_epoch_record(self.table.get(&target), target, epoch, at) {
                    Ok(record) => {
                        self.table.insert(target, record);
                        view.observe([record]);
                        self.increments.push((target, record.epoch, at));
                    }
                    Err(_) => view.observe(self.table.values().copied()),
                }
            }
        }
    }

    /// One step: time moves, the liveness traffic runs, every node that is not paused ticks,
    /// every message between nodes not cut off is delivered. Then the invariant: **at no
    /// instant do two nodes serve reads** (each by its own clock).
    fn step(&mut self) {
        self.time.fetch_add(ns(STEP), Ordering::SeqCst);
        self.liveness_round();
        for (id, node) in &self.nodes {
            if !self.paused.contains(id) {
                node.store.tick();
            }
        }
        loop {
            let Some(message) = self.net.queue.lock().unwrap().pop_front() else {
                break;
            };
            let lost = |id: u64| self.cut.contains(&id) || self.paused.contains(&id);
            if lost(message.from()) || lost(message.to()) {
                continue;
            }
            if let Some(node) = self.nodes.get(&message.to()) {
                node.store.step(RANGE, message);
            }
        }
        let serving: Vec<u64> = self
            .nodes
            .keys()
            .copied()
            .filter(|id| self.serves(*id))
            .collect();
        assert!(serving.len() <= 1, "two leaseholders at once: {serving:?}");
        self.served.push(serving);
    }

    fn run_until(&mut self, what: &str, mut done: impl FnMut(&Self) -> bool) -> usize {
        for steps in 0..3000 {
            if done(self) {
                return steps;
            }
            self.step();
        }
        panic!("never happened: {what}");
    }

    /// The node serving under an epoch lease, once one does.
    fn epoch_holder(&mut self) -> u64 {
        self.run_until("an epoch leaseholder", |c| {
            c.nodes
                .keys()
                .any(|id| c.serves(*id) && c.lease(*id).epoch().is_some())
        });
        *self.nodes.keys().find(|id| self.serves(**id)).unwrap()
    }

    fn try_put(&mut self, id: u64, k: u8) -> Result<(), ReplicaError> {
        let ticket: Ticket = self
            .store(id)
            .start(RANGE, &command(&[Op::Put(k, vec![k])], 1))?;
        let mut outcome = None;
        self.run_until("the outcome of a proposal", |c| {
            outcome = outcome.take().or_else(|| c.store(id).poll(&ticket));
            outcome.is_some()
        });
        outcome.unwrap().map(|_| ())
    }
}

/// ADR-045 point 4, FR-REP-004: the epoch leaseholder stalls (no tick, no heartbeat, nothing
/// heard). The new leader neither serves nor increments while the holder's record is live by
/// its clock; once it expired it increments the epoch (in range 1), then takes the lease with
/// a start at or above the record's expiration. Never two holders at once (clocks at the edge
/// of the bound: the old holder 250 ms behind, the others 250 ms ahead), and the failover fits
/// in the expiry, the clock margin and a few ticks.
#[test]
fn fr_rep_004_epoch_lease_taken_over_only_after_the_increment() {
    let mut cluster = Cluster::new([-250, 250, 250]);
    let old = cluster.epoch_holder();
    assert_eq!(old, 1, "node 1 times out first");
    cluster.try_put(old, 1).unwrap();
    let lease = cluster.lease(old);
    let epoch = lease.epoch().unwrap();
    // No extension entry: the lease entry stays the same while the holder serves.
    let applied = cluster.store(old).applied_state(RANGE).applied_index;
    for _ in 0..50 {
        cluster.step();
    }
    assert_eq!(cluster.lease(old), lease);
    assert_eq!(
        cluster.store(old).applied_state(RANGE).applied_index,
        applied,
        "an epoch lease logs nothing while its holder heartbeats"
    );

    cluster.paused.push(old);
    let before = cluster.served.len();
    let expiration = cluster.table[&old].expiration;
    cluster.run_until("a new leader", |c| {
        [2, 3].iter().any(|id| c.store(*id).leads_applied(RANGE))
    });
    let new = *[2, 3]
        .iter()
        .find(|id| cluster.store(**id).leads_applied(RANGE))
        .unwrap();
    cluster.run_until("the new leader to serve", |c| c.serves(new));
    // The increment came first, and only once the record had expired by its writer's clock.
    let &(target, bumped, at) = cluster.increments.first().expect("an increment");
    assert_eq!((target, bumped), (old, epoch + 1));
    assert!(at >= expiration, "{at:?} {expiration:?}");
    let taken = cluster.lease(new);
    assert_eq!((taken.holder, taken.sequence), (new, lease.sequence + 1));
    assert_eq!(taken.epoch(), cluster.nodes[&new].liveness.held_epoch());
    assert!(taken.start >= expiration, "{taken:?} {expiration:?}");
    // The old holder stopped strictly before the new one started.
    let history = &cluster.served[before..];
    let last_old = history.iter().rposition(|s| s.contains(&old));
    let first_new = history.iter().position(|s| s.contains(&new)).unwrap();
    assert!(
        last_old.is_none_or(|l| l < first_new),
        "{last_old:?} {first_new}"
    );
    // FR-REP-004 at this scale: expiry + clock margin + a few ticks.
    let waited = Duration::from_millis(u64::try_from(first_new).unwrap() * 100);
    assert!(waited <= Duration::from_millis(4000), "{waited:?}");
    cluster.try_put(new, 2).unwrap();
}

/// ADR-045 point 4 / PD-681: while the holder's record stays live, nobody takes its lease, even
/// when it lost contact with its range's other replicas (it still heartbeats): no increment
/// commits, nobody else serves; the leader hands its leadership to the holder, which serves
/// again once the partition heals.
#[test]
fn fr_rep_004_epoch_lease_is_not_taken_while_the_holder_is_live() {
    let mut cluster = Cluster::new([0, 0, 0]);
    let old = cluster.epoch_holder();
    cluster.cut.push(old);
    // Twice the expiry, with the holder heartbeating all along.
    for _ in 0..60 {
        cluster.step();
        for id in [2, 3] {
            assert!(!cluster.serves(id), "node {id} serves a live node's lease");
        }
    }
    assert!(cluster.increments.is_empty(), "{:?}", cluster.increments);
    assert_eq!(cluster.lease(2).holder, old);
    cluster.cut.clear();
    cluster.run_until("the holder to serve again", |c| c.serves(old));
    assert_eq!(cluster.lease(old).holder, old);
    cluster.try_put(old, 3).unwrap();
}

/// Negative control (ADR-045 point 3): a holder that no longer holds its lease's epoch does not
/// serve under that lease, although its record is still live by its clock; it serves again
/// only under a new lease (a higher sequence) after its next incarnation.
#[test]
fn fr_rep_004_stale_epoch_holder_cannot_serve() {
    let mut cluster = Cluster::new([0, 0, 0]);
    let holder = cluster.epoch_holder();
    let lease = cluster.lease(holder);
    let epoch = lease.epoch().unwrap();
    let view = Arc::clone(&cluster.nodes[&holder].liveness);
    assert!(view.is_live(holder));
    assert!(view.own_lease_until(epoch).is_some());
    // The epoch is lost (as when a heartbeat finds it incremented); the record is still live.
    view.lose_epoch();
    assert!(view.is_live(holder) && view.own_lease_until(epoch).is_none());
    // Nothing else runs: the next round of passes withdraws the lease from the reads.
    cluster.unreachable.push(holder);
    cluster.step();
    let now = cluster.lease(holder);
    assert!(
        !cluster.serves(holder) || now.sequence > lease.sequence,
        "served under the lost epoch: {now:?}"
    );
    cluster.unreachable.clear();
    cluster.run_until("a new incarnation's lease", |c| {
        let epoch = c.lease(holder).epoch();
        c.serves(holder) && epoch.is_some() && epoch == c.nodes[&holder].liveness.held_epoch()
    });
    let again = cluster.lease(holder);
    assert!(
        again.sequence > lease.sequence && again.epoch() > Some(epoch),
        "{again:?}"
    );
}

/// ADR-045 point 3, the clock-margin edge: the holder serves a read at `E − offset − 1ns` and
/// refuses one at `E − offset`, `E` its own record's expiration.
#[test]
fn fr_rep_004_epoch_lease_read_stops_at_the_clock_margin() {
    let mut cluster = Cluster::new([0, 0, 0]);
    let holder = cluster.epoch_holder();
    let epoch = cluster.lease(holder).epoch().unwrap();
    let until = cluster.nodes[&holder]
        .liveness
        .own_lease_until(epoch)
        .unwrap()
        .wall;
    let store = cluster.store(holder);
    assert!(
        store
            .read_fence(RANGE, Timestamp::new(until - ns(OFFSET) - 1, 0))
            .is_ok()
    );
    assert!(
        store
            .read_fence(RANGE, Timestamp::new(until - ns(OFFSET), 0))
            .is_err()
    );
}

/// ADR-045 point 7 (PD-632's risk): range 1 serves nothing for longer than the expiry. The
/// holder falls back to a v1 lease through its own log before its record expires and keeps
/// serving throughout; once heartbeats commit again it converts back to an epoch lease, with
/// the same sequence and start. Nobody's epoch is incremented.
#[test]
fn fr_rep_004_epoch_lease_falls_back_while_range_1_is_down() {
    let mut cluster = Cluster::new([0, 200, -200]);
    let holder = cluster.epoch_holder();
    let lease = cluster.lease(holder);
    let before = cluster.store(holder).epoch_lease_fallbacks();
    cluster.range1_down = true;
    for _ in 0..60 {
        cluster.step();
        assert!(cluster.serves(holder), "the holder stopped serving");
    }
    let fallback = cluster.lease(holder);
    assert!(
        matches!(fallback.term, LeaseTerm::Expiration(_)),
        "{fallback:?}"
    );
    // Counted for the flap-rate metric (PD-684); no fallback before range 1 went down.
    assert!(cluster.store(holder).epoch_lease_fallbacks() > before);
    assert_eq!(
        (fallback.sequence, fallback.start),
        (lease.sequence, lease.start)
    );
    cluster.range1_down = false;
    cluster.run_until("the epoch lease again", |c| {
        c.lease(holder).epoch().is_some()
    });
    let back = cluster.lease(holder);
    assert_eq!((back.sequence, back.start), (lease.sequence, lease.start));
    assert!(cluster.increments.is_empty(), "{:?}", cluster.increments);
    assert!(
        cluster
            .served
            .iter()
            .rev()
            .take(60)
            .all(|s| s == &vec![holder])
    );
}

/// ADR-045 point 5, FR-MM-002: a transfer gives the target an epoch lease under its epoch; the
/// target serves at once (it leads), the old holder never again.
#[test]
fn fr_rep_004_epoch_lease_transfer() {
    let mut cluster = Cluster::new([0, 0, 0]);
    let old = cluster.epoch_holder();
    let to = if old == 2 { 3 } else { 2 };
    cluster.run_until("the target to catch up", |c| {
        c.store(old).transfer_lease(RANGE, to).is_ok()
    });
    cluster.run_until("the target to serve", |c| c.serves(to));
    // A v1 lease when the old holder's view had no record of the target yet; the target then
    // converts it (ADR-045 points 5 and 7).
    cluster.run_until("the target's epoch lease", |c| {
        c.lease(to).epoch().is_some()
    });
    let moved = cluster.lease(to);
    assert_eq!(moved.holder, to);
    assert_eq!(moved.epoch(), cluster.nodes[&to].liveness.held_epoch());
    for _ in 0..40 {
        cluster.step();
        assert!(!cluster.serves(old));
    }
    cluster.try_put(to, 4).unwrap();
}
