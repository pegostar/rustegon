// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Range leases on a `RaftStore` (replication.md §4 "Expiration leases through the range's
//! log"; ADR-026, FR-CON-001, FR-REP-004, PD-360…PD-363): three nodes on a simulated network,
//! each with a clock of its own that the test moves.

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

use common::{LOG_DIR, LSM_DIR, Op, RANGE, command, engine_options, key};
use rustegon_cluster::{
    clock_offset::{self, OffsetMonitor},
    lease::LeaseOptions,
    raft_replica::{RaftReplica, RaftStore, RangeOptions, Ticket, Transport},
    range_desc::{INITIAL_GENERATION, RangeDescriptor},
};
use rustegon_mvcc::{Hlc, Replica, ReplicaError, Timestamp};
use rustegon_raft::{
    LogStore, LogStoreOptions,
    group::{Membership, PeerMessage},
};
use rustegon_sim::{CrashMode, SimFileSystem};
use rustegon_sim_api::{BoxFuture, Clock};
use rustegon_storage::LsmEngine;

/// One step of simulated time: the Raft tick.
const STEP: Duration = Duration::from_millis(100);
/// The lease duration of ADR-026.
const LEASE: Duration = Duration::from_secs(9);
/// The clock bound of consistency.md §6.
const OFFSET: Duration = Duration::from_millis(500);
/// Where every clock starts.
const EPOCH: Duration = Duration::from_secs(1_000_000);

fn ns(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap()
}

/// A node's clock: the test's time plus the node's offset.
struct NodeClock {
    time: Arc<AtomicU64>,
    /// Nanoseconds this node runs ahead of the test's time, plus `ns(OFFSET)` (so that a node
    /// behind has a positive value).
    ahead: AtomicU64,
}

impl NodeClock {
    fn now(&self) -> Duration {
        Duration::from_nanos(
            self.time.load(Ordering::SeqCst) + self.ahead.load(Ordering::SeqCst) - ns(OFFSET),
        )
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
    hlc: Arc<Hlc>,
    clock: Arc<NodeClock>,
    disk: Arc<SimFileSystem>,
}

/// Three nodes; node `i`'s clock runs `offsets[i - 1]` milliseconds ahead of the test's time.
struct Cluster {
    net: Arc<Net>,
    time: Arc<AtomicU64>,
    nodes: BTreeMap<u64, Node>,
    /// Nodes cut off from the others.
    cut: Vec<u64>,
    /// Nodes that do not tick (a stalled process: it steps down from nothing).
    paused: Vec<u64>,
    /// The nodes that could serve a read, at every step so far (see [`Cluster::step`]).
    served: Vec<Vec<u64>>,
    /// Whether [`Cluster::step`] asserts that at most one node serves (cleared only by the
    /// negative control of a test that breaks the clock bound on purpose).
    exclusive: bool,
}

fn open(net: &Arc<Net>, id: u64, disk: &Arc<SimFileSystem>, clock: &Arc<NodeClock>) -> Node {
    let engine =
        Arc::new(LsmEngine::open(disk.clone(), Path::new(LSM_DIR), engine_options()).unwrap());
    let log = LogStore::open(disk.clone(), Path::new(LOG_DIR), LogStoreOptions::default()).unwrap();
    let hlc = Arc::new(Hlc::new(clock.clone()));
    let options = LeaseOptions {
        clock: clock.clone(),
        duration: LEASE,
        max_clock_offset: OFFSET,
    };
    assert!(options.is_valid());
    let store = Arc::new(
        RaftStore::new(engine, Arc::new(Mutex::new(log)), net.clone())
            .with_leases(Arc::clone(&hlc), options),
    );
    store
        .open_range(&RangeOptions {
            range_id: RANGE,
            replica_id: id,
            bootstrap: Membership::voters([1, 2, 3]),
            // Constant per node: node 1 times out first.
            election_ticks: 10 + 3 * usize::try_from(id).unwrap(),
            heartbeat_ticks: 2,
            election_jitter_ticks: 1,
            log_retention_entries: 1000,
        })
        .unwrap();
    Node {
        store,
        hlc,
        clock: Arc::clone(clock),
        disk: Arc::clone(disk),
    }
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
                    ahead: AtomicU64::new(u64::try_from(ahead).unwrap()),
                });
                let disk = Arc::new(SimFileSystem::new());
                (id, open(&net, id, &disk, &clock))
            })
            .collect();
        Self {
            net,
            time,
            nodes,
            cut: Vec::new(),
            paused: Vec::new(),
            served: Vec::new(),
            exclusive: true,
        }
    }

    fn store(&self, id: u64) -> &Arc<RaftStore> {
        &self.nodes[&id].store
    }

    /// Whether node `id` would serve a read at its current time.
    fn serves(&self, id: u64) -> bool {
        self.store(id).read_fence(RANGE, Timestamp::MIN).is_ok()
    }

    /// One step: time moves, every node that is not paused ticks, every message between nodes
    /// that are not cut off is delivered. Then the invariant of every test here: **at no
    /// instant do two nodes serve reads** (each by its own clock).
    fn step(&mut self) {
        self.time.fetch_add(ns(STEP), Ordering::SeqCst);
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
        assert!(
            !self.exclusive || serving.len() <= 1,
            "two leaseholders at once: {serving:?}"
        );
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

    /// The node that serves, once one does.
    fn holder(&mut self) -> u64 {
        self.run_until("a leaseholder", |c| c.nodes.keys().any(|id| c.serves(*id)));
        *self.nodes.keys().find(|id| self.serves(**id)).unwrap()
    }

    /// Proposes `Put(k)` on node `id` and runs until its outcome is known.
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

    /// Proposes `Put(k)` on node `id` and runs until it is acknowledged.
    fn put(&mut self, id: u64, k: u8) {
        self.try_put(id, k).unwrap();
    }

    fn has(&self, id: u64, k: u8) -> bool {
        self.store(id)
            .engine()
            .get(&key(k), None)
            .unwrap()
            .is_some()
    }
}

fn not_leader<T: std::fmt::Debug>(result: &Result<T, ReplicaError>) -> bool {
    matches!(result, Err(ReplicaError::NotLeader { .. }))
}

/// TC-REP-016: a deposed leader never serves a stale read. The leaseholder stalls (it neither
/// ticks nor hears anything, so it still believes it leads and holds its lease); the others
/// elect a leader, which takes the lease only once the old one expired on its clocks, and
/// acknowledge a write. The old holder, asked for a read at any moment, has refused since
/// before the new lease existed, although nothing told it. Clocks at the edge of the bound: the
/// old holder 250 ms behind, the others 250 ms ahead.
#[test]
fn tc_rep_016_stalled_leaseholder_refuses_reads_before_the_new_leader_serves() {
    let mut cluster = Cluster::new([-250, 250, 250]);
    let old = cluster.holder();
    assert_eq!(old, 1, "node 1 times out first");
    cluster.put(old, 1);
    let lease = cluster.store(old).lease(RANGE).unwrap();
    assert_eq!((lease.holder, lease.sequence), (old, 1));
    // A follower serves nothing and names the leader; so does a proposal on it.
    let refused = cluster.store(2).read_fence(RANGE, Timestamp::MIN);
    assert!(
        matches!(refused, Err(ReplicaError::NotLeader { leader: Some(l), .. }) if l == old),
        "{refused:?}"
    );
    assert!(not_leader(
        &cluster
            .store(2)
            .start(RANGE, &command(&[Op::Put(9, vec![9])], 1))
    ));

    cluster.paused.push(old);
    let before = cluster.served.len();
    // The new leader leads long before it may serve: it waits the old lease out (ADR-026).
    cluster.run_until("a new leader", |c| {
        [2, 3].iter().any(|id| c.store(*id).leads_applied(RANGE))
    });
    let new = *[2, 3]
        .iter()
        .find(|id| cluster.store(**id).leads_applied(RANGE))
        .unwrap();
    assert!(cluster.serves(old) && !cluster.serves(new));
    assert!(cluster.store(old).is_leader(RANGE), "it never heard");
    assert!(not_leader(
        &cluster
            .store(new)
            .start(RANGE, &command(&[Op::Put(9, vec![9])], 1))
    ));
    cluster.run_until("the new leader to serve", |c| c.serves(new));
    // By then the old holder's lease, as extended last, expired on the new leader's clock.
    let expired = cluster
        .store(old)
        .lease(RANGE)
        .unwrap()
        .expiration()
        .unwrap()
        .wall;
    assert!(ns(cluster.nodes[&new].clock.now()) >= expired);
    let taken = cluster.store(new).lease(RANGE).unwrap();
    assert_eq!((taken.holder, taken.sequence), (new, 2));
    assert!(taken.start.wall >= expired, "{taken:?}");
    // FR-REP-004: a new leaseholder within the lease duration and the clock margin (the
    // election ran meanwhile).
    let waited = cluster.served.len() - before;
    assert!(
        waited <= usize::try_from((LEASE + 2 * OFFSET).as_millis() / STEP.as_millis()).unwrap(),
        "{waited} steps"
    );
    // The old holder stopped strictly before the new one started (the step invariant says
    // "not both"; here: a gap, the clock margin).
    let history = &cluster.served[before..];
    let last_old = history.iter().rposition(|s| s.contains(&old)).unwrap();
    let first_new = history.iter().position(|s| s.contains(&new)).unwrap();
    assert!(last_old < first_new, "{last_old} {first_new}");

    // The write the old holder cannot have: acknowledged by the new one.
    cluster.put(new, 2);
    assert!(!cluster.has(old, 2), "the stalled node is behind");
    assert!(cluster.store(old).is_leader(RANGE));
    let stale = cluster.store(old).read_fence(RANGE, Timestamp::MIN);
    assert!(not_leader(&stale), "a stale read was served: {stale:?}");
    // Nor a write: its evaluation fence is closed.
    assert!(cluster.store(old).fence_lease(RANGE).is_none());

    // Back in the group it follows, and still serves nothing.
    cluster.paused.clear();
    cluster.run_until("the old holder to catch up", |c| c.has(old, 2));
    assert!(!cluster.serves(old) && cluster.serves(new));
}

/// TC-REP-017: no two valid leaseholders at any instant, with clocks spread over the whole
/// bound, under partitions, stalls and leader transfers chosen by a seed. The invariant is
/// checked at every step by [`Cluster::step`]; the run must also keep serving (a lease that
/// nobody can take would pass the invariant vacuously).
#[test]
fn tc_rep_017_never_two_leaseholders_with_clock_offsets_within_the_bound() {
    for seed in 0..20u64 {
        let mut rng = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut draw = |n: u64| {
            // xorshift64: reproducible, no dependency.
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng % n
        };
        // The fastest and the slowest clock are a whole bound apart.
        let mut offsets = [-250, 250, i64::try_from(draw(501)).unwrap() - 250];
        offsets.rotate_left(usize::try_from(draw(3)).unwrap());
        let mut cluster = Cluster::new(offsets);
        let mut holders = Vec::new();
        let mut acknowledged = 0;
        for _ in 0..12 {
            let holder = cluster.holder();
            holders.push(holder);
            // A holder that just came back from a cut may be deposed without knowing it yet:
            // its lease still stands (nobody else serves), its proposal is dropped.
            acknowledged += u64::from(cluster.try_put(holder, 1).is_ok());
            match draw(4) {
                0 => cluster.cut.push(holder),
                1 => cluster.paused.push(holder),
                2 => {
                    let to = 1 + (holder + draw(2)) % 3;
                    let _ = cluster.store(holder).transfer_leader(RANGE, to);
                }
                _ => {}
            }
            for _ in 0..draw(150) {
                cluster.step();
            }
            cluster.cut.clear();
            cluster.paused.clear();
        }
        holders.dedup();
        assert!(holders.len() > 1, "seed {seed}: the lease never moved");
        assert!(acknowledged >= 6, "seed {seed}: {acknowledged} writes");
    }
}

/// TC-REP-018: crash and restart of the leaseholder. The lease is rebuilt from the engine and
/// the log, but the restarted holder serves nothing until it leads again with its own term
/// applied: its commit index may be behind what it acknowledged. Whoever serves afterwards has
/// the acknowledged write.
#[test]
fn tc_rep_018_restarted_leaseholder_serves_only_after_it_leads_again() {
    for flushed in [false, true] {
        let mut cluster = Cluster::new([0, 0, 0]);
        let old = cluster.holder();
        cluster.put(old, 1);
        let lease = cluster.store(old).lease(RANGE).unwrap();
        if flushed {
            cluster.store(old).engine().flush().unwrap();
        }
        // Power loss: the memtables go, unsynced bytes are torn.
        let node = cluster.nodes.remove(&old).unwrap();
        let (disk, clock) = (node.disk, node.clock);
        drop((node.store, node.hlc));
        disk.crash(7, CrashMode::ALL[0]);
        let node = open(&cluster.net, old, &disk, &clock);
        if flushed {
            assert_eq!(node.store.lease(RANGE), Some(lease), "read from the engine");
        }
        cluster.nodes.insert(old, node);
        // Its own lease, still valid by the clock, and not usable: it does not lead.
        assert!(!cluster.serves(old));
        assert!(cluster.store(old).fence_lease(RANGE).is_none());

        let next = cluster.holder();
        assert!(cluster.has(next, 1), "the acknowledged write");
        // The lease state is the same everywhere once the group caught up.
        cluster.put(next, 2);
        cluster.run_until("every node to apply the write", |c| {
            (1..=3).all(|id| c.has(id, 2))
        });
        let leases: Vec<_> = (1..=3).map(|id| cluster.store(id).lease(RANGE)).collect();
        assert!(leases.iter().all(|l| *l == leases[0] && l.is_some()));
        assert_eq!(leases[0].unwrap().holder, next);
    }
}

/// The leaseholder of a cluster whose nodes stopped ticking (a slow log sync holding the store
/// lock delays the tick that proposes the extension; nobody campaigns meanwhile) once its lease
/// is inside the clock margin: still the leader, still the holder, refusing with no leader
/// (`RGN-3001 … known leader: None`, the error a gateway relays). Returns the holder.
fn holder_in_the_clock_margin(cluster: &mut Cluster) -> u64 {
    let holder = cluster.holder();
    cluster.put(holder, 1);
    cluster.paused = vec![1, 2, 3];
    cluster.run_until("the lease in the clock margin", |c| !c.serves(holder));
    assert!(cluster.store(holder).is_leader(RANGE));
    assert_eq!(cluster.store(holder).lease(RANGE).unwrap().holder, holder);
    let refused = cluster.store(holder).read_fence(RANGE, Timestamp::MIN);
    assert!(
        matches!(refused, Err(ReplicaError::NotLeader { leader: None, .. })),
        "{refused:?}"
    );
    holder
}

/// A `RaftReplica` of `id` measuring time on its node's clock, as `rustegond` builds it.
fn replica(cluster: &Cluster, id: u64) -> RaftReplica {
    let clock: Arc<dyn Clock> = cluster.nodes[&id].clock.clone();
    RaftReplica::new(Arc::clone(cluster.store(id)), RANGE, None).with_clock(clock)
}

/// FR-REP-004, PD-530 (gateway flakes of TC-MM-007 / FR-REP-004 on a loaded disk): a read and
/// a write evaluation asked of the leaseholder while its lease sits in the clock margin wait
/// for the extension instead of refusing; both are served under the same lease once it
/// applied. A follower is still refused at once, with the leader.
#[test]
fn fr_rep_004_leaseholder_in_the_clock_margin_waits_for_its_extension() {
    let mut cluster = Cluster::new([0, 0, 0]);
    let holder = holder_in_the_clock_margin(&mut cluster);
    let lease = cluster.store(holder).lease(RANGE).unwrap();
    let waiter = replica(&cluster, holder);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let read = waiter.read_fence(Timestamp::MIN);
        tx.send((read, waiter.fence())).unwrap();
    });
    // It waits: no answer while nothing ticks.
    assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
    cluster.paused.clear();
    let (read, low_water) = loop {
        cluster.step();
        if let Ok(answer) = rx.recv_timeout(Duration::from_millis(20)) {
            break answer;
        }
    };
    assert_eq!(read.unwrap(), lease.start);
    assert_eq!(low_water, lease.start, "the write fence is open");
    let extended = cluster.store(holder).lease(RANGE).unwrap();
    assert_eq!(
        (extended.sequence, extended.start),
        (lease.sequence, lease.start)
    );
    assert!(extended.expiration() > lease.expiration());

    let follower = (1..=3).find(|id| *id != holder).unwrap();
    let refused = replica(&cluster, follower).read_fence(Timestamp::MIN);
    assert!(
        matches!(refused, Err(ReplicaError::NotLeader { leader: Some(l), .. }) if l == holder),
        "{refused:?}"
    );
}

/// PD-530: the wait is bounded. An extension that never comes (nothing ticks again) leaves the
/// read refused after one lease duration of the node's clock, never hanging.
#[test]
fn fr_rep_004_wait_for_an_extension_that_never_comes_is_bounded() {
    let mut cluster = Cluster::new([0, 0, 0]);
    let holder = holder_in_the_clock_margin(&mut cluster);
    let waiter = replica(&cluster, holder);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(waiter.read_fence(Timestamp::MIN)).unwrap());
    let max = LEASE.as_millis() / STEP.as_millis() + 10;
    for steps in 0.. {
        assert!(steps <= max, "still waiting after {steps} steps");
        if let Ok(read) = rx.recv_timeout(Duration::from_millis(20)) {
            assert!(not_leader(&read), "{read:?}");
            break;
        }
        cluster.step();
    }
}

/// TC-REP-008 with leases: a leader transfer carries the lease. The old holder stops at once,
/// the new one serves as soon as it leads, without waiting for an expiration, and its lease
/// starts above every read the old holder served (the low-water mark of its timestamp cache).
#[test]
fn tc_rep_008_lease_moves_with_the_leader_transfer() {
    let mut cluster = Cluster::new([250, -250, 0]);
    let old = cluster.holder();
    cluster.put(old, 1);
    let lease = cluster.store(old).lease(RANGE).unwrap();
    // A read the old holder serves, as late as its clock allows.
    let read_ts = Timestamp::new(lease.expiration().unwrap().wall - ns(OFFSET) - 1, 0);
    assert_eq!(
        cluster.store(old).read_fence(RANGE, read_ts).unwrap(),
        lease.start
    );
    let late = Timestamp::new(lease.expiration().unwrap().wall - ns(OFFSET), 0);
    assert!(not_leader(&cluster.store(old).read_fence(RANGE, late)));

    let new = 2;
    cluster.store(old).transfer_leader(RANGE, new).unwrap();
    // At once, before anything was delivered.
    assert!(!cluster.serves(old));
    assert!(cluster.store(old).fence_lease(RANGE).is_none());
    assert!(not_leader(
        &cluster
            .store(old)
            .start(RANGE, &command(&[Op::Put(9, vec![9])], 1))
    ));
    let steps = cluster.run_until("the target to serve", |c| c.serves(new));
    assert!(
        steps < 30,
        "{steps} steps: it waited for an expiration instead of taking the lease"
    );
    let taken = cluster.store(new).lease(RANGE).unwrap();
    assert_eq!((taken.holder, taken.sequence), (new, lease.sequence + 1));
    assert!(taken.start > read_ts, "{taken:?} {read_ts:?}");
    let (_, low_water) = cluster.store(new).fence_lease(RANGE).unwrap();
    assert_eq!(low_water, taken.start);
    assert_eq!(
        cluster
            .store(new)
            .read_fence(RANGE, Timestamp::MIN)
            .unwrap(),
        taken.start
    );
    // The new holder's clock is behind the lease start: its HLC is not (PD-305).
    assert!(cluster.nodes[&new].hlc.now() > taken.start);
    cluster.put(new, 2);
    assert!(!cluster.serves(old));
}

/// A transfer whose lease entry a leader change drops: the old holder, leading again, does
/// not go back to the lease it gave away; it takes a new one (a later sequence and start).
#[test]
fn tc_rep_008_dropped_lease_transfer_is_replaced_by_a_new_lease() {
    let mut cluster = Cluster::new([0, 0, 0]);
    let old = cluster.holder();
    cluster.put(old, 1);
    let lease = cluster.store(old).lease(RANGE).unwrap();
    // Nothing leaves the node: the transfer entry stays in its log alone.
    cluster.cut.push(old);
    cluster.store(old).transfer_leader(RANGE, 2).unwrap();
    assert!(!cluster.serves(old));
    cluster.run_until("another leader", |c| {
        [2, 3].iter().any(|id| c.store(*id).leads_applied(RANGE))
    });
    cluster.cut.clear();
    // Whoever serves next does so under a lease later than the one given away.
    let next = cluster.holder();
    let taken = cluster.store(next).lease(RANGE).unwrap();
    assert!(taken.sequence > lease.sequence, "{taken:?}");
    assert!(taken.start > lease.start, "{taken:?}");
    cluster.put(next, 2);
}

/// `back` behind node `id`'s HLC: a closed timestamp it may publish (one its coordinator would
/// have resolved; the transaction layer is not part of these tests).
fn behind(cluster: &Cluster, id: u64, back: Duration) -> Timestamp {
    let now = cluster.nodes[&id].hlc.now();
    Timestamp::new(now.wall - ns(back), 0)
}

impl Cluster {
    /// Publishes `closed` on node `id` and runs until every node in `on` applied it.
    fn close(&mut self, id: u64, closed: Timestamp, on: &[u64]) {
        let ticket = self.store(id).start_closed(RANGE, closed, None).unwrap();
        assert!(ticket.is_some(), "nothing proposed for {closed:?}");
        self.run_until("every node to apply the closed timestamp", |c| {
            on.iter()
                .all(|n| c.store(*n).closed_timestamp(RANGE).map(|(ts, _)| ts) == Some(closed))
        });
    }

    fn violations(&self) -> u64 {
        self.nodes
            .values()
            .map(|n| n.store.closed_violations())
            .sum()
    }
}

/// TC-REP-006 (replication.md §5): the leaseholder's closed timestamps reach every replica in
/// log order and never go back, across a lease transfer, a take-over after a stall and a
/// restart; only the holder publishes, only below the clock and above what it applied, and
/// every new lease starts above the last closed timestamp (a new holder's writes land above
/// its lease start). Every replica checks the promise as it applies: no violation.
#[test]
fn tc_rep_006_closed_timestamps_are_monotonic_across_transfers_and_take_overs() {
    let mut cluster = Cluster::new([0, 250, -250]);
    let first = cluster.holder();
    cluster.put(first, 1);
    let ct1 = behind(&cluster, first, Duration::from_secs(3));
    cluster.close(first, ct1, &[1, 2, 3]);
    // The index travels with it: a follower that applied it holds every earlier entry.
    let (_, index) = cluster.store(2).closed_timestamp(RANGE).unwrap();
    assert!(index <= cluster.store(2).applied_state(RANGE).applied_index);
    // Not above what it applied: nothing to do. Above the clock: refused. Not the holder:
    // refused.
    let again = cluster.store(first).start_closed(RANGE, ct1, None);
    assert!(matches!(again, Ok(None)), "{again:?}");
    let future = Timestamp::new(cluster.nodes[&first].hlc.now().wall + ns(LEASE), 0);
    assert!(
        cluster
            .store(first)
            .start_closed(RANGE, future, None)
            .is_err()
    );
    let second = 1 + first % 3;
    let ct = behind(&cluster, second, Duration::from_secs(1));
    assert!(not_leader(
        &cluster.store(second).start_closed(RANGE, ct, None)
    ));

    // A transfer: the old holder publishes nothing more, the new lease starts above ct1, the
    // new holder does not go back.
    cluster.store(first).transfer_leader(RANGE, second).unwrap();
    let late = behind(&cluster, first, Duration::ZERO);
    assert!(not_leader(
        &cluster.store(first).start_closed(RANGE, late, None)
    ));
    cluster.run_until("the target to serve", |c| c.serves(second));
    let lease = cluster.store(second).lease(RANGE).unwrap();
    assert!(lease.start > ct1, "{lease:?} {ct1:?}");
    let back = cluster.store(second).start_closed(RANGE, ct1, None);
    assert!(matches!(back, Ok(None)), "{back:?}");
    cluster.put(second, 2);
    let ct2 = behind(&cluster, second, Duration::from_millis(100));
    assert!(ct2 > ct1);
    cluster.close(second, ct2, &[1, 2, 3]);

    // A take-over: the holder stalls, another replica waits its lease out and takes over.
    let expiration = cluster
        .store(second)
        .lease(RANGE)
        .unwrap()
        .expiration()
        .unwrap();
    cluster.paused.push(second);
    cluster.run_until("another holder", |c| {
        (1..=3).any(|n| n != second && c.serves(n))
    });
    let third = (1..=3)
        .find(|n| *n != second && cluster.serves(*n))
        .unwrap();
    let taken = cluster.store(third).lease(RANGE).unwrap();
    assert!(taken.start >= expiration && taken.start > ct2, "{taken:?}");
    cluster.put(third, 3);
    let ct3 = behind(&cluster, third, Duration::from_millis(100));
    let others: Vec<u64> = [1, 2, 3].into_iter().filter(|n| *n != second).collect();
    cluster.close(third, ct3, &others);
    // The stalled node still believes it holds its lease, and closed nothing past ct2.
    assert_eq!(
        cluster
            .store(second)
            .closed_timestamp(RANGE)
            .map(|(ts, _)| ts),
        Some(ct2)
    );
    cluster.paused.clear();
    cluster.run_until("the stalled node to catch up", |c| {
        c.store(second).closed_timestamp(RANGE).map(|(ts, _)| ts) == Some(ct3)
    });

    // A restart: the closed timestamp comes back from the engine with the applied state.
    cluster.store(first).engine().flush().unwrap();
    let node = cluster.nodes.remove(&first).unwrap();
    let (disk, clock) = (node.disk, node.clock);
    drop((node.store, node.hlc));
    disk.crash(3, CrashMode::ALL[0]);
    let node = open(&cluster.net, first, &disk, &clock);
    assert_eq!(
        node.store.closed_timestamp(RANGE).map(|(ts, _)| ts),
        Some(ct3)
    );
    cluster.nodes.insert(first, node);
    cluster.put(third, 4);
    assert_eq!(cluster.violations(), 0);
}

/// TC-REP-006, the checker itself: a committed version at or below the applied closed
/// timestamp (what a broken lease or transaction rule would let through) is counted on every
/// replica that applies it, and so is a closed timestamp that goes back.
#[test]
fn tc_rep_006_writes_below_the_closed_timestamp_are_detected() {
    use rustegon_mvcc::{ReplicaCommand, version_key};
    use rustegon_storage::WriteBatch;

    let mut cluster = Cluster::new([0, 0, 0]);
    let holder = cluster.holder();
    let closed = behind(&cluster, holder, Duration::from_secs(1));
    cluster.close(holder, closed, &[1, 2, 3]);
    let mut batch = WriteBatch::new();
    batch.put(&version_key(&key(1), closed), vec![1]);
    batch.put(&version_key(&key(2), closed.next()), vec![2]);
    let cmd = ReplicaCommand::new(cluster.nodes[&holder].hlc.now(), batch);
    let ticket = cluster.store(holder).start(RANGE, &cmd).unwrap();
    cluster.run_until("the write to apply everywhere", |c| {
        (1..=3).all(|n| c.store(n).applied_state(RANGE).applied_index >= ticket.index())
    });
    for n in 1..=3 {
        assert_eq!(cluster.store(n).closed_violations(), 1, "node {n}");
    }
    let back = rustegon_cluster::closed_ts::command(RANGE, closed, cmd.ts);
    let ticket = cluster.store(holder).start(RANGE, &back).unwrap();
    cluster.run_until("the closed timestamp to apply everywhere", |c| {
        (1..=3).all(|n| c.store(n).applied_state(RANGE).applied_index >= ticket.index())
    });
    assert_eq!(cluster.violations(), 6);
}

/// One round of the clock offset monitor on every node that is not cut off (consistency.md §6,
/// PD-410): each node pings each other node with a one-way delay of 5 ms, the pong carries the
/// peer's clock, then every node judges; a node out of bound fences its store
/// ([`clock_offset::shut_out`]). Returns the nodes that shut themselves out.
fn monitor_round(cluster: &Cluster, monitors: &BTreeMap<u64, OffsetMonitor>) -> Vec<u64> {
    let delay = ns(Duration::from_millis(5));
    let live: Vec<u64> = monitors
        .keys()
        .copied()
        .filter(|id| !cluster.cut.contains(id))
        .collect();
    for &from in &live {
        for &to in live.iter().filter(|to| **to != from) {
            let probe = OffsetMonitor::ping(cluster.nodes[&from].clock.as_ref());
            // Time passes without a tick: the probe's flight, not a Raft step.
            cluster.time.fetch_add(delay, Ordering::SeqCst);
            let answer = OffsetMonitor::pong(&probe, cluster.nodes[&to].clock.as_ref());
            cluster.time.fetch_add(delay, Ordering::SeqCst);
            let now = cluster.nodes[&from].clock.monotonic();
            assert!(monitors[&from].record(to, &answer, now).is_some());
        }
    }
    let mut out = Vec::new();
    for &id in &live {
        let verdict = monitors[&id].check(cluster.nodes[&id].clock.monotonic());
        if verdict.out_of_bound() {
            let report = clock_offset::shut_out(cluster.store(id), &verdict);
            assert!(report.starts_with("clock offset exceeded"), "{report}");
            out.push(id);
        }
    }
    out
}

/// How far node 1 runs behind the two others in [`skewed_holder_stalls`]: five times the bound,
/// so that its lease outlives, by its clock, the election, the take-over and a write of the
/// others by a wide margin.
const SKEW_MS: i64 = 2500;

/// The scenario of TC-TXN-009 beyond the bound: node 1, the leaseholder, runs [`SKEW_MS`]
/// behind the two others. Its process then stalls while its clock still says its lease is
/// valid; the others wait the lease out by their own clocks, elect, take the lease and
/// acknowledge a write. Returns the cluster, the old and the new holder, and
/// the step from which the old holder was fenced (`monitor`: the offset monitor runs while the
/// nodes are still connected).
fn skewed_holder_stalls(monitor: bool) -> (Cluster, u64, u64, usize) {
    let mut cluster = Cluster::new([0, SKEW_MS, SKEW_MS]);
    cluster.exclusive = monitor;
    let old = cluster.holder();
    assert_eq!(old, 1, "node 1 times out first");
    cluster.put(old, 1);
    if monitor {
        let monitors: BTreeMap<u64, OffsetMonitor> = (1..=3)
            .map(|id| {
                let peers = (1..=3).filter(|p| *p != id).collect();
                (id, OffsetMonitor::new(OFFSET, peers))
            })
            .collect();
        // Only the skewed node shuts itself out: each healthy node sees one bad peer of two.
        assert_eq!(monitor_round(&cluster, &monitors), vec![old]);
        assert!(cluster.store(old).clock_fenced());
        // Fenced at once: no read, no proposal, although it still leads with a valid lease.
        assert!(cluster.store(old).is_leader(RANGE));
        assert!(not_leader(
            &cluster.store(old).read_fence(RANGE, Timestamp::MIN)
        ));
        assert!(cluster.store(old).fence_lease(RANGE).is_none());
        assert!(!cluster.serves(2) && !cluster.serves(3));
    }
    let fenced_at = cluster.served.len();
    // The process stalls (a long pause, as in TC-REP-016): it neither ticks nor hears anything,
    // so it never steps down and its own clock alone decides whether it serves.
    cluster.paused.push(old);
    cluster.run_until("a new leader", |c| {
        [2, 3].iter().any(|id| c.store(*id).leads_applied(RANGE))
    });
    let new = *[2, 3]
        .iter()
        .find(|id| cluster.store(**id).leads_applied(RANGE))
        .unwrap();
    cluster.run_until("the new leader to serve", |c| c.serves(new));
    cluster.put(new, 2);
    (cluster, old, new, fenced_at)
}

/// TC-TXN-009 / TC-CHAOS-007 (consistency.md §6, transaction-management.md §1; DEC-034,
/// PD-410): a node whose clock is beyond 0.8 × the bound from a majority of its peers fences
/// itself before it can serve a stale read, and the healthy majority (each with one bad peer of
/// two, a minority) keeps serving. With the monitor, at no step do two nodes pass the read
/// fence ([`Cluster::step`] asserts it), and the old holder never serves after the fence.
#[test]
fn tc_txn_009_node_beyond_the_bound_fences_itself_and_serves_no_stale_read() {
    let (cluster, old, new, fenced_at) = skewed_holder_stalls(true);
    assert!(!cluster.has(old, 2), "the stalled node is behind");
    assert!(
        cluster.served[fenced_at..]
            .iter()
            .all(|s| !s.contains(&old))
    );
    let stale = cluster.store(old).read_fence(RANGE, Timestamp::MIN);
    assert!(not_leader(&stale), "a stale read was served: {stale:?}");
    assert!(cluster.serves(new));
}

/// Negative control of the test above: the same skew without the offset monitor. The cut-off
/// stalled holder, whose clock says its lease is still valid, passes the read fence after the new
/// holder acknowledged a write it does not have (the stale read the monitor prevents), and for
/// some steps both nodes serve.
#[test]
fn tc_txn_009_negative_control_without_the_monitor_serves_a_stale_read() {
    let (cluster, old, new, _) = skewed_holder_stalls(false);
    assert!(!cluster.has(old, 2), "the stalled node is behind");
    assert!(
        cluster.store(old).read_fence(RANGE, Timestamp::MIN).is_ok(),
        "the skewed holder no longer serves: the scenario does not show the hazard"
    );
    assert!(
        cluster
            .served
            .iter()
            .any(|s| s.contains(&old) && s.contains(&new)),
        "never two leaseholders at once"
    );
}

/// PD-824 (b): the closed timestamps of the ranges a node leads leave with one log write. Each
/// is queued without any log I/O; the wait for the first writes all of a worker, the others
/// find theirs written.
#[test]
fn pd_824_the_ranges_of_a_worker_publish_with_one_log_write() {
    const RANGES: u64 = 8;
    let disk = Arc::new(SimFileSystem::new());
    let clock = Arc::new(NodeClock {
        time: Arc::new(AtomicU64::new(ns(EPOCH))),
        ahead: AtomicU64::new(ns(OFFSET)),
    });
    let engine =
        Arc::new(LsmEngine::open(disk.clone(), Path::new(LSM_DIR), engine_options()).unwrap());
    let log = LogStore::open(disk.clone(), Path::new(LOG_DIR), LogStoreOptions::default()).unwrap();
    let hlc = Arc::new(Hlc::new(clock.clone()));
    let store = Arc::new(
        RaftStore::new(engine, Arc::new(Mutex::new(log)), Arc::new(Net::default()))
            .with_workers(1)
            .with_leases(
                Arc::clone(&hlc),
                LeaseOptions {
                    clock: clock.clone(),
                    duration: LEASE,
                    max_clock_offset: OFFSET,
                },
            ),
    );
    let bound = |n: u64| {
        if n == 0 || n == RANGES {
            Vec::new()
        } else {
            vec![0x03, u8::try_from(n).unwrap()]
        }
    };
    for id in 1..=RANGES {
        store
            .open_range_with(
                &RangeOptions {
                    range_id: id,
                    replica_id: 1,
                    bootstrap: Membership::voters([1]),
                    election_ticks: 10,
                    heartbeat_ticks: 2,
                    election_jitter_ticks: 1,
                    log_retention_entries: 1000,
                },
                RangeDescriptor::bounded(id, bound(id - 1), bound(id)),
            )
            .unwrap();
    }
    for _ in 0..100 {
        clock.time.fetch_add(ns(STEP), Ordering::SeqCst);
        store.tick();
    }
    assert!((1..=RANGES).all(|id| store.serves(id)), "no lease");

    let closed = Timestamp::new(hlc.now().wall - 1, 0);
    let before = disk.op_count();
    let tickets: Vec<_> = (1..=RANGES)
        .map(|id| {
            let replica = RaftReplica::new(Arc::clone(&store), id, None);
            let queued = replica
                .queue_closed(closed, INITIAL_GENERATION)
                .unwrap()
                .expect("nothing to publish");
            (replica, queued)
        })
        .collect();
    assert_eq!(disk.op_count(), before, "queueing wrote to the log");
    let (first, rest) = tickets.split_first().unwrap();
    first.0.await_closed(first.1, None).unwrap();
    let one = disk.op_count() - before;
    // An append and a sync, and once more for the commit index.
    assert!((2..=4).contains(&one), "{one} file operations");
    for (replica, queued) in rest {
        replica.await_closed(*queued, None).unwrap();
        assert_eq!(replica.applied_closed(), Some(closed));
    }
    assert_eq!(disk.op_count() - before, one, "a range wrote on its own");
    // Published already: nothing more to say.
    assert_eq!(
        rest[0].0.queue_closed(closed, INITIAL_GENERATION).unwrap(),
        None
    );
}
