// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Splits and merges at the store level (distributed-architecture.md §4, §11; replication.md
//! §2 "Splits and merges"; FR-SHD-001, AC-SHD-002; PD-540…PD-546): three `RaftStore`s with
//! leases on a simulated network, each on a disk of its own that the tests can power off.
//!
//! Checked throughout: at most one node serves a range at any step (leases never overlap,
//! across splits and merges), and once the network is calm every node holds the same layout
//! (descriptors), the same applied positions and the same user data.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet, VecDeque},
    fmt::Write as _,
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
    raft_replica::{RaftReplica, RaftStore, RangeOptions, Ticket, Transport, Waiter},
    range_desc::{MetaReader, RangeDescriptor, descriptor_key, init_descriptors},
};
use rustegon_common::ErrorCode;
use rustegon_mvcc::{Hlc, RangeAppliedState, Replica, ReplicaCommand, ReplicaError, Timestamp};
use rustegon_raft::{
    LogStore, LogStoreOptions,
    group::{Membership, PeerMessage},
};
use rustegon_sim::{CrashMode, SimFileSystem};
use rustegon_sim_api::{BoxFuture, Clock};
use rustegon_storage::{LsmEngine, WriteBatch};

const STEP: Duration = Duration::from_millis(100);
const LEASE: Duration = Duration::from_secs(3);
const OFFSET: Duration = Duration::from_millis(500);
const EPOCH: Duration = Duration::from_secs(1_000_000);
const NODES: [u64; 3] = [1, 2, 3];
/// A value large enough that a few writes fill a memtable (flushes let the logs purge).
const BIG: [u8; 400] = [7; 400];
/// Steps a wait may take before the test fails.
const MAX_STEPS: usize = 3000;

fn ns(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap()
}

struct NodeClock(Arc<AtomicU64>);

impl Clock for NodeClock {
    fn monotonic(&self) -> Duration {
        Duration::from_nanos(self.0.load(Ordering::SeqCst))
    }
    fn wall(&self) -> SystemTime {
        UNIX_EPOCH + self.monotonic()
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

/// A database boundary of the user namespace (a split point).
fn db(n: u8) -> Vec<u8> {
    vec![0x03, 0, 0, 0, 0, n]
}

/// Key `n` of database `d`.
fn key(d: u8, n: u8) -> Vec<u8> {
    let mut k = db(d);
    k.extend([0, 0, 0, 1, b'D', n]);
    k
}

struct Cluster {
    net: Arc<Net>,
    time: Arc<AtomicU64>,
    disks: BTreeMap<u64, Arc<SimFileSystem>>,
    stores: RefCell<BTreeMap<u64, Arc<RaftStore>>>,
    /// Nodes cut off from the others.
    cut: RefCell<BTreeSet<u64>>,
    retention: u64,
    steps: Cell<usize>,
    /// Ranges whose messages are held back (parked) instead of delivered.
    held: RefCell<BTreeSet<u64>>,
    parked: RefCell<Vec<(u64, PeerMessage)>>,
}

fn open(
    net: &Arc<Net>,
    time: &Arc<AtomicU64>,
    disk: &Arc<SimFileSystem>,
    id: u64,
    retention: u64,
) -> Arc<RaftStore> {
    let engine =
        Arc::new(LsmEngine::open(disk.clone(), Path::new(LSM_DIR), engine_options()).unwrap());
    let log = LogStore::open(disk.clone(), Path::new(LOG_DIR), LogStoreOptions::default()).unwrap();
    let clock: Arc<dyn Clock> = Arc::new(NodeClock(Arc::clone(time)));
    let hlc = Arc::new(Hlc::new(Arc::clone(&clock)));
    let store = Arc::new(
        RaftStore::new(engine, Arc::new(Mutex::new(log)), net.clone())
            .with_leases(
                hlc,
                LeaseOptions {
                    clock,
                    duration: LEASE,
                    max_clock_offset: OFFSET,
                },
            )
            .with_workers(2),
    );
    let voters = Membership::voters(NODES);
    for descriptor in init_descriptors(store.engine(), &[db(1)], &voters).unwrap() {
        store
            .open_range_with(
                &RangeOptions {
                    range_id: descriptor.range_id,
                    replica_id: id,
                    bootstrap: voters.clone(),
                    election_ticks: 10 + 3 * usize::try_from(id).unwrap(),
                    heartbeat_ticks: 2,
                    election_jitter_ticks: 1,
                    log_retention_entries: retention,
                },
                descriptor,
            )
            .unwrap();
    }
    store
}

impl Cluster {
    fn new(retention: u64) -> Self {
        let net = Arc::new(Net::default());
        let time = Arc::new(AtomicU64::new(ns(EPOCH)));
        let disks: BTreeMap<u64, Arc<SimFileSystem>> = NODES
            .iter()
            .map(|id| (*id, Arc::new(SimFileSystem::new())))
            .collect();
        let stores = disks
            .iter()
            .map(|(id, disk)| (*id, open(&net, &time, disk, *id, retention)))
            .collect();
        let cluster = Self {
            net,
            time,
            disks,
            stores: RefCell::new(stores),
            cut: RefCell::new(BTreeSet::new()),
            retention,
            steps: Cell::new(0),
            held: RefCell::new(BTreeSet::new()),
            parked: RefCell::new(Vec::new()),
        };
        cluster.run_until("first leases", |c| {
            [1, 2].iter().all(|r| c.holder(*r).is_some())
        });
        cluster
    }

    fn store(&self, id: u64) -> Arc<RaftStore> {
        Arc::clone(&self.stores.borrow()[&id])
    }

    fn serves(&self, id: u64, range: u64) -> bool {
        self.store(id).read_fence(range, Timestamp::MIN).is_ok()
    }

    fn holder(&self, range: u64) -> Option<u64> {
        NODES.iter().copied().find(|id| self.serves(*id, range))
    }

    /// Every range id any node holds.
    fn range_ids(&self) -> BTreeSet<u64> {
        self.stores
            .borrow()
            .values()
            .flat_map(|s| s.descriptors())
            .map(|d| d.range_id)
            .collect()
    }

    /// One step: time moves, every node ticks, messages between connected nodes are
    /// delivered; then at most one node serves each range.
    fn step(&self) {
        self.steps.set(self.steps.get() + 1);
        if std::env::var("SPLIT_DEBUG").is_ok() && self.steps.get().is_multiple_of(200) {
            eprintln!("step {}:{}", self.steps.get(), self.describe());
        }
        self.time.fetch_add(ns(STEP), Ordering::SeqCst);
        let stores: Vec<Arc<RaftStore>> = self.stores.borrow().values().cloned().collect();
        for store in &stores {
            store.tick();
        }
        loop {
            let Some((range, message)) = self.net.queue.lock().unwrap().pop_front() else {
                break;
            };
            if self.held.borrow().contains(&range) {
                self.parked.borrow_mut().push((range, message));
                continue;
            }
            let cut = self.cut.borrow();
            if cut.contains(&message.from()) || cut.contains(&message.to()) {
                continue;
            }
            drop(cut);
            let to = self.stores.borrow().get(&message.to()).cloned();
            if let Some(store) = to {
                store.step(range, message);
            }
        }
        for range in self.range_ids() {
            let serving: Vec<u64> = NODES
                .iter()
                .copied()
                .filter(|id| self.serves(*id, range))
                .collect();
            assert!(
                serving.len() <= 1,
                "range {range}: two leaseholders at once: {serving:?} (step {})",
                self.steps.get()
            );
        }
    }

    /// Delivers the messages of every range again, the parked ones first.
    fn release(&self) {
        self.held.borrow_mut().clear();
        let mut queue = self.net.queue.lock().unwrap();
        for parked in self.parked.borrow_mut().drain(..).rev() {
            queue.push_front(parked);
        }
    }

    fn run_until(&self, what: &str, mut done: impl FnMut(&Self) -> bool) {
        for _ in 0..MAX_STEPS {
            if done(self) {
                return;
            }
            self.step();
        }
        panic!(
            "{what}: not reached in {MAX_STEPS} steps:{}",
            self.describe()
        );
    }

    /// Proposes a write of `keys` (value `value`) on `range` at its holder; waits for it.
    fn write(&self, range: u64, keys: &[Vec<u8>], value: &[u8]) -> Result<(), ReplicaError> {
        self.run_until(&format!("range {range} served"), |c| {
            c.holder(range).is_some()
        });
        let holder = self.holder(range).unwrap();
        let mut batch = WriteBatch::new();
        for k in keys {
            batch.put(k, value.to_vec());
        }
        let store = self.store(holder);
        let ticket = store.start(range, &ReplicaCommand::new(Timestamp::new(1, 0), batch))?;
        self.wait(&store, &ticket).map(|_| ())
    }

    /// Flushes the engines of the nodes not cut off and writes a little more on `ranges`, so
    /// that their logs purge what a node cut off still needs (it then gets snapshots).
    fn purge(&self, ranges: &[u64]) {
        for (id, store) in self.stores.borrow().iter() {
            if !self.cut.borrow().contains(id) {
                store.engine().flush().unwrap();
            }
        }
        for n in 0..10 {
            for range in ranges {
                let d = self
                    .store(1)
                    .descriptors()
                    .into_iter()
                    .find(|d| d.range_id == *range)
                    .unwrap();
                let mut k = d.start.clone();
                k.extend([0, 0, 0, 1, b'P', n]);
                self.write(*range, &[k], b"p").unwrap();
            }
        }
    }

    /// Restarts node `id` after a power loss in `mode`.
    fn restart(&self, id: u64, seed: u64, mode: CrashMode) {
        let disk = &self.disks[&id];
        self.stores.borrow_mut().remove(&id);
        disk.crash(seed, mode);
        let store = open(&self.net, &self.time, disk, id, self.retention);
        self.stores.borrow_mut().insert(id, store);
    }

    /// Waits until every node holds the same descriptors and applied positions and the same
    /// user data; returns the layout.
    fn converge(&self) -> Vec<RangeDescriptor> {
        self.cut.borrow_mut().clear();
        for _ in 0..MAX_STEPS {
            if self.converged() {
                break;
            }
            self.step();
        }
        assert!(self.converged(), "no convergence:{}", self.describe());
        // The store-level split and merge write no meta1: the leaseholders' re-assertion
        // (PD-540 (d), PD-621) brings range 1 up to the layout.
        self.reassert_meta1();
        for _ in 0..MAX_STEPS {
            if self.converged() {
                break;
            }
            self.step();
        }
        assert!(self.converged(), "no convergence:{}", self.describe());
        self.check_converged()
    }

    /// One re-assertion round (`RaftStore::meta1_stale`): every node checks the ranges it
    /// serves against meta1 as range 1's leaseholder holds it and writes what is missing there.
    /// Returns how many descriptors were written.
    fn reassert_meta1(&self) -> usize {
        let mut written = 0;
        for id in NODES {
            loop {
                self.run_until("range 1 served", |c| c.holder(1).is_some());
                let meta = self.store(self.holder(1).unwrap());
                let stale = self.store(id).meta1_stale(&**meta.engine()).unwrap();
                match meta.write_meta1(&stale, self) {
                    Ok(()) => {
                        written += stale.len();
                        break;
                    }
                    // Range 1's lease moved meanwhile: again on its new holder.
                    Err(ReplicaError::NotLeader { .. }) => self.step(),
                    Err(e) => panic!("meta1 re-assertion: {e}"),
                }
            }
        }
        written
    }

    /// The meta1 entries of every node (range 1's replicas).
    fn meta1(&self) -> Vec<Vec<RangeDescriptor>> {
        self.stores
            .borrow()
            .values()
            .map(|s| s.engine().scan_meta(&[], 100).unwrap())
            .collect()
    }

    fn describe(&self) -> String {
        let c = self;
        {
            let mut out = String::new();
            for (id, s) in c.stores.borrow().iter() {
                for d in s.descriptors() {
                    let _ = write!(
                        out,
                        "
 node {id} range {} gen {} [{:02x?}, {:02x?}) applied {:?} serves {} leader {:?}",
                        d.range_id,
                        d.generation,
                        d.start,
                        d.end,
                        s.applied_state(d.range_id).applied_index,
                        c.serves(*id, d.range_id),
                        s.leader(d.range_id),
                    );
                }
            }
            out
        }
    }

    fn converged(&self) -> bool {
        let c = self;
        {
            let stores: Vec<Arc<RaftStore>> = c.stores.borrow().values().cloned().collect();
            let layouts: Vec<Vec<RangeDescriptor>> =
                stores.iter().map(|s| s.descriptors()).collect();
            let same_layout = layouts.windows(2).all(|w| w[0] == w[1]);
            let positions = |s: &Arc<RaftStore>| -> Vec<RangeAppliedState> {
                s.descriptors()
                    .iter()
                    .map(|d| s.applied_state(d.range_id))
                    .collect()
            };
            same_layout
                && stores
                    .windows(2)
                    .all(|w| positions(&w[0]) == positions(&w[1]))
                && layouts[0].iter().all(|d| c.holder(d.range_id).is_some())
        }
    }

    fn check_converged(&self) -> Vec<RangeDescriptor> {
        let stores: Vec<Arc<RaftStore>> = self.stores.borrow().values().cloned().collect();
        let first = user_data(stores[0].engine());
        for s in &stores[1..] {
            assert_eq!(user_data(s.engine()), first, "replicas hold different data");
        }
        // The layout tiles the key space and meta1 holds it.
        let layout = stores[0].descriptors();
        let mut sorted = layout.clone();
        sorted.sort_by(|a, b| a.start.cmp(&b.start));
        assert_eq!(sorted[0].start, Vec::<u8>::new());
        assert_eq!(sorted.last().unwrap().end, Vec::<u8>::new());
        for w in sorted.windows(2) {
            assert_eq!(w[0].end, w[1].start, "{sorted:?}");
        }
        for s in &stores {
            let meta = s.engine().scan_meta(&[], 100).unwrap();
            assert_eq!(meta, sorted, "meta1 entries");
        }
        layout
    }
}

/// The user data (`0x03` namespace) of an engine.
fn user_data(engine: &LsmEngine) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut it = engine.iterator(None).unwrap();
    it.seek(&[0x03]).unwrap();
    let mut out = Vec::new();
    while it.valid() && it.key() < &[0x04][..] {
        out.push((it.key().to_vec(), it.value().to_vec()));
        it.next().unwrap();
    }
    out
}

impl Waiter for Cluster {
    fn wait(&self, store: &RaftStore, ticket: &Ticket) -> Result<RangeAppliedState, ReplicaError> {
        for _ in 0..MAX_STEPS {
            if let Some(outcome) = store.poll(ticket) {
                return outcome;
            }
            self.step();
        }
        panic!("no outcome for {ticket:?} in {MAX_STEPS} steps");
    }

    fn pause(&self) -> bool {
        self.step();
        self.steps.get() < 100_000
    }
}

fn code(e: &ReplicaError) -> ErrorCode {
    e.code()
}

/// TC-SHD-001 (store level): a split under writes keeps every key on every replica, the new
/// range serves at once on the old holder, and the old range refuses the keys it gave away
/// with `RGN-3003` and its new generation.
#[test]
fn tc_shd_001_split_moves_keys_to_a_new_range_on_every_replica() {
    let c = Cluster::new(1000);
    let keys: Vec<Vec<u8>> = (2..7).map(|d| key(d, 1)).collect();
    c.write(2, &keys, b"before").unwrap();
    let holder = c.holder(2).unwrap();
    let store = c.store(holder);
    let (left, right) = store.split_range(2, &db(4), 10, &c).unwrap();
    assert_eq!((left.start.clone(), left.end.clone()), (db(1), db(4)));
    assert_eq!(
        (right.start.clone(), right.end.clone()),
        (db(4), Vec::new())
    );
    assert_eq!((left.generation, right.generation), (2, 2));
    // The new range serves on the leaseholder of the old one (the copied lease, PD-542).
    c.run_until("the new range serves", |c| c.holder(10) == Some(holder));
    // The old range refuses the keys it gave away, before anything is logged.
    let mut batch = WriteBatch::new();
    batch.put(&key(5, 2), b"x".to_vec());
    let e = store
        .start(2, &ReplicaCommand::new(Timestamp::new(1, 0), batch))
        .unwrap_err();
    assert_eq!(code(&e), ErrorCode::RangeKeyMismatch, "{e}");
    let common: rustegon_common::Error = e.into();
    assert_eq!(
        common.details().get("generation").map(String::as_str),
        Some("2")
    );
    assert!(store.check_keys(2, &key(5, 1), None).is_err());
    assert!(store.check_keys(10, &key(5, 1), None).is_ok());
    assert!(store.check_keys(2, &key(3, 1), None).is_ok());
    assert!(store.check_keys(10, &key(3, 1), Some(&key(5, 1))).is_err());
    // Writes go on in both halves.
    c.write(2, &[key(2, 2), key(3, 2)], b"after").unwrap();
    c.write(10, &[key(4, 2), key(6, 2)], b"after").unwrap();
    // Splitting the new range again, then at an invalid point, then with a used id.
    let holder = c.holder(10).unwrap();
    c.store(holder).split_range(10, &db(6), 11, &c).unwrap();
    for (range, at, id) in [
        (2, db(9), 12),
        (2, db(1), 12),
        (2, key(2, 1)[..7].to_vec(), 12),
    ] {
        let e = c
            .store(c.holder(range).unwrap())
            .start_split(range, &at, id)
            .unwrap_err();
        assert_eq!(code(&e), ErrorCode::InvalidArgument, "{at:02x?}: {e}");
    }
    let e = c
        .store(c.holder(2).unwrap())
        .start_split(2, &db(2), 10)
        .unwrap_err();
    assert_eq!(code(&e), ErrorCode::InvalidArgument, "{e}");
    let layout = c.converge();
    assert_eq!(layout.len(), 4, "{layout:?}");
    assert_eq!(user_data(c.store(1).engine()).len(), 9);
    // A restart opens the ranges the splits made (not the init's split keys).
    c.restart(3, 1, CrashMode::Clean);
    assert_eq!(c.store(3).descriptors().len(), 4);
    c.write(11, &[key(7, 3)], b"late").unwrap();
    c.converge();
}

/// PD-610, PD-612 (the `rustegond` flake of TC-SHD-001 under load: a write right after
/// `SPLIT AT` answered `RGN-2006`): the right range of a split copied the lease but has no
/// leader yet. A proposal there is refused **before** its log append, as `Unproposed`
/// (retryable, never an unknown outcome); a proposer measuring time on the node's clock waits
/// for the election instead (bounded by the lease) and is acknowledged.
#[test]
fn tc_shd_001_write_right_after_a_split_is_refused_before_the_append_or_waits() {
    let c = Cluster::new(1000);
    c.write(2, &[key(5, 1)], b"before").unwrap();
    let holder = c.holder(2).unwrap();
    let store = c.store(holder);
    // The new range's election messages are held back: its replica on the holder campaigns
    // at once but cannot win yet.
    c.held.borrow_mut().insert(10);
    store.split_range(2, &db(4), 10, &c).unwrap();
    // The state of the flake: the copied lease, no leadership with its own term applied yet.
    assert!(!store.serves(10));
    assert_eq!(store.lease(10).map(|l| l.holder), Some(holder));
    let applied = store.applied_state(10).applied_index;
    let put = |n: u8| {
        let mut batch = WriteBatch::new();
        batch.put(&key(5, n), b"x".to_vec());
        ReplicaCommand::new(Timestamp::new(1, 0), batch)
    };
    // Without a clock nothing waits: refused before anything is logged.
    let refusing = RaftReplica::new(Arc::clone(&store), 10, None);
    refusing.fence();
    let refused = refusing.propose(put(2), None);
    assert!(
        matches!(refused, Err(ReplicaError::Unproposed { range_id: 10, .. })),
        "{refused:?}"
    );
    assert_eq!(store.applied_state(10).applied_index, applied);
    // On the node's clock the fence waits for the election, which only the steps below run.
    let clock: Arc<dyn Clock> = Arc::new(NodeClock(Arc::clone(&c.time)));
    let waiter = RaftReplica::new(Arc::clone(&store), 10, None).with_clock(clock);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        waiter.fence();
        let _ = tx.send(waiter.propose(put(3), None));
    });
    assert!(
        rx.recv_timeout(Duration::from_millis(300)).is_err(),
        "the write was answered before the new range had a leader"
    );
    c.release();
    let mut answer = None;
    c.run_until("the write after the split is answered", |_| {
        answer = answer.take().or_else(|| rx.try_recv().ok());
        answer.is_some()
    });
    answer.unwrap().unwrap();
    assert!(c.serves(holder, 10));
    c.converge();
}

/// TC-SHD-002 (store level): merging a split range back under writes keeps every key; the
/// subsumed range is destroyed on every replica (group, keys), the merged range serves all of
/// them and a restart keeps the merged layout.
#[test]
fn tc_shd_002_merge_takes_the_right_range_back_on_every_replica() {
    let c = Cluster::new(1000);
    c.write(2, &[key(2, 1), key(5, 1)], b"v1").unwrap();
    let holder = c.holder(2).unwrap();
    c.store(holder).split_range(2, &db(4), 10, &c).unwrap();
    c.run_until("the new range serves", |c| c.holder(10) == Some(holder));
    c.write(10, &[key(5, 2), key(8, 1)], b"v2").unwrap();
    // Not adjacent the other way round; frozen ranges take no writes while merging.
    let e = c.store(holder).merge_ranges(10, 2, &c).unwrap_err();
    assert_eq!(code(&e), ErrorCode::InvalidArgument, "{e}");
    let merged = c.store(holder).merge_ranges(2, 10, &c).unwrap();
    assert_eq!(
        (merged.start.clone(), merged.end.clone()),
        (db(1), Vec::new())
    );
    assert_eq!(merged.generation, 3);
    c.write(2, &[key(5, 3), key(9, 1)], b"v3").unwrap();
    let layout = c.converge();
    assert_eq!(
        layout.iter().map(|d| d.range_id).collect::<Vec<_>>(),
        [1, 2]
    );
    for id in NODES {
        let store = c.store(id);
        assert!(store.check_keys(10, &key(5, 1), None).is_err());
        assert_eq!(
            store.engine().get(&descriptor_key(10), None).unwrap(),
            None,
            "node {id}: the subsumed range's keys are gone"
        );
    }
    assert_eq!(user_data(c.store(2).engine()).len(), 6);
    // Restart every node: the merged layout stays.
    for (i, id) in NODES.iter().enumerate() {
        c.restart(*id, 7 + i as u64, CrashMode::ALL[i % CrashMode::ALL.len()]);
    }
    let layout = c.converge();
    assert_eq!(layout.len(), 2);
    // Split and merge again: new ids each time.
    let holder = c.holder(2).unwrap();
    c.store(holder).split_range(2, &db(3), 20, &c).unwrap();
    c.run_until("range 20 serves", |c| c.holder(20).is_some());
    let holder20 = c.holder(20).unwrap();
    assert_eq!(holder20, holder);
    c.store(holder).merge_ranges(2, 20, &c).unwrap();
    assert_eq!(c.converge().len(), 2);
}

/// PD-821 (FR-SHD-001): a command sent to a range the node merged away is a stale route
/// (`RGN-3003`, retryable: the sender looks the key up again), not an invalid argument. Found
/// by a `CREATE INDEX` refused for good on three nodes after a merge (lane BN).
#[test]
fn pd_821_a_command_for_a_merged_range_is_a_retryable_routing_miss() {
    let c = Cluster::new(1000);
    let holder = c.holder(2).unwrap();
    c.store(holder).split_range(2, &db(4), 10, &c).unwrap();
    c.run_until("the new range serves", |c| c.holder(10) == Some(holder));
    c.store(holder).merge_ranges(2, 10, &c).unwrap();
    c.converge();
    let mut batch = WriteBatch::new();
    batch.put(&key(5, 1), b"v".to_vec());
    let command = ReplicaCommand::new(Timestamp::new(1, 0), batch);
    for id in NODES {
        let Err(e) = c.store(id).start(10, &command) else {
            panic!("node {id} took a command for a merged range");
        };
        assert_eq!(code(&e), ErrorCode::RangeKeyMismatch, "node {id}: {e}");
        assert!(rustegon_common::Error::from(e).retryable(), "node {id}");
    }
}

/// TC-SHD-003 (store level): a power loss of each node, in every crash mode, right after a
/// split or a merge applied on it (the in-memory halves not done, or the engine batch lost),
/// leaves the same layout and data on every node once it restarted.
#[test]
fn tc_shd_003_split_and_merge_survive_power_loss_on_each_node() {
    for (i, mode) in CrashMode::ALL.iter().enumerate() {
        let c = Cluster::new(1000);
        c.write(2, &[key(2, 1), key(6, 1)], b"v").unwrap();
        let holder = c.holder(2).unwrap();
        let store = c.store(holder);
        // The split, then a power loss of every node in turn as soon as it applied it.
        let ticket = store.start_split(2, &db(4), 10).unwrap();
        c.wait(&store, &ticket).unwrap();
        drop(store);
        for (j, id) in NODES.iter().enumerate() {
            c.run_until("split applied", |c| {
                c.store(*id).descriptors().iter().any(|d| d.range_id == 10)
            });
            c.restart(*id, (i * 7 + j) as u64, *mode);
        }
        c.write(10, &[key(6, 2)], b"w").unwrap();
        assert_eq!(c.converge().len(), 3, "{mode:?}");
        // The merge, then the same.
        let holder = c.holder(2).unwrap();
        if c.holder(10) != Some(holder) {
            c.store(c.holder(10).unwrap())
                .transfer_lease(10, holder)
                .unwrap();
            c.run_until("leases together", |c| c.holder(10) == Some(holder));
        }
        c.store(holder).merge_ranges(2, 10, &c).unwrap();
        for (j, id) in NODES.iter().enumerate() {
            c.run_until("merge applied", |c| {
                c.store(*id).descriptors().iter().all(|d| d.range_id != 10)
            });
            c.restart(*id, (i * 11 + j) as u64, *mode);
        }
        c.write(2, &[key(6, 3)], b"x").unwrap();
        let layout = c.converge();
        assert_eq!(layout.len(), 2, "{mode:?}: {layout:?}");
        assert_eq!(user_data(c.store(1).engine()).len(), 4, "{mode:?}");
    }
}

/// TC-SHD-003 (store level, snapshots): a node cut off across splits, then across a merge,
/// with a log retention short enough that the others purge what it misses, catches up by
/// snapshots of ranges whose bounds changed meanwhile: narrower (splits it missed: it opens
/// the ranges split off empty and fills them by their own snapshots), then wider (a merge it
/// missed: the snapshot waits until its copy of the subsumed range is destroyed).
#[test]
fn tc_shd_003_replica_behind_splits_and_merges_catches_up_by_snapshots() {
    let c = Cluster::new(5);
    c.write(2, &[key(2, 1), key(5, 1), key(8, 1)], b"v")
        .unwrap();
    // Node 3 must not hold the leases: it is cut off.
    for range in [1, 2] {
        if c.holder(range) == Some(3) {
            c.store(3).transfer_lease(range, 1).unwrap();
            c.run_until("lease moved", |c| c.holder(range) == Some(1));
        }
    }
    c.cut.borrow_mut().insert(3);
    let holder = c.holder(2).unwrap();
    c.store(holder).split_range(2, &db(4), 10, &c).unwrap();
    c.run_until("range 10 serves", |c| c.holder(10).is_some());
    for n in 0..20 {
        c.write(10, &[key(5, n)], &BIG).unwrap();
        c.write(2, &[key(2, n)], &BIG).unwrap();
    }
    c.store(holder).split_range(10, &db(7), 11, &c).unwrap();
    c.run_until("range 11 serves", |c| c.holder(11).is_some());
    for n in 0..20 {
        c.write(11, &[key(8, n)], &BIG).unwrap();
    }
    c.purge(&[2, 10, 11]);
    // Healed: node 3 learns both splits from snapshots.
    let layout = c.converge();
    assert_eq!(
        layout.iter().map(|d| d.range_id).collect::<Vec<_>>(),
        [1, 2, 10, 11]
    );
    let installed = c.store(3).snapshots_installed();
    assert!(installed >= 3, "{installed} snapshots");
    // The merge needs every replica of the right range to hold its freeze; then node 3 is cut
    // off before the merge and misses it.
    let store = c.store(holder);
    let ticket = store.start_freeze(10, 2).unwrap();
    c.wait(&store, &ticket).unwrap();
    c.run_until("freeze everywhere", |_| {
        store.replicas_hold(10, ticket.index())
    });
    c.cut.borrow_mut().insert(3);
    let merge = store.start_merge(2, 10, ticket.index()).unwrap();
    c.wait(&store, &merge).unwrap();
    for n in 0..20 {
        c.write(2, &[key(5, n + 40)], &BIG).unwrap();
        c.write(11, &[key(8, n + 40)], &BIG).unwrap();
    }
    c.purge(&[2, 11]);
    let layout = c.converge();
    assert_eq!(
        layout.iter().map(|d| d.range_id).collect::<Vec<_>>(),
        [1, 2, 11]
    );
    assert!(c.store(3).snapshots_installed() > installed);
    assert!(
        c.store(3)
            .engine()
            .get(&descriptor_key(10), None)
            .unwrap()
            .is_none()
    );
}

/// TC-SHD-003, PD-660 (store level, snapshots): a node cut off across a merge and then a split
/// of the merged range further right catches up by one snapshot that leaves its range wider
/// than before (the merge) yet short of the subsumed range's end (the split): the keys between
/// the new end and the end of the range the snapshot condemned belong to the range split off,
/// which the node opens from the snapshot's split-off record and fills by its own snapshot.
/// Sim `split-merge-faults` seed 0x349 (node 1 never opened the right range; a later merge of
/// that range waited forever for its replica there).
#[test]
fn pd_660_snapshot_past_a_missed_merge_and_split_opens_the_range_split_off() {
    let c = Cluster::new(5);
    c.write(2, &[key(2, 1), key(5, 1), key(8, 1)], b"v")
        .unwrap();
    for range in [1, 2] {
        if c.holder(range) == Some(3) {
            c.store(3).transfer_lease(range, 1).unwrap();
            c.run_until("lease moved", |c| c.holder(range) == Some(1));
        }
    }
    let holder = c.holder(2).unwrap();
    c.store(holder).split_range(2, &db(4), 10, &c).unwrap();
    c.run_until("range 10 everywhere", |c| {
        NODES
            .iter()
            .all(|id| c.store(*id).descriptors().iter().any(|d| d.range_id == 10))
    });
    if c.holder(10) != Some(holder) {
        c.store(c.holder(10).unwrap())
            .transfer_lease(10, holder)
            .unwrap();
        c.run_until("leases together", |c| c.holder(10) == Some(holder));
    }
    // Every replica holds the freeze, then node 3 is cut off: it misses the merge (2 = [.., ∞))
    // and the split of the merged range at db(7) (2 = [.., db(7)), 11 = [db(7), ∞)).
    let store = c.store(holder);
    let ticket = store.start_freeze(10, 2).unwrap();
    c.wait(&store, &ticket).unwrap();
    c.run_until("freeze everywhere", |_| {
        store.replicas_hold(10, ticket.index())
    });
    c.cut.borrow_mut().insert(3);
    let merge = store.start_merge(2, 10, ticket.index()).unwrap();
    c.wait(&store, &merge).unwrap();
    drop(store);
    let holder = c.holder(2).unwrap();
    c.store(holder).split_range(2, &db(7), 11, &c).unwrap();
    c.run_until("range 11 serves", |c| c.holder(11).is_some());
    for n in 0..20 {
        c.write(2, &[key(5, n)], &BIG).unwrap();
        c.write(11, &[key(8, n)], &BIG).unwrap();
    }
    c.purge(&[2, 11]);
    // Node 3's range 2 goes from [.., db(4)) to [.., db(7)): wider, and its range 10
    // ([db(4), ∞)) is condemned; [db(7), ∞) is range 11's.
    let layout = c.converge();
    assert_eq!(
        layout.iter().map(|d| d.range_id).collect::<Vec<_>>(),
        [1, 2, 11]
    );
    assert_eq!(
        user_data(c.store(3).engine()),
        user_data(c.store(1).engine())
    );
}

/// How node 3 came to hold the range beyond the gap in [`pd_690_gap_stops_at_a_live_range`].
#[derive(Clone, Copy, Debug)]
enum Beyond {
    /// It applied the split that created it (applied state recorded when the split opened it).
    Split,
    /// As `Split`, then node 3 restarted (recorded by the open).
    Restart,
    /// It was cut off from the split and range 12's writes: range 12 caught up by a snapshot
    /// (recorded by the install; opened by the split replayed from range 10's log, or empty
    /// from the split-off record of range 10's snapshot).
    Snapshot,
}

/// Whether every node holds `range`.
fn on_every_node(range: u64) -> impl Fn(&Cluster) -> bool {
    move |c| {
        NODES.iter().all(|id| {
            c.store(*id)
                .descriptors()
                .iter()
                .any(|d| d.range_id == range)
        })
    }
}

/// PD-660 residual risk (PD-690; FR-SHD-001, AC-SHD-002, TC-SHD-003): the keys a snapshot past
/// a missed merge and split leaves to no local range (the gap: cleared, its split-off ranges
/// opened empty) end at the next *live* range of the store, live meaning an applied state
/// recorded in the store's layout. Here a range 12 = [db(8), ∞) holding data lies beyond the
/// gap [db(6), db(8)); its messages are held back while node 3 installs the snapshot, so on
/// node 3 nothing but the path that created it there (`beyond`) recorded its applied state.
/// Fails if that path does not record it: the gap then runs to the end of the key space and
/// node 3 loses range 12's keys (caught first by the debug check in `after_install`).
fn pd_690_gap_stops_at_a_live_range(beyond: Beyond) {
    let c = Cluster::new(5);
    c.write(2, &[key(2, 1), key(5, 1), key(9, 1)], b"v")
        .unwrap();
    for range in [1, 2] {
        if c.holder(range) == Some(3) {
            c.store(3).transfer_lease(range, 1).unwrap();
            c.run_until("lease moved", |c| c.holder(range) == Some(1));
        }
    }
    let holder = c.holder(2).unwrap();
    c.store(holder).split_range(2, &db(4), 10, &c).unwrap();
    c.run_until("range 10 everywhere", on_every_node(10));
    if c.holder(10) != Some(holder) {
        c.store(c.holder(10).unwrap())
            .transfer_lease(10, holder)
            .unwrap();
        c.run_until("leases together", |c| c.holder(10) == Some(holder));
    }
    // Split and Restart: range 12 applies nothing from its split on, so on node 3 only the
    // split's open (and the reopen after the restart) records its applied state; its one key
    // comes with the split. Snapshot: node 3 is cut off, range 12 takes writes, and node 3
    // fills it by a snapshot once healed; then range 12 is held back as well.
    let snapshot = matches!(beyond, Beyond::Snapshot);
    if snapshot {
        c.cut.borrow_mut().insert(3);
    } else {
        c.held.borrow_mut().insert(12);
    }
    c.store(holder).split_range(10, &db(8), 12, &c).unwrap();
    let mut expected = 1;
    if snapshot {
        c.run_until("range 12 serves", |c| c.holder(12).is_some());
        for n in 0..20 {
            c.write(12, &[key(9, n + 10)], &BIG).unwrap();
        }
        expected += 20;
        c.purge(&[10, 12]);
        c.cut.borrow_mut().clear();
        c.run_until("node 3 holds range 12's writes", |c| {
            c.holder(12)
                .is_some_and(|h| c.store(3).applied_state(12) == c.store(h).applied_state(12))
        });
        let n = c.store(3).snapshots_installed();
        assert!(n >= 1, "{n} snapshots:{}", c.describe());
        c.held.borrow_mut().insert(12);
    }
    c.run_until("range 12 everywhere", on_every_node(12));
    let keys_of_12 = |data: &[(Vec<u8>, Vec<u8>)]| -> usize {
        data.iter().filter(|(k, _)| k.starts_with(&db(9))).count()
    };
    assert_eq!(keys_of_12(&user_data(c.store(3).engine())), expected);
    // Node 3 misses the merge 2 + 10 = [db(1), db(8)) and the split at db(6).
    let store = c.store(holder);
    let ticket = store.start_freeze(10, 2).unwrap();
    c.wait(&store, &ticket).unwrap();
    c.run_until("freeze everywhere", |_| {
        store.replicas_hold(10, ticket.index())
    });
    c.cut.borrow_mut().insert(3);
    let merge = store.start_merge(2, 10, ticket.index()).unwrap();
    c.wait(&store, &merge).unwrap();
    drop(store);
    let holder = c.holder(2).unwrap();
    c.store(holder).split_range(2, &db(6), 11, &c).unwrap();
    c.run_until("range 11 serves", |c| c.holder(11).is_some());
    for n in 0..20 {
        c.write(2, &[key(5, n)], &BIG).unwrap();
        c.write(11, &[key(7, n)], &BIG).unwrap();
    }
    c.purge(&[2, 11]);
    if matches!(beyond, Beyond::Restart) {
        c.restart(3, 11, CrashMode::Clean);
    }
    // Healed: node 3's range 2 goes from [db(1), db(4)) to [db(1), db(6)) by one snapshot, its
    // range 10 is condemned, the gap [db(6), db(8)) is range 11's; range 12 is still quiet.
    c.cut.borrow_mut().clear();
    c.run_until("node 3 installs range 2's snapshot", |c| {
        c.store(3)
            .descriptors()
            .iter()
            .any(|d| d.range_id == 2 && d.end == db(6))
    });
    assert_eq!(
        keys_of_12(&user_data(c.store(3).engine())),
        expected,
        "node 3 lost range 12's keys"
    );
    assert!(
        c.store(3).descriptors().iter().any(|d| d.range_id == 12),
        "node 3 dropped range 12"
    );
    c.release();
    let layout = c.converge();
    assert_eq!(
        layout.iter().map(|d| d.range_id).collect::<Vec<_>>(),
        [1, 2, 11, 12]
    );
    assert_eq!(
        user_data(c.store(3).engine()),
        user_data(c.store(1).engine())
    );
}

#[test]
fn pd_690_gap_stops_at_a_range_its_split_opened() {
    pd_690_gap_stops_at_a_live_range(Beyond::Split);
}

#[test]
fn pd_690_gap_stops_at_a_range_reopened_by_a_restart() {
    pd_690_gap_stops_at_a_live_range(Beyond::Restart);
}

#[test]
fn pd_690_gap_stops_at_a_range_filled_by_its_own_snapshot() {
    pd_690_gap_stops_at_a_live_range(Beyond::Snapshot);
}

/// TC-SHD-004 (store level): splits and merges racing lease transfers and leader changes.
/// A trigger proposed by a holder that just gave its lease away is refused (`RGN-3001`),
/// leases never overlap at any step (`Cluster::step`), and a split followed at once by a
/// lease transfer of the new range moves it like any other.
#[test]
fn tc_shd_004_split_and_merge_race_lease_transfers() {
    let c = Cluster::new(1000);
    c.write(2, &[key(2, 1), key(6, 1)], b"v").unwrap();
    let holder = c.holder(2).unwrap();
    let other = NODES.iter().copied().find(|n| *n != holder).unwrap();
    // The lease moves away; the old holder's split is refused before anything is logged.
    c.store(holder).transfer_lease(2, other).unwrap();
    let e = c.store(holder).start_split(2, &db(4), 10).unwrap_err();
    assert_eq!(code(&e), ErrorCode::NotLeaseholder, "{e}");
    c.run_until("lease moved", |c| c.holder(2) == Some(other));
    // Split on the new holder, transfer the new range's lease at once.
    c.store(other).split_range(2, &db(4), 10, &c).unwrap();
    c.run_until("range 10 serves", |c| c.holder(10) == Some(other));
    c.store(other).transfer_lease(10, holder).unwrap();
    c.run_until("range 10 moved", |c| c.holder(10) == Some(holder));
    c.write(10, &[key(6, 2)], b"w").unwrap();
    // A merge needs both ranges served by the proposer.
    let e = c.store(other).merge_ranges(2, 10, &c).unwrap_err();
    assert_eq!(code(&e), ErrorCode::NotLeaseholder, "{e}");
    // Not frozen: a refused merge changed nothing.
    assert_eq!(c.store(holder).frozen_into(10), None);
    c.store(holder).transfer_lease(10, other).unwrap();
    c.run_until("leases together", |c| c.holder(10) == Some(other));
    // Freeze, then the left range's lease moves: the merge is refused, the right range stays
    // frozen (writes refused) until the merge is completed on the new holder (roll forward).
    let ticket = c.store(other).start_freeze(10, 2).unwrap();
    c.wait(&c.store(other), &ticket).unwrap();
    let e = c.write(10, &[key(6, 3)], b"x").unwrap_err();
    assert_eq!(code(&e), ErrorCode::RangeKeyMismatch, "{e}");
    c.store(other).transfer_lease(2, holder).unwrap();
    c.run_until("lease of 2 moved", |c| c.holder(2) == Some(holder));
    c.store(other).transfer_lease(10, holder).unwrap();
    c.run_until("lease of 10 moved", |c| c.holder(10) == Some(holder));
    let merged = c.store(holder).merge_ranges(2, 10, &c).unwrap();
    assert_eq!(merged.end, Vec::<u8>::new());
    c.write(2, &[key(6, 3)], b"x").unwrap();
    assert_eq!(c.converge().len(), 2);
}

/// PD-540 (d), PD-621 (store level): a node that split a range and lost power before it wrote
/// meta1 leaves range 1 behind the layout; the leaseholders' re-assertion repairs it on every
/// replica of range 1. Negative control: the split itself writes no meta1 entry anywhere.
#[test]
fn pd_540_crash_between_split_and_meta1_write_is_repaired_by_reassertion() {
    let c = Cluster::new(1000);
    c.write(2, &[key(2, 1), key(6, 1)], b"v").unwrap();
    let before = c.meta1();
    assert!(before.windows(2).all(|w| w[0] == w[1]));
    let holder = c.holder(2).unwrap();
    c.store(holder).split_range(2, &db(4), 10, &c).unwrap();
    c.run_until("split applied everywhere", |c| {
        NODES
            .iter()
            .all(|id| c.store(*id).descriptors().iter().any(|d| d.range_id == 10))
    });
    // The power loss right after the split, before its meta1 update.
    c.restart(holder, 7, CrashMode::Clean);
    c.run_until("both halves served", |c| {
        c.holder(2).is_some() && c.holder(10).is_some()
    });
    assert_eq!(c.meta1(), before, "a split command writes no meta1 entry");
    // Whoever holds the leases now re-asserts them (`converge` runs one round).
    let layout = c.converge();
    assert_eq!(layout.len(), 3);
    assert!(c.meta1().iter().all(|m| m.len() == 3));
    // A second round has nothing left to write (idempotent, read before written).
    assert_eq!(c.reassert_meta1(), 0);
}

/// PD-540 (d), PD-620 (store level): meta1 updates reach range 1's log in any order (a split
/// and a merge of neighbours by different nodes); every replica of range 1 applies the
/// generation rule alike and ends at the newest layout, whatever arrived last.
#[test]
fn pd_540_out_of_order_meta1_updates_converge_on_every_replica_of_range_1() {
    let c = Cluster::new(1000);
    c.write(2, &[key(2, 1), key(6, 1)], b"v").unwrap();
    let holder = c.holder(2).unwrap();
    let (left, right) = c.store(holder).split_range(2, &db(4), 10, &c).unwrap();
    c.run_until("range 10 served", |c| c.holder(10).is_some());
    let holder10 = c.holder(10).unwrap();
    if holder10 != holder {
        c.store(holder10).transfer_lease(10, holder).unwrap();
        c.run_until("leases together", |c| c.holder(10) == Some(holder));
    }
    let merged = c.store(holder).merge_ranges(2, 10, &c).unwrap();
    // The merge's update first, the split's (older) after it, then one side alone.
    for update in [
        vec![merged.clone()],
        vec![left.clone(), right.clone()],
        vec![right],
    ] {
        c.run_until("range 1 served", |c| c.holder(1).is_some());
        let meta = c.store(c.holder(1).unwrap());
        meta.write_meta1(&update, &c).unwrap();
    }
    let layout = c.converge();
    assert_eq!(layout.len(), 2);
    for m in c.meta1() {
        assert_eq!(m.last(), Some(&merged), "{m:?}");
    }
    // Only range 1's leaseholder proposes a meta1 update.
    let other = NODES
        .iter()
        .copied()
        .find(|id| Some(*id) != c.holder(1))
        .unwrap();
    let e = c.store(other).start_meta1_update(&[left]).unwrap_err();
    assert!(matches!(e, ReplicaError::NotLeader { .. }), "{e}");
}

/// PD-650 (sim `split-merge-faults` seed 0x9c): the freeze of a right range is logged but not
/// applied while its left range changes (here: splits, then merges into its own left
/// neighbour); the freeze applies afterwards, naming a range that is no longer the right
/// range's left neighbour. The frozen range is rolled forward into whatever range is its
/// left neighbour now (`frozen_into`); before PD-650 it stayed frozen for good (every merge
/// refused: "frozen for a merge into 2", or not adjacent), its keys unavailable.
#[test]
fn pd_650_freeze_applied_after_its_left_range_changed_rolls_forward_into_the_new_neighbour() {
    let c = Cluster::new(1000);
    c.write(2, &[key(2, 1), key(5, 1), key(8, 1)], b"v")
        .unwrap();
    let holder = c.holder(2).unwrap();
    let store = c.store(holder);
    store.split_range(2, &db(6), 10, &c).unwrap();
    c.run_until("range 10 serves", |c| c.holder(10) == Some(holder));
    // The freeze of 10 into 2 is logged on the holder, held back from the followers.
    c.held.borrow_mut().insert(10);
    let freeze = store.start_freeze(10, 2).unwrap();
    assert_eq!(store.frozen_into(10), None, "the freeze must not apply yet");
    // Meanwhile 2 splits at db(4): its right half 20 is the left neighbour of 10 now.
    store.split_range(2, &db(4), 20, &c).unwrap();
    c.run_until("range 20 serves", |c| c.holder(20).is_some());
    c.release();
    c.wait(&store, &freeze).unwrap();
    // Frozen: its keys refuse writes until the merge completes.
    let e = c.write(10, &[key(8, 2)], b"x").unwrap_err();
    assert_eq!(code(&e), ErrorCode::RangeKeyMismatch, "{e}");
    c.run_until("range 10 served", |c| c.holder(10).is_some());
    let h10 = c.holder(10).unwrap();
    assert_eq!(c.store(h10).frozen_into(10), Some(20));
    // The frozen range's lease moves to the holder of its new left neighbour (PD-591).
    let h20 = c.holder(20).unwrap();
    if h10 != h20 {
        c.store(h10).transfer_lease(10, h20).unwrap();
        c.run_until("leases together", |c| c.holder(10) == Some(h20));
    }
    // The old target is refused, the new neighbour takes it (roll forward).
    let e = c.store(h20).merge_ranges(2, 10, &c).unwrap_err();
    assert_eq!(code(&e), ErrorCode::InvalidArgument, "{e}");
    let merged = c.store(h20).merge_ranges(20, 10, &c).unwrap();
    assert_eq!((merged.start.clone(), merged.end), (db(4), Vec::new()));
    c.write(20, &[key(8, 2)], b"w").unwrap();
    assert_eq!(c.converge().len(), 3);

    // The same with the left range merged away meanwhile: 20 splits at db(6) again (30),
    // the freeze of 30 into 20 is held back while 20 merges into 2.
    let holder = c.holder(20).unwrap();
    c.store(holder).split_range(20, &db(6), 30, &c).unwrap();
    c.run_until("range 30 serves", |c| c.holder(30) == Some(holder));
    let h2 = c.holder(2).unwrap();
    if h2 != holder {
        c.store(h2).transfer_lease(2, holder).unwrap();
        c.run_until("leases together", |c| c.holder(2) == Some(holder));
    }
    let store = c.store(holder);
    c.held.borrow_mut().insert(30);
    let freeze = store.start_freeze(30, 20).unwrap();
    store.merge_ranges(2, 20, &c).unwrap();
    c.release();
    c.wait(&store, &freeze).unwrap();
    c.run_until("range 30 served", |c| c.holder(30).is_some());
    let h30 = c.holder(30).unwrap();
    assert_eq!(c.store(h30).frozen_into(30), Some(2));
    let h2 = c.holder(2).unwrap();
    if h30 != h2 {
        c.store(h30).transfer_lease(30, h2).unwrap();
        c.run_until("leases together", |c| c.holder(30) == Some(h2));
    }
    c.store(h2).merge_ranges(2, 30, &c).unwrap();
    c.write(2, &[key(8, 3)], b"w").unwrap();
    let layout = c.converge();
    assert_eq!(
        layout.iter().map(|d| d.range_id).collect::<Vec<_>>(),
        [1, 2]
    );
    assert_eq!(user_data(c.store(1).engine()).len(), 5);
}
