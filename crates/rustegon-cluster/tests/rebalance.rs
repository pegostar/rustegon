// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Replica changes at the store level (distributed-architecture.md §5 "Moves"; FR-SHD-003,
//! FR-REP-002; PD-670, PD-671): four `RaftStore`s with leases on a simulated network. Nodes
//! 1–3 start with range 1, split into ranges 1 and 2 at once; node 4 starts empty and gets replicas only through the
//! moves (a replica created for its leader's message, initialized by a snapshot).
//!
//! Checked throughout: at most one node serves a range at any step. At the end every member
//! of a range holds the same descriptor (replicas, bumped generation), applied position and
//! user data, and a node removed from a range holds nothing of it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::Path,
    rc::Rc,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use common::{LOG_DIR, LSM_DIR, engine_options};
use rustegon_cluster::{
    allocator::{self, AllocatorOptions, Decision, NodeInfo, RangeReplicas},
    lease::LeaseOptions,
    liveness::LivenessStatus,
    raft_replica::{RaftStore, RangeOptions, Ticket, Transport, Waiter},
    range_desc::{RangeDescriptor, init_descriptors, read_descriptors},
    replica_tombstone::{self, Tombstone},
};
use rustegon_common::ErrorCode;
use rustegon_mvcc::{Hlc, RangeAppliedState, ReplicaCommand, ReplicaError, Timestamp};
use rustegon_raft::{
    LogStore, LogStoreOptions, SnapshotStatus,
    group::{Change, Membership, PeerMessage},
};
use rustegon_sim::{CrashMode, SimFileSystem};
use rustegon_sim_api::{
    BoxFuture, Clock,
    fault::{self, FaultAction, FaultHook},
};
use rustegon_storage::{LsmEngine, WriteBatch};

const STEP: Duration = Duration::from_millis(100);
const LEASE: Duration = Duration::from_secs(3);
const OFFSET: Duration = Duration::from_millis(500);
const EPOCH: Duration = Duration::from_secs(1_000_000);
const NODES: [u64; 4] = [1, 2, 3, 4];
const FIRST: [u64; 3] = [1, 2, 3];
const MAX_STEPS: usize = 3000;
/// A value large enough that a few writes fill a memtable (logs purge: snapshots).
const BIG: [u8; 400] = [7; 400];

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

fn db(n: u8) -> Vec<u8> {
    vec![0x03, 0, 0, 0, 0, n]
}

fn key(d: u8, n: u8) -> Vec<u8> {
    let mut k = db(d);
    k.extend([0, 0, 0, 1, b'D', n]);
    k
}

fn template(id: u64) -> RangeOptions {
    RangeOptions {
        range_id: 0,
        replica_id: id,
        bootstrap: Membership::default(),
        election_ticks: 10 + 3 * usize::try_from(id).unwrap(),
        heartbeat_ticks: 2,
        election_jitter_ticks: 1,
        log_retention_entries: 5,
    }
}

fn open(
    net: &Arc<Net>,
    time: &Arc<AtomicU64>,
    disk: &Arc<SimFileSystem>,
    id: u64,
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
            .with_workers(2)
            .with_replica_template(template(id)),
    );
    // Node 4 starts empty; after a restart every node opens what its engine holds.
    let fresh = read_descriptors(store.engine()).unwrap().is_empty();
    if id == 4 && fresh {
        return store;
    }
    let voters = Membership::voters(FIRST);
    for descriptor in init_descriptors(store.engine(), &[], &voters).unwrap() {
        store
            .open_range_with(
                &RangeOptions {
                    range_id: descriptor.range_id,
                    bootstrap: voters.clone(),
                    ..template(id)
                },
                descriptor,
            )
            .unwrap();
    }
    store
}

struct Cluster {
    net: Arc<Net>,
    time: Arc<AtomicU64>,
    disks: BTreeMap<u64, Arc<SimFileSystem>>,
    stores: RefCell<BTreeMap<u64, Arc<RaftStore>>>,
    cut: RefCell<BTreeSet<u64>>,
    /// `(node, range)`: the messages of that range to and from that node are lost.
    cut_range: Cell<Option<(u64, u64)>>,
    steps: Cell<usize>,
}

impl Cluster {
    fn new() -> Self {
        let net = Arc::new(Net::default());
        let time = Arc::new(AtomicU64::new(ns(EPOCH)));
        let disks: BTreeMap<u64, Arc<SimFileSystem>> = NODES
            .iter()
            .map(|id| (*id, Arc::new(SimFileSystem::new())))
            .collect();
        let stores = disks
            .iter()
            .map(|(id, disk)| (*id, open(&net, &time, disk, *id)))
            .collect();
        let c = Self {
            net,
            time,
            disks,
            stores: RefCell::new(stores),
            cut: RefCell::new(BTreeSet::new()),
            cut_range: Cell::new(None),
            steps: Cell::new(0),
        };
        c.run_until("first lease", |c| c.holder(1).is_some());
        // Range 2 is split off at runtime, as in `rustegond`: its log starts past the split,
        // so a new replica is initialized by a snapshot (PD-670).
        let holder = c.store(c.holder(1).unwrap());
        holder.split_range(1, &db(1), 2, &c).unwrap();
        c.run_until("range 2 served", |c| c.holder(2).is_some());
        c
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

    fn step(&self) {
        self.steps.set(self.steps.get() + 1);
        self.time.fetch_add(ns(STEP), Ordering::SeqCst);
        let stores: Vec<Arc<RaftStore>> = self.stores.borrow().values().cloned().collect();
        for store in &stores {
            store.tick();
        }
        loop {
            let Some((range, message)) = self.net.queue.lock().unwrap().pop_front() else {
                break;
            };
            let (from, to_id, snapshot) = (message.from(), message.to(), message.is_snapshot());
            let cut = self.cut.borrow();
            let lost = cut.contains(&from)
                || cut.contains(&to_id)
                || self
                    .cut_range
                    .get()
                    .is_some_and(|(n, r)| r == range && (n == from || n == to_id));
            drop(cut);
            let to = self.stores.borrow().get(&to_id).cloned();
            if let Some(store) = to.filter(|_| !lost) {
                store.step(range, message);
            }
            // The transport's half of a snapshot: the leader sends nothing more to the
            // follower until it hears what became of it (as `rustegond`'s peer transport).
            let sender = self.stores.borrow().get(&from).cloned();
            if snapshot && let Some(sender) = sender {
                let status = if lost {
                    SnapshotStatus::Failed
                } else {
                    SnapshotStatus::Delivered
                };
                sender.report_snapshot(range, to_id, status);
            }
        }
        for range in [1, 2, 10] {
            let serving: Vec<u64> = NODES
                .iter()
                .copied()
                .filter(|id| self.serves(*id, range))
                .collect();
            assert!(serving.len() <= 1, "range {range}: two holders {serving:?}");
        }
    }

    fn run_until(&self, what: &str, mut done: impl FnMut(&Self) -> bool) {
        for _ in 0..MAX_STEPS {
            if done(self) {
                return;
            }
            self.step();
        }
        panic!("{what}: not reached in {MAX_STEPS} steps");
    }

    fn write(&self, range: u64, keys: &[Vec<u8>], value: &[u8]) {
        self.run_until("range served", |c| c.holder(range).is_some());
        let store = self.store(self.holder(range).unwrap());
        let mut batch = WriteBatch::new();
        for k in keys {
            batch.put(k, value.to_vec());
        }
        let ticket = store
            .start(range, &ReplicaCommand::new(Timestamp::new(1, 0), batch))
            .unwrap();
        self.wait(&store, &ticket).unwrap();
    }

    /// The members of `range` by its holder's descriptor.
    fn members(&self, range: u64) -> BTreeSet<u64> {
        let holder = self.holder(range).unwrap();
        let d = self.store(holder).descriptor(range).unwrap();
        d.replicas.iter().map(|r| r.node_id).collect()
    }

    /// Waits until every member of `range` holds the same descriptor, position and data, and
    /// every other node nothing of it; returns the descriptor.
    fn converge(&self, range: u64) -> RangeDescriptor {
        self.cut.borrow_mut().clear();
        let done = |c: &Self| {
            let Some(holder) = c.holder(range) else {
                return false;
            };
            let lead = c.store(holder);
            let Some(d) = lead.descriptor(range) else {
                return false;
            };
            let state: RangeAppliedState = lead.applied_state(range);
            NODES.iter().all(|id| {
                let s = c.store(*id);
                if d.lists(*id) {
                    s.descriptor(range).as_ref() == Some(&d) && s.applied_state(range) == state
                } else {
                    // Removed while cut off, a node never learns it: its stale replica is
                    // older (replica GC's work); removed while connected, it holds nothing.
                    s.descriptor(range)
                        .is_none_or(|x| x.generation < d.generation)
                }
            })
        };
        self.run_until(&format!("range {range} converged"), done);
        let d = self
            .store(self.holder(range).unwrap())
            .descriptor(range)
            .unwrap();
        let data = |id: u64| user_data(self.store(id).engine(), &d);
        let first = d.replicas[0].node_id;
        for r in &d.replicas {
            assert_eq!(data(r.node_id), data(first), "node {} data", r.node_id);
        }
        for id in NODES
            .iter()
            .filter(|id| !d.lists(**id) && self.store(**id).descriptor(range).is_none())
        {
            assert!(data(*id).is_empty(), "removed node {id} still holds keys");
        }
        d
    }
}

impl Waiter for Cluster {
    fn wait(&self, store: &RaftStore, ticket: &Ticket) -> Result<RangeAppliedState, ReplicaError> {
        for _ in 0..MAX_STEPS {
            if let Some(outcome) = store.poll(ticket) {
                return outcome;
            }
            self.step();
        }
        panic!("no outcome for {ticket:?}");
    }

    fn pause(&self) -> bool {
        self.step();
        self.steps.get() < 100_000
    }
}

/// The user data of `d`'s span in `engine`.
fn user_data(engine: &LsmEngine, d: &RangeDescriptor) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut it = engine.iterator(None).unwrap();
    it.seek(&d.start).unwrap();
    let mut out = Vec::new();
    while it.valid() && it.key() < &[0x04][..] && (d.end.is_empty() || it.key() < d.end.as_slice())
    {
        if it.key().first() == Some(&0x03) {
            out.push((it.key().to_vec(), it.value().to_vec()));
        }
        it.next().unwrap();
    }
    out
}

/// FR-SHD-003, PD-670, PD-671: a move adds a replica on an empty node (created for its
/// leader's message, filled by a snapshot), promotes it, removes another; the descriptor
/// follows on every member with a higher generation, the removed node keeps nothing, writes
/// go on, a split afterwards gives the new range the new replicas, and the removed node can
/// be added back.
#[test]
fn fr_shd_003_move_a_replica_to_an_empty_node_and_back() {
    let c = Cluster::new();
    let keys: Vec<Vec<u8>> = (2..9).map(|d| key(d, 1)).collect();
    for n in 0..12 {
        c.write(2, &keys, &[&BIG[..], &[n]].concat());
    }
    for s in c.stores.borrow().values() {
        s.engine().flush().unwrap();
    }
    let holder = c.holder(2).unwrap();
    let store = c.store(holder);
    let before = store.descriptor(2).unwrap();
    let added = store.add_replica(2, 4, &c).unwrap();
    assert!(
        added.lists(4) && added.generation > before.generation,
        "{added:?}"
    );
    assert!(c.store(4).descriptor(2).is_some() || c.store(4).is_uninitialized(2));
    let victim = FIRST.iter().copied().find(|n| *n != holder).unwrap();
    // The leaseholder never removes itself.
    let e = store
        .propose_replica_change(2, Change::Remove(holder))
        .unwrap_err();
    assert_eq!(e.code(), ErrorCode::PreconditionFailed, "{e}");
    let removed = store.remove_replica(2, victim, &c).unwrap();
    assert!(!removed.lists(victim) && removed.lists(4));
    c.write(2, &[key(3, 9)], b"after the move");
    let d = c.converge(2);
    assert_eq!(c.members(2), d.replicas.iter().map(|r| r.node_id).collect());
    assert_eq!(d.voter_nodes().len(), 3);
    // Range 1 never moved: node 4 holds nothing of it.
    assert!(c.store(4).descriptor(1).is_none());
    // A split now: the new range has the new replicas everywhere.
    let holder = c.holder(2).unwrap();
    let (_, right) = c.store(holder).split_range(2, &db(5), 10, &c).unwrap();
    assert!(right.lists(4) && !right.lists(victim), "{right:?}");
    c.write(10, &[key(6, 9)], b"right");
    c.converge(10);
    // A power loss of the new member: it reopens what it got.
    c.stores.borrow_mut().remove(&4);
    c.disks[&4].crash(7, CrashMode::Clean);
    let reopened = open(&c.net, &c.time, &c.disks[&4], 4);
    c.stores.borrow_mut().insert(4, reopened);
    c.write(2, &[key(2, 9)], b"after the restart");
    c.converge(2);
    // The removed node comes back to range 2 (created again for its leader's message).
    let holder = c.holder(2).unwrap();
    c.store(holder).add_replica(2, victim, &c).unwrap();
    let d = c.converge(2);
    assert!(d.lists(victim) && d.voter_nodes().len() == 4, "{d:?}");
}

/// Waits like the cluster, and cuts off `lost` at the first pause where `watch` is a caught-up
/// learner (or already a voter) of range 2: right after the move's change was proposed, before
/// it applied — the failure domain of a move lost at its worst moment. (One step delivers every
/// queued message, so a joint change can enter and leave within one step.)
struct LoseWhenVoter<'a> {
    c: &'a Cluster,
    holder: u64,
    watch: u64,
    lost: [u64; 2],
}

impl Waiter for LoseWhenVoter<'_> {
    fn wait(&self, store: &RaftStore, ticket: &Ticket) -> Result<RangeAppliedState, ReplicaError> {
        self.c.wait(store, ticket)
    }

    fn pause(&self) -> bool {
        let store = self.c.store(self.holder);
        let due = store.membership(2).is_some_and(|m| {
            m.voters.contains(&self.watch)
                || (m.learners.contains(&self.watch) && store.replica_caught_up(2, self.watch))
        });
        if due {
            self.c.cut.borrow_mut().extend(self.lost);
        }
        // Enough steps for the joint change to be left; far fewer than a stuck move would use.
        self.c.step();
        self.c.steps.get() < 20_000
    }
}

/// ADR-051 (PD-789, FR-MDC-001): a move is one joint change `[AddVoter(new), Remove(old)]`.
/// The old and the new replica are cut off together as soon as the new one is a voter (a zone
/// holding both, lost mid-move): the joint configuration still has a majority of the old and of
/// the new voters, so the move completes and the range serves with two nodes. A promotion
/// first (the M6 move) would leave two of four voters and the move could never end.
#[test]
fn adr_051_a_move_completes_when_its_old_and_new_replica_are_lost_together() {
    let c = Cluster::new();
    c.write(2, &[key(2, 1)], b"before");
    let holder = c.holder(2).unwrap();
    let victim = FIRST.iter().copied().find(|n| *n != holder).unwrap();
    let waiter = LoseWhenVoter {
        c: &c,
        holder,
        watch: 4,
        lost: [victim, 4],
    };
    let moved = c.store(holder).move_replica(2, victim, 4, &waiter).unwrap();
    assert!(moved.lists(4) && !moved.lists(victim), "{moved:?}");
    assert!(
        c.cut.borrow().contains(&victim),
        "the old and new replica were never cut off"
    );
    let m = c.store(holder).membership(2).unwrap();
    assert!(
        m.voters_outgoing.is_empty(),
        "joint configuration not left: {m:?}"
    );
    // Still cut off: the range serves with its two remaining nodes.
    c.write(2, &[key(3, 1)], b"two nodes left");
    let d = c.converge(2);
    assert_eq!(d.voter_nodes().len(), 3, "{d:?}");
    assert!(d.lists(4) && !d.lists(victim), "{d:?}");
}

/// FR-SHD-003 ("never below quorum"), PD-671: a promotion waits for the learner to catch up,
/// and a removal that would leave the voters the leader hears from without a majority is
/// refused before anything is proposed; a leftover learner is removed.
#[test]
fn fr_shd_003_replica_changes_never_leave_the_range_without_a_quorum() {
    let c = Cluster::new();
    c.write(2, &[key(2, 1)], b"x");
    let holder = c.holder(2).unwrap();
    let store = c.store(holder);
    let others: Vec<u64> = FIRST.iter().copied().filter(|n| *n != holder).collect();
    // Node 4 cut off: it is added as a learner but never catches up.
    c.cut.borrow_mut().insert(4);
    store
        .propose_replica_change(2, Change::AddLearner(4))
        .unwrap();
    c.run_until("learner added", |c| {
        c.store(holder)
            .membership(2)
            .is_some_and(|m| m.learners.contains(&4))
    });
    let e = store
        .propose_replica_change(2, Change::AddVoter(4))
        .unwrap_err();
    assert!(e.to_string().contains("catch up"), "{e}");
    store.remove_replica(2, 4, &c).unwrap();
    // One other voter cut off: removing the remaining one would leave 1 of 2 active.
    c.cut.borrow_mut().insert(others[0]);
    for _ in 0..40 {
        c.step();
    }
    let e = store
        .propose_replica_change(2, Change::Remove(others[1]))
        .unwrap_err();
    assert!(e.to_string().contains("majority"), "{e}");
    c.cut.borrow_mut().clear();
    let d = c.converge(2);
    assert_eq!(d.voter_nodes().len(), 3);
    assert!(!d.lists(4));
}

/// PD-730 (PD-681, ADR-045 point 5): a lease transfer is refused while a replica change of the
/// range is in flight. Proposed after a `Remove(n)` that is not applied yet, a transfer to `n`
/// would pass the voter check, and its entry would apply after the removal: the lease would
/// name a non-voter, which under an epoch lease tied to `n`'s live epoch nobody could hand the
/// leadership to or take over from while `n` heartbeats.
#[test]
fn pd_730_lease_transfer_waits_for_a_pending_replica_change() {
    let c = Cluster::new();
    c.write(2, &[key(2, 1)], b"x");
    let holder = c.holder(2).unwrap();
    let store = c.store(holder);
    let victim = FIRST.iter().copied().find(|n| *n != holder).unwrap();
    let other = FIRST
        .iter()
        .copied()
        .find(|n| *n != holder && *n != victim)
        .unwrap();
    c.run_until("victim caught up", |c| {
        c.store(holder).replica_caught_up(2, victim)
    });
    store
        .propose_replica_change(2, Change::Remove(victim))
        .unwrap();
    assert!(store.membership(2).unwrap().voters.contains(&victim));
    let e = store.transfer_lease(2, victim).unwrap_err();
    assert_eq!(e.code(), ErrorCode::Unavailable, "{e}");
    assert_eq!(
        e.details().get("reason").map(String::as_str),
        Some("lease_change_pending"),
        "{e}"
    );
    c.run_until("victim removed", |c| {
        !c.store(holder)
            .membership(2)
            .unwrap()
            .voters
            .contains(&victim)
    });
    let e = store.transfer_lease(2, victim).unwrap_err();
    assert_eq!(e.code(), ErrorCode::InvalidArgument, "{e}");
    c.run_until("other caught up", |c| {
        c.store(holder).replica_caught_up(2, other)
    });
    store.transfer_lease(2, other).unwrap();
    c.run_until("lease moved", |c| c.holder(2) == Some(other));
    assert!(!c.members(2).contains(&victim));
}

/// FR-REP-002, FR-SHD-003: the allocator's decisions carried out on the stores replace a dead
/// node's replica (add on the empty node, then remove the dead one) and the range serves
/// throughout with its quorum.
#[test]
fn fr_rep_002_dead_node_replica_is_replaced_through_the_allocator() {
    let c = Cluster::new();
    c.write(2, &[key(2, 1), key(4, 1)], b"before");
    let holder = c.holder(2).unwrap();
    let dead = FIRST.iter().copied().find(|n| *n != holder).unwrap();
    c.cut.borrow_mut().insert(dead);
    let nodes: Vec<NodeInfo> = NODES
        .iter()
        .map(|id| NodeInfo {
            node_id: *id,
            status: Some(if *id == dead {
                LivenessStatus::Dead
            } else {
                LivenessStatus::Live
            }),
            leaving: false,
            short_of_space: false,
            slow_disk: false,
            locality: Vec::new(),
            replicas: 1,
            leases: 0,
        })
        .collect();
    for _ in 0..4 {
        let holder = c.holder(2).unwrap();
        let store = c.store(holder);
        let m = store.membership(2).unwrap();
        let range = RangeReplicas {
            range_id: 2,
            voters: m.voters.clone(),
            learners: m.learners.clone(),
            leaseholder: holder,
        };
        match allocator::plan(&range, &nodes, &AllocatorOptions::default()) {
            Decision::Keep => break,
            Decision::Add(n) => {
                store.add_replica(2, n, &c).unwrap();
            }
            Decision::Remove(n) => {
                store.remove_replica(2, n, &c).unwrap();
            }
            d @ (Decision::Move { .. } | Decision::TransferLease(_)) => {
                panic!("no rebalance expected: {d:?}")
            }
        }
        c.write(2, &[key(3, 1)], b"during");
    }
    let m = c.store(c.holder(2).unwrap()).membership(2).unwrap();
    assert!(m.voters.contains(&4) && !m.voters.contains(&dead), "{m:?}");
    // The dead node comes back: it learns of its removal (or never does) and serves nothing;
    // the members converge without it.
    let d = c.converge(2);
    assert!(!d.lists(dead));
}

/// The committed descriptors of the ranges as their holders applied them (replica GC's source,
/// PD-700; meta1 in `rustegond`).
fn committed(c: &Cluster, ranges: &[u64]) -> Vec<RangeDescriptor> {
    ranges
        .iter()
        .filter_map(|r| c.holder(*r).and_then(|h| c.store(h).descriptor(*r)))
        .collect()
}

/// FR-SHD-003, PD-700: a node removed from a range while cut off never learns it; its stale
/// replica keeps the keys, so a new replica of a range split off them waits for ever. Replica GC
/// destroys the stale replica only against a newer descriptor without the node (never against
/// a lagging one, never on a member, never while a leader still talks to it), frees its keys,
/// and the new replica then installs its snapshot.
#[test]
fn pd_700_replica_removed_while_cut_off_is_collected_and_unblocks_a_new_replica() {
    let c = Cluster::new();
    let keys: Vec<Vec<u8>> = (2..9).map(|d| key(d, 1)).collect();
    c.write(2, &keys, b"before");
    let holder = c.holder(2).unwrap();
    let victim = FIRST.iter().copied().find(|n| *n != holder).unwrap();
    let old = c.store(victim).descriptor(2).unwrap();
    let lagging = committed(&c, &[2]);
    // Removed while cut off: node 4 replaces it.
    c.cut.borrow_mut().insert(victim);
    let store = c.store(holder);
    store.add_replica(2, 4, &c).unwrap();
    store.remove_replica(2, victim, &c).unwrap();
    // Split while it is still cut off: range 10 never existed on it.
    let holder = c.holder(2).unwrap();
    c.store(holder).split_range(2, &db(5), 10, &c).unwrap();
    c.write(10, &[key(6, 2)], b"right");
    c.cut.borrow_mut().clear();
    for _ in 0..200 {
        c.step();
    }
    // It never learnt: still the old replica over the old span, data included.
    let stale = c.store(victim).descriptor(2).unwrap();
    assert_eq!(stale, old);
    assert_ne!(user_data(c.store(victim).engine(), &old), Vec::new());
    // A lagging source (the descriptor before the removal) and the members collect nothing.
    assert_eq!(
        c.store(victim).collect_replica_garbage(&lagging),
        Vec::new()
    );
    let source = committed(&c, &[1, 2, 10]);
    for d in &source {
        for r in &d.replicas {
            if r.node_id != victim {
                assert!(
                    c.store(r.node_id)
                        .collect_replica_garbage(&source)
                        .is_empty(),
                    "member {} collected",
                    r.node_id
                );
            }
        }
    }
    // The victim is added to range 10 again: its new replica waits for the stale one's keys.
    let holder10 = c.holder(10).unwrap();
    c.store(holder10)
        .propose_replica_change(10, Change::AddLearner(victim))
        .unwrap();
    for _ in 0..100 {
        c.step();
    }
    assert!(
        c.store(victim).is_uninitialized(10),
        "installed over stale keys"
    );
    // GC against the committed descriptors: the stale range 2 goes, its keys with it.
    let source = committed(&c, &[1, 2, 10]);
    let done = c.store(victim).collect_replica_garbage(&source);
    assert_eq!(done.len(), 1, "{done:?}");
    assert_eq!(done[0].0, 2);
    assert!(c.store(victim).descriptor(2).is_none());
    let right = c.store(holder10).descriptor(10).unwrap();
    let left = c.store(c.holder(2).unwrap()).descriptor(2).unwrap();
    assert_eq!(user_data(c.store(victim).engine(), &left), Vec::new());
    // The new replica of range 10 installs, catches up and is promoted.
    c.run_until("learner of range 10 caught up", |c| {
        c.store(c.holder(10).unwrap()).replica_caught_up(10, victim)
    });
    let holder10 = c.holder(10).unwrap();
    c.store(holder10).add_replica(10, victim, &c).unwrap();
    let d = c.converge(10);
    assert!(d.lists(victim) && d.generation > right.generation, "{d:?}");
    assert_eq!(
        user_data(c.store(victim).engine(), &d),
        user_data(c.store(holder10).engine(), &d)
    );
}

/// PD-744: a node that receives the right range's messages before it applies the split (its
/// left range's log cut off) creates a replica of the right range for them. The right range
/// (12) belongs to another worker than the left one (2, on range 1's worker) by its id, so before the fix the split
/// opened a second copy on the left range's worker and both copies published the range's
/// `serving` entry: the node, made leaseholder, alternately refused its own reads ("not the
/// leader", none known). Now the split opens the range where the first copy is and replaces
/// it; the node serves its reads at every step.
#[test]
fn pd_744_right_range_created_before_the_split_applies_has_one_copy() {
    let c = Cluster::new();
    c.write(2, &[key(2, 1), key(6, 1)], b"before");
    let holder = c.holder(2).unwrap();
    let victim = FIRST.iter().copied().find(|n| *n != holder).unwrap();
    c.cut_range.set(Some((victim, 2)));
    c.store(holder).split_range(2, &db(5), 12, &c).unwrap();
    c.write(12, &[key(6, 2)], b"right");
    c.run_until("a replica of 12 created for a message", |c| {
        c.store(victim).is_uninitialized(12)
    });
    c.cut_range.set(None);
    c.converge(12);
    assert_eq!(
        c.store(victim).replica_copies(12),
        1,
        "two copies of range 12"
    );
    c.run_until("the victim caught up", |c| {
        c.holder(12)
            .is_some_and(|h| c.store(h).replica_caught_up(12, victim))
    });
    let holder12 = c.holder(12).unwrap();
    c.store(holder12).transfer_lease(12, victim).unwrap();
    c.run_until("lease moved", |c| c.holder(12) == Some(victim));
    for _ in 0..30 {
        c.step();
        assert!(
            c.serves(victim, 12),
            "the leaseholder refused its own read (a second copy of range 12)"
        );
    }
}

/// PD-775 (FR-SHD-001, AC-SHD-001; found behind TC-SHD-005): a node misses the split of range
/// 2 and so much of its log that it needs a snapshot of it; meanwhile it creates a replica of
/// the right range (12, on another worker) for its leader's messages, which cannot install
/// its snapshot while the node's range 2 still covers its keys. Then the snapshot of range 2
/// installs. Its split-off record of range 12 must not open that range a second time: the
/// copy took the range's messages at the record's old descriptor (in `rustegond`, where the
/// first copy had installed its own snapshot meanwhile, the copy applied entries the other
/// replicas rejected and the range's one document was lost on every replica). And the keys
/// past range 2's new end are not cleared while the replica of range 12 awaits its snapshot:
/// another worker may be installing it over them; the snapshot replaces them when it comes.
#[test]
fn pd_775_a_range_awaiting_its_snapshot_is_not_opened_again_from_a_split_off_record() {
    let c = Cluster::new();
    c.write(2, &[key(2, 1), key(6, 1)], b"before");
    let holder = c.holder(2).unwrap();
    let victim = FIRST.iter().copied().find(|n| *n != holder).unwrap();
    assert_ne!(
        c.store(victim).worker_of(12),
        c.store(victim).worker_of(2),
        "the scenario needs the right range on another worker"
    );
    c.cut_range.set(Some((victim, 2)));
    c.store(holder).split_range(2, &db(5), 12, &c).unwrap();
    c.write(12, &[key(6, 2)], b"right");
    // The victim falls behind range 2's log by more than the retention; the others flush and
    // write on, which purges what it misses: it will get a snapshot of range 2.
    for n in 0..12 {
        c.write(2, &[key(2, n + 10)], b"more");
    }
    for (id, store) in c.stores.borrow().iter() {
        if *id != victim {
            store.engine().flush().unwrap();
        }
    }
    for n in 0..3 {
        c.write(2, &[key(2, n + 30)], b"purge");
    }
    c.run_until("a replica of 12 created for a message", |c| {
        c.store(victim).is_uninitialized(12)
    });
    for _ in 0..50 {
        c.step();
    }
    assert!(
        c.store(victim).is_uninitialized(12),
        "range 12 installed over keys the victim's range 2 still holds"
    );
    // Range 2's snapshot installs while the replica of range 12 still awaits its own.
    let installed = c.store(victim).snapshots_installed();
    c.cut_range.set(Some((victim, 12)));
    c.run_until("range 2's snapshot installed on the victim", |c| {
        c.store(victim).snapshots_installed() > installed
    });
    assert_eq!(
        c.store(victim).replica_copies(12),
        1,
        "a second copy of range 12, opened from the split-off record"
    );
    assert!(c.store(victim).is_uninitialized(12));
    assert!(
        c.store(victim)
            .engine()
            .get(&key(6, 1), None)
            .unwrap()
            .is_some(),
        "the keys past range 2's new end were cleared while a snapshot of them was awaited"
    );
    c.cut_range.set(None);
    let right = c.converge(12);
    c.converge(2);
    assert_eq!(c.store(victim).replica_copies(12), 1);
    assert_eq!(
        user_data(c.store(victim).engine(), &right),
        user_data(c.store(c.holder(12).unwrap()).engine(), &right)
    );
}

/// Power-cuts node `id` (memtables lost: the engine has no WAL) and reopens it.
fn power_loss(c: &Cluster, id: u64, seed: u64) {
    c.stores.borrow_mut().remove(&id);
    c.disks[&id].crash(seed, CrashMode::Clean);
    let reopened = open(&c.net, &c.time, &c.disks[&id], id);
    c.stores.borrow_mut().insert(id, reopened);
}

/// The groups the log store of node `id` holds; the node must be down.
fn log_groups(c: &Cluster, id: u64) -> Vec<u64> {
    let log = LogStore::open(
        c.disks[&id].clone(),
        Path::new(LOG_DIR),
        LogStoreOptions::default(),
    )
    .unwrap();
    log.groups().collect()
}

/// Removes a follower of range 2 (node 4 replaces it), its engine flushed first so the state a
/// destruction must delete is durable; returns it once it applied its removal.
fn remove_a_follower(c: &Cluster) -> u64 {
    let keys: Vec<Vec<u8>> = (2..9).map(|d| key(d, 1)).collect();
    c.write(2, &keys, b"before");
    for s in c.stores.borrow().values() {
        s.engine().flush().unwrap();
    }
    let holder = c.holder(2).unwrap();
    let victim = FIRST.iter().copied().find(|n| *n != holder).unwrap();
    let store = c.store(holder);
    store.add_replica(2, 4, c).unwrap();
    store.remove_replica(2, victim, c).unwrap();
    c.run_until("removal applied on the victim", |c| {
        c.store(victim).descriptor(2).is_none()
    });
    victim
}

/// PD-741: a power loss right after a replica destroyed itself (its removal applied) never
/// brings it back. Before, the log and hard state (term, vote) were dropped durably and the
/// keys' deletion was still in a memtable: the reopened node found the replica's applied state
/// and membership without a log, opened it as after an interrupted snapshot install and could
/// vote again in a term it had voted in. Now the keys' deletion and the tombstone are durable
/// before the log goes; the reopened node opens nothing of the range, and a replica created
/// again later (the tombstone cleared first) survives the next power loss.
#[test]
fn pd_741_power_loss_after_a_replica_destroy_never_revives_it() {
    let c = Cluster::new();
    let victim = remove_a_follower(&c);
    // The power loss before any later engine flush.
    power_loss(&c, victim, 41);
    let store = c.store(victim);
    assert!(store.descriptor(2).is_none(), "destroyed replica reopened");
    // The term it had reached is kept: only a leader of that term or later creates it again.
    assert!(
        matches!(
            replica_tombstone::read(store.engine(), 2).unwrap(),
            Some(Tombstone::Removed { term }) if term > 0
        ),
        "no tombstone with the reached term"
    );
    // No vote, no replica: the range goes on without it and it holds none of its keys.
    for _ in 0..200 {
        c.step();
    }
    assert!(c.store(victim).descriptor(2).is_none());
    let d = c.converge(2);
    assert!(!d.lists(victim), "{d:?}");
    // Added again: created for its leader's message, its tombstone cleared before it logs
    // anything, so the next power loss reopens the live replica.
    let holder = c.holder(2).unwrap();
    c.store(holder).add_replica(2, victim, &c).unwrap();
    let d = c.converge(2);
    assert!(d.lists(victim), "{d:?}");
    assert_eq!(
        replica_tombstone::read(c.store(victim).engine(), 2).unwrap(),
        None
    );
    power_loss(&c, victim, 42);
    assert!(c.store(victim).descriptor(2).is_some(), "live replica lost");
    c.write(2, &[key(3, 9)], b"after the restart");
    let d = c.converge(2);
    assert!(d.lists(victim), "{d:?}");
}

/// Crashes the node `node` at the fault point `point`.
struct CrashAt {
    point: &'static str,
    node: u64,
    hits: Cell<u64>,
}

impl FaultHook for CrashAt {
    fn hit(&self, point: &'static str, node: u64) -> FaultAction {
        if point == self.point && node == self.node {
            self.hits.set(self.hits.get() + 1);
            return FaultAction::Crash;
        }
        FaultAction::Continue
    }
}

/// PD-741: the node dies after the durable engine batch of a destruction (keys deleted,
/// tombstone put) and before its log is dropped. The reopened node finds the tombstone and the
/// destroyed replica's log: it drops the log and opens nothing.
#[test]
fn pd_741_crash_between_the_engine_batch_and_the_log_drop_finishes_the_destruction() {
    let c = Cluster::new();
    let holder = c.holder(2).unwrap();
    let victim = FIRST.iter().copied().find(|n| *n != holder).unwrap();
    let hook = Rc::new(CrashAt {
        point: "cluster.destroy.after_engine",
        node: victim,
        hits: Cell::new(0),
    });
    let guard = fault::install(hook.clone());
    assert_eq!(remove_a_follower(&c), victim);
    drop(guard);
    assert_eq!(hook.hits.get(), 1);
    c.stores.borrow_mut().remove(&victim);
    c.disks[&victim].crash(43, CrashMode::Clean);
    assert!(
        log_groups(&c, victim).contains(&2),
        "the crash kept the log"
    );
    let reopened = open(&c.net, &c.time, &c.disks[&victim], victim);
    c.stores.borrow_mut().insert(victim, reopened);
    assert!(
        c.store(victim).descriptor(2).is_none(),
        "destroyed replica reopened"
    );
    for _ in 0..200 {
        c.step();
    }
    let d = c.converge(2);
    assert!(!d.lists(victim), "{d:?}");
    c.stores.borrow_mut().remove(&victim);
    assert!(
        !log_groups(&c, victim).contains(&2),
        "the open dropped the log"
    );
}

/// A wire format v1 message (replication.md §2) without entries or context.
fn wire(code: u8, to: u64, from: u64, term: u64, log_term: u64, index: u64) -> PeerMessage {
    let mut bytes = vec![1, code, 0];
    for field in [to, from, term, log_term, index, 0, 0, 0, 0] {
        bytes.extend(field.to_be_bytes());
    }
    bytes.extend(0i64.to_be_bytes());
    bytes.extend(0u32.to_be_bytes());
    bytes.extend(0u32.to_be_bytes());
    PeerMessage::decode(&bytes).unwrap()
}

/// PD-742: a removed replica created again for a (delayed) leader's message is empty, and a
/// configuration from before its removal still names it (replica ids are node ids). It grants
/// no vote and no pre-vote until its first snapshot: its empty log would let a candidate whose
/// log lacks the removal win a majority the removal no longer allows (rebalance-faults seed
/// 0x4f: two terms committed at one index).
#[test]
fn pd_742_an_empty_replica_created_again_grants_no_vote() {
    let c = Cluster::new();
    let victim = remove_a_follower(&c);
    let holder = c.holder(2).unwrap();
    let candidate = FIRST
        .iter()
        .copied()
        .find(|n| *n != victim && *n != holder)
        .unwrap();
    let store = c.store(victim);
    // A heartbeat of a term past the one the replica reached creates it again, empty.
    store.step(2, wire(8, victim, holder, 1000, 0, 0));
    assert!(store.is_uninitialized(2), "not created again");
    // Long enough without its leader that any replica would consider a candidate.
    for _ in 0..100 {
        store.tick();
    }
    c.net.queue.lock().unwrap().clear();
    for (request, response) in [(17u8, 18u8), (5, 6)] {
        store.step(2, wire(request, victim, candidate, 1001, 999, 999));
        let granted = c.net.queue.lock().unwrap().drain(..).any(|(range, m)| {
            let bytes = m.encode().unwrap();
            range == 2 && m.from() == victim && bytes[1] == response && bytes[2] == 0
        });
        assert!(!granted, "an empty replica granted request type {request}");
    }
}

/// PD-674 (b): the left range of a merge changed replicas after the right range's freeze (a
/// change an earlier leaseholder of the left range proposed, applied after the merge was
/// checked). Before, the roll forward refused for good (different replicas) and the frozen
/// range's keys stayed unavailable; now it first gives the left range the frozen range's
/// replicas (add, then remove), then merges, and every key of both ranges is served.
#[test]
fn pd_674_roll_forward_realigns_the_left_range_with_the_frozen_one() {
    let c = Cluster::new();
    c.write(2, &[key(2, 1), key(3, 1)], b"left");
    let holder = c.holder(2).unwrap();
    c.store(holder).split_range(2, &db(5), 10, &c).unwrap();
    c.write(10, &[key(6, 1), key(7, 1)], b"right");
    // The left range moves a replica (node 4 in, another one out); the right one does not.
    let holder = c.holder(2).unwrap();
    let victim = FIRST.iter().copied().find(|n| *n != holder).unwrap();
    c.store(holder).add_replica(2, 4, &c).unwrap();
    c.store(holder).remove_replica(2, victim, &c).unwrap();
    // Both leases on one node, then the right range frozen for the merge.
    c.run_until("right range served", |c| c.holder(10).is_some());
    let right_holder = c.holder(10).unwrap();
    let left_holder = c.holder(2).unwrap();
    if right_holder != left_holder {
        c.store(right_holder)
            .transfer_lease(10, left_holder)
            .unwrap();
        c.run_until("right range moved", |c| c.holder(10) == Some(left_holder));
    }
    let store = c.store(left_holder);
    let ticket = store.start_freeze(10, 2).unwrap();
    c.wait(&store, &ticket).unwrap();
    assert_eq!(store.frozen_into(10), Some(2));
    let right = store.descriptor(10).unwrap();
    // The roll forward aligns the left range on the frozen one, then merges.
    let merged = store.merge_ranges(2, 10, &c).unwrap();
    assert_eq!(merged.end, right.end, "{merged:?}");
    let mut want: Vec<u64> = right.replicas.iter().map(|r| r.node_id).collect();
    let mut got: Vec<u64> = merged.replicas.iter().map(|r| r.node_id).collect();
    want.sort_unstable();
    got.sort_unstable();
    assert_eq!(got, want);
    c.write(2, &[key(6, 2)], b"after the merge");
    let d = c.converge(2);
    assert_eq!(d.end, right.end);
    let data = user_data(c.store(d.replicas[0].node_id).engine(), &d);
    for k in [key(2, 1), key(3, 1), key(6, 1), key(7, 1), key(6, 2)] {
        assert!(data.iter().any(|(x, _)| *x == k), "key {k:?} lost");
    }
}
