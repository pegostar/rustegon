// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Several ranges per `RaftStore` (FR-REP-001; replication.md §2 "Static multi-range
//! placement"): the guarantees of one range hold for each range of a pre-split, and a range
//! never reads or writes the keys of another.
//!
//! Three ranges cut at two database boundaries, on one node (crash recovery, refusals) and on
//! three nodes over a simulated network (independent leaders and failover, a snapshot of one
//! range while the others run).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::{
    collections::{BTreeMap, VecDeque},
    path::Path,
    sync::{Arc, Condvar, Mutex, mpsc},
    time::Duration,
};

use common::{LOG_DIR, LSM_DIR, engine_options};
use rustegon_cluster::{
    raft_replica::{RaftReplica, RaftStore, RangeOptions, Ticket, Transport},
    range_desc::{RangeDescriptor, init_descriptors, read_descriptors},
};
use rustegon_common::ErrorCode;
use rustegon_mvcc::{
    Replica, ReplicaCommand, ReplicaError, Timestamp, replica::read_applied_state,
};
use rustegon_raft::{
    LogStore, LogStoreOptions, SnapshotStatus,
    group::{Membership, PeerMessage},
};
use rustegon_sim::{CrashMode, SimFileSystem};
use rustegon_storage::{LsmEngine, WriteBatch};

/// The ranges of the tests: ids `1..=RANGES`.
const RANGES: u64 = 3;

/// The database boundary `0x03 ‖ tenant ‖ db_id`.
fn db(id: u8) -> Vec<u8> {
    vec![0x03, 0, 0, 0, 0, id]
}

/// Ranges 1, 2 and 3 hold the databases `0..2`, `2..4` and `4..`.
fn split_keys() -> Vec<Vec<u8>> {
    vec![db(2), db(4)]
}

/// Key `n` of `range`: a document key of the first database of the range.
fn key(range: u64, n: u8) -> Vec<u8> {
    let mut key = db(2 * (u8::try_from(range).unwrap() - 1));
    key.extend([0, 0, 0, 1, b'D', n]);
    key
}

/// The range a key of [`key`] belongs to.
fn range_of(key: &[u8]) -> u64 {
    u64::from(key[5] / 2) + 1
}

fn puts(range: u64, keys: &[u8], value: u8) -> ReplicaCommand {
    let mut batch = WriteBatch::new();
    for &n in keys {
        batch.put(&key(range, n), vec![value]);
    }
    ReplicaCommand::new(Timestamp::new(u64::from(value) + 1, 0), batch)
}

/// The network of a test: queued messages with their range, and a node cut off from the
/// others.
#[derive(Default)]
struct Net {
    queue: Mutex<VecDeque<(u64, PeerMessage)>>,
    cut: Mutex<Option<u64>>,
    /// `Some`: snapshot messages are kept here instead of being delivered.
    held: Mutex<Option<Vec<(u64, PeerMessage)>>>,
    /// A range whose sends block until released: the sender holds its raft worker's lock, as
    /// a pass held up by a slow disk would.
    gate: Mutex<Gate>,
    gate_changed: Condvar,
}

#[derive(Default)]
struct Gate {
    range: Option<u64>,
    /// A sender is blocked at the gate.
    stalled: bool,
}

impl Transport for Net {
    fn send(&self, range_id: u64, message: PeerMessage) {
        let mut gate = self.gate.lock().unwrap();
        while gate.range == Some(range_id) {
            gate.stalled = true;
            self.gate_changed.notify_all();
            gate = self.gate_changed.wait(gate).unwrap();
        }
        drop(gate);
        self.queue.lock().unwrap().push_back((range_id, message));
    }
}

impl Net {
    fn close_gate(&self, range: u64) {
        *self.gate.lock().unwrap() = Gate {
            range: Some(range),
            stalled: false,
        };
    }

    fn wait_stalled(&self) {
        let mut gate = self.gate.lock().unwrap();
        while !gate.stalled {
            gate = self.gate_changed.wait(gate).unwrap();
        }
    }

    fn open_gate(&self) {
        *self.gate.lock().unwrap() = Gate::default();
        self.gate_changed.notify_all();
    }
}

/// How a test's stores open their ranges.
#[derive(Clone, Copy)]
struct Setup {
    /// Election timeout of a node's replica of a range, in ticks: who leads what.
    election_ticks: fn(u64, u64) -> usize,
    log_retention_entries: u64,
    /// Raft workers of every store (`raft.workers`).
    workers: usize,
}

/// Every range is led by another node: range 1 by node 2, range 2 by node 1, range 3 by
/// node 3 (the replica with the shortest timeout campaigns first).
fn spread(node: u64, range: u64) -> usize {
    10 + 4 * usize::try_from((node + range) % 3).unwrap()
}

/// Node 1 leads every range.
fn first_node(node: u64, _range: u64) -> usize {
    10 + 4 * usize::try_from(node).unwrap()
}

const SPREAD: Setup = Setup {
    election_ticks: spread,
    log_retention_entries: rustegon_raft::settings::DEFAULT_LOG_RETENTION_ENTRIES,
    // One range per worker.
    workers: 3,
};

/// Opens the node's store on `fs` with one replica of every range of the pre-split, as a node
/// start does: the descriptors are fixed (or checked), then every group opens.
fn open(
    fs: &Arc<SimFileSystem>,
    net: &Arc<Net>,
    node: u64,
    voters: &[u64],
    setup: Setup,
) -> Result<Arc<RaftStore>, ReplicaError> {
    let engine = LsmEngine::open(fs.clone(), Path::new(LSM_DIR), engine_options())
        .map_err(rustegon_mvcc::MvccError::from)?;
    let options = LogStoreOptions {
        segment_size: 1 << 12,
        encryption: None,
        archive_floor: None,
    };
    let log = LogStore::open(fs.clone(), Path::new(LOG_DIR), options)
        .map_err(|e| ReplicaError::Log(e.into()))?;
    let descriptors = init_descriptors(&engine, &split_keys(), &Membership::voters(voters))?;
    assert_eq!(descriptors.len() as u64, RANGES);
    let store = Arc::new(
        RaftStore::new(Arc::new(engine), Arc::new(Mutex::new(log)), net.clone())
            .with_workers(setup.workers),
    );
    for descriptor in descriptors {
        let range_id = descriptor.range_id;
        store.open_range_with(
            &RangeOptions {
                range_id,
                replica_id: node,
                bootstrap: Membership::voters(voters),
                election_ticks: (setup.election_ticks)(node, range_id),
                heartbeat_ticks: 2,
                election_jitter_ticks: 1,
                log_retention_entries: setup.log_retention_entries,
            },
            descriptor,
        )?;
    }
    Ok(store)
}

type Stores = BTreeMap<u64, Arc<RaftStore>>;

fn cluster(net: &Arc<Net>, setup: Setup) -> Stores {
    (1..=3)
        .map(|node| {
            let fs = Arc::new(SimFileSystem::new());
            (node, open(&fs, net, node, &[1, 2, 3], setup).unwrap())
        })
        .collect()
}

/// One step of simulated time: every node ticks, then every queued message is delivered to
/// its range (those from or to the cut-off node are lost; snapshots are reported as the peer
/// transport does).
fn step(stores: &Stores, net: &Net) {
    for store in stores.values() {
        store.tick();
    }
    loop {
        let Some((range_id, message)) = net.queue.lock().unwrap().pop_front() else {
            break;
        };
        let (from, to, snapshot) = (message.from(), message.to(), message.is_snapshot());
        if snapshot && let Some(held) = net.held.lock().unwrap().as_mut() {
            held.push((range_id, message));
            continue;
        }
        let lost = net
            .cut
            .lock()
            .unwrap()
            .is_some_and(|c| c == from || c == to);
        if !lost {
            stores[&to].step(range_id, message);
        }
        if snapshot {
            let status = if lost {
                SnapshotStatus::Failed
            } else {
                SnapshotStatus::Delivered
            };
            stores[&from].report_snapshot(range_id, to, status);
        }
    }
}

#[track_caller]
fn run_until(stores: &Stores, net: &Net, what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..4000 {
        if done() {
            return;
        }
        step(stores, net);
    }
    panic!("never happened: {what}");
}

/// The node that leads `range` with its own term applied, other than `except`.
fn leader(stores: &Stores, range: u64, except: Option<u64>) -> Option<u64> {
    stores
        .iter()
        .find(|(id, s)| Some(**id) != except && s.leads_applied(range))
        .map(|(id, _)| *id)
}

fn leaders(stores: &Stores, net: &Net, except: Option<u64>) -> BTreeMap<u64, u64> {
    run_until(stores, net, "a leader for every range", || {
        (1..=RANGES).all(|r| leader(stores, r, except).is_some())
    });
    (1..=RANGES)
        .map(|r| (r, leader(stores, r, except).unwrap()))
        .collect()
}

/// Proposes every command on the leader of its range and runs until all are acknowledged.
#[track_caller]
fn commit(
    stores: &Stores,
    net: &Net,
    leaders: &BTreeMap<u64, u64>,
    cmds: &[(u64, ReplicaCommand)],
) {
    let mut waiting: Vec<(u64, Ticket)> = cmds
        .iter()
        .map(|(range, cmd)| {
            let node = leaders[range];
            (node, stores[&node].start(*range, cmd).unwrap())
        })
        .collect();
    run_until(stores, net, "the acknowledgements", || {
        waiting.retain(|(node, ticket)| match stores[node].poll(ticket) {
            None => true,
            Some(outcome) => {
                outcome.unwrap();
                false
            }
        });
        waiting.is_empty()
    });
}

/// The user data of a store, all ranges together.
fn data(engine: &LsmEngine) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut data = BTreeMap::new();
    let mut it = engine.iterator(None).unwrap();
    it.seek(&[0x03]).unwrap();
    while it.valid() {
        data.insert(it.key().to_vec(), it.value().to_vec());
        it.next().unwrap();
    }
    data
}

fn converged(stores: &Stores) -> bool {
    let first = &stores[&1];
    stores.values().all(|s| {
        (1..=RANGES).all(|r| s.applied_state(r) == first.applied_state(r))
            && data(s.engine()) == data(first.engine())
    })
}

/// TC-REP-001/002 per range: each range elects its own leader, a node that fails takes down
/// only the leaderships it held, and no acknowledged write of any range is lost.
#[test]
fn tc_rep_001_ranges_elect_independent_leaders_and_fail_over() {
    let net = Arc::new(Net::default());
    let stores = cluster(&net, SPREAD);
    let first = leaders(&stores, &net, None);
    assert_eq!(
        first,
        BTreeMap::from([(1, 2), (2, 1), (3, 3)]),
        "one leader per range, each on another node"
    );
    let mut expected = BTreeMap::new();
    let mut write = |leaders: &BTreeMap<u64, u64>, value: u8| {
        let cmds: Vec<_> = (1..=RANGES)
            .map(|r| (r, puts(r, &[value % 4, 4 + value], value)))
            .collect();
        commit(&stores, &net, leaders, &cmds);
        for r in 1..=RANGES {
            expected.insert(key(r, value % 4), vec![value]);
            expected.insert(key(r, 4 + value), vec![value]);
        }
    };
    for value in 0..5 {
        write(&first, value);
    }

    // The leader of range 1 is cut off. Range 1 fails over; the other ranges keep their
    // leaders and their terms: their groups never noticed.
    let gone = first[&1];
    let terms = |leaders: &BTreeMap<u64, u64>, r: u64| stores[&leaders[&r]].fence_term(r);
    let before = [terms(&first, 2), terms(&first, 3)];
    *net.cut.lock().unwrap() = Some(gone);
    let second = leaders(&stores, &net, Some(gone));
    assert_ne!(second[&1], gone);
    assert_eq!((second[&2], second[&3]), (first[&2], first[&3]));
    assert_eq!([terms(&second, 2), terms(&second, 3)], before);
    assert!(before.iter().all(Option::is_some));
    for value in 5..10 {
        write(&second, value);
    }
    // The old leader of range 1 still believes it leads until it is told otherwise; what it
    // accepts now is never acknowledged.
    let stale = stores[&gone].start(1, &puts(1, &[0], 99));

    // Healed: every node holds every acknowledged write of every range, and nothing else.
    *net.cut.lock().unwrap() = None;
    run_until(&stores, &net, "convergence", || converged(&stores));
    if let Ok(ticket) = stale {
        run_until(&stores, &net, "the stale proposal's outcome", || {
            stores[&gone].poll(&ticket).is_some_and(|o| {
                assert!(
                    matches!(o, Err(ReplicaError::NotLeader { range_id: 1, .. })),
                    "{o:?}"
                );
                true
            })
        });
    }
    for store in stores.values() {
        assert_eq!(data(store.engine()), expected);
        assert_eq!(store.purge_violations(), 0);
        assert_eq!(store.snapshots_installed(), 0);
    }
}

/// TC-REP-004 per range: a follower that needs a snapshot of one range installs it while the
/// other ranges go on through their logs; the install touches the keys of its range only.
#[test]
fn tc_rep_004_snapshot_of_one_range_leaves_the_others_running() {
    let net = Arc::new(Net::default());
    let setup = Setup {
        election_ticks: first_node,
        // Small: a follower a few entries behind needs a snapshot.
        log_retention_entries: 5,
        workers: 3,
    };
    let stores = cluster(&net, setup);
    let led = leaders(&stores, &net, None);
    assert!(led.values().all(|&node| node == 1), "{led:?}");
    let all = |value: u8| -> Vec<_> {
        (1..=RANGES)
            .map(|r| (r, puts(r, &[value], value)))
            .collect()
    };
    commit(&stores, &net, &led, &all(0));
    run_until(&stores, &net, "node 3 to catch up", || converged(&stores));

    // Node 3 is cut off. Range 1 moves far ahead and its flushed log is purged on the others;
    // range 2 moves a little (within the retention); range 3 not at all.
    *net.cut.lock().unwrap() = Some(3);
    for value in 1..30 {
        commit(&stores, &net, &led, &[(1, puts(1, &[value], value))]);
    }
    commit(&stores, &net, &led, &[(2, puts(2, &[1], 1))]);
    for node in [1, 2] {
        stores[&node].engine().flush().unwrap();
    }
    // The purge is planned after a round and rides with the group's next batch.
    for value in 30..33 {
        commit(&stores, &net, &led, &[(1, puts(1, &[value], value))]);
    }
    let behind = |r: u64| stores[&3].applied_state(r).applied_index;
    assert!(
        stores[&1].log_bounds(1).0 > behind(1) + 1,
        "range 1 needs a snapshot"
    );
    for r in [2, 3] {
        assert!(
            stores[&1].log_bounds(r).0 <= behind(r) + 1,
            "range {r} does not"
        );
    }

    // Healed. The snapshot of range 1 is generated at once but reaches node 3 only after
    // ranges 2 and 3 took more writes there: an install that touched their keys would take
    // these writes away from node 3 for good (their entries are applied already).
    *net.held.lock().unwrap() = Some(Vec::new());
    *net.cut.lock().unwrap() = None;
    run_until(&stores, &net, "the snapshot of range 1", || {
        net.held
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|h| !h.is_empty())
    });
    for value in 40..50 {
        commit(
            &stores,
            &net,
            &led,
            &[(2, puts(2, &[value], value)), (3, puts(3, &[value], value))],
        );
    }
    run_until(&stores, &net, "ranges 2 and 3 on node 3", || {
        [2, 3]
            .iter()
            .all(|&r| stores[&3].applied_state(r) == stores[&1].applied_state(r))
    });
    assert_eq!(stores[&3].snapshots_installed(), 0);
    let held = net.held.lock().unwrap().take().unwrap();
    assert!(
        held.iter().all(|(range_id, _)| *range_id == 1),
        "range 1 only"
    );
    net.queue.lock().unwrap().extend(held);
    run_until(&stores, &net, "node 3 to catch up again", || {
        converged(&stores)
    });
    // One install: range 1 (the only range whose leader had purged what node 3 needed).
    assert_eq!(stores[&3].snapshots_installed(), 1);
    assert_eq!(stores[&3].snapshot_installs_failed(), 0);
    let held = data(stores[&3].engine());
    for r in 1..=RANGES {
        // Keys 0..33 of range 1; 0, 1 and 40..50 of range 2; 0 and 40..50 of range 3.
        let expected = [33, 12, 11][usize::try_from(r).unwrap() - 1];
        assert_eq!(
            held.keys().filter(|k| range_of(k) == r).count(),
            expected,
            "range {r}"
        );
    }
    assert!(stores.values().all(|s| s.purge_violations() == 0));
}

/// A reproducible workload on one node: step `i` proposes one command of two puts to range
/// `i % 3 + 1`; now and then the engine is flushed or the store restarted. Returns per range
/// how many commands were acknowledged, and the range of the command in flight at the halt.
const STEPS: u8 = 24;

fn step_command(i: u8) -> (u64, ReplicaCommand) {
    let range = u64::from(i % 3) + 1;
    (range, puts(range, &[i % 4, (i + 1) % 4], i))
}

/// The data of `range` after its first `n` commands of the workload.
fn model(range: u64, n: usize) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut data = BTreeMap::new();
    for i in (0..STEPS).filter(|i| u64::from(i % 3) + 1 == range).take(n) {
        data.insert(key(range, i % 4), vec![i]);
        data.insert(key(range, (i + 1) % 4), vec![i]);
    }
    data
}

#[derive(Default)]
struct Outcome {
    acked: BTreeMap<u64, usize>,
    in_flight: Option<u64>,
}

fn run(fs: &Arc<SimFileSystem>, out: &mut Outcome) -> Result<(), ReplicaError> {
    let net = Arc::new(Net::default());
    let mut store = open(fs, &net, 1, &[1], SPREAD)?;
    for i in 0..STEPS {
        let (range, cmd) = step_command(i);
        out.in_flight = Some(range);
        RaftReplica::new(store.clone(), range, None).propose(cmd, None)?;
        *out.acked.entry(range).or_default() += 1;
        out.in_flight = None;
        if i % 5 == 4 {
            store
                .engine()
                .flush()
                .map_err(rustegon_mvcc::MvccError::from)?;
        }
        if i == 13 {
            drop(store);
            store = open(fs, &net, 1, &[1], SPREAD)?;
        }
    }
    Ok(())
}

/// TC-REP-002 per range, on one node: a crash at any file-system operation of a workload over
/// three ranges (shared log batches, engine flushes, a restart, recovery itself) leaves every
/// range with exactly its acknowledged commands, or those plus the whole command in flight;
/// never part of a command, never a key in another range.
#[test]
fn tc_rep_002_crash_with_several_ranges_keeps_every_acknowledged_command_whole() {
    let net = Arc::new(Net::default());
    let mut crashes = 0u64;
    for halt in 0u64.. {
        let mode = CrashMode::ALL[usize::try_from(halt).unwrap() % CrashMode::ALL.len()];
        let fs = Arc::new(SimFileSystem::new());
        fs.halt_after_ops(halt);
        let mut out = Outcome::default();
        let completed = run(&fs, &mut out).is_ok() && !fs.is_halted();
        fs.crash(halt, mode);
        let store = open(&fs, &net, 1, &[1], SPREAD)
            .unwrap_or_else(|e| panic!("halt {halt}: recovery failed: {e}"));
        let check = |store: &RaftStore, ctx: &str| {
            let held = data(store.engine());
            for range in 1..=RANGES {
                let of_range: BTreeMap<_, _> = held
                    .iter()
                    .filter(|(k, _)| range_of(k) == range)
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                let acked = out.acked.get(&range).copied().unwrap_or(0);
                let whole_in_flight =
                    out.in_flight == Some(range) && of_range == model(range, acked + 1);
                assert!(
                    of_range == model(range, acked) || whole_in_flight,
                    "halt {halt} {mode:?} {ctx}: range {range} with {acked} acknowledged \
                     commands holds {of_range:02x?}"
                );
                assert_eq!(
                    read_applied_state(store.engine(), range).unwrap(),
                    store.applied_state(range),
                    "halt {halt} {ctx}: range {range}"
                );
            }
            held
        };
        let recovered = check(&store, "after the crash");
        // Every range takes proposals again, and a further restart (memtables lost, replay
        // again) gives the same data back.
        for range in 1..=RANGES {
            RaftReplica::new(store.clone(), range, None)
                .propose(puts(range, &[200], 200), None)
                .unwrap_or_else(|e| panic!("halt {halt}: range {range} after recovery: {e}"));
        }
        let after = data(store.engine());
        assert_eq!(after.len(), recovered.len() + 3);
        drop(store);
        let store = open(&fs, &net, 1, &[1], SPREAD).unwrap();
        assert_eq!(
            data(store.engine()),
            after,
            "halt {halt}: replay is repeatable"
        );
        assert_eq!(store.purge_violations(), 0);
        if completed {
            break;
        }
        crashes += 1;
    }
    assert!(crashes > 100, "the workload shrank: {crashes} crash points");
}

/// Routing on the node: a command goes to the range holding all its keys; a key of another
/// range is refused before anything is logged, a command over two ranges is never cut in two.
#[test]
fn fr_rep_001_command_outside_its_range_is_refused_before_logging() {
    let fs = Arc::new(SimFileSystem::new());
    let net = Arc::new(Net::default());
    let store = open(&fs, &net, 1, &[1], SPREAD).unwrap();
    let bounds: Vec<_> = (1..=RANGES).map(|r| store.log_bounds(r)).collect();

    assert_eq!(store.route(&puts(2, &[1, 2], 7)).unwrap(), 2);
    let refused = store.start(1, &puts(2, &[1], 7)).unwrap_err();
    assert_eq!(refused.code(), ErrorCode::RangeKeyMismatch, "{refused}");

    // One command over ranges 1 and 3: RGN-2009, reason multi_range, not retryable.
    let mut batch = WriteBatch::new();
    batch.put(&key(1, 1), vec![1]);
    batch.put(&key(3, 1), vec![1]);
    let spanning = ReplicaCommand::new(Timestamp::new(1, 0), batch);
    let error: rustegon_common::Error = store.route(&spanning).unwrap_err().into();
    assert_eq!(error.code(), ErrorCode::PreconditionFailed);
    assert!(!error.retryable(), "{error:?}");
    assert!(format!("{error:?}").contains("multi_range"), "{error:?}");
    for range in 1..=RANGES {
        let refused = store.start(range, &spanning).unwrap_err();
        assert_eq!(refused.code(), ErrorCode::RangeKeyMismatch, "range {range}");
    }
    // A range delete reaching into the next range is refused too.
    let mut batch = WriteBatch::new();
    batch.delete_range(&key(1, 0), &key(2, 0));
    let reaching = ReplicaCommand::new(Timestamp::new(1, 0), batch);
    assert!(store.start(1, &reaching).is_err());
    assert!(store.route(&reaching).is_err());

    // Nothing was logged or applied by the refusals.
    let now: Vec<_> = (1..=RANGES).map(|r| store.log_bounds(r)).collect();
    assert_eq!(now, bounds);
    assert_eq!(data(store.engine()), BTreeMap::new());

    // The same keys under two ranges, or a descriptor of another range, are refused at open.
    let options = |range_id| RangeOptions {
        range_id,
        replica_id: 1,
        bootstrap: Membership::voters([1]),
        election_ticks: 10,
        heartbeat_ticks: 2,
        election_jitter_ticks: 1,
        log_retention_entries: 5,
    };
    let descriptors = store.descriptors();
    assert_eq!(descriptors, read_descriptors(store.engine()).unwrap());
    assert!(
        store.open_range(&options(9)).is_err(),
        "the whole key space"
    );
    let mut second = descriptors[1].clone();
    second.range_id = 9;
    assert!(
        store.open_range_with(&options(9), second).is_err(),
        "the keys of range 2"
    );
    assert!(
        store
            .open_range_with(&options(9), descriptors[1].clone())
            .is_err(),
        "the descriptor of range 2 for range 9"
    );
}

/// The ranges are fixed at the first open of a store: later opens with other split keys are
/// refused, and a store created before descriptors is the single range over everything.
#[test]
fn fr_rep_001_ranges_are_fixed_at_the_first_open() {
    let fs = Arc::new(SimFileSystem::new());
    let engine = || LsmEngine::open(fs.clone(), Path::new(LSM_DIR), engine_options()).unwrap();
    let first = init_descriptors(&engine(), &split_keys(), &Membership::voters([1])).unwrap();
    assert_eq!(first.len(), 3);
    // Durable at once (the engine has no WAL: a reopen sees flushed data only).
    assert_eq!(read_descriptors(&engine()).unwrap(), first);
    assert_eq!(
        init_descriptors(&engine(), &split_keys(), &Membership::voters([1])).unwrap(),
        first
    );
    for other in [vec![], vec![db(2)], vec![db(2), db(5)]] {
        let refused = init_descriptors(&engine(), &other, &Membership::voters([1])).unwrap_err();
        assert_eq!(refused.code(), ErrorCode::PreconditionFailed, "{other:?}");
    }
    assert_eq!(read_descriptors(&engine()).unwrap(), first);

    // A store of one range created without descriptors.
    let fs = Arc::new(SimFileSystem::new());
    let net = Arc::new(Net::default());
    let engine =
        Arc::new(LsmEngine::open(fs.clone(), Path::new(LSM_DIR), engine_options()).unwrap());
    let options = LogStoreOptions {
        segment_size: 1 << 12,
        encryption: None,
        archive_floor: None,
    };
    let log = LogStore::open(fs.clone(), Path::new(LOG_DIR), options).unwrap();
    let store = Arc::new(RaftStore::new(
        engine.clone(),
        Arc::new(Mutex::new(log)),
        net,
    ));
    store
        .open_range(&RangeOptions {
            range_id: 1,
            replica_id: 1,
            bootstrap: Membership::voters([1]),
            election_ticks: 10,
            heartbeat_ticks: 2,
            election_jitter_ticks: 1,
            log_retention_entries: 5,
        })
        .unwrap();
    RaftReplica::new(store.clone(), 1, None)
        .propose(puts(3, &[1], 1), None)
        .unwrap();
    engine.flush().unwrap();
    assert_eq!(read_descriptors(&engine).unwrap(), Vec::new());
    let refused = init_descriptors(&engine, &split_keys(), &Membership::voters([1])).unwrap_err();
    assert_eq!(refused.code(), ErrorCode::PreconditionFailed);
    let whole = init_descriptors(&engine, &[], &Membership::voters([1])).unwrap();
    assert_eq!(
        whole,
        [RangeDescriptor::whole(1).with_membership(&Membership::voters([1]))]
    );
    assert_eq!(read_descriptors(&engine).unwrap(), whole);
}

/// Node 1 leads every range; one write per range committed.
fn led_by_node_1(net: &Arc<Net>, workers: usize) -> (Stores, BTreeMap<u64, u64>) {
    let setup = Setup {
        election_ticks: first_node,
        log_retention_entries: rustegon_raft::settings::DEFAULT_LOG_RETENTION_ENTRIES,
        workers,
    };
    let stores = cluster(net, setup);
    let led = leaders(&stores, net, None);
    assert!(led.values().all(|&node| node == 1), "{led:?}");
    let all: Vec<_> = (1..=RANGES).map(|r| (r, puts(r, &[0], 0))).collect();
    commit(&stores, net, &led, &all);
    (stores, led)
}

/// Starts a proposal on `range` of node 1 on another thread; returns once that thread is
/// blocked at the gate inside the pass, i.e. holding the lock of the range's worker.
fn stall(
    stores: &Stores,
    net: &Arc<Net>,
    range: u64,
) -> std::thread::JoinHandle<Result<Ticket, ReplicaError>> {
    net.close_gate(range);
    let store = Arc::clone(&stores[&1]);
    let proposer = std::thread::spawn(move || store.start(range, &puts(range, &[1], 1)));
    net.wait_stalled();
    proposer
}

/// PD-420 (replication.md §2 "Raft workers"; FR-REP-001): a raft worker held up inside a pass
/// (standing for a snapshot generated to or installed from a slow disk, or a slow apply) holds
/// up the ranges of that worker only. With range 1's worker stalled on node 1, the leader of
/// every range, ranges 2 and 3 (other workers) keep ticking, proposing, replicating,
/// committing and answering; once released, range 1 completes its proposal and every node
/// converges.
#[test]
fn fr_rep_001_stalled_raft_worker_does_not_stall_the_ranges_of_another() {
    let net = Arc::new(Net::default());
    let (stores, led) = led_by_node_1(&net, 3);
    let workers: Vec<usize> = (1..=RANGES).map(|r| stores[&1].worker_of(r)).collect();
    assert_eq!(workers, [1, 2, 0], "one range per worker");
    let proposer = stall(&stores, &net, 1);

    // Ranges 2 and 3 are run without touching the stalled worker: the other workers tick,
    // their messages are delivered; range 1's messages wait.
    let mut range_1 = Vec::new();
    for value in 2..6 {
        let mut waiting: Vec<_> = [2, 3]
            .into_iter()
            .map(|r| {
                stores[&led[&r]]
                    .start(r, &puts(r, &[value], value))
                    .unwrap()
            })
            .collect();
        let mut rounds = 0;
        while !waiting.is_empty() {
            rounds += 1;
            assert!(rounds < 400, "ranges 2 and 3 stalled with range 1's worker");
            for store in stores.values() {
                (0..store.workers())
                    .filter(|&w| w != store.worker_of(1))
                    .for_each(|w| store.tick_worker(w));
            }
            loop {
                // The queue's lock is released before the step, which may send.
                let Some((range_id, message)) = net.queue.lock().unwrap().pop_front() else {
                    break;
                };
                if range_id == 1 {
                    range_1.push((range_id, message));
                } else {
                    stores[&message.to()].step(range_id, message);
                }
            }
            waiting.retain(|t| match stores[&1].poll(t) {
                None => true,
                Some(outcome) => {
                    outcome.unwrap();
                    false
                }
            });
        }
        // Answered by node 1 while it is still stuck in range 1's pass.
        assert!([2, 3].iter().all(|&r| stores[&1].fence_term(r).is_some()));
    }
    assert!(!proposer.is_finished(), "range 1 stayed stalled meanwhile");

    // Released: range 1's proposal goes through, the held messages are delivered.
    net.open_gate();
    let ticket = proposer.join().unwrap().unwrap();
    net.queue.lock().unwrap().extend(range_1);
    run_until(&stores, &net, "range 1's proposal", || {
        stores[&1].poll(&ticket).is_some_and(|o| {
            o.unwrap();
            true
        })
    });
    run_until(&stores, &net, "convergence", || converged(&stores));
    for store in stores.values() {
        assert_eq!(
            data(store.engine()).len(),
            3 + 1 + 2 * 4,
            "every write everywhere"
        );
    }
}

/// Negative control of the test above: with one worker (every range under one lock, as before
/// PD-420) a proposal on range 2 of node 1 cannot even start while range 1's pass is stalled.
#[test]
fn fr_rep_001_negative_control_one_worker_stalls_every_range() {
    let net = Arc::new(Net::default());
    let (stores, _) = led_by_node_1(&net, 1);
    let proposer = stall(&stores, &net, 1);
    let (sent, started) = mpsc::channel();
    let store = Arc::clone(&stores[&1]);
    let other = std::thread::spawn(move || {
        let outcome = store.start(2, &puts(2, &[1], 1)).map(|_| ());
        sent.send(()).unwrap();
        outcome
    });
    // It cannot return before the gate opens (it waits for the same lock); only how long the
    // test looks is timed.
    assert!(
        started.recv_timeout(Duration::from_millis(300)).is_err(),
        "range 2 proposed while range 1's pass held the only worker"
    );
    net.open_gate();
    proposer.join().unwrap().unwrap();
    other.join().unwrap().unwrap();
}

/// PD-420: a range runs on the worker `range_id % workers` at every open. The routing is a
/// function of the range id and `raft.workers` only and nothing about it is persisted: a
/// restart with the same count puts every range back on the same worker, a restart with
/// another count reshuffles them, and the ranges open and take proposals either way.
#[test]
fn fr_rep_001_range_routing_to_its_worker_is_stable_across_restart() {
    let fs = Arc::new(SimFileSystem::new());
    let net = Arc::new(Net::default());
    let setup = |workers| Setup { workers, ..SPREAD };
    let route =
        |store: &RaftStore| -> Vec<usize> { (1..=RANGES).map(|r| store.worker_of(r)).collect() };
    let write_all = |store: &Arc<RaftStore>, value: u8| {
        for r in 1..=RANGES {
            let ticket = store.start(r, &puts(r, &[value], value)).unwrap();
            store.wait(&ticket).unwrap();
        }
        store.engine().flush().unwrap();
    };
    let first = open(&fs, &net, 1, &[1], setup(2)).unwrap();
    assert_eq!(first.workers(), 2);
    let before = route(&first);
    assert_eq!(before, [1, 0, 1]);
    write_all(&first, 1);
    drop(first);

    let again = open(&fs, &net, 1, &[1], setup(2)).unwrap();
    assert_eq!(route(&again), before, "same workers after a restart");
    write_all(&again, 2);
    drop(again);

    let reshuffled = open(&fs, &net, 1, &[1], setup(3)).unwrap();
    assert_eq!(route(&reshuffled), [1, 2, 0]);
    write_all(&reshuffled, 3);
    let expected: BTreeMap<_, _> = (1..=RANGES)
        .flat_map(|r| (1..=3).map(move |v| (key(r, v), vec![v])))
        .collect();
    assert_eq!(data(reshuffled.engine()), expected);
}
