// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Parallel commit, status recovery and ambiguous commits across two ranges (FR-TXN-004,
//! AC-TXN-002, AC-TXN-005; TC-TXN-004, TC-TXN-005, TC-TXN-010; transaction-management.md §6,
//! PD-500…PD-503) on the `open_split` fixture: ranges 3 and 4 of one store, own logs, split at
//! `key(50)`.
//!
//! **TC-TXN-004** runs a scripted scenario that reaches every fault point of
//! `rustegon_txn::FAULT_POINTS` (parallel and one-phase commits, savepoints, a heartbeat, a
//! rollback, coordinators dying after STAGING, a power cycle that loses a participant's
//! unsynced intents, recovery by readers and by `TxnStatus`, abandoned transactions), then
//! reruns it crashing the store (power loss, every `CrashMode`) at the k-th hit of each point.
//! After every crash the store is reopened and checked: each transaction is all-or-nothing,
//! every acknowledged commit is visible, rolled-back savepoint writes never are, and
//! `TxnStatus` (`orphan_status`) agrees with what is visible (TC-TXN-010).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    rc::Rc,
    sync::Arc,
    time::Duration,
};

use common::{ManualClock, T0, as_int, int, key, manual_split, open_split, split_coordinator};
use rustegon_cluster::LocalReplica;
use rustegon_mvcc::{Replica, TxnId, TxnStatus as RecordStatus};
use rustegon_sim::{CrashMode, SimFileSystem};
use rustegon_sim_api::fault::{FaultAction, FaultHook, install};
use rustegon_txn::{
    FAULT_POINTS, Isolation, OrphanStatus, TxnConfig, TxnCoordinator, TxnError, TxnOptions,
};

/// The node id the fixture's coordinators report at their fault points.
const NODE: u64 = 1;

fn config() -> TxnConfig {
    TxnConfig {
        fault_node: NODE,
        ..TxnConfig::default()
    }
}

fn serializable() -> TxnOptions {
    TxnOptions::with_isolation(Isolation::Serializable)
}

/// Past `txn.liveness_timeout`: records written before are expired.
const EXPIRE: Duration = Duration::from_secs(10);

/// A step run at the next hit of a fault point.
type Interleaved = (&'static str, Box<dyn FnOnce()>);

/// The test's fault hook: counts hits, crashes the store (halts its file system) at the armed
/// `(point, k)`, and makes the coordinator alone die (`crash_next`, no I/O failure) where the
/// script asks.
struct Hook {
    fs: Arc<SimFileSystem>,
    armed: Option<(&'static str, u64)>,
    hits: RefCell<BTreeMap<&'static str, u64>>,
    fired: Cell<bool>,
    crash_next: Cell<Option<&'static str>>,
    /// Runs (once) at the next hit of the point: an interleaving step (TC-TXN-005).
    on_hit: RefCell<Option<Interleaved>>,
}

impl Hook {
    fn new(fs: &Arc<SimFileSystem>, armed: Option<(&'static str, u64)>) -> Rc<Self> {
        Rc::new(Self {
            fs: Arc::clone(fs),
            armed,
            hits: RefCell::new(BTreeMap::new()),
            fired: Cell::new(false),
            crash_next: Cell::new(None),
            on_hit: RefCell::new(None),
        })
    }
}

impl FaultHook for Hook {
    fn hit(&self, point: &'static str, node: u64) -> FaultAction {
        assert_eq!(node, NODE, "{point}");
        let n = {
            let mut hits = self.hits.borrow_mut();
            let n = hits.entry(point).or_default();
            *n += 1;
            *n
        };
        let run = {
            let mut on_hit = self.on_hit.borrow_mut();
            match on_hit.take() {
                Some((p, f)) if p == point => Some(f),
                other => {
                    *on_hit = other;
                    None
                }
            }
        };
        if let Some(f) = run {
            f();
        }
        if !self.fired.get() && self.armed == Some((point, n)) {
            self.fired.set(true);
            self.fs.halt_after_ops(0);
            return FaultAction::Crash;
        }
        if self.crash_next.get() == Some(point) {
            self.crash_next.set(None);
            return FaultAction::Crash;
        }
        FaultAction::Continue
    }
}

/// One transaction of the scenario: its id, the keys it commits (savepoint rollbacks
/// excluded), keys it wrote that must never be visible, its value, and whether its commit was
/// acknowledged.
#[derive(Debug, Clone)]
struct Planned {
    name: &'static str,
    id: TxnId,
    keys: Vec<u8>,
    hidden: Vec<u8>,
    value: i64,
    acked: bool,
}

#[derive(Default)]
struct Scenario {
    txns: Vec<Planned>,
}

impl Scenario {
    fn plan(&mut self, name: &'static str, id: TxnId, keys: &[u8], hidden: &[u8], value: i64) {
        self.txns.push(Planned {
            name,
            id,
            keys: keys.to_vec(),
            hidden: hidden.to_vec(),
            value,
            acked: false,
        });
    }

    fn ack(&mut self, name: &str) {
        for t in &mut self.txns {
            if t.name == name {
                t.acked = true;
            }
        }
    }
}

/// Stops the scenario once the armed crash fired; otherwise the step must have succeeded.
macro_rules! step {
    ($hook:expr, $e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => {
                if $hook.fired.get() {
                    return;
                }
                panic!("{}: {e}", stringify!($e));
            }
        }
    };
}

/// A commit at which the script makes the coordinator die after `point`: the client sees an
/// unknown outcome (`RGN-2006`) unless the armed crash fired first.
macro_rules! commit_dies_at {
    ($hook:expr, $txn:expr, $point:expr) => {{
        $hook.crash_next.set(Some($point));
        let r = $txn.commit();
        $hook.crash_next.set(None);
        if $hook.fired.get() {
            return;
        }
        assert!(
            matches!(r, Err(TxnError::CommitOutcomeUnknown(_))),
            "{}: {r:?}",
            $point
        );
    }};
}

fn put(t: &mut rustegon_txn::Txn, n: u8, v: i64) -> rustegon_txn::Result<()> {
    t.put(&key(n), int(v))
}

/// The scenario of the module docs, stopped by the armed crash (if any).
fn scenario(fs: &Arc<SimFileSystem>, hook: &Rc<Hook>, sc: &mut Scenario) {
    let clock = ManualClock::new(T0);
    let (a, b) = step!(hook, open_split(fs));
    {
        let co = split_coordinator(a.clone(), b.clone(), clock.clone(), config(), 1);
        // T1: parallel commit with a savepoint rollback (key 60 never visible).
        let mut t = co.begin(serializable());
        sc.plan("t1", t.id(), &[10, 61, 62], &[60], 1);
        step!(hook, put(&mut t, 10, 1));
        step!(hook, t.savepoint("s"));
        step!(hook, put(&mut t, 60, 1));
        step!(hook, t.rollback_to_savepoint("s"));
        step!(hook, put(&mut t, 61, 1));
        step!(hook, put(&mut t, 62, 1));
        step!(hook, t.commit());
        sc.ack("t1");

        // T2: a savepoint rollback, a persisted heartbeat, then its coordinator dies once
        // STAGING is durable: recovery must commit it, with key 64 rolled back.
        let mut t = co.begin(serializable());
        sc.plan("t2", t.id(), &[11, 63], &[64], 2);
        step!(hook, put(&mut t, 11, 2));
        step!(hook, put(&mut t, 63, 2));
        step!(hook, t.savepoint("s"));
        step!(hook, put(&mut t, 64, 2));
        step!(hook, t.rollback_to_savepoint("s"));
        clock.advance(Duration::from_secs(2));
        step!(hook, t.heartbeat());
        commit_dies_at!(hook, t, "txn.pc.after_staging");
    }

    // A new coordinator (as on another node) after T2's record expired.
    clock.advance(EXPIRE);
    {
        let co = split_coordinator(a.clone(), b.clone(), clock.clone(), config(), 2);
        // T3 meets T2's intents (recovery, then the COMMITTED record) and commits over both
        // ranges.
        let mut t = co.begin(serializable());
        sc.plan("t3", t.id(), &[12, 65], &[], 3);
        let seen = step!(hook, t.get(&key(11)));
        assert_eq!(as_int(seen.as_ref()), 2, "T2 recovered as committed");
        let seen = step!(hook, t.get(&key(63)));
        assert_eq!(as_int(seen.as_ref()), 2);
        step!(hook, put(&mut t, 12, 3));
        step!(hook, put(&mut t, 65, 3));
        step!(hook, t.commit());
        sc.ack("t3");
        // T4: one range, one phase.
        let mut t = co.begin(serializable());
        sc.plan("t4", t.id(), &[13], &[], 4);
        step!(hook, put(&mut t, 13, 4));
        step!(hook, t.commit());
        sc.ack("t4");
        // T5: rolled back over both ranges.
        let mut t = co.begin(serializable());
        sc.plan("t5", t.id(), &[], &[14, 66], 5);
        step!(hook, put(&mut t, 14, 5));
        step!(hook, put(&mut t, 66, 5));
        step!(hook, t.rollback());
        // T6: STAGING durable, then the coordinator dies and the power fails before range B's
        // log synced: its intent is lost, recovery must prevent it and abort.
        let mut t = co.begin(serializable());
        sc.plan("t6", t.id(), &[15, 67], &[], 6);
        step!(hook, put(&mut t, 15, 6));
        step!(hook, put(&mut t, 67, 6));
        commit_dies_at!(hook, t, "txn.pc.after_staging");
        // The power fails before anything is dropped (a dropped replica writes its tail).
        fs.crash(6, CrashMode::Clean);
    }
    drop((a, b));
    let (a, b) = step!(hook, open_split(fs));
    clock.advance(EXPIRE);

    // T7, T8: abandoned with their intents (their coordinator vanishes without cleanup).
    let co = split_coordinator(a.clone(), b.clone(), clock.clone(), config(), 3);
    for (name, n, m, v) in [("t7", 16, 68, 7), ("t8", 17, 69, 8)] {
        let mut t = co.begin(serializable());
        sc.plan(name, t.id(), &[n, m], &[], v);
        step!(hook, put(&mut t, n, v));
        step!(hook, put(&mut t, m, v));
        std::mem::forget(t);
    }
    std::mem::forget(co);
    clock.advance(EXPIRE);

    let co = split_coordinator(a, b, clock, config(), 4);
    let ids: BTreeMap<&str, TxnId> = sc.txns.iter().map(|t| (t.name, t.id)).collect();
    // T9 meets T8's intent in range B: T8's record (range A) is aborted first.
    let mut t = co.begin(serializable());
    sc.plan("t9", t.id(), &[18, 70], &[], 9);
    let seen = step!(hook, t.get(&key(69)));
    assert_eq!(seen, None);
    step!(hook, put(&mut t, 18, 9));
    step!(hook, put(&mut t, 70, 9));
    step!(hook, t.commit());
    sc.ack("t9");
    // TxnStatus of the dead ones: T7 aborted (expired PENDING), T6 recovered as aborted, T2
    // recovered as committed.
    assert_eq!(
        step!(hook, co.orphan_status(&ids["t7"])),
        Some(OrphanStatus::Aborted)
    );
    assert_eq!(
        step!(hook, co.orphan_status(&ids["t6"])),
        Some(OrphanStatus::Aborted)
    );
    assert_eq!(
        step!(hook, co.orphan_status(&ids["t2"])),
        Some(OrphanStatus::Committed)
    );
}

/// After the scenario: power loss in `mode`, reopen, and the checks of the module docs.
fn check(fs: &Arc<SimFileSystem>, sc: &Scenario, seed: u64, mode: CrashMode, ctx: &str) {
    fs.crash(seed, mode);
    let (a, b) = open_split(fs).unwrap_or_else(|e| panic!("{ctx}: reopen: {e}"));
    let clock = ManualClock::new(T0);
    clock.advance(Duration::from_secs(3600));
    let co = split_coordinator(a, b, clock, TxnConfig::default(), 9);
    for t in &sc.txns {
        let status = co
            .orphan_status(&t.id)
            .unwrap_or_else(|e| panic!("{ctx}: status of {}: {e}", t.name));
        let visible: Vec<bool> = t
            .keys
            .iter()
            .map(|n| {
                let v = co
                    .get_latest(&key(*n))
                    .unwrap_or_else(|e| panic!("{ctx}: {e}"));
                match v {
                    None => false,
                    Some(v) if as_int(Some(&v)) == t.value => true,
                    Some(v) => panic!("{ctx}: {} key {n} holds {}", t.name, as_int(Some(&v))),
                }
            })
            .collect();
        let all = visible.iter().all(|v| *v);
        let none = !visible.iter().any(|v| *v);
        assert!(
            all || none,
            "{ctx}: {} partially visible: {visible:?}",
            t.name
        );
        if t.acked {
            assert!(all, "{ctx}: acknowledged {} lost", t.name);
        }
        match status {
            Some(OrphanStatus::Committed) => assert!(all, "{ctx}: {} says committed", t.name),
            Some(OrphanStatus::Aborted) => assert!(none, "{ctx}: {} says aborted", t.name),
            Some(OrphanStatus::InDoubt) => panic!("{ctx}: {} in doubt after an hour", t.name),
            None => {}
        }
        for n in &t.hidden {
            assert_eq!(
                co.get_latest(&key(*n)).unwrap(),
                None,
                "{ctx}: {} rolled-back key {n} visible",
                t.name
            );
        }
    }
    // The store is usable: a parallel commit over every key range commits.
    let mut t = co.begin(serializable());
    for n in [10, 20, 60, 80] {
        t.put(&key(n), int(100))
            .unwrap_or_else(|e| panic!("{ctx}: {e}"));
    }
    t.commit()
        .unwrap_or_else(|e| panic!("{ctx}: commit after recovery: {e}"));
}

/// Runs the scenario with `armed`, then crashes and checks; returns the hits and whether the
/// armed crash fired.
fn run(
    armed: Option<(&'static str, u64)>,
    seed: u64,
    mode: CrashMode,
) -> (BTreeMap<&'static str, u64>, bool) {
    let fs = Arc::new(SimFileSystem::new());
    let hook = Hook::new(&fs, armed);
    let mut sc = Scenario::default();
    {
        let _guard = install(hook.clone());
        scenario(&fs, &hook, &mut sc);
    }
    let ctx = format!("crash at {armed:?}, {mode:?}, seed {seed}");
    check(&fs, &sc, seed, mode, &ctx);
    (hook.hits.borrow().clone(), hook.fired.get())
}

#[test]
fn tc_txn_004_every_txn_fault_point_is_hit_by_the_scenario() {
    let (hits, fired) = run(None, 0, CrashMode::Clean);
    assert!(!fired);
    for point in FAULT_POINTS {
        assert!(
            hits.get(point).is_some_and(|n| *n > 0),
            "{point} never hit: {hits:?}"
        );
    }
    assert!(
        FAULT_POINTS.len() + rustegon_cluster::FAULT_POINTS.len() >= 30,
        "TC-TXN-004 asks for at least 30 fault points"
    );
}

#[test]
fn tc_txn_004_crash_at_every_txn_fault_point_is_atomic() {
    let (hits, _) = run(None, 0, CrashMode::Clean);
    let mut crashed = 0;
    for (i, point) in FAULT_POINTS.iter().enumerate() {
        let n = hits[point];
        // The first hits, and the last (late in the scenario), in rotating crash modes.
        let mut ks: Vec<u64> = (1..=n.min(3)).collect();
        ks.push(n);
        ks.dedup();
        for (j, k) in ks.into_iter().enumerate() {
            let modes: &[CrashMode] = if k == 1 {
                &CrashMode::ALL
            } else {
                std::slice::from_ref(&CrashMode::ALL[(i + j) % CrashMode::ALL.len()])
            };
            for (m, mode) in modes.iter().enumerate() {
                let seed = (i as u64) << 16 | k << 4 | m as u64;
                let (_, fired) = run(Some((point, k)), seed, *mode);
                assert!(fired, "{point} hit {k} did not fire");
                crashed += 1;
            }
        }
    }
    assert!(crashed >= FAULT_POINTS.len() * 4);
}

#[test]
fn fr_txn_004_parallel_commit_over_two_ranges() {
    let (co, _clock, a, b) = manual_split(TxnConfig::default());
    let mut t = co.begin(serializable());
    t.put(&key(10), int(1)).unwrap();
    t.put(&key(60), int(6)).unwrap();
    let id = t.id();
    let info = t.commit().unwrap();
    assert_eq!(t.commit_ts(), Some(info.commit_ts));
    for (n, v) in [(10, 1), (60, 6)] {
        assert_eq!(as_int(co.get_latest(&key(n)).unwrap().as_ref()), v);
    }
    // Everything resolved, the record deleted with the anchor range's last command.
    assert!(a.reader().get_intent(&key(10)).unwrap().is_none());
    assert!(b.reader().get_intent(&key(60)).unwrap().is_none());
    assert!(a.reader().find_txn_record(&id).unwrap().is_none());
    assert_eq!(co.live_transactions(), 0);
    assert_eq!(co.orphan_status(&id).unwrap(), None);
}

#[test]
fn fr_txn_004_parallel_commit_after_restart_discards_older_epoch_intents() {
    let (co, _clock, _a, b) = manual_split(TxnConfig::default());
    let mut t = co.begin(serializable());
    t.put(&key(10), int(1)).unwrap();
    t.put(&key(60), int(1)).unwrap();
    t.restart().unwrap();
    // Epoch 1 rewrites key 10 and writes key 61 only: key 60 (epoch 0) must not commit.
    t.put(&key(10), int(2)).unwrap();
    t.put(&key(61), int(2)).unwrap();
    t.commit().unwrap();
    assert_eq!(as_int(co.get_latest(&key(10)).unwrap().as_ref()), 2);
    assert_eq!(as_int(co.get_latest(&key(61)).unwrap().as_ref()), 2);
    assert_eq!(co.get_latest(&key(60)).unwrap(), None);
    assert!(b.reader().get_intent(&key(60)).unwrap().is_none());
}

#[test]
fn fr_txn_004_parallel_commit_refresh_failure_restarts() {
    let (co, _clock, _a, _b) = manual_split(TxnConfig::default());
    let mut t1 = co.begin(serializable());
    assert_eq!(t1.get(&key(70)).unwrap(), None);
    // T1's write timestamp is pushed above another commit of key 70 (read after T1's
    // snapshot): the refresh of range B fails.
    let mut t2 = co.begin(serializable());
    t2.put(&key(70), int(7)).unwrap();
    t2.commit().unwrap();
    t1.put(&key(10), int(1)).unwrap();
    t1.put(&key(70), int(1)).unwrap();
    let err = t1.commit().unwrap_err();
    assert!(matches!(err, TxnError::Conflict(_)), "{err}");
    t1.rollback().unwrap();
    assert_eq!(co.get_latest(&key(10)).unwrap(), None);
    assert_eq!(as_int(co.get_latest(&key(70)).unwrap().as_ref()), 7);
}

/// A store whose coordinator died right after `point` of a parallel commit over keys 10 and 60
/// (no power loss), and a second coordinator over the same replicas once the record expired.
fn died_at(
    point: &'static str,
) -> (
    TxnCoordinator,
    TxnId,
    Arc<LocalReplica>,
    Arc<ManualClock>,
    Result<(), TxnError>,
) {
    let fs = Arc::new(SimFileSystem::new());
    let (a, b) = open_split(&fs).unwrap();
    let clock = ManualClock::new(T0);
    let co = split_coordinator(a.clone(), b.clone(), clock.clone(), config(), 1);
    let hook = Hook::new(&fs, None);
    let mut t = co.begin(serializable());
    t.put(&key(10), int(1)).unwrap();
    t.put(&key(60), int(6)).unwrap();
    let id = t.id();
    let result = {
        let _guard = install(hook.clone());
        hook.crash_next.set(Some(point));
        t.commit().map(|_| ())
    };
    drop(t);
    drop(co);
    clock.advance(EXPIRE);
    let co = split_coordinator(a.clone(), b, clock.clone(), config(), 2);
    (co, id, a, clock, result)
}

/// TC-TXN-010 / AC-TXN-005: a coordinator dying at any step of a parallel commit gives the
/// client `RGN-2006`; `TxnStatus` then returns the true outcome: committed iff STAGING was
/// written (no write is lost without a power failure), and visibility agrees.
#[test]
fn tc_txn_010_ambiguous_parallel_commit_status_is_the_true_outcome() {
    let staged = |p: &str| {
        !matches!(
            p,
            "txn.pc.after_refresh" | "txn.pc.after_verify" | "txn.pc.before_staging"
        )
    };
    let points = FAULT_POINTS.iter().filter(|p| p.starts_with("txn.pc."));
    for point in points {
        let (co, id, _a, _clock, result) = died_at(point);
        let err = result.unwrap_err();
        assert!(
            matches!(err, TxnError::CommitOutcomeUnknown(_)),
            "{point}: {err}"
        );
        let common: rustegon_common::Error = err.into();
        assert_eq!(common.code().code(), 2006, "{point}");
        let status = co.orphan_status(&id).unwrap();
        let visible = [10, 60].map(|n| co.get_latest(&key(n)).unwrap().is_some());
        if staged(point) {
            // Recovered, or fully resolved by the coordinator (record gone: never "aborted").
            let expect = if *point == "txn.pc.after_resolve_anchor" {
                None
            } else {
                Some(OrphanStatus::Committed)
            };
            assert_eq!(status, expect, "{point}");
            assert_eq!(visible, [true, true], "{point}");
        } else {
            assert_eq!(status, Some(OrphanStatus::Aborted), "{point}");
            assert_eq!(visible, [false, false], "{point}");
        }
    }
}

/// TC-TXN-005: concurrent recoverers of one STAGING transaction (readers meeting each intent
/// and `TxnStatus` callers, on several threads of one coordinator) all reach the same outcome,
/// decided once.
#[test]
fn tc_txn_005_concurrent_recoverers_agree() {
    let (co, id, a, _clock, result) = died_at("txn.pc.after_prove");
    assert!(result.is_err());
    let statuses: Vec<Option<OrphanStatus>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let co = co.clone();
                s.spawn(move || {
                    if i % 2 == 0 {
                        co.orphan_status(&id).unwrap()
                    } else {
                        let n = if i % 4 == 1 { 10 } else { 60 };
                        let mut t = co.begin(serializable());
                        let v = t.get(&key(n)).unwrap();
                        t.commit().unwrap();
                        assert!(v.is_some());
                        Some(OrphanStatus::Committed)
                    }
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert!(
        statuses.iter().all(|s| *s == Some(OrphanStatus::Committed)),
        "{statuses:?}"
    );
    let record = a.reader().get_txn_record(&key(10), &id).unwrap().unwrap();
    assert_eq!(record.status, RecordStatus::Committed);
}

/// TC-TXN-005: a recoverer runs while the coordinator is paused right after STAGING (its
/// record expired meanwhile): the recoverer commits it, and the coordinator, resuming, finds
/// the record decided, finishes the resolution and acknowledges.
#[test]
fn tc_txn_005_recoverer_races_a_slow_coordinator() {
    let fs = Arc::new(SimFileSystem::new());
    let (a, b) = open_split(&fs).unwrap();
    let clock = ManualClock::new(T0);
    let co = split_coordinator(a.clone(), b.clone(), clock.clone(), config(), 1);
    let mut t = co.begin(serializable());
    t.put(&key(10), int(1)).unwrap();
    t.put(&key(60), int(6)).unwrap();
    let id = t.id();
    let hook = Hook::new(&fs, None);
    let recovered = Rc::new(Cell::new(None));
    {
        // Another node's coordinator over the same ranges (run on this thread, in between).
        let other = split_coordinator(a.clone(), b, clock.clone(), config(), 2);
        let (clock, recovered) = (clock.clone(), recovered.clone());
        *hook.on_hit.borrow_mut() = Some((
            "txn.pc.after_staging",
            Box::new(move || {
                clock.advance(EXPIRE);
                recovered.set(Some(other.orphan_status(&id).unwrap()));
            }),
        ));
    }
    let info = {
        let _guard = install(hook.clone());
        t.commit().unwrap()
    };
    assert_eq!(recovered.get(), Some(Some(OrphanStatus::Committed)));
    assert_eq!(t.commit_ts(), Some(info.commit_ts));
    for (n, v) in [(10, 1), (60, 6)] {
        assert_eq!(as_int(co.get_latest(&key(n)).unwrap().as_ref()), v);
    }
    // The coordinator finished: every intent resolved, the record deleted.
    assert!(a.reader().find_txn_record(&id).unwrap().is_none());
}
