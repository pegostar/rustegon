// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Asynchronous intent resolution, transaction record GC and the lease floor at resolution
//! (transaction-management.md §6, §7, §13.7; FR-TXN-004, TC-TXN-005, TC-TXN-010; PD-502,
//! PD-640…PD-642) on the `open_split` fixture: ranges 3 and 4 of one store, split at `key(50)`.
//!
//! A coordinator "dies" by being abandoned (its transactions forgotten, or stopped at a fault
//! point) and a fresh coordinator over the same replicas takes over, as after a restart: its
//! registry is empty, so the records decide.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::{rc::Rc, sync::Arc, time::Duration};

use common::{ManualClock, T0, as_int, int, key, manual_split, open_replica, split_coordinator};
use rustegon_cluster::LocalReplica;
use rustegon_mvcc::{
    Hlc, IntentResolution, Replica, TxnStatus as RecordStatus, intents::scan_intents,
};
use rustegon_sim::SimFileSystem;
use rustegon_sim_api::fault::{FaultAction, FaultHook, install};
use rustegon_txn::{
    Isolation, OrphanStatus, RangeEvaluator, TxnConfig, TxnCoordinator, TxnError, TxnOptions,
    eval::{RangeRequest, RangeResponse},
};

/// The node id the coordinators report at their fault points.
const NODE: u64 = 1;

/// Past `txn.liveness_timeout`: records and intents written before are expired.
const EXPIRE: Duration = Duration::from_secs(10);

fn config(deferred: bool) -> TxnConfig {
    TxnConfig {
        fault_node: NODE,
        deferred_resolution: deferred,
        ..TxnConfig::default()
    }
}

fn opts() -> TxnOptions {
    TxnOptions::with_isolation(Isolation::Serializable)
}

/// Every transaction record and intent left in the store (both ranges share its engine).
fn leftovers(a: &LocalReplica) -> (usize, usize) {
    let records = a.reader().scan_txn_records(&[], &[]).unwrap().len();
    let intents = scan_intents(a.engine(), &[], &[]).unwrap().len();
    (records, intents)
}

/// A committed transaction over both ranges writing `v` at `keys`.
fn commit_both(co: &TxnCoordinator, keys: &[u8], v: i64) -> rustegon_txn::Result<()> {
    let mut t = co.begin(opts());
    for n in keys {
        t.put(&key(*n), int(v))?;
    }
    t.commit().map(|_| ())
}

fn read(co: &TxnCoordinator, n: u8) -> Option<i64> {
    co.get_latest(&key(n)).unwrap().map(|v| as_int(Some(&v)))
}

/// Crashes the coordinator (only) at the next hit of `point`.
struct CrashAt(&'static str, std::cell::Cell<bool>);

impl FaultHook for CrashAt {
    fn hit(&self, point: &'static str, _node: u64) -> FaultAction {
        if point == self.0 && !self.1.replace(true) {
            FaultAction::Crash
        } else {
            FaultAction::Continue
        }
    }
}

/// PD-640: with deferred resolution a parallel commit is acknowledged with its record durably
/// `COMMITTED` and its intents still in place; readers resolve them through the record (never
/// by assumption), and the drain resolves the rest and deletes the record.
#[test]
fn tc_txn_005_deferred_resolution_acknowledges_with_a_committed_record() {
    let (co, clock, a, b) = manual_split(config(true));
    commit_both(&co, &[1, 60, 61], 7).unwrap();
    assert_eq!(co.deferred_resolutions(), 1);
    // Acknowledged before the resolution: the record says COMMITTED, the intents are there.
    let records = a.reader().scan_txn_records(&[], &[]).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].2.status, RecordStatus::Committed);
    assert_eq!(leftovers(&a), (1, 3));
    // A reader of another coordinator (empty registry) meets an intent and resolves it by the
    // record.
    let other = split_coordinator(a.clone(), b, clock, config(false), 9);
    assert_eq!(read(&other, 60), Some(7));
    assert_eq!(leftovers(&a), (1, 2));
    assert_eq!(co.resolve_deferred().unwrap(), 1);
    assert_eq!(co.deferred_resolutions(), 0);
    assert_eq!(leftovers(&a), (0, 0));
    for n in [1, 60, 61] {
        assert_eq!(read(&co, n), Some(7));
    }
}

/// PD-640 / PD-641: the drain's queue is in memory; a coordinator that dies with resolutions
/// queued leaves `COMMITTED` records, which record GC resolves and, past the retention,
/// deletes — the intents first, the record last.
#[test]
fn tc_txn_005_record_gc_finishes_resolutions_a_dead_coordinator_queued() {
    let (co, clock, a, b) = manual_split(config(true));
    commit_both(&co, &[1, 60], 3).unwrap();
    commit_both(&co, &[2, 61, 62], 4).unwrap();
    assert_eq!(co.deferred_resolutions(), 2);
    drop(co);
    let co = split_coordinator(a.clone(), b.clone(), clock.clone(), config(false), 2);
    // Within the retention: intents resolved, records kept (TxnStatus still answers).
    let stats = co.collect_txn_records(Duration::from_hours(1)).unwrap();
    assert_eq!(
        (stats.records_seen, stats.records_retained),
        (2, 2),
        "{stats:?}"
    );
    assert_eq!(leftovers(&a), (2, 0));
    clock.advance(Duration::from_secs(3601));
    let stats = co.collect_txn_records(Duration::from_hours(1)).unwrap();
    assert_eq!(stats.records_deleted, 2, "{stats:?}");
    assert_eq!(leftovers(&a), (0, 0));
    for (n, v) in [(1, 3), (60, 3), (2, 4), (61, 4), (62, 4)] {
        assert_eq!(read(&co, n), Some(v), "key {n}");
    }
}

/// Negative control of the GC rule (PD-641): deleting a `COMMITTED` record while one of its
/// intents is left makes that committed write read as aborted — the reason record GC resolves
/// every in-flight write, durably, before the command that deletes the record.
#[test]
fn pd_641_negative_control_a_record_deleted_before_its_intents_loses_a_committed_write() {
    let (co, clock, a, b) = manual_split(config(true));
    commit_both(&co, &[1, 60], 5).unwrap();
    let (anchor, txn_id, record) = a.reader().scan_txn_records(&[], &[]).unwrap().remove(0);
    assert_eq!(record.status, RecordStatus::Committed);
    let mut w = a.writer();
    w.delete_txn_record(&anchor, &txn_id);
    a.propose(
        rustegon_mvcc::ReplicaCommand::new(co.hlc().now(), w.into_batch()),
        None,
    )
    .unwrap();
    drop(co);
    let co = split_coordinator(a, b, clock, config(false), 3);
    assert_eq!(
        read(&co, 60),
        None,
        "the committed write is lost without its record"
    );
}

/// PD-641: an expired `PENDING` record of a dead coordinator is aborted and deleted, and every
/// intent of its transaction — the anchor's through the record, the others by the sweep — is
/// removed; a live transaction's record and intents are kept.
#[test]
fn tc_txn_005_record_gc_aborts_expired_pending_records_and_sweeps_their_intents() {
    let (co, clock, a, b) = manual_split(config(false));
    let mut dead = co.begin(opts());
    for n in [1, 2, 60] {
        dead.put(&key(n), int(9)).unwrap();
    }
    let dead_id = dead.id();
    std::mem::forget(dead);
    drop(co);
    clock.advance(EXPIRE);
    let co = split_coordinator(a.clone(), b.clone(), clock.clone(), config(false), 4);
    let mut live = co.begin(opts());
    live.put(&key(3), int(1)).unwrap();
    live.put(&key(63), int(1)).unwrap();
    assert_eq!(leftovers(&a), (2, 5));
    let stats = co.collect_txn_records(Duration::ZERO).unwrap();
    assert_eq!(
        (stats.records_deleted, stats.intents_resolved, stats.errors),
        (1, 2, 0),
        "{stats:?}"
    );
    assert_eq!(
        leftovers(&a),
        (1, 2),
        "the live transaction's record and intents stay"
    );
    assert_eq!(co.orphan_status(&dead_id).unwrap(), None);
    live.commit().unwrap();
    for n in [1, 2, 60] {
        assert_eq!(read(&co, n), None, "key {n}");
    }
    assert_eq!(leftovers(&a), (0, 0));
}

/// TC-TXN-005 / TC-TXN-010 with record GC (PD-641): a coordinator dies after its `STAGING`
/// record was proven (implicitly committed, the client saw `RGN-2006`); GC recovers the record,
/// resolves the writes as committed, keeps the record for `TxnStatus` during the retention and
/// deletes it afterwards.
#[test]
fn tc_txn_010_record_gc_recovers_a_staging_record_and_keeps_it_for_txn_status() {
    let (co, clock, a, b) = manual_split(config(false));
    let id = {
        let _guard = install(Rc::new(CrashAt(
            "txn.pc.implicitly_committed",
            std::cell::Cell::new(false),
        )));
        let mut t = co.begin(opts());
        t.put(&key(1), int(11)).unwrap();
        t.put(&key(60), int(11)).unwrap();
        let r = t.commit();
        assert!(matches!(r, Err(TxnError::CommitOutcomeUnknown(_))), "{r:?}");
        t.id()
    };
    drop(co);
    clock.advance(EXPIRE);
    let co = split_coordinator(a.clone(), b.clone(), clock.clone(), config(false), 5);
    let retention = Duration::from_hours(24);
    let stats = co.collect_txn_records(retention).unwrap();
    assert_eq!(stats.records_retained, 1, "{stats:?}");
    assert_eq!(leftovers(&a), (1, 0));
    assert_eq!(
        co.orphan_status(&id).unwrap(),
        Some(OrphanStatus::Committed)
    );
    clock.advance(retention);
    let stats = co.collect_txn_records(retention).unwrap();
    assert_eq!(stats.records_deleted, 1, "{stats:?}");
    assert_eq!(leftovers(&a), (0, 0));
    assert_eq!(read(&co, 1), Some(11));
    assert_eq!(read(&co, 60), Some(11));
}

/// PD-641: a `STAGING` record whose coordinator died before its proof is aborted by recovery
/// during GC (a write was lost), and nothing of it stays visible or stored.
#[test]
fn tc_txn_005_record_gc_aborts_a_staging_record_whose_write_is_missing() {
    let (co, clock, a, b) = manual_split(config(false));
    {
        let _guard = install(Rc::new(CrashAt(
            "txn.pc.after_staging",
            std::cell::Cell::new(false),
        )));
        let mut t = co.begin(opts());
        t.put(&key(1), int(12)).unwrap();
        t.put(&key(60), int(12)).unwrap();
        assert!(t.commit().is_err());
    }
    drop(co);
    // The participant's intent is lost (as with its replica's unsynced log): resolve it away
    // behind the record's back.
    let intent = b.reader().get_intent(&key(60)).unwrap().unwrap();
    let mut w = b.writer();
    w.resolve_intent(
        &key(60),
        &IntentResolution::Abort {
            txn_id: intent.meta.txn_id,
        },
    )
    .unwrap();
    b.propose(
        rustegon_mvcc::ReplicaCommand::new(Hlc::new(clock.clone()).now(), w.into_batch()),
        None,
    )
    .unwrap();
    clock.advance(EXPIRE);
    let co = split_coordinator(a.clone(), b, clock, config(false), 6);
    let stats = co.collect_txn_records(Duration::ZERO).unwrap();
    assert_eq!((stats.records_deleted, stats.errors), (1, 0), "{stats:?}");
    assert_eq!(leftovers(&a), (0, 0));
    assert_eq!(read(&co, 1), None);
    assert_eq!(read(&co, 60), None);
}

/// Records and intents do not accumulate (PD-640, PD-641): a mixed load of parallel commits
/// (drained or not), abandoned transactions and coordinators dying mid-commit, then one GC
/// pass past the liveness timeout leaves no record and no intent, and every acknowledged write
/// is visible.
#[test]
fn tc_txn_005_records_and_intents_do_not_accumulate() {
    let (mut co, clock, a, b) = manual_split(config(true));
    let mut acked = Vec::new();
    let points = [
        "txn.pc.after_staging",
        "txn.pc.implicitly_committed",
        "txn.pc.after_explicit_commit",
    ];
    for i in 0..30u8 {
        let (left, right) = (i, 50 + i);
        match i % 5 {
            0 | 1 => {
                commit_both(&co, &[left, right], i64::from(i)).unwrap();
                acked.push((left, right, i64::from(i)));
                if i % 2 == 0 {
                    co.resolve_deferred().unwrap();
                }
            }
            2 => {
                let mut txn = co.begin(opts());
                txn.put(&key(left), int(-1)).unwrap();
                txn.put(&key(right), int(-1)).unwrap();
                std::mem::forget(txn);
            }
            _ => {
                let point = points[usize::from(i) % points.len()];
                let _guard = install(Rc::new(CrashAt(point, std::cell::Cell::new(false))));
                let mut txn = co.begin(opts());
                txn.put(&key(left), int(-2)).unwrap();
                txn.put(&key(right), int(-2)).unwrap();
                let _ = txn.commit();
                // The coordinator's node died there: a fresh one takes over.
                co = split_coordinator(a.clone(), b.clone(), clock.clone(), config(true), 100);
            }
        }
        clock.advance(Duration::from_millis(50));
    }
    clock.advance(EXPIRE);
    let co = split_coordinator(a.clone(), b, clock, config(true), 7);
    let stats = co.collect_txn_records(Duration::ZERO).unwrap();
    assert_eq!(stats.errors, 0, "{stats:?}");
    assert_eq!(leftovers(&a), (0, 0), "{stats:?}");
    for (left, right, v) in acked {
        assert_eq!(read(&co, left), Some(v), "key {left}");
        assert_eq!(read(&co, right), Some(v), "key {right}");
    }
}

/// The lease floor at resolution (PD-502 open item, PD-642): a transaction committed on a node
/// whose clock is ahead has its intent resolved by the range's next leaseholder, whose clock
/// is behind the commit timestamp. The resolution command must carry a timestamp at or above
/// the version it writes (and leave the proposer's HLC above it): otherwise the applied
/// `max_ts` the replicas merge into their clocks, and the start of a lease transferred from this
/// node, stay below a version written under this lease (§8, §13.3). Fails without the HLC
/// update in `RangeRequest::Resolve`.
#[test]
fn pd_502_resolution_under_a_later_lease_keeps_the_version_below_the_proposer_clock() {
    let fs = Arc::new(SimFileSystem::new());
    let replica = open_replica(&fs).unwrap();
    // Node 1 (ahead by 400 ms) wrote the intent and committed (deferred resolution).
    let ahead = ManualClock::new(T0 + 400_000_000);
    let node1 = common::coordinator(replica.clone(), ahead, config(false), 1);
    let mut t = node1.begin(opts());
    t.put(&key(1), int(1)).unwrap();
    let intent = replica.reader().get_intent(&key(1)).unwrap().unwrap();
    let commit_ts = intent.meta.write_ts;
    std::mem::forget(t);
    // Node 2's evaluator of the range (the next leaseholder), its clock 400 ms behind.
    let behind = ManualClock::new(T0);
    let hlc = Arc::new(Hlc::new(behind));
    assert!(hlc.now() < commit_ts);
    let node2 = RangeEvaluator::new(replica.clone(), Arc::clone(&hlc), 1024);
    let req = RangeRequest::Resolve {
        keys: vec![key(1)],
        resolution: IntentResolution::Commit {
            txn_id: intent.meta.txn_id,
            epoch: intent.meta.epoch,
            commit_ts,
            ignored_seq_ranges: Vec::new(),
        },
        delete_record: None,
    };
    let resp = node2.evaluate(&req, &config(false)).unwrap();
    assert!(matches!(resp, RangeResponse::Done), "{resp:?}");
    let applied = replica.applied_state().max_ts;
    assert!(
        applied >= commit_ts,
        "resolution command at {applied:?} below the version it wrote at {commit_ts:?}"
    );
    assert!(hlc.now() > commit_ts, "{:?} {commit_ts:?}", hlc.now());
}
