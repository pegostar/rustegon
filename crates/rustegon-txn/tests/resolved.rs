// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The resolved timestamp of change data capture (`TxnCoordinator::resolved_timestamp`,
//! FR-CDC-004, TC-CDC-004 engine part, PD-311): it never waits, never goes backwards, stays
//! below every intent that may still commit, and every later commit lands above it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::{rc::Rc, time::Duration};

use common::{int, key, manual, manual_split, split_coordinator};
use rustegon_mvcc::Replica as _;
use rustegon_sim_api::fault::{self, FaultAction, FaultHook};
use rustegon_txn::{TxnConfig, TxnError, TxnOptions};

#[test]
fn tc_cdc_004_resolved_stays_below_open_intents_and_later_commits_land_above() {
    let (coord, clock) = manual(TxnConfig::default());
    let r0 = coord.resolved_timestamp(Duration::ZERO).unwrap();
    // A holds an intent: the resolved timestamp stops just below it, without waiting.
    let mut a = coord.begin(TxnOptions::default());
    a.put(&key(1), int(1)).unwrap();
    clock.advance(Duration::from_millis(5));
    let r1 = coord.resolved_timestamp(Duration::ZERO).unwrap();
    assert!(r1 >= r0, "went backwards: {r1} < {r0}");
    // A fast-path write after the call lands above it.
    let fast = coord
        .put_single_key(&key(2), &rustegon_mvcc::VersionValue::Value(int(2)))
        .unwrap();
    assert!(fast > r1);
    clock.advance(Duration::from_millis(5));
    let r2 = coord.resolved_timestamp(Duration::ZERO).unwrap();
    assert!(r2 >= r1);
    let a_ts = a.commit().unwrap().commit_ts;
    assert!(a_ts > r2, "A committed at {a_ts}, not above resolved {r2}");
    // With A gone, the resolved timestamp moves past its commit.
    clock.advance(Duration::from_millis(5));
    let r3 = coord.resolved_timestamp(Duration::ZERO).unwrap();
    assert!(r3 >= a_ts && r3 >= fast);
}

#[test]
fn tc_cdc_004_resolved_lags_by_the_closed_target() {
    let (coord, clock) = manual(TxnConfig::default());
    clock.advance(Duration::from_secs(10));
    let lag = Duration::from_secs(3);
    let r = coord.resolved_timestamp(lag).unwrap();
    let now = coord.resolved_timestamp(Duration::ZERO).unwrap();
    let gap = now.wall - r.wall;
    assert!(
        (3_000_000_000..3_100_000_000).contains(&gap),
        "resolved {r} not 3 s behind {now}"
    );
    // A transaction that writes after the call commits above its T even if it read earlier.
    let mut t = coord.begin(TxnOptions::default());
    t.put(&key(9), int(9)).unwrap();
    assert!(t.commit().unwrap().commit_ts > r);
}

/// Per-range closed-timestamp bounds (TC-REP-006; PD-578 (a), PD-581): a range's bound stays
/// just below its smallest intent, whoever holds it; the index is built by a scan at the first
/// call, then follows the intents written and resolved through the evaluator; with no intent
/// left the bound is the timestamp asked for.
#[test]
fn tc_rep_006_range_bound_stays_below_the_smallest_intent_of_the_range() {
    let (coord, clock) = manual(TxnConfig::default());
    let range = coord.router().ranges()[0].local().cloned().unwrap();
    let intent_ts = |n: u8| {
        range
            .replica()
            .reader()
            .get_intent(&key(n))
            .unwrap()
            .unwrap()
            .meta
            .write_ts
    };
    let mut a = coord.begin(TxnOptions::default());
    a.put(&key(1), int(1)).unwrap();
    let wa = intent_ts(1);
    clock.advance(Duration::from_millis(5));
    let (b1, _) = range.closed_bound(coord.hlc().now()).unwrap();
    assert_eq!(b1, rustegon_mvcc::just_below(wa), "built by a scan");
    let mut b = coord.begin(TxnOptions::default());
    clock.advance(Duration::from_millis(5));
    b.put(&key(2), int(2)).unwrap();
    let wb = intent_ts(2);
    assert!(wb > wa);
    a.commit().unwrap();
    clock.advance(Duration::from_millis(5));
    let (b2, _) = range.closed_bound(coord.hlc().now()).unwrap();
    assert_eq!(b2, rustegon_mvcc::just_below(wb), "followed incrementally");
    b.commit().unwrap();
    clock.advance(Duration::from_millis(5));
    let t = coord.hlc().now();
    assert_eq!(range.closed_bound(t).unwrap().0, t);
}

/// PD-692 (a): an intent of a transaction whose coordinator died holds its range's bound only
/// until the publisher pushes its owner, once the intent is older than `txn.liveness_timeout`
/// (the record expired): the intent is resolved and the bound moves on. A live transaction's
/// intent of the same age is left alone (negative control: the push never aborts a live
/// owner).
#[test]
fn pd_692_publisher_pushes_the_owner_of_an_expired_orphan_intent() {
    let (co, clock, a, b) = manual_split(TxnConfig::default());
    let mut dead = co.begin(TxnOptions::default());
    dead.put(&key(1), int(9)).unwrap();
    std::mem::forget(dead);
    drop(co);
    // The node restarts: a new coordinator, the orphan's intent and PENDING record remain.
    let co = split_coordinator(a.clone(), b, clock.clone(), TxnConfig::default(), 2);
    let range = co.router().ranges()[0].local().cloned().unwrap();
    let intent = || a.reader().get_intent(&key(1)).unwrap();
    let w = intent().unwrap().meta.write_ts;
    let mut live = co.begin(TxnOptions::default());
    live.put(&key(2), int(1)).unwrap();
    let publish = |co: &rustegon_txn::TxnCoordinator| {
        for (id, published) in co.publish_closed_timestamps(Duration::ZERO, &|_| true) {
            published.unwrap_or_else(|e| panic!("range {id}: {e}"));
        }
    };
    // Within the liveness timeout nothing is pushed: the bound stays below the intent.
    clock.advance(Duration::from_secs(1));
    publish(&co);
    assert!(intent().is_some());
    assert_eq!(
        range.closed_bound(co.hlc().now()).unwrap().0,
        rustegon_mvcc::just_below(w)
    );
    // Past it the orphan is aborted and its intent resolved; the live one stays.
    clock.advance(TxnConfig::default().liveness_timeout + Duration::from_secs(1));
    publish(&co);
    assert!(
        intent().is_none(),
        "the orphan's intent still holds the bound"
    );
    assert!(
        a.reader().get_intent(&key(2)).unwrap().is_some(),
        "a live owner was pushed"
    );
    drop(live);
    clock.advance(Duration::from_millis(5));
    let t = co.hlc().now();
    assert_eq!(range.closed_bound(t).unwrap().0, t);
}

/// Fails the first step of a rollback's cleanup (this thread only).
struct CleanupFails;

impl FaultHook for CleanupFails {
    fn hit(&self, point: &'static str, _node: u64) -> FaultAction {
        if point == "txn.rollback.before_range" {
            FaultAction::Crash
        } else {
            FaultAction::Continue
        }
    }
}

/// PD-825: a transaction aborted on a node that lives on, whose cleanup failed (a write past its
/// deadline on a busy range), stays registered as aborted. Nobody finishes it any more, so the
/// publisher and the record GC must: skipped as "alive", its intent held every change stream
/// until something happened to read the key.
#[test]
fn pd_825_an_aborted_transaction_whose_cleanup_failed_does_not_hold_the_bound() {
    let (co, clock, a, _b) = manual_split(TxnConfig::default());
    let range = co.router().ranges()[0].local().cloned().unwrap();
    let intent = |k| a.reader().get_intent(&key(k)).unwrap();
    let abort_without_cleanup = |k| {
        let mut txn = co.begin(TxnOptions::default());
        txn.put(&key(k), int(9)).unwrap();
        let guard = fault::install(Rc::new(CleanupFails));
        let _ = txn.rollback();
        drop(guard);
        assert!(intent(k).is_some(), "the cleanup did not fail");
    };
    abort_without_cleanup(1);
    clock.advance(TxnConfig::default().liveness_timeout + Duration::from_secs(1));
    for (id, published) in co.publish_closed_timestamps(Duration::ZERO, &|_| true) {
        published.unwrap_or_else(|e| panic!("range {id}: {e}"));
    }
    assert!(intent(1).is_none(), "the aborted intent holds the bound");
    clock.advance(Duration::from_millis(5));
    let t = co.hlc().now();
    assert_eq!(range.closed_bound(t).unwrap().0, t);

    // The record GC finishes such a transaction too: its record goes with its intent.
    abort_without_cleanup(2);
    clock.advance(Duration::from_secs(3600));
    co.collect_txn_records(Duration::ZERO).unwrap();
    assert!(intent(2).is_none());
    let stats = co.collect_txn_records(Duration::ZERO).unwrap();
    assert_eq!(stats.records_seen, 0, "{stats:?}");
}

/// The coordinator stops, without the node dying, at a point of a parallel commit.
struct CommitFails(&'static str);

impl FaultHook for CommitFails {
    fn hit(&self, point: &'static str, _node: u64) -> FaultAction {
        if point == self.0 {
            FaultAction::Crash
        } else {
            FaultAction::Continue
        }
    }
}

/// PD-825 (2), (3): a commit of unknown outcome on a node that lives on is settled by the
/// closed-timestamp publisher once its record expired, with the outcome the log says: aborted
/// if it was never staged, committed if it was. Until then nobody touches its intents. Before,
/// they held every change stream, and a fence (backup, PITR) failed, until the node restarted.
#[test]
fn pd_825_a_commit_of_unknown_outcome_is_settled_by_what_the_log_says() {
    for (point, committed) in [
        ("txn.pc.before_staging", false),
        ("txn.pc.after_staging", true),
    ] {
        let (co, clock, a, b) = manual_split(TxnConfig::default());
        let (low, high) = (key(1), [common::split_key(), key(1)].concat());
        let intents = || {
            let of = |r: &rustegon_cluster::LocalReplica, k: &[u8]| {
                usize::from(r.reader().get_intent(k).unwrap().is_some())
            };
            of(&a, &low) + of(&b, &high)
        };
        let publish = || {
            for (id, published) in co.publish_closed_timestamps(Duration::ZERO, &|_| true) {
                published.unwrap_or_else(|e| panic!("range {id}: {e}"));
            }
        };
        let mut txn = co.begin(TxnOptions::default());
        txn.put(&low, int(7)).unwrap();
        txn.put(&high, int(7)).unwrap();
        let guard = fault::install(Rc::new(CommitFails(point)));
        let outcome = txn.commit();
        drop(guard);
        assert!(
            matches!(outcome, Err(TxnError::CommitOutcomeUnknown(_))),
            "{point}: {outcome:?}"
        );
        drop(txn);
        publish();
        publish();
        assert_eq!(intents(), 2, "{point}: touched while the record is fresh");

        clock.advance(TxnConfig::default().liveness_timeout + Duration::from_secs(1));
        // One round settles the transaction, the next pushes what it left.
        publish();
        publish();
        assert_eq!(intents(), 0, "{point}: the intents hold the bound");
        clock.advance(Duration::from_millis(5));
        let t = co.hlc().now();
        for range in co.router().ranges() {
            assert_eq!(range.local().unwrap().closed_bound(t).unwrap().0, t);
        }
        co.close_timestamp(Duration::ZERO, &|| false).unwrap();
        let mut read = co.begin(TxnOptions::default());
        for k in [&low, &high] {
            assert_eq!(read.get(k).unwrap().is_some(), committed, "{point}");
        }
    }
}

/// PD-825 (3): a transaction whose cleanup failed leaves the registry too, through the record GC
/// (a single node publishes no closed timestamps).
#[test]
fn pd_825_a_failed_cleanup_leaves_the_registry() {
    let (co, clock, _a, _b) = manual_split(TxnConfig::default());
    let mut txn = co.begin(TxnOptions::default());
    txn.put(&key(1), int(9)).unwrap();
    let guard = fault::install(Rc::new(CleanupFails));
    let _ = txn.rollback();
    drop(guard);
    drop(txn);
    assert_eq!(co.live_transactions(), 1);
    clock.advance(TxnConfig::default().liveness_timeout + Duration::from_secs(1));
    co.collect_txn_records(Duration::ZERO).unwrap();
    assert_eq!(co.live_transactions(), 0);
}
