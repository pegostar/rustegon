// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Range-scoped evaluation (FR-TXN-001; transaction-management.md §13 "M6: range-scoped
//! evaluation", PD-441, PD-444): one coordinator over two ranges of one store (the
//! `open_split` fixture: ranges 3 and 4, split at `key(50)`). Reads and scans cross ranges at
//! one snapshot, a read refresh covers the non-anchor range, pushes find holders through the
//! node's shared registry, and an orphan's record is handled in its anchor's range. Commits
//! writing in two ranges: `tests/parallel_commit.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;

use common::{as_int, int, key, manual_split, split_coordinator};
use rustegon_mvcc::{Replica, VersionValue};
use rustegon_txn::{
    AbortReason, Isolation, OrphanStatus, Priority, TxnConfig, TxnError, TxnOptions,
};

fn serializable() -> TxnOptions {
    TxnOptions::with_isolation(Isolation::Serializable)
}

fn high() -> TxnOptions {
    TxnOptions {
        priority: Priority::High,
        ..serializable()
    }
}

fn put(co: &rustegon_txn::TxnCoordinator, n: u8, v: i64) {
    co.put_single_key(&key(n), &VersionValue::Value(int(v)))
        .unwrap();
}

#[test]
fn fr_txn_001_reads_and_scans_across_two_ranges_at_one_snapshot() {
    let (co, _clock, _a, _b) = manual_split(TxnConfig::default());
    for (n, v) in [(10, 1), (20, 2), (60, 6), (70, 7)] {
        put(&co, n, v);
    }
    let mut t1 = co.begin(serializable());
    // Written after T1's snapshot, in both ranges.
    put(&co, 20, 20);
    put(&co, 60, 60);
    put(&co, 65, 65);

    let rows = t1.scan(&key(0), &key(99), usize::MAX).unwrap();
    let got: Vec<(u8, i64)> = rows.iter().map(|(k, v)| (k[2], as_int(Some(v)))).collect();
    assert_eq!(got, [(10, 1), (20, 2), (60, 6), (70, 7)]);
    // A limit cut across the boundary keeps key order.
    let rows = t1.scan(&key(15), &key(99), 2).unwrap();
    assert_eq!(rows.iter().map(|(k, _)| k[2]).collect::<Vec<_>>(), [20, 60]);
    assert_eq!(as_int(t1.get(&key(60)).unwrap().as_ref()), 6);
    assert_eq!(as_int(t1.get(&key(10)).unwrap().as_ref()), 1);
    t1.commit().unwrap();

    // A transaction writing only in the second range commits in one phase there.
    let mut t2 = co.begin(serializable());
    t2.put(&key(80), int(8)).unwrap();
    t2.put(&key(90), int(9)).unwrap();
    t2.commit().unwrap();
    assert_eq!(as_int(co.get_latest(&key(80)).unwrap().as_ref()), 8);
    assert_eq!(as_int(co.get_latest(&key(65)).unwrap().as_ref()), 65);
}

#[test]
fn fr_txn_001_refresh_covers_the_non_anchor_range() {
    let (co, _clock, _a, _b) = manual_split(TxnConfig::default());
    put(&co, 60, 6);
    put(&co, 61, 6);

    // Control: T1 reads in range B, writes in range A above a later read (its timestamp
    // moves), and commits after refreshing range B.
    let mut t1 = co.begin(serializable());
    t1.get(&key(61)).unwrap();
    co.get_latest(&key(10)).unwrap();
    t1.put(&key(10), int(1)).unwrap();
    assert!(t1.write_ts() > t1.read_ts());
    t1.commit().unwrap();

    // Same, with a write to the key read in range B committed in between: refresh fails.
    let mut t1 = co.begin(serializable());
    assert_eq!(as_int(t1.get(&key(60)).unwrap().as_ref()), 6);
    let mut t2 = co.begin(serializable());
    t2.put(&key(60), int(66)).unwrap();
    t2.commit().unwrap();
    co.get_latest(&key(11)).unwrap();
    t1.put(&key(11), int(1)).unwrap();
    let err = t1.commit().unwrap_err();
    assert!(matches!(err, TxnError::Conflict(_)), "{err}");
    assert_eq!(err.code().code(), 2001);
    t1.rollback().unwrap();
    assert_eq!(co.get_latest(&key(11)).unwrap(), None);
}

#[test]
fn fr_txn_001_intent_in_second_range_is_pushed_through_the_shared_registry() {
    let (co, _clock, _a, _b) = manual_split(TxnConfig::default());
    put(&co, 60, 6);
    // T1 anchors in range A and also holds an intent in range B.
    let mut t1 = co.begin(serializable());
    t1.put(&key(10), int(1)).unwrap();
    t1.put(&key(60), int(61)).unwrap();

    // A higher-priority reader of the range-B intent pushes T1's timestamp and reads past it.
    let mut reader = co.begin(high());
    assert_eq!(as_int(reader.get(&key(60)).unwrap().as_ref()), 6);
    reader.commit().unwrap();
    assert!(t1.write_ts() > t1.read_ts());

    // A higher-priority writer aborts T1 (found in the registry from range B) and commits.
    let mut writer = co.begin(high());
    writer.put(&key(60), int(62)).unwrap();
    writer.commit().unwrap();
    assert_eq!(as_int(co.get_latest(&key(60)).unwrap().as_ref()), 62);
    assert!(matches!(
        t1.get(&key(10)),
        Err(TxnError::Aborted {
            reason: AbortReason::Conflict
        })
    ));
    assert_eq!(co.get_latest(&key(10)).unwrap(), None);
    assert_eq!(co.live_transactions(), 0);
}

#[test]
fn fr_txn_001_orphan_record_in_anchor_range_aborts_intent_in_other_range() {
    let config = TxnConfig::default();
    let liveness = config.liveness_timeout;
    let (co, clock, a, b) = manual_split(config.clone());
    let mut t1 = co.begin(serializable());
    t1.put(&key(10), int(1)).unwrap();
    t1.put(&key(60), int(1)).unwrap();
    let id = t1.id();
    // Its coordinator "dies": no rollback runs, and a new coordinator (empty registry) takes
    // over the same replicas once T1's heartbeat has expired.
    std::mem::forget(t1);
    drop(co);
    clock.advance(liveness * 2);
    let a: Arc<dyn Replica> = a;
    let b: Arc<dyn Replica> = b;
    let co = split_coordinator(Arc::clone(&a), Arc::clone(&b), clock, config, 2);

    // The intent in range B is resolved through the expired record in range A.
    let mut t2 = co.begin(serializable());
    t2.put(&key(60), int(2)).unwrap();
    t2.commit().unwrap();
    assert_eq!(as_int(co.get_latest(&key(60)).unwrap().as_ref()), 2);
    assert_eq!(co.orphan_status(&id).unwrap(), Some(OrphanStatus::Aborted));
    // Its anchor intent resolves as aborted too.
    assert_eq!(co.get_latest(&key(10)).unwrap(), None);
    assert!(a.reader().get_intent(&key(10)).unwrap().is_none());
}
