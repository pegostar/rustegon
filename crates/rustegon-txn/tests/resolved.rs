// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The resolved timestamp of change data capture (`TxnCoordinator::resolved_timestamp`,
//! FR-CDC-004, TC-CDC-004 engine part, PD-311): it never waits, never goes backwards, stays
//! below every intent that may still commit, and every later commit lands above it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use common::{int, key, manual};
use rustegon_txn::{TxnConfig, TxnOptions};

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
