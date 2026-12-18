// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! TC-TXN-007 (savepoints) and TC-TXN-008 (limits and timeouts) on a transaction that spans two
//! ranges served by different nodes (M6 exit; transaction-management.md §9, §11, §13.5;
//! FR-TXN-007, FR-TXN-008). The transaction is coordinated on node 2 (`common::routed_pair`):
//! its writes to range 3 are range requests evaluated by node 1, those to range 4 stay local,
//! as on a gateway of a split store. The single-range versions are in `isolation.rs` and
//! `limits.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use common::{ManualClock, T0, as_int, int, routed_pair, split_key};
use rustegon_mvcc::VersionValue;
use rustegon_sim_api::Clock;
use rustegon_txn::{AbortReason, TxnConfig, TxnError, TxnOptions};

/// A key of range 3 (node 1).
fn low(n: u8) -> Vec<u8> {
    vec![0x03, b'a', b'/', n]
}

/// A key of range 4 (node 2).
fn high(n: u8) -> Vec<u8> {
    let mut k = split_key();
    k.extend([b'/', n]);
    k
}

fn code(e: &TxnError) -> u16 {
    e.code().code()
}

fn reason(e: &TxnError) -> Option<AbortReason> {
    match e {
        TxnError::Aborted { reason } => Some(*reason),
        _ => None,
    }
}

#[test]
fn tc_txn_007_savepoints_across_ranges_of_two_nodes() {
    let clock: Arc<dyn Clock> = ManualClock::new(T0);
    let (net, one, two) = routed_pair(&clock, &TxnConfig::default());
    let before = net.remote_requests.load(Ordering::Relaxed);
    let mut t = two.begin(TxnOptions::default());
    t.put(&low(1), int(1)).unwrap();
    t.savepoint("s1").unwrap();
    t.put(&low(1), int(2)).unwrap();
    t.put(&high(1), int(1)).unwrap();
    t.savepoint("s2").unwrap();
    t.put(&low(2), int(1)).unwrap();
    t.put(&high(2), int(1)).unwrap();
    t.rollback_to_savepoint("s1").unwrap();
    // Both ranges are back at s1: the remote rewrite and every later write are gone.
    assert_eq!(as_int(t.get(&low(1)).unwrap().as_ref()), 1);
    for k in [high(1), low(2), high(2)] {
        assert_eq!(t.get(&k).unwrap(), None, "{k:?}");
    }
    assert_eq!(code(&t.rollback_to_savepoint("s2").unwrap_err()), 1001);
    t.put(&high(3), int(3)).unwrap();
    t.savepoint("s3").unwrap();
    t.put(&low(3), int(3)).unwrap();
    t.release_savepoint("s3").unwrap();
    t.commit().unwrap();
    assert!(
        net.remote_requests.load(Ordering::Relaxed) > before,
        "range 3 was written through node 1"
    );
    for co in [&one, &two] {
        assert_eq!(as_int(co.get_latest(&low(1)).unwrap().as_ref()), 1);
        assert_eq!(as_int(co.get_latest(&high(3)).unwrap().as_ref()), 3);
        assert_eq!(as_int(co.get_latest(&low(3)).unwrap().as_ref()), 3);
        for k in [high(1), low(2), high(2)] {
            assert_eq!(co.get_latest(&k).unwrap(), None, "{k:?} leaked");
        }
    }
    assert_eq!(two.live_transactions(), 0);
}

#[test]
fn tc_txn_008_max_duration_across_ranges_of_two_nodes() {
    let config = TxnConfig {
        max_duration: Duration::from_secs(10),
        liveness_timeout: Duration::from_secs(600),
        ..TxnConfig::default()
    };
    let clock = ManualClock::new(T0);
    let dyn_clock: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
    let (_net, one, two) = routed_pair(&dyn_clock, &config);
    let mut t = two.begin(TxnOptions::default());
    t.put(&low(1), int(1)).unwrap();
    t.put(&high(1), int(1)).unwrap();
    clock.advance(Duration::from_secs(11));
    let e = t.get(&low(1)).unwrap_err();
    assert_eq!(code(&e), 2003, "{e}");
    assert!(!e.is_retryable());
    let e = t.commit().unwrap_err();
    assert_eq!(code(&e), 2002);
    assert_eq!(reason(&e), Some(AbortReason::MaxDuration));
    // Its intents are gone on both nodes: writers there do not wait.
    one.put_single_key(&low(1), &VersionValue::Value(int(2)))
        .unwrap();
    two.put_single_key(&high(1), &VersionValue::Value(int(2)))
        .unwrap();
    for (co, k) in [(&one, low(1)), (&two, high(1))] {
        assert_eq!(as_int(co.get_latest(&k).unwrap().as_ref()), 2);
    }
    assert_eq!(two.live_transactions(), 0);
}

#[test]
fn tc_txn_008_write_set_across_ranges_of_two_nodes() {
    let config = TxnConfig {
        max_write_keys: 3,
        ..TxnConfig::default()
    };
    let clock: Arc<dyn Clock> = ManualClock::new(T0);
    let (_net, one, two) = routed_pair(&clock, &config);
    let mut t = two.begin(TxnOptions::default());
    // The write set counts keys of both ranges together.
    t.put(&low(1), int(1)).unwrap();
    t.put(&high(1), int(1)).unwrap();
    t.put(&low(2), int(1)).unwrap();
    t.put(&high(1), int(2)).unwrap();
    let e = t.put(&high(2), int(1)).unwrap_err();
    assert_eq!(code(&e), 2004, "{e}");
    assert!(!e.is_retryable());
    assert_eq!(
        reason(&t.get(&low(1)).unwrap_err()),
        Some(AbortReason::TooLarge)
    );
    for co in [&one, &two] {
        for k in [low(1), high(1), low(2), high(2)] {
            assert_eq!(co.get_latest(&k).unwrap(), None, "{k:?} leaked");
        }
    }
    assert_eq!(two.live_transactions(), 0);
}
