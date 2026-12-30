// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Buffered writes (`txn/buffer.rs`, ADR-056, PD-820 (e)): one command per statement and range,
//! and nothing a transaction or another one could tell them apart by.

// Real threads wait for each other in real time (`disallowed_methods`: `thread::sleep`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::disallowed_methods,
    clippy::needless_for_each
)]

mod common;

use std::{
    sync::{Arc, atomic::Ordering},
    thread,
    time::Duration,
};

use common::{as_int, int, key, manual, manual_split, routed_pair, system};
use rustegon_mvcc::Replica as _;
use rustegon_sim_api::{Clock, SystemClock};
use rustegon_txn::{Isolation, Txn, TxnConfig, TxnCoordinator, TxnError, TxnOptions};

fn buffered(co: &TxnCoordinator, isolation: Isolation) -> Txn {
    let mut txn = co.begin(TxnOptions::with_isolation(isolation));
    txn.buffer_writes();
    txn
}

const LEVELS: [Isolation; 3] = [
    Isolation::Serializable,
    Isolation::Snapshot,
    Isolation::ReadCommitted,
];

fn value(co: &TxnCoordinator, k: u8) -> i64 {
    as_int(co.get_latest(&key(k)).unwrap().as_ref())
}

/// The reason of it all: a statement of many writes that is its own transaction is one command
/// where it was one per key and a commit; inside a longer transaction, one and the commit.
#[test]
fn pd_820_a_statement_is_one_command_per_range() {
    let (co, _clock, a, b) = manual_split(TxnConfig::default());
    let at = || {
        (
            a.applied_state().applied_index,
            b.applied_state().applied_index,
        )
    };
    for isolation in LEVELS {
        let before = at();
        let mut txn = buffered(&co, isolation);
        for k in 0..40 {
            assert!(txn.get(&key(k)).unwrap().is_none() || isolation != LEVELS[0]);
            txn.put(&key(k), int(7)).unwrap();
        }
        assert_eq!(at(), before, "nothing is sent before the commit");
        txn.commit().unwrap();
        assert_eq!(at(), (before.0 + 1, before.1), "{isolation:?}");
        assert_eq!(value(&co, 39), 7);
    }
    // Flushed at the end of a statement: one command, then the commit.
    let before = at();
    let mut txn = buffered(&co, Isolation::Serializable);
    (0..40).for_each(|k| txn.put(&key(k), int(8)).unwrap());
    txn.flush_writes().unwrap();
    assert_eq!(at(), (before.0 + 1, before.1));
    assert!(a.reader().get_intent(&key(20)).unwrap().is_some());
    txn.commit().unwrap();
    assert_eq!(at(), (before.0 + 2, before.1));
    // Two ranges: intents, one command in each, then a parallel commit.
    let before = at();
    let mut txn = buffered(&co, Isolation::Serializable);
    (30..70).for_each(|k| txn.put(&key(k), int(9)).unwrap());
    txn.flush_writes().unwrap();
    assert_eq!(at(), (before.0 + 1, before.1 + 1));
    txn.commit().unwrap();
    assert!((30..70).all(|k| value(&co, k) == 9));
    assert_eq!(value(&co, 29), 8);
}

/// The transaction reads what it wrote, whichever way it asks, and a rolled back or dropped one
/// leaves nothing.
#[test]
fn pd_820_the_transaction_sees_its_buffered_writes() {
    for isolation in LEVELS {
        let (co, _clock) = manual(TxnConfig::default());
        co.put_single_key(&key(1), &rustegon_mvcc::VersionValue::Value(int(1)))
            .unwrap();
        let mut txn = buffered(&co, isolation);
        txn.put(&key(2), int(2)).unwrap();
        txn.delete(&key(1)).unwrap();
        assert_eq!(as_int(txn.get(&key(2)).unwrap().as_ref()), 2);
        assert_eq!(txn.get(&key(1)).unwrap(), None);
        let rows = txn.scan(&key(0), &key(9), 10).unwrap();
        assert_eq!(rows, vec![(key(2), int(2))]);
        let read = txn
            .update(&key(2), |v| {
                Some(rustegon_mvcc::VersionValue::Value(int(as_int(v) + 1)))
            })
            .unwrap();
        assert_eq!(as_int(read.as_ref()), 2);
        // Written again after it was sent.
        txn.put(&key(3), int(3)).unwrap();
        txn.put(&key(2), int(5)).unwrap();
        txn.commit().unwrap();
        assert_eq!([1, 2, 3].map(|k| value(&co, k)), [0, 5, 3]);

        let mut txn = buffered(&co, isolation);
        txn.put(&key(2), int(6)).unwrap();
        txn.rollback().unwrap();
        let mut txn = buffered(&co, isolation);
        txn.put(&key(2), int(6)).unwrap();
        drop(txn);
        assert_eq!(value(&co, 2), 5);
    }
}

/// A rollback to a savepoint drops the writes after it and only them, sent or not, and brings
/// back the value a key had at the savepoint.
#[test]
fn pd_820_savepoints_cut_the_buffer() {
    let (co, _clock) = manual(TxnConfig::default());
    for flush in [false, true] {
        let mut txn = buffered(&co, Isolation::Serializable);
        txn.put(&key(1), int(1)).unwrap();
        txn.put(&key(2), int(1)).unwrap();
        txn.savepoint("s").unwrap();
        txn.put(&key(2), int(2)).unwrap();
        txn.put(&key(3), int(2)).unwrap();
        if flush {
            txn.flush_writes().unwrap();
        }
        txn.rollback_to_savepoint("s").unwrap();
        assert_eq!(as_int(txn.get(&key(2)).unwrap().as_ref()), 1);
        assert_eq!(txn.get(&key(3)).unwrap(), None);
        txn.put(&key(4), int(4)).unwrap();
        txn.commit().unwrap();
        assert_eq!([1, 2, 3, 4].map(|k| value(&co, k)), [1, 1, 0, 4]);
        for k in 1..5 {
            co.put_single_key(&key(k), &rustegon_mvcc::VersionValue::Tombstone)
                .unwrap();
        }
    }
}

/// Another transaction that commits first between the read and the late write is caught as it
/// was when the write left at once: no lost update at SERIALIZABLE and SNAPSHOT.
#[test]
fn pd_820_a_commit_in_between_is_not_overwritten() {
    for isolation in [Isolation::Serializable, Isolation::Snapshot] {
        for flush in [false, true] {
            let (co, clock) = manual(TxnConfig::default());
            let mut txn = buffered(&co, isolation);
            let read = as_int(txn.get(&key(1)).unwrap().as_ref());
            txn.put(&key(1), int(read + 1)).unwrap();
            clock.advance(Duration::from_millis(1));
            co.put_single_key(&key(1), &rustegon_mvcc::VersionValue::Value(int(10)))
                .unwrap();
            let done = if flush { txn.flush_writes() } else { Ok(()) };
            let done = done.and_then(|()| txn.commit().map(|_| ()));
            assert!(
                matches!(done, Err(TxnError::Conflict(_))),
                "{isolation:?} flush {flush}: {done:?}"
            );
            // The retry of `TxnCoordinator::run` reads the new value.
            txn.restart().unwrap();
            let read = as_int(txn.get(&key(1)).unwrap().as_ref());
            txn.put(&key(1), int(read + 1)).unwrap();
            txn.commit().unwrap();
            assert_eq!(value(&co, 1), 11);
        }
    }
}

/// A commit timestamp that no longer fits a key (another transaction read it later) falls back
/// to intents, which move above the read; the reader's snapshot does not change.
#[test]
fn pd_820_a_commit_never_lands_below_a_served_read() {
    for isolation in LEVELS {
        let (co, clock) = manual(TxnConfig::default());
        let mut txn = buffered(&co, isolation);
        txn.put(&key(1), int(1)).unwrap();
        clock.advance(Duration::from_millis(5));
        let mut reader = co.begin(TxnOptions::default());
        assert_eq!(reader.get(&key(1)).unwrap(), None);
        let read_ts = reader.read_ts();
        let committed = txn.commit().unwrap().commit_ts;
        assert!(committed > read_ts, "{isolation:?}: {committed} {read_ts}");
        assert_eq!(reader.get(&key(1)).unwrap(), None);
        reader.commit().unwrap();
        assert_eq!(value(&co, 1), 1);
    }
}

/// A foreign intent is waited for, at the flush and at the commit.
#[test]
fn pd_820_foreign_intents_are_waited_for() {
    let co = system(TxnConfig::default());
    for flush in [false, true] {
        let mut holder = co.begin(TxnOptions::default());
        holder.put(&key(1), int(1)).unwrap();
        holder.put(&key(2), int(1)).unwrap();
        let waiter = {
            let co = co.clone();
            thread::spawn(move || {
                let mut txn = buffered(&co, Isolation::ReadCommitted);
                (0..5).for_each(|k| txn.put(&key(k), int(2)).unwrap());
                if flush {
                    txn.flush_writes().unwrap();
                }
                txn.commit().unwrap()
            })
        };
        thread::sleep(Duration::from_millis(100));
        assert!(!waiter.is_finished(), "wrote over a foreign intent");
        let first = holder.commit().unwrap().commit_ts;
        assert!(waiter.join().unwrap().commit_ts > first);
        assert!((0..5).all(|k| value(&co, k) == 2));
    }
}

/// Concurrent increments through buffered writes lose none.
#[test]
fn pd_820_concurrent_increments_are_all_kept() {
    let co = system(TxnConfig::default());
    let workers: Vec<_> = (0..4)
        .map(|w| {
            let co = co.clone();
            thread::spawn(move || {
                let options = TxnOptions::with_isolation(LEVELS[w % 2]);
                for _ in 0..50 {
                    co.run(&options, 1000, |txn| {
                        txn.buffer_writes();
                        for k in [1, 2] {
                            let n = as_int(txn.get(&key(k))?.as_ref());
                            txn.put(&key(k), int(n + 1))?;
                        }
                        Ok(())
                    })
                    .unwrap();
                }
            })
        })
        .collect();
    workers.into_iter().for_each(|w| w.join().unwrap());
    assert_eq!([value(&co, 1), value(&co, 2)], [200, 200]);
}

/// The write limits count buffered writes, a key once.
#[test]
fn pd_820_limits_count_the_buffer() {
    let config = TxnConfig {
        max_write_keys: 3,
        ..TxnConfig::default()
    };
    let (co, _clock) = manual(config);
    let mut txn = buffered(&co, Isolation::Serializable);
    (0..3).for_each(|k| txn.put(&key(k), int(1)).unwrap());
    txn.flush_writes().unwrap();
    (0..3).for_each(|k| txn.put(&key(k), int(2)).unwrap());
    let refused = txn.put(&key(3), int(1));
    assert!(
        matches!(refused, Err(TxnError::TooLarge { .. })),
        "{refused:?}"
    );
    assert_eq!(value(&co, 0), 0);
}

/// Across nodes the commands travel as they are; to a leaseholder of a version that does not
/// know them the writes go one by one, with the same result (rolling upgrade).
#[test]
fn pd_820_a_leaseholder_of_an_older_version_gets_single_writes() {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
    let (net, one, two) = routed_pair(&clock, &TxnConfig::default());
    let write = |from: u8, to: u8, v: i64| {
        let before = net.remote_requests.load(Ordering::Relaxed);
        let mut txn = buffered(&one, Isolation::Serializable);
        (from..to).for_each(|k| txn.put(&key(k), int(v)).unwrap());
        txn.commit().unwrap();
        for co in [&one, &two] {
            assert!((from..to).all(|k| value(co, k) == v), "{from}..{to}");
        }
        net.remote_requests.load(Ordering::Relaxed) - before
    };
    // Range B is node 2's. The reads above cross too, twenty for the keys of the other node.
    assert_eq!(write(60, 80, 1), 1 + 20);
    net.before_adr_056.store(true, Ordering::Relaxed);
    assert!(write(60, 80, 2) > 20 + 20);
    write(40, 60, 3);
    net.before_adr_056.store(false, Ordering::Relaxed);
    write(40, 60, 4);
}
