// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Queues on a hot key (`txn/wait.rs` "Hot keys", PD-826, FR-TXN-008): a transaction that holds
//! locks does not join a long queue, one that holds none waits as long as it takes.

// Real threads wait for each other in real time (`disallowed_methods`: `thread::sleep`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::disallowed_methods
)]

mod common;

use std::{
    thread,
    time::{Duration, Instant},
};

use common::{as_int, int, key, system};
use rustegon_mvcc::VersionValue;
use rustegon_txn::{AbortReason, Priority, TxnConfig, TxnCoordinator, TxnError, TxnOptions};

const HOT: u8 = 0;

/// Waits until `n` transactions queue on the hot key.
fn queued(co: &TxnCoordinator, n: usize) {
    let start = Instant::now();
    while co.waiters(&key(HOT)).len() != n {
        assert!(start.elapsed() < Duration::from_secs(5), "no queue of {n}");
        thread::sleep(Duration::from_millis(1));
    }
}

/// A transaction that writes `own` (if any), then the hot key, and commits.
fn write_hot(
    co: &TxnCoordinator,
    own: Option<u8>,
    priority: Priority,
) -> thread::JoinHandle<Result<(), TxnError>> {
    let co = co.clone();
    thread::spawn(move || {
        let mut txn = co.begin(TxnOptions {
            priority,
            ..TxnOptions::default()
        });
        if let Some(own) = own {
            txn.put(&key(own), int(1))?;
        }
        txn.update(&key(HOT), |v| Some(VersionValue::Value(int(as_int(v) + 1))))?;
        txn.commit().map(|_| ())
    })
}

#[test]
fn pd_826_a_lock_holder_does_not_join_a_long_queue() {
    let co = system(TxnConfig::default());
    let ahead = u8::try_from(TxnConfig::default().max_waiters_ahead).unwrap();
    let mut holder = co.begin(TxnOptions::default());
    holder.put(&key(HOT), int(0)).unwrap();
    let mut waiting = Vec::new();
    for own in 1..=ahead {
        waiting.push(write_hot(&co, Some(own), Priority::Normal));
        queued(&co, usize::from(own));
    }
    // One more with a lock of its own: turned away at once, its key free again.
    let refused = write_hot(&co, Some(9), Priority::Normal).join().unwrap();
    assert!(
        matches!(
            refused,
            Err(TxnError::Aborted {
                reason: AbortReason::Conflict
            })
        ),
        "{refused:?}"
    );
    assert!(refused.unwrap_err().is_retryable());
    co.put_single_key(&key(9), &VersionValue::Value(int(5)))
        .unwrap();
    // Without a lock it waits, behind however many.
    for n in 1..=5 {
        waiting.push(write_hot(&co, None, Priority::Normal));
        queued(&co, usize::from(ahead) + n);
    }
    assert!(waiting.iter().all(|w| !w.is_finished()));
    holder.commit().unwrap();
    for (n, w) in waiting.into_iter().enumerate() {
        match w.join().unwrap() {
            // A write of the key it read meanwhile may restart a SERIALIZABLE transaction.
            Ok(()) | Err(TxnError::Conflict(_)) => {}
            // One with a lock that lost the race for the key queues again, now behind others.
            Err(TxnError::Aborted {
                reason: AbortReason::Conflict,
            }) if n < usize::from(ahead) => {}
            Err(e) => panic!("waiter {n}: {e:?}"),
        }
    }
}

/// A higher priority pushes the holder, however long the queue (§5.1).
#[test]
fn pd_826_a_higher_priority_is_not_turned_away() {
    let co = system(TxnConfig::default());
    let mut holder = co.begin(TxnOptions::default());
    holder.put(&key(HOT), int(0)).unwrap();
    let waiting: Vec<_> = (1..=TxnConfig::default().max_waiters_ahead)
        .map(|n| {
            let w = write_hot(&co, Some(u8::try_from(n).unwrap()), Priority::Normal);
            queued(&co, n);
            w
        })
        .collect();
    write_hot(&co, Some(9), Priority::High)
        .join()
        .unwrap()
        .unwrap();
    assert!(holder.commit().is_err(), "the holder was not pushed");
    for w in waiting {
        let _ = w.join().unwrap();
    }
}
