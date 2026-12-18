// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Commit deadlines of schema leases (ADR-046 point 2, PD-747): a read-write commit whose
//! timestamp is not below a deadline cell is refused as a restartable conflict and writes
//! nothing, in a one-phase commit and in a parallel commit over two ranges.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;

use common::{as_int, int, key, manual, manual_split, split_key};
use rustegon_mvcc::Timestamp;
use rustegon_txn::{
    CommitDeadline, SCHEMA_LEASE, SchemaLeaseCache, TxnConfig, TxnCoordinator, TxnOptions,
};

fn key_b(n: u8) -> Vec<u8> {
    let mut k = split_key();
    k.push(n);
    k
}

fn after(ts: Timestamp) -> Timestamp {
    Timestamp::new(ts.wall + 3_600_000_000_000, 0)
}

/// Writes `keys` under a deadline at the transaction's write timestamp (`at_ts`) or an hour
/// above it, and returns whether the commit went through.
fn commit_under_deadline(co: &TxnCoordinator, keys: &[Vec<u8>], at_ts: bool) -> bool {
    let mut t = co.begin(TxnOptions::default());
    for k in keys {
        t.put(k, int(7)).unwrap();
    }
    let ts = t.write_ts();
    t.add_commit_deadline(Arc::new(CommitDeadline::new(if at_ts {
        ts
    } else {
        after(ts)
    })));
    match t.commit() {
        Ok(_) => true,
        Err(e) => {
            assert!(e.is_retryable(), "{e}");
            assert_eq!(e.code().code(), 2001, "{e}");
            assert!(e.to_string().contains("schema lease"), "{e}");
            false
        }
    }
}

#[test]
fn pd_747_one_phase_commit_at_its_deadline_is_refused_and_writes_nothing() {
    let (co, _clock) = manual(TxnConfig::default());
    assert!(!commit_under_deadline(&co, &[key(1)], true));
    assert!(co.get_latest(&key(1)).unwrap().is_none());
    assert!(commit_under_deadline(&co, &[key(1)], false));
    assert_eq!(as_int(co.get_latest(&key(1)).unwrap().as_ref()), 7);
}

#[test]
fn pd_747_parallel_commit_at_its_deadline_is_refused_and_writes_nothing() {
    let (co, _clock, _a, _b) = manual_split(TxnConfig::default());
    let keys = [key(1), key_b(1)];
    assert!(!commit_under_deadline(&co, &keys, true));
    for k in &keys {
        assert!(co.get_latest(k).unwrap().is_none());
    }
    assert!(commit_under_deadline(&co, &keys, false));
    for k in &keys {
        assert_eq!(as_int(co.get_latest(k).unwrap().as_ref()), 7);
    }
    assert_eq!(co.live_transactions(), 0);
}

/// A deadline lowered after the transaction took it (a drain) still refuses the commit: the
/// cell is read when the commit timestamp is fixed.
#[test]
fn pd_747_deadline_lowered_by_a_drain_after_the_lease_was_taken_refuses_the_commit() {
    let (co, _clock) = manual(TxnConfig::default());
    let mut t = co.begin(TxnOptions::default());
    let cell = Arc::new(CommitDeadline::new(after(t.write_ts())));
    t.add_commit_deadline(Arc::clone(&cell));
    t.put(&key(2), int(1)).unwrap();
    cell.lower(t.read_ts());
    let e = t.commit().unwrap_err();
    assert!(e.is_retryable(), "{e}");
    // Rolled back: its intent goes with it (a live restartable transaction keeps it as a lock).
    drop(t);
    assert!(co.get_latest(&key(2)).unwrap().is_none());
}

struct Recorder {
    seen: std::sync::Mutex<Vec<(Vec<Vec<u8>>, Timestamp)>>,
}

impl rustegon_txn::DrainPeers for Recorder {
    fn drain_peers(&self, keys: &[Vec<u8>], commit_ts: Timestamp, _lease: std::time::Duration) {
        self.seen.lock().unwrap().push((keys.to_vec(), commit_ts));
    }
}

fn leases(co: &TxnCoordinator) -> (Arc<SchemaLeaseCache>, Arc<Recorder>) {
    let cache = Arc::new(SchemaLeaseCache::new(
        vec![key(3)],
        SCHEMA_LEASE,
        Arc::clone(co.hlc()),
        Arc::new(rustegon_sim_api::SystemClock::new()),
    ));
    let peers = Arc::new(Recorder {
        seen: std::sync::Mutex::new(Vec::new()),
    });
    cache.set_peers(peers.clone());
    co.set_schema_leases(Arc::clone(&cache));
    (cache, peers)
}

fn schema_key() -> Vec<u8> {
    let mut k = key(3);
    k.push(9);
    k
}

/// ADR-046 point 4: the drain runs after a commit that wrote under the prefixes, with exactly
/// those keys and the commit timestamp, and not after other commits or refused ones.
#[test]
fn pd_747_drain_runs_after_commits_that_wrote_schema_keys_only() {
    let (co, _clock) = manual(TxnConfig::default());
    let (_cache, peers) = leases(&co);
    let mut t = co.begin(TxnOptions::default());
    t.put(&schema_key(), int(1)).unwrap();
    t.put(&key(4), int(1)).unwrap();
    let info = t.commit().unwrap();
    let mut t = co.begin(TxnOptions::default());
    t.put(&key(4), int(2)).unwrap();
    t.commit().unwrap();
    let mut t = co.begin(TxnOptions::default());
    t.put(&schema_key(), int(2)).unwrap();
    t.add_commit_deadline(Arc::new(CommitDeadline::new(t.read_ts())));
    t.commit().unwrap_err();
    drop(t);
    let seen = peers.seen.lock().unwrap();
    assert_eq!(*seen, vec![(vec![schema_key()], info.commit_ts)]);
}

/// ADR-046 point 2: a leased read fills the cache, the next transaction is served from it
/// with the cell as its deadline; a change drains it, after which a snapshot older than the
/// change cannot bring the old value back, and a newer one reads the new value.
#[test]
fn pd_747_leased_reads_fill_serve_and_follow_a_drained_change() {
    let (co, _clock) = manual(TxnConfig::default());
    let (cache, _peers) = leases(&co);
    let mut t = co.begin(TxnOptions::default());
    t.put(&schema_key(), int(1)).unwrap();
    t.commit().unwrap();
    let mut t = co.begin(TxnOptions::default());
    assert_eq!(as_int(t.leased_get(&schema_key()).unwrap().as_ref()), 1);
    t.commit().unwrap();
    assert_eq!(cache.len(), (1, 0));
    // An old snapshot, opened before the change.
    let mut old = co.begin(TxnOptions::default());
    let mut t = co.begin(TxnOptions::default());
    assert_eq!(as_int(t.leased_get(&schema_key()).unwrap().as_ref()), 1);
    t.put(&key(5), int(1)).unwrap();
    t.commit().unwrap();
    let mut ddl = co.begin(TxnOptions::default());
    // A transaction that writes under the prefixes reads in the transaction.
    ddl.put(&schema_key(), int(2)).unwrap();
    assert_eq!(as_int(ddl.leased_get(&schema_key()).unwrap().as_ref()), 2);
    let changed = ddl.commit().unwrap().commit_ts;
    assert_eq!(cache.len(), (0, 0), "drained");
    // The old snapshot reads its own version in the transaction and fills nothing.
    assert_eq!(as_int(old.leased_get(&schema_key()).unwrap().as_ref()), 1);
    assert!(cache.lookup_get(&schema_key(), changed).is_none());
    drop(old);
    let mut t = co.begin(TxnOptions::default());
    assert!(t.read_ts() > changed);
    assert_eq!(as_int(t.leased_get(&schema_key()).unwrap().as_ref()), 2);
    assert_eq!(
        cache
            .lookup_get(&schema_key(), t.read_ts())
            .unwrap()
            .0
            .map(|b| b.to_vec()),
        Some(int(2).to_vec())
    );
}
