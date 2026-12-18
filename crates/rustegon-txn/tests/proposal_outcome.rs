// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The before/after-append boundary of a proposal at the transaction layer (PD-610, PD-611;
//! transaction-management.md §1, protocol.md §7): a write or commit the replica refused
//! **before** appending it to the log ([`ReplicaError::Unproposed`]) never happened and
//! reaches the caller as the retryable `RGN-3001`; a failure **after** the append (a
//! `NotLeader` of the wait, an unknown outcome) stays `RGN-2006`, because retrying a commit
//! that did happen would apply a non-idempotent write twice.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use common::{ManualClock, T0, as_int, coordinator, int, key, open_replica};
use rustegon_cluster::LocalReplica;
use rustegon_common::{Error, ErrorCode};
use rustegon_mvcc::{
    GcThreshold, RangeAppliedState, Replica, ReplicaCommand, ReplicaError, VersionValue,
};
use rustegon_sim::SimFileSystem;
use rustegon_storage::LsmEngine;
use rustegon_txn::{Isolation, TxnConfig, TxnCoordinator, TxnError, TxnOptions};

/// How the next proposals fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fail {
    /// They succeed.
    No,
    /// Refused before the append: nothing is proposed (the right range of a split before its
    /// election, `RaftReplica::propose`'s first half).
    BeforeAppend,
    /// Logged and applied, then reported as dropped by a leader change (the wait's
    /// `NotLeader`): the proposer cannot tell it from a command that was lost.
    AfterAppendNotLeader,
    /// Logged and applied, then the deadline passed before the outcome was known.
    AfterAppendUnknown,
}

/// A local replica whose proposals fail as configured.
struct Failing {
    inner: Arc<LocalReplica>,
    fail: Mutex<Fail>,
}

impl Failing {
    fn fail(&self, how: Fail) {
        *self.fail.lock().unwrap() = how;
    }

    fn outcome(
        &self,
        propose: impl FnOnce() -> Result<RangeAppliedState, ReplicaError>,
    ) -> Result<RangeAppliedState, ReplicaError> {
        let range_id = self.inner.range_id();
        match *self.fail.lock().unwrap() {
            Fail::No => propose(),
            Fail::BeforeAppend => Err(ReplicaError::Unproposed {
                range_id,
                leader: None,
            }),
            Fail::AfterAppendNotLeader => {
                propose()?;
                Err(ReplicaError::NotLeader {
                    range_id,
                    leader: None,
                })
            }
            Fail::AfterAppendUnknown => {
                propose()?;
                Err(ReplicaError::Log(Error::new(
                    ErrorCode::Unavailable,
                    "no outcome before the deadline",
                )))
            }
        }
    }
}

impl Replica for Failing {
    fn range_id(&self) -> u64 {
        self.inner.range_id()
    }
    fn engine(&self) -> &LsmEngine {
        self.inner.engine()
    }
    fn gc_threshold(&self) -> Option<&GcThreshold> {
        self.inner.gc_threshold()
    }
    fn propose(
        &self,
        cmd: ReplicaCommand,
        deadline: Option<Duration>,
    ) -> Result<RangeAppliedState, ReplicaError> {
        self.outcome(|| self.inner.propose(cmd, deadline))
    }
    fn propose_deferred(
        &self,
        cmd: ReplicaCommand,
        deadline: Option<Duration>,
    ) -> Result<RangeAppliedState, ReplicaError> {
        self.outcome(|| self.inner.propose_deferred(cmd, deadline))
    }
    fn propose_unsynced(
        &self,
        cmd: ReplicaCommand,
        deadline: Option<Duration>,
    ) -> Result<RangeAppliedState, ReplicaError> {
        self.outcome(|| self.inner.propose_unsynced(cmd, deadline))
    }
    fn sync_through(&self, index: u64) -> Result<(), ReplicaError> {
        self.inner.sync_through(index)
    }
    fn unsynced_index(&self) -> Option<u64> {
        self.inner.unsynced_index()
    }
    fn applied_state(&self) -> RangeAppliedState {
        self.inner.applied_state()
    }
}

fn fixture() -> (TxnCoordinator, Arc<Failing>) {
    let fs = Arc::new(SimFileSystem::new());
    let replica = Arc::new(Failing {
        inner: open_replica(&fs).unwrap(),
        fail: Mutex::new(Fail::No),
    });
    let clock = ManualClock::new(T0);
    let co = coordinator(replica.clone(), clock, TxnConfig::default(), 1);
    (co, replica)
}

fn read(co: &TxnCoordinator, n: u8) -> i64 {
    let mut t = co.begin(TxnOptions::with_isolation(Isolation::Serializable));
    let v = as_int(t.get(&key(n)).unwrap().as_ref());
    t.commit().unwrap();
    v
}

fn assert_retryable_refusal(e: &TxnError) {
    assert!(
        matches!(e, TxnError::Replica(ReplicaError::NotLeader { .. })),
        "{e:?}"
    );
    assert_eq!(e.code(), ErrorCode::NotLeaseholder, "{e}");
    assert!(e.is_retryable(), "{e}");
}

fn assert_outcome_unknown(e: &TxnError) {
    assert!(matches!(e, TxnError::CommitOutcomeUnknown(_)), "{e:?}");
    assert_eq!(e.code(), ErrorCode::CommitOutcomeUnknown, "{e}");
    assert!(!e.is_retryable(), "{e}");
}

/// PD-610: a single-key write and a transaction's write and commit refused before the append
/// answer the retryable `RGN-3001` (before the fix: `RGN-2006` for the single-key write and
/// the commit), nothing is written, and the same operations succeed once the replica takes
/// proposals again.
#[test]
fn tc_txn_unproposed_writes_and_commits_are_retryable_refusals() {
    let (co, replica) = fixture();
    replica.fail(Fail::BeforeAppend);
    let e = co
        .put_single_key(&key(1), &VersionValue::Value(int(1)))
        .unwrap_err();
    assert_retryable_refusal(&e);
    // A transaction's first write (intent and record).
    let mut t = co.begin(TxnOptions::with_isolation(Isolation::Serializable));
    let e = t.put(&key(2), int(2)).unwrap_err();
    assert_retryable_refusal(&e);
    replica.fail(Fail::No);
    drop(t);
    // A one-phase commit refused before the append; the transaction is still pending, and
    // rolled back as after any refusal.
    let mut t = co.begin(TxnOptions::with_isolation(Isolation::Serializable));
    t.put(&key(3), int(3)).unwrap();
    replica.fail(Fail::BeforeAppend);
    let e = t.commit().unwrap_err();
    assert_retryable_refusal(&e);
    replica.fail(Fail::No);
    drop(t);
    assert_eq!((read(&co, 1), read(&co, 2), read(&co, 3)), (0, 0, 0));
    // The retries the refusal invites succeed.
    co.put_single_key(&key(1), &VersionValue::Value(int(1)))
        .unwrap();
    let mut t = co.begin(TxnOptions::with_isolation(Isolation::Serializable));
    t.put(&key(3), int(3)).unwrap();
    t.commit().unwrap();
    assert_eq!((read(&co, 1), read(&co, 3)), (1, 3));
}

/// PD-611 (negative control of the boundary): a failure after the append, whether the wait's
/// `NotLeader` or an unknown outcome, stays `RGN-2006` for a single-key write and a commit,
/// although the command did apply: a client retry would apply it twice.
#[test]
fn tc_txn_failures_after_the_append_stay_commit_outcome_unknown() {
    for how in [Fail::AfterAppendNotLeader, Fail::AfterAppendUnknown] {
        let (co, replica) = fixture();
        replica.fail(how);
        let e = co
            .put_single_key(&key(1), &VersionValue::Value(int(1)))
            .unwrap_err();
        assert_outcome_unknown(&e);
        replica.fail(Fail::No);
        let mut t = co.begin(TxnOptions::with_isolation(Isolation::Serializable));
        t.put(&key(2), int(2)).unwrap();
        replica.fail(how);
        let e = t.commit().unwrap_err();
        assert_outcome_unknown(&e);
        replica.fail(Fail::No);
        // Both happened: this is why the outcome may not be reported as a refusal.
        assert_eq!((read(&co, 1), read(&co, 2)), (1, 2), "{how:?}");
    }
}

#[test]
fn unproposed_maps_to_the_not_leader_it_stands_for() {
    let e = ReplicaError::Unproposed {
        range_id: 4,
        leader: Some(2),
    };
    assert_eq!(e.code(), ErrorCode::NotLeaseholder);
    assert!(matches!(
        e.unproposed(),
        Some(ReplicaError::NotLeader {
            range_id: 4,
            leader: Some(2)
        })
    ));
    let not_leader = ReplicaError::NotLeader {
        range_id: 4,
        leader: None,
    };
    assert!(not_leader.unproposed().is_none());
}
