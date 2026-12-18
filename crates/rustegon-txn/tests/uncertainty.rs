// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Read uncertainty intervals at the transaction layer (TC-TXN-009; transaction-management.md
//! §1.1, §4.2; consistency.md §6; PD-452, PD-510): a replica whose lease start the test sets,
//! and committed versions written directly at timestamps ahead of the coordinator's clock, as a
//! previous leaseholder with a clock running ahead (within `max_clock_offset`) would have left
//! them. A version in `(read_ts, limit]` restarts the reader at or above it (transparently for
//! implicit reads and `TxnCoordinator::run`); one above the window, or below the observed
//! timestamp's reach, is not uncertain; a single node (offset 0) never restarts. The multi-node
//! scenario with skewed clocks and a lease transfer is `rustegon-sim` `tests/clock_skew.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use common::{ManualClock, T0, as_int, coordinator, int, key, open_replica};
use rustegon_cluster::LocalReplica;
use rustegon_mvcc::{
    GcThreshold, RangeAppliedState, Replica, ReplicaCommand, ReplicaError, Timestamp, VersionValue,
};
use rustegon_sim::SimFileSystem;
use rustegon_storage::LsmEngine;
use rustegon_txn::{Isolation, RestartReason, TxnConfig, TxnCoordinator, TxnError, TxnOptions};

const MS: u64 = 1_000_000;
/// `cluster.max_clock_offset_ms` default (consistency.md §6).
const OFFSET: Duration = Duration::from_millis(500);

fn at(ms_after_t0: u64) -> Timestamp {
    Timestamp::new(T0 + ms_after_t0 * MS, 0)
}

/// A local replica that serves under a lease the test sets (the lease half of
/// `RaftReplica`: `fence` and `read_fence` return its start).
struct Leased {
    inner: Arc<LocalReplica>,
    start: Mutex<Timestamp>,
    serving: AtomicBool,
}

impl Replica for Leased {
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
        self.inner.propose(cmd, deadline)
    }
    fn propose_deferred(
        &self,
        cmd: ReplicaCommand,
        deadline: Option<Duration>,
    ) -> Result<RangeAppliedState, ReplicaError> {
        self.inner.propose_deferred(cmd, deadline)
    }
    fn propose_unsynced(
        &self,
        cmd: ReplicaCommand,
        deadline: Option<Duration>,
    ) -> Result<RangeAppliedState, ReplicaError> {
        self.inner.propose_unsynced(cmd, deadline)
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
    fn fence(&self) -> Timestamp {
        *self.start.lock().unwrap()
    }
    fn read_fence(&self, _read_ts: Timestamp) -> Result<Timestamp, ReplicaError> {
        if self.serving.load(Ordering::SeqCst) {
            Ok(*self.start.lock().unwrap())
        } else {
            Err(ReplicaError::NotLeader {
                range_id: self.range_id(),
                leader: None,
            })
        }
    }
}

struct Fixture {
    co: TxnCoordinator,
    replica: Arc<Leased>,
    clock: Arc<ManualClock>,
}

/// A coordinator at `T0` with `max_clock_offset = offset`, serving under a lease that started
/// a second before.
fn fixture(offset: Duration) -> Fixture {
    let fs = Arc::new(SimFileSystem::new());
    let replica = Arc::new(Leased {
        inner: open_replica(&fs).unwrap(),
        start: Mutex::new(Timestamp::new(T0 - 1000 * MS, 0)),
        serving: AtomicBool::new(true),
    });
    let clock = ManualClock::new(T0);
    let config = TxnConfig {
        max_clock_offset: offset,
        ..TxnConfig::default()
    };
    let co = coordinator(replica.clone(), clock.clone(), config, 1);
    Fixture { co, replica, clock }
}

impl Fixture {
    /// A version committed at `ts` by another node (whose clock ran ahead), applied here
    /// without passing through this coordinator's HLC.
    fn foreign_version(&self, n: u8, ts: Timestamp, v: i64) {
        let mut writer = self.replica.writer();
        writer
            .put_version(&key(n), ts, &VersionValue::Value(int(v)))
            .unwrap();
        self.replica
            .propose(ReplicaCommand::new(ts, writer.into_batch()), None)
            .unwrap();
    }

    /// The lease moves to this node, starting at `start` (above everything the previous
    /// holder wrote, replication.md §4).
    fn lease_from(&self, start: Timestamp) {
        *self.replica.start.lock().unwrap() = start;
    }

    fn uncertainty_restarts(&self) -> u64 {
        let i = RestartReason::ALL
            .iter()
            .position(|r| *r == RestartReason::Uncertainty)
            .unwrap();
        self.co.stats().restarts[i]
    }
}

fn is_uncertainty_restart(e: &TxnError) -> bool {
    matches!(e, TxnError::Conflict(m) if m.contains("uncertainty")) && e.is_retryable()
}

/// The hazard: T starts here at `T0`; a previous leaseholder 300 ms ahead had committed `v` at
/// `T0 + 300 ms`; the lease then moved here. T's read must restart above the version and see
/// it, at every isolation level that keeps one read timestamp.
#[test]
fn tc_txn_009_version_within_the_window_restarts_the_reader_above_it() {
    for isolation in [Isolation::Serializable, Isolation::Snapshot] {
        let f = fixture(OFFSET);
        let mut txn = f.co.begin(TxnOptions::with_isolation(isolation));
        f.foreign_version(1, at(300), 7);
        f.lease_from(at(400));
        let err = txn.get(&key(1)).unwrap_err();
        assert!(is_uncertainty_restart(&err), "{isolation:?}: {err}");
        assert_eq!(err.code(), rustegon_common::ErrorCode::TransactionConflict);
        // Only restart or rollback are accepted until then.
        assert!(txn.get(&key(1)).is_err());
        txn.restart().unwrap();
        assert!(txn.read_ts() >= at(300), "{:?}", txn.read_ts());
        assert_eq!(as_int(txn.get(&key(1)).unwrap().as_ref()), 7);
        txn.put(&key(2), int(1)).unwrap();
        txn.commit().unwrap();
        assert_eq!(f.uncertainty_restarts(), 1, "{isolation:?}");
    }
}

/// Negative control: the same history on a single node's configuration (offset 0) reads the
/// stale value — exactly what the interval exists to prevent once clocks differ.
#[test]
fn tc_txn_009_negative_control_without_the_interval_reads_stale() {
    let f = fixture(Duration::ZERO);
    let mut txn = f.co.begin(TxnOptions::default());
    f.foreign_version(1, at(300), 7);
    f.lease_from(at(400));
    assert_eq!(txn.get(&key(1)).unwrap(), None);
    txn.commit().unwrap();
    assert_eq!(f.uncertainty_restarts(), 0);
}

/// Observed timestamp: under a lease that started before T, a version above T's start was
/// written here after T started (this node's HLC was at T's start then): never uncertain.
#[test]
fn tc_txn_009_observed_timestamp_spares_versions_of_the_current_lease() {
    let f = fixture(OFFSET);
    let mut txn = f.co.begin(TxnOptions::default());
    f.foreign_version(1, at(300), 7);
    assert_eq!(txn.get(&key(1)).unwrap(), None);
    txn.commit().unwrap();
    assert_eq!(f.uncertainty_restarts(), 0);
}

/// A version beyond `read_ts + max_clock_offset` was written after T started whatever the
/// skew within the bound: never uncertain, even under a newer lease.
#[test]
fn tc_txn_009_version_beyond_the_window_is_not_uncertain() {
    let f = fixture(OFFSET);
    let mut txn = f.co.begin(TxnOptions::default());
    f.foreign_version(1, at(600), 7);
    f.lease_from(at(700));
    assert_eq!(txn.get(&key(1)).unwrap(), None);
    txn.commit().unwrap();
    assert_eq!(f.uncertainty_restarts(), 0);
}

/// The window is bounded by the lease start: a version above it was written under this
/// node's lease, after T started.
#[test]
fn tc_txn_009_lease_start_bounds_the_window() {
    let f = fixture(OFFSET);
    let mut txn = f.co.begin(TxnOptions::default());
    f.lease_from(at(200));
    f.foreign_version(1, at(300), 7);
    assert_eq!(txn.get(&key(1)).unwrap(), None);
    txn.commit().unwrap();
}

/// Implicit reads restart transparently (transaction-management.md §1.1): `get_latest` and
/// `TxnCoordinator::run` return the version, with one uncertainty restart each.
#[test]
fn tc_txn_009_implicit_reads_and_run_restart_transparently() {
    let f = fixture(OFFSET);
    f.foreign_version(1, at(300), 7);
    f.lease_from(at(400));
    assert_eq!(as_int(f.co.get_latest(&key(1)).unwrap().as_ref()), 7);
    assert_eq!(f.uncertainty_restarts(), 1);

    let g = fixture(OFFSET);
    g.foreign_version(1, at(300), 8);
    g.lease_from(at(400));
    let (v, _) =
        g.co.run(&TxnOptions::default(), 3, |txn| txn.get(&key(1)))
            .unwrap();
    assert_eq!(as_int(v.as_ref()), 8);
    assert_eq!(g.uncertainty_restarts(), 1);
}

/// Scans: an uncertain version anywhere in the span restarts the transaction; read-modify-write
/// (`Txn::update`) too.
#[test]
fn tc_txn_009_scans_and_updates_restart_on_uncertain_versions() {
    let f = fixture(OFFSET);
    let mut txn = f.co.begin(TxnOptions::default());
    f.foreign_version(5, at(300), 7);
    f.lease_from(at(400));
    let err = txn.scan(&key(0), &key(9), 100).unwrap_err();
    assert!(is_uncertainty_restart(&err), "{err}");
    txn.restart().unwrap();
    let rows = txn.scan(&key(0), &key(9), 100).unwrap();
    assert_eq!(rows.len(), 1);
    txn.commit().unwrap();

    let g = fixture(OFFSET);
    let mut txn = g.co.begin(TxnOptions::default());
    g.foreign_version(5, at(300), 7);
    g.lease_from(at(400));
    let err = txn
        .update(&key(5), |v| Some(VersionValue::Value(int(as_int(v) + 1))))
        .unwrap_err();
    assert!(is_uncertainty_restart(&err), "{err}");
    txn.restart().unwrap();
    let read = txn
        .update(&key(5), |v| Some(VersionValue::Value(int(as_int(v) + 1))))
        .unwrap();
    assert_eq!(as_int(read.as_ref()), 7);
    txn.commit().unwrap();
    assert_eq!(as_int(g.co.get_latest(&key(5)).unwrap().as_ref()), 8);
}

/// READ COMMITTED: the statement runs again at a fresh timestamp above the version, without
/// restarting the transaction.
#[test]
fn tc_txn_009_read_committed_statement_retries_without_a_restart() {
    let f = fixture(OFFSET);
    let mut txn =
        f.co.begin(TxnOptions::with_isolation(Isolation::ReadCommitted));
    f.foreign_version(1, at(300), 7);
    f.lease_from(at(400));
    assert_eq!(as_int(txn.get(&key(1)).unwrap().as_ref()), 7);
    f.foreign_version(2, at(350), 9);
    let rows = txn.scan(&key(0), &key(9), 100).unwrap();
    assert_eq!(rows.len(), 2);
    txn.commit().unwrap();
    assert_eq!(f.uncertainty_restarts(), 0);
}

/// A read served without a lease (local reads) has no lease start to bound the window: the
/// whole `(read_ts, read_ts + max_clock_offset]` is uncertain.
#[test]
fn tc_txn_009_unfenced_local_reads_use_the_whole_window() {
    let f = fixture(OFFSET);
    f.replica.serving.store(false, Ordering::SeqCst);
    let mut txn = f.co.begin(TxnOptions::default());
    txn.allow_local_reads();
    f.foreign_version(1, at(300), 7);
    let err = txn.get(&key(1)).unwrap_err();
    assert!(is_uncertainty_restart(&err), "{err}");
    txn.restart().unwrap();
    assert_eq!(as_int(txn.get(&key(1)).unwrap().as_ref()), 7);
    txn.commit().unwrap();
}

/// Restarts end: the global limit stays at the first start + offset, and a restart reads at
/// or above the current HLC, which applied the version (one restart per lease).
#[test]
fn tc_txn_009_a_second_uncertain_version_needs_at_most_one_more_restart() {
    let f = fixture(OFFSET);
    let mut txn = f.co.begin(TxnOptions::default());
    f.foreign_version(1, at(100), 1);
    f.foreign_version(2, at(450), 2);
    f.lease_from(at(480));
    assert!(is_uncertainty_restart(&txn.get(&key(1)).unwrap_err()));
    txn.restart().unwrap();
    assert_eq!(as_int(txn.get(&key(1)).unwrap().as_ref()), 1);
    // key 2's version at 450 is still above the new read timestamp (100) and in the window.
    assert!(is_uncertainty_restart(&txn.get(&key(2)).unwrap_err()));
    txn.restart().unwrap();
    assert_eq!(as_int(txn.get(&key(1)).unwrap().as_ref()), 1);
    assert_eq!(as_int(txn.get(&key(2)).unwrap().as_ref()), 2);
    txn.commit().unwrap();
    // The clock moved on: a new transaction starts above both and never restarts.
    f.clock.advance(Duration::from_secs(1));
    let mut later = f.co.begin(TxnOptions::default());
    assert_eq!(as_int(later.get(&key(2)).unwrap().as_ref()), 2);
    later.commit().unwrap();
    assert_eq!(f.uncertainty_restarts(), 2);
}
