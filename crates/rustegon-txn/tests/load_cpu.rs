// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The busy time of a range's evaluator, the input of the load split's CPU rule
//! (distributed-architecture.md §4 "Load split"; FR-SHD-001, PD-572, PD-711): the time spent
//! evaluating requests minus the waits for a proposal to apply and for the log sync. The meter
//! is a manual clock that only the replica moves: each proposal takes a second, each storage
//! access a millisecond. nextest runs every test in its own process, so the meter installed
//! here is this test's alone.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::{sync::Arc, time::Duration};

use common::{ManualClock, T0, as_int, coordinator, int, key, open_replica};
use rustegon_cluster::LocalReplica;
use rustegon_mvcc::{GcThreshold, RangeAppliedState, Replica, ReplicaCommand, ReplicaError};
use rustegon_sim::SimFileSystem;
use rustegon_sim_api::Clock as _;
use rustegon_storage::LsmEngine;
use rustegon_txn::{Isolation, TxnConfig, TxnOptions};

/// How long a proposal (or a log sync) keeps the evaluator waiting on the meter.
const PROPOSAL: Duration = Duration::from_secs(1);
/// What one storage access costs on the meter.
const ACCESS: Duration = Duration::from_millis(1);

/// A local replica whose proposals and storage accesses move the meter.
struct Metered {
    inner: Arc<LocalReplica>,
    meter: Arc<ManualClock>,
}

impl Replica for Metered {
    fn range_id(&self) -> u64 {
        self.inner.range_id()
    }
    fn engine(&self) -> &LsmEngine {
        self.meter.advance(ACCESS);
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
        self.meter.advance(PROPOSAL);
        self.inner.propose(cmd, deadline)
    }
    fn propose_deferred(
        &self,
        cmd: ReplicaCommand,
        deadline: Option<Duration>,
    ) -> Result<RangeAppliedState, ReplicaError> {
        self.meter.advance(PROPOSAL);
        self.inner.propose_deferred(cmd, deadline)
    }
    fn propose_unsynced(
        &self,
        cmd: ReplicaCommand,
        deadline: Option<Duration>,
    ) -> Result<RangeAppliedState, ReplicaError> {
        self.meter.advance(PROPOSAL);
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
}

/// PD-711: writes whose proposals keep the evaluator waiting a second each add only their
/// storage accesses to the busy time, never the proposal waits; reads add theirs. Without the
/// meter the busy time is not measured at all (checked before installing it).
#[test]
fn pd_711_busy_time_excludes_proposal_waits() {
    let fs = Arc::new(SimFileSystem::new());
    let meter = ManualClock::new(T0);
    let replica = Arc::new(Metered {
        inner: open_replica(&fs).unwrap(),
        meter: Arc::clone(&meter),
    });
    let co = coordinator(replica, ManualClock::new(T0), TxnConfig::default(), 1);
    let ranges = co.router().ranges();
    let [range] = ranges.as_slice() else {
        panic!("one range expected, got {}", ranges.len());
    };
    let load = range.local().expect("the local evaluator").load();
    assert_eq!(load.busy(), None);
    assert!(rustegon_txn::load::install_cpu_meter(meter.clone()));
    assert_eq!(load.busy(), Some(Duration::ZERO));

    let writes = 5;
    let started = meter.monotonic();
    for n in 0..writes {
        let mut t = co.begin(TxnOptions::with_isolation(Isolation::Serializable));
        t.put(&key(n), int(i64::from(n))).unwrap();
        t.commit().unwrap();
    }
    let elapsed = meter.monotonic().saturating_sub(started);
    let busy = load.busy().unwrap();
    // Every write proposed at least once (its intent or its commit): the waits dominate the
    // meter, and none of them is busy time.
    assert!(elapsed >= PROPOSAL * u32::from(writes), "{elapsed:?}");
    assert!(busy > Duration::ZERO, "storage accesses are busy time");
    assert!(busy < PROPOSAL, "{busy:?} of {elapsed:?} counted as busy");
    assert_eq!(
        Duration::from_nanos(u64::try_from(busy.as_nanos() % ACCESS.as_nanos()).unwrap()),
        Duration::ZERO,
        "busy time is whole storage accesses: {busy:?}"
    );

    // Reads: no proposal, only accesses.
    let before = load.busy().unwrap();
    let mut t = co.begin(TxnOptions::with_isolation(Isolation::Serializable));
    assert_eq!(as_int(t.get(&key(1)).unwrap().as_ref()), 1);
    t.commit().unwrap();
    assert!(load.busy().unwrap() > before);
}
