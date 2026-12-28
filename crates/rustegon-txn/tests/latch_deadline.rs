// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! PD-797 (PD-301, FR-CON-004): a request behind another writer of its range ends at its own
//! deadline. A write holds the range latch while its proposal waits for a majority; a writer
//! without a deadline on a leader cut off from its peers holds it for up to a minute.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::{
    sync::{Arc, Condvar, Mutex},
    time::Duration,
};

use common::{as_int, coordinator, int, key, open_replica};
use rustegon_cluster::LocalReplica;
use rustegon_common::ErrorCode;
use rustegon_mvcc::{GcThreshold, RangeAppliedState, Replica, ReplicaCommand, ReplicaError};
use rustegon_sim::SimFileSystem;
use rustegon_sim_api::{Clock, SystemClock};
use rustegon_storage::LsmEngine;
use rustegon_txn::{TxnConfig, TxnError, TxnOptions, with_deadline};

/// Upper bound on any wait of a test: a bug shows as a failure, not as a hang.
const LIMIT: Duration = Duration::from_secs(20);

/// The local replica whose proposals wait while the gate is closed, as on a leader without a
/// majority.
struct CutOff {
    local: Arc<LocalReplica>,
    /// Whether the gate is closed, and the proposals waiting at it.
    gate: Mutex<(bool, usize)>,
    changed: Condvar,
}

impl CutOff {
    fn set_closed(&self, closed: bool) {
        self.gate.lock().unwrap().0 = closed;
        self.changed.notify_all();
    }

    fn wait_for_one_waiting(&self) {
        let gate = self.gate.lock().unwrap();
        let (_gate, timeout) = self
            .changed
            .wait_timeout_while(gate, LIMIT, |g| g.1 == 0)
            .unwrap();
        assert!(!timeout.timed_out(), "no proposal reached the gate");
    }
}

impl Replica for CutOff {
    fn range_id(&self) -> u64 {
        self.local.range_id()
    }
    fn engine(&self) -> &LsmEngine {
        self.local.engine()
    }
    fn gc_threshold(&self) -> Option<&GcThreshold> {
        self.local.gc_threshold()
    }
    fn propose(
        &self,
        cmd: ReplicaCommand,
        deadline: Option<Duration>,
    ) -> Result<RangeAppliedState, ReplicaError> {
        let mut gate = self.gate.lock().unwrap();
        gate.1 += 1;
        self.changed.notify_all();
        let (mut gate, _) = self
            .changed
            .wait_timeout_while(gate, LIMIT, |g| g.0)
            .unwrap();
        gate.1 -= 1;
        drop(gate);
        self.local.propose(cmd, deadline)
    }
    fn applied_state(&self) -> RangeAppliedState {
        self.local.applied_state()
    }
}

#[test]
fn pd_797_a_wait_for_the_range_latch_ends_at_the_request_deadline() {
    let fs = Arc::new(SimFileSystem::new());
    let replica = Arc::new(CutOff {
        local: open_replica(&fs).unwrap(),
        gate: Mutex::new((false, 0)),
        changed: Condvar::new(),
    });
    let clock = Arc::new(SystemClock::new());
    let co = coordinator(replica.clone(), clock.clone(), TxnConfig::default(), 1);
    let put = |k: u8, v: i64| {
        co.run(&TxnOptions::default(), 1, |t| t.put(&key(k), int(v)))
            .map(|_| ())
    };
    put(1, 1).unwrap();

    replica.set_closed(true);
    std::thread::scope(|scope| {
        // An internal writer: no deadline.
        let internal = scope.spawn(|| put(2, 2));
        replica.wait_for_one_waiting();
        let in_time = |what: &str, request: &dyn Fn() -> Result<(), TxnError>| {
            let started = clock.monotonic();
            let at = started + Duration::from_millis(300);
            let err = with_deadline(Some(at), request).unwrap_err();
            let waited = clock.monotonic().saturating_sub(started);
            assert!(
                waited >= Duration::from_millis(250) && waited < Duration::from_secs(5),
                "{what} waited {waited:?}"
            );
            // Nothing was evaluated: definite, and worth another try.
            assert_eq!(err.code(), ErrorCode::Unavailable, "{what}: {err}");
            assert!(err.is_retryable(), "{what}: {err}");
        };
        in_time("a write", &|| put(3, 3));
        in_time("a read", &|| co.get_latest(&key(1)).map(|_| ()));
        replica.set_closed(false);
        internal.join().unwrap().unwrap();
    });
    // The writer that held the latch committed; the refused write left nothing behind.
    let read = |k: u8| co.get_latest(&key(k)).unwrap();
    assert_eq!(as_int(read(2).as_ref()), 2);
    assert_eq!(read(3), None);
    put(3, 4).unwrap();
}
