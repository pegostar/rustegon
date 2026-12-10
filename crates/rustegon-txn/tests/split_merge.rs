// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Transactions across range splits and merges (transaction-management.md §13.6; FR-SHD-001,
//! AC-SHD-002, TC-SHD-001/002; PD-545): one coordinator over a [`DynamicRouter`] whose layout
//! is a single-node `RaftStore` with leases; the ranges split and merge **while** transactions
//! are open on them. Every operation that meets a range that gave its keys away is refused
//! (`RGN-3003`) and routed again; the timestamp caches carry over.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use common::{LOG_DIR, LSM_DIR, ManualClock, T0, TestRng, as_int, engine_options, int};
use rustegon_cluster::{
    lease::LeaseOptions,
    raft_replica::{RaftReplica, RaftStore, RangeOptions, Ticket, Transport, Waiter},
    range_desc::init_descriptors,
};
use rustegon_common::{Error, ErrorCode};
use rustegon_mvcc::{Hlc, RangeAppliedState, Replica, ReplicaError};
use rustegon_raft::{
    LogStore, LogStoreOptions,
    group::{Membership, PeerMessage},
};
use rustegon_sim::SimFileSystem;
use rustegon_storage::LsmEngine;
use rustegon_txn::{
    DynamicRouter, Isolation, Range, RangeEvaluator, RangeLayout, RangeTransport, Result,
    RoutedRange, SendError, TxnConfig, TxnCoordinator, TxnError, TxnOptions,
};

struct NoNet;

impl Transport for NoNet {
    fn send(&self, _: u64, _: PeerMessage) {}
}

/// The store's ranges as the router sees them.
struct StoreLayout(Arc<RaftStore>);

impl RangeLayout for StoreLayout {
    fn version(&self) -> u64 {
        self.0.layout_version()
    }

    fn ranges(&self) -> Result<Vec<(u64, Vec<u8>)>> {
        let mut ranges: Vec<(u64, Vec<u8>)> = self
            .0
            .descriptors()
            .into_iter()
            .map(|d| (d.range_id, d.start))
            .collect();
        ranges.sort_by(|a, b| a.1.cmp(&b.1));
        Ok(ranges)
    }

    fn replica(&self, range_id: u64) -> Result<Arc<dyn Replica>> {
        Ok(Arc::new(RaftReplica::new(
            Arc::clone(&self.0),
            range_id,
            None,
        )))
    }
}

struct Node {
    store: Arc<RaftStore>,
    clock: Arc<ManualClock>,
    co: TxnCoordinator,
}

impl Waiter for Node {
    fn wait(
        &self,
        store: &RaftStore,
        ticket: &Ticket,
    ) -> std::result::Result<RangeAppliedState, ReplicaError> {
        for _ in 0..1000 {
            if let Some(outcome) = store.poll(ticket) {
                return outcome;
            }
            self.tick();
        }
        panic!("no outcome for {ticket:?}");
    }

    fn pause(&self) -> bool {
        self.tick();
        true
    }
}

fn db(n: u8) -> Vec<u8> {
    vec![0x03, 0, 0, 0, 0, n]
}

/// Key `n` of database `d`.
fn key(d: u8, n: u8) -> Vec<u8> {
    let mut k = db(d);
    k.extend([0, 0, 0, 1, b'D', n]);
    k
}

impl Node {
    fn open() -> Self {
        let fs = Arc::new(SimFileSystem::new());
        let clock = ManualClock::new(T0);
        let engine =
            Arc::new(LsmEngine::open(fs.clone(), Path::new(LSM_DIR), engine_options()).unwrap());
        let log = LogStore::open(fs, Path::new(LOG_DIR), LogStoreOptions::default()).unwrap();
        let hlc = Arc::new(Hlc::new(clock.clone()));
        let store = Arc::new(
            RaftStore::new(engine, Arc::new(Mutex::new(log)), Arc::new(NoNet))
                .with_leases(
                    Arc::clone(&hlc),
                    LeaseOptions {
                        clock: clock.clone(),
                        duration: Duration::from_secs(3),
                        max_clock_offset: Duration::from_millis(500),
                    },
                )
                .with_workers(2),
        );
        let voters = Membership::voters([1]);
        for d in init_descriptors(store.engine(), &[db(1)], &voters).unwrap() {
            store
                .open_range_with(
                    &RangeOptions {
                        range_id: d.range_id,
                        replica_id: 1,
                        bootstrap: voters.clone(),
                        election_ticks: 10,
                        heartbeat_ticks: 2,
                        election_jitter_ticks: 1,
                        log_retention_entries: 1000,
                    },
                    d,
                )
                .unwrap();
        }
        let router = DynamicRouter::new(
            Arc::new(StoreLayout(Arc::clone(&store))),
            Arc::clone(&hlc),
            1024,
        )
        .unwrap();
        let co = TxnCoordinator::with_router(
            Arc::new(router),
            hlc,
            clock.clone(),
            TestRng::new(7),
            TxnConfig::default(),
        );
        let node = Self { store, clock, co };
        node.serve_all();
        node
    }

    fn tick(&self) {
        self.clock.advance(Duration::from_millis(100));
        self.store.tick();
    }

    /// Ticks until the node serves every range it holds.
    fn serve_all(&self) {
        for _ in 0..200 {
            if self
                .store
                .descriptors()
                .iter()
                .all(|d| self.store.serves(d.range_id))
            {
                return;
            }
            self.tick();
        }
        panic!("the node does not serve its ranges");
    }

    fn put(&self, k: &[u8], v: i64) {
        let mut t = self
            .co
            .begin(TxnOptions::with_isolation(Isolation::Serializable));
        t.put(k, int(v)).unwrap();
        t.commit().unwrap();
    }

    fn get(&self, k: &[u8]) -> i64 {
        let mut t = self
            .co
            .begin(TxnOptions::with_isolation(Isolation::Serializable));
        let v = as_int(t.get(k).unwrap().as_ref());
        t.commit().unwrap();
        v
    }

    fn ranges(&self) -> Vec<u64> {
        let mut d = self.store.descriptors();
        d.sort_by(|a, b| a.start.cmp(&b.start));
        d.iter().map(|d| d.range_id).collect()
    }
}

/// TC-SHD-001 (transaction level): a transaction open across a split reads and writes on
/// both halves and commits (parallel commit over the two ranges); a scan across the split
/// point is one snapshot; reads served before the split bound writes after it.
#[test]
fn tc_shd_001_transactions_span_a_split() {
    let n = Node::open();
    n.put(&key(2, 0), 1);
    n.put(&key(5, 0), 1);
    let mut t =
        n.co.begin(TxnOptions::with_isolation(Isolation::Serializable));
    assert_eq!(as_int(t.get(&key(2, 0)).unwrap().as_ref()), 1);
    assert_eq!(as_int(t.get(&key(5, 0)).unwrap().as_ref()), 1);
    // A writer that began before a read served before the split.
    let mut early =
        n.co.begin(TxnOptions::with_isolation(Isolation::Serializable));
    let mut reader =
        n.co.begin(TxnOptions::with_isolation(Isolation::Serializable));
    reader.get(&key(5, 1)).unwrap();
    let read_at = reader.read_ts();
    assert!(early.read_ts() < read_at);
    n.store.split_range(2, &db(4), 10, &n).unwrap();
    n.serve_all();
    assert_eq!(n.ranges(), [1, 2, 10]);
    // The open transaction goes on on the new layout.
    t.put(&key(5, 0), int(2)).unwrap();
    t.put(&key(2, 0), int(2)).unwrap();
    let rows = t.scan(&db(2), &db(9), 100).unwrap();
    assert_eq!(rows.len(), 2);
    t.commit().unwrap();
    assert_eq!((n.get(&key(2, 0)), n.get(&key(5, 0))), (2, 2));
    // The early writer lands above the read the old range served (timestamp cache carried
    // over to the new range).
    early.put(&key(5, 1), int(9)).unwrap();
    let info = early.commit().unwrap();
    assert!(
        info.commit_ts > read_at,
        "{:?} <= {read_at:?}",
        info.commit_ts
    );
    reader.commit().unwrap();
    assert_eq!(n.get(&key(5, 1)), 9);
}

/// TC-SHD-002 (transaction level): a transaction open across a merge keeps working: its
/// writes in the subsumed range commit with one-phase commit in the merged range.
#[test]
fn tc_shd_002_transactions_span_a_merge() {
    let n = Node::open();
    n.store.split_range(2, &db(4), 10, &n).unwrap();
    n.serve_all();
    n.put(&key(2, 0), 1);
    n.put(&key(5, 0), 1);
    let mut t =
        n.co.begin(TxnOptions::with_isolation(Isolation::Serializable));
    assert_eq!(as_int(t.get(&key(5, 0)).unwrap().as_ref()), 1);
    t.put(&key(2, 0), int(3)).unwrap();
    n.store.merge_ranges(2, 10, &n).unwrap();
    n.serve_all();
    assert_eq!(n.ranges(), [1, 2]);
    t.put(&key(5, 0), int(3)).unwrap();
    t.commit().unwrap();
    assert_eq!((n.get(&key(2, 0)), n.get(&key(5, 0))), (3, 3));
    // Splits and merges again, with transactions in between.
    for (i, id) in (20..24).enumerate() {
        n.store.split_range(2, &db(4), id, &n).unwrap();
        n.serve_all();
        n.put(&key(6, 0), i64::try_from(i).unwrap());
        n.store.merge_ranges(2, id, &n).unwrap();
        n.serve_all();
        assert_eq!(n.get(&key(6, 0)), i64::try_from(i).unwrap());
    }
}

/// A transaction whose intent sits in a range frozen for a merge waits out the merge (the
/// write is refused while frozen: `RGN-3003`, routed again on the merged range).
#[test]
fn fr_shd_001_writes_to_a_frozen_range_are_refused_then_rerouted() {
    let n = Node::open();
    n.store.split_range(2, &db(4), 10, &n).unwrap();
    n.serve_all();
    let ticket = n.store.start_freeze(10, 2).unwrap();
    n.wait(&n.store, &ticket).unwrap();
    let mut t =
        n.co.begin(TxnOptions::with_isolation(Isolation::Serializable));
    let e = t.put(&key(5, 0), int(1)).unwrap_err();
    assert!(
        matches!(&e, TxnError::Replica(r) if r.is_range_mismatch()),
        "{e}"
    );
    n.store.merge_ranges(2, 10, &n).unwrap();
    n.serve_all();
    t.put(&key(5, 0), int(1)).unwrap();
    t.commit().unwrap();
    assert_eq!(n.get(&key(5, 0)), 1);
}

/// A pinned layout: its version and its ranges.
type Pinned = (u64, Vec<(u64, Vec<u8>)>);

/// The layout of a gateway that learns of splits and merges late: pinned to what it saw until
/// a leaseholder refuses one of its requests with `RGN-3003` (its transport's `refused`).
struct LaggingLayout {
    store: Arc<RaftStore>,
    pinned: Mutex<Option<Pinned>>,
    transport: Arc<Gateway>,
    clock: Arc<ManualClock>,
}

impl RangeLayout for LaggingLayout {
    fn version(&self) -> u64 {
        match &*self.pinned.lock().unwrap() {
            Some((version, _)) => *version,
            None => self.store.layout_version(),
        }
    }

    fn ranges(&self) -> Result<Vec<(u64, Vec<u8>)>> {
        if let Some((_, ranges)) = &*self.pinned.lock().unwrap() {
            return Ok(ranges.clone());
        }
        StoreLayout(Arc::clone(&self.store)).ranges()
    }

    fn replica(&self, range_id: u64) -> Result<Arc<dyn Replica>> {
        StoreLayout(Arc::clone(&self.store)).replica(range_id)
    }

    fn handle(&self, local: Arc<RangeEvaluator>) -> Range {
        Arc::new(RoutedRange::new(
            local,
            Arc::clone(&self.transport) as Arc<dyn RangeTransport>,
            self.clock.clone(),
        ))
    }
}

/// The gateway's transport: every request goes to the leaseholder node's coordinator.
#[derive(Default)]
struct Gateway {
    leaseholder: Mutex<Option<TxnCoordinator>>,
    /// Set by a refusal: the layout unpins (a refreshed range cache).
    refusals: Mutex<Vec<(ErrorCode, Option<String>)>>,
    layout: Mutex<Option<Arc<LaggingLayout>>>,
}

impl RangeTransport for Gateway {
    fn serves(&self, _: u64) -> bool {
        false
    }

    fn send(
        &self,
        _: u64,
        request: Vec<u8>,
        _: Option<Duration>,
    ) -> std::result::Result<Vec<u8>, SendError> {
        let co = self.leaseholder.lock().unwrap().clone();
        let co = co.ok_or_else(|| {
            SendError::NotSent(Error::new(ErrorCode::NotLeaseholder, "no leaseholder"))
        })?;
        Ok(co.serve_range_request(&request))
    }

    fn refused(&self, _: u64, error: &Error) {
        self.refusals
            .lock()
            .unwrap()
            .push((error.code(), error.details().get("generation").cloned()));
        if error.code() == ErrorCode::RangeKeyMismatch
            && let Some(layout) = &*self.layout.lock().unwrap()
        {
            *layout.pinned.lock().unwrap() = None;
        }
    }
}

/// TC-SHD-001 (routed ranges, PD-545): a gateway whose routing lags behind a split sends a
/// write to the range that gave the key away; the leaseholder refuses it (`RGN-3003` with the
/// range's generation) before evaluating, the gateway refreshes and the write goes to the new
/// range. A range frozen for a merge refuses remote requests as it refuses local ones.
#[test]
fn tc_shd_001_routed_requests_follow_a_split_and_a_frozen_range_refuses_them() {
    let n = Node::open();
    let transport = Arc::new(Gateway::default());
    *transport.leaseholder.lock().unwrap() = Some(n.co.clone());
    let layout = Arc::new(LaggingLayout {
        store: Arc::clone(&n.store),
        pinned: Mutex::new(None),
        transport: Arc::clone(&transport),
        clock: n.clock.clone(),
    });
    *transport.layout.lock().unwrap() = Some(Arc::clone(&layout));
    let hlc = Arc::new(Hlc::new(n.clock.clone()));
    let router = DynamicRouter::new(
        Arc::clone(&layout) as Arc<dyn RangeLayout>,
        Arc::clone(&hlc),
        1024,
    )
    .unwrap();
    let gateway = TxnCoordinator::with_router(
        Arc::new(router),
        hlc,
        n.clock.clone(),
        TestRng::new(9),
        TxnConfig::default(),
    );
    let put = |k: &[u8], v: i64| -> std::result::Result<(), TxnError> {
        let mut t = gateway.begin(TxnOptions::with_isolation(Isolation::Serializable));
        t.put(k, int(v))?;
        t.commit().map(|_| ())
    };
    put(&key(5, 0), 1).unwrap();
    // The gateway keeps its view while the leaseholder's store splits.
    *layout.pinned.lock().unwrap() = Some((
        n.store.layout_version(),
        StoreLayout(Arc::clone(&n.store)).ranges().unwrap(),
    ));
    n.store.split_range(2, &db(4), 10, &n).unwrap();
    n.serve_all();
    put(&key(5, 0), 2).unwrap();
    assert_eq!(n.get(&key(5, 0)), 2);
    let refusals = transport.refusals.lock().unwrap().clone();
    let refusal = refusals
        .iter()
        .find(|(code, _)| *code == ErrorCode::RangeKeyMismatch)
        .expect("the stale route was refused");
    assert_eq!(refusal.1.as_deref(), Some("2"), "{refusals:?}");
    // Frozen: refused remotely too, then served by the merged range.
    let ticket = n.store.start_freeze(10, 2).unwrap();
    n.wait(&n.store, &ticket).unwrap();
    let e = put(&key(5, 0), 3).unwrap_err();
    assert!(
        matches!(&e, TxnError::Replica(r) if r.is_range_mismatch()),
        "{e}"
    );
    n.store.merge_ranges(2, 10, &n).unwrap();
    n.serve_all();
    put(&key(5, 0), 3).unwrap();
    assert_eq!(n.get(&key(5, 0)), 3);
}
