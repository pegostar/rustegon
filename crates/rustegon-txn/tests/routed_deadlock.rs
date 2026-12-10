// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! A deadlock across two gateways whose ranges are led by different nodes (TC-TXN-006,
//! AC-TXN-007, FR-MM-001; transaction-management.md §13.4, §13.5; PD-560, PD-562).
//!
//! Two "nodes", each a coordinator with its own HLC and registry over `RoutedRange`s: node 1
//! serves range 3 (`[∅, split)`), node 2 range 4 (`[split, ∞)`). A request for a range the node
//! does not serve is encoded and evaluated by the serving node's
//! `TxnCoordinator::serve_range_request` (an in-memory transport: the frame is the wire), so
//! every range is evaluated only by its serving node's evaluator, as on a cluster. Neither
//! registry sees the other node's transaction: only the probes, which publish edges, read them
//! and mark the victim through range requests to the anchor ranges' serving nodes, can find the
//! cycle.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::{
    collections::BTreeMap,
    sync::{
        Arc, Barrier, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use common::{RANGE, RANGE_B, TestRng, open_split, split_key};
use rustegon_common::{Error, ErrorCode};
use rustegon_mvcc::{Hlc, Replica};
use rustegon_sim::SimFileSystem;
use rustegon_sim_api::{Clock, SystemClock};
use rustegon_txn::{
    Range, RangeEvaluator, RangeTransport, RoutedRange, SendError, StaticRouter, TxnConfig,
    TxnCoordinator, TxnError, TxnOptions,
};

/// Every node's coordinator, and which node serves each range.
struct Net {
    coords: Mutex<BTreeMap<u64, TxnCoordinator>>,
    owner: BTreeMap<u64, u64>,
    remote_requests: AtomicU64,
}

struct Transport {
    node: u64,
    net: Arc<Net>,
}

impl RangeTransport for Transport {
    fn serves(&self, range_id: u64) -> bool {
        self.net.owner.get(&range_id) == Some(&self.node)
    }

    fn send(
        &self,
        range_id: u64,
        request: Vec<u8>,
        _deadline: Option<Duration>,
    ) -> Result<Vec<u8>, SendError> {
        let owner = self.net.owner[&range_id];
        let co = self.net.coords.lock().unwrap().get(&owner).cloned();
        let co = co.ok_or_else(|| {
            SendError::NotSent(Error::new(ErrorCode::NotLeaseholder, "node down"))
        })?;
        self.net.remote_requests.fetch_add(1, Ordering::Relaxed);
        Ok(co.serve_range_request(&request))
    }
}

fn nodes() -> (Arc<Net>, TxnCoordinator, TxnCoordinator) {
    let fs = Arc::new(SimFileSystem::new());
    let (a, b) = open_split(&fs).unwrap();
    let (a, b): (Arc<dyn Replica>, Arc<dyn Replica>) = (a, b);
    let net = Arc::new(Net {
        coords: Mutex::new(BTreeMap::new()),
        owner: BTreeMap::from([(RANGE, 1), (RANGE_B, 2)]),
        remote_requests: AtomicU64::new(0),
    });
    let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
    let config = TxnConfig::default();
    for node in [1, 2] {
        let hlc = Arc::new(Hlc::new(Arc::clone(&clock)));
        let transport: Arc<dyn RangeTransport> = Arc::new(Transport {
            node,
            net: Arc::clone(&net),
        });
        let handle = |replica: &Arc<dyn Replica>| -> Range {
            let local = RangeEvaluator::new(
                Arc::clone(replica),
                Arc::clone(&hlc),
                config.ts_cache_capacity,
            );
            Arc::new(RoutedRange::new(
                Arc::new(local),
                Arc::clone(&transport),
                Arc::clone(&clock),
            ))
        };
        let router =
            StaticRouter::with_handles(vec![(Vec::new(), handle(&a)), (split_key(), handle(&b))])
                .unwrap();
        let co = TxnCoordinator::with_router(
            Arc::new(router),
            hlc,
            Arc::clone(&clock),
            TestRng::new(node),
            TxnConfig {
                fault_node: node,
                ..config.clone()
            },
        );
        net.coords.lock().unwrap().insert(node, co);
    }
    let co = |n: u64| net.coords.lock().unwrap()[&n].clone();
    let (one, two) = (co(1), co(2));
    (net, one, two)
}

/// A key below the split (range 3, served by node 1) or above it (range 4, node 2).
fn key(high: bool, n: u8) -> Vec<u8> {
    let mut k = if high { split_key() } else { vec![0x03, b'a'] };
    k.extend([b'/', n]);
    k
}

/// TC-TXN-006 across gateways: T1 (coordinated on node 1, anchored in range 3) and T2 (node 2,
/// range 4) each write their own key, then each writes the other's — evaluated on the other
/// node, where it meets the other's intent. Detected by the probes within the 1 s target plus
/// slack for a loaded host, with exactly one `RGN-2005` victim: the younger, T2 (equal
/// priorities, §5.2); T1 commits and its writes are visible from both nodes.
#[test]
fn tc_txn_006_two_cycle_across_gateways_led_by_different_nodes_has_one_victim() {
    let (net, one, two) = nodes();
    let (k1, k2) = (key(false, 1), key(true, 2));
    let mut t1 = one.begin(TxnOptions::default());
    t1.put(&k1, b"t1".to_vec()).unwrap();
    let mut t2 = two.begin(TxnOptions::default());
    t2.put(&k2, b"t2".to_vec()).unwrap();
    let before = net.remote_requests.load(Ordering::Relaxed);
    let barrier = Arc::new(Barrier::new(2));
    let clock = SystemClock::new();
    let start = clock.monotonic();
    let run = |mut txn: rustegon_txn::Txn, other: Vec<u8>, value: &'static [u8]| {
        let barrier = Arc::clone(&barrier);
        std::thread::spawn(move || {
            barrier.wait();
            let result = txn
                .put(&other, value.to_vec())
                .and_then(|()| txn.commit().map(|_| ()));
            if result.is_err() {
                let _ = txn.rollback();
            }
            (result, clock.monotonic())
        })
    };
    let h1 = run(t1, k2.clone(), b"t1");
    let h2 = run(t2, k1.clone(), b"t2");
    let (r1, _) = h1.join().unwrap();
    let (r2, done2) = h2.join().unwrap();
    assert!(r1.is_ok(), "the older transaction commits: {r1:?}");
    assert!(
        matches!(r2, Err(TxnError::Deadlock)),
        "one RGN-2005 victim: {r2:?}"
    );
    let detected = done2.saturating_sub(start);
    assert!(
        detected < Duration::from_secs(5),
        "detected after {detected:?}"
    );
    assert!(
        net.remote_requests.load(Ordering::Relaxed) > before,
        "the waits and probes went through the other node"
    );
    for co in [&one, &two] {
        assert_eq!(co.get_latest(&k1).unwrap().as_deref(), Some(&b"t1"[..]));
        assert_eq!(co.get_latest(&k2).unwrap().as_deref(), Some(&b"t1"[..]));
        assert_eq!(co.live_transactions(), 0);
    }
}
