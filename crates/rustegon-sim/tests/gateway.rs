// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Gateway-side coordination over ranges led by different nodes (FR-MM-001, FR-TXN-004,
//! TC-MM-007 at store level; transaction-management.md §13.5; PD-550…PD-553).
//!
//! Three Raft nodes of the simulation harness hold two ranges cut at a database boundary;
//! range 1 is led by node 1, range 2 by node 2, and node 3 leads nothing. Every node runs its
//! own coordinator (own HLC) over `RoutedRange`s of its own replicas: a request is evaluated on
//! the node when it serves the range, else sent to the leaseholder, here an in-process call of
//! that node's `TxnCoordinator::serve_range_request` with the encoded frame. The transport of
//! each node routes by a cache that only refusals update, as a gateway's range cache does.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use rustegon_cluster::raft_replica::RaftReplica;
use rustegon_common::{Error, ErrorCode};
use rustegon_mvcc::Hlc;
use rustegon_sim::workload::{
    clock::SimClock,
    cluster::{Cluster, ClusterConfig, range_key},
    rng::SimRng,
};
use rustegon_txn::{
    Isolation, OrphanStatus, Range, RangeEvaluator, RangeTransport, RoutedRange, SendError,
    StaticRouter, TxnConfig, TxnCoordinator, TxnError, TxnOptions,
};

const START: Duration = Duration::from_hours(490_896);
const TICK: Duration = Duration::from_micros(10);
const LIVENESS: Duration = Duration::from_millis(50);
/// Clocks are one simulated clock here, but HLCs of different nodes diverge in their logical
/// part: the uncertainty interval orders a read after a commit another gateway acknowledged.
const MAX_CLOCK_OFFSET: Duration = Duration::from_millis(20);
const NODES: u64 = 3;

/// What every node's transport shares: the cluster, every node's coordinator and counters.
struct Net {
    cluster: Arc<Cluster>,
    coords: Mutex<BTreeMap<u64, TxnCoordinator>>,
    /// `(gateway, range)` → node the gateway sends to; set at start, changed by refusals.
    routes: Mutex<BTreeMap<(u64, u64), u64>>,
    sent: AtomicU64,
    refusals: AtomicU64,
}

struct NodeTransport {
    node: u64,
    net: Arc<Net>,
}

impl RangeTransport for NodeTransport {
    fn serves(&self, range_id: u64) -> bool {
        self.net.cluster.serves(self.node, range_id)
    }

    fn send(
        &self,
        range_id: u64,
        request: Vec<u8>,
        _deadline: Option<Duration>,
    ) -> Result<Vec<u8>, SendError> {
        let target = self
            .net
            .routes
            .lock()
            .unwrap()
            .get(&(self.node, range_id))
            .copied()
            // No cached route (a refusal named nobody): the leader this node knows of.
            .or_else(|| self.net.cluster.leader(range_id).map(|(node, _)| node));
        let target = target.filter(|t| *t != self.node).ok_or_else(|| {
            SendError::NotSent(Error::new(
                ErrorCode::NotLeaseholder,
                "no leaseholder known",
            ))
        })?;
        let co = self.net.coords.lock().unwrap().get(&target).cloned();
        let co = co.ok_or_else(|| {
            SendError::NotSent(Error::new(ErrorCode::NotLeaseholder, "node down"))
        })?;
        self.net.sent.fetch_add(1, Ordering::SeqCst);
        // Another node's coordinator evaluates it (in-process: the frame is the wire).
        Ok(co.serve_range_request(&request))
    }

    fn refused(&self, range_id: u64, error: &Error) {
        self.net.refusals.fetch_add(1, Ordering::SeqCst);
        let leader = error.details().get("leader").and_then(|l| l.parse().ok());
        let mut routes = self.net.routes.lock().unwrap();
        match leader {
            Some(node) => routes.insert((self.node, range_id), node),
            None => routes.remove(&(self.node, range_id)),
        };
    }
}

struct Fixture {
    net: Arc<Net>,
    clock: Arc<SimClock>,
}

impl Fixture {
    /// Range 1 led by node 1, range 2 by node 2, a coordinator per node, routes cached.
    fn new(seed: u64) -> Self {
        let cluster = Cluster::new(ClusterConfig {
            placement: false,
            bit_flips: false,
            seed,
            nodes: NODES,
            ranges: 2,
            faults: false,
        })
        .unwrap();
        for (range, node) in [(1, 1), (2, 2)] {
            move_leader(&cluster, range, node);
        }
        // A uniform tick: the stall tick of the workloads would age a transaction past its
        // 50 ms liveness within one operation (no driver steps here).
        let clock = Arc::new(SimClock::new(START, TICK, TICK));
        let net = Arc::new(Net {
            cluster: Arc::clone(&cluster),
            coords: Mutex::new(BTreeMap::new()),
            routes: Mutex::new(BTreeMap::new()),
            sent: AtomicU64::new(0),
            refusals: AtomicU64::new(0),
        });
        let fixture = Self { net, clock };
        for node in 1..=NODES {
            fixture.open(node);
        }
        fixture
    }

    /// Opens node `node`'s coordinator: an HLC of its own, a `RoutedRange` per range over the
    /// node's own replica.
    fn open(&self, node: u64) {
        self.open_with(node, LIVENESS);
    }

    /// [`Self::open`] with the node's own `txn.liveness_timeout`.
    fn open_with(&self, node: u64, liveness: Duration) {
        let cluster = &self.net.cluster;
        let store = cluster.store(node).unwrap();
        let hlc = Arc::new(Hlc::new(self.clock.clone()));
        let config = TxnConfig {
            liveness_timeout: liveness,
            heartbeat_interval: LIVENESS / 5,
            wait_slice: Duration::ZERO,
            max_clock_offset: MAX_CLOCK_OFFSET,
            fault_node: node,
            ..TxnConfig::default()
        };
        let transport = Arc::new(NodeTransport {
            node,
            net: Arc::clone(&self.net),
        });
        let mut ranges: Vec<(Vec<u8>, Range)> = Vec::new();
        for d in cluster.descriptors().unwrap() {
            let pump = Arc::clone(cluster);
            let replica = RaftReplica::new(Arc::clone(&store), d.range_id, None)
                .with_idle(Arc::new(move || pump.pump()));
            let local = RangeEvaluator::new(
                Arc::new(replica),
                Arc::clone(&hlc),
                config.ts_cache_capacity,
            );
            let routed = RoutedRange::new(Arc::new(local), transport.clone(), self.clock.clone());
            ranges.push((d.start, Arc::new(routed)));
            let leader = cluster.leader(d.range_id).unwrap().0;
            self.net
                .routes
                .lock()
                .unwrap()
                .insert((node, d.range_id), leader);
        }
        let co = TxnCoordinator::with_router(
            Arc::new(StaticRouter::with_handles(ranges).unwrap()),
            hlc,
            self.clock.clone(),
            Arc::new(SimRng::new(node)),
            config,
        );
        self.net.coords.lock().unwrap().insert(node, co);
    }

    fn co(&self, node: u64) -> TxnCoordinator {
        self.net.coords.lock().unwrap()[&node].clone()
    }

    /// Reads `key` through `node` at a fresh timestamp.
    fn read(&self, node: u64, key: &[u8]) -> Option<Vec<u8>> {
        self.co(node).get_latest(key).unwrap().map(|v| v.to_vec())
    }
}

/// Moves `range`'s leadership to `node` and pumps until it serves it and no other node does.
/// The harness runs without leases (`Cluster`): until the old leader hears of the new term it
/// still believes it leads, which leases exclude in `rustegond` (replication.md §4); the tests
/// start once the move is complete.
fn move_leader(cluster: &Arc<Cluster>, range: u64, node: u64) {
    let (leader, store) = cluster.wait_leader(range).unwrap();
    if leader != node {
        store.transfer_leader(range, node).unwrap();
    }
    for _ in 0..20_000 {
        let alone = (1..=NODES).all(|n| n == node || !cluster.serves(n, range));
        if cluster.serves(node, range) && alone {
            return;
        }
        cluster.pump();
    }
    panic!("node {node} never served range {range}");
}

fn value(s: &str) -> Vec<u8> {
    s.as_bytes().to_vec()
}

/// Every gateway commits a transaction writing both ranges (parallel commit across two
/// leaseholders), and every node reads both writes back at a fresh timestamp: the writes are
/// atomic and the reads linearizable, whichever node coordinates or reads. A scan across the
/// range boundary from the node leading nothing sees one snapshot of both ranges. No refusal
/// happens while leaderships are stable.
#[test]
fn fr_mm_001_every_gateway_commits_across_ranges_led_by_different_nodes() {
    let f = Fixture::new(11);
    for gateway in 1..=NODES {
        let (a, b) = (range_key(1, gateway), range_key(2, gateway));
        let v = value(&format!("from {gateway}"));
        let ((), info) = f
            .co(gateway)
            .run(&TxnOptions::default(), 5, |t| {
                t.put(&a, v.clone())?;
                t.put(&b, v.clone())
            })
            .unwrap();
        assert!(info.commit_ts > rustegon_mvcc::Timestamp::MIN);
        for reader in 1..=NODES {
            assert_eq!(
                f.read(reader, &a),
                Some(v.clone()),
                "gw {gateway} rd {reader}"
            );
            assert_eq!(
                f.read(reader, &b),
                Some(v.clone()),
                "gw {gateway} rd {reader}"
            );
        }
    }
    // One snapshot across the boundary, from the node that leads nothing.
    let (rows, _) = f
        .co(3)
        .run(&TxnOptions::default(), 5, |t| {
            t.scan(&range_key(1, 0), &range_key(2, u64::MAX), 100)
        })
        .unwrap();
    assert_eq!(rows.len(), 6, "three keys in each range");
    assert_eq!(f.net.refusals.load(Ordering::SeqCst), 0);
    assert!(
        f.net.sent.load(Ordering::SeqCst) > 0,
        "node 3 evaluated remotely"
    );
    for node in 1..=NODES {
        assert_eq!(f.co(node).live_transactions(), 0);
    }
}

/// Read-modify-writes of one counter through alternating gateways, local and remote to the
/// counter's leaseholder: `Txn::update` under one latch on the leaseholder, a registered read
/// and a (READ COMMITTED: strict) write elsewhere (PD-552); no increment is lost.
#[test]
fn fr_mm_001_increments_through_different_gateways_are_not_lost() {
    let f = Fixture::new(12);
    let key = range_key(2, 7);
    for isolation in [Isolation::Serializable, Isolation::ReadCommitted] {
        let start = f
            .read(1, &key)
            .map_or(0, |v| String::from_utf8_lossy(&v).parse::<u64>().unwrap());
        let options = TxnOptions {
            isolation,
            ..TxnOptions::default()
        };
        for round in 0..6 {
            let gateways = [1 + round % 3, 1 + (round + 1) % 3];
            for gateway in gateways {
                f.co(gateway)
                    .run(&options, 20, |t| {
                        t.update(&key, |v| {
                            let n =
                                v.map_or(0, |v| String::from_utf8_lossy(v).parse::<u64>().unwrap());
                            Some(rustegon_mvcc::VersionValue::Value(
                                value(&(n + 1).to_string()).into(),
                            ))
                        })
                        .map(|_| ())
                    })
                    .unwrap();
            }
        }
        let end = String::from_utf8_lossy(&f.read(3, &key).unwrap())
            .parse::<u64>()
            .unwrap();
        assert_eq!(end, start + 12, "{isolation:?}");
    }
}

/// A holder coordinated by another node is known to a writer through its record only (PD-553).
/// Node 1 coordinates a holder whose in-memory liveness is long but whose record is not
/// heartbeated; a writer on node 3 meets its intent, finds the record expired (node 3's and the
/// leaseholder's 50 ms rule), aborts it through the record and commits. The holder, still
/// running on node 1, then tries to commit: its record says `ABORTED`, so the commit is refused
/// (`RGN-2002`, retryable) instead of applying over the abort, and the writer's value stays.
#[test]
fn pd_553_a_remote_pusher_aborts_an_expired_holder_and_its_commit_is_refused() {
    let f = Fixture::new(15);
    f.open_with(1, Duration::from_secs(600));
    let key = range_key(2, 9);
    let mut holder = f.co(1).begin(TxnOptions::default());
    holder.put(&key, value("holder")).unwrap();
    let id = holder.id();
    f.clock.advance(LIVENESS * 4);
    let ((), _) = f
        .co(3)
        .run(&TxnOptions::default(), 5, |t| t.put(&key, value("pusher")))
        .unwrap();
    let err = holder.commit().unwrap_err();
    assert!(
        matches!(err, TxnError::Aborted { .. }) && err.is_retryable(),
        "{err}"
    );
    assert!(!f.co(1).is_live(&id), "the holder cleaned up");
    for reader in 1..=NODES {
        assert_eq!(f.read(reader, &key), Some(value("pusher")));
    }
}

/// A leadership move leaves gateways with a stale route (PD-550). In this harness, which has no
/// leases, the old leader's read fence lets the request evaluate, and its proposal is refused
/// before the log append (PD-610: `Unproposed`, nothing logged): the old leader answers the
/// refusal `RGN-3001`, the gateway drops the route and reroutes within the same request, as
/// the old holder's read fence makes it do with leases (`bins/rustegond/tests/cluster.rs`).
/// Before PD-610 the attempt failed (`ProposeFailed`, possibly logged) and the client retried.
#[test]
fn pd_550_a_stale_route_after_a_leader_move_is_dropped_and_the_retry_succeeds() {
    let f = Fixture::new(13);
    move_leader(&f.net.cluster, 2, 1);
    let key = range_key(2, 1);
    let mut first = f.co(3).begin(TxnOptions::default());
    first.put(&key, value("stale")).unwrap();
    first.commit().unwrap();
    assert!(
        f.net.refusals.load(Ordering::SeqCst) >= 1,
        "the stale route was refused"
    );
    assert_ne!(
        f.net.routes.lock().unwrap().get(&(3, 2)),
        Some(&2),
        "stale route dropped"
    );
    f.co(3)
        .run(&TxnOptions::default(), 3, |t| {
            t.put(&key, value("after the move"))
        })
        .unwrap();
    for reader in 1..=NODES {
        assert_eq!(f.read(reader, &key), Some(value("after the move")));
    }
}

/// A gateway dies right after its parallel commit's `STAGING` record is durable (TC-TXN-010
/// across nodes): its client got `RGN-2006`; once the record's heartbeat expires another node
/// recovers the record (every in-flight write present: committed) and both writes are visible
/// everywhere. A second transaction, whose gateway dies before staging, is aborted by the same
/// path and none of its writes appear.
#[test]
fn pd_553_a_gateway_crash_mid_commit_is_resolved_by_status_recovery() {
    let f = Fixture::new(14);
    let cluster = Arc::clone(&f.net.cluster);
    let _hook = cluster.install_hook();
    for (point, committed) in [
        ("txn.pc.after_staging", true),
        ("txn.pc.after_verify", false),
    ] {
        let tag = if committed { "staged" } else { "verified" };
        let (a, b) = (
            range_key(1, 100 + u64::from(committed)),
            range_key(2, 100 + u64::from(committed)),
        );
        cluster.arm(point, 1);
        let mut txn = f.co(3).begin(TxnOptions::default());
        txn.put(&a, value(tag)).unwrap();
        txn.put(&b, value(tag)).unwrap();
        let id = txn.id();
        let err = txn.commit().unwrap_err();
        assert!(
            matches!(err, TxnError::CommitOutcomeUnknown(_)),
            "{point}: {err}"
        );
        assert_eq!(cluster.doomed(), vec![3], "the gateway crashed");
        // The gateway is gone: its registry with it.
        drop(txn);
        f.net.coords.lock().unwrap().remove(&3);
        // Its record expires; another node decides it.
        f.clock.advance(LIVENESS * 4);
        let status = f.co(1).orphan_status(&id).unwrap();
        let expected = if committed {
            OrphanStatus::Committed
        } else {
            OrphanStatus::Aborted
        };
        assert_eq!(status, Some(expected), "{point}");
        for reader in [1, 2] {
            let seen = (f.read(reader, &a), f.read(reader, &b));
            if committed {
                assert_eq!(seen, (Some(value(tag)), Some(value(tag))), "{point}");
            } else {
                assert_eq!(seen, (None, None), "{point}");
            }
        }
        // The gateway comes back with a fresh coordinator.
        cluster
            .restart(3, 3, rustegon_sim::CrashMode::Clean)
            .unwrap();
        f.open(3);
    }
}
