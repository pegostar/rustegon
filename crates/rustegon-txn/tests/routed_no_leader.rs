// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! A gateway's range request while the range's lease is in transit (FR-MM-001, FR-MM-002,
//! PD-751; replication.md §2 "Request forwarding", *Refusals*).
//!
//! Node 2 coordinates a write into range 3, which node 1 serves. Its transport refuses the
//! first sends as a gateway does while a lease moves: a refusal that names the new holder is
//! rerouted at once (three attempts in all, unchanged); one that names **no** leader (the old
//! holder gave the lease away and the new one is not elected yet) pauses on the transport and
//! is tried again, a bounded number of times, instead of failing the client's statement within
//! a few milliseconds (gate failure of `tc_shd_004`, 2026-12-11: `range 1: replica is not the
//! leader (known leader: None)` right after the lease balancer moved range 1).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Arc, Mutex,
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
    NO_LEADER_ATTEMPTS, Range, RangeEvaluator, RangeTransport, RoutedRange, SendError,
    StaticRouter, TxnConfig, TxnCoordinator, TxnOptions,
};

/// A refusal node 2's transport answers instead of sending.
#[derive(Clone, Copy)]
enum Refusal {
    /// `RGN-3001` without a `leader` detail: the lease is in transit.
    NoLeader,
    /// `RGN-3001` naming node `n` as the leader.
    Leader(u64),
}

/// What node 2's next sends meet: `refusals` first, then `forever` if set, else node 1.
struct Net {
    coords: Mutex<BTreeMap<u64, TxnCoordinator>>,
    owner: BTreeMap<u64, u64>,
    refusals: Mutex<VecDeque<Refusal>>,
    forever: Option<Refusal>,
    pauses: AtomicU64,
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
        let refusal = self
            .net
            .refusals
            .lock()
            .unwrap()
            .pop_front()
            .or(self.net.forever);
        if let Some(refusal) = refusal {
            let e = Error::new(ErrorCode::NotLeaseholder, "lease in transit").with_retryable(true);
            let e = match refusal {
                Refusal::Leader(n) => e.with_detail("leader", n.to_string()),
                Refusal::NoLeader => e,
            };
            return Err(SendError::NotSent(e));
        }
        let owner = self.net.owner[&range_id];
        let co = self.net.coords.lock().unwrap()[&owner].clone();
        Ok(co.serve_range_request(&request))
    }

    fn pause(&self, _range_id: u64, _slice: Duration) -> bool {
        self.net.pauses.fetch_add(1, Ordering::Relaxed);
        false
    }
}

/// Node 2's coordinator (node 1 serves range 3, node 2 range 4) and the shared net.
fn gateway(refusals: &[Refusal], forever: Option<Refusal>) -> (Arc<Net>, TxnCoordinator) {
    let fs = Arc::new(SimFileSystem::new());
    let (a, b) = open_split(&fs).unwrap();
    let (a, b): (Arc<dyn Replica>, Arc<dyn Replica>) = (a, b);
    let net = Arc::new(Net {
        coords: Mutex::new(BTreeMap::new()),
        owner: BTreeMap::from([(RANGE, 1), (RANGE_B, 2)]),
        refusals: Mutex::new(refusals.iter().copied().collect()),
        forever,
        pauses: AtomicU64::new(0),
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
    let two = net.coords.lock().unwrap()[&2].clone();
    (net, two)
}

/// A key of range 3 (served by node 1).
fn key() -> Vec<u8> {
    vec![0x03, b'a', b'/', 1]
}

/// More leaderless refusals in a row than the three routed attempts: each pauses, the write
/// then reaches node 1 and commits.
#[test]
fn pd_751_refusals_naming_no_leader_pause_and_the_write_commits() {
    let (net, two) = gateway(&[Refusal::NoLeader; 4], None);
    let mut txn = two.begin(TxnOptions::default());
    txn.put(&key(), b"v".to_vec()).unwrap();
    txn.commit().unwrap();
    assert_eq!(net.pauses.load(Ordering::Relaxed), 4);
    assert_eq!(two.get_latest(&key()).unwrap().as_deref(), Some(&b"v"[..]));
}

/// Unchanged: refusals that name a holder are rerouted without a pause, three attempts in all.
#[test]
fn pd_751_refusals_naming_a_leader_still_end_after_three_attempts() {
    let (net, two) = gateway(&[Refusal::Leader(1); 3], None);
    let mut txn = two.begin(TxnOptions::default());
    let e = txn.put(&key(), b"v".to_vec()).unwrap_err();
    assert_eq!(e.code(), ErrorCode::NotLeaseholder, "{e:?}");
    assert_eq!(net.pauses.load(Ordering::Relaxed), 0);
}

/// A range that never gets a leader (quorum lost): the statement still ends, with the
/// retryable `RGN-3001`, after a bounded number of pauses, even on a transport whose pause
/// returns at once (a clock that does not move).
#[test]
fn pd_751_a_range_without_a_leader_still_answers_rgn_3001() {
    let (net, two) = gateway(&[], Some(Refusal::NoLeader));
    let mut txn = two.begin(TxnOptions::default());
    let e = txn.put(&key(), b"v".to_vec()).unwrap_err();
    assert_eq!(e.code(), ErrorCode::NotLeaseholder, "{e:?}");
    assert_eq!(
        net.pauses.load(Ordering::Relaxed),
        u64::from(NO_LEADER_ATTEMPTS)
    );
}
