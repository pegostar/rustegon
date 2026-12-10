// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! `RaftReplica` / `RaftStore` (FR-REP-001, FR-CON-004; replication.md §2 "Raft groups over
//! raft-rs"): the `Replica` contract over a Raft group, with real threads on a group of one and
//! with a simulated network on a group of three.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::Path,
    sync::{Arc, Mutex},
};

use common::{LOG_DIR, LSM_DIR, Op, RANGE, command, engine_options, key};
use rustegon_cluster::raft_replica::{RaftReplica, RaftStore, RangeOptions, Ticket, Transport};
use rustegon_mvcc::{Replica, ReplicaError};
use rustegon_raft::{
    LogStore, LogStoreOptions,
    group::{Membership, PeerMessage},
};
use rustegon_sim::SimFileSystem;
use rustegon_storage::LsmEngine;

/// The network of a test: queued messages, and a node cut off from the others.
#[derive(Default)]
struct Net {
    queue: Mutex<VecDeque<PeerMessage>>,
    cut: Mutex<Option<u64>>,
}

impl Transport for Net {
    fn send(&self, _range_id: u64, message: PeerMessage) {
        self.queue.lock().unwrap().push_back(message);
    }
}

fn open(
    fs: &Arc<SimFileSystem>,
    net: &Arc<Net>,
    replica_id: u64,
    voters: &[u64],
) -> Arc<RaftStore> {
    let engine =
        Arc::new(LsmEngine::open(fs.clone(), Path::new(LSM_DIR), engine_options()).unwrap());
    let options = LogStoreOptions {
        segment_size: 1 << 20,
        encryption: None,
        archive_floor: None,
    };
    let log = LogStore::open(fs.clone(), Path::new(LOG_DIR), options).unwrap();
    let store = Arc::new(RaftStore::new(
        engine,
        Arc::new(Mutex::new(log)),
        net.clone(),
    ));
    store
        .open_range(&RangeOptions {
            range_id: RANGE,
            replica_id,
            bootstrap: Membership::voters(voters),
            // Different per node, constant per node: the test decides who times out first.
            election_ticks: 10 + 3 * usize::try_from(replica_id).unwrap(),
            heartbeat_ticks: 2,
            election_jitter_ticks: 1,
            log_retention_entries: rustegon_raft::settings::DEFAULT_LOG_RETENTION_ENTRIES,
        })
        .unwrap();
    store
}

fn data(store: &RaftStore) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut data = BTreeMap::new();
    let mut it = store.engine().iterator(None).unwrap();
    it.seek(&[0x03]).unwrap();
    while it.valid() {
        data.insert(it.key().to_vec(), it.value().to_vec());
        it.next().unwrap();
    }
    data
}

#[test]
fn fr_rep_001_single_voter_replica_serves_concurrent_proposals_and_reopens() {
    const THREADS: u8 = 4;
    const EACH: u8 = 25;
    let fs = Arc::new(SimFileSystem::new());
    let net = Arc::new(Net::default());
    let store = open(&fs, &net, 1, &[1]);
    assert!(store.is_leader(RANGE), "a group of one leads at once");
    let replica = RaftReplica::new(store.clone(), RANGE, None);

    let indexes: Vec<u64> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..THREADS)
            .map(|t| {
                let replica = &replica;
                scope.spawn(move || {
                    (0..EACH)
                        .map(|i| {
                            let k = t * EACH + i;
                            let cmd = command(&[Op::Put(k, vec![k])], u64::from(k) + 1);
                            // `Ok` is the acknowledgement: applied, at a position of its own.
                            replica.propose(cmd, None).unwrap().applied_index
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    });
    let total = usize::from(THREADS * EACH);
    assert_eq!(indexes.iter().collect::<BTreeSet<_>>().len(), total);
    // Index 1 is the leader's empty entry.
    assert_eq!(replica.applied_index(), 1 + u64::from(THREADS * EACH));
    assert_eq!(data(&store).len(), total);
    assert!(net.queue.lock().unwrap().is_empty(), "nobody to talk to");

    // A restart loses the memtables: the engine names an earlier position and the log gives
    // the rest back.
    let before = data(&store);
    drop(replica);
    drop(store);
    let store = open(&fs, &net, 1, &[1]);
    assert_eq!(data(&store), before);
    // One more empty entry: the new term's.
    assert_eq!(
        store.applied_state(RANGE).applied_index,
        2 + u64::from(THREADS * EACH)
    );
    let replica = RaftReplica::new(store, RANGE, None);
    let state = replica
        .propose(command(&[Op::Delete(0)], 1000), None)
        .unwrap();
    assert_eq!(state.applied_index, 3 + u64::from(THREADS * EACH));
    assert_eq!(state, replica.applied_state());
}

/// One step of simulated time: every node ticks, then every queued message is delivered
/// (those from or to the cut-off node are lost).
fn step(stores: &BTreeMap<u64, Arc<RaftStore>>, net: &Net) {
    for store in stores.values() {
        store.tick();
    }
    loop {
        let Some(message) = net.queue.lock().unwrap().pop_front() else {
            break;
        };
        let cut = *net.cut.lock().unwrap();
        if cut.is_some_and(|c| c == message.from() || c == message.to()) {
            continue;
        }
        stores[&message.to()].step(RANGE, message);
    }
}

fn run_until(
    stores: &BTreeMap<u64, Arc<RaftStore>>,
    net: &Net,
    what: &str,
    mut done: impl FnMut() -> bool,
) {
    for _ in 0..2000 {
        if done() {
            return;
        }
        step(stores, net);
    }
    panic!("never happened: {what}");
}

/// A leader that takes proposals: it applied an entry of its own term (PD-271).
fn leader(stores: &BTreeMap<u64, Arc<RaftStore>>, except: Option<u64>) -> Option<u64> {
    stores
        .iter()
        .find(|(id, s)| Some(**id) != except && s.leads_applied(RANGE))
        .map(|(id, _)| *id)
}

/// PD-271: a new leader refuses proposals until it applied an entry of its own term, because
/// entries of earlier leaders still unapplied would be ordered before the proposal while its
/// evaluation could not see them (a transaction aborted on a record whose commit was such an
/// entry). Messages are delivered one at a time to catch the leader in that window.
#[test]
fn fr_con_004_new_leader_refuses_proposals_until_it_applied_its_own_term() {
    let net = Arc::new(Net::default());
    let stores: BTreeMap<u64, Arc<RaftStore>> = (1..=3)
        .map(|id| {
            (
                id,
                open(&Arc::new(SimFileSystem::new()), &net, id, &[1, 2, 3]),
            )
        })
        .collect();
    let mut refused_in_window = 0;
    for _ in 0..2000 {
        if leader(&stores, None).is_some() {
            break;
        }
        for store in stores.values() {
            store.tick();
        }
        loop {
            let Some(message) = net.queue.lock().unwrap().pop_front() else {
                break;
            };
            stores[&message.to()].step(RANGE, message);
            for store in stores.values() {
                if store.is_leader(RANGE) && !store.leads_applied(RANGE) {
                    let refused = store.start(RANGE, &command(&[Op::Put(1, vec![1])], 1));
                    assert!(
                        matches!(refused, Err(ReplicaError::NotLeader { .. })),
                        "{refused:?}"
                    );
                    refused_in_window += 1;
                }
            }
        }
    }
    assert!(
        refused_in_window > 0,
        "the leader was never seen before its own entry applied"
    );
    let id = leader(&stores, None).expect("a leader that applied its own term");
    let ticket = stores[&id]
        .start(RANGE, &command(&[Op::Put(2, vec![2])], 2))
        .unwrap();
    let mut outcome = None;
    run_until(&stores, &net, "the acknowledgement", || {
        outcome = outcome.take().or_else(|| stores[&id].poll(&ticket));
        outcome.is_some()
    });
    outcome.unwrap().unwrap();
    // Nothing of the refused proposals was logged.
    assert!(!data(&stores[&id]).contains_key(&key(1)));
}

#[test]
fn fr_con_004_proposal_is_acknowledged_by_a_majority_or_refused_after_a_leader_change() {
    let net = Arc::new(Net::default());
    let stores: BTreeMap<u64, Arc<RaftStore>> = (1..=3)
        .map(|id| {
            (
                id,
                open(&Arc::new(SimFileSystem::new()), &net, id, &[1, 2, 3]),
            )
        })
        .collect();
    run_until(&stores, &net, "a first leader", || {
        leader(&stores, None).is_some()
    });
    let first = leader(&stores, None).unwrap();

    // Proposals on the leader are acknowledged and applied on every node.
    let tickets: Vec<Ticket> = (0..20u8)
        .map(|k| {
            let cmd = command(&[Op::Put(k, vec![k])], u64::from(k) + 1);
            stores[&first].start(RANGE, &cmd).unwrap()
        })
        .collect();
    let mut acknowledged = Vec::new();
    run_until(&stores, &net, "20 acknowledgements", || {
        // A known outcome is returned once: collect them as they come.
        for ticket in &tickets[acknowledged.len()..] {
            match stores[&first].poll(ticket) {
                Some(outcome) => acknowledged.push(outcome.unwrap().applied_index),
                None => break,
            }
        }
        acknowledged.len() == tickets.len()
    });
    assert_eq!(
        acknowledged,
        tickets.iter().map(Ticket::index).collect::<Vec<_>>()
    );
    // A follower refuses a proposal and names the leader.
    let follower = stores.keys().copied().find(|id| *id != first).unwrap();
    let refused = stores[&follower].start(RANGE, &command(&[Op::Delete(0)], 50));
    assert!(
        matches!(refused, Err(ReplicaError::NotLeader { leader: Some(l), .. }) if l == first),
        "{refused:?}"
    );

    // Cut off, the leader still takes a proposal; it cannot reach a majority.
    *net.cut.lock().unwrap() = Some(first);
    let lost = stores[&first]
        .start(RANGE, &command(&[Op::Put(99, vec![1])], 60))
        .unwrap();
    run_until(&stores, &net, "a second leader", || {
        leader(&stores, Some(first)).is_some() && !stores[&first].is_leader(RANGE)
    });
    assert!(
        stores[&first].poll(&lost).is_none(),
        "not acknowledged, and not refused before the node hears of the new term"
    );
    let second = leader(&stores, Some(first)).unwrap();

    // Healed: the new leader's proposal is acknowledged, the old one's is refused.
    *net.cut.lock().unwrap() = None;
    let kept = stores[&second]
        .start(RANGE, &command(&[Op::Put(98, vec![2])], 70))
        .unwrap();
    let mut outcome = None;
    run_until(&stores, &net, "the second leader's acknowledgement", || {
        outcome = outcome.take().or_else(|| stores[&second].poll(&kept));
        outcome.is_some()
    });
    let state = outcome.unwrap().unwrap();
    let mut refused = None;
    run_until(
        &stores,
        &net,
        "the old leader learns of the new term",
        || {
            refused = refused.take().or_else(|| stores[&first].poll(&lost));
            refused.is_some()
                && stores[&first].applied_state(RANGE).applied_index >= state.applied_index
        },
    );
    assert!(
        matches!(refused, Some(Err(ReplicaError::NotLeader { .. }))),
        "{refused:?}"
    );

    // Every node holds the acknowledged commands and not the refused one.
    run_until(&stores, &net, "equal applied states", || {
        let states: BTreeSet<u64> = stores
            .values()
            .map(|s| s.applied_state(RANGE).applied_index)
            .collect();
        states.len() == 1
    });
    let expected = data(&stores[&second]);
    assert_eq!(expected.len(), 21);
    assert!(expected.contains_key(&key(98)) && !expected.contains_key(&key(99)));
    for store in stores.values() {
        assert_eq!(data(store), expected);
        assert_eq!(
            store.applied_state(RANGE),
            stores[&second].applied_state(RANGE)
        );
    }
}

/// PD-271, the multi-threaded half: an evaluation fenced in one term is refused at proposal if
/// the leadership changed meanwhile, even when it came back to the same node (entries of the
/// other leader may have applied after the evaluation read the state).
#[test]
fn fr_con_004_proposal_refused_when_the_term_changed_since_evaluation() {
    let net = Arc::new(Net::default());
    let stores: BTreeMap<u64, Arc<RaftStore>> = (1..=3)
        .map(|id| {
            (
                id,
                open(&Arc::new(SimFileSystem::new()), &net, id, &[1, 2, 3]),
            )
        })
        .collect();
    run_until(&stores, &net, "a leader", || {
        leader(&stores, None).is_some()
    });
    let first = leader(&stores, None).unwrap();
    let (pump_stores, pump_net) = (stores.clone(), Arc::clone(&net));
    let replica = RaftReplica::new(Arc::clone(&stores[&first]), RANGE, None)
        .with_idle(Arc::new(move || step(&pump_stores, &pump_net)));

    // Same term: the fenced proposal is acknowledged.
    replica.fence();
    replica
        .propose(command(&[Op::Put(1, vec![1])], 1), None)
        .unwrap();

    // Fenced, then the leadership leaves and comes back.
    replica.fence();
    let term_before = stores[&first].fence_term(RANGE).unwrap();
    let other = stores.keys().copied().find(|id| *id != first).unwrap();
    stores[&first].transfer_leader(RANGE, other).unwrap();
    run_until(&stores, &net, "the other node leads", || {
        stores[&other].leads_applied(RANGE)
    });
    stores[&other].transfer_leader(RANGE, first).unwrap();
    run_until(&stores, &net, "the first node leads again", || {
        stores[&first].leads_applied(RANGE)
    });
    assert!(stores[&first].fence_term(RANGE).unwrap() > term_before);
    // Refused before the append (PD-610): `Unproposed`, never logged.
    let refused = replica.propose(command(&[Op::Put(2, vec![2])], 2), None);
    assert!(
        matches!(refused, Err(ReplicaError::Unproposed { .. })),
        "{refused:?}"
    );

    // A new fence in the new term proposes again.
    replica.fence();
    replica
        .propose(command(&[Op::Put(3, vec![3])], 3), None)
        .unwrap();
    assert!(!data(&stores[&first]).contains_key(&key(2)));
}

/// replication.md §2 "Raft replica": while its leader hands the leadership over, raft-rs drops
/// every proposal; the refusal must be the retryable `RGN-3001`, not a permanent error
/// (campaign seed 0x1cb6 of `rep-008-transfer-leases`, 2026-12-03).
#[test]
fn fr_con_004_proposal_during_a_leader_transfer_is_not_leader() {
    let net = Arc::new(Net::default());
    let stores: BTreeMap<u64, Arc<RaftStore>> = (1..=3)
        .map(|id| {
            (
                id,
                open(&Arc::new(SimFileSystem::new()), &net, id, &[1, 2, 3]),
            )
        })
        .collect();
    run_until(&stores, &net, "a leader", || {
        leader(&stores, None).is_some()
    });
    let first = leader(&stores, None).unwrap();
    let other = stores.keys().copied().find(|id| *id != first).unwrap();
    // Nothing delivered yet: the transfer is still in progress on `first`.
    stores[&first].transfer_leader(RANGE, other).unwrap();
    let refused = stores[&first].start(RANGE, &command(&[Op::Put(1, vec![1])], 1));
    assert!(
        matches!(refused, Err(ReplicaError::NotLeader { .. })),
        "{refused:?}"
    );
}

/// FR-CON-004 (replication.md §2 "Raft replica", liveness limit): a leader cut off for good
/// never learns the outcome of a proposal (no tick, no message ever arrives here), so an
/// unbounded wait would hang. Bounded by a deadline it ends there with "outcome unknown"
/// (`RGN-3002`, not retryable; `RGN-2006` for a commit at the transaction layer) and forgets
/// the proposal.
#[test]
fn fr_con_004_wait_on_a_cut_off_leader_ends_at_the_deadline_with_outcome_unknown() {
    use std::time::Duration;

    use rustegon_common::ErrorCode;
    use rustegon_sim_api::{Clock, SystemClock};

    let net = Arc::new(Net::default());
    let stores: BTreeMap<u64, Arc<RaftStore>> = (1..=3)
        .map(|id| {
            (
                id,
                open(&Arc::new(SimFileSystem::new()), &net, id, &[1, 2, 3]),
            )
        })
        .collect();
    run_until(&stores, &net, "a leader", || {
        leader(&stores, None).is_some()
    });
    let id = leader(&stores, None).unwrap();
    // From now on nothing is ticked or delivered: the leader is cut off for good.
    net.queue.lock().unwrap().clear();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
    let limit = Duration::from_millis(300);
    let started = clock.monotonic();
    let replica = RaftReplica::new(Arc::clone(&stores[&id]), RANGE, None)
        .with_wait_limit(Arc::clone(&clock), limit);
    let err = replica
        .propose(command(&[Op::Put(1, vec![1])], 1), None)
        .unwrap_err();
    let waited = clock.monotonic().saturating_sub(started);
    assert!(
        waited >= limit && waited < Duration::from_secs(10),
        "{waited:?}"
    );
    assert_eq!(err.code(), ErrorCode::Unavailable, "{err}");
    assert!(!rustegon_common::Error::from(err).retryable());

    // The store-level call behaves the same, and the expired proposal is forgotten.
    let ticket = stores[&id]
        .start(RANGE, &command(&[Op::Put(2, vec![2])], 2))
        .unwrap();
    let deadline = clock.monotonic() + Duration::from_millis(50);
    let err = stores[&id]
        .wait_until(&ticket, clock.as_ref(), deadline)
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Unavailable);
    assert!(matches!(
        stores[&id].poll(&ticket),
        Some(Err(ReplicaError::Mvcc(_)))
    ));
}

/// PD-301: the request's own deadline, passed to `Replica::propose`, bounds the wait of a
/// replica without a wait limit; with both, the earlier one wins.
#[test]
fn fr_con_004_propose_deadline_bounds_the_wait_on_a_cut_off_leader() {
    use std::time::Duration;

    use rustegon_common::ErrorCode;
    use rustegon_sim_api::{Clock, SystemClock};

    let net = Arc::new(Net::default());
    let stores: BTreeMap<u64, Arc<RaftStore>> = (1..=3)
        .map(|id| {
            (
                id,
                open(&Arc::new(SimFileSystem::new()), &net, id, &[1, 2, 3]),
            )
        })
        .collect();
    run_until(&stores, &net, "a leader", || {
        leader(&stores, None).is_some()
    });
    let id = leader(&stores, None).unwrap();
    net.queue.lock().unwrap().clear();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
    let deadline_in = Duration::from_millis(200);
    let replicas = [
        RaftReplica::new(Arc::clone(&stores[&id]), RANGE, None).with_clock(Arc::clone(&clock)),
        RaftReplica::new(Arc::clone(&stores[&id]), RANGE, None)
            .with_wait_limit(Arc::clone(&clock), Duration::from_secs(60)),
    ];
    for (i, replica) in replicas.iter().enumerate() {
        let k = u8::try_from(i).unwrap() + 10;
        let started = clock.monotonic();
        let err = replica
            .propose(
                command(&[Op::Put(k, vec![k])], u64::from(k)),
                Some(started + deadline_in),
            )
            .unwrap_err();
        let waited = clock.monotonic().saturating_sub(started);
        assert!(
            waited >= deadline_in && waited < Duration::from_secs(10),
            "{i}: {waited:?}"
        );
        assert_eq!(err.code(), ErrorCode::Unavailable, "{err}");
    }
}

/// PD-611, the other side of the boundary: a proposal `RaftReplica::propose` appended to the
/// leader's log, then lost to a leader change (another term's entry applied at its index),
/// answers `NotLeader`, never `Unproposed`: the transaction layer must treat it as possibly
/// applied (`RGN-2006`).
#[test]
fn fr_con_004_a_proposal_dropped_after_its_append_is_not_unproposed() {
    let net = Arc::new(Net::default());
    let stores: BTreeMap<u64, Arc<RaftStore>> = (1..=3)
        .map(|id| {
            (
                id,
                open(&Arc::new(SimFileSystem::new()), &net, id, &[1, 2, 3]),
            )
        })
        .collect();
    run_until(&stores, &net, "a leader", || {
        leader(&stores, None).is_some()
    });
    let first = leader(&stores, None).unwrap();
    // Cut off, the leader appends the proposal but cannot commit it; once another node leads,
    // the network heals and the new leader's entries replace it.
    *net.cut.lock().unwrap() = Some(first);
    let (pump_stores, pump_net) = (stores.clone(), Arc::clone(&net));
    let replica =
        RaftReplica::new(Arc::clone(&stores[&first]), RANGE, None).with_idle(Arc::new(move || {
            step(&pump_stores, &pump_net);
            if leader(&pump_stores, Some(first)).is_some() {
                *pump_net.cut.lock().unwrap() = None;
            }
        }));
    replica.fence();
    let dropped = replica.propose(command(&[Op::Put(97, vec![1])], 80), None);
    assert!(
        matches!(dropped, Err(ReplicaError::NotLeader { .. })),
        "{dropped:?}"
    );
}
