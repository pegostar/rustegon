// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Replication lag of a range's followers on its leader (replication.md §7, §10; FR-REP-001;
//! TC-REP-010, TC-REP-011, TC-REP-012, TC-REP-013; PD-350), on a group of three with a
//! simulated network.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::{
    collections::{BTreeMap, VecDeque},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use common::{LOG_DIR, LSM_DIR, Op, RANGE, command, engine_options};
use rustegon_cluster::{
    raft_replica::{RaftStore, RangeOptions, Transport},
    replication_lag::{APPLIED_LAG_ENTRIES, FollowerLag, LAG_SECONDS, MATCH_LAG_ENTRIES, samples},
};
use rustegon_raft::{
    LogStore, LogStoreOptions,
    group::{Membership, PeerMessage},
};
use rustegon_sim::SimFileSystem;
use rustegon_storage::LsmEngine;

/// One second of HLC wall time.
const SECOND: u64 = 1_000_000_000;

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

type Stores = BTreeMap<u64, Arc<RaftStore>>;

fn open(net: &Arc<Net>, replica_id: u64) -> Arc<RaftStore> {
    let fs = Arc::new(SimFileSystem::new());
    let engine =
        Arc::new(LsmEngine::open(fs.clone(), Path::new(LSM_DIR), engine_options()).unwrap());
    let log = LogStore::open(fs, Path::new(LOG_DIR), LogStoreOptions::default()).unwrap();
    let store = Arc::new(RaftStore::new(
        engine,
        Arc::new(Mutex::new(log)),
        net.clone(),
    ));
    store
        .open_range(&RangeOptions {
            range_id: RANGE,
            replica_id,
            bootstrap: Membership::voters([1, 2, 3]),
            election_ticks: 10 + 3 * usize::try_from(replica_id).unwrap(),
            heartbeat_ticks: 2,
            election_jitter_ticks: 1,
            log_retention_entries: rustegon_raft::settings::DEFAULT_LOG_RETENTION_ENTRIES,
        })
        .unwrap();
    store
}

/// Every node ticks, then every queued message is delivered (not from or to the cut-off node).
fn run_until(stores: &Stores, net: &Net, what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..2000 {
        if done() {
            return;
        }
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
    panic!("never happened: {what}");
}

fn leader(stores: &Stores, except: Option<u64>) -> Option<u64> {
    stores
        .iter()
        .find(|(id, s)| Some(**id) != except && s.leads_applied(RANGE))
        .map(|(id, _)| *id)
}

fn lag_of(store: &RaftStore, replica: u64) -> FollowerLag {
    store
        .replication_lag()
        .into_iter()
        .find(|(range, lag)| *range == RANGE && lag.replica == replica)
        .map_or_else(|| panic!("no lag for replica {replica}"), |(_, lag)| lag)
}

fn caught_up(store: &RaftStore) -> bool {
    let lags = store.replication_lag();
    lags.len() == 2
        && lags.iter().all(|(_, l)| {
            (l.match_lag_entries, l.applied_lag_entries, l.time_lag) == (0, 0, Duration::ZERO)
        })
}

/// Three nodes with a leader whose followers hold its whole log.
fn group() -> (Arc<Net>, Stores, u64) {
    let net = Arc::new(Net::default());
    let stores: Stores = (1..=3).map(|id| (id, open(&net, id))).collect();
    run_until(&stores, &net, "a leader", || {
        leader(&stores, None).is_some()
    });
    let l = leader(&stores, None).unwrap();
    run_until(&stores, &net, "followers caught up", || {
        caught_up(&stores[&l])
    });
    (net, stores, l)
}

/// Proposes `count` commands on `store`, one second of HLC time apart from `first_second`.
fn propose(store: &RaftStore, first_second: u64, count: u8) -> u64 {
    let mut last = 0;
    for i in 0..count {
        let cmd = command(
            &[Op::Put(i, vec![i])],
            (first_second + u64::from(i)) * SECOND,
        );
        last = store.start(RANGE, &cmd).unwrap().index();
    }
    last
}

/// TC-REP-010, TC-REP-011, TC-REP-012: a follower cut off while the leader commits 5 commands
/// one second apart lags by exactly those 5 entries (match and applied) and by the HLC distance
/// between the last command it holds and the leader's last one; the other follower shows no
/// lag; after the partition heals every lag returns to zero.
#[test]
fn tc_rep_010_cut_off_follower_lags_by_the_entries_and_the_time_it_misses() {
    let (net, stores, l) = group();
    let lead = &stores[&l];
    let (near, far) = {
        let mut others = stores.keys().copied().filter(|id| *id != l);
        (others.next().unwrap(), others.next().unwrap())
    };
    // Everybody holds a first command, at second 100.
    let first = propose(lead, 100, 1);
    run_until(&stores, &net, "first command everywhere", || {
        lead.applied_state(RANGE).applied_index == first && caught_up(lead)
    });

    *net.cut.lock().unwrap() = Some(far);
    // Seconds 101..=105.
    let last = propose(lead, 101, 5);
    run_until(&stores, &net, "five commands applied on the leader", || {
        lead.applied_state(RANGE).applied_index == last && lag_of(lead, near).match_lag_entries == 0
    });
    let lag = lag_of(lead, far);
    assert_eq!(lag.match_lag_entries, 5, "TC-REP-010: {lag:?}");
    assert_eq!(lag.applied_lag_entries, 5, "TC-REP-011: {lag:?}");
    assert_eq!(lag.time_lag, Duration::from_secs(5), "TC-REP-012: {lag:?}");
    let lag = lag_of(lead, near);
    assert_eq!(
        (lag.match_lag_entries, lag.applied_lag_entries, lag.time_lag),
        (0, 0, Duration::ZERO)
    );

    *net.cut.lock().unwrap() = None;
    run_until(&stores, &net, "the follower caught up", || caught_up(lead));
    assert_eq!(
        stores[&far].applied_state(RANGE),
        lead.applied_state(RANGE),
        "zero lag means the follower applied what the leader applied"
    );
}

/// TC-REP-013: only a leader exports lag samples, under the three family names with the
/// `range` and `replica` of each follower; after a leader change the new leader exports them
/// (the deposed leader among its followers) and the old one stops.
#[test]
fn tc_rep_013_lag_samples_come_from_the_leader_only_and_follow_the_leadership() {
    let (net, stores, l) = group();
    let followers: Vec<u64> = stores.keys().copied().filter(|id| *id != l).collect();
    for id in &followers {
        assert_eq!(stores[id].replication_lag(), vec![]);
        assert_eq!(samples(&stores[id]), vec![]);
    }
    let exported = samples(&stores[&l]);
    let labels: Vec<(&str, u64, u64)> = exported
        .iter()
        .map(|s| (s.name, s.range_id, s.replica))
        .collect();
    let expected: Vec<(&str, u64, u64)> = [LAG_SECONDS, MATCH_LAG_ENTRIES, APPLIED_LAG_ENTRIES]
        .into_iter()
        .flat_map(|name| followers.iter().map(move |f| (name, RANGE, *f)))
        .collect();
    assert_eq!(labels, expected);
    assert_eq!(LAG_SECONDS, "rustegon_range_replication_lag_seconds");
    assert!(exported.iter().all(|s| s.value == 0.0), "{exported:?}");

    // The leader is cut off: another replica leads, and writes two commands it misses.
    *net.cut.lock().unwrap() = Some(l);
    run_until(&stores, &net, "a new leader", || {
        leader(&stores, Some(l)).is_some()
    });
    let new = leader(&stores, Some(l)).unwrap();
    let last = propose(&stores[&new], 200, 2);
    run_until(&stores, &net, "two commands applied", || {
        stores[&new].applied_state(RANGE).applied_index == last
    });
    let lag = lag_of(&stores[&new], l);
    assert!(lag.applied_lag_entries >= 2, "{lag:?}");
    let seconds = samples(&stores[&new])
        .into_iter()
        .find(|s| s.name == LAG_SECONDS && s.replica == l)
        .unwrap();
    assert!(seconds.value >= 1.0, "{seconds:?}");

    // Healed: the old leader follows, exports nothing, and its lag on the new leader ends.
    *net.cut.lock().unwrap() = None;
    run_until(&stores, &net, "the old leader caught up", || {
        caught_up(&stores[&new])
    });
    assert_eq!(samples(&stores[&l]), vec![]);
}
