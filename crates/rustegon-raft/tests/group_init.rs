// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Cluster init and join at the group level (replication.md §2 "Cluster init and join";
//! FR-REP-001, PD-380): the init entry makes one replica the single voter of a new group; a
//! replica that opens without a configuration replays the log from that entry, is added as a
//! learner and promoted, and ends with the same configuration as the leader; a replica without
//! a configuration refuses the log of a group bootstrapped from a static peer list.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{
    collections::{BTreeMap, VecDeque},
    path::Path,
    sync::{Arc, Mutex},
};

use rustegon_raft::{
    LogStore, LogStoreOptions,
    driver::{RaftDriver, Sink},
    group::{
        Change, Committed, GroupOptions, Membership, PeerMessage, RaftGroup, SharedLog, init_group,
    },
};
use rustegon_sim::SimFileSystem;

const GROUP: u64 = 1;

struct Node {
    log: SharedLog,
    driver: RaftDriver,
    membership: Membership,
    applied: Vec<u64>,
    failed: Option<String>,
}

struct Delivery<'a> {
    out: &'a mut VecDeque<(u64, PeerMessage)>,
    membership: &'a mut Membership,
    applied: &'a mut Vec<u64>,
}

thread_local! {
    /// The most entries any one append carried to each replica, in this test's thread.
    static APPEND_ENTRIES: std::cell::RefCell<BTreeMap<u64, usize>> =
        const { std::cell::RefCell::new(BTreeMap::new()) };
}

impl Sink for Delivery<'_> {
    fn send(&mut self, _group: u64, message: PeerMessage) {
        let n = message.entries().len();
        APPEND_ENTRIES.with(|m| {
            let mut m = m.borrow_mut();
            let most = m.entry(message.to()).or_default();
            *most = (*most).max(n);
        });
        self.out.push_back((message.to(), message));
    }

    fn apply(&mut self, _group: u64, entry: Committed) {
        let index = match entry {
            Committed::Empty { index, .. } | Committed::Command { index, .. } => index,
            Committed::Membership {
                index, membership, ..
            } => {
                *self.membership = membership;
                index
            }
        };
        self.applied.push(index);
    }
}

fn log() -> SharedLog {
    let options = LogStoreOptions {
        segment_size: 1 << 20,
        encryption: None,
        archive_floor: None,
    };
    Arc::new(Mutex::new(
        LogStore::open(
            Arc::new(SimFileSystem::new()),
            Path::new("/raft-log"),
            options,
        )
        .unwrap(),
    ))
}

impl Node {
    /// A replica opened over `log` with the bootstrap configuration `bootstrap`.
    fn open(id: u64, log: SharedLog, bootstrap: Membership) -> Self {
        let mut driver = RaftDriver::new(Arc::clone(&log));
        driver
            .open_group(GroupOptions {
                group: GROUP,
                replica: id,
                membership: bootstrap.clone(),
                applied: 0,
                election_ticks: 10 + 5 * usize::try_from(id).unwrap(),
                heartbeat_ticks: 2,
                election_jitter_ticks: 1,
                max_inflight_bytes: rustegon_raft::settings::DEFAULT_MAX_INFLIGHT_BYTES,
            })
            .unwrap();
        Self {
            log,
            driver,
            membership: bootstrap,
            applied: Vec::new(),
            failed: None,
        }
    }

    fn pump(&mut self, out: &mut VecDeque<(u64, PeerMessage)>) {
        if self.failed.is_some() {
            return;
        }
        loop {
            let mut sink = Delivery {
                out,
                membership: &mut self.membership,
                applied: &mut self.applied,
            };
            match self.driver.pass(&mut sink) {
                Ok(pass) if pass.groups == 0 => return,
                Ok(_) => {}
                Err(e) => {
                    self.failed = Some(e.to_string());
                    return;
                }
            }
        }
    }
}

/// Ticks and delivers (no loss) for `steps` rounds.
fn run(nodes: &mut BTreeMap<u64, Node>, steps: usize) {
    let mut net = VecDeque::new();
    for _ in 0..steps {
        for node in nodes.values_mut() {
            if node.failed.is_none() {
                node.driver.tick().unwrap();
            }
            node.pump(&mut net);
        }
        while let Some((to, message)) = net.pop_front() {
            if let Some(node) = nodes.get_mut(&to)
                && node.failed.is_none()
            {
                // A refused message is the group's business (dropped), as on the wire.
                let _ = node.driver.step(GROUP, message);
                node.pump(&mut net);
            }
        }
    }
}

fn leader(nodes: &mut BTreeMap<u64, Node>) -> &mut Node {
    nodes
        .values_mut()
        .find(|n| n.driver.group(GROUP).is_some_and(RaftGroup::is_leader))
        .expect("a leader")
}

/// Proposes `change` on the leader until its configuration satisfies `done`.
fn change(nodes: &mut BTreeMap<u64, Node>, change: Change, done: fn(&Membership) -> bool) {
    for _ in 0..50 {
        let leader = leader(nodes);
        let group = leader.driver.group_mut(GROUP).unwrap();
        if done(group.membership()) {
            return;
        }
        let _ = group.propose_membership(&[change]);
        run(nodes, 20);
    }
    panic!("{change:?} not in force");
}

#[test]
fn fr_rep_001_init_entry_makes_a_single_voter_and_a_joiner_replays_it() {
    let log1 = log();
    assert!(init_group(&log1, GROUP, 1).unwrap(), "new log initialized");
    assert!(
        !init_group(&log1, GROUP, 1).unwrap(),
        "a second init writes nothing"
    );
    let mut nodes = BTreeMap::new();
    nodes.insert(1, Node::open(1, log1, Membership::default()));
    run(&mut nodes, 40);
    assert_eq!(nodes[&1].membership, Membership::voters([1]));
    assert!(leader(&mut nodes).driver.group(GROUP).is_some());
    // Commands before anyone joins.
    for i in 0..5u8 {
        leader(&mut nodes)
            .driver
            .group_mut(GROUP)
            .unwrap()
            .propose(vec![1, i])
            .unwrap();
    }
    run(&mut nodes, 5);

    // Two joiners: no configuration, never campaign on their own.
    for id in [2, 3] {
        nodes.insert(id, Node::open(id, log(), Membership::default()));
    }
    run(&mut nodes, 60);
    assert!(
        nodes[&2]
            .driver
            .group(GROUP)
            .is_some_and(|g| !g.is_leader())
    );
    assert_eq!(nodes[&2].membership, Membership::default());

    for id in [2u64, 3] {
        let learner: fn(&Membership) -> bool = match id {
            2 => |m| m.learners.contains(&2),
            _ => |m| m.learners.contains(&3),
        };
        let voter: fn(&Membership) -> bool = match id {
            2 => |m| m.voters.contains(&2),
            _ => |m| m.voters.contains(&3),
        };
        change(&mut nodes, Change::AddLearner(id), learner);
        change(&mut nodes, Change::AddVoter(id), voter);
    }
    run(&mut nodes, 40);
    for (id, node) in &nodes {
        assert!(node.failed.is_none(), "node {id}: {:?}", node.failed);
        assert_eq!(
            node.membership.voters.len(),
            3,
            "node {id}: {:?}",
            node.membership
        );
        assert_eq!(
            node.applied.first(),
            Some(&1),
            "node {id} replayed the init entry"
        );
    }
    // The leader's replica is a voter among three: losing it leaves a quorum of two.
    let old = nodes
        .iter()
        .find(|(_, n)| n.driver.group(GROUP).is_some_and(RaftGroup::is_leader))
        .map(|(id, _)| *id)
        .unwrap();
    nodes.remove(&old);
    run(&mut nodes, 100);
    leader(&mut nodes);
    // The surviving logs are their own (not the initializer's).
    assert!(
        nodes
            .values()
            .all(|n| n.log.lock().unwrap().last_index(GROUP) > 1)
    );
}

/// A joiner catches up on a long log with appends of several entries: with one entry per
/// append it paid a follower log sync per entry and a spare never caught up with a busy
/// leader (M5 chaos run 2026-12-04, PD-440).
#[test]
fn fr_rep_001_a_joiner_catches_up_with_appends_of_several_entries() {
    let log1 = log();
    init_group(&log1, GROUP, 1).unwrap();
    let mut nodes = BTreeMap::new();
    nodes.insert(1, Node::open(1, log1, Membership::default()));
    run(&mut nodes, 40);
    for i in 0..300u16 {
        let group = leader(&mut nodes).driver.group_mut(GROUP).unwrap();
        group.propose(i.to_be_bytes().to_vec()).unwrap();
    }
    run(&mut nodes, 5);
    nodes.insert(2, Node::open(2, log(), Membership::default()));
    change(&mut nodes, Change::AddLearner(2), |m| {
        m.learners.contains(&2)
    });
    run(&mut nodes, 20);
    let last = nodes[&1].log.lock().unwrap().last_index(GROUP);
    assert_eq!(nodes[&2].log.lock().unwrap().last_index(GROUP), last);
    let most = APPEND_ENTRIES.with(|m| m.borrow().get(&2).copied().unwrap_or(0));
    assert!(most > 1, "the joiner got one entry per append");
}

#[test]
fn fr_rep_001_a_joiner_refuses_a_group_bootstrapped_from_a_static_list() {
    let mut nodes = BTreeMap::new();
    nodes.insert(1, Node::open(1, log(), Membership::voters([1])));
    run(&mut nodes, 40);
    nodes.insert(2, Node::open(2, log(), Membership::default()));
    let leader = leader(&mut nodes);
    leader
        .driver
        .group_mut(GROUP)
        .unwrap()
        .propose_membership(&[Change::AddLearner(2)])
        .unwrap();
    run(&mut nodes, 40);
    let failed = nodes[&2]
        .failed
        .as_deref()
        .expect("the joiner refused the log");
    assert!(failed.contains("cannot be joined"), "{failed}");
    assert!(nodes[&2].applied.is_empty(), "nothing applied");
}
