// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Seeded simulation of Raft groups on the real log store over the simulated file system
//! (FR-REP-001; replication.md §1–§3, §9; first slice of TC-REP-002/003/009).
//!
//! One history per seed: three nodes each run a replica of two groups through one
//! [`RaftDriver`], over a network that loses 5 % of the messages; the node leading the first
//! group loses power (unsynced bytes torn by the seed) and restarts from its log; a fourth node
//! joins both groups as a learner, then one joint change per group promotes it and removes a
//! voter. Checked per group: every replica applies each index exactly once and in order, all
//! replicas apply the same entry at the same index, nothing applied anywhere is missing once
//! the group settles; and for the run: one log write serves several groups, and the same seed
//! gives the same history.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{
    collections::{BTreeMap, VecDeque},
    path::Path,
    sync::{Arc, Mutex},
};

use rustegon_raft::{
    LogStore, LogStoreOptions,
    driver::{RaftDriver, Sink},
    group::{Change, Committed, GroupOptions, Membership, PeerMessage, RaftGroup, SharedLog},
};
use rustegon_sim::{CrashMode, SimFileSystem, workload::rng::SimRng};

const GROUPS: [u64; 2] = [7, 9];
const DIR: &str = "/store/raft-log";

/// What an applied index held: a command payload, or `None` for an empty or membership entry.
type Applied = Option<Vec<u8>>;

/// The entry every replica must apply at `(group, index)`.
type Truth = BTreeMap<(u64, u64), Applied>;

/// One group's state machine on a node: survives a crash, as the engine's applied state does.
struct Machine {
    applied_index: u64,
    membership: Membership,
    commands: Vec<Vec<u8>>,
    /// The replica applied its own removal and was destroyed: never reopened.
    removed: bool,
}

struct Node {
    id: u64,
    fs: Arc<SimFileSystem>,
    election_ticks: usize,
    /// `None` while the node is down.
    driver: Option<RaftDriver>,
    machines: BTreeMap<u64, Machine>,
    /// Passes whose single log write carried the work of more than one group.
    shared_writes: u64,
}

/// The sink of one node's passes.
struct Delivery<'a> {
    node: u64,
    machines: &'a mut BTreeMap<u64, Machine>,
    sent: &'a mut Vec<(u64, PeerMessage)>,
    truth: &'a mut Truth,
}

impl Sink for Delivery<'_> {
    fn send(&mut self, group: u64, message: PeerMessage) {
        self.sent.push((group, message));
    }

    fn apply(&mut self, group: u64, entry: Committed) {
        let machine = self.machines.get_mut(&group).expect("machine of the group");
        let (index, value) = match entry {
            Committed::Empty { index, .. } => (index, None),
            Committed::Command { index, payload, .. } => {
                machine.commands.push(payload.clone());
                (index, Some(payload))
            }
            Committed::Membership {
                index, membership, ..
            } => {
                machine.membership = membership;
                (index, None)
            }
        };
        let node = self.node;
        assert_eq!(
            index,
            machine.applied_index + 1,
            "node {node} group {group}: apply order"
        );
        machine.applied_index = index;
        // State machine safety: one value per index across all replicas of the group.
        let known = self
            .truth
            .entry((group, index))
            .or_insert_with(|| value.clone());
        assert_eq!(
            *known, value,
            "node {node} group {group}: index {index} diverged"
        );
    }
}

impl Node {
    fn new(id: u64, election_ticks: usize) -> Self {
        let machine = || Machine {
            applied_index: 0,
            // Every replica starts from the bootstrap configuration and replays the log.
            membership: Membership::voters([1, 2, 3]),
            commands: Vec::new(),
            removed: false,
        };
        let mut node = Self {
            id,
            fs: Arc::new(SimFileSystem::new()),
            election_ticks,
            driver: None,
            machines: GROUPS.iter().map(|g| (*g, machine())).collect(),
            shared_writes: 0,
        };
        node.start();
        node
    }

    fn start(&mut self) {
        let options = LogStoreOptions {
            segment_size: 1 << 20,
            encryption: None,
            archive_floor: None,
        };
        let log: SharedLog = Arc::new(Mutex::new(
            LogStore::open(self.fs.clone(), Path::new(DIR), options).unwrap(),
        ));
        let mut driver = RaftDriver::new(log);
        for (at, (group, machine)) in self.machines.iter().enumerate() {
            if machine.removed {
                continue;
            }
            driver
                .open_group(GroupOptions {
                    group: *group,
                    replica: self.id,
                    membership: machine.membership.clone(),
                    applied: machine.applied_index,
                    // The groups of a node elect at different moments.
                    election_ticks: self.election_ticks + 3 * at,
                    heartbeat_ticks: 2,
                    election_jitter_ticks: 1,
                    max_inflight_bytes: rustegon_raft::settings::DEFAULT_MAX_INFLIGHT_BYTES,
                })
                .unwrap();
        }
        self.driver = Some(driver);
    }

    fn crash(&mut self, seed: u64) {
        self.driver = None;
        self.fs
            .crash(seed, CrashMode::ALL[usize::from(seed.to_le_bytes()[0] % 4)]);
    }

    fn leads(&self, group: u64) -> bool {
        self.driver
            .as_ref()
            .and_then(|d| d.group(group))
            .is_some_and(RaftGroup::is_leader)
    }

    fn group_mut(&mut self, group: u64) -> Option<&mut RaftGroup> {
        self.driver.as_mut().and_then(|d| d.group_mut(group))
    }

    /// Runs passes until no group has anything left to do.
    fn pump(&mut self, sent: &mut Vec<(u64, PeerMessage)>, truth: &mut Truth) {
        let Some(driver) = self.driver.as_mut() else {
            return;
        };
        loop {
            let mut delivery = Delivery {
                node: self.id,
                machines: &mut self.machines,
                sent,
                truth,
            };
            let pass = driver.pass(&mut delivery).unwrap();
            if pass.groups == 0 {
                break;
            }
            if pass.wrote && pass.groups > 1 {
                self.shared_writes += 1;
            }
            if pass.removed > 0 {
                for (group, machine) in &mut self.machines {
                    machine.removed |= driver.group(*group).is_none();
                }
            }
        }
    }
}

/// Whether a membership change of the script is in force.
type Done = fn(&Membership) -> bool;

/// The membership changes of one group, each not before its step and proposed again until a
/// leader has applied it: a leader that lost its quorum accepts a proposal that is then
/// discarded.
fn script() -> VecDeque<(u32, Vec<Change>, Done)> {
    VecDeque::from([
        (
            1500,
            vec![Change::AddLearner(4)],
            (|m| m.contains(4)) as Done,
        ),
        (2500, vec![Change::AddVoter(4), Change::Remove(3)], |m| {
            m.voters.contains(&4) && !m.contains(3)
        }),
    ])
}

struct History {
    trace: u64,
    truth: Truth,
    nodes: BTreeMap<u64, Node>,
}

fn run(seed: u64) -> History {
    const STEPS: u32 = 6000;
    // No proposals, crashes or losses in the tail: the groups settle.
    const QUIET_FROM: u32 = 5000;
    let rng = SimRng::new(seed);
    let mut nodes: BTreeMap<u64, Node> = (1..=3)
        .map(|id| (id, Node::new(id, 10 + rng.index(10))))
        .collect();
    let mut truth = Truth::new();
    let mut net: VecDeque<(u64, PeerMessage)> = VecDeque::new();
    let mut trace = 0u64;
    let mut next_command = 0u32;
    let mut crashed = None;
    let mut scripts: BTreeMap<u64, _> = GROUPS.iter().map(|g| (*g, script())).collect();
    for step in 0..STEPS {
        let quiet = step >= QUIET_FROM;
        if step == 1500 {
            nodes.insert(4, Node::new(4, 25));
        }
        if let Some(id) = crashed.filter(|_| step == 1200) {
            nodes.get_mut(&id).unwrap().start();
        }
        if step == 800
            && let Some(leader) = nodes.values_mut().find(|n| n.leads(GROUPS[0]))
        {
            // The whole node goes down, with its replicas of both groups.
            leader.crash(seed ^ 0x5eed);
            crashed = Some(leader.id);
        }
        for group in GROUPS {
            let Some(leader) = nodes.values_mut().find(|n| n.leads(group)) else {
                continue;
            };
            let raft = leader.group_mut(group).expect("leader's replica");
            let script = scripts.get_mut(&group).expect("script of the group");
            if script
                .front()
                .is_some_and(|(_, _, done)| done(raft.membership()))
            {
                script.pop_front();
            }
            if let Some((at, changes, _)) = script.front_mut().filter(|(at, ..)| step >= *at) {
                // Refused while another change is in flight; either way, look again later.
                let _ = raft.propose_membership(changes);
                *at = step + 200;
            } else if !quiet && rng.chance(250) {
                next_command += 1;
                // A leader about to step down may refuse: the command is not acknowledged.
                let mut payload = vec![1u8];
                payload.extend(next_command.to_be_bytes());
                let _ = raft.propose(payload);
            }
        }
        let mut sent = Vec::new();
        for node in nodes.values_mut() {
            if let Some(driver) = node.driver.as_mut() {
                driver.tick().unwrap();
            }
            node.pump(&mut sent, &mut truth);
        }
        let deliveries = if quiet { 128 } else { rng.below(32) };
        for _ in 0..deliveries {
            let Some((group, message)) = net.pop_front() else {
                break;
            };
            if !quiet && rng.chance(50) {
                continue;
            }
            trace = trace.wrapping_mul(0x0100_0000_01b3)
                ^ (group << 48 | message.from() << 40 | message.to() << 32 | message.index())
                ^ message.term() << 8;
            // Every message crosses the wire format, as between real nodes.
            let wire = message.encode().unwrap();
            let message = PeerMessage::decode(&wire).unwrap();
            assert_eq!(message.encode().unwrap(), wire, "wire round trip");
            if let Some(node) = nodes.get_mut(&message.to())
                && let Some(driver) = node.driver.as_mut()
            {
                driver.step(group, message).unwrap();
                node.pump(&mut sent, &mut truth);
            }
        }
        net.extend(sent);
    }
    assert!(
        scripts.values().all(VecDeque::is_empty),
        "seed {seed}: membership scripts did not finish"
    );
    History {
        trace,
        truth,
        nodes,
    }
}

#[test]
fn fr_rep_001_groups_survive_node_crash_and_membership_change() {
    let seeds: u64 = std::env::var("RUSTEGON_SIM_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(4);
    for seed in 1..=seeds {
        let history = run(seed);
        let again = run(seed);
        assert_eq!(history.trace, again.trace, "seed {seed}: replay differs");
        assert_eq!(history.truth, again.truth, "seed {seed}: replay differs");

        for group in GROUPS {
            let entries = history.truth.range((group, 0)..=(group, u64::MAX));
            let last = entries
                .clone()
                .next_back()
                .expect("something was applied")
                .0
                .1;
            let acknowledged: Vec<&Vec<u8>> = entries.filter_map(|(_, v)| v.as_ref()).collect();
            assert!(
                !acknowledged.is_empty(),
                "seed {seed} group {group}: no command committed"
            );
            // The final configuration is voters {1, 2, 4}.
            for id in [1, 2, 4] {
                let machine = &history.nodes[&id].machines[&group];
                let mut voters = machine.membership.voters.clone();
                voters.sort_unstable();
                assert_eq!(
                    voters,
                    [1, 2, 4],
                    "seed {seed} group {group}: node {id} voters"
                );
                assert!(
                    machine.membership.learners.is_empty()
                        && machine.membership.voters_outgoing.is_empty(),
                    "seed {seed} group {group}: node {id} membership {:?}",
                    machine.membership
                );
                // Nothing applied anywhere (hence nothing acknowledged) is missing after the
                // crash, the restart and both membership changes.
                assert_eq!(
                    machine.applied_index, last,
                    "seed {seed} group {group}: node {id} is behind"
                );
                assert_eq!(
                    machine.commands.iter().collect::<Vec<_>>(),
                    acknowledged,
                    "seed {seed} group {group}: node {id} commands"
                );
            }
            // Replica 3 destroys itself only if the entry that drops it reaches it: the leader
            // stops replicating to a removed replica, which may therefore never learn of its
            // removal (pre-vote keeps it from disturbing the group; replica GC collects it, M6).
        }
        // Group commit across groups (replication.md §2): one write for several groups' work.
        let shared: u64 = history.nodes.values().map(|n| n.shared_writes).sum();
        assert!(shared > 0, "seed {seed}: no log write served two groups");
    }
}
