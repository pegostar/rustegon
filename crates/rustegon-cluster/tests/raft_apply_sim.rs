// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Seeded simulation of a replicated range on real engines (FR-REP-001; replication.md §2
//! "Raft groups over raft-rs", §3; first slice of TC-REP-002/003/009).
//!
//! Each node has its own simulated disk with an LSM engine and a Raft log; committed entries
//! are applied with [`apply_committed`]. One history per seed: three voters replicate write
//! batches over a network losing 3 % of the messages; the leader loses power (engine and log
//! torn by the seed) and reopens from what its disk kept; a fourth node joins as a learner and
//! is promoted; a follower restarts without a crash (its memtables are lost). Checked: every
//! reopen finds the applied state and the configuration in the engine and continues from them;
//! at the end every node holds the same applied state, the same configuration and exactly the
//! data of the committed commands in log order.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    path::Path,
    sync::{Arc, Mutex},
};

use common::{LOG_DIR, LSM_DIR, Model, Op, RANGE, command, engine_options, key};
use rustegon_cluster::raft_apply::{apply_committed, read_membership};
use rustegon_mvcc::{RangeAppliedState, replica::read_applied_state};
use rustegon_raft::{
    LogStore, LogStoreOptions,
    driver::{RaftDriver, Sink},
    group::{Change, Committed, GroupOptions, Membership, PeerMessage, RaftGroup},
};
use rustegon_sim::{CrashMode, SimFileSystem, workload::rng::SimRng};
use rustegon_storage::LsmEngine;

/// The command payload committed at each index (`None`: no command).
type Truth = BTreeMap<u64, Option<Vec<u8>>>;

struct Running {
    engine: Arc<LsmEngine>,
    driver: RaftDriver,
    state: RangeAppliedState,
}

struct Node {
    id: u64,
    fs: Arc<SimFileSystem>,
    election_ticks: usize,
    /// `None` while the node is down.
    running: Option<Running>,
}

/// The sink of one node's passes: applies to the node's engine.
struct Apply<'a> {
    engine: &'a LsmEngine,
    state: &'a mut RangeAppliedState,
    sent: &'a mut Vec<PeerMessage>,
    truth: &'a mut Truth,
}

impl Sink for Apply<'_> {
    fn send(&mut self, _group: u64, message: PeerMessage) {
        self.sent.push(message);
    }

    fn apply(&mut self, _group: u64, entry: Committed) {
        let (index, payload) = match &entry {
            Committed::Command { index, payload, .. } => (*index, Some(payload.clone())),
            Committed::Empty { index, .. } | Committed::Membership { index, .. } => (*index, None),
        };
        let known = self.truth.entry(index).or_insert_with(|| payload.clone());
        assert_eq!(*known, payload, "index {index} diverged");
        *self.state = apply_committed(self.engine, self.state, entry, None)
            .unwrap()
            .0;
    }
}

impl Node {
    fn new(id: u64, election_ticks: usize) -> Self {
        let mut node = Self {
            id,
            fs: Arc::new(SimFileSystem::new()),
            election_ticks,
            running: None,
        };
        node.start();
        node
    }

    /// Opens the engine and the log and continues the group from what the engine holds.
    fn start(&mut self) {
        let engine = Arc::new(
            LsmEngine::open(self.fs.clone(), Path::new(LSM_DIR), engine_options()).unwrap(),
        );
        let state = read_applied_state(&engine, RANGE).unwrap();
        let membership = read_membership(&engine, RANGE)
            .unwrap()
            .unwrap_or_else(|| Membership::voters([1, 2, 3]));
        let options = LogStoreOptions {
            segment_size: 1 << 20,
            encryption: None,
            archive_floor: None,
        };
        let log = LogStore::open(self.fs.clone(), Path::new(LOG_DIR), options).unwrap();
        let mut driver = RaftDriver::new(Arc::new(Mutex::new(log)));
        driver
            .open_group(GroupOptions {
                group: RANGE,
                replica: self.id,
                membership,
                applied: state.applied_index,
                election_ticks: self.election_ticks,
                heartbeat_ticks: 2,
                election_jitter_ticks: 1,
                max_inflight_bytes: rustegon_raft::settings::DEFAULT_MAX_INFLIGHT_BYTES,
            })
            .unwrap();
        self.running = Some(Running {
            engine,
            driver,
            state,
        });
    }

    fn stop(&mut self) {
        self.running = None;
    }

    fn group_mut(&mut self) -> Option<&mut RaftGroup> {
        self.running.as_mut()?.driver.group_mut(RANGE)
    }

    fn leads(&self) -> bool {
        self.running
            .as_ref()
            .and_then(|r| r.driver.group(RANGE))
            .is_some_and(RaftGroup::is_leader)
    }

    fn pump(&mut self, sent: &mut Vec<PeerMessage>, truth: &mut Truth) {
        let Some(running) = self.running.as_mut() else {
            return;
        };
        loop {
            let mut apply = Apply {
                engine: &running.engine,
                state: &mut running.state,
                sent,
                truth,
            };
            if running.driver.pass(&mut apply).unwrap().groups == 0 {
                break;
            }
        }
    }

    /// The user keys of the node's engine.
    fn data(&self) -> BTreeMap<Vec<u8>, Vec<u8>> {
        let engine = &self.running.as_ref().expect("node is up").engine;
        let mut data = BTreeMap::new();
        let mut it = engine.iterator(None).unwrap();
        it.seek(&[0x03]).unwrap();
        while it.valid() {
            data.insert(it.key().to_vec(), it.value().to_vec());
            it.next().unwrap();
        }
        data
    }
}

/// Whether a membership change of the script is in force.
type Done = fn(&Membership) -> bool;

fn random_ops(rng: &SimRng) -> Vec<Op> {
    (0..=rng.below(2))
        .map(|_| {
            let k = u8::try_from(rng.below(12)).unwrap();
            match rng.below(10) {
                0 => Op::Delete(k),
                1 => Op::DeleteRange(k, k.saturating_add(3)),
                _ => Op::Put(k, rng.next().to_be_bytes().to_vec()),
            }
        })
        .collect()
}

fn run(seed: u64) {
    const STEPS: u32 = 3600;
    // No proposals, restarts or losses in the tail: the group settles.
    const QUIET_FROM: u32 = 3000;
    let rng = SimRng::new(seed);
    let mut nodes: BTreeMap<u64, Node> = (1..=3)
        .map(|id| (id, Node::new(id, 10 + rng.index(10))))
        .collect();
    let mut truth = Truth::new();
    let mut proposed: HashMap<Vec<u8>, Vec<Op>> = HashMap::new();
    let mut net: VecDeque<PeerMessage> = VecDeque::new();
    let mut down = None;
    let mut script: VecDeque<(u32, Vec<Change>, Done)> = VecDeque::from([
        (
            1200,
            vec![Change::AddLearner(4)],
            (|m| m.contains(4)) as Done,
        ),
        (1800, vec![Change::AddVoter(4)], |m| m.voters.contains(&4)),
    ]);
    for step in 0..STEPS {
        let quiet = step >= QUIET_FROM;
        if step == 1200 {
            nodes.insert(4, Node::new(4, 25));
        }
        if let Some(id) = down.take_if(|_| step == 900 || step == 2500) {
            // Reopens from the applied state and the configuration the engine kept.
            nodes.get_mut(&id).unwrap().start();
        }
        if step == 600
            && let Some(leader) = nodes.values_mut().find(|n| n.leads())
        {
            // Power loss: engine and log keep what the seed leaves of their unsynced bytes.
            leader.stop();
            leader
                .fs
                .crash(seed, CrashMode::ALL[usize::from(seed.to_le_bytes()[0] % 4)]);
            down = Some(leader.id);
        }
        if step == 2400
            && let Some(follower) = nodes.values_mut().find(|n| !n.leads())
        {
            // A restart without a crash: the unflushed memtables go, the files stay.
            follower.stop();
            down = Some(follower.id);
        }
        if let Some(raft) = nodes
            .values_mut()
            .find(|n| n.leads())
            .and_then(Node::group_mut)
        {
            if script
                .front()
                .is_some_and(|(_, _, done)| done(raft.membership()))
            {
                script.pop_front();
            }
            if let Some((at, changes, _)) = script.front_mut().filter(|(at, ..)| step >= *at) {
                let _ = raft.propose_membership(changes);
                *at = step + 200;
            } else if !quiet && rng.chance(300) {
                let ops = random_ops(&rng);
                // The timestamp makes every payload distinct.
                let payload = command(&ops, u64::from(step) + 1).encode().unwrap();
                proposed.insert(payload.clone(), ops);
                let _ = raft.propose(payload);
            }
        }
        let mut sent = Vec::new();
        for node in nodes.values_mut() {
            if let Some(running) = node.running.as_mut() {
                running.driver.tick().unwrap();
            }
            node.pump(&mut sent, &mut truth);
        }
        let deliveries = if quiet { 64 } else { rng.below(16) };
        for _ in 0..deliveries {
            let Some(message) = net.pop_front() else {
                break;
            };
            if !quiet && rng.chance(30) {
                continue;
            }
            if let Some(node) = nodes.get_mut(&message.to())
                && let Some(running) = node.running.as_mut()
            {
                running.driver.step(RANGE, message).unwrap();
                node.pump(&mut sent, &mut truth);
            }
        }
        net.extend(sent);
    }
    assert!(
        script.is_empty(),
        "seed {seed}: membership script did not finish"
    );
    check(seed, &nodes, &truth, &proposed);
}

/// Every node holds the committed commands, applied in log order, and nothing else.
fn check(
    seed: u64,
    nodes: &BTreeMap<u64, Node>,
    truth: &Truth,
    proposed: &HashMap<Vec<u8>, Vec<Op>>,
) {
    let mut model = Model::default();
    for payload in truth.values().flatten() {
        model = model.after(&proposed[payload]);
    }
    assert!(!model.data.is_empty(), "seed {seed}: nothing was written");
    assert!(model.data.keys().all(|k| k.starts_with(&key(0)[..2])));
    let last = *truth.keys().next_back().expect("something was applied");
    for node in nodes.values() {
        let running = node.running.as_ref().expect("every node is up at the end");
        let id = node.id;
        assert_eq!(
            running.state.applied_index, last,
            "seed {seed}: node {id} is behind"
        );
        assert_eq!(
            read_applied_state(&running.engine, RANGE).unwrap(),
            running.state,
            "seed {seed}: node {id} persisted applied state"
        );
        let mut voters = read_membership(&running.engine, RANGE)
            .unwrap()
            .expect("a membership change was applied")
            .voters;
        voters.sort_unstable();
        assert_eq!(voters, [1, 2, 3, 4], "seed {seed}: node {id} configuration");
        assert_eq!(node.data(), model.data, "seed {seed}: node {id} data");
    }
}

#[test]
fn fr_rep_001_replicated_range_applies_to_engines_across_crash_and_restart() {
    let seeds: u64 = std::env::var("RUSTEGON_SIM_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(4);
    for seed in 1..=seeds {
        run(seed);
    }
}
