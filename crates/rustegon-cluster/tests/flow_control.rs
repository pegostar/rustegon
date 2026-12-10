// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Raft flow control (replication.md §7 "Flow control", §10; FR-REP-001; TC-REP-014,
//! TC-REP-015; PD-350, PD-400) on a group of three with a simulated network: a follower stops
//! acknowledging while the leader commits with the other one, then resumes.
//!
//! The bytes in flight are measured by the network, not taken from the implementation: every
//! entry an append carries to the stalled follower is recorded when it is sent, and after
//! every delivered message the entries at or below that follower's match index on the leader
//! are forgotten. What is left is what the leader sent and the follower has not acknowledged
//! (each index once: a resend of an entry already sent adds nothing).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::{
    collections::{BTreeMap, VecDeque},
    path::Path,
    sync::{Arc, Mutex},
};

use common::{LOG_DIR, LSM_DIR, Op, RANGE, command, engine_options};
use rustegon_cluster::raft_replica::{RaftStore, RangeOptions, Transport};
use rustegon_raft::{
    LogStore, LogStoreOptions,
    group::{Membership, PeerMessage},
    snapshot::SnapshotStatus,
};
use rustegon_sim::SimFileSystem;
use rustegon_storage::LsmEngine;

/// The bound of the tests: a few entries of each size fit, far fewer than the leader commits.
const LIMIT: u64 = 256 << 10;
/// Commands committed while the follower is stalled: about eight times [`LIMIT`].
const DURING: u32 = 80;

/// How the follower stops acknowledging.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stall {
    /// The process is stopped: nothing reaches it, nothing leaves it, it does not tick.
    Stopped,
    /// Its disk is stuck: heartbeats and their responses flow, appends wait for it (raft-rs
    /// then frees an in-flight slot at every heartbeat response and sends one more append).
    StuckDisk,
}

/// What happens to the messages that waited for the stalled follower when it resumes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Resume {
    /// They are delivered, in order (the connection survived).
    Deliver,
    /// They are lost (the connection broke): the follower recovers through rejections.
    Lose,
}

#[derive(Default)]
struct Net {
    queue: Mutex<VecDeque<PeerMessage>>,
    /// The stalled follower and how it stalls.
    stall: Mutex<Option<(u64, Stall)>>,
    held: Mutex<Vec<PeerMessage>>,
    /// The follower whose in-flight entries are measured, and those entries: index → bytes.
    watched: Mutex<Option<u64>>,
    sent: Mutex<BTreeMap<u64, u64>>,
}

impl Transport for Net {
    fn send(&self, _range_id: u64, message: PeerMessage) {
        if *self.watched.lock().unwrap() == Some(message.to()) {
            self.sent.lock().unwrap().extend(message.entries());
        }
        self.queue.lock().unwrap().push_back(message);
    }
}

/// Payload bytes of command `i`: two sizes, as an append of a large entry may not fit where a
/// small one would.
fn payload_size(i: u32) -> u64 {
    if i.is_multiple_of(2) {
        3 << 10
    } else {
        50 << 10
    }
}

type Stores = BTreeMap<u64, Arc<RaftStore>>;

struct Cluster {
    net: Arc<Net>,
    stores: Stores,
    leader: u64,
    near: u64,
    far: u64,
    /// The most bytes ever in flight to `far` (module docs).
    max_inflight: u64,
}

fn open(net: &Arc<Net>, replica_id: u64, limit: u64, retention: u64) -> Arc<RaftStore> {
    let fs = Arc::new(SimFileSystem::new());
    let engine =
        Arc::new(LsmEngine::open(fs.clone(), Path::new(LSM_DIR), engine_options()).unwrap());
    let log = LogStore::open(fs, Path::new(LOG_DIR), LogStoreOptions::default()).unwrap();
    let store = Arc::new(
        RaftStore::new(engine, Arc::new(Mutex::new(log)), net.clone())
            .with_max_inflight_bytes(limit),
    );
    store
        .open_range(&RangeOptions {
            range_id: RANGE,
            replica_id,
            bootstrap: Membership::voters([1, 2, 3]),
            election_ticks: 10 + 3 * usize::try_from(replica_id).unwrap(),
            heartbeat_ticks: 2,
            election_jitter_ticks: 1,
            log_retention_entries: retention,
        })
        .unwrap();
    store
}

fn data(engine: &LsmEngine) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut data = BTreeMap::new();
    let mut it = engine.iterator(None).unwrap();
    it.seek(&[0x03]).unwrap();
    while it.valid() {
        data.insert(it.key().to_vec(), it.value().to_vec());
        it.next().unwrap();
    }
    data
}

impl Cluster {
    /// Three nodes, node 1 leading (it times out first), every follower holding its log.
    fn new(limit: u64, retention: u64) -> Self {
        let net = Arc::new(Net::default());
        let stores: Stores = (1..=3)
            .map(|id| (id, open(&net, id, limit, retention)))
            .collect();
        let mut cluster = Self {
            net,
            stores,
            leader: 1,
            near: 2,
            far: 3,
            max_inflight: 0,
        };
        cluster.run_until("node 1 to lead", |c| c.stores[&1].leads_applied(RANGE));
        cluster.run_until("followers caught up", Self::converged);
        *cluster.net.watched.lock().unwrap() = Some(cluster.far);
        cluster
    }

    fn lead(&self) -> &RaftStore {
        &self.stores[&self.leader]
    }

    /// The match index of `far` on the leader.
    fn far_match(&self) -> u64 {
        let lag = self
            .lead()
            .replication_lag()
            .into_iter()
            .find(|(range, lag)| *range == RANGE && lag.replica == self.far)
            .map(|(_, lag)| lag)
            .expect("the leader reports the follower");
        self.lead().log_bounds(RANGE).1 - lag.match_lag_entries
    }

    /// Forgets what `far` acknowledged and records what is left in flight.
    fn measure(&mut self) {
        if self.net.watched.lock().unwrap().is_none() {
            return;
        }
        let matched = self.far_match();
        let mut sent = self.net.sent.lock().unwrap();
        sent.retain(|index, _| *index > matched);
        self.max_inflight = self.max_inflight.max(sent.values().sum());
    }

    /// Delivers one message, or holds it while its node is stalled; snapshots are reported as
    /// the peer transport does.
    fn deliver(&mut self, message: PeerMessage) {
        let stall = *self.net.stall.lock().unwrap();
        if let Some((node, how)) = stall
            && (message.to() == node || message.from() == node)
            && (how == Stall::Stopped || !message.is_heartbeat())
        {
            self.net.held.lock().unwrap().push(message);
            return;
        }
        let (from, to, snapshot) = (message.from(), message.to(), message.is_snapshot());
        self.stores[&to].step(RANGE, message);
        if snapshot {
            self.stores[&from].report_snapshot(RANGE, to, SnapshotStatus::Delivered);
        }
        self.measure();
    }

    /// One wave: every message queued now is delivered (or held); returns whether any was.
    fn wave(&mut self) -> bool {
        let messages: Vec<PeerMessage> = self.net.queue.lock().unwrap().drain(..).collect();
        let any = !messages.is_empty();
        for message in messages {
            self.deliver(message);
        }
        any
    }

    /// Every node but a stopped one ticks, then messages are delivered until none is left.
    fn round(&mut self) {
        let stopped = *self.net.stall.lock().unwrap() == Some((self.far, Stall::Stopped));
        for (id, store) in &self.stores {
            if !(stopped && *id == self.far) {
                store.tick();
            }
        }
        while self.wave() {}
    }

    #[track_caller]
    fn run_until(&mut self, what: &str, done: impl Fn(&Self) -> bool) {
        for _ in 0..4000 {
            if done(self) {
                return;
            }
            self.round();
        }
        panic!("never happened: {what}");
    }

    fn converged(&self) -> bool {
        let first = &self.stores[&1];
        self.stores.values().all(|s| {
            s.applied_state(RANGE) == first.applied_state(RANGE)
                && data(s.engine()) == data(first.engine())
        })
    }

    /// Proposes command `i` on the leader and delivers waves of messages until the leader
    /// applied it; returns the number of waves (the commit latency in network round trips).
    fn commit(&mut self, i: u32) -> u32 {
        let size = usize::try_from(payload_size(i)).unwrap();
        let value = vec![u8::try_from(i % 251).unwrap(); size];
        let key = u8::try_from(i % u32::from(common::KEYS)).unwrap();
        let cmd = command(&[Op::Put(key, value)], u64::from(i + 1) * 1_000_000_000);
        let ticket = self.lead().start(RANGE, &cmd).unwrap();
        let mut waves = 0;
        while self.lead().applied_state(RANGE).applied_index < ticket.index() {
            assert!(self.wave(), "command {i} is stuck");
            waves += 1;
        }
        waves
    }

    /// The scenario of TC-REP-014/015: `before` commands with every replica up, [`DURING`]
    /// while `far` stalls `how`. Returns the commit latencies
    /// before and during the stall.
    fn stall(&mut self, how: Stall, before: u32) -> (Vec<u32>, Vec<u32>) {
        let quiet: Vec<u32> = (0..before).map(|i| self.commit(i)).collect();
        self.run_until("far caught up before the stall", Self::converged);
        *self.net.stall.lock().unwrap() = Some((self.far, how));
        let during: Vec<u32> = (before..before + DURING)
            .map(|i| {
                let waves = self.commit(i);
                // Time passes too: heartbeats, and with a stuck disk their responses.
                self.round();
                waves
            })
            .collect();
        (quiet, during)
    }

    /// `far` resumes; the messages that waited for it are delivered or lost.
    fn resume(&mut self, resume: Resume) {
        *self.net.stall.lock().unwrap() = None;
        let held = std::mem::take(&mut *self.net.held.lock().unwrap());
        match resume {
            Resume::Deliver => self.net.queue.lock().unwrap().extend(held),
            Resume::Lose => {
                for message in held.iter().filter(|m| m.is_snapshot()) {
                    self.stores[&message.from()].report_snapshot(
                        RANGE,
                        message.to(),
                        SnapshotStatus::Failed,
                    );
                }
            }
        }
        self.run_until("far caught up after the stall", Self::converged);
    }
}

/// TC-REP-014: a follower that stops acknowledging (process stopped, or disk stuck while its
/// heartbeats flow) while the leader commits [`DURING`] commands with the other one is never
/// sent more than [`LIMIT`] bytes of entries it has not acknowledged, however long the stall;
/// the leader's own account says the same.
#[test]
fn tc_rep_014_stalled_follower_is_never_sent_more_than_the_limit() {
    for how in [Stall::Stopped, Stall::StuckDisk] {
        let mut cluster = Cluster::new(LIMIT, 100_000);
        cluster.stall(how, 4);
        let sent_total: u64 = (0..DURING).map(payload_size).sum();
        assert!(sent_total > 4 * LIMIT, "the stall outlasts the bound");
        assert!(
            cluster.max_inflight <= LIMIT,
            "{how:?}: {} bytes in flight",
            cluster.max_inflight
        );
        assert!(
            cluster.max_inflight > LIMIT / 2,
            "{how:?}: the bound was reached ({} bytes)",
            cluster.max_inflight
        );
        let account: BTreeMap<u64, u64> =
            cluster.lead().inflight_bytes(RANGE).into_iter().collect();
        let measured: u64 = cluster.net.sent.lock().unwrap().values().sum();
        assert_eq!(
            account.get(&cluster.far),
            Some(&measured),
            "{how:?}: {account:?}"
        );
        assert!(
            account.get(&cluster.near).is_none_or(|b| *b == 0),
            "{account:?}"
        );
        cluster.resume(Resume::Deliver);
        assert!(cluster.max_inflight <= LIMIT, "{how:?}: after the resume");
    }
}

/// Negative control of TC-REP-014: without the bound (0) the leader sends the stalled
/// follower every entry it commits (raft-rs alone allows 256 appends in flight), far beyond
/// [`LIMIT`] — the measurement above sees what the bound prevents.
#[test]
fn tc_rep_014_negative_control_without_the_bound_everything_is_in_flight() {
    let mut cluster = Cluster::new(0, 100_000);
    cluster.stall(Stall::Stopped, 4);
    assert!(
        cluster.max_inflight > 4 * LIMIT,
        "{} bytes in flight",
        cluster.max_inflight
    );
    assert_eq!(cluster.lead().inflight_bytes(RANGE), vec![]);
}

/// TC-REP-015: the stalled follower acknowledges again — with the messages that waited for it,
/// or after they were lost with the connection — and catches up by the log (no snapshot),
/// within the bound throughout; the quorum never waited for it: every command committed
/// during the stall took no more round trips than with every replica up; no acknowledged
/// write is lost (every replica ends with the same applied state and data).
#[test]
fn tc_rep_015_follower_resumes_and_catches_up_by_the_log() {
    for how in [Stall::Stopped, Stall::StuckDisk] {
        for resume in [Resume::Deliver, Resume::Lose] {
            let mut cluster = Cluster::new(LIMIT, 100_000);
            let (quiet, during) = cluster.stall(how, 6);
            let slowest = *quiet.iter().max().unwrap();
            assert!(
                during.iter().all(|w| *w <= slowest),
                "{how:?}: commit latency {during:?} against {quiet:?}"
            );
            cluster.resume(resume);
            assert_eq!(
                cluster.stores[&cluster.far].snapshots_installed(),
                0,
                "{how:?} {resume:?}"
            );
            assert!(cluster.max_inflight <= LIMIT, "{how:?} {resume:?}");
            assert_eq!(
                cluster.stores[&cluster.far]
                    .applied_state(RANGE)
                    .applied_index,
                cluster.lead().applied_state(RANGE).applied_index
            );
        }
    }
}

/// TC-REP-015, retention exceeded: while the follower is stalled the others flush and purge
/// their logs past it (`raft.log_retention_entries` = 10), so it catches up by a snapshot,
/// whether the messages that waited for it arrive or not.
#[test]
fn tc_rep_015_follower_past_the_retention_catches_up_by_a_snapshot() {
    for resume in [Resume::Deliver, Resume::Lose] {
        let mut cluster = Cluster::new(LIMIT, 10);
        cluster.stall(Stall::Stopped, 2);
        for id in [cluster.leader, cluster.near] {
            cluster.stores[&id].engine().flush().unwrap();
        }
        // The purge is planned after a round and rides with the group's next batch.
        for i in 200..203 {
            cluster.commit(i);
            cluster.round();
        }
        let behind = cluster.stores[&cluster.far]
            .applied_state(RANGE)
            .applied_index;
        assert!(
            cluster.lead().log_bounds(RANGE).0 > behind + 1,
            "{resume:?}: the leader purged what the follower needs"
        );
        cluster.resume(resume);
        assert_eq!(
            cluster.stores[&cluster.far].snapshots_installed(),
            1,
            "{resume:?}"
        );
        assert!(cluster.max_inflight <= LIMIT, "{resume:?}");
        assert!(cluster.stores.values().all(|s| s.purge_violations() == 0));
    }
}
