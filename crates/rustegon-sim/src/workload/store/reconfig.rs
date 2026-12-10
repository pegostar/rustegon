// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Membership, leadership and whole-disk-loss nemeses of the Raft group under test
//! (TC-REP-003, TC-REP-008, TC-REP-009, AC-REP-001; replication.md §9, §10).
//!
//! **Replacement.** A new replica with a fresh id and an empty disk is added as a learner,
//! catches up (by the log, or by a snapshot when the leader purged what it needs) and is then
//! swapped in by joint consensus: `AddVoter(new) + Remove(victim)`. The victim is a live voter
//! (membership nemesis) or a replica whose disk was lost before (disk-loss nemesis: a replica
//! that lost its log must never come back under its old id, it could vote twice in a term, so
//! it is removed and rebuilt as a new replica, replication.md §9). One replacement at a time,
//! so the group never misses more than one voter to this nemesis.
//!
//! **Who is never removed.** The swap is proposed only for a victim that neither leads nor
//! holds the coordinator. A replica that leads with its own term applied holds no unapplied
//! entry of an earlier term (PD-271), so no removal proposed to an earlier leader can still
//! reach it: the coordinator's replica is never removed under it.
//!
//! **Transfers.** Now and then the leader is asked to hand the leadership to another voter;
//! the coordinator then sits on a deposed replica, as after a partition.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};

use rustegon_cluster::raft_replica::RaftStore;
use rustegon_raft::group::Change;

use super::{Peers, RANGE, lock, open_engine};
use crate::SimFileSystem;

/// Chance, per mille and per pump, that a replacement of a live voter begins.
const MEMBERSHIP_PER_MILLE: u64 = 2;
/// Chance, per mille and per pump, that a replica other than the home one loses its disk.
const DISK_LOSS_PER_MILLE: u64 = 3;
/// Chance, per mille and per pump, that the leader is asked to hand its leadership over.
const TRANSFER_PER_MILLE: u64 = 3;
/// Pumps between two proposals of the same membership change (a leader that lost its quorum
/// accepts a proposal that is then discarded; raft-rs turns a second pending change into an
/// empty entry, so asking every pump would only fill the log).
const PROPOSE_EVERY: u64 = 25;
/// A learner is promoted once it applied all but this many of the leader's entries.
const CAUGHT_UP_ENTRIES: u64 = 4;
/// Pumps a requested transfer may still depose the leader: raft-rs aborts it after an election
/// timeout, and a target whose vote requests were lost campaigns again after its own.
const TRANSFER_PUMPS: u64 = 300;
/// Replacements per run: replica ids, and with them the election timeouts, stay small.
const MAX_REPLACEMENTS: u64 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Idle,
    /// `new` is being added as a learner and catches up; `lost` is the replica it replaces
    /// when that one lost its disk.
    Learning {
        new: u64,
        lost: Option<u64>,
        wait: u64,
    },
    /// `AddVoter(new) + Remove(victim)` is being proposed until it is in force.
    Swapping {
        new: u64,
        victim: u64,
        lost: bool,
        wait: u64,
    },
}

/// Which of the nemeses run, and their state.
pub(in crate::workload) struct Reconfig {
    membership: bool,
    transfer: bool,
    disk_loss: bool,
    phase: Mutex<Phase>,
    /// The id of the next new replica.
    next_id: AtomicU64,
    /// Replicas removed from the group whose node still runs.
    retired: Mutex<Vec<u64>>,
    /// The target of a requested transfer and the pumps it may still take.
    transfer_to: Mutex<Option<(u64, u64)>>,
    replacements: AtomicU64,
    snapshot_promotions: AtomicU64,
    disk_losses: AtomicU64,
    home_disk_losses: AtomicU64,
    transfers: AtomicU64,
}

impl Reconfig {
    /// The nemeses of a run; new replicas get the ids from `first_new_id` on.
    pub fn new(membership: bool, transfer: bool, disk_loss: bool, first_new_id: u64) -> Self {
        Self {
            membership,
            transfer,
            disk_loss,
            phase: Mutex::new(Phase::Idle),
            next_id: AtomicU64::new(first_new_id),
            retired: Mutex::new(Vec::new()),
            transfer_to: Mutex::new(None),
            replacements: AtomicU64::new(0),
            snapshot_promotions: AtomicU64::new(0),
            disk_losses: AtomicU64::new(0),
            home_disk_losses: AtomicU64::new(0),
            transfers: AtomicU64::new(0),
        }
    }

    fn enabled(&self) -> bool {
        self.membership || self.transfer || self.disk_loss
    }

    /// A replacement is in progress.
    pub(super) fn busy(&self) -> bool {
        *lock(&self.phase) != Phase::Idle
    }

    /// A requested transfer may still depose the leader.
    pub(super) fn transfer_pending(&self) -> bool {
        lock(&self.transfer_to).is_some()
    }

    fn may_replace(&self) -> bool {
        self.replacements.load(Ordering::Relaxed) + self.disk_losses.load(Ordering::Relaxed)
            < MAX_REPLACEMENTS
    }
}

impl Peers {
    /// Replicas swapped into the group for another one (membership changes in force).
    pub fn replacements(&self) -> u64 {
        self.reconfig.replacements.load(Ordering::Relaxed)
    }

    /// Learners promoted after they installed a snapshot (TC-REP-009).
    pub fn snapshot_promotions(&self) -> u64 {
        self.reconfig.snapshot_promotions.load(Ordering::Relaxed)
    }

    /// Replicas that lost their whole disk (AC-REP-001).
    pub fn disk_losses(&self) -> u64 {
        self.reconfig.disk_losses.load(Ordering::Relaxed)
    }

    /// Of those, the losses of the coordinator's own replica, which led when its node went down.
    pub fn home_disk_losses(&self) -> u64 {
        self.reconfig.home_disk_losses.load(Ordering::Relaxed)
    }

    /// Requested leader transfers that completed (TC-REP-008).
    pub fn transfers(&self) -> u64 {
        self.reconfig.transfers.load(Ordering::Relaxed)
    }

    /// The home node, which is down, loses its whole disk (failover runs): another replica
    /// becomes the home one and restarts on its own disk, which is returned, and the lost
    /// replica is replaced. `None` (nothing happened) when the nemesis is off, a replacement or
    /// an outage is in progress, or no other replica is up.
    pub fn lose_home_disk(&self) -> Option<Arc<SimFileSystem>> {
        let r = &self.reconfig;
        let mut phase = lock(&r.phase);
        if !(r.disk_loss && self.failover)
            || *phase != Phase::Idle
            || !r.may_replace()
            || self.down().is_some()
        {
            return None;
        }
        let lost = self.home();
        // The most advanced replica: the coordinator moves to whichever leads anyway.
        let next = {
            let nodes = lock(&self.nodes);
            nodes
                .iter()
                .filter(|(id, _)| **id != lost)
                .map(|(id, n)| (n.applied_state(RANGE).applied_index, *id))
                .max()
                .map(|(_, id)| id)?
        };
        // It restarts as the home node: its store goes, its disk stays.
        lock(&self.nodes).remove(&next);
        let disk = lock(&self.disks).get(&next).cloned()?;
        lock(&self.disks).remove(&lost);
        self.home.store(next, Ordering::Relaxed);
        r.disk_losses.fetch_add(1, Ordering::Relaxed);
        r.home_disk_losses.fetch_add(1, Ordering::Relaxed);
        *phase = self.learn(Some(lost));
        Some(disk)
    }

    /// One pump of the nemeses (module docs).
    pub(super) fn reconfig_step(&self) {
        let r = &self.reconfig;
        if !r.enabled() {
            return;
        }
        self.collect_retired();
        let nodes = lock(&self.nodes).clone();
        // A deposed leader that does not know it yet has a lower term.
        let leader = nodes
            .iter()
            .filter_map(|(id, n)| n.fence_term(RANGE).map(|term| (term, *id)))
            .max()
            .and_then(|(_, id)| nodes.get(&id).map(|n| (id, n)));
        self.transfer_step(leader);
        let mut phase = lock(&r.phase);
        *phase = match *phase {
            Phase::Idle => self.begin(),
            Phase::Learning { new, lost, wait } => match leader {
                Some(leader) => self.learning(leader, new, lost, wait),
                None => *phase,
            },
            Phase::Swapping {
                new,
                victim,
                lost,
                wait,
            } => match leader {
                Some(leader) => self.swapping(leader, new, victim, lost, wait),
                None => *phase,
            },
        };
    }

    /// Stops the nodes of the replicas the group no longer holds (what replica GC does, M6).
    fn collect_retired(&self) {
        for id in lock(&self.reconfig.retired).drain(..) {
            lock(&self.nodes).remove(&id);
            lock(&self.disks).remove(&id);
        }
    }

    fn transfer_step(&self, leader: Option<(u64, &Arc<RaftStore>)>) {
        let r = &self.reconfig;
        if !r.transfer {
            return;
        }
        let mut pending = lock(&r.transfer_to);
        if let Some((to, left)) = *pending {
            let leads = lock(&self.nodes)
                .get(&to)
                .is_some_and(|n| n.is_leader(RANGE));
            if leads {
                r.transfers.fetch_add(1, Ordering::Relaxed);
            }
            *pending = (!leads && left > 1).then_some((to, left - 1));
            return;
        }
        let (Some(rng), Some((id, leader))) = (self.nemesis(), leader) else {
            return;
        };
        // Not while the run checks a recovery: its reads are not retried on another leader.
        if self.steady.load(Ordering::Relaxed) || !rng.chance(TRANSFER_PER_MILLE) {
            return;
        }
        let voters: Vec<u64> = {
            let nodes = lock(&self.nodes);
            leader
                .membership(RANGE)
                .map(|m| m.voters)
                .unwrap_or_default()
                .into_iter()
                .filter(|v| *v != id && nodes.contains_key(v))
                .collect()
        };
        let Some(to) = voters.get(rng.index(voters.len().max(1))).copied() else {
            return;
        };
        if leader.transfer_leader(RANGE, to).is_ok() {
            // The coordinator's proposals may now fail on a deposed leader.
            self.disturbed.store(true, Ordering::Relaxed);
            *pending = Some((to, TRANSFER_PUMPS));
        }
    }

    /// Starts a replacement, now and then.
    fn begin(&self) -> Phase {
        let r = &self.reconfig;
        let Some(rng) = self.nemesis() else {
            return Phase::Idle;
        };
        if !r.may_replace() || self.down().is_some() {
            return Phase::Idle;
        }
        if r.disk_loss && rng.chance(DISK_LOSS_PER_MILLE) {
            let home = self.home();
            let others: Vec<u64> = lock(&self.nodes)
                .keys()
                .filter(|id| **id != home)
                .copied()
                .collect();
            let Some(lost) = others.get(rng.index(others.len().max(1))).copied() else {
                return Phase::Idle;
            };
            lock(&self.nodes).remove(&lost);
            lock(&self.disks).remove(&lost);
            r.disk_losses.fetch_add(1, Ordering::Relaxed);
            return self.learn(Some(lost));
        }
        if r.membership && rng.chance(MEMBERSHIP_PER_MILLE) {
            return self.learn(None);
        }
        Phase::Idle
    }

    /// Starts a new replica on an empty disk; it knows only the bootstrap configuration and
    /// learns the rest from the log or a snapshot (replication.md §2 "Committed entries").
    fn learn(&self, lost: Option<u64>) -> Phase {
        let new = self.reconfig.next_id.fetch_add(1, Ordering::Relaxed);
        let fs = Arc::new(SimFileSystem::new());
        lock(&self.disks).insert(new, Arc::clone(&fs));
        let opened = open_engine(&fs).and_then(|engine| self.open_node(&fs, new, engine));
        if let Err(e) = opened {
            lock(&self.broken).get_or_insert(format!("new replica {new} did not open: {e}"));
        }
        Phase::Learning { new, lost, wait: 0 }
    }

    fn learning(
        &self,
        (leader_id, leader): (u64, &Arc<RaftStore>),
        new: u64,
        lost: Option<u64>,
        wait: u64,
    ) -> Phase {
        let membership = leader.membership(RANGE).unwrap_or_default();
        if !membership.contains(new) {
            if wait > 0 {
                return Phase::Learning {
                    new,
                    lost,
                    wait: wait - 1,
                };
            }
            // Refused or discarded: asked again.
            let _ = leader.propose_membership(RANGE, &[Change::AddLearner(new)]);
            return Phase::Learning {
                new,
                lost,
                wait: PROPOSE_EVERY,
            };
        }
        let applied = leader.applied_state(RANGE).applied_index;
        let caught_up = lock(&self.nodes).get(&new).is_some_and(|n| {
            applied.saturating_sub(n.applied_state(RANGE).applied_index) <= CAUGHT_UP_ENTRIES
        });
        let victim = lost.or_else(|| self.pick_victim(&membership.voters, leader_id, new));
        match victim {
            Some(victim) if caught_up => Phase::Swapping {
                new,
                victim,
                lost: lost.is_some(),
                wait: 0,
            },
            _ => Phase::Learning { new, lost, wait },
        }
    }

    /// A live voter that neither leads nor holds the coordinator (module docs).
    fn pick_victim(&self, voters: &[u64], leader: u64, new: u64) -> Option<u64> {
        let home = self.home();
        voters
            .iter()
            .copied()
            .find(|v| *v != leader && *v != home && *v != new)
    }

    fn swapping(
        &self,
        (leader_id, leader): (u64, &Arc<RaftStore>),
        new: u64,
        victim: u64,
        lost: bool,
        wait: u64,
    ) -> Phase {
        let r = &self.reconfig;
        let membership = leader.membership(RANGE).unwrap_or_default();
        let joint = !membership.voters_outgoing.is_empty();
        if membership.voters.contains(&new) && !joint {
            // In force. The leader holds the newest configuration (it has the new voter): every
            // other replica that still runs was removed.
            let gone: Vec<u64> = lock(&self.disks)
                .keys()
                .filter(|id| !membership.contains(**id))
                .copied()
                .collect();
            lock(&r.retired).extend(gone);
            r.replacements.fetch_add(1, Ordering::Relaxed);
            let by_snapshot = lock(&self.nodes)
                .get(&new)
                .is_some_and(|n| n.snapshots_installed() > 0);
            if by_snapshot {
                r.snapshot_promotions.fetch_add(1, Ordering::Relaxed);
            }
            return Phase::Idle;
        }
        if joint || wait > 0 {
            // raft-rs leaves the joint configuration by itself.
            return Phase::Swapping {
                new,
                victim,
                lost,
                wait: wait.saturating_sub(1),
            };
        }
        // A live victim that came to lead or to hold the coordinator is spared (module docs).
        let spared = !lost && (victim == leader_id || victim == self.home());
        let choice = if spared {
            self.pick_victim(&membership.voters, leader_id, new)
        } else {
            Some(victim)
        };
        let Some(victim) = choice else {
            return Phase::Swapping {
                new,
                victim,
                lost,
                wait,
            };
        };
        let _ = leader.propose_membership(RANGE, &[Change::AddVoter(new), Change::Remove(victim)]);
        Phase::Swapping {
            new,
            victim,
            lost,
            wait: PROPOSE_EVERY,
        }
    }
}
