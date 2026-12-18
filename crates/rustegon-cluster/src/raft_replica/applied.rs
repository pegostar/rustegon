// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Applied reports between the voters of a range, for the write concern `all` (consistency.md
//! §3 "Write concern `all` as implemented", replication.md §2 kind 8; FR-CON-002, PD-769).
//!
//! Raft tells a leader each follower's match index (durably logged), never what it applied: a
//! follower applies committed entries in the same ready cycle as its acknowledgement or a later
//! one. So every replica tells every other voter of its range its applied index whenever it
//! moved ([`RaftStore::take_applied_reports`], sent by the peer transport at most every 20 ms),
//! receivers keep the largest per range and node in memory
//! ([`RaftStore::note_applied_report`]), and a leaseholder waits on them
//! ([`RaftStore::await_voters_applied`]). Applied indexes never go down, so a kept report stays
//! true; a restarted node learns again from the next reports.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::PoisonError,
    time::Duration,
};

use rustegon_sim_api::Clock;

use super::{Inner, RaftStore, Range, WAIT_SLICE};

impl RaftStore {
    /// The reports due: for each other node, `(range id, applied index)` of this store's
    /// replicas whose applied index moved since their last report (every replica when `all`)
    /// and of which that node holds a voter. Taking them marks them reported. `all` resends
    /// what a full peer queue or a broken connection lost (the transport asks for it every
    /// second), which no later apply would resend on a range that stays idle.
    #[must_use]
    pub fn take_applied_reports(&self, all: bool) -> BTreeMap<u64, Vec<(u64, u64)>> {
        let mut out: BTreeMap<u64, Vec<(u64, u64)>> = BTreeMap::new();
        for worker in 0..self.workers.len() {
            let mut inner = self.lock_worker(worker);
            let Inner { driver, ranges, .. } = &mut *inner;
            for (&range_id, range) in ranges.iter_mut() {
                let applied = range.state.applied_index;
                if (applied == range.reported && !all) || range.uninit || range.poisoned {
                    continue;
                }
                range.reported = applied;
                let Some(group) = driver.group(range_id) else {
                    continue;
                };
                for voter in voters_of(group.membership()) {
                    if voter != range.options.replica_id {
                        out.entry(node_of(range, voter))
                            .or_default()
                            .push((range_id, applied));
                    }
                }
            }
        }
        out
    }

    /// Keeps what node `from_node` reported: the largest applied index per range. Entries for
    /// ranges this store does not hold are ignored.
    pub fn note_applied_report(&self, from_node: u64, entries: &[(u64, u64)]) {
        for &(range_id, applied) in entries {
            let worker = self.worker_of(range_id);
            let mut inner = self.lock_worker(worker);
            if let Some(range) = inner.ranges.get_mut(&range_id) {
                let kept = range.peer_applied.entry(from_node).or_insert(0);
                *kept = (*kept).max(applied);
            }
            drop(inner);
            self.workers[worker].progressed.notify_all();
        }
    }

    /// Waits until every voter of the range's applied membership applied at least this
    /// replica's applied index as of the call, at most `limit` on `clock`: `true` once they
    /// did, `false` at the limit or for a range this store does not hold. Blocking.
    #[must_use]
    pub fn await_voters_applied(&self, range_id: u64, clock: &dyn Clock, limit: Duration) -> bool {
        let deadline = clock.monotonic().saturating_add(limit);
        let worker = &self.workers[self.worker_of(range_id)];
        let mut inner = self.lock(range_id);
        let Some(target) = inner.ranges.get(&range_id).map(|r| r.state.applied_index) else {
            return false;
        };
        loop {
            if let Some(range) = inner.ranges.get(&range_id)
                && let Some(group) = inner.driver.group(range_id)
                && every_voter_applied(range, &voters_of(group.membership()), target)
            {
                return true;
            }
            let now = clock.monotonic();
            if now >= deadline {
                return false;
            }
            // Real-time sleep; the slice keeps a simulated clock's deadline honoured too.
            let slice = deadline.saturating_sub(now).min(WAIT_SLICE);
            inner = worker
                .progressed
                .wait_timeout(inner, slice)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

/// The voters of both configurations of a joint change: `all` waits for each of them.
fn voters_of(membership: &rustegon_raft::group::Membership) -> BTreeSet<u64> {
    membership
        .voters
        .iter()
        .chain(&membership.voters_outgoing)
        .copied()
        .collect()
}

/// The node holding replica `replica` of the range: the descriptor's, else the replica id
/// itself (a descriptor without replicas: replica id = node id, PD-300).
fn node_of(range: &Range, replica: u64) -> u64 {
    range
        .descriptor
        .replicas
        .iter()
        .find(|r| r.replica_id == replica)
        .map_or(replica, |r| r.node_id)
}

/// Whether every voter applied `target`: this replica by its own state, the others by their
/// reports.
fn every_voter_applied(range: &Range, voters: &BTreeSet<u64>, target: u64) -> bool {
    voters.iter().all(|&voter| {
        if voter == range.options.replica_id {
            return range.state.applied_index >= target;
        }
        range
            .peer_applied
            .get(&node_of(range, voter))
            .is_some_and(|&applied| applied >= target)
    })
}
