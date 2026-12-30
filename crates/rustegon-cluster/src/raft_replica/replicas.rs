// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Replica changes of one range on a [`RaftStore`] (distributed-architecture.md §5 "Moves";
//! replication.md §2 "Replica changes"; FR-SHD-003, PD-670, PD-671). The allocator
//! (`crate::allocator`) decides; this module carries a decision out through the range's Raft
//! membership changes.
//!
//! **A new replica** is created on the target by the first message of the range's leader
//! that reaches a store holding nothing of the range ([`RaftStore::with_replica_template`],
//! PD-670): an empty group without a configuration, its descriptor a placeholder over no
//! key, in no registry (routing, snapshots, meta1 never see it). raft-rs then sends it a
//! snapshot, whose install gives it its descriptor and data (`admin` module). Such a replica
//! condemns no local range: a snapshot over keys another local range holds waits until that
//! range moved out of the way (it is a member that did not apply a split yet, or a stale
//! replica for replica GC). No replica is created for a range a merge subsumed and destroyed
//! here (tombstone), nor for a vote or a response (only a leader's append, heartbeat or
//! snapshot creates one).
//!
//! **A move** is add-then-remove, one membership change at a time, each a single-replica
//! change raft-rs applies without joint consensus: add the target as a *learner* (it votes in
//! nothing), wait until it caught up with the leader's applied index (by snapshot), promote
//! it to voter, then remove the old replica. Each step is proposed only by the range's
//! leaseholder, leading with its own term applied, on a range that is not frozen for a merge
//! and has no split, freeze or merge in flight (a trigger proposed on the old replicas then
//! applies empty: the change bumps the descriptor's generation, PD-671), and never so that
//! the voters active by the leader's view stop being a majority of the new configuration
//! ("never below quorum"). The leaseholder never removes itself.
//!
//! **The descriptor follows** at apply (`Applier::apply`): every replica writes the range's
//! descriptor with the new replicas and a bumped generation in the batch of the membership
//! change, so all replicas agree, a snapshot carries it, and meta1's generation rule orders
//! the entries. A replica that applies its own removal is destroyed (`admin`
//! `destroy_removed`); range 1 keeps the M5 behaviour (its replica stays, without a group).
//! Not when a later entry applied in the same batch adds it back (PD-743): its group stays
//! open and its log, which it acknowledged up to that re-add, is kept.
//!
//! **Replica GC** (PD-700, [`RaftStore::collect_replica_garbage`]): a replica removed while it
//! was cut off never applies its removal, a range merged away while it was cut off never
//! condemns it here, and a replica created for a leader's message may never get its snapshot.
//! The caller hands the store committed descriptors (meta1, or the ranges' own applied
//! descriptors); `crate::replica_gc::verdict` names the replicas no longer part of their range
//! by a strictly higher generation, and the store destroys each of them under its worker lock
//! only if it has not heard from a leader for `QUIET_ELECTIONS` election timeouts and does not
//! lead. Why that is safe although replica ids are node ids (PD-670) and the node may be added
//! back at any moment:
//! 1. *No committed entry is lost.* The verdict rests on a descriptor some replica applied, so
//!    the change that removed this node (or the merge that ended the range) committed on a
//!    quorum of a configuration without this replica, which holds every committed entry; the
//!    group's later commits need no acknowledgement of a non-member. A removed replica is not
//!    a voter of any configuration from that change on until the node is added back.
//! 2. *Added back before the destruction.* A node comes back as a learner (`AddLearner`, whose
//!    progress on the leader starts at `matched = 0`) and is promoted only once it matched
//!    the leader's applied index, which is past the `AddLearner` entry, past every entry ever
//!    sent to this replica before its removal. To match it this replica must have appended
//!    entries the leader sent after the re-add, i.e. stepped a leader's message, which resets
//!    its quiet counter under the same worker lock the destruction takes. A quiet replica is
//!    therefore at most a learner whose acknowledgements do not count: destroying it loses
//!    nothing a quorum needs, and its new replica starts from a snapshot.
//! 3. *Messages after the destruction.* No replica is created for a vote, so a destroyed
//!    replica casts no vote. A leader's message creates one again only if its term is at
//!    least the term the destroyed replica had reached (`gc_tombstone`; a range merged away is
//!    never created again; the term is recorded for every removal, the replica's own included).
//!    Both rules hold across restarts: the destruction persists them as the replica's
//!    tombstone, durable before its log is dropped (PD-741, [`crate::replica_tombstone`]).
//!    A replica created again grants no vote while its log is empty (PD-742,
//!    `RaftStore::withholds_votes`): a stale configuration still names it, and its empty log
//!    would let a candidate that lacks the removal win. A leader of a configuration that still names this node and lacks
//!    the removal is deposed: the removal committed on a majority of the old configuration at
//!    some term `T`; if this replica was in that majority its term was at least `T` and the
//!    deposed leader's is lower, so its message is refused; otherwise every majority of the
//!    old configuration that this leader could gather meets that majority in another node,
//!    whose term (at least `T`) refuses its entries, so an empty replica's acknowledgement
//!    never completes a quorum for it. A leader whose term is at least `T` was elected with a
//!    log holding the removal, so its entries are the committed ones.
//!
//! Range 1 is never collected (it never moves, PD-672).

use rustegon_common::{Error, ErrorCode};
use rustegon_mvcc::{MvccError, ReplicaError};
use rustegon_raft::group::{Change, Membership, PeerMessage};
use rustegon_storage::WriteBatch;
use tracing::{info, warn};

use super::{Inner, RaftStore, RangeOptions, Waiter, group_error, locked};
use crate::range_desc::{KEYSPACE_END, RangeDescriptor};
use crate::replica_gc::{self, QUIET_ELECTIONS, Verdict};
use crate::replica_tombstone;

/// A refusal of a replica change before anything was proposed: retryable, `RGN-2009`
/// with a `reason` (the allocator tries again at its next pass).
fn refused(range_id: u64, reason: &str, what: impl std::fmt::Display) -> ReplicaError {
    ReplicaError::Log(
        Error::new(
            ErrorCode::PreconditionFailed,
            format!("range {range_id}: replica change refused: {what}"),
        )
        .with_detail("reason", reason)
        .with_detail("range_id", range_id.to_string())
        .with_retryable(true),
    )
}

/// The descriptor of a replica created for a leader's message: no key (`[0x04, 0x04)`, past
/// the layout), generation 0 (any real descriptor is newer).
fn placeholder(range_id: u64) -> RangeDescriptor {
    let mut d = RangeDescriptor::bounded(range_id, KEYSPACE_END.to_vec(), KEYSPACE_END.to_vec());
    d.generation = 0;
    d
}

/// Whether a majority of `voters` is active: this node (`me`, the leader) or a follower the
/// leader heard from recently.
fn quorum_active(voters: &[u64], active: impl Fn(u64) -> bool) -> bool {
    let up = voters.iter().filter(|v| active(**v)).count();
    up > voters.len() / 2
}

impl RaftStore {
    /// Creates replicas for the leaders' messages of ranges this store does not hold (module
    /// docs, PD-670), opened as `template` says (its `range_id` and `bootstrap` are ignored).
    #[must_use]
    pub fn with_replica_template(self, template: RangeOptions) -> Self {
        *locked(&self.replica_template) = Some(template);
        self
    }

    /// Creates the replica of `range_id` for `message` when the module docs say so; called
    /// with the range's worker locked, before the message is stepped.
    pub(super) fn create_for(&self, inner: &mut Inner, range_id: u64, message: &PeerMessage) {
        if !message.is_from_leader()
            || inner.driver.group(range_id).is_some()
            || inner.ranges.contains_key(&range_id)
            || self.layout.is_tombstoned(range_id)
            || self.layout.gc_refuses(range_id, message.term())
            || self.layout.is_condemned(range_id)
            || locked(&self.snapshots.ranges).contains_key(&range_id)
        {
            return;
        }
        let Some(template) = locked(&self.replica_template).clone() else {
            return;
        };
        // A log left from an earlier life of the range here (a split's right range whose
        // initial state a crash took before the left range, since removed from this node,
        // replayed the split, PD-546): a group opened on it without a configuration would be
        // sent entries it cannot apply, and its entries and votes must not be dropped. No
        // replica is created; the range runs without this member (replica GC, lane GD).
        let remnant = {
            let log = inner
                .driver
                .log()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            log.first_index(range_id) > 1 || log.last_index(range_id) > 0
        };
        if remnant {
            warn!(
                range_id,
                "no replica created over a log left from an earlier one"
            );
            return;
        }
        if message.to() != template.replica_id {
            return;
        }
        // The tombstone of the replica destroyed here goes, durably, before the new replica
        // writes anything to the log store: a tombstone found at open must never stand for a
        // live replica's log (`replica_tombstone` module docs, PD-741).
        let cleared = match replica_tombstone::read(&self.engine, range_id) {
            Ok(None) => Ok(()),
            Ok(Some(_)) => {
                let mut batch = WriteBatch::new();
                batch.delete(&replica_tombstone::tombstone_key(range_id));
                self.engine
                    .write(&batch)
                    .and_then(|_| self.engine.flush())
                    .map_err(|e| e.to_string())
            }
            Err(e) => Err(e.to_string()),
        };
        if let Err(e) = cleared {
            warn!(range_id, error = %e, "no replica created: its tombstone stays");
            return;
        }
        let options = RangeOptions {
            range_id,
            bootstrap: Membership::default(),
            ..template
        };
        match self.open_group(&mut inner.driver, &options) {
            Ok(state) => {
                let mut range = self.new_range(state, &options, placeholder(range_id));
                range.uninit = true;
                // Poisoned until its first snapshot: it applies no entry (a log it holds from
                // an earlier life of the range may continue a state its engine lacks, PD-546),
                // serves nothing and asks its leader for a snapshot (module docs of
                // `raft_replica`, "Failures").
                range.poisoned = true;
                inner.ranges.insert(range_id, range);
                // Placed where it was created, so that a split applied later opens the range
                // on this worker and replaces this replica, never a second copy (PD-744).
                self.layout.place(range_id, inner.worker);
                self.layout.record_applied(range_id, state.applied_index);
                info!(
                    range_id,
                    from = message.from(),
                    "replica created for its leader's message"
                );
            }
            Err(e) => warn!(range_id, error = %e, "creating a replica for a message failed"),
        }
    }

    /// Notes a leader's message to `range_id` (replica GC's quiet counter, module docs).
    pub(super) fn heard(inner: &mut Inner, range_id: u64, message: &PeerMessage) {
        if message.is_from_leader()
            && let Some(range) = inner.ranges.get_mut(&range_id)
        {
            range.quiet = 0;
        }
    }

    /// Replica GC (module docs, PD-700): destroys every local replica that `source`, committed
    /// descriptors (meta1, or the ranges' applied descriptors), shows is no longer part of its
    /// range, if it is quiet and does not lead. Returns the replicas destroyed.
    pub fn collect_replica_garbage(&self, source: &[RangeDescriptor]) -> Vec<(u64, Verdict)> {
        let ids: Vec<u64> = (0..self.workers.len())
            .flat_map(|w| {
                self.lock_worker(w)
                    .ranges
                    .keys()
                    .copied()
                    .collect::<Vec<_>>()
            })
            .collect();
        let mut done = Vec::new();
        for range_id in ids {
            let mut inner = self.lock(range_id);
            let Some(range) = inner.ranges.get(&range_id) else {
                continue;
            };
            let node = range.options.replica_id;
            let quiet_needed = QUIET_ELECTIONS
                .saturating_mul(u64::try_from(range.options.election_ticks).unwrap_or(u64::MAX));
            let verdict = {
                let registry = locked(&self.snapshots.ranges);
                let holds = |id: u64| registry.contains_key(&id) && !self.layout.is_condemned(id);
                replica_gc::verdict(&range.descriptor, range.uninit, node, source, holds)
            };
            if verdict == Verdict::Keep || range.quiet < quiet_needed {
                continue;
            }
            let group = inner.driver.group(range_id);
            if group.is_some_and(rustegon_raft::group::RaftGroup::is_leader) {
                continue;
            }
            // The term this replica reached (its hard state): a message of an older term
            // never creates it again (module docs, point 3).
            let term = group.map_or(0, rustegon_raft::group::RaftGroup::term);
            match verdict {
                Verdict::Merged { .. } => self.layout.tombstone(range_id),
                _ => self.layout.gc_tombstone(range_id, term),
            }
            warn!(
                range_id,
                ?verdict,
                term,
                "replica GC destroys a stale replica"
            );
            self.destroy_removed(&mut inner, range_id);
            self.settle(&mut inner);
            drop(inner);
            self.run_pending();
            done.push((range_id, verdict));
        }
        for d in source {
            self.adopt_remnant(d);
        }
        done
    }

    /// Opens this node's replica of `d`'s range over a log left from an earlier life of it
    /// here (PD-700): a split's right range whose initial state a crash took while its left
    /// range was later removed from this node (or GC'd), so nothing opens it at restart and
    /// `create_for` refuses to create a replica without a configuration over it. `d` (committed,
    /// from the GC source) names this node as a member: the log is opened with `d`'s
    /// configuration and kept (its entries and votes count for the group), the range poisoned
    /// with the needs-snapshot marker until a snapshot replaces its state, exactly as a restart
    /// opens such a range (`open_group`, PD-546). Only a log positioned right after a split
    /// (first index `RIGHT_INITIAL_INDEX + 1`) is opened; any other is left alone.
    fn adopt_remnant(&self, d: &RangeDescriptor) {
        let range_id = d.range_id;
        let Some(template) = locked(&self.replica_template).clone() else {
            return;
        };
        let me = template.replica_id;
        if range_id == crate::range_desc::FIRST_RANGE_ID
            || !d.replicas.iter().any(|r| r.node_id == me)
            || self.layout.is_tombstoned(range_id)
            || self.layout.is_condemned(range_id)
            || locked(&self.snapshots.ranges).contains_key(&range_id)
        {
            return;
        }
        let mut inner = self.lock(range_id);
        if inner.driver.group(range_id).is_some() || inner.ranges.contains_key(&range_id) {
            return;
        }
        let (first, last) = {
            let log = inner
                .driver
                .log()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (log.first_index(range_id), log.last_index(range_id))
        };
        if first <= 1 && last == 0 {
            return;
        }
        // Not a voter of `d` (a learner being added, or listed as nothing): the remnant's
        // acknowledgements and votes count in no configuration from `d` on (every commit
        // since is held by a quorum of `d`'s voters, module docs point 1), and no promotion
        // can rest on them: the node never acknowledged anything since (no replica over the
        // remnant). Dropped, so that the leader's next message creates a fresh replica.
        let voter = d
            .replicas
            .iter()
            .any(|r| r.node_id == me && r.replica_type == crate::range_desc::ReplicaType::Voter);
        if !voter {
            let mut batch = rustegon_raft::LogBatch::new();
            batch.remove_group(range_id);
            let dropped = inner
                .driver
                .log()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .write(&batch);
            match dropped {
                Ok(()) => warn!(range_id, "remnant log of a non-voter dropped"),
                Err(e) => warn!(range_id, error = %e, "dropping a remnant log failed"),
            }
            return;
        }
        if first != crate::range_split::RIGHT_INITIAL_INDEX + 1 {
            return;
        }
        // The configuration is `d`'s with this replica as a learner in its own view: poisoned,
        // it must never campaign (seed 0xb5 of `rebalance-faults`: a poisoned replica opened as
        // a voter ran an election with a snapshot pending and stopped raft-rs). It follows the
        // leader, keeps its log and hard state, and the snapshot it asks for brings the real
        // configuration.
        let voters: Vec<u64> = d
            .replicas
            .iter()
            .filter(|r| r.replica_type == crate::range_desc::ReplicaType::Voter && r.node_id != me)
            .map(|r| r.replica_id)
            .collect();
        if voters.is_empty() {
            return;
        }
        let mut learners: Vec<u64> = d
            .replicas
            .iter()
            .filter(|r| {
                r.replica_type == crate::range_desc::ReplicaType::Learner && r.node_id != me
            })
            .map(|r| r.replica_id)
            .collect();
        learners.push(me);
        let options = RangeOptions {
            range_id,
            bootstrap: Membership {
                voters,
                learners,
                ..Membership::default()
            },
            ..template
        };
        match self.open_group(&mut inner.driver, &options) {
            Ok(state) => {
                let mut range = self.new_range(state, &options, placeholder(range_id));
                range.uninit = true;
                range.poisoned = true;
                inner.ranges.insert(range_id, range);
                self.layout.record_applied(range_id, state.applied_index);
                warn!(
                    range_id,
                    generation = d.generation,
                    "replica opened over a log left from an earlier life; waits for a snapshot"
                );
                self.settle(&mut inner);
            }
            Err(e) => warn!(range_id, error = %e, "opening a replica over a remnant log failed"),
        }
    }

    /// Whether this store's replica of `range_id` is one created for a leader's message that
    /// has not installed its first snapshot yet.
    #[must_use]
    pub fn is_uninitialized(&self, range_id: u64) -> bool {
        self.lock(range_id)
            .ranges
            .get(&range_id)
            .is_some_and(|r| r.uninit)
    }

    /// Proposes one replica change of `range_id` (module docs, "A move"): `AddLearner` of a
    /// node without a replica, `AddVoter` of a learner that caught up (a promotion), `Remove`
    /// of another replica. It is in force once [`RaftStore::membership`] shows it.
    ///
    /// # Errors
    /// [`ReplicaError::NotLeader`] unless this replica leads with its own term applied and
    /// serves the lease; `RGN-2009` (retryable, `reason`): `frozen`, `trigger_pending`,
    /// `joint`, `invalid` (a change that does not fit the configuration), `not_caught_up`,
    /// `quorum` (the active voters would not be a majority); [`ReplicaError::Poisoned`].
    // The checks in the order of the module docs, all under the range's worker lock.
    #[allow(clippy::too_many_lines)]
    pub fn propose_replica_change(
        &self,
        range_id: u64,
        change: Change,
    ) -> Result<(), ReplicaError> {
        self.propose_change(range_id, &[change], false)
    }

    /// [`RaftStore::propose_replica_change`]; `for_merge`: a change of a left range whose right
    /// neighbour is frozen for a merge into it, made by the merge's roll forward to give the
    /// left range the frozen range's replicas (PD-674 (b), [`RaftStore::merge_ranges`]); the
    /// `merging` refusal does not apply to it. Several `changes` are one joint change
    /// (ADR-051: a move's `[AddVoter(new), Remove(old)]`), checked against the configuration
    /// they lead to and, since a joint configuration commits with a majority of both, against
    /// the current one too.
    #[allow(clippy::too_many_lines)]
    fn propose_change(
        &self,
        range_id: u64,
        changes: &[Change],
        for_merge: bool,
    ) -> Result<(), ReplicaError> {
        let mut inner = self.lock(range_id);
        Self::check(&inner, range_id)?;
        let not_leader = |leader| ReplicaError::NotLeader { range_id, leader };
        let trigger = inner.ranges.get(&range_id).and_then(|r| r.trigger_pending);
        let trigger_pending = trigger.is_some_and(|t| Self::outcome(&mut inner, &t).is_none());
        let range = inner.ranges.get(&range_id).ok_or_else(|| {
            ReplicaError::from(MvccError::InvalidArgument(format!(
                "no replica of range {range_id}"
            )))
        })?;
        let group = inner
            .driver
            .group(range_id)
            .ok_or_else(|| not_leader(None))?;
        let me = range.options.replica_id;
        if range.uninit || !group.is_leader() || range.state.applied_term != group.term() {
            return Err(not_leader(group.leader().filter(|l| *l != me)));
        }
        if self.leases.is_some() && !range.holds_lease() {
            return Err(not_leader(
                range.lease.map(|l| l.holder).filter(|h| *h != me),
            ));
        }
        if range.frozen.is_some() {
            return Err(refused(range_id, "frozen", "the range is being merged"));
        }
        // A merge in preparation or under way into this range (PD-674): the merge needs both
        // ranges on the same replicas (`check_merge`); a change now would leave the right range
        // frozen with a merge refused for good.
        let end = range.descriptor.end.clone();
        let merging = !for_merge
            && (self.held_for_merge(range_id)
                || (!end.is_empty()
                    && locked(&self.snapshots.ranges)
                        .values()
                        .any(|d| d.start == end && self.layout.is_frozen(d.range_id))));
        if merging {
            return Err(refused(range_id, "merging", "the range is part of a merge"));
        }
        if trigger_pending {
            return Err(refused(
                range_id,
                "trigger_pending",
                "a split, freeze or merge is in flight",
            ));
        }
        let m = group.membership().clone();
        if !m.voters_outgoing.is_empty() || !m.learners_next.is_empty() {
            return Err(refused(range_id, "joint", "a joint configuration"));
        }
        let active = |id: u64| {
            id == me
                || group
                    .follower_progress(id)
                    .is_some_and(|(_, recent)| recent)
        };
        let invalid = |what: String| refused(range_id, "invalid", what);
        let no_quorum = |voters: &[u64]| {
            refused(
                range_id,
                "quorum",
                format!("voters {voters:?} would have no active majority"),
            )
        };
        // The voters the changes lead to, one change after the other.
        let mut voters = m.voters.clone();
        let mut voters_change = false;
        for &change in changes {
            match change {
                Change::AddLearner(n) => {
                    if m.voters.contains(&n) || m.learners.contains(&n) {
                        return Err(invalid(format!("node {n} holds a replica already")));
                    }
                    // A log still holding its first entry (range 1, a range of the static
                    // pre-split) would be replayed to the new replica from there, without the
                    // bootstrap configuration that is in no entry: a new replica must start from
                    // a snapshot. Ranges split off at runtime start their log past the split.
                    let first = inner
                        .driver
                        .log()
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .first_index(range_id);
                    if first <= 1 {
                        return Err(refused(
                            range_id,
                            "log_from_start",
                            "its log starts at the first entry: no snapshot for a new replica",
                        ));
                    }
                }
                Change::AddVoter(n) => {
                    if !m.learners.contains(&n) {
                        return Err(invalid(format!("node {n} is not a learner")));
                    }
                    let caught_up = group
                        .follower_progress(n)
                        .is_some_and(|(matched, _)| matched >= range.state.applied_index);
                    if !caught_up {
                        return Err(refused(
                            range_id,
                            "not_caught_up",
                            format!("learner {n} did not catch up yet"),
                        ));
                    }
                    voters.push(n);
                    voters_change = true;
                }
                Change::Remove(n) => {
                    if n == me {
                        return Err(invalid("the leaseholder never removes itself".to_owned()));
                    }
                    if voters.contains(&n) {
                        voters.retain(|v| *v != n);
                        voters_change = true;
                    } else if !m.learners.contains(&n) {
                        return Err(invalid(format!("node {n} holds no replica")));
                    }
                }
            }
        }
        if voters_change && (voters.is_empty() || !quorum_active(&voters, active)) {
            return Err(no_quorum(&voters));
        }
        if changes.len() > 1 && !quorum_active(&m.voters, active) {
            return Err(no_quorum(&m.voters));
        }
        let group = inner
            .driver
            .group_mut(range_id)
            .ok_or_else(|| not_leader(None))?;
        group
            .propose_membership(changes)
            .map_err(|e| group_error(range_id, e))?;
        info!(range_id, ?changes, "replica change proposed");
        self.settle(&mut inner);
        Ok(())
    }

    /// The roll forward of a merge whose left range `left` changed replicas after the freeze
    /// of `right` (PD-674 (b)): gives `left` the replicas of the frozen `right` (add first,
    /// then remove, one change at a time, each with the checks of the module docs but the
    /// `merging` refusal), so that the merge can be proposed (`check_merge`). The frozen range
    /// cannot change (`frozen` refusal), so its replicas are a fixed target; this node leads
    /// both ranges, hence is among them and never removed. Each step is an ordinary membership
    /// change of `left`: the same safety as any move; the merge then checks again.
    ///
    /// # Errors
    /// As [`RaftStore::add_replica`] and [`RaftStore::remove_replica`].
    pub(super) fn align_for_merge(
        &self,
        left: u64,
        right: &RangeDescriptor,
        waiter: &dyn Waiter,
    ) -> Result<(), ReplicaError> {
        let target: Vec<u64> = right.replicas.iter().map(|r| r.node_id).collect();
        loop {
            let Some(m) = self.membership(left) else {
                return Err(ReplicaError::NotLeader {
                    range_id: left,
                    leader: None,
                });
            };
            if let Some(n) = target
                .iter()
                .copied()
                .find(|n| !m.voters.contains(n) || m.learners.contains(n))
            {
                info!(
                    left,
                    right = right.range_id,
                    node = n,
                    "merge roll forward adds a replica"
                );
                self.add_replica_for(left, n, waiter, true)?;
                continue;
            }
            let extra = m
                .voters
                .iter()
                .chain(m.learners.iter())
                .copied()
                .find(|n| !target.contains(n));
            match extra {
                Some(n) => {
                    info!(
                        left,
                        right = right.range_id,
                        node = n,
                        "merge roll forward removes a replica"
                    );
                    self.remove_replica_for(left, n, waiter, true)?;
                }
                None => return Ok(()),
            }
        }
    }

    /// Whether `node`'s replica of `range_id` matched the leader's applied index (`false` on
    /// a replica that does not lead).
    #[must_use]
    pub fn replica_caught_up(&self, range_id: u64, node: u64) -> bool {
        let inner = self.lock(range_id);
        let (Some(range), Some(group)) =
            (inner.ranges.get(&range_id), inner.driver.group(range_id))
        else {
            return false;
        };
        group
            .follower_progress(node)
            .is_some_and(|(matched, _)| matched >= range.state.applied_index)
    }

    /// Waits with `waiter` until `done` holds for the range's configuration.
    fn await_membership(
        &self,
        range_id: u64,
        what: &str,
        waiter: &dyn Waiter,
        done: impl Fn(&Membership) -> bool,
    ) -> Result<(), ReplicaError> {
        loop {
            if self.membership(range_id).is_some_and(|m| done(&m)) {
                return Ok(());
            }
            if !waiter.pause() {
                return Err(ReplicaError::Log(
                    Error::new(
                        ErrorCode::Unavailable,
                        format!("range {range_id}: {what} did not complete in time"),
                    )
                    .with_retryable(true),
                ));
            }
        }
    }

    /// Adds a voter on `node` to `range_id` (module docs, "A move"): a learner first, then,
    /// once it caught up, its promotion. Returns the range's descriptor afterwards. A failure
    /// after the learner was added leaves it: the allocator removes a learner it finds.
    ///
    /// # Errors
    /// As [`RaftStore::propose_replica_change`]; `RGN-3002` (retryable) when a step did not
    /// complete before `waiter` gave up.
    pub fn add_replica(
        &self,
        range_id: u64,
        node: u64,
        waiter: &dyn Waiter,
    ) -> Result<RangeDescriptor, ReplicaError> {
        self.add_replica_for(range_id, node, waiter, false)
    }

    fn add_replica_for(
        &self,
        range_id: u64,
        node: u64,
        waiter: &dyn Waiter,
        for_merge: bool,
    ) -> Result<RangeDescriptor, ReplicaError> {
        self.learner_caught_up(range_id, node, waiter, for_merge)?;
        self.propose_change(range_id, &[Change::AddVoter(node)], for_merge)?;
        self.await_membership(range_id, "promoting a learner", waiter, |m| {
            m.voters.contains(&node)
        })?;
        self.descriptor(range_id)
            .ok_or_else(|| ReplicaError::NotLeader {
                range_id,
                leader: None,
            })
    }

    /// Moves `range_id`'s voter on `from` to `to` (ADR-051): `to` added as a learner and caught
    /// up, then one joint change `[AddVoter(to), Remove(from)]`, left by raft-rs by itself.
    /// While it is joint, losing both `from` and `to` (one failure domain) still leaves a
    /// majority of the old and of the new voters, so the move completes; with a promotion
    /// first, the range would hold one voter more and lose its quorum (PD-789).
    ///
    /// # Errors
    /// As [`RaftStore::add_replica`]; a leftover learner on `to` is the allocator's to remove.
    pub fn move_replica(
        &self,
        range_id: u64,
        from: u64,
        to: u64,
        waiter: &dyn Waiter,
    ) -> Result<RangeDescriptor, ReplicaError> {
        self.learner_caught_up(range_id, to, waiter, false)?;
        self.propose_change(
            range_id,
            &[Change::AddVoter(to), Change::Remove(from)],
            false,
        )?;
        self.await_membership(range_id, "moving a replica", waiter, |m| {
            m.voters.contains(&to) && !m.contains(from)
        })?;
        self.descriptor(range_id)
            .ok_or_else(|| ReplicaError::NotLeader {
                range_id,
                leader: None,
            })
    }

    /// `node` holds a learner of `range_id` that matched the leader's applied index, added
    /// first when it has none.
    fn learner_caught_up(
        &self,
        range_id: u64,
        node: u64,
        waiter: &dyn Waiter,
        for_merge: bool,
    ) -> Result<(), ReplicaError> {
        if !self
            .membership(range_id)
            .is_some_and(|m| m.learners.contains(&node))
        {
            self.propose_change(range_id, &[Change::AddLearner(node)], for_merge)?;
            self.await_membership(range_id, "adding a learner", waiter, |m| {
                m.learners.contains(&node)
            })?;
        }
        while !self.replica_caught_up(range_id, node) {
            if !waiter.pause() {
                return Err(ReplicaError::Log(
                    Error::new(
                        ErrorCode::Unavailable,
                        format!("range {range_id}: learner {node} did not catch up in time"),
                    )
                    .with_retryable(true),
                ));
            }
        }
        Ok(())
    }

    /// Removes `node`'s replica (voter or learner) of `range_id`; returns the descriptor
    /// afterwards. The primitive replica GC and decommissioning build on too.
    ///
    /// # Errors
    /// As [`RaftStore::add_replica`].
    pub fn remove_replica(
        &self,
        range_id: u64,
        node: u64,
        waiter: &dyn Waiter,
    ) -> Result<RangeDescriptor, ReplicaError> {
        self.remove_replica_for(range_id, node, waiter, false)
    }

    fn remove_replica_for(
        &self,
        range_id: u64,
        node: u64,
        waiter: &dyn Waiter,
        for_merge: bool,
    ) -> Result<RangeDescriptor, ReplicaError> {
        self.propose_change(range_id, &[Change::Remove(node)], for_merge)?;
        self.await_membership(range_id, "removing a replica", waiter, |m| {
            !m.voters.contains(&node) && !m.learners.contains(&node)
        })?;
        self.descriptor(range_id)
            .ok_or_else(|| ReplicaError::NotLeader {
                range_id,
                leader: None,
            })
    }
}
