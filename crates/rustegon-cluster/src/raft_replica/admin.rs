// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Splits and merges on a [`RaftStore`] (replication.md §2 "Splits and merges";
//! distributed-architecture.md §4; FR-SHD-001, AC-SHD-002; PD-540…PD-546). The commands and
//! their persisted records are [`crate::range_split`]'s; this module is what a store does
//! with them.
//!
//! **Apply.** A split, freeze or merge is applied like any command, in one engine batch with
//! the left range's applied state, only on the generation it was proposed on
//! ([`trigger_applies`]; otherwise its entry applies empty on every replica alike). Then the
//! store's in-memory ranges follow: the descriptors (the registry the snapshots and the
//! routing read), and what cannot happen inside a raft pass is queued as an [`Action`]: open
//! the right range of a split (on the left range's worker, or on the worker of a replica of
//! it created for a leader's message before the split applied, which it replaces: PD-744;
//! its log positioned after
//! (`RIGHT_INITIAL_INDEX`, `RIGHT_INITIAL_TERM`), campaigning at once on the leaseholder so
//! the lease the split copied is used without an election timeout), destroy the range a
//! merge subsumed. An action for another worker's range is run by that worker after the
//! current one's lock is released ([`RaftStore::run_pending`]): a thread holds one worker
//! lock at a time.
//!
//! **Merge safety.** A merge is proposed only once every replica of the right range holds its
//! freeze entry in its log ([`RaftStore::merge_ranges`]); after the freeze the right range
//! writes nothing but its own range-id-local keys. A replica applying the merge takes the
//! right range's data over in place if its right replica applied the freeze; otherwise
//! (behind, or missing) it marks the merged range for a snapshot and stops it (poisoned):
//! the left range then never serves keys whose writes it lacks. Either way the right replica
//! is *condemned* at once (it applies nothing more: its keys are the left range's now) and
//! destroyed by its worker.
//!
//! **Snapshots across splits and merges.** A snapshot of a range carries its descriptor. One
//! that covers keys of other local ranges (merges this replica missed) is installed only once
//! those are destroyed: they are condemned and the install refused until then (raft-rs sends
//! it again), unless they run on the installing worker, which is not applying them. One that
//! ends the range before the next range this replica really holds (splits it missed, maybe
//! after a merge it missed too: the range wider than before, yet short of the condemned
//! range's end, PD-660) leaves keys no local range holds: they are cleared, and the ranges
//! split off are opened empty from the split-off records the snapshot carries; their logs
//! start past the split, so their leaders give them snapshots. Two exceptions (PD-775): a
//! range that has a replica on this store already (created for its leader's message, awaiting
//! its first snapshot, maybe on another worker) is not opened from a record, which would make
//! a second copy at a descriptor the range left behind; and nothing is cleared while such a
//! replica exists, since its snapshot may be installing over those keys at that moment.
//!
//! **Restart.** The engine recovers a prefix of the batches, so a range created by a split
//! is on disk only with the split that created it; otherwise the left range's log replays
//! the split and creates it again. A right range whose merge was applied but which was not
//! destroyed yet is found stale at the next open (`range_desc::init_descriptors`, or
//! [`RaftStore::open_range_with`] after the merge replayed) and destroyed then.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use rustegon_common::{Error, ErrorCode};
use rustegon_mvcc::{MvccError, RangeAppliedState, ReplicaError, Timestamp};
use rustegon_raft::{HardState, LogBatch, group::Membership};
use rustegon_sim_api::fault_point;
use rustegon_storage::{BatchOp, LsmEngine, WriteBatch};
use tracing::{error, info, warn};

use super::{Applier, Inner, RaftStore, RangeOptions, Slot, Ticket, locked};
use crate::{
    closed_ts,
    range_desc::{self, RangeDescriptor, descriptor_key},
    range_split::{
        self, RIGHT_INITIAL_INDEX, RIGHT_INITIAL_TERM, SplitInput, Trigger, mark_needs_snapshot,
    },
    replica_tombstone::{self, Tombstone},
};

/// Work an applied split, merge or snapshot leaves for after the raft passes.
#[derive(Debug, Clone)]
pub(super) enum Action {
    /// Opens a replica.
    Open(Box<OpenRange>),
    /// Destroys the replica: group, log and range-id-local keys.
    Destroy { range_id: u64 },
    /// Destroys a replica removed from its range (PD-671): as `Destroy`, and its keys no
    /// other local range holds.
    Removed { range_id: u64 },
}

/// A replica to open: the right range of a split (`init_log`: its log is positioned after the
/// split first), or a range learnt from a split-off record (empty, waiting for a snapshot).
#[derive(Debug, Clone)]
pub(super) struct OpenRange {
    options: RangeOptions,
    descriptor: RangeDescriptor,
    init_log: bool,
    campaign: bool,
}

impl Action {
    pub(super) fn range_id(&self) -> u64 {
        match self {
            Self::Open(open) => open.options.range_id,
            Self::Destroy { range_id } | Self::Removed { range_id } => *range_id,
        }
    }
}

/// The store-wide bookkeeping of splits and merges (leaf locks, taken after a worker lock or
/// alone).
#[derive(Debug, Default)]
pub(super) struct Layout {
    /// Bumped by every change of the store's ranges ([`RaftStore::layout_version`]).
    version: AtomicU64,
    /// Ranges placed on a worker other than `worker_index` would give (split ranges).
    placement: Mutex<BTreeMap<u64, usize>>,
    /// The applied index of every range, for a merge on another worker.
    applied: Mutex<BTreeMap<u64, u64>>,
    /// Ranges that apply nothing more and wait for their destruction.
    condemned: Mutex<BTreeSet<u64>>,
    /// Ranges frozen for a merge, for the reads' key checks (`RaftStore::check_keys`), which
    /// must not wait for a worker lock held by a raft pass.
    frozen: Mutex<BTreeSet<u64>>,
    /// Actions for another worker than the one that produced them.
    deferred: Mutex<Vec<Action>>,
    /// Ranges the merge queue keeps on this node until it merges them
    /// ([`RaftStore::hold_for_merge`]).
    held: Mutex<BTreeSet<u64>>,
    /// Ranges a merge subsumed and that were destroyed here: never created again for a
    /// stray message (PD-670). Range ids are never reused. Persisted by the destruction and
    /// loaded at open ([`crate::replica_tombstone`], PD-741).
    tombstones: Mutex<BTreeSet<u64>>,
    /// Replicas replica GC destroyed while their range lives on without this node (PD-700),
    /// by the Raft term the replica had reached: no replica is created again for a message
    /// of an older term (`replicas` module, "Replica GC"). Persisted by the destruction and
    /// loaded at open ([`crate::replica_tombstone`], PD-741).
    gc_tombstones: Mutex<BTreeMap<u64, u64>>,
}

impl Layout {
    pub(super) fn placed(&self, range_id: u64) -> Option<usize> {
        locked(&self.placement).get(&range_id).copied()
    }

    pub(super) fn place(&self, range_id: u64, worker: usize) {
        locked(&self.placement).insert(range_id, worker);
    }

    pub(super) fn record_applied(&self, range_id: u64, index: u64) {
        locked(&self.applied).insert(range_id, index);
    }

    fn applied(&self, range_id: u64) -> Option<u64> {
        locked(&self.applied).get(&range_id).copied()
    }

    pub(super) fn is_condemned(&self, range_id: u64) -> bool {
        locked(&self.condemned).contains(&range_id)
    }

    /// The ranges that have a replica on this store, on whatever worker, but no descriptor in
    /// `registry` yet, the condemned ones aside: replicas created for a leader's message
    /// (PD-670) that await their first snapshot. Their keys are unknown until it installs,
    /// which another worker may be doing right now (PD-775).
    fn awaiting_snapshot(&self, registry: &BTreeMap<u64, RangeDescriptor>) -> Vec<u64> {
        let condemned = locked(&self.condemned);
        locked(&self.applied)
            .keys()
            .filter(|id| !registry.contains_key(id) && !condemned.contains(id))
            .copied()
            .collect()
    }

    fn condemn(&self, range_id: u64) {
        locked(&self.condemned).insert(range_id);
    }

    /// Records whether `range_id` is frozen (its applied state says so).
    pub(super) fn is_frozen(&self, range_id: u64) -> bool {
        locked(&self.frozen).contains(&range_id)
    }

    pub(super) fn set_frozen(&self, range_id: u64, frozen: bool) {
        let mut set = locked(&self.frozen);
        if frozen {
            set.insert(range_id);
        } else {
            set.remove(&range_id);
        }
    }

    fn forget(&self, range_id: u64) {
        locked(&self.frozen).remove(&range_id);
        locked(&self.placement).remove(&range_id);
        locked(&self.applied).remove(&range_id);
        locked(&self.condemned).remove(&range_id);
    }

    pub(super) fn defer(&self, action: Action) {
        locked(&self.deferred).push(action);
    }

    pub(super) fn is_tombstoned(&self, range_id: u64) -> bool {
        locked(&self.tombstones).contains(&range_id)
    }

    /// Never creates `range_id` again (replica GC of a range a merge subsumed, PD-700).
    pub(super) fn tombstone(&self, range_id: u64) {
        locked(&self.tombstones).insert(range_id);
    }

    /// Loads a tombstone persisted by an earlier run ([`crate::replica_tombstone`]).
    pub(super) fn load(&self, range_id: u64, tombstone: Tombstone) {
        match tombstone {
            Tombstone::Merged => self.tombstone(range_id),
            Tombstone::Removed { term } => self.gc_tombstone(range_id, term),
        }
    }

    /// Creates `range_id` again only for messages of `term` or later (replica GC of a removed
    /// replica, PD-700).
    pub(super) fn gc_tombstone(&self, range_id: u64, term: u64) {
        let mut map = locked(&self.gc_tombstones);
        let t = map.entry(range_id).or_default();
        *t = (*t).max(term);
    }

    /// The term from which messages may create `range_id` again (see `gc_tombstone`; 0: any).
    pub(super) fn gc_term(&self, range_id: u64) -> u64 {
        locked(&self.gc_tombstones)
            .get(&range_id)
            .copied()
            .unwrap_or(0)
    }

    /// Whether a message of `term` may not create `range_id` (see `gc_tombstone`).
    pub(super) fn gc_refuses(&self, range_id: u64, term: u64) -> bool {
        locked(&self.gc_tombstones)
            .get(&range_id)
            .is_some_and(|t| term < *t)
    }

    pub(super) fn bump(&self) {
        self.version.fetch_add(1, Ordering::AcqRel);
    }
}

/// How [`RaftStore::split_range`] and [`RaftStore::merge_ranges`] wait: for their proposals,
/// and for the replicas of a range to catch up. A thread blocks ([`RaftStore::wait_until`]); a
/// single-threaded simulation pumps ([`RaftStore::wait_with`]).
pub trait Waiter {
    /// The outcome of `ticket` on `store`.
    ///
    /// # Errors
    /// As [`RaftStore::wait`].
    fn wait(&self, store: &RaftStore, ticket: &Ticket) -> Result<RangeAppliedState, ReplicaError>;

    /// Lets time pass before the next look at the replicas; `false` when the caller does not
    /// want to wait any longer.
    fn pause(&self) -> bool;
}

/// Whether `trigger` applies on a range in the state `descriptor` / `frozen` (module docs):
/// decided by replicated state only, so every replica decides alike.
pub(super) fn trigger_applies(
    trigger: &Trigger,
    descriptor: &RangeDescriptor,
    frozen: Option<u64>,
) -> bool {
    match *trigger {
        Trigger::Split {
            left_generation, ..
        }
        | Trigger::Merge {
            left_generation, ..
        } => frozen.is_none() && descriptor.generation == left_generation,
        Trigger::Freeze { .. } => true,
    }
}

fn read_descriptor(
    engine: &LsmEngine,
    range_id: u64,
) -> Result<Option<RangeDescriptor>, ReplicaError> {
    engine
        .get(&descriptor_key(range_id), None)
        .map_err(MvccError::from)?
        .map(|bytes| RangeDescriptor::decode(&bytes))
        .transpose()
}

/// Whether two descriptors share a key (an empty bound is the end of the key space).
fn overlaps(a: &RangeDescriptor, b: &RangeDescriptor) -> bool {
    (a.end.is_empty() || b.start < a.end) && (b.end.is_empty() || a.start < b.end)
}

/// `RGN-3003` for a range this store does not hold (any more).
pub(super) fn gone(range_id: u64) -> ReplicaError {
    ReplicaError::Log(
        Error::new(
            ErrorCode::RangeKeyMismatch,
            format!("range {range_id} is not on this node (split, merged or never held)"),
        )
        .with_detail("range_id", range_id.to_string())
        .with_retryable(true),
    )
}

fn unknown(range_id: u64) -> ReplicaError {
    MvccError::InvalidArgument(format!("no replica of range {range_id}")).into()
}

impl Applier<'_> {
    /// The in-memory side of an applied split, freeze or merge (module docs, "Apply").
    pub(super) fn on_trigger(&mut self, group: u64, trigger: Trigger, index: u64) {
        let done = match trigger {
            Trigger::Split { right, .. } => self.on_split(group, right),
            Trigger::Freeze { left } => self.on_freeze(group, left),
            Trigger::Merge {
                right,
                freeze_index,
                ..
            } => self.on_merge(group, right, freeze_index, index),
        };
        if let Err(what) = done {
            error!(range_id = group, index, %what, "applying a range trigger failed");
            if let Some(range) = self.ranges.get_mut(&group) {
                range.poisoned = true;
            }
        }
        info!(range_id = group, index, ?trigger, "range trigger applied");
        self.store.layout.bump();
    }

    fn on_split(&mut self, group: u64, right: u64) -> Result<(), String> {
        let store = self.store;
        let (Ok(Some(left)), Ok(Some(right_desc))) = (
            read_descriptor(self.engine, group),
            read_descriptor(self.engine, right),
        ) else {
            return Err("reading the split descriptors".into());
        };
        let Some(range) = self.ranges.get_mut(&group) else {
            return Ok(());
        };
        range.descriptor = left.clone();
        let me = range.options.replica_id;
        // The leaseholder of the left range holds the right one's copy of its lease.
        let campaign = range.holds_lease() && range.lease.is_some_and(|l| l.holder == me);
        let options = RangeOptions {
            range_id: right,
            ..range.options.clone()
        };
        let mut registry = locked(&store.snapshots.ranges);
        registry.insert(group, left);
        if let std::collections::btree_map::Entry::Vacant(slot) = registry.entry(right) {
            slot.insert(right_desc.clone());
            drop(registry);
            // On the left range's worker, unless a replica created for a leader's message
            // before this split applied is placed elsewhere already (PD-744): the open then
            // runs on that worker, where `open_split_range` replaces it. Two copies of one range
            // on two workers would both publish its `serving` entry.
            if store.layout.placed(right).is_none() {
                store.layout.place(right, self.worker);
            }
            // Reads the left range served over the right range's keys count for the right
            // range's lease transfers.
            let mut serving = locked(&store.serving);
            let served = serving.get(&group).map(|s| s.served).unwrap_or_default();
            serving.entry(right).or_default().served = served;
            drop(serving);
            self.actions.push(Action::Open(Box::new(OpenRange {
                options,
                descriptor: right_desc,
                init_log: true,
                campaign,
            })));
        } else {
            warn!(
                range_id = group,
                right, "the right range of a split is open already"
            );
        }
        Ok(())
    }

    fn on_freeze(&mut self, group: u64, left: u64) -> Result<(), String> {
        if let Some(range) = self.ranges.get_mut(&group) {
            range.frozen = Some(left);
        }
        self.store.layout.set_frozen(group, true);
        // Durable before the merge can apply anywhere: a replica that applied the freeze then
        // holds every write of the range in its engine whatever crashes next, which the
        // merge's take-over relies on (it may replay before this range is open again, or
        // after its log was dropped).
        self.engine
            .flush()
            .map_err(|e| format!("flushing the freeze: {e}"))
    }

    fn on_merge(
        &mut self,
        group: u64,
        right: u64,
        freeze_index: u64,
        index: u64,
    ) -> Result<(), String> {
        let store = self.store;
        let Ok(Some(merged)) = read_descriptor(self.engine, group) else {
            return Err("reading the merged descriptor".into());
        };
        let closed = closed_ts::read_closed(self.engine, group);
        // The right range's closed timestamp, before its keys are destroyed.
        let right_closed = self
            .ranges
            .get(&right)
            .and_then(|r| r.closed_ts.map(|(ts, _)| ts))
            .or_else(|| closed_ts::read_closed(self.engine, right).ok().flatten());
        let Some(range) = self.ranges.get_mut(&group) else {
            return Ok(());
        };
        range.descriptor = merged.clone();
        // PD-582: the merged range promises the smaller closed timestamp (the merge wrote it),
        // and nothing is written at or below the larger one on either side.
        range.merge_floor = range
            .merge_floor
            .max(range.closed_ts.map_or(Timestamp::MIN, |(ts, _)| ts))
            .max(right_closed.unwrap_or(Timestamp::MIN));
        match closed {
            Ok(ct) => range.closed_ts = ct.map(|ct| (ct, index)),
            Err(e) => {
                return Err(format!("reading the merged closed timestamp: {e}"));
            }
        }
        locked(&store.snapshots.ranges).insert(group, merged);
        {
            let mut serving = locked(&store.serving);
            let served = serving.get(&right).map(|s| s.served).unwrap_or_default();
            let entry = serving.entry(group).or_default();
            entry.served = entry.served.max(served);
        }
        // Merge safety (module docs): the right replica's writes all applied here, or this
        // replica waits for a snapshot of the merged range. A right range not open (the merge
        // replayed at an open before it) is judged by the engine, which holds its freeze
        // durably once it applied it (`on_freeze`).
        let applied = store.layout.applied(right).or_else(|| {
            rustegon_mvcc::replica::read_applied_state(self.engine, right)
                .ok()
                .map(|s| s.applied_index)
        });
        let caught_up = applied.is_some_and(|applied| applied >= freeze_index);
        store.layout.condemn(right);
        if !caught_up {
            let mut batch = WriteBatch::new();
            mark_needs_snapshot(&mut batch, group);
            if let Err(e) = self.engine.write(&batch) {
                error!(range_id = group, error = %e, "marking the range for a snapshot failed");
            }
            range.poisoned = true;
            warn!(
                range_id = group,
                right,
                freeze_index,
                "merged range waits for a snapshot: its right replica was behind"
            );
        }
        self.actions.push(Action::Destroy { range_id: right });
        Ok(())
    }

    /// Before a snapshot of `group` installs (module docs, "Snapshots across splits and
    /// merges"): `Err` while it covers keys of local ranges another worker still runs.
    pub(super) fn before_install(
        &mut self,
        group: u64,
        data: &std::sync::Arc<dyn rustegon_sim_api::File>,
    ) -> Result<(), String> {
        // A payload that does not decode fails the install itself.
        let Ok(Some(incoming)) = crate::raft_snapshot::peek_descriptor(group, data) else {
            return Ok(());
        };
        // A replica created for a leader's message (PD-670) condemns nothing: a local range
        // over these keys is a member that has not applied the split or merge yet (destroying
        // it would forget its votes) or a stale one for replica GC. The install waits.
        if self.ranges.get(&group).is_some_and(|r| r.uninit) {
            let held: Vec<u64> = locked(&self.store.snapshots.ranges)
                .iter()
                .filter(|(id, d)| {
                    **id != group && !self.store.layout.is_condemned(**id) && overlaps(d, &incoming)
                })
                .map(|(id, _)| *id)
                .collect();
            return if held.is_empty() {
                Ok(())
            } else {
                Err(format!("its keys are held by local ranges {held:?}"))
            };
        }
        let covered: Vec<u64> = locked(&self.store.snapshots.ranges)
            .iter()
            .filter(|(id, d)| **id != group && overlaps(d, &incoming))
            .map(|(id, _)| *id)
            .collect();
        if covered.is_empty() {
            return Ok(());
        }
        let mut elsewhere = false;
        for &id in &covered {
            self.store.layout.condemn(id);
            elsewhere |= self.store.worker_of(id) != self.worker;
            self.actions.push(Action::Destroy { range_id: id });
        }
        info!(
            range_id = group,
            ?covered,
            "snapshot covers ranges a merge subsumed"
        );
        if elsewhere {
            Err(format!(
                "it covers ranges {covered:?} still being destroyed"
            ))
        } else {
            Ok(())
        }
    }

    /// PD-660 residual (PD-690): the split-off gap's bound (`after_install`) trusts
    /// `layout.applied`. A live range whose applied state was never recorded would let the
    /// gap, which is cleared, swallow its keys on this replica. Debug builds recompute the
    /// bound from the persisted applied states (an engine read per candidate range); release
    /// builds skip it.
    fn check_gap_bound(&self, group: u64, new_end: &[u8], gap_end: &[u8]) {
        if !cfg!(debug_assertions) {
            return;
        }
        let store = self.store;
        let persisted_live = |id: u64| {
            !store.layout.is_condemned(id)
                && rustegon_mvcc::replica::read_applied_state(self.engine, id)
                    .is_ok_and(|s| s.applied_index > 0)
        };
        let checked = locked(&store.snapshots.ranges)
            .iter()
            .filter(|(id, d)| {
                **id != group && d.start.as_slice() >= new_end && persisted_live(**id)
            })
            .map(|(_, d)| d.start.clone())
            .min()
            .unwrap_or_default();
        debug_assert_eq!(
            gap_end, checked,
            "range {group}: the split-off gap past {new_end:02x?} is bounded by a range whose \
             applied state the layout did not record"
        );
    }

    /// PD-690: a range that gives way to a split-off record (`after_install`) must never have
    /// applied anything, by its persisted applied state as by the layout. Debug builds only.
    fn check_gives_way(&self, covering: &[(u64, u64)]) {
        if !cfg!(debug_assertions) {
            return;
        }
        for (id, _) in covering {
            debug_assert!(
                rustegon_mvcc::replica::read_applied_state(self.engine, *id)
                    .is_ok_and(|s| s.applied_index == 0),
                "range {id} gives way to a split-off record but applied entries"
            );
        }
    }

    /// After a snapshot of `group` installed: follows its descriptor (module docs).
    #[allow(clippy::too_many_lines)] // One sequence: gap, split-off records, clearing.
    pub(super) fn after_install(&mut self, group: u64) {
        let store = self.store;
        let Ok(Some(new)) = read_descriptor(self.engine, group) else {
            return;
        };
        let Some(range) = self.ranges.get_mut(&group) else {
            return;
        };
        if range.descriptor == new {
            return;
        }
        range.descriptor = new.clone();
        let options = range.options.clone();
        locked(&store.snapshots.ranges).insert(group, new.clone());
        store.layout.bump();
        // A replica created for a leader's message (PD-670) has no past here: the keys past its
        // end belong to ranges other nodes hold, nothing was split off this replica.
        if std::mem::take(&mut range.uninit) {
            info!(
                range_id = group,
                generation = new.generation,
                "new replica initialized"
            );
            return;
        }
        info!(
            range_id = group,
            generation = new.generation,
            "snapshot changed the range"
        );
        if new.end.is_empty() {
            return;
        }
        // The keys past the new end up to the next range this store really holds: split off
        // while this replica was behind. Not only past the old end (a narrowed range): a
        // snapshot that also covers a merge this replica missed widens the range and condemns
        // the subsumed one, whose keys past the new end no local range holds either (PD-660).
        // Ranges condemned or opened empty do not bound it: they give way to the records.
        let live = |id: u64| {
            !store.layout.is_condemned(id) && store.layout.applied(id).is_some_and(|a| a > 0)
        };
        let gap_end = locked(&store.snapshots.ranges)
            .iter()
            .filter(|(id, d)| **id != group && d.start >= new.end && live(**id))
            .map(|(_, d)| d.start.clone())
            .min()
            .unwrap_or_default();
        self.check_gap_bound(group, &new.end, &gap_end);
        if !gap_end.is_empty() && gap_end <= new.end {
            return;
        }
        let gap = RangeDescriptor::bounded(0, new.end.clone(), gap_end);
        let records = match range_split::read_split_offs(self.engine, group) {
            Ok(records) => records,
            Err(e) => {
                error!(range_id = group, error = %e, "reading the split-off records failed");
                Vec::new()
            }
        };
        let within = |d: &RangeDescriptor| {
            d.start >= gap.start && (gap.end.is_empty() || (!d.end.is_empty() && d.end <= gap.end))
        };
        // Newest first: a record of a range that later split or merged again (its own records
        // describe what became of it) never shadows the ranges that exist now.
        let mut records: Vec<RangeDescriptor> = records.into_iter().filter(within).collect();
        records.sort_by_key(|d| std::cmp::Reverse(d.generation));
        for record in records {
            let mut registry = locked(&store.snapshots.ranges);
            if registry.contains_key(&record.range_id) {
                continue;
            }
            // PD-775: the range has a replica here already, created for its leader's message
            // and awaiting its first snapshot, maybe on another worker. That snapshot brings
            // its descriptor. Opened from this record it became a second copy, placed on this
            // worker, at a descriptor the range had left behind: the copy took the range's
            // messages and applied entries the other replicas rejected.
            let awaited = store
                .layout
                .awaiting_snapshot(&registry)
                .contains(&record.range_id);
            // A condemned range (the snapshot covered it) is being destroyed: not in the way.
            let covering: Vec<(u64, u64)> = registry
                .iter()
                .filter(|(id, d)| !store.layout.is_condemned(**id) && overlaps(d, &record))
                .map(|(id, d)| (*id, d.generation))
                .collect();
            // An older range opened empty from a stale record and never filled (its range is
            // gone) gives way; anything else keeps its keys.
            let stale = covering.iter().all(|(id, generation)| {
                *generation < record.generation && store.layout.applied(*id).is_none_or(|a| a == 0)
            });
            if !stale {
                continue;
            }
            self.check_gives_way(&covering);
            for (id, _) in covering {
                registry.remove(&id);
                store.layout.condemn(id);
                self.actions.push(Action::Destroy { range_id: id });
            }
            // The stale ranges over its keys gave way as for a range opened here: its
            // snapshot does not wait for them.
            if awaited {
                continue;
            }
            registry.insert(record.range_id, record.clone());
            drop(registry);
            store.layout.place(record.range_id, self.worker);
            let voters: Vec<u64> = record.replicas.iter().map(|r| r.replica_id).collect();
            self.actions.push(Action::Open(Box::new(OpenRange {
                options: RangeOptions {
                    range_id: record.range_id,
                    bootstrap: Membership::voters(voters),
                    ..options.clone()
                },
                descriptor: record,
                init_log: false,
                campaign: false,
            })));
        }
        // PD-775: nothing is cleared while a replica of this store awaits its first snapshot.
        // Its keys are unknown here, and since this range was narrowed in the registry above,
        // another worker may be installing that snapshot over the gap: clearing would delete
        // what it just brought. What stays is replaced by the snapshot of whichever range
        // takes these keys over (a range tombstone over each of its spans).
        let awaiting = store
            .layout
            .awaiting_snapshot(&locked(&store.snapshots.ranges));
        if !awaiting.is_empty() {
            info!(
                range_id = group,
                ?awaiting,
                "keys split off not cleared: replicas await their snapshot"
            );
            return;
        }
        // What no local range holds in the gap is stale: cleared, so that no reader of the
        // engine meets it (a range opened over it installs a snapshot first).
        let held: Vec<RangeDescriptor> = locked(&store.snapshots.ranges)
            .iter()
            .filter(|(id, d)| **id != group && overlaps(d, &gap) && live(**id))
            .map(|(_, d)| d.clone())
            .collect();
        let mut batch = WriteBatch::new();
        for part in uncovered(&gap, &held) {
            if let Ok([records, _, data]) = part.spans() {
                batch.delete_range(&records.0, &records.1);
                batch.delete_range(&data.0, &data.1);
            }
        }
        if !batch.is_empty()
            && let Err(e) = self.engine.write(&batch)
        {
            error!(range_id = group, error = %e, "clearing the keys split off failed");
        }
    }
}

/// The parts of `gap` outside every descriptor of `held` (all within or overlapping `gap`).
fn uncovered(gap: &RangeDescriptor, held: &[RangeDescriptor]) -> Vec<RangeDescriptor> {
    let mut held: Vec<&RangeDescriptor> = held.iter().collect();
    held.sort_by(|a, b| a.start.cmp(&b.start));
    let mut out = Vec::new();
    let mut from = gap.start.clone();
    for d in held {
        if d.start > from {
            out.push(RangeDescriptor::bounded(0, from.clone(), d.start.clone()));
        }
        if d.end.is_empty() {
            return out;
        }
        from = from.max(d.end.clone());
    }
    if gap.end.is_empty() || from < gap.end {
        out.push(RangeDescriptor::bounded(0, from, gap.end.clone()));
    }
    out
}

impl RaftStore {
    /// Keeps the leases of `ranges` on this node for a merge (PD-590): lease balancing moves
    /// none of them ([`RaftStore::lease_view`]), so a lease the merge queue brought here for a
    /// merge is not sent away again before the merge. Replaces the previous set; the merge
    /// queue sets it at each pass.
    pub fn hold_for_merge(&self, ranges: BTreeSet<u64>) {
        *locked(&self.layout.held) = ranges;
    }

    /// Whether [`RaftStore::hold_for_merge`] holds `range_id`.
    #[must_use]
    pub fn held_for_merge(&self, range_id: u64) -> bool {
        locked(&self.layout.held).contains(&range_id)
    }

    /// A number that changes whenever this store's ranges change (split, merge, a snapshot
    /// that changed a range): a router over the store refreshes when it moved.
    #[must_use]
    pub fn layout_version(&self) -> u64 {
        self.layout.version.load(Ordering::Acquire)
    }

    /// Runs the actions another worker left for the workers of their ranges (module docs),
    /// one worker lock at a time. Called after every tick, step and open; callers of
    /// [`RaftStore::start`] that wait on a ticket get them run by the next tick.
    pub fn run_pending(&self) {
        loop {
            let actions = std::mem::take(&mut *locked(&self.layout.deferred));
            if actions.is_empty() {
                return;
            }
            for action in actions {
                let mut inner = self.lock_worker(self.worker_of(action.range_id()));
                self.run_action(&mut inner, action);
                self.settle(&mut inner);
            }
        }
    }

    /// Runs `action` on its worker, whose lock `inner` is.
    pub(super) fn run_action(&self, inner: &mut Inner, action: Action) {
        match action {
            Action::Open(open) => {
                let OpenRange {
                    options,
                    descriptor,
                    init_log,
                    campaign,
                } = *open;
                self.open_split_range(inner, &options, descriptor, init_log, campaign);
            }
            Action::Destroy { range_id } => {
                self.destroy_range(inner, range_id, &WriteBatch::new());
            }
            // PD-743: only if the group applied its removal last. A removal and a later re-add
            // applied in one batch leave the group open (`RaftGroup::is_removed` is false): its
            // log, acknowledged up to the re-add, must stay, or the leader promotes an empty
            // replica it counts as caught up.
            Action::Removed { range_id } if inner.driver.group(range_id).is_none() => {
                self.destroy_removed(inner, range_id);
            }
            Action::Removed { range_id } => {
                info!(
                    range_id,
                    "removal and re-add applied together: replica kept"
                );
            }
        }
    }

    fn open_split_range(
        &self,
        inner: &mut Inner,
        options: &RangeOptions,
        descriptor: RangeDescriptor,
        init_log: bool,
        campaign: bool,
    ) {
        let range_id = options.range_id;
        // A replica created for a leader's message before this node applied the split (PD-670)
        // gives way: the split's applied state is the range's own initial state.
        if inner.ranges.get(&range_id).is_some_and(|r| r.uninit) {
            inner.driver.close_group(range_id);
            inner.ranges.remove(&range_id);
        }
        if inner.ranges.contains_key(&range_id) {
            return;
        }
        // Fault point (PD-490, PD-546): the node dies once a split applied, before it opened
        // the right range; the left range's log or the engine bring it back at the restart.
        if init_log && fault_point!("cluster.split.before_open", options.replica_id).is_crash() {
            return;
        }
        let opened = (|| -> Result<RangeAppliedState, ReplicaError> {
            if init_log {
                // The right range's log continues its initial applied state; a log that holds
                // entries already (a split replayed after a crash) is kept.
                let mut log = inner
                    .driver
                    .log()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if log.last_index(range_id) == 0 && log.hard_state(range_id) == HardState::default()
                {
                    let mut batch = LogBatch::new();
                    batch
                        .install_snapshot(range_id, RIGHT_INITIAL_INDEX, RIGHT_INITIAL_TERM)
                        .set_hard_state(
                            range_id,
                            HardState {
                                term: RIGHT_INITIAL_TERM,
                                vote: 0,
                                commit: RIGHT_INITIAL_INDEX,
                            },
                        );
                    log.write(&batch).map_err(|e| ReplicaError::Log(e.into()))?;
                }
            }
            self.open_group(&mut inner.driver, options)
        })();
        match opened {
            Ok(state) => {
                let range = self.new_range(state, options, descriptor);
                inner.ranges.insert(range_id, range);
                self.layout.record_applied(range_id, state.applied_index);
                if campaign
                    && let Some(group) = inner.driver.group_mut(range_id)
                    && let Err(e) = group.campaign()
                {
                    warn!(range_id, error = %e, "the new range did not campaign");
                }
                self.layout.bump();
                info!(
                    range_id,
                    applied = state.applied_index,
                    "range opened by a split"
                );
            }
            Err(e) => {
                error!(range_id, error = %e, "opening the range of a split failed");
                locked(&self.snapshots.ranges).remove(&range_id);
                self.layout.forget(range_id);
            }
        }
    }

    /// Destroys the replica of `range_id`: its group, its log and hard state, its
    /// range-id-local keys and the keys of `extra`, leaving its tombstone (PD-741, PD-700).
    ///
    /// The order is what keeps a power loss from reviving a replica without its votes
    /// ([`crate::replica_tombstone`] module docs): the keys' deletion and the tombstone go in
    /// one engine batch, which is flushed (the engine has no WAL) before the group leaves the
    /// log store. A failed engine write or flush keeps the log (the store is marked failed and
    /// must be reopened): the open then finds either the old replica whole or the tombstone,
    /// never an engine state without the log and hard state it was built from.
    fn destroy_range(&self, inner: &mut Inner, range_id: u64, extra: &WriteBatch) {
        // Fault point (PD-490, PD-546): the node dies once a merge applied (or a snapshot
        // covered the range), before the subsumed replica is destroyed; the next open finds it
        // stale.
        let node = inner
            .ranges
            .get(&range_id)
            .or_else(|| inner.ranges.values().next())
            .map_or(0, |r| r.options.replica_id);
        if fault_point!("cluster.merge.before_destroy", node).is_crash() {
            return;
        }
        if self.layout.is_condemned(range_id) {
            locked(&self.layout.tombstones).insert(range_id);
        }
        let tombstone = if self.layout.is_tombstoned(range_id) {
            Tombstone::Merged
        } else {
            // The term the replica reached (its group's, or its hard state's once the driver
            // closed the group of a replica that applied its own removal): only a leader of
            // that term or later may create it again (`replicas` module docs, item 3). An own
            // removal recorded no term before (PD-741), so any delayed leader's message did.
            let logged = inner
                .driver
                .log()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .hard_state(range_id)
                .term;
            let reached = inner
                .driver
                .group(range_id)
                .map_or(0, rustegon_raft::group::RaftGroup::term)
                .max(logged);
            self.layout.gc_tombstone(range_id, reached);
            Tombstone::Removed {
                term: self.layout.gc_term(range_id),
            }
        };
        let mut batch = range_split::destroy_batch(range_id);
        for op in extra.ops() {
            if let BatchOp::DeleteRange(start, end) = op {
                batch.delete_range(start, end);
            }
        }
        replica_tombstone::put(&mut batch, range_id, tombstone);
        let durable = self
            .engine
            .write(&batch)
            .and_then(|_| self.engine.flush())
            .map_err(|e| error!(range_id, error = %e, "destroying the keys of a range failed"))
            .is_ok();
        inner.driver.close_group(range_id);
        inner.ranges.remove(&range_id);
        // Fault point (PD-741): the node dies with the keys' deletion and the tombstone
        // durable and the log not yet dropped; the next open finishes the destruction.
        let crashed = fault_point!("cluster.destroy.after_engine", node).is_crash();
        if durable && !crashed {
            let mut batch = LogBatch::new();
            batch.remove_group(range_id);
            let dropped = inner
                .driver
                .log()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .write(&batch);
            if let Err(e) = dropped {
                error!(range_id, error = %e, "dropping the log of a destroyed range failed");
            }
        } else if !durable {
            // The engine refuses flushes until reopened (`LsmEngine::flush`); the log is kept
            // so the reopened store sees one consistent replica (method docs).
            inner.failed = true;
            let cause = "flushing the deletion of a range failed";
            let _ = self.failure.set(cause.to_owned());
        }
        locked(&self.snapshots.ranges).remove(&range_id);
        locked(&self.serving).remove(&range_id);
        self.layout.forget(range_id);
        self.layout.bump();
        info!(range_id, ?tombstone, "range destroyed");
    }

    /// Destroys the replica of `range_id` after it applied its own removal (PD-671): its
    /// group (the driver dropped it already), log, range-id-local keys, and the keys of its
    /// span no other local range holds, all in the one durable batch of `destroy_range`. Why
    /// deleting them is safe: the removal committed on a quorum of the range's new
    /// configuration, which holds every committed write; this replica serves nothing (it is
    /// never the leaseholder: the allocator removes another node, and a removed replica's
    /// group is gone, so it leads nothing).
    pub(super) fn destroy_removed(&self, inner: &mut Inner, range_id: u64) {
        let Some(descriptor) = inner.ranges.get(&range_id).map(|r| r.descriptor.clone()) else {
            return;
        };
        let held: Vec<RangeDescriptor> = locked(&self.snapshots.ranges)
            .iter()
            .filter(|(id, d)| **id != range_id && overlaps(d, &descriptor))
            .map(|(_, d)| d.clone())
            .collect();
        let mut batch = WriteBatch::new();
        for part in uncovered(&descriptor, &held) {
            if let Ok([records, _, data]) = part.spans() {
                batch.delete_range(&records.0, &records.1);
                batch.delete_range(&data.0, &data.1);
            }
        }
        self.destroy_range(inner, range_id, &batch);
    }

    /// Deletes the range-id-local keys of a range found stale at open (`open_range_with`).
    pub(super) fn destroy_stale(&self, range_id: u64) -> Result<(), ReplicaError> {
        self.engine
            .write(&range_split::destroy_batch(range_id))
            .map_err(MvccError::from)?;
        Ok(())
    }

    /// Whether this store's replica of `range_id` holds the logical keys `[start, end)`
    /// (`end = None`: `start` alone) now ([`rustegon_mvcc::Replica::check_keys`]).
    ///
    /// # Errors
    /// `RGN-3003` with the range's generation for a key outside it, a frozen range or a range
    /// this store does not hold.
    pub fn check_keys(
        &self,
        range_id: u64,
        start: &[u8],
        end: Option<&[u8]>,
    ) -> Result<(), ReplicaError> {
        // Leaf locks only (the registry holds every applied descriptor change, the frozen set
        // every applied freeze): a read never waits for a raft pass of the range's worker.
        let registry = locked(&self.snapshots.ranges);
        let d = registry.get(&range_id).ok_or_else(|| gone(range_id))?;
        if locked(&self.layout.frozen).contains(&range_id) {
            return Err(range_split::mismatch(d, "the range is being merged"));
        }
        let inside = start >= d.start.as_slice()
            && (d.end.is_empty()
                || match end {
                    None => start < d.end.as_slice(),
                    Some(end) => end <= d.end.as_slice(),
                });
        if d.is_whole() || inside {
            Ok(())
        } else {
            Err(range_split::mismatch(d, "the keys are outside the range"))
        }
    }

    /// The left range a frozen range merges into: its left neighbour **now** on this store,
    /// not the range its freeze named (PD-650). The freeze is in the right range's log and
    /// the left range changes in its own: it may split or merge before the freeze applies
    /// (a crash of the proposer, or a split racing the merge), so the range the freeze named
    /// may no longer touch it or exist. What the freeze promises (no write after it, every
    /// write durable on each replica that applied it) does not depend on that range, and the
    /// merge checks the rest when it is proposed (adjacency, same replicas: `check_merge`)
    /// and applied (the left range's generation: `trigger_applies`; the right replica's
    /// applied index against the freeze index, or a snapshot: `on_merge`). `None` for a
    /// range not frozen, or whose left neighbour this store does not hold.
    #[must_use]
    pub fn frozen_into(&self, range_id: u64) -> Option<u64> {
        // The worker lock is released before the registry's (one lock at a time).
        self.lock(range_id).ranges.get(&range_id)?.frozen?;
        let registry = locked(&self.snapshots.ranges);
        let start = &registry.get(&range_id)?.start;
        if start.is_empty() {
            return None;
        }
        registry
            .values()
            .filter(|d| d.end == *start)
            .max_by_key(|d| d.generation)
            .map(|d| d.range_id)
    }

    /// Whether a split, freeze or merge proposed by this replica of `range_id` is still in
    /// flight (its entry neither applied nor dropped by a leader change).
    fn trigger_in_flight(inner: &Inner, range_id: u64) -> bool {
        let (Some(range), Some(group)) =
            (inner.ranges.get(&range_id), inner.driver.group(range_id))
        else {
            return false;
        };
        let Some(ticket) = range.trigger_pending else {
            return false;
        };
        let last = inner
            .driver
            .log()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .last_index(range_id);
        let dropped = group.term() != ticket.term && ticket.index > last;
        matches!(range.waiting.get(&ticket.index), Some(Slot::Pending)) && !dropped
    }

    /// The common half of the trigger proposals: refusals, the proposal and its tracking.
    fn propose_trigger(
        &self,
        inner: &mut Inner,
        range_id: u64,
        build: impl FnOnce(&super::Range, &Membership, Timestamp) -> Result<Vec<u8>, ReplicaError>,
    ) -> Result<Ticket, ReplicaError> {
        Self::check(inner, range_id)?;
        if Self::trigger_in_flight(inner, range_id) {
            return Err(ReplicaError::Log(
                Error::new(
                    ErrorCode::Unavailable,
                    format!("range {range_id}: another split or merge is in flight"),
                )
                .with_retryable(true),
            ));
        }
        let range = inner
            .ranges
            .get(&range_id)
            .ok_or_else(|| unknown(range_id))?;
        let group = inner
            .driver
            .group(range_id)
            .ok_or_else(|| unknown(range_id))?;
        // Above every timestamp the batch writes (copied lease and closed timestamp), as every
        // command's (`merge_hlc`). For a merge also above the right range's closed timestamp,
        // which the persisted `max_ts` of the merged range then bounds (`merge_floor`, PD-582).
        let ts = self
            .hlc
            .as_ref()
            .map_or(range.state.max_ts, |hlc| hlc.now().max(range.state.max_ts));
        let payload = build(range, group.membership(), ts)?;
        let ticket = self.propose_in_term(inner, range_id, payload, None)?;
        if let Some(range) = inner.ranges.get_mut(&range_id) {
            range.trigger_pending = Some(ticket);
        }
        Ok(ticket)
    }

    /// Proposes the split of `range_id` at `split_key` into `[start, split_key)` and a new
    /// range `right_id` over `[split_key, end)` (module docs; `range_split`). The caller waits
    /// for the ticket; on `Ok` the split applied on this replica.
    ///
    /// # Errors
    /// `RGN-1001` for a split key that is not a split point or not strictly inside the range,
    /// or a right id in use on this store; `RGN-3003` for a frozen range; `RGN-3002`
    /// (retryable) while another split or merge of the range is in flight;
    /// [`ReplicaError::NotLeader`] unless this replica leads with its own term applied and
    /// holds the lease; [`ReplicaError::Poisoned`].
    pub fn start_split(
        &self,
        range_id: u64,
        split_key: &[u8],
        right_id: u64,
    ) -> Result<Ticket, ReplicaError> {
        if locked(&self.snapshots.ranges).contains_key(&right_id) {
            return Err(range_split::invalid(format!(
                "range id {right_id} is in use on this node"
            )));
        }
        let mut inner = self.lock(range_id);
        self.propose_trigger(&mut inner, range_id, |range, membership, ts| {
            if range.frozen.is_some() {
                return Err(range_split::mismatch(
                    &range.descriptor,
                    "the range is being merged",
                ));
            }
            let input = SplitInput {
                left: &range.descriptor,
                key: split_key,
                right_id,
                membership,
                lease: range.lease,
                closed: range.closed_ts.map(|(ts, _)| ts),
                ts,
            };
            range_split::split_command(&input)?
                .0
                .encode()
                .map_err(Into::into)
        })
    }

    /// Splits `range_id` at `split_key`, the new range `right_id` taking `[split_key, end)`;
    /// waits with `waiter`. Returns the two descriptors as applied here. The new range is
    /// open on this store (with the left range's lease) when this returns.
    ///
    /// # Errors
    /// As [`RaftStore::start_split`] and the wait; `RGN-3003` when the split applied empty
    /// (the range changed after it was proposed).
    pub fn split_range(
        &self,
        range_id: u64,
        split_key: &[u8],
        right_id: u64,
        waiter: &dyn Waiter,
    ) -> Result<(RangeDescriptor, RangeDescriptor), ReplicaError> {
        let ticket = self.start_split(range_id, split_key, right_id)?;
        waiter.wait(self, &ticket)?;
        self.run_pending();
        let registry = locked(&self.snapshots.ranges);
        match (registry.get(&range_id), registry.get(&right_id)) {
            (Some(left), Some(right)) if left.end == split_key && right.start == split_key => {
                Ok((left.clone(), right.clone()))
            }
            (Some(left), _) => Err(range_split::mismatch(left, "the split applied empty")),
            (None, _) => Err(gone(range_id)),
        }
    }

    /// Proposes the freeze of `right` before it merges into `left` (module docs).
    ///
    /// # Errors
    /// As [`RaftStore::start_split`].
    pub fn start_freeze(&self, right: u64, left: u64) -> Result<Ticket, ReplicaError> {
        let mut inner = self.lock(right);
        self.propose_trigger(&mut inner, right, |_, _, ts| {
            range_split::freeze_command(right, left, ts)
                .encode()
                .map_err(Into::into)
        })
    }

    /// Whether every replica of `range_id` holds its log up to `index`: this one, the leader,
    /// applied it and every follower's match index reached it. `false` on a replica that does
    /// not lead.
    #[must_use]
    pub fn replicas_hold(&self, range_id: u64, index: u64) -> bool {
        let inner = self.lock(range_id);
        let (Some(range), Some(group)) =
            (inner.ranges.get(&range_id), inner.driver.group(range_id))
        else {
            return false;
        };
        if !group.is_leader() || range.state.applied_index < index {
            return false;
        }
        let m = group.membership();
        m.voters
            .iter()
            .chain(&m.learners)
            .chain(&m.voters_outgoing)
            .chain(&m.learners_next)
            .filter(|id| **id != range.options.replica_id)
            .all(|id| {
                group
                    .follower_progress(*id)
                    .is_some_and(|(matched, _)| matched >= index)
            })
    }

    /// Proposes the merge of the frozen range `right` (frozen at `freeze_index`) into `left`
    /// (module docs).
    ///
    /// # Errors
    /// `RGN-1001` for ranges that cannot merge (`range_split::check_merge`); as
    /// [`RaftStore::start_split`].
    pub fn start_merge(
        &self,
        left: u64,
        right: u64,
        freeze_index: u64,
    ) -> Result<Ticket, ReplicaError> {
        let (right_desc, right_closed) = {
            let inner = self.lock(right);
            let range = inner.ranges.get(&right).ok_or_else(|| gone(right))?;
            // A range a merge already subsumed here (its destruction pending) is never merged
            // again: its keys belong to that merge's left range (and, after a split there, to
            // whichever range holds them now).
            if self.layout.is_condemned(right) {
                return Err(gone(right));
            }
            // Any left neighbour, not only the range the freeze named (PD-650, `frozen_into`):
            // `merge_command` refuses a range that is not adjacent.
            if range.frozen.is_none() {
                return Err(range_split::invalid(format!(
                    "range {right} is not frozen for a merge"
                )));
            }
            (range.descriptor.clone(), range.closed_ts.map(|(ts, _)| ts))
        };
        let mut inner = self.lock(left);
        self.propose_trigger(&mut inner, left, |range, _, ts| {
            if range.frozen.is_some() {
                return Err(range_split::mismatch(
                    &range.descriptor,
                    "the range is being merged",
                ));
            }
            // PD-582: the smaller of the two (none if either has none): every intent of the
            // merged range must stay above its closed timestamp, and the left range's intents
            // may sit below the right range's.
            let closed = range
                .closed_ts
                .map(|(ts, _)| ts)
                .zip(right_closed)
                .map(|(l, r)| l.min(r));
            range_split::merge_command(&range.descriptor, &right_desc, freeze_index, closed, ts)?
                .0
                .encode()
                .map_err(Into::into)
        })
    }

    /// Merges `right` into its left neighbour `left`; waits with `waiter`. Both ranges must
    /// have the same replicas and be led by this replica (lane ST moves the leases first). A
    /// merge interrupted after the freeze is completed by calling this again with the frozen
    /// range's left neighbour of now (`frozen_into`, PD-650): a frozen range is only ever
    /// merged (roll forward). Returns the merged descriptor.
    ///
    /// # Errors
    /// `RGN-1001` for ranges that cannot merge or a frozen range whose left neighbour is not
    /// `left`;
    /// [`ReplicaError::NotLeader`] unless this replica serves `left` and leads `right`;
    /// `RGN-3002` (retryable) when the replicas of `right` did not catch up before `waiter`
    /// gave up; `RGN-3003` when the merge applied empty; the errors of the proposals.
    pub fn merge_ranges(
        &self,
        left: u64,
        right: u64,
        waiter: &dyn Waiter,
    ) -> Result<RangeDescriptor, ReplicaError> {
        let read = || -> Result<(RangeDescriptor, RangeDescriptor), ReplicaError> {
            let registry = locked(&self.snapshots.ranges);
            Ok((
                registry.get(&left).cloned().ok_or_else(|| gone(left))?,
                registry.get(&right).cloned().ok_or_else(|| gone(right))?,
            ))
        };
        let (mut left_desc, right_desc) = read()?;
        // Roll forward of a merge whose left range changed replicas after the freeze (a
        // change proposed by an earlier leaseholder of `left`, applied after the merge was
        // checked, PD-674 (b)): `left` first takes the frozen range's replicas.
        if left_desc.end == right_desc.start
            && self.frozen_into(right) == Some(left)
            && range_split::check_merge(&left_desc, &right_desc).is_err()
        {
            self.align_for_merge(left, &right_desc, waiter)?;
            left_desc = read()?.0;
        }
        range_split::check_merge(&left_desc, &right_desc)?;
        if !self.serves(left) {
            return Err(ReplicaError::NotLeader {
                range_id: left,
                leader: self.leader(left),
            });
        }
        let freeze_index = match self.frozen_into(right) {
            // Resumed: every write of the right range is at or below what it applied.
            Some(into) if into == left => self.applied_state(right).applied_index,
            Some(into) => {
                return Err(range_split::invalid(format!(
                    "range {right} is frozen for a merge into {into}"
                )));
            }
            None => {
                let ticket = self.start_freeze(right, left)?;
                waiter.wait(self, &ticket)?;
                ticket.index()
            }
        };
        while !self.replicas_hold(right, freeze_index) {
            if self.fence_term(right).is_none() {
                return Err(ReplicaError::NotLeader {
                    range_id: right,
                    leader: self.leader(right),
                });
            }
            if !waiter.pause() {
                return Err(ReplicaError::Log(
                    Error::new(
                        ErrorCode::Unavailable,
                        format!("range {right}: its replicas did not catch up with the freeze"),
                    )
                    .with_retryable(true),
                ));
            }
        }
        let ticket = self.start_merge(left, right, freeze_index)?;
        waiter.wait(self, &ticket)?;
        self.run_pending();
        let merged = locked(&self.snapshots.ranges).get(&left).cloned();
        match merged {
            Some(d) if d.end == right_desc.end => Ok(d),
            Some(d) => Err(range_split::mismatch(&d, "the merge applied empty")),
            None => Err(gone(left)),
        }
    }
}

impl RaftStore {
    /// Proposes a meta1 update writing `descriptors` (`crate::meta1`, PD-540 (d)) in range 1's
    /// log. Only the holder of range 1's lease proposes; the caller waits for the ticket.
    ///
    /// # Errors
    /// [`ReplicaError::NotLeader`] unless this replica holds range 1's lease (nothing was
    /// logged); [`ReplicaError::Poisoned`]; `RGN-3003` while range 1 is frozen (never: it
    /// is the leftmost range, merged into nothing).
    pub fn start_meta1_update(
        &self,
        descriptors: &[RangeDescriptor],
    ) -> Result<Ticket, ReplicaError> {
        let id = range_desc::FIRST_RANGE_ID;
        let max_ts = self.applied_state(id).max_ts;
        let ts = self
            .hlc
            .as_ref()
            .map_or(max_ts, |hlc| hlc.now().max(max_ts));
        self.start_in_term(id, &crate::meta1::update_command(descriptors, ts), None)
    }

    /// Writes `descriptors` to meta1 through range 1 and waits with `waiter` until the update
    /// applied here (`crate::meta1`). Idempotent: an entry already that new stays as it is.
    ///
    /// # Errors
    /// As [`RaftStore::start_meta1_update`] and the wait.
    pub fn write_meta1(
        &self,
        descriptors: &[RangeDescriptor],
        waiter: &dyn Waiter,
    ) -> Result<(), ReplicaError> {
        if descriptors.is_empty() {
            return Ok(());
        }
        let ticket = self.start_meta1_update(descriptors)?;
        waiter.wait(self, &ticket).map(|_| ())
    }

    /// The re-assertion's input (`crate::meta1`, PD-621): the descriptors of the ranges whose
    /// lease this node holds that meta1, as `meta` reads it, does not show yet.
    ///
    /// # Errors
    /// The meta reader's errors.
    pub fn meta1_stale(
        &self,
        meta: &dyn range_desc::MetaReader,
    ) -> Result<Vec<RangeDescriptor>, ReplicaError> {
        let served: Vec<RangeDescriptor> = self
            .descriptors()
            .into_iter()
            .filter(|d| self.serves(d.range_id))
            .collect();
        crate::meta1::stale_entries(meta, &served)
    }
}

/// A [`Waiter`] for a single-threaded simulation: waits by calling `idle` (which runs the
/// cluster), at most `max_pauses` times for the replicas.
pub struct PumpWaiter<'a> {
    /// Runs the cluster one step.
    pub idle: &'a dyn Fn(),
    /// Pauses allowed while waiting for the replicas.
    pub max_pauses: usize,
    /// Pauses taken.
    pub pauses: std::cell::Cell<usize>,
}

impl Waiter for PumpWaiter<'_> {
    fn wait(&self, store: &RaftStore, ticket: &Ticket) -> Result<RangeAppliedState, ReplicaError> {
        store.wait_with(ticket, self.idle)
    }

    fn pause(&self) -> bool {
        let n = self.pauses.get() + 1;
        self.pauses.set(n);
        (self.idle)();
        n <= self.max_pauses
    }
}
