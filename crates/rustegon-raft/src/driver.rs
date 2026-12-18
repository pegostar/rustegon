// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The node's Raft driver: every [`RaftGroup`] of the node on the shared log store, one log
//! write per pass (ADR-008, replication.md §2 "Group commit"; FR-REP-001).
//!
//! A [`RaftDriver::pass`] takes the first half of the ready cycle of every group that has work,
//! all into one [`LogBatch`], writes that batch once (one `fdatasync` for the node, however many
//! groups appended) and then takes the second halves. Messages and committed entries go to a
//! [`Sink`], per group in log order.
//!
//! The driver is synchronous and single-threaded like the groups: the caller decides when to
//! tick and when to pass (a worker thread per shard of groups, or a simulation loop). An error
//! from a pass is fatal for the driver: groups before the failing one have handed out half a
//! cycle. The node drops the driver and reopens its groups from the log, as after a crash.

use std::{collections::BTreeMap, sync::Arc};

use crate::{
    group::{Committed, GroupError, GroupOptions, PeerMessage, RaftGroup, Result, SharedLog, lock},
    logstore::LogBatch,
    snapshot::{SnapshotData, SnapshotSource},
};

/// Where a pass delivers its results.
pub trait Sink {
    /// A message for another replica of `group`.
    fn send(&mut self, group: u64, message: PeerMessage);

    /// A committed entry of `group`, once and in log order.
    fn apply(&mut self, group: u64, entry: Committed);

    /// A snapshot `group` received from its leader (replication.md §6), before any entry that
    /// follows it. Its effects must be durable when this returns `Ok`: the log that would
    /// rebuild the replaced state is dropped by the batch written next. The default refuses.
    ///
    /// # Errors
    /// Any error **closes the group** (PD-310 (c)), not the driver: the group's half of the
    /// ready cycle is taken out of the pass's batch (its log is left exactly as it was) and the
    /// group is dropped from the driver ([`Pass::closed`]); the other groups of the pass go on.
    /// The node opens the group again from its log and its state machine, as after a restart.
    fn install_snapshot(&mut self, group: u64, snapshot: SnapshotData) -> Result<()> {
        Err(GroupError::Invalid(format!(
            "group {group}: snapshot at {} received by a node that cannot install one",
            snapshot.index
        )))
    }
}

/// What one [`RaftDriver::pass`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Pass {
    /// Groups that had work.
    pub groups: usize,
    /// Whether the pass wrote (and synced) its batch; never more than one write for the groups'
    /// entries and hard states.
    pub wrote: bool,
    /// Replicas closed because they applied their own removal. Their log is kept: the caller
    /// drops it ([`LogBatch::remove_group`]) once its own state of the replica is durably gone
    /// (PD-741).
    pub removed: usize,
    /// Groups closed because a snapshot failed to install ([`Sink::install_snapshot`]); the
    /// node reopens them.
    pub closed: usize,
}

/// The Raft groups of one node (module docs).
pub struct RaftDriver {
    log: SharedLog,
    groups: BTreeMap<u64, RaftGroup>,
    /// Builds the snapshots of the groups opened from now on (see [`RaftGroup::open_with`]).
    snapshots: Option<Arc<dyn SnapshotSource>>,
}

impl std::fmt::Debug for RaftDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RaftDriver")
            .field("groups", &self.groups)
            .finish_non_exhaustive()
    }
}

impl RaftDriver {
    /// A driver without groups on `log`.
    #[must_use]
    pub fn new(log: SharedLog) -> Self {
        Self {
            log,
            groups: BTreeMap::new(),
            snapshots: None,
        }
    }

    /// The groups opened from now on send the snapshots `source` builds (replication.md §6).
    pub fn set_snapshot_source(&mut self, source: Arc<dyn SnapshotSource>) {
        self.snapshots = Some(source);
    }

    /// The node's log store.
    #[must_use]
    pub fn log(&self) -> &SharedLog {
        &self.log
    }

    /// Opens a group's replica (see [`RaftGroup::open`]).
    ///
    /// # Errors
    /// [`GroupError::Invalid`] if the node already runs a replica of that group; the errors of
    /// [`RaftGroup::open`].
    pub fn open_group(&mut self, options: GroupOptions) -> Result<()> {
        let id = options.group;
        if self.groups.contains_key(&id) {
            return Err(GroupError::Invalid(format!("second replica of group {id}")));
        }
        let group = RaftGroup::open_with(self.log.clone(), options, self.snapshots.clone())?;
        self.groups.insert(id, group);
        Ok(())
    }

    /// Closes the node's replica of `group` without touching its log (a range subsumed by a
    /// merge, or found stale, replication.md §2 "Splits and merges"): its messages are dropped
    /// from now on. Returns whether the node ran one. The caller drops the log itself
    /// ([`LogBatch::remove_group`]) once nothing can need it.
    pub fn close_group(&mut self, group: u64) -> bool {
        self.groups.remove(&group).is_some()
    }

    /// The replica of `group`, if the node runs one.
    #[must_use]
    pub fn group(&self, group: u64) -> Option<&RaftGroup> {
        self.groups.get(&group)
    }

    /// The replica of `group` for proposals and leadership transfers.
    pub fn group_mut(&mut self, group: u64) -> Option<&mut RaftGroup> {
        self.groups.get_mut(&group)
    }

    /// The replicas of the node, by group id.
    pub fn groups(&self) -> impl Iterator<Item = &RaftGroup> {
        self.groups.values()
    }

    /// Advances the logical clock of every group by one tick.
    ///
    /// # Errors
    /// None today (a removed replica is destroyed by the pass that removed it).
    pub fn tick(&mut self) -> Result<()> {
        self.groups.values_mut().try_for_each(RaftGroup::tick)
    }

    /// Hands a peer's message to its group. A message for a group the node does not run (not
    /// created yet, or destroyed) is dropped.
    ///
    /// # Errors
    /// As [`RaftGroup::step`].
    pub fn step(&mut self, group: u64, message: PeerMessage) -> Result<()> {
        match self.groups.get_mut(&group) {
            Some(g) => g.step(message),
            None => Ok(()),
        }
    }

    /// One pass over the groups that have work (module docs). A group whose snapshot fails to
    /// install is closed instead of failing the pass ([`Sink::install_snapshot`]).
    ///
    /// # Errors
    /// The errors of [`RaftGroup::ready`] and [`RaftGroup::advance`], and
    /// [`GroupError::Log`] when the batch cannot be written; all fatal for the driver.
    pub fn pass(&mut self, sink: &mut impl Sink) -> Result<Pass> {
        let mut pass = Pass::default();
        let mut batch = LogBatch::new();
        let mut cycles = Vec::new();
        let mut closed = Vec::new();
        for (&id, group) in &mut self.groups {
            if !group.has_ready() {
                continue;
            }
            pass.groups += 1;
            // This group's operations start here: they are contiguous in the batch.
            let mark = batch.len();
            if let Some((out, pending)) = group.ready(&mut batch)? {
                // Durable in the state machine before the batch drops the log it replaces.
                if let Some(snapshot) = out.snapshot
                    && let Err(e) = sink.install_snapshot(id, snapshot)
                {
                    // PD-310 (c): the group's half cycle is not written, so its log stays what
                    // it was (the state machine holds its old state, or the complete snapshot
                    // whose log half the reopen's repair then writes). raft-rs believes the
                    // cycle persisted once `ready` returned, so the group cannot go on: it is
                    // closed without `advance` and its messages are dropped (Raft resends).
                    tracing::warn!(group = id, error = %e, "snapshot install failed; group closed");
                    batch.truncate(mark);
                    closed.push(id);
                    drop(pending);
                    continue;
                }
                out.messages.into_iter().for_each(|m| sink.send(id, m));
                out.committed.into_iter().for_each(|e| sink.apply(id, e));
                cycles.push((id, pending));
            }
        }
        for id in &closed {
            self.groups.remove(id);
        }
        pass.closed = closed.len();
        if !batch.is_empty() {
            lock(&self.log).write(&batch)?;
            pass.wrote = true;
        }
        for (id, pending) in cycles {
            let Some(group) = self.groups.get_mut(&id) else {
                continue;
            };
            let out = group.advance(pending)?;
            out.messages.into_iter().for_each(|m| sink.send(id, m));
            out.committed.into_iter().for_each(|e| sink.apply(id, e));
        }
        // A replica that applied its own removal must not be stepped again (group module docs):
        // it is closed here. Its log and hard state stay: the caller drops them once what it
        // keeps of the replica outside the log is gone for good (PD-741: a log dropped before
        // the state machine's own deletion is durable lets a power loss revive the replica
        // without its votes, so it could vote twice in one term).
        let removed: Vec<u64> = self
            .groups
            .values()
            .filter(|g| g.is_removed())
            .map(RaftGroup::group)
            .collect();
        for id in &removed {
            self.groups.remove(id);
        }
        pass.removed = removed.len();
        Ok(pass)
    }
}
