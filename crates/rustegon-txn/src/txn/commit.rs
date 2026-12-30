// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! One-phase commit of a single-range transaction and rollback (transaction-management.md §4.1,
//! §6, §10).
//!
//! # Commit (1PC)
//! 1. `Pending → Committing` under the transaction's state mutex: from here pushers wait, so the
//!    commit timestamp (`max(read_ts, write_ts)`, including every timestamp push received) is
//!    final.
//! 2. Under the anchor range's exclusive latch (one [`RangeRequest::Commit`], `crate::eval`):
//!    the commit timestamp must be above the lease start, and the record must still be this
//!    transaction's `PENDING` record (a pusher on another node may have aborted it, PD-553).
//!    SERIALIZABLE with `commit_ts > read_ts`: **read refresh** — every refresh span is re-read
//!    with the uncertainty window `(read_ts, commit_ts]`, which makes the MVCC reader report
//!    any version committed in that window, and any other transaction's intent at or below
//!    `commit_ts`. Either fails the refresh (`RGN-2001`, restart). On success the refreshed
//!    spans are registered in the timestamp cache at `commit_ts`: the transaction now counts as
//!    having read them there, so no later writer may slip below its commit.
//! 3. One command resolves every intent at `commit_ts` (visible provisional value per the
//!    savepoint rules; older-epoch intents are discarded) and deletes the transaction record:
//!    the record is not needed once no intent refers to it (§7). The command is atomic, so
//!    after a crash either all writes are committed or none (the remaining intents then point
//!    to a `PENDING` record and are aborted once it expires). It is applied without its log
//!    sync (`Replica::propose_unsynced`, ADR-040).
//! 4. `Committed` is published and the HLC is advanced past `commit_ts` (later transactions
//!    start above it: real-time order on a single node).
//!
//! Then, without the latch, the commit waits for its log record (`Replica::sync_through`: one
//! `fsync` shared by the commits waiting at that moment; a remote leaseholder waits before it
//! answers) and only then is acknowledged. Others may have read its writes meanwhile; their
//! results wait for the same sync (the read rule, `settle.rs`).
//!
//! A failure before the proposal reverts the state to `Pending`; a failed proposal or sync, or a
//! commit request whose answer was lost, is ambiguous (`RGN-2006`): the commit applies iff it
//! was logged.
//!
//! # Ranges (transaction-management.md §13 "M6: range-scoped evaluation")
//! The commit plan follows the write participants ([`Txn::writes_by_range`]): every intent in
//! the anchor's range → the 1PC above, on that range; intents in more than one range → parallel
//! commit (`parallel.rs`).
//!
//! Reads in other ranges (SERIALIZABLE) are refreshed **before** the commit request, each part
//! under its own range's read latch, at the provisional commit timestamp `T`, and registered in
//! that range's timestamp cache at `T`: from then on no writer lands at or below `T` there.
//! Holding one latch at a time keeps the lock order (crate docs). The commit then goes ahead
//! only if its timestamp is still `T` when it enters `Committing`; if a push moved it meanwhile,
//! the other ranges are refreshed again at the new one. The anchor range's own reads are
//! refreshed under its latch as in step 2.

use rustegon_mvcc::{ReplicaError, Timestamp, VersionValue};

use super::{Phase, Txn, ops::unexpected};
use crate::{
    config::Isolation,
    coordinator::CommitInfo,
    error::{AbortReason, Result, TxnError},
    eval::{CommitRequest, CommitWritesRequest, RangeRequest, RangeResponse},
    fault,
    range::Range,
    read_set::ReadSet,
    registry::Status,
    settle::settled_on,
};

/// Why a commit attempt failed.
pub(super) enum CommitFailure {
    /// The transaction is no longer pending (aborted by someone).
    Inactive,
    /// The read refresh failed: restart required.
    Refresh(String),
    /// The proposal failed: outcome unknown.
    Ambiguous(ReplicaError),
    /// Foreign intents on keys it writes ([`RangeRequest::CommitWrites`]): nothing happened.
    Blocked(Vec<rustegon_mvcc::Intent>),
    /// A key does not take the commit timestamp ([`RangeRequest::CommitWrites`]): nothing
    /// happened.
    WriteIntents,
    /// SNAPSHOT: a key written was committed at this timestamp after the read timestamp.
    WriteConflict(Timestamp),
    /// Any other error before the proposal: nothing happened.
    Other(TxnError),
}

/// The read set of one range, to refresh there.
pub(super) type RangeReads = (Range, ReadSet);

impl Txn {
    /// Commits the transaction (§10): returns the commit timestamp.
    ///
    /// # Errors
    /// `RGN-2001` if the read refresh failed (the transaction must restart or roll back),
    /// `RGN-2002` if it was aborted, `RGN-2003` past its maximum duration, `RGN-2006` if the
    /// outcome is unknown, MVCC errors.
    pub fn commit(&mut self) -> Result<CommitInfo> {
        // A split or merge met before anything was decided leaves the transaction pending:
        // the commit plan is routed again (PD-460, PD-545).
        let result = super::ops::rerouted(|| self.commit_unsettled());
        // A schema change (or one whose outcome is unknown, which may still land) drains the
        // values it replaced from every node's cache before its commit returns (ADR-046).
        if matches!(result, Ok(_) | Err(TxnError::CommitOutcomeUnknown(_)))
            && let Some(cache) = self.core.schema.get()
        {
            let keys = self.written_under(cache.prefixes());
            if !keys.is_empty() {
                let at = result
                    .as_ref()
                    .map_or_else(|_| self.write_ts(), |i| i.commit_ts);
                cache.drain(&keys, at);
            }
        }
        match result {
            // A read-write commit waited for its own log record, which is newer than anything
            // the transaction read; an unknown outcome must stay one.
            Ok(_) if !self.writes.is_empty() => result,
            Err(TxnError::CommitOutcomeUnknown(_)) => result,
            // Read-only, or failed: what it read, and a conflict it reports, are observations.
            _ => self.settle_all(result),
        }
    }

    /// Settles `result` on every range (the commit may have read any of them).
    pub(super) fn settle_all<T>(&self, result: Result<T>) -> Result<T> {
        self.core
            .router
            .ranges()
            .iter()
            .fold(result, |result, range| settled_on(range, result))
    }

    fn commit_unsettled(&mut self) -> Result<CommitInfo> {
        self.check_active()?;
        if !self.buffer.is_empty() {
            if !self.unfenced
                && let Some(commit_ts) = self.commit_buffered()?
            {
                self.finish_committed(commit_ts);
                return Ok(CommitInfo { commit_ts });
            }
            self.flush_unsettled()?;
        }
        if self.writes.is_empty() {
            // Read-only: nothing to make durable; it is serialized at its read timestamp
            // (READ COMMITTED: at the last statement's).
            let commit_ts = self.write_ts();
            self.finish_committed(commit_ts);
            return Ok(CommitInfo { commit_ts });
        }
        if self.unfenced {
            // It read without a lease, perhaps before this replica got the lease it has now:
            // a write based on that read is not serializable (replication.md §4 "Local
            // reads"). Dropping the transaction rolls its intents back.
            let anchor = self.anchor.clone().unwrap_or_default();
            return Err(TxnError::Replica(ReplicaError::NotLeader {
                range_id: self.core.range_for(&anchor)?.range_id(),
                leader: None,
            }));
        }
        let anchor = self
            .anchor
            .clone()
            .ok_or_else(|| TxnError::Internal("writes without an anchor key".into()))?;
        let anchor_range = self.core.range_for(&anchor)?;
        let groups = self.writes_by_range()?;
        let outcome = if groups.len() > 1 {
            self.commit_parallel(&anchor_range, &groups)
        } else {
            self.one_phase(&anchor_range, &anchor, None)
        };
        let commit_ts = outcome.or_else(|failure| self.commit_failed(failure))?;
        self.finish_committed(commit_ts);
        Ok(CommitInfo { commit_ts })
    }

    /// The one-phase commit and its log sync: the commit timestamp.
    pub(super) fn one_phase(
        &mut self,
        range: &Range,
        anchor: &[u8],
        writes: Option<&[(Vec<u8>, VersionValue)]>,
    ) -> Result<Timestamp, CommitFailure> {
        let node = self.core.config.fault_node;
        // Group commit (ADR-040): the latch is free while the log syncs.
        let (commit_ts, sync) = self.commit_one_phase(range, anchor, writes)?;
        crash_unknown(
            &self.shared,
            fault::hit("txn.commit1pc.after_propose", node),
        )?;
        self.sync_commit(range, sync)?;
        crash_unknown(&self.shared, fault::hit("txn.commit1pc.after_sync", node))?;
        Ok(commit_ts)
    }

    /// What a failed commit leaves the transaction in, and its error.
    pub(super) fn commit_failed(&mut self, failure: CommitFailure) -> Result<Timestamp> {
        match failure {
            CommitFailure::Inactive => {
                self.check_active()?;
                Err(TxnError::Internal(
                    "transaction neither pending nor aborted".into(),
                ))
            }
            CommitFailure::Refresh(reason) => {
                self.phase = Phase::RestartRequired;
                self.core
                    .stats
                    .restarted(crate::stats::RestartReason::Refresh);
                Err(TxnError::Conflict(reason))
            }
            CommitFailure::Ambiguous(e) => {
                // Stays registered as `Ambiguous`: its intents must not be resolved by anyone
                // until the log decided (`Core::forget_left`).
                self.phase = Phase::Unknown;
                self.leave();
                Err(TxnError::CommitOutcomeUnknown(e))
            }
            CommitFailure::WriteConflict(existing) => Err(self.snapshot_conflict(existing)),
            // Only a commit by its writes meets these, and handles them (`buffer.rs`).
            CommitFailure::Blocked(_) | CommitFailure::WriteIntents => Err(TxnError::Internal(
                "a commit of written intents met another's".into(),
            )),
            CommitFailure::Other(e) => Err(e),
        }
    }

    /// The 1PC of the module docs on `anchor_range`, every write being there, after refreshing
    /// the reads of other ranges (module docs, "Ranges"). Returns the commit timestamp and the
    /// applied index of the commit command to wait for (`None`: durable already). `writes`: the
    /// whole write set, not sent before (`buffer.rs`).
    fn commit_one_phase(
        &mut self,
        anchor_range: &Range,
        anchor: &[u8],
        writes: Option<&[(Vec<u8>, VersionValue)]>,
    ) -> Result<(Timestamp, Option<u64>), CommitFailure> {
        let mut reads = self.reads_by_range().map_err(CommitFailure::Other)?;
        let own = reads
            .iter()
            .position(|(range, _)| range.range_id() == anchor_range.range_id())
            .map(|i| reads.swap_remove(i).1)
            .unwrap_or_default();
        loop {
            let refreshed_at = if reads.is_empty() {
                None
            } else {
                let target = self.write_ts();
                if target > self.read_ts {
                    for (range, set) in &reads {
                        self.refresh_on(range, set, target)?;
                    }
                }
                Some(target)
            };
            // Step 1: `Committing` at a timestamp the other ranges were refreshed at.
            let commit_ts = {
                let mut st = self.shared.lock();
                if st.status != Status::Pending {
                    return Err(CommitFailure::Inactive);
                }
                let commit_ts = st.write_ts.max(self.read_ts);
                if refreshed_at.is_some_and(|at| commit_ts > at) {
                    // A push moved it: refresh the other ranges again.
                    continue;
                }
                if let Some(reason) = self.past_deadline(commit_ts) {
                    return Err(CommitFailure::Refresh(reason));
                }
                self.shared.set_status(&mut st, Status::Committing);
                // Before anything is sent (PD-063, `prepare_write`).
                st.has_intents = true;
                commit_ts
            };
            let refresh = (self.options.isolation == Isolation::Serializable
                && commit_ts > self.read_ts)
                .then(|| own.clone());
            let commit = CommitRequest {
                anchor: anchor.to_vec(),
                txn_id: self.shared.id,
                epoch: self.epoch,
                read_ts: self.read_ts,
                commit_ts,
                ignored: self.ignored.clone(),
                keys: self.writes.iter().cloned().collect(),
                refresh,
            };
            let req = match writes {
                None => RangeRequest::Commit(commit),
                Some(writes) => RangeRequest::CommitWrites(CommitWritesRequest {
                    commit,
                    writes: writes.to_vec(),
                    snapshot_read_ts: (self.options.isolation == Isolation::Snapshot)
                        .then_some(self.read_ts),
                }),
            };
            let result = match anchor_range.eval(&req, &self.core.config) {
                Ok(RangeResponse::Written { sync, .. }) => Ok(sync),
                Ok(RangeResponse::Refused(reason)) => Err(CommitFailure::Refresh(reason)),
                Ok(RangeResponse::RecordGone(_)) => Err(CommitFailure::Inactive),
                Ok(RangeResponse::Intents(intents)) => Err(CommitFailure::Blocked(intents)),
                Ok(RangeResponse::Changed) => Err(CommitFailure::WriteIntents),
                Ok(RangeResponse::SnapshotConflict { existing }) => {
                    Err(CommitFailure::WriteConflict(existing))
                }
                Ok(RangeResponse::ProposeFailed(e)) | Err(TxnError::CommitOutcomeUnknown(e)) => {
                    Err(CommitFailure::Ambiguous(e))
                }
                Ok(other) => Err(CommitFailure::Other(unexpected(&other))),
                Err(e) => Err(CommitFailure::Other(e)),
            };
            let mut st = self.shared.lock();
            match &result {
                Ok(_) => {
                    let status = Status::Committed {
                        commit_ts,
                        epoch: self.epoch,
                        ignored: self.ignored.clone(),
                    };
                    self.shared.set_status(&mut st, status);
                    self.core.hlc.update(commit_ts);
                }
                Err(CommitFailure::Ambiguous(_)) => {
                    self.shared.set_status(&mut st, Status::Ambiguous);
                }
                // The record is no longer PENDING: aborted through it (PD-553).
                Err(CommitFailure::Inactive) => self
                    .shared
                    .set_status(&mut st, Status::Aborted(AbortReason::TimeoutPushed)),
                Err(_) => self.shared.set_status(&mut st, Status::Pending),
            }
            return result.map(|sync| (commit_ts, sync));
        }
    }

    /// Refreshes `reads`, the reads in `range`, at `target` and registers them there (module
    /// docs, "Ranges").
    pub(super) fn refresh_on(
        &self,
        range: &Range,
        reads: &ReadSet,
        target: Timestamp,
    ) -> Result<(), CommitFailure> {
        let req = RangeRequest::Refresh {
            txn_id: self.shared.id,
            epoch: self.epoch,
            read_ts: self.read_ts,
            target,
            reads: reads.clone(),
        };
        match self.core.eval(range, &req) {
            Ok(RangeResponse::Done) => Ok(()),
            Ok(RangeResponse::Refused(reason)) => Err(CommitFailure::Refresh(reason)),
            Ok(other) => Err(CommitFailure::Other(unexpected(&other))),
            Err(e) => Err(CommitFailure::Other(e)),
        }
    }

    /// The refresh set (SERIALIZABLE reads) per range holding it now: points routed, spans cut
    /// at range boundaries.
    pub(super) fn reads_by_range(&self) -> Result<Vec<RangeReads>> {
        let mut out: Vec<RangeReads> = Vec::new();
        if self.options.isolation != Isolation::Serializable {
            return Ok(out);
        }
        for key in self.reads.points() {
            set_for(&mut out, self.core.range_for(key)?).add_point(key, usize::MAX);
        }
        for span in self.reads.spans() {
            for part in self.core.router.ranges_for_span(&span.start, &span.end)? {
                set_for(&mut out, part.range).add_span(&part.start, &part.end, usize::MAX);
            }
        }
        Ok(out)
    }

    /// Rolls the transaction back (§10): idempotent; its intents and record are removed.
    ///
    /// # Errors
    /// [`TxnError::InvalidArgument`] after a commit or with an unknown commit outcome.
    pub fn rollback(&mut self) -> Result<()> {
        let result = match self.phase {
            Phase::Active | Phase::RestartRequired => {
                self.finish_aborted(AbortReason::Rollback);
                Ok(())
            }
            Phase::Aborted(_) => Ok(()),
            Phase::Committed(_) => Err(TxnError::InvalidArgument(
                "rollback of a committed transaction".into(),
            )),
            Phase::Unknown => Err(TxnError::InvalidArgument(
                "rollback of a transaction whose commit outcome is unknown".into(),
            )),
        };
        self.settle_all(result)
    }

    /// The second half of a commit (module docs): waits, without the latch, until the commit
    /// command applied at `sync` is durable. After a failure the log decides.
    fn sync_commit(&self, range: &Range, sync: Option<u64>) -> Result<(), CommitFailure> {
        let (Some(index), Some(local)) = (sync, range.local()) else {
            return Ok(());
        };
        local.replica().sync_through(index).map_err(|e| {
            let mut st = self.shared.lock();
            self.shared.set_status(&mut st, Status::Ambiguous);
            CommitFailure::Ambiguous(e)
        })
    }
}

/// A crash of this node after a commit was proposed: its outcome is unknown to the client.
fn crash_unknown(
    shared: &crate::registry::TxnShared,
    hit: Result<(), ReplicaError>,
) -> Result<(), CommitFailure> {
    hit.map_err(|e| {
        let mut st = shared.lock();
        shared.set_status(&mut st, Status::Ambiguous);
        CommitFailure::Ambiguous(e)
    })
}

/// The read set of `range` in `sets`, added empty if missing.
fn set_for(sets: &mut Vec<RangeReads>, range: Range) -> &mut ReadSet {
    let i = sets
        .iter()
        .position(|(r, _)| r.range_id() == range.range_id())
        .unwrap_or_else(|| {
            sets.push((range, ReadSet::default()));
            sets.len() - 1
        });
    &mut sets[i].1
}
