// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Parallel commit of a transaction whose intents are in more than one range
//! (transaction-management.md §6; FR-TXN-004, AC-TXN-002, PD-502).
//!
//! # Protocol
//! The intents are already written (pipelined writes: each applied at once, its durability
//! deferred, PD-503). At commit, with `T` the provisional commit timestamp:
//! 1. **Refresh** (SERIALIZABLE, `T > read_ts`): every range's reads, each under its own read
//!    latch, registered in its timestamp cache at `T` (as the other ranges of a 1PC); then
//!    `Pending → Committing` at `T` under the state mutex, again if a push moved `T`. From
//!    here pushers wait for the outcome.
//! 2. **Verify** each participant under its write latch: `T` above the lease start (as 1PC),
//!    and every key holds this transaction's intent. The intents of the current epoch become
//!    the record's in-flight writes `(key, seq)`; older-epoch ones are discarded at
//!    resolution. A failure here changed nothing: back to `Pending`.
//! 3. **STAGING**: the record becomes `STAGING{T, epoch, ignored ranges, in-flight writes}`,
//!    durably (`propose`, which also makes the anchor range's deferred intents durable).
//! 4. **Prove** every other participant's intents durable (`Replica::sync_through` of its
//!    applied index). With the STAGING record durable this is the commit condition: the
//!    transaction is **implicitly committed** — status recovery would now commit it, whatever
//!    happens to this coordinator.
//! 5. **Explicit commit**: the record, re-read under the anchor's latch, becomes `COMMITTED`
//!    (durably) before any intent is resolved: a resolved intent no longer proves its write,
//!    so resolving under a `STAGING` record could make recovery abort a committed transaction.
//!    Only now is it published `Committed` in the registry: whoever meets an intent of a
//!    transaction published so resolves it (PD-827). Pushers wait until then.
//! 6. **Resolve** the intents one range at a time, durably, the anchor's range last, whose
//!    command also deletes the record: an intent never outlives its record (an intent without
//!    a record reads as aborted, `conflict.rs`). With `TxnConfig::deferred_resolution` (cluster
//!    mode) this step is queued and the commit is acknowledged after step 5 (`crate::gc`,
//!    PD-640): every intent left reads as committed through the `COMMITTED` record.
//!
//! A failure in step 3 or 4 is ambiguous (`RGN-2006`): status recovery or `TxnStatus` decides
//! later. Failures in steps 5 and 6 leave a committed transaction whose record (`STAGING` or
//! `COMMITTED`) resolves the remaining intents lazily; the commit is still acknowledged,
//! unless the coordinator's node died at a fault point (then nothing is acknowledged).
//!
//! Ranges are visited one at a time, one latch at a time (crate docs, "Lock order"); the
//! anchor's latch is never held while proving or resolving another range.
//!
//! Each step is a range request (`crate::eval`) evaluated where the range's lease is, so the
//! participants may be led by other nodes than the coordinator's (PD-550). The `STAGING` write
//! re-reads the record and refuses one a pusher on another node already made `ABORTED`
//! (PD-553): a transaction is staged only while its record says it is running.

use rustegon_common::Error;
use rustegon_mvcc::{
    IntentResolution, ReplicaError, Timestamp, TxnStatus as RecordStatus, value::InFlightWrite,
};

use std::collections::BTreeMap;

use super::{RangeKeys, Txn, commit::CommitFailure, ops::unexpected};
use crate::{
    config::Isolation,
    coordinator::Core,
    error::{AbortReason, TxnError},
    eval::{RangeRequest, RangeResponse},
    fault,
    range::Range,
    registry::Status,
};

impl Txn {
    /// Parallel commit (module docs) over `groups`, the write set by range (more than one),
    /// `anchor_range` among them. Returns the commit timestamp once acknowledgeable.
    pub(super) fn commit_parallel(
        &mut self,
        anchor_range: &Range,
        groups: &[RangeKeys],
    ) -> Result<Timestamp, CommitFailure> {
        let commit_ts = self.enter_committing()?;
        // Steps 2–3 decide nothing until the STAGING proposal: before it, a failure leaves the
        // transaction pending again; from it (or a crash of this node) the outcome is unknown.
        let staged = fault::hit("txn.pc.after_refresh", self.core.config.fault_node)
            .map_err(CommitFailure::Ambiguous)
            .and_then(|()| self.verify_writes(groups, commit_ts))
            .and_then(|in_flight| self.stage(anchor_range, commit_ts, in_flight));
        if let Err(failure) = staged {
            let mut st = self.shared.lock();
            let status = match failure {
                CommitFailure::Ambiguous(_) => Status::Ambiguous,
                // The record is no longer PENDING: aborted through it (PD-553).
                CommitFailure::Inactive => Status::Aborted(AbortReason::TimeoutPushed),
                _ => Status::Pending,
            };
            self.shared.set_status(&mut st, status);
            return Err(failure);
        }
        let done = self
            .prove(anchor_range, groups, commit_ts)
            .and_then(|()| self.explicit_commit(anchor_range, groups, commit_ts));
        if let Err(failure) = done {
            let mut st = self.shared.lock();
            // Published once its record says so: that stays true.
            if !matches!(st.status, Status::Committed { .. }) {
                self.shared.set_status(&mut st, Status::Ambiguous);
            }
            return Err(failure);
        }
        Ok(commit_ts)
    }

    /// Step 1: refresh at `T`, then `Pending → Committing` at `T` (module docs).
    fn enter_committing(&mut self) -> Result<Timestamp, CommitFailure> {
        let reads = self.reads_by_range().map_err(CommitFailure::Other)?;
        loop {
            let target = self.write_ts();
            if self.options.isolation == Isolation::Serializable && target > self.read_ts {
                for (range, set) in &reads {
                    self.refresh_on(range, set, target)?;
                }
            }
            let mut st = self.shared.lock();
            if st.status != Status::Pending {
                return Err(CommitFailure::Inactive);
            }
            let commit_ts = st.write_ts.max(self.read_ts);
            // A push moved it above what the reads were refreshed at: refresh again.
            if commit_ts > target {
                continue;
            }
            if let Some(reason) = self.past_deadline(commit_ts) {
                return Err(CommitFailure::Refresh(reason));
            }
            self.shared.set_status(&mut st, Status::Committing);
            return Ok(commit_ts);
        }
    }

    /// Step 2: the in-flight writes, after checking every participant (module docs).
    fn verify_writes(
        &self,
        groups: &[RangeKeys],
        commit_ts: Timestamp,
    ) -> Result<Vec<InFlightWrite>, CommitFailure> {
        let mut in_flight = Vec::new();
        for (range, keys) in groups {
            let req = RangeRequest::Verify {
                txn_id: self.shared.id,
                epoch: self.epoch,
                commit_ts,
                keys: keys.clone(),
            };
            match self.core.eval(range, &req) {
                Ok(RangeResponse::Verified(writes)) => in_flight.extend(writes),
                // As 1PC (`commit.rs`, PD-371): a restart writes the next epoch above it.
                Ok(RangeResponse::Refused(reason)) => return Err(CommitFailure::Refresh(reason)),
                Ok(other) => return Err(CommitFailure::Other(unexpected(&other))),
                Err(e) => return Err(CommitFailure::Other(e)),
            }
        }
        fault::hit("txn.pc.after_verify", self.core.config.fault_node)
            .map_err(CommitFailure::Ambiguous)?;
        Ok(in_flight)
    }

    /// Step 3: the durable `STAGING` record.
    fn stage(
        &self,
        anchor_range: &Range,
        commit_ts: Timestamp,
        in_flight: Vec<InFlightWrite>,
    ) -> Result<(), CommitFailure> {
        let node = self.core.config.fault_node;
        let anchor = self.anchor_key()?;
        let mut record = self.record(RecordStatus::Staging);
        record.write_ts = commit_ts;
        record.epoch = self.epoch;
        record.ignored_seq_ranges.clone_from(&self.ignored);
        record.in_flight_writes = in_flight;
        fault::hit("txn.pc.before_staging", node).map_err(CommitFailure::Ambiguous)?;
        // Every timestamp written stays below the HLC (`ops.rs`); the range does the same.
        self.core.hlc.update(commit_ts);
        let req = RangeRequest::PutRecord {
            anchor,
            txn_id: self.shared.id,
            record,
            durable: true,
        };
        match anchor_range.eval(&req, &self.core.config) {
            Ok(RangeResponse::Done) => {}
            Ok(RangeResponse::RecordGone(_)) => return Err(CommitFailure::Inactive),
            Ok(RangeResponse::ProposeFailed(e)) | Err(TxnError::CommitOutcomeUnknown(e)) => {
                return Err(CommitFailure::Ambiguous(e));
            }
            Ok(other) => return Err(CommitFailure::Other(unexpected(&other))),
            Err(e) => return Err(CommitFailure::Other(e)),
        }
        fault::hit("txn.pc.after_staging", node).map_err(CommitFailure::Ambiguous)
    }

    /// Step 4: every other participant's intents durable; then implicitly committed.
    fn prove(
        &mut self,
        anchor_range: &Range,
        groups: &[RangeKeys],
        commit_ts: Timestamp,
    ) -> Result<(), CommitFailure> {
        let node = self.core.config.fault_node;
        let proven = groups
            .iter()
            .filter(|(range, _)| range.range_id() != anchor_range.range_id())
            .try_for_each(|(range, _)| {
                fault::hit("txn.pc.before_prove", node)?;
                // The intents were applied before the STAGING record was proposed, so the
                // range's current applied index covers them.
                match self.core.eval(range, &RangeRequest::Sync) {
                    Ok(RangeResponse::Done) => {}
                    Ok(other) => return Err(replica_error(unexpected(&other))),
                    Err(e) => return Err(replica_error(e)),
                }
                fault::hit("txn.pc.after_prove", node)
            });
        proven.map_err(CommitFailure::Ambiguous)?;
        // From here the outcome is decided (commit) even if the node dies next.
        self.core.hlc.update(commit_ts);
        fault::hit("txn.pc.implicitly_committed", node).map_err(CommitFailure::Ambiguous)
    }

    /// Steps 5–6 (module docs): `COMMITTED`, then the resolution, the anchor's range last —
    /// at once, or deferred to [`crate::TxnCoordinator::resolve_deferred`] with
    /// `TxnConfig::deferred_resolution` (PD-640). Errors other than a crash of this node are
    /// logged: the transaction is committed and its record resolves what is left.
    fn explicit_commit(
        &mut self,
        anchor_range: &Range,
        groups: &[RangeKeys],
        commit_ts: Timestamp,
    ) -> Result<(), CommitFailure> {
        let node = self.core.config.fault_node;
        let anchor = self.anchor_key()?;
        let id = self.shared.id;
        let resolution = IntentResolution::Commit {
            txn_id: id,
            epoch: self.epoch,
            commit_ts,
            ignored_seq_ranges: self.ignored.clone(),
        };
        let keys: Vec<Vec<u8>> = groups.iter().flat_map(|(_, k)| k.iter().cloned()).collect();
        let result: Result<(), Step> = (|| {
            fault::hit("txn.pc.before_explicit_commit", node).map_err(Step::Crash)?;
            let req = RangeRequest::CommitRecord {
                anchor: anchor.clone(),
                txn_id: id,
            };
            match self.core.eval(anchor_range, &req).map_err(Step::Failed)? {
                RangeResponse::Done => {}
                RangeResponse::RecordGone(status) => {
                    // Impossible after the durability proof (`recovery.rs`): never
                    // acknowledge it.
                    tracing::error!(record = ?status, "implicitly committed transaction's record not STAGING/COMMITTED");
                    return Err(Step::Crash(ReplicaError::Log(Error::new(
                        rustegon_common::ErrorCode::Internal,
                        "record of an implicitly committed transaction changed",
                    ))));
                }
                other => return Err(Step::Failed(unexpected(&other))),
            }
            {
                let mut st = self.shared.lock();
                let status = Status::Committed {
                    commit_ts,
                    epoch: self.epoch,
                    ignored: self.ignored.clone(),
                };
                self.shared.set_status(&mut st, status);
            }
            fault::hit("txn.pc.after_explicit_commit", node).map_err(Step::Crash)?;
            // Asynchronous resolution (PD-640): the record is durably COMMITTED, so every
            // intent left reads as committed to anyone who meets it (`conflict.rs`); the
            // acknowledgement no longer waits for one more durable round per range.
            if self.core.config.deferred_resolution
                && self
                    .core
                    .defer_resolution(&anchor, keys.clone(), &resolution)
            {
                return Ok(());
            }
            self.core
                .resolve_and_forget(&anchor, &keys, &resolution, true)
        })();
        match result {
            Ok(()) => Ok(()),
            Err(Step::Crash(e)) => Err(CommitFailure::Ambiguous(e)),
            Err(Step::Failed(e)) => {
                tracing::warn!(error = %e, "parallel commit: resolution left to the record");
                Ok(())
            }
        }
    }

    fn anchor_key(&self) -> Result<Vec<u8>, CommitFailure> {
        self.anchor.clone().ok_or_else(|| {
            CommitFailure::Other(TxnError::Internal("writes without an anchor key".into()))
        })
    }
}

/// A transaction error as the replica error an ambiguous outcome carries.
pub(super) fn replica_error(e: TxnError) -> ReplicaError {
    match e {
        TxnError::Replica(e) | TxnError::CommitOutcomeUnknown(e) => e,
        other => ReplicaError::Log(Error::from(other)),
    }
}

/// How a step of the resolution of a decided transaction ended.
#[derive(Debug)]
pub(crate) enum Step {
    /// The node died at a fault point: nothing is acknowledged.
    Crash(ReplicaError),
    /// An I/O or MVCC error: the record resolves the rest.
    Failed(TxnError),
}

impl Core {
    /// Resolves the intents of a decided transaction at `keys` with `resolution`, one durable
    /// command per range holding them now (routed at use, PD-460), the range of `anchor` last;
    /// with `delete_record`, that last command also deletes the record (step 6 of the module
    /// docs; the deferred resolution and record GC, PD-640, PD-641).
    ///
    /// Why the record may go in that command: every other range's command returned first, and
    /// each is durable (`Resolve` proposes durably), so no intent of the transaction listed in
    /// `keys` outlives the record, also across a power loss. The caller passes every key the
    /// record would decide (the write set; for record GC the record's in-flight writes and its
    /// anchor): an intent left of an older epoch reads as aborted without the record, which is
    /// what a commit does with it too (`MvccWriter::resolve_intent`).
    pub(crate) fn resolve_and_forget(
        &self,
        anchor: &[u8],
        keys: &[Vec<u8>],
        resolution: &IntentResolution,
        delete_record: bool,
    ) -> Result<(), Step> {
        let node = self.config.fault_node;
        let anchor_range = self.range_for(anchor).map_err(Step::Failed)?;
        let mut groups: BTreeMap<u64, (Range, Vec<Vec<u8>>)> = BTreeMap::new();
        for key in keys {
            let range = self.range_for(key).map_err(Step::Failed)?;
            groups
                .entry(range.range_id())
                .or_insert_with(|| (range, Vec::new()))
                .1
                .push(key.clone());
        }
        let own = groups
            .remove(&anchor_range.range_id())
            .map(|(_, keys)| keys)
            .unwrap_or_default();
        for (range, keys) in groups.into_values() {
            fault::hit("txn.pc.before_resolve", node).map_err(Step::Crash)?;
            self.resolve_in(&range, keys, resolution, None)?;
            fault::hit("txn.pc.after_resolve", node).map_err(Step::Crash)?;
        }
        if own.is_empty() && !delete_record {
            return Ok(());
        }
        fault::hit("txn.pc.before_resolve_anchor", node).map_err(Step::Crash)?;
        let record = delete_record.then(|| anchor.to_vec());
        self.resolve_in(&anchor_range, own, resolution, record)?;
        fault::hit("txn.pc.after_resolve_anchor", node).map_err(Step::Crash)
    }

    /// Resolves `keys` (in `range`) with `resolution` in one durable command; with `record`,
    /// deletes the transaction record (at that anchor) in the same command.
    fn resolve_in(
        &self,
        range: &Range,
        keys: Vec<Vec<u8>>,
        resolution: &IntentResolution,
        record: Option<Vec<u8>>,
    ) -> Result<(), Step> {
        let req = RangeRequest::Resolve {
            keys,
            resolution: resolution.clone(),
            delete_record: record,
        };
        match self.eval(range, &req).map_err(Step::Failed)? {
            RangeResponse::Done => Ok(()),
            other => Err(Step::Failed(unexpected(&other))),
        }
    }
}
