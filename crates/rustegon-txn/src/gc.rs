// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Asynchronous intent resolution and transaction record garbage collection
//! (transaction-management.md §6, §7, §13.7; FR-TXN-004, TC-TXN-005; PD-502, PD-640, PD-641).
//!
//! # Deferred resolution (PD-640)
//! With `TxnConfig::deferred_resolution`, a parallel commit is acknowledged once its record is
//! durably `COMMITTED` (step 5 of `txn/parallel.rs`); the resolution of its intents (step 6) is
//! queued on the coordinator and run by [`TxnCoordinator::resolve_deferred`], which the
//! embedding calls from a background task. Nothing waits for it: an intent left reads as
//! committed to whoever meets it, through the coordinator's registry or the `COMMITTED` record
//! (`conflict.rs`), never by assumption. The queue is in memory: what a crash loses is left to
//! the record (readers, then record GC below). A full queue resolves at once, as before.
//!
//! # Record GC (PD-641)
//! [`TxnCoordinator::collect_txn_records`] visits the transaction records of every range this
//! node leads (a record lies in the range holding its anchor key, so splits and merges move it
//! with its anchor), skipping transactions registered on this node (their coordinator is alive
//! and finishes them; an aborted one still registered is one whose cleanup failed, PD-825):
//! - `PENDING` within `txn.liveness_timeout` of its last persisted heartbeat, or `STAGING`
//!   likewise: kept (a live coordinator, possibly on another node, PD-563).
//! - `PENDING` expired: aborted as a pusher would (`ABORTED` record and the anchor's intent, one
//!   command under the anchor's latch after a re-read); `STAGING` expired: status recovery
//!   (`recovery.rs`). Then as decided.
//! - **Decided** (`COMMITTED`, `ABORTED`): its in-flight writes and its anchor are resolved by
//!   it, one durable command per range, the anchor's range last; once its heartbeat is older
//!   than the retention (`TxnStatus` of an ambiguous commit stays answerable that long), the
//!   anchor's command deletes the record too.
//!
//! **Why a record may be deleted then, and only then.** An intent whose record is missing reads
//! as aborted (`conflict.rs`). So a `COMMITTED` record may go only once no intent it commits is
//! left: every in-flight write — the transaction's every intent of the committing epoch — was
//! resolved by a durable command that returned before the deleting command was proposed, and
//! a committed transaction writes nothing more. An intent of an older epoch is not listed; it
//! reads as aborted without the record, which is also what the commit does with it. An
//! `ABORTED` record (final) may go at any time for its intents: without it they read as aborted
//! all the same; a coordinator that did not learn of its abort finds no `PENDING` record at its
//! next heartbeat, `STAGING` or commit (`RecordGone(None)`) and gives up. The retention only
//! keeps `TxnStatus` meaningful.
//!
//! **Intents of dead transactions** that no record lists (a `PENDING` record does not list its
//! intents) are swept: an intent older than `txn.liveness_timeout` whose holder is not
//! registered here, or is registered as aborted, is decided as a scan meeting it would (`Core::decide`: resolve as its record
//! says, push an expired holder, wait for anything live) and resolved accordingly.
//!
//! Every action is a range request evaluated by the leaseholder of the range it touches, with
//! the same re-reads under latches as any pusher's; the intent index of each range
//! (`range/closed.rs`, PD-581) follows every resolution and deletion because they are proposed
//! through the range's evaluator.

use std::{
    collections::VecDeque,
    sync::{Mutex, PoisonError},
    time::Duration,
};

use rustegon_mvcc::{
    Intent, IntentResolution, TxnId, TxnRecord, TxnStatus as RecordStatus, intents::scan_intents,
};

use crate::{
    conflict::{Access, Decision},
    coordinator::{Core, TxnCoordinator},
    error::{Result, TxnError},
    registry::Status,
    txn::parallel::Step,
};

/// Most resolutions queued on one coordinator; beyond, a commit resolves before it is
/// acknowledged (back-pressure on a drainer that does not keep up).
pub const MAX_DEFERRED_RESOLUTIONS: usize = 10_000;

/// Attempts of one deferred resolution before it is left to its record (readers, record GC).
const MAX_DEFERRED_ATTEMPTS: u32 = 8;

/// One committed transaction whose intents are still to be resolved.
#[derive(Debug)]
pub(crate) struct Deferred {
    anchor: Vec<u8>,
    keys: Vec<Vec<u8>>,
    resolution: IntentResolution,
    attempts: u32,
}

/// The queue of deferred resolutions of a coordinator (module docs).
#[derive(Debug, Default)]
pub(crate) struct DeferredQueue(Mutex<VecDeque<Deferred>>);

impl DeferredQueue {
    fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<Deferred>> {
        // Every update completes before the guard drops: poison carries no information.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What one pass of [`TxnCoordinator::collect_txn_records`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecordGcStats {
    /// Records of ranges this node leads that the pass looked at.
    pub records_seen: u64,
    /// Records deleted.
    pub records_deleted: u64,
    /// Decided records whose intents were resolved and which are kept for the retention.
    pub records_retained: u64,
    /// Intents of dead transactions found by the sweep and resolved.
    pub intents_resolved: u64,
    /// Records or intents the pass could not handle (the next pass tries again).
    pub errors: u64,
}

/// What became of one record.
enum Fate {
    Kept,
    Retained,
    Deleted,
}

impl Core {
    /// Queues the resolution of a committed transaction (module docs): `false` when the queue
    /// is full, and the caller resolves at once.
    pub(crate) fn defer_resolution(
        &self,
        anchor: &[u8],
        keys: Vec<Vec<u8>>,
        resolution: &IntentResolution,
    ) -> bool {
        let mut queue = self.deferred.lock();
        if queue.len() >= MAX_DEFERRED_RESOLUTIONS {
            return false;
        }
        queue.push_back(Deferred {
            anchor: anchor.to_vec(),
            keys,
            resolution: resolution.clone(),
            attempts: 0,
        });
        true
    }

    /// Whether a coordinator on this node still finishes `txn_id` itself. Not once it is aborted:
    /// that is final, and it stays registered only when its cleanup failed (`finish_aborted`),
    /// so nobody else would remove what it left (PD-825). A cleanup still running meets the
    /// sweep as it meets any pusher that finds the intent of an aborted holder.
    fn finished_here(&self, txn_id: &TxnId) -> bool {
        self.registry
            .get(txn_id)
            .is_some_and(|txn| !matches!(txn.lock().status, Status::Aborted(_)))
    }

    /// Unregisters the transactions their coordinator left unfinished more than
    /// `txn.liveness_timeout` ago (PD-825): from then on their persisted record decides, as for a
    /// coordinator that died. Registered, a commit of unknown outcome held every change stream
    /// and failed every fence until the node restarted, and a failed cleanup leaked its entry.
    ///
    /// Why the record may decide: a commit command whose outcome is unknown may still be in the
    /// log, unapplied, and a record read before it applies says `PENDING` of a transaction about
    /// to commit. A command proposed after it and applied is applied after it (or it was lost
    /// with its term), so past that barrier the record is the outcome. A `STAGING` record is
    /// recovered first: it may still commit at its timestamp, which a fence must not close.
    /// The first failure ends the round (a range without a quorum would hold up the others);
    /// that transaction is tried again a `txn.liveness_timeout` later.
    pub(crate) fn forget_left(&self) {
        for txn in self.registry.all() {
            let (anchor, unknown) = {
                let st = txn.lock();
                match &st.left {
                    Some((anchor, at))
                        if self.now().saturating_sub(*at) > self.config.liveness_timeout =>
                    {
                        (anchor.clone(), st.status == Status::Ambiguous)
                    }
                    _ => continue,
                }
            };
            let decided = if unknown {
                self.log_decided(&anchor, &txn.id)
            } else {
                Ok(true)
            };
            match decided {
                Ok(true) => {
                    self.registry.remove(&txn.id);
                    continue;
                }
                Ok(false) => {}
                Err(e) => tracing::debug!(txn = ?txn.id, error = %e, "unfinished transaction"),
            }
            txn.lock().left = Some((anchor, self.now()));
            return;
        }
    }

    /// The barrier of [`Self::forget_left`], then the record: whether nothing of `txn_id` can
    /// commit any more that has not.
    fn log_decided(&self, anchor: &[u8], txn_id: &TxnId) -> Result<bool> {
        // The barrier is the deletion of a record that never exists (transaction ids are
        // random): an empty batch is not proposed, and a request of its own would need a new
        // version of the frames between nodes.
        let barrier = IntentResolution::Abort { txn_id: [0; 16] };
        self.resolve_and_forget(anchor, &[], &barrier, true)
            .map_err(step_error)?;
        Ok(match self.get_record(anchor, txn_id)? {
            Some(record) if record.status == RecordStatus::Staging => {
                crate::eval::record_expired(self.hlc.now(), &record, &self.config)
                    && self
                        .recover_staging(anchor, txn_id)?
                        .is_none_or(|r| r.status != RecordStatus::Staging)
            }
            _ => true,
        })
    }

    /// One record (module docs, "Record GC").
    fn gc_record(
        &self,
        anchor: &[u8],
        txn_id: &TxnId,
        record: TxnRecord,
        retention: Duration,
    ) -> Result<Fate> {
        if self.finished_here(txn_id) {
            return Ok(Fate::Kept);
        }
        let now = self.hlc.now();
        let expired = crate::eval::record_expired(now, &record, &self.config);
        let record = match record.status {
            RecordStatus::Pending | RecordStatus::Staging if !expired => return Ok(Fate::Kept),
            RecordStatus::Pending => {
                // As a pusher meeting its anchor's intent (`conflict.rs`): re-read and aborted
                // under the anchor's latch only if still PENDING and expired.
                let range = self.range_for(anchor)?;
                let status = self.abort_expired(&range, anchor, txn_id, vec![anchor.to_vec()])?;
                if status != Some(RecordStatus::Aborted) {
                    return Ok(Fate::Kept);
                }
                TxnRecord {
                    status: RecordStatus::Aborted,
                    ..record
                }
            }
            RecordStatus::Staging => match self.recover_staging(anchor, txn_id)? {
                Some(r) if matches!(r.status, RecordStatus::Committed | RecordStatus::Aborted) => r,
                Some(_) => return Ok(Fate::Kept),
                None => return Ok(Fate::Deleted),
            },
            RecordStatus::Committed | RecordStatus::Aborted => record,
        };
        let resolution = match record.status {
            RecordStatus::Committed => crate::conflict::committed(*txn_id, &record),
            _ => IntentResolution::Abort { txn_id: *txn_id },
        };
        let mut keys: Vec<Vec<u8>> = record
            .in_flight_writes
            .iter()
            .map(|w| w.key.clone())
            .collect();
        if !keys.iter().any(|k| k.as_slice() == anchor) {
            keys.push(anchor.to_vec());
        }
        let retention = u64::try_from(retention.max(self.config.liveness_timeout).as_nanos())
            .unwrap_or(u64::MAX);
        let delete = now.wall.saturating_sub(record.heartbeat_ts.wall) > retention;
        self.resolve_and_forget(anchor, &keys, &resolution, delete)
            .map_err(step_error)?;
        Ok(if delete {
            Fate::Deleted
        } else {
            Fate::Retained
        })
    }

    /// The sweep of one intent (module docs, "Intents of dead transactions"): `true` once
    /// resolved.
    pub(crate) fn gc_intent(&self, intent: &Intent) -> Result<bool> {
        if self.finished_here(&intent.meta.txn_id) {
            return Ok(false);
        }
        // Lowest priority: the sweep never pushes a live holder, only an expired one.
        match self.decide(intent, 0, Access::Scan)? {
            Decision::Finished(resolution) => self.resolve(intent, &resolution, false)?,
            Decision::Pushed {
                resolution,
                persist_abort,
            } => self.resolve(intent, &resolution, persist_abort)?,
            Decision::ReadPast | Decision::Wait(_) => return Ok(false),
        }
        Ok(true)
    }
}

impl TxnCoordinator {
    /// Runs the resolutions deferred by parallel commits (module docs, PD-640), oldest first,
    /// and returns how many completed. A resolution that fails stays queued for the next call
    /// (at most `MAX_DEFERRED_ATTEMPTS` times, then it is left to its record). Blocking: call it
    /// from a background thread, as often as freshness matters (an intent left costs its first
    /// reader one record lookup).
    ///
    /// # Errors
    /// A crash of this node at a fault point (simulations): the rest stays queued.
    pub fn resolve_deferred(&self) -> Result<usize> {
        let core = self.core();
        let mut done = 0;
        let pending = core.deferred.lock().len();
        for _ in 0..pending {
            let Some(mut next) = core.deferred.lock().pop_front() else {
                break;
            };
            match core.resolve_and_forget(&next.anchor, &next.keys, &next.resolution, true) {
                Ok(()) => done += 1,
                Err(Step::Crash(e)) => {
                    core.deferred.lock().push_front(next);
                    return Err(TxnError::Replica(e));
                }
                Err(Step::Failed(e)) => {
                    next.attempts += 1;
                    if next.attempts < MAX_DEFERRED_ATTEMPTS {
                        tracing::debug!(error = %e, "deferred intent resolution retried later");
                        core.deferred.lock().push_back(next);
                    } else {
                        tracing::warn!(error = %e, "deferred intent resolution left to the record");
                    }
                }
            }
        }
        Ok(done)
    }

    /// Resolutions queued and not yet run ([`Self::resolve_deferred`]).
    #[must_use]
    pub fn deferred_resolutions(&self) -> usize {
        self.core().deferred.lock().len()
    }

    /// One pass of transaction record GC and of the sweep of dead transactions' intents over
    /// the ranges this node leads (module docs, PD-641). `retention`: how long a decided
    /// record is kept after its last heartbeat (`DEFAULT_RECORD_RETENTION`; never below
    /// `txn.liveness_timeout`). Failures are counted and retried by the next pass.
    ///
    /// shortcut: the sweep scans every logical key of each range (one seek per key), as the
    /// MVCC GC pass it runs with does; use the range's intent index (PD-581) when the pass
    /// shows in profiles.
    ///
    /// # Errors
    /// Storage errors reading a range's records or intents.
    pub fn collect_txn_records(&self, retention: Duration) -> Result<RecordGcStats> {
        let core = self.core();
        core.forget_left();
        let mut stats = RecordGcStats::default();
        for range in core.router.ranges() {
            let Some(local) = range.local() else {
                continue;
            };
            // The leader of the range does it; a stale read of a record is harmless (a decided
            // status is final, the others are re-read under the latch by the requests).
            let Some(view) = local.replica().proposer_view() else {
                continue;
            };
            let records = local
                .replica()
                .reader()
                .scan_txn_records(&view.start, &view.end)?;
            for (anchor, txn_id, record) in records {
                // Ranges sharing one engine (a store) see each other's records.
                if core.range_for(&anchor)?.range_id() != range.range_id() {
                    continue;
                }
                stats.records_seen += 1;
                match core.gc_record(&anchor, &txn_id, record, retention) {
                    Ok(Fate::Kept) => {}
                    Ok(Fate::Retained) => stats.records_retained += 1,
                    Ok(Fate::Deleted) => stats.records_deleted += 1,
                    Err(e) => {
                        stats.errors += 1;
                        tracing::debug!(txn = ?txn_id, error = %e, "transaction record GC");
                    }
                }
            }
            let liveness =
                u64::try_from(core.config.liveness_timeout.as_nanos()).unwrap_or(u64::MAX);
            let now = core.hlc.now();
            let intents = scan_intents(local.replica().engine(), &view.start, &view.end)
                .map_err(TxnError::from)?;
            for (key, w) in intents {
                if now.wall.saturating_sub(w.wall) <= liveness
                    || core.range_for(&key)?.range_id() != range.range_id()
                {
                    continue;
                }
                let Some(value) = local.replica().reader().get_intent(&key)? else {
                    continue;
                };
                let intent = Intent {
                    key,
                    meta: value.meta,
                };
                match core.gc_intent(&intent) {
                    Ok(true) => stats.intents_resolved += 1,
                    Ok(false) => {}
                    Err(e) => {
                        stats.errors += 1;
                        tracing::debug!(error = %e, "intent sweep");
                    }
                }
            }
        }
        Ok(stats)
    }
}

fn step_error(step: Step) -> TxnError {
    match step {
        Step::Crash(e) => TxnError::Replica(e),
        Step::Failed(e) => e,
    }
}
