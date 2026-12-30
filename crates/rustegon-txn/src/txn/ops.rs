// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Reads and writes of a transaction (transaction-management.md §3, §4.1, §5.1).
//!
//! # Reads
//! Under the shared range latch, the read is first registered in the timestamp cache, then
//! evaluated. Writers check the cache under the exclusive latch, so for any read and write of
//! the same key either the read happens first (the writer sees the cache entry and writes above
//! it) or the write does (the reader sees the intent and resolves it first): no writer slips
//! under a read. SERIALIZABLE reads are also recorded as refresh spans. READ COMMITTED reads at
//! a fresh timestamp per statement (one call = one statement).
//!
//! # Ranges
//! A point read or write runs on the range holding its key, under that range's latch and
//! cache. A scan is cut into one part per range ([`crate::RangeRouter::ranges_for_span`]),
//! read in key order at the statement's one read timestamp and concatenated: each part is
//! registered in its own range's cache, so the merged result is one snapshot (no writer can
//! land at or below it in any part afterwards). The refresh span recorded is the whole span;
//! the refresh cuts it again (`commit.rs`). Each step is one [`RangeRequest`] evaluated by the
//! range's handle, on this node or on the range's leaseholder (`crate::eval`, PD-550).
//!
//! # Uncertainty (`crate::uncertainty`, PD-452)
//! Every read carries the upper end of its uncertainty interval, computed from the start of the
//! lease it is served under. A committed version inside the interval means the read cannot tell
//! whether that version preceded the transaction in real time: SERIALIZABLE and SNAPSHOT
//! transactions then need a restart (`RGN-2001`, retryable) whose read timestamp is at or above
//! the version; a READ COMMITTED statement simply runs again at a fresh timestamp above it.
//!
//! # Writes
//! Under the exclusive latch: the write timestamp starts at the transaction's provisional
//! commit timestamp, moves above the timestamp cache entry of the key (unless the read was the
//! transaction's own) and above the newest committed version (write-too-old), and the intent is
//! proposed — together with the `PENDING` record for the first write (anchor key, §3). SNAPSHOT
//! first refuses keys committed after its read timestamp (first-committer-wins, `RGN-2001`).
//! The transaction tracks the key (cleanup) and marks itself as holding intents before the
//! request leaves; its anchor and sequence number advance once the write passed its checks,
//! i.e. when it was written or its proposal failed (possibly logged).
//!
//! # The read rule (ADR-040)
//! Every public operation here ends with `settled`: what it returns, an error included,
//! was computed from the range, where a commit may be applied and not durable yet. A remote
//! leaseholder settles before it answers.

use bytes::Bytes;
use rustegon_mvcc::{
    Timestamp, TxnContext, TxnId, TxnMeta, TxnStatus as RecordStatus, VersionValue,
};

use super::{Phase, Txn};
use crate::{
    config::Isolation,
    conflict::Access,
    error::{AbortReason, Result, TxnError},
    eval::{RangeRequest, RangeResponse, ReadRequest, WriteRequest},
    range::{Range, RangeSpan},
    registry::Status,
    settle::settled_on,
    uncertainty::Uncertainty,
};
/// Result of one evaluation attempt.
pub(super) enum Step<T> {
    /// Evaluated (and proposed).
    Done(T),
    /// Blocked by other transactions' intents: wait outside the latch, then retry.
    Conflict(Vec<rustegon_mvcc::Intent>),
    /// The transaction is no longer pending (aborted by someone): report outside the latch.
    Inactive,
    /// The write set would exceed a limit: abort outside the latch.
    TooLarge {
        /// `"keys"` or `"bytes"`.
        what: &'static str,
        /// The limit.
        limit: u64,
    },
}

impl<T> Step<T> {
    fn map<U>(self, f: impl FnOnce(T) -> U) -> Step<U> {
        match self {
            Self::Done(v) => Step::Done(f(v)),
            Self::Conflict(i) => Step::Conflict(i),
            Self::Inactive => Step::Inactive,
            Self::TooLarge { what, limit } => Step::TooLarge { what, limit },
        }
    }
}

/// An intent write ready to send, with the byte total it charges.
pub(super) struct PreparedWrite {
    req: WriteRequest,
    write_bytes: u64,
}

/// The read of a read request kind.
fn read_part(req: &mut RangeRequest) -> Option<&mut ReadRequest> {
    match req {
        RangeRequest::Get(read)
        | RangeRequest::Scan(read)
        | RangeRequest::Fragment { read, .. } => Some(read),
        _ => None,
    }
}

/// A response the request kind cannot produce: a bug on one side of the protocol.
pub(crate) fn unexpected(resp: &RangeResponse) -> TxnError {
    TxnError::Internal(format!("unexpected range response {resp:?}"))
}

impl Txn {
    /// Reads `key` (`None`: absent or deleted). Own writes are visible.
    ///
    /// # Errors
    /// Abort, timeout and deadlock errors while waiting for conflicting intents; `RGN-2007`
    /// below the GC threshold; storage errors.
    pub fn get(&mut self, key: &[u8]) -> Result<Option<Bytes>> {
        rerouted(|| {
            if let Some(own) = self.buffered(key).cloned() {
                self.check_active()?;
                return Ok(match own {
                    VersionValue::Value(value) => Some(value),
                    VersionValue::Tombstone | VersionValue::MergeOperand(_) => None,
                });
            }
            let range = self.core.range_for(key)?;
            let read = self.get_unsettled(&range, key);
            settled_on(&range, read)
        })
    }

    fn get_unsettled(&mut self, range: &Range, key: &[u8]) -> Result<Option<Bytes>> {
        self.check_active()?;
        self.keep_record_fresh()?;
        let mut read_ts = self.statement_read_ts();
        let mut read_past = None;
        let mut retries = 0;
        loop {
            let req = RangeRequest::Get(self.read_request(key, &[], read_ts, read_past, 0));
            match self.eval_read(range, req)? {
                RangeResponse::Value { value, fenced } => {
                    self.unfenced |= !fenced;
                    self.note_point_read(key);
                    return Ok(value);
                }
                RangeResponse::Intents(intents) => {
                    read_past = self.wait_conflicts(&intents, Access::PointRead { read_ts })?;
                }
                RangeResponse::Uncertain { existing } => {
                    read_ts = self.uncertain(existing, read_ts, &mut retries)?;
                    read_past = None;
                }
                other => return Err(unexpected(&other)),
            }
        }
    }

    /// The request of a registered read of `[start, end)` (a point read: `end` empty) at
    /// `read_ts`. `read_past`: a holder whose timestamp was pushed above `read_ts`; its intent
    /// is made invisible by reading with a context that treats it as an own intent of an older
    /// epoch (always invisible, MVCC read rule 2).
    fn read_request(
        &self,
        start: &[u8],
        end: &[u8],
        read_ts: Timestamp,
        read_past: Option<TxnId>,
        max_keys: usize,
    ) -> ReadRequest {
        let ctx = match read_past {
            None => self.ctx(),
            Some(holder) => TxnContext {
                txn_id: holder,
                epoch: u32::MAX,
                seq: 0,
                ignored_seq_ranges: Vec::new(),
            },
        };
        ReadRequest {
            start: start.to_vec(),
            end: end.to_vec(),
            read_ts,
            uncertainty: self.uncertainty_at(read_ts),
            ctx,
            reader: self.shared.id,
            local: self.local_reads,
            max_keys: max_keys as u64,
        }
    }

    /// Evaluates the read `req` on `range`. A transaction reading at a chosen timestamp
    /// ([`Txn::read_at`]) is served by this node's replica when the closed timestamp it applied
    /// covers the read: nothing at or below it can still be applied there, so the applied
    /// state is the final one at the read timestamp, lease or not. Otherwise, or when that
    /// replica refuses, the leaseholder serves it at the same timestamp (never this replica's
    /// state above its closed timestamp, which may still change).
    fn eval_read(&self, range: &Range, mut req: RangeRequest) -> Result<RangeResponse> {
        if self.stale_reads
            && let Some(local) = range.local()
            && let Some(read) = read_part(&mut req)
            && local.applied_closed().is_some_and(|ct| ct >= read.read_ts)
        {
            read.local = true;
            match local.evaluate(&req, &self.core.config) {
                Err(TxnError::Replica(_)) => {
                    if let Some(read) = read_part(&mut req) {
                        read.local = self.local_reads;
                    }
                }
                other => return other,
            }
        }
        self.core.eval(range, &req)
    }

    /// Reads the visible `(key, value)` pairs of `[start, end)`, ascending, at most `max_keys`,
    /// across ranges at one snapshot (module docs, "Ranges"). The whole span counts as read
    /// (timestamp cache and refresh spans), even if `max_keys` cut it short.
    ///
    /// # Errors
    /// As [`Txn::get`].
    pub fn scan(
        &mut self,
        start: &[u8],
        end: &[u8],
        max_keys: usize,
    ) -> Result<Vec<(Vec<u8>, Bytes)>> {
        self.scan_with(start, end, max_keys, None)
    }

    /// As [`Txn::scan`], with each range's part read as a fragment whose rows the leaseholder
    /// reduces with the query layer's `stages` (`crate::fragment`, PD-750): read and
    /// registered exactly as the scan; `max_keys` counts the rows kept. Also returns where to
    /// resume when a fragment stopped at its key budget (increment 4b): the parts after it are
    /// not read, and only `[start, resume)` enters the read set. Without a resume point, fewer
    /// rows than asked means the span was read to its end.
    ///
    /// # Errors
    /// As [`Txn::scan`].
    pub fn scan_filtered(
        &mut self,
        start: &[u8],
        end: &[u8],
        max_keys: usize,
        stages: &[u8],
    ) -> Result<crate::fragment::PausedRows> {
        self.scan_paused(start, end, max_keys, Some(stages))
    }

    fn scan_with(
        &mut self,
        start: &[u8],
        end: &[u8],
        max_keys: usize,
        stages: Option<&[u8]>,
    ) -> Result<Vec<(Vec<u8>, Bytes)>> {
        self.scan_paused(start, end, max_keys, stages)
            .map(|(rows, _)| rows)
    }

    fn scan_paused(
        &mut self,
        start: &[u8],
        end: &[u8],
        max_keys: usize,
        stages: Option<&[u8]>,
    ) -> Result<crate::fragment::PausedRows> {
        self.flush_for(start, end)?;
        rerouted(|| {
            let parts = self.core.router.ranges_for_span(start, end)?;
            let rows = self.scan_unsettled(&parts, start, end, max_keys, stages);
            parts
                .iter()
                .fold(rows, |rows, part| settled_on(&part.range, rows))
        })
    }

    fn scan_unsettled(
        &mut self,
        parts: &[RangeSpan],
        start: &[u8],
        end: &[u8],
        max_keys: usize,
        stages: Option<&[u8]>,
    ) -> Result<crate::fragment::PausedRows> {
        self.check_active()?;
        self.keep_record_fresh()?;
        let mut read_ts = self.statement_read_ts();
        let mut retries = 0;
        'scan: loop {
            let mut rows = Vec::new();
            let mut resume = None;
            for part in parts {
                // Parts past `max_keys` are still read with a limit of zero: they count as read.
                let left = max_keys.saturating_sub(rows.len());
                match self.scan_part(part, read_ts, left, stages)? {
                    Ok((part_rows, None)) => rows.extend(part_rows),
                    // A fragment stopped at its budget: the rest is for the next call.
                    Ok((part_rows, Some(at))) => {
                        rows.extend(part_rows);
                        resume = Some(at);
                        break;
                    }
                    // The parts must be one snapshot: all of them again at the new timestamp.
                    Err(existing) => {
                        read_ts = self.uncertain(existing, read_ts, &mut retries)?;
                        continue 'scan;
                    }
                }
            }
            if self.options.isolation == Isolation::Serializable {
                let limit = self.core.config.max_refresh_spans_bytes;
                self.reads
                    .add_span(start, resume.as_deref().unwrap_or(end), limit);
            }
            return Ok((rows, resume));
        }
    }

    /// One range's part of a scan at `read_ts`, waiting for conflicting intents. `Err` (inner):
    /// the timestamp of a committed version within the uncertainty interval.
    fn scan_part(
        &mut self,
        part: &RangeSpan,
        read_ts: Timestamp,
        max_keys: usize,
        stages: Option<&[u8]>,
    ) -> Result<std::result::Result<crate::fragment::PausedRows, Timestamp>> {
        loop {
            let read = self.read_request(&part.start, &part.end, read_ts, None, max_keys);
            let req = match stages {
                Some(stages) => RangeRequest::Fragment {
                    read,
                    stages: stages.to_vec(),
                },
                None => RangeRequest::Scan(read),
            };
            match self.eval_read(&part.range, req)? {
                RangeResponse::Rows { rows, fenced } => {
                    self.unfenced |= !fenced;
                    return Ok(Ok((rows, None)));
                }
                RangeResponse::FragmentRows {
                    rows,
                    fenced,
                    resume,
                } => {
                    self.unfenced |= !fenced;
                    return Ok(Ok((rows, resume)));
                }
                RangeResponse::Intents(intents) => {
                    self.wait_conflicts(&intents, Access::Scan)?;
                }
                RangeResponse::Uncertain { existing } => return Ok(Err(existing)),
                other => return Err(unexpected(&other)),
            }
        }
    }

    /// Writes `value` at `key`.
    ///
    /// # Errors
    /// `RGN-2001` (SNAPSHOT: `key` committed after the read timestamp; the transaction must
    /// restart), `RGN-2004` (write-set limits; aborted), `RGN-1001` in a read-only transaction,
    /// abort / timeout / deadlock errors while waiting, MVCC and replica errors.
    pub fn put(&mut self, key: &[u8], value: impl Into<Bytes>) -> Result<()> {
        self.write(key, &VersionValue::Value(value.into()))
    }

    /// Deletes `key` (writes a tombstone).
    ///
    /// # Errors
    /// As [`Txn::put`].
    pub fn delete(&mut self, key: &[u8]) -> Result<()> {
        self.write(key, &VersionValue::Tombstone)
    }

    /// Writes any version value (value, tombstone or merge operand) at `key`.
    ///
    /// # Errors
    /// As [`Txn::put`].
    pub fn write(&mut self, key: &[u8], value: &VersionValue) -> Result<()> {
        self.check_fence(key)?;
        if self.buffer_write(key, value)? {
            return Ok(());
        }
        // A write to a range that no longer holds the key is refused before anything is
        // logged (`RGN-3003`, `eval.rs`) and leaves nothing tracked: routed again.
        rerouted(|| {
            let range = self.core.range_for(key)?;
            let written = self.write_unsettled(&range, key, value);
            settled_on(&range, written)
        })
    }

    fn write_unsettled(&mut self, range: &Range, key: &[u8], value: &VersionValue) -> Result<()> {
        self.check_active()?;
        self.keep_record_fresh()?;
        self.check_writable()?;
        if self.options.isolation == Isolation::ReadCommitted {
            self.statement_read_ts();
        }
        loop {
            let step = match self.prepare_write(key, value, None)? {
                Ok(prepared) => {
                    let resp = range.eval(
                        &RangeRequest::Write(prepared.req.clone()),
                        &self.core.config,
                    );
                    self.after_write(range.range_id(), resp, |txn| txn.track_write(&prepared))?
                }
                Err(step) => step,
            };
            if self.handle_step(step, Access::Write)?.is_some() {
                return Ok(());
            }
        }
    }

    /// Read-modify-write of one key, atomically: reads `key`, calls `f` with its value and
    /// writes what `f` returns (`None`: no write); returns the value read.
    ///
    /// Under SERIALIZABLE and SNAPSHOT this is a read and a write with their usual rules. Under
    /// READ COMMITTED it is the statement re-evaluation primitive of §4.1 ("EvalPlanQual"): the
    /// read takes the latest committed value (fresh timestamp); a conflicting intent is waited
    /// for and `f` is re-evaluated on the value committed by then. On a range evaluated here
    /// read and write run under one exclusive latch; on a range evaluated by another node the
    /// write is strict: a version committed after the read makes the statement run again
    /// (PD-552). This prevents lost updates at every level. `f` must be short, may run several
    /// times and must not use the coordinator.
    ///
    /// # Errors
    /// As [`Txn::put`]; `RGN-2008` when a READ COMMITTED statement was re-evaluated more than
    /// `rc_statement_retries` times.
    pub fn update<F>(&mut self, key: &[u8], f: F) -> Result<Option<Bytes>>
    where
        F: FnMut(Option<&Bytes>) -> Option<VersionValue>,
    {
        let mut f = f;
        self.flush_for(key, &[])?;
        rerouted(|| {
            let range = self.core.range_for(key)?;
            let read = self.update_unsettled(&range, key, &mut f);
            settled_on(&range, read)
        })
    }

    fn update_unsettled<F>(&mut self, range: &Range, key: &[u8], mut f: F) -> Result<Option<Bytes>>
    where
        F: FnMut(Option<&Bytes>) -> Option<VersionValue>,
    {
        self.check_active()?;
        self.keep_record_fresh()?;
        self.check_writable()?;
        let mut retries = 0;
        loop {
            let step = self.update_step(range, key, &mut f)?;
            if matches!(step, Step::Conflict(_))
                && self.options.isolation == Isolation::ReadCommitted
            {
                retries += 1;
                if retries > self.core.config.rc_statement_retries {
                    return Err(TxnError::WriteTooOld { retries });
                }
            }
            if let Some(read) = self.handle_step(step, Access::Write)? {
                return Ok(read);
            }
        }
    }

    /// One attempt of [`Txn::update`].
    fn update_step<F>(
        &mut self,
        range: &Range,
        key: &[u8],
        f: &mut F,
    ) -> Result<Step<Option<Bytes>>>
    where
        F: FnMut(Option<&Bytes>) -> Option<VersionValue>,
    {
        if self.shared.lock().status != Status::Pending {
            return Ok(Step::Inactive);
        }
        // READ COMMITTED: a write over a version committed after the statement's read is
        // refused and the statement runs again (PD-552); harmless under one latch.
        let strict = |txn: &Self, read_ts| {
            (txn.options.isolation == Isolation::ReadCommitted).then_some(read_ts)
        };
        if range.evaluates_locally()
            && let Some(local) = range.local()
        {
            // Read and write under one exclusive latch taken with the lease it evaluates
            // under: no commit can intervene (module docs of `Txn::update`). The statement's
            // timestamp is taken under the latch: every commit applied before it merged its
            // timestamp into the HLC, so the read sees the latest committed value.
            let local = std::sync::Arc::clone(local);
            let (_latch, lease_start) = local.write_latch_floor()?;
            let read_ts = self.statement_read_ts();
            let mut read = self.read_request(key, &[], read_ts, None, 0);
            read.local = false;
            let resp = local.read_point_locked(&read, Some(lease_start))?;
            let current = match self.update_read(key, resp, read_ts)? {
                Ok(current) => current,
                Err(step) => return Ok(step),
            };
            let Some(new) = f(current.as_ref()) else {
                return Ok(Step::Done(current));
            };
            let strict = strict(self, read_ts);
            return Ok(match self.prepare_write(key, &new, strict)? {
                Ok(prepared) => {
                    let resp = local.write_locked(&prepared.req, &self.core.config);
                    self.after_write(range.range_id(), resp, |txn| txn.track_write(&prepared))?
                        .map(|()| current)
                }
                Err(step) => step.map(|()| current),
            });
        }
        // Another node evaluates: a registered read, then a write refused if a version was
        // committed after the read (PD-552). Under SERIALIZABLE and SNAPSHOT the usual rules
        // (refresh, first-committer-wins) already catch such a version; READ COMMITTED needs
        // the strict write to re-evaluate instead of writing over it.
        let read_ts = self.statement_read_ts();
        let mut read = self.read_request(key, &[], read_ts, None, 0);
        read.local = false;
        let resp = self.core.eval(range, &RangeRequest::Get(read))?;
        let current = match self.update_read(key, resp, read_ts)? {
            Ok(current) => current,
            Err(step) => return Ok(step),
        };
        let Some(new) = f(current.as_ref()) else {
            return Ok(Step::Done(current));
        };
        let strict = strict(self, read_ts);
        Ok(match self.prepare_write(key, &new, strict)? {
            Ok(prepared) => {
                let resp = range.eval(
                    &RangeRequest::Write(prepared.req.clone()),
                    &self.core.config,
                );
                self.after_write(range.range_id(), resp, |txn| txn.track_write(&prepared))?
                    .map(|()| current)
            }
            Err(step) => step.map(|()| current),
        })
    }

    /// The read part of [`Txn::update`]: the value, or the step a conflict or an uncertain
    /// version leads to.
    fn update_read(
        &mut self,
        key: &[u8],
        resp: RangeResponse,
        read_ts: Timestamp,
    ) -> Result<std::result::Result<Option<Bytes>, Step<Option<Bytes>>>> {
        match resp {
            RangeResponse::Value { value, .. } => {
                self.note_point_read(key);
                Ok(Ok(value))
            }
            RangeResponse::Intents(intents) => Ok(Err(Step::Conflict(intents))),
            RangeResponse::Uncertain { existing } => {
                if self.options.isolation != Isolation::ReadCommitted {
                    return Err(self.uncertainty_restart(existing, read_ts));
                }
                // The statement runs again at a fresh timestamp above the version: a conflict
                // with no intent to wait for retries it (and counts as a re-evaluation).
                self.core.hlc.update(existing);
                Ok(Err(Step::Conflict(Vec::new())))
            }
            other => Err(unexpected(&other)),
        }
    }

    /// Single-key fast path (§6, used by [`crate::TxnCoordinator::put_single_key`]): commits
    /// `value` as a version above the timestamp cache and the newest version, without intent or
    /// record, then finishes the (implicit) transaction. As a commit, the version is applied
    /// under the latch and its log record is waited for after it (ADR-040); `Ok` and an unknown
    /// outcome need no further wait, any other error is an observation the caller settles.
    pub(crate) fn fast_path_write(
        &mut self,
        key: &[u8],
        value: &VersionValue,
    ) -> Result<Timestamp> {
        self.check_active()?;
        let range = self.core.range_for(key)?;
        let req = RangeRequest::FastWrite {
            key: key.to_vec(),
            value: value.clone(),
        };
        loop {
            // A lost request may have committed: its outcome stays unknown.
            let step = match range.eval(&req, &self.core.config) {
                Ok(RangeResponse::Written { ts, sync }) => {
                    // Later transactions of this node start above the version.
                    self.core.hlc.update(ts);
                    Step::Done((ts, sync))
                }
                Ok(RangeResponse::Intents(intents)) => Step::Conflict(intents),
                Ok(RangeResponse::ProposeFailed(e)) | Err(TxnError::CommitOutcomeUnknown(e)) => {
                    self.phase = Phase::Unknown;
                    self.leave();
                    return Err(TxnError::CommitOutcomeUnknown(e));
                }
                Ok(other) => return Err(unexpected(&other)),
                Err(e) => return Err(e),
            };
            if let Some((ts, sync)) = self.handle_step(step, Access::Write)? {
                if let Some(index) = sync
                    && let Some(local) = range.local()
                    && let Err(e) = local.replica().sync_through(index)
                {
                    self.phase = Phase::Unknown;
                    self.leave();
                    return Err(TxnError::CommitOutcomeUnknown(e));
                }
                self.finish_committed(ts);
                return Ok(ts);
            }
        }
    }

    /// Acts on a step outside the latch: `Some` when done, `None` to retry.
    pub(super) fn handle_step<T>(&mut self, step: Step<T>, access: Access) -> Result<Option<T>> {
        match step {
            Step::Done(v) => Ok(Some(v)),
            Step::Conflict(intents) => {
                self.wait_conflicts(&intents, access)?;
                Ok(None)
            }
            Step::Inactive => {
                self.check_active()?;
                Err(TxnError::Internal(
                    "transaction neither pending nor aborted".into(),
                ))
            }
            Step::TooLarge { what, limit } => {
                self.finish_aborted(AbortReason::TooLarge);
                Err(TxnError::TooLarge { what, limit })
            }
        }
    }

    /// The read timestamp of a new statement: the epoch's for SERIALIZABLE / SNAPSHOT, a fresh
    /// one for READ COMMITTED, which also raises the provisional commit timestamp to it (a
    /// READ COMMITTED transaction never commits below a value it observed).
    pub(super) fn statement_read_ts(&mut self) -> Timestamp {
        if self.options.isolation != Isolation::ReadCommitted || self.stale_reads {
            return self.read_ts;
        }
        let ts = self.core.hlc.now();
        let mut st = self.shared.lock();
        if st.status == Status::Pending {
            st.write_ts = st.write_ts.max(ts);
        }
        ts
    }

    fn note_point_read(&mut self, key: &[u8]) {
        if self.options.isolation == Isolation::Serializable {
            let limit = self.core.config.max_refresh_spans_bytes;
            self.reads.add_point(key, limit);
        }
    }

    /// The uncertainty interval of a read at `read_ts`: the transaction's, or for a
    /// READ COMMITTED statement the one of its own fresh timestamp (`crate::uncertainty`).
    fn uncertainty_at(&self, read_ts: Timestamp) -> Uncertainty {
        if self.options.isolation == Isolation::ReadCommitted {
            Uncertainty::new(read_ts, self.core.config.max_clock_offset)
        } else {
            self.uncertainty
        }
    }

    /// A read at `read_ts` met a committed version at `existing` within its uncertainty
    /// interval (module docs). READ COMMITTED: the statement's new read timestamp, above the
    /// version (at most `rc_statement_retries` times per statement). Otherwise the restart
    /// error ([`Self::uncertainty_restart`]).
    fn uncertain(
        &mut self,
        existing: Timestamp,
        read_ts: Timestamp,
        retries: &mut u32,
    ) -> Result<Timestamp> {
        if self.options.isolation != Isolation::ReadCommitted {
            return Err(self.uncertainty_restart(existing, read_ts));
        }
        *retries += 1;
        if *retries > self.core.config.rc_statement_retries {
            return Err(TxnError::Conflict(format!(
                "read within uncertainty interval: version at {existing} above the read \
                 timestamp {read_ts}, {retries} times in one statement"
            )));
        }
        // Received-timestamp rule of the HLC (§2): the next reading is above the version, so
        // the statement's fresh timestamp sees it. The window of that timestamp is new, but a
        // version in it is again one this node may not have ordered: the loop is bounded.
        self.core.hlc.update(existing);
        Ok(self.statement_read_ts())
    }

    /// Requires a restart of a SERIALIZABLE or SNAPSHOT transaction whose read at `read_ts`
    /// met a committed version at `existing` within its uncertainty interval: the provisional
    /// commit timestamp moves to the version, so [`Txn::restart`] reads at or above it (the
    /// version is then visible) while the global limit stays (`crate::uncertainty`). The
    /// error is `RGN-2001`, retryable: [`crate::TxnCoordinator::run`] and the implicit reads
    /// restart transparently (transaction-management.md §1.1).
    fn uncertainty_restart(&mut self, existing: Timestamp, read_ts: Timestamp) -> TxnError {
        self.core.hlc.update(existing);
        {
            let mut st = self.shared.lock();
            if st.status == Status::Pending {
                st.write_ts = st.write_ts.max(existing);
            }
        }
        self.phase = Phase::RestartRequired;
        self.core
            .stats
            .restarted(crate::stats::RestartReason::Uncertainty);
        TxnError::Conflict(format!(
            "read within uncertainty interval: version at {existing} above the read timestamp \
             {read_ts}; the transaction must restart"
        ))
    }

    /// The write-set limits for writing `value` at `key` (§9): the new byte total, or the
    /// exceeded limit.
    pub(super) fn charge_write(
        &self,
        key: &[u8],
        value: &VersionValue,
    ) -> std::result::Result<u64, Step<()>> {
        let config = &self.core.config;
        let new = !self.writes.contains(key) && !self.buffer.contains_key(key);
        let mut keys = (self.writes.len() + self.buffer.len()) as u64 + u64::from(new);
        if keys > config.max_write_keys {
            // A key both sent and buffered again counts once; looked for only when it matters.
            let twice = self.buffer.keys().filter(|k| self.writes.contains(*k));
            keys -= twice.count() as u64;
        }
        if keys > config.max_write_keys {
            return Err(Step::TooLarge {
                what: "keys",
                limit: config.max_write_keys,
            });
        }
        let len = match value {
            VersionValue::Value(v) | VersionValue::MergeOperand(v) => v.len(),
            VersionValue::Tombstone => 0,
        };
        let bytes = self.write_bytes + (key.len() + len) as u64;
        if bytes > config.max_write_bytes {
            return Err(Step::TooLarge {
                what: "bytes",
                limit: config.max_write_bytes,
            });
        }
        Ok(bytes)
    }

    /// The intent write of `value` at `key` (module docs, "Writes"), or the step that stops it
    /// before anything is sent. Marks the transaction as holding intents first (PD-063: a
    /// timestamp fence taken after the range evaluated the write must see it).
    fn prepare_write(
        &mut self,
        key: &[u8],
        value: &VersionValue,
        strict: Option<Timestamp>,
    ) -> Result<std::result::Result<PreparedWrite, Step<()>>> {
        let floor = {
            let st = self.shared.lock();
            if st.status != Status::Pending {
                return Ok(Err(Step::Inactive));
            }
            st.write_ts.max(self.read_ts)
        };
        let write_bytes = match self.charge_write(key, value) {
            Ok(bytes) => bytes,
            Err(step) => return Ok(Err(step)),
        };
        let seq = self.next_seq(self.seq)?;
        // The first write's key is the anchor: its record goes in this command, in this range.
        let anchor = self.anchor.clone().unwrap_or_else(|| key.to_vec());
        let record = self
            .anchor
            .is_none()
            .then(|| self.record(RecordStatus::Pending));
        self.shared.lock().has_intents = true;
        Ok(Ok(PreparedWrite {
            req: WriteRequest {
                key: key.to_vec(),
                value: value.clone(),
                meta: TxnMeta {
                    txn_id: self.shared.id,
                    epoch: self.epoch,
                    write_ts: floor,
                    seq,
                    anchor_key: anchor,
                    ignored_seq_ranges: self.ignored.clone(),
                },
                snapshot_read_ts: (self.options.isolation == Isolation::Snapshot)
                    .then_some(self.read_ts),
                record,
                strict,
            },
            write_bytes,
        }))
    }

    /// The sequence number after `seq`.
    #[allow(clippy::unused_self)] // reads as the transaction's own counter at its callers
    pub(super) fn next_seq(&self, seq: u32) -> Result<u32> {
        seq.checked_add(1)
            .ok_or_else(|| TxnError::Internal("sequence number overflow".into()))
    }

    /// The transaction's side of the answer to intent writes (module docs, "Writes"); `track`
    /// records them once they passed their checks.
    pub(super) fn after_write(
        &mut self,
        range_id: u64,
        resp: Result<RangeResponse>,
        track: impl FnOnce(&mut Self),
    ) -> Result<Step<()>> {
        match resp {
            Ok(RangeResponse::Written { ts, .. }) => {
                track(self);
                // Every timestamp written stays below the HLC, so later transactions start
                // above it.
                self.core.hlc.update(ts);
                let mut st = self.shared.lock();
                st.write_ts = st.write_ts.max(ts);
                st.keys_written = self.writes.len() as u64;
                st.ranges.insert(range_id);
                Ok(Step::Done(()))
            }
            // Possibly logged: tracked for cleanup, as a failed proposal always was.
            Ok(RangeResponse::ProposeFailed(e)) | Err(TxnError::CommitOutcomeUnknown(e)) => {
                track(self);
                Err(TxnError::Replica(e))
            }
            Ok(RangeResponse::Intents(intents)) => Ok(Step::Conflict(intents)),
            Ok(RangeResponse::SnapshotConflict { existing }) => {
                Err(self.snapshot_conflict(existing))
            }
            // The value read is no longer the latest: run the statement again.
            Ok(RangeResponse::Changed) => Ok(Step::Conflict(Vec::new())),
            Ok(other) => Err(unexpected(&other)),
            Err(e) => Err(e),
        }
    }

    /// Records a write that passed its checks: the key (cleanup resolves it), the anchor, the
    /// sequence number and the bytes charged.
    fn track_write(&mut self, prepared: &PreparedWrite) {
        self.writes.insert(prepared.req.key.clone());
        self.anchor = Some(prepared.req.meta.anchor_key.clone());
        self.seq = prepared.req.meta.seq;
        self.write_bytes = prepared.write_bytes;
    }
}

/// Attempts of an operation that met a range split or merge (`RGN-3003`) before the error
/// reaches the caller: each attempt routes again, on the layout the replica just applied.
pub(crate) const REROUTE_ATTEMPTS: usize = 8;

/// Whether `e` is `RGN-3003`: the range no longer holds the keys (split, merge, frozen for a
/// merge), here or on the node that evaluates it; nothing was done (PD-545).
pub(crate) fn is_range_mismatch(e: &TxnError) -> bool {
    matches!(e, TxnError::Replica(r) if r.is_range_mismatch())
}

/// Runs `op` again while it fails with [`is_range_mismatch`], at most [`REROUTE_ATTEMPTS`]
/// times (transaction-management.md §13.6).
pub(crate) fn rerouted<T>(mut op: impl FnMut() -> Result<T>) -> Result<T> {
    let mut attempt = 1;
    loop {
        match op() {
            Err(e) if is_range_mismatch(&e) && attempt < REROUTE_ATTEMPTS => attempt += 1,
            other => return other,
        }
    }
}
