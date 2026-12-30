// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Range requests: every evaluation the coordinator runs against one range's state
//! (transaction-management.md §13.5, M6 wave 3, lane GW; PD-550, PD-551).
//!
//! Each [`RangeRequest`] is one step that runs under one latch of one range — a registered
//! point read, a scan part, an intent write, a single-key fast path, a one-phase commit, a read
//! refresh, the steps of parallel commit and of status recovery, intent resolution and record
//! checks. The transaction keeps all its own state (sequence numbers, write set, read set,
//! savepoints, registry entry) and sends only what the step needs; the range answers with a
//! [`RangeResponse`]. [`RangeEvaluator::evaluate`] runs a request on a local range; a
//! [`crate::RangeHandle`] may also send it to the node holding the range's lease
//! ([`crate::RoutedRange`], encoded by `crate::wire`), which evaluates it the same way. So the
//! rules of §3–§11 run on the leaseholder exactly as before, whichever node coordinates.
//!
//! What a request must not assume: that the coordinator's registry is the evaluating node's.
//! A pusher on another node finds a transaction only through its persisted record, so every
//! write of a record by its own coordinator re-reads it under the anchor's latch and refuses to
//! overwrite an `ABORTED` record (`PutRecord`, `Commit`, PD-553).

use bytes::Bytes;
use rustegon_mvcc::{
    Intent, IntentResolution, MvccError, MvccWriter, ReadOptions, ReplicaError, Timestamp,
    TxnContext, TxnId, TxnMeta, TxnRecord, TxnStatus as RecordStatus, VersionValue,
    value::InFlightWrite,
};

use crate::{
    config::TxnConfig,
    deadlock::WaitEdge,
    error::{Result, TxnError},
    fault,
    range::RangeEvaluator,
    read_set::ReadSet,
    uncertainty::Uncertainty,
};

/// First byte of the keys of user data (`rustegon_doc::keyspace::NS_USER`, which this crate does
/// not depend on; `rustegon-engine` checks that they agree).
pub const USER_NAMESPACE: u8 = 0x03;

/// A registered point read or scan part (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadRequest {
    /// The key of a point read, the first key of a scan part.
    pub(crate) start: Vec<u8>,
    /// The exclusive end of a scan part (empty for a point read).
    pub(crate) end: Vec<u8>,
    pub(crate) read_ts: Timestamp,
    pub(crate) uncertainty: Uncertainty,
    /// The reader's MVCC context (for a read past a pushed holder: the holder's, at an epoch
    /// that makes its intent invisible, `ops.rs`).
    pub(crate) ctx: TxnContext,
    /// The transaction the timestamp cache entry is recorded for.
    pub(crate) reader: TxnId,
    /// Served from the applied state when the replica holds no lease (replication.md §4).
    pub(crate) local: bool,
    /// Scan limit.
    pub(crate) max_keys: u64,
}

/// An intent write (`ops.rs` "Writes").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteRequest {
    pub(crate) key: Vec<u8>,
    pub(crate) value: VersionValue,
    /// The intent's metadata; `write_ts` is the floor (provisional commit timestamp).
    pub(crate) meta: TxnMeta,
    /// SNAPSHOT: refuse a key committed after this read timestamp (first-committer-wins).
    pub(crate) snapshot_read_ts: Option<Timestamp>,
    /// The `PENDING` record written with the first intent, at `meta.anchor_key`.
    pub(crate) record: Option<TxnRecord>,
    /// A read-modify-write sent in two steps: a version committed after this read timestamp
    /// means the value read is no longer the latest, answered [`RangeResponse::Changed`] instead
    /// of writing above it (READ COMMITTED re-evaluation, PD-552).
    pub(crate) strict: Option<Timestamp>,
}

/// A one-phase commit (`commit.rs` steps 2–3) on the anchor's range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitRequest {
    pub(crate) anchor: Vec<u8>,
    pub(crate) txn_id: TxnId,
    pub(crate) epoch: u32,
    pub(crate) read_ts: Timestamp,
    pub(crate) commit_ts: Timestamp,
    pub(crate) ignored: Vec<rustegon_mvcc::SeqRange>,
    /// Every key written (all in this range).
    pub(crate) keys: Vec<Vec<u8>>,
    /// The reads of this range to refresh at `commit_ts` (SERIALIZABLE, `commit_ts > read_ts`).
    pub(crate) refresh: Option<ReadSet>,
}

/// A commit whose writes were not sent before it (`RangeEvaluator::commit_writes`, ADR-056).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitWritesRequest {
    /// The commit; its `anchor` is the first key written and `keys` is empty.
    pub(crate) commit: CommitRequest,
    /// Every key written, in this range, with its value.
    pub(crate) writes: Vec<(Vec<u8>, VersionValue)>,
    /// SNAPSHOT: as [`WriteRequest::snapshot_read_ts`].
    pub(crate) snapshot_read_ts: Option<Timestamp>,
}

/// One step evaluated against one range (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RangeRequest {
    /// Registered point read.
    Get(ReadRequest),
    /// Registered scan of a part `[start, end)` of this range.
    Scan(ReadRequest),
    /// A registered scan whose rows the installed fragment filter reduces before the answer
    /// (`crate::fragment`, PD-750): read and registered exactly as a `Scan`; `max_keys` counts
    /// the rows kept.
    Fragment {
        /// The scan.
        read: ReadRequest,
        /// The query layer's stages (opaque here).
        stages: Vec<u8>,
    },
    /// A committed-only read of `[start, end)` at `ts` for a cluster snapshot (PD-303, ADR-048
    /// point 7): served only once the range's applied closed timestamp is at or above `ts`
    /// (its state at `ts` is final, no intent at or below it), refused below its GC floor
    /// (`RGN-2007`); at most `max_keys` rows. Nothing is registered in the timestamp cache: no
    /// write can land at or below a closed timestamp anyway.
    ExportAt {
        /// First key.
        start: Vec<u8>,
        /// Exclusive end.
        end: Vec<u8>,
        /// The snapshot timestamp.
        ts: Timestamp,
        /// Row budget.
        max_keys: u32,
    },
    /// The incremental export of a cluster backup (PD-757, DEC-047): every logical key of
    /// `[start, end)` whose newest version at or below `to` is newer than `from` (merge operands
    /// included), with its committed value at `to` or `None` (a delete); at most `max_keys`.
    /// Served like [`Self::ExportAt`] (closed at `to`, nothing registered) and refused with
    /// `RGN-2007` when the GC threshold or the range's floor is above `from`: deletes since
    /// `from` may be gone, and an export without them would bring deleted keys back.
    ExportChanges {
        /// First key.
        start: Vec<u8>,
        /// Exclusive end.
        end: Vec<u8>,
        /// T of the previous backup (exclusive).
        from: Timestamp,
        /// T of this backup.
        to: Timestamp,
        /// Key budget.
        max_keys: u32,
    },
    /// Intent write.
    Write(WriteRequest),
    /// Single-key fast path: a committed version above the cache and the newest version.
    FastWrite {
        /// Key.
        key: Vec<u8>,
        /// Value.
        value: VersionValue,
    },
    /// One-phase commit.
    Commit(CommitRequest),
    /// Intent writes of one transaction, of different keys, as one command (ADR-056).
    WriteBatch(Vec<WriteRequest>),
    /// The writes and the commit of a transaction in one command (ADR-056).
    CommitWrites(CommitWritesRequest),
    /// Read refresh of the reads in this range at `target`, then registered there.
    Refresh {
        /// Transaction.
        txn_id: TxnId,
        /// Its epoch.
        epoch: u32,
        /// Its read timestamp.
        read_ts: Timestamp,
        /// The provisional commit timestamp.
        target: Timestamp,
        /// Its reads in this range.
        reads: ReadSet,
    },
    /// Parallel commit step 2: lease floor and own intents; answers the in-flight writes.
    Verify {
        /// Transaction.
        txn_id: TxnId,
        /// Its epoch.
        epoch: u32,
        /// The commit timestamp.
        commit_ts: Timestamp,
        /// Keys written in this range.
        keys: Vec<Vec<u8>>,
    },
    /// The coordinator writes its own record (heartbeat, `STAGING`), only over a `PENDING` or
    /// `STAGING` one.
    PutRecord {
        /// Anchor key.
        anchor: Vec<u8>,
        /// Transaction.
        txn_id: TxnId,
        /// The record.
        record: TxnRecord,
        /// Durable before the answer (`STAGING`), or deferred (a heartbeat).
        durable: bool,
    },
    /// Parallel commit step 5: `STAGING` → `COMMITTED`.
    CommitRecord {
        /// Anchor key.
        anchor: Vec<u8>,
        /// Transaction.
        txn_id: TxnId,
    },
    /// Resolves intents in one durable command, optionally deleting the record.
    Resolve {
        /// Keys.
        keys: Vec<Vec<u8>>,
        /// Resolution.
        resolution: IntentResolution,
        /// The anchor whose record is deleted in the same command.
        delete_record: Option<Vec<u8>>,
    },
    /// Reads a record.
    GetRecord {
        /// Anchor key.
        anchor: Vec<u8>,
        /// Transaction.
        txn_id: TxnId,
    },
    /// Finds a record whose anchor is unknown.
    FindRecord {
        /// Transaction.
        txn_id: TxnId,
    },
    /// Re-reads the record and, `PENDING` and expired, makes it `ABORTED`; once aborted (or
    /// missing), resolves the transaction's intents at `resolve` as aborted, in one command.
    AbortExpired {
        /// Anchor key.
        anchor: Vec<u8>,
        /// Transaction.
        txn_id: TxnId,
        /// Keys of this range whose intents of the transaction are resolved as aborted.
        resolve: Vec<Vec<u8>>,
    },
    /// Status recovery step 1 for one in-flight write: present, or prevented.
    QueryIntent {
        /// Key.
        key: Vec<u8>,
        /// Transaction.
        txn_id: TxnId,
        /// Record epoch.
        epoch: u32,
        /// Sequence of the in-flight write.
        seq: u32,
        /// The `STAGING` timestamp.
        staged_at: Timestamp,
    },
    /// Status recovery step 2: decide the record if it is still that `STAGING` record.
    DecideRecord {
        /// Anchor key.
        anchor: Vec<u8>,
        /// Transaction.
        txn_id: TxnId,
        /// The `STAGING` timestamp recovery queried against.
        staged_at: Timestamp,
        /// `COMMITTED` (every write present) or `ABORTED`.
        commit: bool,
    },
    /// Makes everything applied to the range durable (parallel commit's proof, recovery).
    Sync,
    /// Write concern `all` (consistency.md §3, PD-769): answers [`RangeResponse::Present`]
    /// `true` once every voter applied the leaseholder's applied index as of the request (which
    /// covers the transaction's entries it answered earlier, as for [`Self::Sync`]), `false`
    /// after `limit_ms`.
    AwaitVoters {
        /// The longest wait, in milliseconds.
        limit_ms: u32,
    },
    /// Deadlock probes (`crate::deadlock`, PD-560, PD-562): publishes `waiter`'s wait-for edge
    /// in the range of its own anchor.
    PublishWait {
        /// The waiting transaction.
        waiter: TxnId,
        /// Its anchor key (routes the request; checked to be in the range).
        anchor: Vec<u8>,
        /// Its edge.
        edge: WaitEdge,
    },
    /// One probe hop: `waiter`'s edge if published within `ttl` (answers [`RangeResponse::Edge`]).
    GetWaitEdge {
        /// The transaction whose edge is asked for.
        waiter: TxnId,
        /// Its anchor key.
        anchor: Vec<u8>,
        /// The prober's edge TTL.
        ttl: std::time::Duration,
    },
    /// Marks `waiter` as a deadlock victim (answers [`RangeResponse::Present`]: whether it had
    /// an edge to mark).
    DoomWaiter {
        /// The victim.
        waiter: TxnId,
        /// Its anchor key.
        anchor: Vec<u8>,
    },
    /// Whether `waiter` was marked as a victim, consuming the mark (answers
    /// [`RangeResponse::Present`]).
    TakeDoomed {
        /// The waiter.
        waiter: TxnId,
        /// Its anchor key.
        anchor: Vec<u8>,
    },
    /// Removes `waiter`'s edge (it stopped waiting).
    ClearWait {
        /// The waiter.
        waiter: TxnId,
        /// Its anchor key.
        anchor: Vec<u8>,
    },
    /// Range addressing (distributed-architecture.md §3; PD-540 (d), PD-620): the meta1
    /// entries whose end is past `key`, at most `limit`, as the leaseholder of the range
    /// holding meta1 (range 1) applied them (answers [`RangeResponse::Meta`]).
    MetaScan {
        /// The key looked up (the first entry ending past it holds it).
        key: Vec<u8>,
        /// Most entries returned.
        limit: u32,
    },
    /// Writes meta1 entries through the log of the range holding meta1 (answers
    /// [`RangeResponse::Done`] once applied on the leaseholder): `update` is a meta1 update
    /// record (`rustegon-cluster` `meta1`), applied with its generation rule.
    MetaPut {
        /// The meta1 update record.
        update: Vec<u8>,
    },
    /// Retires schema keys written at `commit_ts` from the receiving node's schema lease cache
    /// (ADR-046 point 4); answers [`RangeResponse::Drained`]. A node-level request: the
    /// receiver serves it whatever range the frame names, holding a lease or not.
    SchemaDrain {
        /// Commit timestamp of the change.
        commit_ts: Timestamp,
        /// The schema keys it wrote.
        keys: Vec<Vec<u8>>,
    },
    /// The open transactions of the receiving node (`crate::admin`); answers
    /// [`RangeResponse::Txns`]. Node-level, as [`RangeRequest::SchemaDrain`].
    ListTxns,
    /// Kills a transaction of the receiving node (`crate::admin`); answers
    /// [`RangeResponse::Kill`]. Node-level.
    KillTxn {
        /// The transaction.
        txn_id: TxnId,
        /// Only if this principal began it.
        only: Option<String>,
    },
    /// The use the receiving node made of these indexes (`crate::admin`, FR-IDX-004); answers
    /// [`RangeResponse::IndexUse`]. Node-level.
    IndexUse(Vec<u32>),
    /// The queries running on the receiving node (`crate::admin`, PD-805); answers
    /// [`RangeResponse::Queries`]. Node-level.
    ListQueries,
    /// Stops a query of the receiving node; answers [`RangeResponse::QueryStopped`].
    /// Node-level.
    KillQuery(u64),
}

/// The answer to a [`RangeRequest`].
#[derive(Debug)]
pub enum RangeResponse {
    /// A point read's value; `fenced`: served under a lease.
    Value {
        /// The value (`None`: absent or deleted).
        value: Option<Bytes>,
        /// Whether a lease fenced the read.
        fenced: bool,
    },
    /// A fragment part's rows (PD-750 increment 4b): as `Rows`, with where the part continues
    /// when the request stopped at its key budget before the part's end.
    FragmentRows {
        /// The rows (for reducing stages, one row with an empty key).
        rows: Vec<(Vec<u8>, Bytes)>,
        /// Whether a lease fenced the read.
        fenced: bool,
        /// The first key not read, `None`: the part was read to its end (or its limit).
        resume: Option<Vec<u8>>,
    },
    /// The answer to [`RangeRequest::ExportChanges`] (PD-757).
    ExportRows {
        /// Changed keys with their value at `to`, `None` for a delete.
        rows: Vec<(Vec<u8>, Option<Bytes>)>,
        /// The first key not examined, `None`: the span was read to its end.
        resume: Option<Vec<u8>>,
    },
    /// A scan part's rows.
    Rows {
        /// The rows.
        rows: Vec<(Vec<u8>, Bytes)>,
        /// Whether a lease fenced the read.
        fenced: bool,
    },
    /// Blocked by other transactions' intents: wait, then send again.
    Intents(Vec<Intent>),
    /// A committed version at `existing` inside the read's uncertainty interval.
    Uncertain {
        /// The version's timestamp.
        existing: Timestamp,
    },
    /// SNAPSHOT: the key was committed at `existing` after the read timestamp.
    SnapshotConflict {
        /// The version's timestamp.
        existing: Timestamp,
    },
    /// A strict write found a version committed after its read (`WriteRequest::strict`).
    Changed,
    /// The intent (or fast-path version, or commit) was written at `ts`; `sync`: the applied
    /// index to wait for before acknowledging (ADR-040), `None` once already durable.
    Written {
        /// Timestamp written.
        ts: Timestamp,
        /// Applied index still to sync.
        sync: Option<u64>,
    },
    /// The request passed its checks and its proposal failed: it may be in the log (outcome
    /// unknown). The coordinator treats it as possibly applied.
    ProposeFailed(ReplicaError),
    /// A commit or verification refused before anything was written (lease floor, failed
    /// refresh): the transaction must restart.
    Refused(String),
    /// The record was not the coordinator's to write: `ABORTED` by another node's pusher,
    /// gone, or not in the expected status.
    RecordGone(Option<RecordStatus>),
    /// Parallel commit's in-flight writes of this range.
    Verified(Vec<InFlightWrite>),
    /// A record (`None`: no record).
    Record(Option<TxnRecord>),
    /// A found record with its anchor.
    Found(Option<(Vec<u8>, TxnRecord)>),
    /// The record's status after [`RangeRequest::AbortExpired`].
    Status(Option<RecordStatus>),
    /// Whether the queried intent is present (also: a doom mark set or taken).
    Present(bool),
    /// A probe hop's answer: the asked transaction's fresh edge, if any.
    Edge(Option<WaitEdge>),
    /// [`RangeRequest::MetaScan`]'s entries (each a range descriptor v2, `rustegon-cluster`).
    Meta(Vec<Vec<u8>>),
    /// [`RangeRequest::SchemaDrain`] done: the receiver's HLC when it retired the keys, at or
    /// above which none of its transactions acting under them can commit.
    Drained(Timestamp),
    /// The open transactions of the node ([`RangeRequest::ListTxns`]).
    Txns(Vec<crate::TxnInfo>),
    /// What became of a [`RangeRequest::KillTxn`].
    Kill(crate::KillOutcome),
    /// The indexes of a [`RangeRequest::IndexUse`] the node used.
    IndexUse(Vec<crate::IndexUse>),
    /// The queries running on the node ([`RangeRequest::ListQueries`]).
    Queries(Vec<crate::QueryInfo>),
    /// Whether the node ran the query of a [`RangeRequest::KillQuery`].
    QueryStopped(bool),
    /// Done, nothing to report.
    Done,
}

impl RangeRequest {
    /// Every logical key the request names (keys, span bounds, anchors): the serving node
    /// checks that its range holds them before evaluating (`RGN-3003`, PD-551). A scan's
    /// exclusive end is not a key of the range; it is checked as the span's last key instead.
    pub(crate) fn keys(&self) -> Vec<&[u8]> {
        match self {
            Self::Get(r) | Self::Scan(r) | Self::Fragment { read: r, .. } => {
                vec![r.start.as_slice()]
            }
            Self::ExportAt { start, .. } | Self::ExportChanges { start, .. } => {
                vec![start.as_slice()]
            }
            // The anchor is a key of this range only when the record is written with it (the
            // first write); later intents merely point to a record that may be elsewhere.
            Self::Write(w) if w.record.is_some() => {
                vec![w.key.as_slice(), w.meta.anchor_key.as_slice()]
            }
            Self::Write(w) => vec![w.key.as_slice()],
            Self::WriteBatch(writes) => {
                let anchor = writes.iter().find(|w| w.record.is_some());
                let keys = writes.iter().map(|w| w.key.as_slice());
                keys.chain(anchor.map(|w| w.meta.anchor_key.as_slice()))
                    .collect()
            }
            Self::CommitWrites(c) => c.writes.iter().map(|(key, _)| key.as_slice()).collect(),
            Self::FastWrite { key, .. } | Self::QueryIntent { key, .. } => vec![key.as_slice()],
            Self::Commit(c) => {
                let mut keys: Vec<&[u8]> = c.keys.iter().map(Vec::as_slice).collect();
                keys.push(&c.anchor);
                keys
            }
            Self::Verify { keys, .. } => keys.iter().map(Vec::as_slice).collect(),
            Self::Resolve {
                keys,
                delete_record,
                ..
            } => {
                let mut out: Vec<&[u8]> = keys.iter().map(Vec::as_slice).collect();
                out.extend(delete_record.as_deref());
                out
            }
            Self::AbortExpired {
                anchor, resolve, ..
            } => {
                let mut out: Vec<&[u8]> = resolve.iter().map(Vec::as_slice).collect();
                out.push(anchor);
                out
            }
            Self::PutRecord { anchor, .. }
            | Self::PublishWait { anchor, .. }
            | Self::GetWaitEdge { anchor, .. }
            | Self::DoomWaiter { anchor, .. }
            | Self::TakeDoomed { anchor, .. }
            | Self::ClearWait { anchor, .. }
            | Self::CommitRecord { anchor, .. }
            | Self::GetRecord { anchor, .. }
            | Self::DecideRecord { anchor, .. } => vec![anchor.as_slice()],
            Self::Refresh { reads, .. } => reads
                .points()
                .chain(reads.spans().iter().map(|s| s.start.as_slice()))
                .collect(),
            // Meta1 requests name no key of the range: the replica refuses them unless it
            // holds meta1 (`Replica::meta_scan`).
            Self::FindRecord { .. }
            | Self::Sync
            | Self::AwaitVoters { .. }
            | Self::MetaScan { .. }
            | Self::MetaPut { .. }
            | Self::SchemaDrain { .. }
            | Self::ListTxns
            | Self::KillTxn { .. }
            | Self::IndexUse(_)
            | Self::ListQueries
            | Self::KillQuery(_) => Vec::new(),
        }
    }

    /// The spans the request reads, `[start, end)` (scans, span refreshes): their ends must
    /// not reach past the range either.
    pub(crate) fn spans(&self) -> Vec<(&[u8], &[u8])> {
        match self {
            Self::Scan(r) | Self::Fragment { read: r, .. } => {
                vec![(r.start.as_slice(), r.end.as_slice())]
            }
            Self::ExportAt { start, end, .. } | Self::ExportChanges { start, end, .. } => {
                vec![(start.as_slice(), end.as_slice())]
            }
            Self::Refresh { reads, .. } => reads
                .spans()
                .iter()
                .map(|s| (s.start.as_slice(), s.end.as_slice()))
                .collect(),
            _ => Vec::new(),
        }
    }

    /// The request as sent to another node: the reads' observed timestamp is this node's HLC
    /// reading, which bounds nothing on the evaluating node, so remote reads use the whole
    /// uncertainty window (consistency.md §6; per-node observed timestamps are later work,
    /// PD-554).
    #[must_use]
    pub(crate) fn for_remote(mut self) -> Self {
        if let Self::Get(r) | Self::Scan(r) | Self::Fragment { read: r, .. } = &mut self {
            r.uncertainty = r.uncertainty.without_observed();
        }
        self
    }
}

impl RangeEvaluator {
    /// Evaluates `req` against this range (module docs). `config` supplies the liveness timeout
    /// of record expiry and the fault node; on a remote request they are the evaluating node's.
    ///
    /// # Errors
    /// Errors that happened before anything was written (fences, routing, storage); a failure
    /// after the checks of a write is [`RangeResponse::ProposeFailed`].
    pub fn evaluate(&self, req: &RangeRequest, config: &TxnConfig) -> Result<RangeResponse> {
        // The load a statement puts on the range (`crate::load`, the split queue's input).
        match req {
            RangeRequest::Get(r)
            | RangeRequest::Scan(r)
            | RangeRequest::Fragment { read: r, .. } => self.load().record(&r.start),
            RangeRequest::Write(w) => self.load().record(&w.key),
            RangeRequest::FastWrite { key, .. } => self.load().record(key),
            RangeRequest::WriteBatch(_) | RangeRequest::CommitWrites(_) => {
                for key in req.keys() {
                    self.load().record(key);
                }
            }
            _ => {}
        }
        // A volume short of space takes no client data (ADR-054); records, resolutions and
        // system keys go on, so that open transactions end and space can be freed.
        if matches!(
            req,
            RangeRequest::Write(_)
                | RangeRequest::FastWrite { .. }
                | RangeRequest::WriteBatch(_)
                | RangeRequest::CommitWrites(_)
        ) && req
            .keys()
            .iter()
            .any(|key| key.first() == Some(&USER_NAMESPACE))
        {
            let space = self.replica().engine().check_disk_space();
            space.map_err(|e| TxnError::Refused(Box::new(e)))?;
        }
        // Busy time for the CPU rule of the load split (`crate::load`, PD-711).
        let response = self
            .load()
            .evaluating(|| self.evaluate_unchecked(req, config));
        // Splits and merges (transaction-management.md §13.6, PD-545). A read registered in
        // this range's cache counts only if the range still held its keys afterwards: checked
        // now, the result discarded otherwise. A proposal the store refused because the range
        // no longer holds a key (`RGN-3003`) was refused before anything was logged: a definite
        // failure, never an unknown outcome.
        match response {
            Ok(_)
                if matches!(
                    req,
                    RangeRequest::Get(_)
                        | RangeRequest::Scan(_)
                        | RangeRequest::Refresh { .. }
                        | RangeRequest::ExportAt { .. }
                        | RangeRequest::ExportChanges { .. }
                ) =>
            {
                self.check_request(req)?;
                response
            }
            Ok(RangeResponse::ProposeFailed(e)) if e.is_range_mismatch() => {
                Err(TxnError::Replica(e))
            }
            // A proposal the replica refused before appending it to the log (PD-610: fence not
            // ready, leadership or term moved, not leaseholder) never happened either: the
            // retryable `RGN-3001` the router reroutes on, as a fence refusal, never the
            // unknown outcome of `ProposeFailed` (`RGN-2006`). Only `Unproposed` proves that; a
            // `NotLeader` of the wait after the append stays `ProposeFailed` (PD-611).
            Ok(RangeResponse::ProposeFailed(e)) | Err(TxnError::Replica(e))
                if e.unproposed().is_some() =>
            {
                Err(TxnError::Replica(e.unproposed().unwrap_or(e)))
            }
            other => other,
        }
    }

    /// [`RangeRequest::AwaitVoters`] (write concern `all`, PD-769).
    fn await_voters(&self, limit_ms: u32) -> RangeResponse {
        let limit = std::time::Duration::from_millis(u64::from(limit_ms));
        let replica = self.replica();
        RangeResponse::Present(crate::load::waiting(|| replica.await_voters(limit)))
    }

    /// Whether this range still holds every key and span `req` names
    /// ([`RangeEvaluator::check_keys`]): `RGN-3003` otherwise, or while the range is frozen.
    pub(crate) fn check_request(&self, req: &RangeRequest) -> Result<()> {
        for key in req.keys() {
            self.check_keys(key, None)?;
        }
        for (start, end) in req.spans() {
            self.check_keys(start, Some(end))?;
        }
        Ok(())
    }

    /// Whether this range still holds the reads `reads`.
    fn check_reads(&self, reads: &ReadSet) -> Result<()> {
        for key in reads.points() {
            self.check_keys(key, None)?;
        }
        for span in reads.spans() {
            self.check_keys(&span.start, Some(&span.end))?;
        }
        Ok(())
    }

    /// `RangeRequest::ExportAt` (its docs).
    fn export_at(
        &self,
        start: &[u8],
        end: &[u8],
        ts: Timestamp,
        max_keys: u32,
    ) -> Result<RangeResponse> {
        let closed = self.replica().applied_closed();
        if closed.is_none_or(|c| c < ts) {
            return Err(TxnError::NotClosedYet { ts, closed });
        }
        let max = usize::try_from(max_keys).unwrap_or(usize::MAX).max(1);
        let rows = self
            .replica()
            .reader()
            .scan_committed(start, end, ts, max)?;
        Ok(RangeResponse::Rows {
            rows,
            fenced: false,
        })
    }

    /// `RangeRequest::ExportChanges` (its docs).
    fn export_changes(&self, req: &RangeRequest) -> Result<RangeResponse> {
        let RangeRequest::ExportChanges {
            start,
            end,
            from,
            to,
            max_keys,
        } = req
        else {
            return Err(TxnError::Internal("not an ExportChanges request".into()));
        };
        let (from, to, max_keys) = (*from, *to, *max_keys);
        let closed = self.replica().applied_closed();
        if closed.is_none_or(|c| c < to) {
            return Err(TxnError::NotClosedYet { ts: to, closed });
        }
        let max = usize::try_from(max_keys).unwrap_or(usize::MAX).max(1);
        let (rows, resume) = self
            .replica()
            .reader()
            .scan_changed_keys(start, end, from, to, max)?;
        Ok(RangeResponse::ExportRows { rows, resume })
    }

    /// `RangeRequest::Resolve`: the intents of `keys` resolved, the record deleted with them
    /// when `delete_record` names its anchor.
    fn resolve(
        &self,
        keys: &[Vec<u8>],
        resolution: &IntentResolution,
        delete_record: Option<&Vec<u8>>,
    ) -> Result<RangeResponse> {
        let _latch = self.write_latch()?;
        let mut writer = self.replica().writer();
        for key in keys {
            writer.resolve_intent(key, resolution).map_err(refused)?;
        }
        if let Some(anchor) = delete_record {
            writer.delete_txn_record(anchor, resolution_txn(resolution));
        }
        // The lease floor at resolution (PD-502, PD-642): a commit writes its versions
        // at `commit_ts`, maybe long after the commit and under a later lease, on a node
        // whose clock never saw that timestamp. Every timestamp a command writes must be
        // at or below its `ts` (the proposer's HLC, `write_locked`): followers merge the
        // applied `max_ts` into their HLC and a lease taken over or transferred from
        // here starts above this HLC, so a version written under this lease stays below
        // the next lease's start (the uncertainty bound of §13.3 and the timestamp cache
        // floor of §8 rely on it).
        if let IntentResolution::Commit { commit_ts, .. } = resolution {
            self.hlc().update(*commit_ts);
            self.propose(writer)?;
        } else {
            // What an aborted transaction leaves needs no log sync of its own (ADR-057): lost in
            // a crash, its intents and record are back, of a transaction nobody can commit any
            // more, and read as aborted. A sync here holds the latch, so the more transactions
            // abort the slower every other one gets, and the more abort (PD-826).
            self.propose_deferred(writer)?;
        }
        Ok(RangeResponse::Done)
    }

    #[allow(clippy::too_many_lines)] // one arm per request, the exhaustive match kept
    fn evaluate_unchecked(&self, req: &RangeRequest, config: &TxnConfig) -> Result<RangeResponse> {
        match req {
            RangeRequest::Get(r) => {
                let (_latch, lease) = self.read_latch(r.read_ts, r.local)?;
                self.read_point_locked(r, lease)
            }
            RangeRequest::Scan(r) => self.scan_part(r),
            RangeRequest::Fragment { read, stages } => self.fragment_part(read, stages),
            RangeRequest::ExportAt {
                start,
                end,
                ts,
                max_keys,
            } => self.export_at(start, end, *ts, *max_keys),
            RangeRequest::ExportChanges { .. } => self.export_changes(req),
            RangeRequest::WriteBatch(writes) => {
                let _latch = self.write_latch()?;
                self.write_all_locked(writes, config)
            }
            RangeRequest::CommitWrites(c) => self.commit_writes(c, config),
            RangeRequest::Write(w) => {
                let _latch = self.write_latch()?;
                self.write_locked(w, config)
            }
            RangeRequest::FastWrite { key, value } => self.fast_write(key, value),
            RangeRequest::Commit(c) => self.commit_one_phase(c, config),
            RangeRequest::Refresh {
                txn_id,
                epoch,
                read_ts,
                target,
                reads,
            } => {
                let _latch = self.read_latch(*target, false)?;
                if let Err(reason) = self.refresh(*txn_id, *epoch, *read_ts, reads, *target)? {
                    return Ok(RangeResponse::Refused(reason));
                }
                self.register_reads(*txn_id, reads, *target);
                Ok(RangeResponse::Done)
            }
            RangeRequest::Verify {
                txn_id,
                epoch,
                commit_ts,
                keys,
            } => self.verify(*txn_id, *epoch, *commit_ts, keys),
            RangeRequest::PutRecord {
                anchor,
                txn_id,
                record,
                durable,
            } => self.put_own_record(anchor, txn_id, record, *durable),
            RangeRequest::CommitRecord { anchor, txn_id } => self.commit_record(anchor, txn_id),
            RangeRequest::Resolve {
                keys,
                resolution,
                delete_record,
            } => self.resolve(keys, resolution, delete_record.as_ref()),
            RangeRequest::GetRecord { anchor, txn_id } => {
                // Fenced: a record read from a stale follower could show a decided
                // transaction as still pending.
                let _latch = self.read_latch(self.hlc().now(), false)?;
                let record = self.replica().reader().get_txn_record(anchor, txn_id)?;
                Ok(RangeResponse::Record(record))
            }
            RangeRequest::FindRecord { txn_id } => {
                let _latch = self.read_latch(self.hlc().now(), false)?;
                let found = self.replica().reader().find_txn_record(txn_id)?;
                Ok(RangeResponse::Found(found))
            }
            RangeRequest::AbortExpired {
                anchor,
                txn_id,
                resolve,
            } => self.abort_expired(anchor, txn_id, resolve, config),
            RangeRequest::QueryIntent {
                key,
                txn_id,
                epoch,
                seq,
                staged_at,
            } => self.query_intent(key, txn_id, *epoch, *seq, *staged_at),
            RangeRequest::DecideRecord {
                anchor,
                txn_id,
                staged_at,
                commit,
            } => self.decide_record(anchor, txn_id, *staged_at, *commit),
            RangeRequest::Sync => {
                let replica = self.replica();
                crate::load::waiting(|| replica.sync_through(replica.applied_index()))?;
                Ok(RangeResponse::Done)
            }
            RangeRequest::AwaitVoters { limit_ms } => Ok(self.await_voters(*limit_ms)),
            // Meta1 (PD-620): read where range 1 is current (the leaseholder: a replica whose
            // read fence refuses answers `RGN-3001`, and the router sends it there); written
            // through range 1's log by its leaseholder, which the replica checks itself.
            RangeRequest::MetaScan { key, limit } => {
                let replica = self.replica();
                replica.read_fence(self.hlc().now())?;
                let limit = usize::try_from(*limit).unwrap_or(usize::MAX);
                Ok(RangeResponse::Meta(replica.meta_scan(key, limit)?))
            }
            RangeRequest::MetaPut { update } => {
                self.replica().meta_put(update, None)?;
                Ok(RangeResponse::Done)
            }
            other => self.evaluate_wait(other),
        }
    }

    /// The deadlock-probe requests (`crate::deadlock`). Wait states live in the evaluator of the
    /// node holding the range's lease: a replica whose read fence refuses (it lost the lease)
    /// refuses them too, so a probe hop never reads a stale evaluator's states — a
    /// `RoutedRange` then sends the request to the leaseholder.
    fn evaluate_wait(&self, req: &RangeRequest) -> Result<RangeResponse> {
        self.replica().read_fence(self.hlc().now())?;
        let waits = self.wait_states();
        Ok(match req {
            RangeRequest::PublishWait { waiter, edge, .. } => {
                self.publish_wait(*waiter, edge.clone());
                RangeResponse::Done
            }
            RangeRequest::GetWaitEdge { waiter, ttl, .. } => {
                RangeResponse::Edge(self.wait_edge(waiter, *ttl))
            }
            RangeRequest::DoomWaiter { waiter, .. } => RangeResponse::Present(waits.doom(waiter)),
            RangeRequest::TakeDoomed { waiter, .. } => {
                RangeResponse::Present(waits.take_doomed(waiter))
            }
            RangeRequest::ClearWait { waiter, .. } => {
                waits.clear(waiter);
                RangeResponse::Done
            }
            other => {
                return Err(TxnError::Internal(format!(
                    "not a wait-state request: {other:?}"
                )));
            }
        })
    }

    /// Status recovery step 1 for one in-flight write (`recovery.rs`): present, or prevented.
    fn query_intent(
        &self,
        key: &[u8],
        txn_id: &TxnId,
        epoch: u32,
        seq: u32,
        staged_at: Timestamp,
    ) -> Result<RangeResponse> {
        // Exclusive: the query and the prevention happen with no write being evaluated on the
        // range, so no intent of this key can land at or below the staging timestamp after the
        // query.
        let _latch = self.write_latch()?;
        let present = self
            .replica()
            .reader()
            .get_intent(key)?
            .is_some_and(|intent| {
                intent.meta.txn_id == *txn_id
                    && intent.meta.epoch == epoch
                    && intent.meta.seq == seq
                    && intent.meta.write_ts <= staged_at
            });
        if !present {
            // Prevention (§6): no transaction is exempt (`None`), not even this one.
            self.ts_cache().record_point(key, staged_at, None);
        }
        Ok(RangeResponse::Present(present))
    }

    /// Status recovery step 2 (`recovery.rs`): decides the record if it is still the `STAGING`
    /// record recovery queried against.
    fn decide_record(
        &self,
        anchor: &[u8],
        txn_id: &TxnId,
        staged_at: Timestamp,
        commit: bool,
    ) -> Result<RangeResponse> {
        let _latch = self.write_latch()?;
        let Some(mut current) = self.replica().reader().get_txn_record(anchor, txn_id)? else {
            return Ok(RangeResponse::Record(None));
        };
        // Someone (the coordinator or another recoverer) decided first, or the coordinator
        // finished: the record says what happened.
        if current.status != RecordStatus::Staging || current.write_ts != staged_at {
            return Ok(RangeResponse::Record(Some(current)));
        }
        current.status = if commit {
            RecordStatus::Committed
        } else {
            RecordStatus::Aborted
        };
        let mut writer = self.replica().writer();
        writer.put_txn_record(anchor, txn_id, &current);
        // Durable before anyone resolves an intent by it.
        self.propose(writer)?;
        Ok(RangeResponse::Record(Some(current)))
    }

    /// One registered point read; the caller holds a latch taken under the lease starting at
    /// `lease` (`None`: unfenced).
    pub(crate) fn read_point_locked(
        &self,
        r: &ReadRequest,
        lease: Option<Timestamp>,
    ) -> Result<RangeResponse> {
        let opts = ReadOptions {
            read_ts: r.read_ts,
            uncertainty_limit: r.uncertainty.limit(r.read_ts, lease),
            txn: Some(&r.ctx),
        };
        self.ts_cache()
            .record_point(&r.start, r.read_ts, Some(r.reader));
        read_outcome(self.replica().get(&r.start, &opts), |value| {
            RangeResponse::Value {
                value,
                fenced: lease.is_some(),
            }
        })
    }

    fn scan_part(&self, r: &ReadRequest) -> Result<RangeResponse> {
        let (_latch, lease) = self.read_latch(r.read_ts, r.local)?;
        let opts = ReadOptions {
            read_ts: r.read_ts,
            uncertainty_limit: r.uncertainty.limit(r.read_ts, lease),
            txn: Some(&r.ctx),
        };
        self.ts_cache()
            .record_span(&r.start, &r.end, r.read_ts, Some(r.reader));
        let max = usize::try_from(r.max_keys).unwrap_or(usize::MAX);
        let rows = self.replica().reader().scan(&r.start, &r.end, &opts, max);
        read_outcome(rows, |rows| RangeResponse::Rows {
            rows,
            fenced: lease.is_some(),
        })
    }

    /// A fragment's part (`RangeRequest::Fragment`, PD-750): the reads and registration of
    /// [`RangeEvaluator::scan_part`] over the whole part, in pages of [`FRAGMENT_PAGE`] keys under
    /// one latch (one snapshot), keeping the rows the fragment filter accepts until `max_keys`
    /// are kept. Without a filter for the stages every row is kept. Reducing stages fold every
    /// row of the part and answer one row with an empty key (`crate::fragment`).
    fn fragment_part(&self, r: &ReadRequest, stages: &[u8]) -> Result<RangeResponse> {
        if let Some(mut reducer) = crate::fragment::reducer(stages, r.read_ts) {
            let (fenced, resume) =
                match self.visit_part(r, true, |key, value| reducer.add(&key, &value))? {
                    Ok(read) => read,
                    Err(stopped) => return Ok(stopped),
                };
            crate::fragment::count_reduced();
            return Ok(RangeResponse::FragmentRows {
                rows: vec![(Vec::new(), reducer.finish().into())],
                fenced,
                resume,
            });
        }
        let Some(keep) = crate::fragment::prepare(stages, r.read_ts) else {
            return self.scan_part(r);
        };
        let want = usize::try_from(r.max_keys).unwrap_or(usize::MAX);
        let mut kept = Vec::new();
        let visited = self.visit_part(r, want > 0, |key, value| {
            match keep(&value) {
                crate::fragment::Keep::Row => kept.push((key, value)),
                crate::fragment::Keep::Trimmed(v) => {
                    crate::fragment::count_trimmed();
                    kept.push((key, v.into()));
                }
                crate::fragment::Keep::Drop => crate::fragment::count_dropped(1),
            }
            kept.len() < want
        })?;
        match visited {
            Ok((fenced, resume)) => Ok(RangeResponse::FragmentRows {
                rows: kept,
                fenced,
                resume,
            }),
            Err(stopped) => Ok(stopped),
        }
    }

    /// Reads and registers the part `r` as [`RangeEvaluator::scan_part`] does, under one latch,
    /// passing its rows in key order to `visit` until it returns `false` (none when `read` is
    /// `false`: the span is registered all the same), or until the fragment budget of keys is
    /// read (`crate::fragment`): `Ok((fenced, resume))`, `resume` the first key not read when
    /// the budget stopped it, or the response that stopped the read (conflicting intents,
    /// uncertainty).
    fn visit_part(
        &self,
        r: &ReadRequest,
        read: bool,
        mut visit: impl FnMut(Vec<u8>, Bytes) -> bool,
    ) -> Result<Visited> {
        let (_latch, lease) = self.read_latch(r.read_ts, r.local)?;
        let fenced = lease.is_some();
        let opts = ReadOptions {
            read_ts: r.read_ts,
            uncertainty_limit: r.uncertainty.limit(r.read_ts, lease),
            txn: Some(&r.ctx),
        };
        self.ts_cache()
            .record_span(&r.start, &r.end, r.read_ts, Some(r.reader));
        let mut from = r.start.clone();
        if !read {
            return Ok(Ok((fenced, None)));
        }
        let mut budget = crate::fragment::budget();
        loop {
            let page =
                match self
                    .replica()
                    .reader()
                    .scan(&from, &r.end, &opts, FRAGMENT_PAGE.min(budget))
                {
                    Ok(page) => page,
                    Err(e) => {
                        return read_outcome(Err::<Vec<()>, _>(e), |_| RangeResponse::Done)
                            .map(Err);
                    }
                };
            let full = page.len() == FRAGMENT_PAGE.min(budget);
            budget -= page.len();
            for (key, value) in page {
                // Past every version of `key` (`key ‖ 0x01`: no logical key starts with
                // `key ‖ 0x00`, data-model.md §3.2).
                from.clone_from(&key);
                from.push(1);
                if !visit(key, value) {
                    return Ok(Ok((fenced, None)));
                }
            }
            if !full {
                return Ok(Ok((fenced, None)));
            }
            if budget == 0 {
                // The whole span is registered above; the gateway reads on from `from`.
                return Ok(Ok((fenced, Some(from))));
            }
        }
    }

    /// Evaluates and proposes one intent (`ops.rs` "Writes"). Must hold the exclusive latch.
    pub(crate) fn write_locked(
        &self,
        w: &WriteRequest,
        config: &TxnConfig,
    ) -> Result<RangeResponse> {
        self.write_all_locked(std::slice::from_ref(w), config)
    }

    /// Evaluates the intents `intents` of one transaction, of different keys, and proposes them
    /// as one command (ADR-056): all of them or, with a conflict, none. Must hold the exclusive
    /// latch: evaluated one after the other against a state nothing changes in between, they
    /// are what the same writes sent one by one would be, without the round trips between them.
    fn write_all_locked(
        &self,
        intents: &[WriteRequest],
        config: &TxnConfig,
    ) -> Result<RangeResponse> {
        let mut writer = self.replica().writer();
        let mut newest = Timestamp::MIN;
        let mut conflicts = Vec::new();
        for w in intents {
            match self.stage_intent(w, &mut writer)? {
                Ok(ts) => newest = newest.max(ts),
                // Every conflict at once: the coordinator waits for them all, then tries again.
                Err(RangeResponse::Intents(others)) => conflicts.extend(others),
                Err(refused) => return Ok(refused),
            }
        }
        if !conflicts.is_empty() {
            return Ok(RangeResponse::Intents(conflicts));
        }
        // Every timestamp written stays below the HLC, so later transactions start above it.
        // Before proposing: the command's `ts` (`hlc.now()` in `propose*`) is then above every
        // timestamp its batch writes, which a replica merging the applied `max_ts` into its
        // HLC relies on (linearizability across a leader change, `raft_replica::merge_hlc`).
        self.hlc().update(newest);
        let node = config.fault_node;
        // From here the intents may be logged: a failure is `ProposeFailed` (the coordinator
        // tracks the keys for cleanup, as before the proposal in M2).
        let proposed = fault::hit("txn.write.before_intent", node)
            // An intent (and the PENDING record) needs no fsync of its own: the commit's makes
            // it durable first (ADR-038), or parallel commit proves it durable (`parallel.rs`).
            .and_then(|()| self.propose_deferred(writer))
            .and_then(|_| fault::hit("txn.write.after_intent", node));
        Ok(match proposed {
            Ok(()) => RangeResponse::Written {
                ts: newest,
                sync: None,
            },
            Err(e) => RangeResponse::ProposeFailed(e),
        })
    }

    /// Whether SNAPSHOT refuses a write of `key` (first-committer-wins, §4.1): `Some` with the
    /// answer when a version was committed after `read_ts`, or an intent is in the way.
    fn snapshot_refuses(
        &self,
        key: &[u8],
        read_ts: Timestamp,
        txn_id: TxnId,
        epoch: u32,
    ) -> Result<Option<RangeResponse>> {
        // `(read_ts, MAX]` as the uncertainty window reports any later version; sequence 0
        // keeps the own intent from hiding versions below it.
        let ctx = TxnContext {
            txn_id,
            epoch,
            seq: 0,
            ignored_seq_ranges: Vec::new(),
        };
        let opts = ReadOptions {
            read_ts,
            uncertainty_limit: Timestamp::MAX,
            txn: Some(&ctx),
        };
        match self.replica().get(key, &opts) {
            Ok(_) => Ok(None),
            Err(MvccError::IntentConflict(intents)) => Ok(Some(RangeResponse::Intents(intents))),
            Err(MvccError::ReadWithinUncertainty { existing, .. }) => {
                Ok(Some(RangeResponse::SnapshotConflict { existing }))
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Evaluates one intent into `writer`: its timestamp, or the answer that stops it. Nothing
    /// is proposed. Must hold the exclusive latch.
    fn stage_intent(
        &self,
        w: &WriteRequest,
        writer: &mut MvccWriter<'_>,
    ) -> Result<std::result::Result<Timestamp, RangeResponse>> {
        let floor = w.meta.write_ts;
        let cached = self.ts_cache().max_point(&w.key);
        let mut ts = if cached.blocks(&w.meta.txn_id) && cached.ts >= floor {
            cached.ts.next()
        } else {
            floor
        };
        if let Some(read_ts) = w.snapshot_read_ts
            && let Some(refused) =
                self.snapshot_refuses(&w.key, read_ts, w.meta.txn_id, w.meta.epoch)?
        {
            return Ok(Err(refused));
        }
        loop {
            let meta = TxnMeta {
                write_ts: ts,
                ..w.meta.clone()
            };
            match writer.put_intent(&w.key, &meta, w.value.clone()) {
                Ok(()) => break,
                // Write-too-old (§5.1): move above the newest committed version. SERIALIZABLE
                // then needs a refresh at commit; SNAPSHOT already refused such keys above.
                Err(MvccError::WriteTooOld { existing, .. }) => {
                    if w.strict.is_some_and(|read| existing > read) {
                        return Ok(Err(RangeResponse::Changed));
                    }
                    ts = existing.next();
                }
                Err(MvccError::IntentConflict(intents)) => {
                    return Ok(Err(RangeResponse::Intents(intents)));
                }
                Err(e) => return Err(e.into()),
            }
        }
        if let Some(record) = &w.record {
            let mut record = record.clone();
            record.write_ts = record.write_ts.max(ts);
            writer.put_txn_record(&w.meta.anchor_key, &w.meta.txn_id, &record);
        }
        Ok(Ok(ts))
    }

    /// Commits a transaction that wrote nothing yet by its writes themselves (ADR-056): every
    /// write of it as a version at the commit timestamp, in one command, without an intent or a
    /// record. [`RangeResponse::Changed`]: the commit timestamp does not fit a key (read or
    /// written above it meanwhile); nothing happened, the coordinator writes intents instead.
    ///
    /// Why this is the one-phase commit with its intents left out: that commit makes the
    /// intents written before it versions at `commit_ts`; here both steps are one, under one
    /// latch. The checks are the same, against the same state: the lease floor and the refresh
    /// of the reads as [`Self::commit_one_phase`]; per key, the timestamp cache, the newest
    /// version, a foreign intent and, for SNAPSHOT, first-committer-wins, as
    /// [`Self::stage_intent`], except that the timestamp cannot move here. The check of the
    /// record is not needed: without a record or an intent nobody knew the transaction, so
    /// nobody pushed it.
    fn commit_writes(&self, c: &CommitWritesRequest, config: &TxnConfig) -> Result<RangeResponse> {
        let (_latch, floor) = self.write_latch_floor()?;
        if let Some(refused) = self.commit_refused(&c.commit, floor)? {
            return Ok(refused);
        }
        let CommitRequest {
            txn_id,
            epoch,
            commit_ts,
            ..
        } = c.commit;
        let mut writer = self.replica().writer();
        let mut conflicts = Vec::new();
        for (key, value) in &c.writes {
            let cached = self.ts_cache().max_point(key);
            if cached.blocks(&txn_id) && cached.ts >= commit_ts {
                return Ok(RangeResponse::Changed);
            }
            if let Some(read_ts) = c.snapshot_read_ts {
                match self.snapshot_refuses(key, read_ts, txn_id, epoch)? {
                    None => {}
                    Some(RangeResponse::Intents(intents)) => {
                        conflicts.extend(intents);
                        continue;
                    }
                    Some(refused) => return Ok(refused),
                }
            }
            match writer.put_version(key, commit_ts, value) {
                Ok(()) => {}
                Err(MvccError::WriteTooOld { .. }) => return Ok(RangeResponse::Changed),
                Err(MvccError::IntentConflict(intents)) => conflicts.extend(intents),
                Err(e) => return Err(e.into()),
            }
        }
        if !conflicts.is_empty() {
            return Ok(RangeResponse::Intents(conflicts));
        }
        Ok(self.propose_commit(writer, commit_ts, config))
    }

    /// The checks of a commit under the anchor's write latch, which holds since the lease start
    /// `floor`, and the refresh of its reads there: the refusal, if any.
    fn commit_refused(&self, c: &CommitRequest, floor: Timestamp) -> Result<Option<RangeResponse>> {
        // Every intent written under the current lease is above its start (timestamp cache):
        // a commit at or below it resolves intents written under an earlier lease of this
        // replica, and would land below the closed timestamps (TC-REP-006) other leaseholders
        // published in between, whose coordinators never knew this transaction (replication.md
        // §5 "Commit floor", PD-371). A restart writes the next epoch above the floor.
        if c.commit_ts <= floor {
            return Ok(Some(RangeResponse::Refused(format!(
                "commit timestamp {} at or below the lease start {floor}: the transaction \
                 wrote under an earlier lease",
                c.commit_ts
            ))));
        }
        if let Some(reads) = &c.refresh {
            if let Err(reason) = self.refresh(c.txn_id, c.epoch, c.read_ts, reads, c.commit_ts)? {
                return Ok(Some(RangeResponse::Refused(reason)));
            }
            self.register_reads(c.txn_id, reads, c.commit_ts);
            // Registered, then checked (`evaluate`): refreshed reads a split moved away would
            // not bound the writers of their new range (PD-545).
            self.check_reads(reads)?;
        }
        Ok(None)
    }

    /// Proposes the command that commits at `commit_ts`.
    fn propose_commit(
        &self,
        writer: MvccWriter<'_>,
        commit_ts: Timestamp,
        config: &TxnConfig,
    ) -> RangeResponse {
        // Before proposing (see `write_all_locked`).
        self.hlc().update(commit_ts);
        let proposed = fault::hit("txn.commit1pc.before_propose", config.fault_node)
            .and_then(|()| self.propose_unsynced(writer));
        match proposed {
            Ok(applied) => RangeResponse::Written {
                ts: commit_ts,
                sync: applied.map(|s| s.applied_index),
            },
            Err(e) => RangeResponse::ProposeFailed(e),
        }
    }

    /// Single-key fast path (§6): a committed version above the cache and the newest version,
    /// applied without its log sync; the caller waits for `sync` (ADR-040).
    fn fast_write(&self, key: &[u8], value: &VersionValue) -> Result<RangeResponse> {
        let _latch = self.write_latch()?;
        let mut ts = self.hlc().now();
        let cached = self.ts_cache().max_point(key);
        if cached.ts >= ts {
            ts = cached.ts.next();
        }
        let mut writer = self.replica().writer();
        loop {
            match writer.put_version(key, ts, value) {
                Ok(()) => break,
                Err(MvccError::WriteTooOld { existing, .. }) => ts = existing.next(),
                Err(MvccError::IntentConflict(intents)) => {
                    return Ok(RangeResponse::Intents(intents));
                }
                Err(e) => return Err(e.into()),
            }
        }
        // Before proposing (see `write_all_locked`).
        self.hlc().update(ts);
        Ok(match self.propose_unsynced(writer) {
            Ok(applied) => RangeResponse::Written {
                ts,
                sync: applied.map(|s| s.applied_index),
            },
            Err(e) => RangeResponse::ProposeFailed(e),
        })
    }

    /// Steps 2–3 of the one-phase commit (`commit.rs`) under the anchor's write latch, after
    /// checking the lease floor and that the record is still this transaction's `PENDING` one.
    fn commit_one_phase(&self, c: &CommitRequest, config: &TxnConfig) -> Result<RangeResponse> {
        let (_latch, floor) = self.write_latch_floor()?;
        // A pusher on another node aborts an expired transaction through its record only
        // (PD-553): a record no longer PENDING means this commit must not happen.
        let record = self
            .replica()
            .reader()
            .get_txn_record(&c.anchor, &c.txn_id)?;
        match record.map(|r| r.status) {
            Some(RecordStatus::Pending) => {}
            // At or below the floor it is refused as before, whatever the record says.
            _ if c.commit_ts <= floor => {}
            other => return Ok(RangeResponse::RecordGone(other)),
        }
        if let Some(refused) = self.commit_refused(c, floor)? {
            return Ok(refused);
        }
        let mut writer = self.replica().writer();
        let resolution = IntentResolution::Commit {
            txn_id: c.txn_id,
            epoch: c.epoch,
            commit_ts: c.commit_ts,
            ignored_seq_ranges: c.ignored.clone(),
        };
        for key in &c.keys {
            match writer.resolve_intent(key, &resolution) {
                Ok(rustegon_mvcc::ResolveOutcome::NotFound) => {
                    return Err(TxnError::Internal(
                        "an intent of the committing transaction is missing".into(),
                    ));
                }
                Ok(_) => {}
                Err(e) => return Err(e.into()),
            }
        }
        writer.delete_txn_record(&c.anchor, &c.txn_id);
        Ok(self.propose_commit(writer, c.commit_ts, config))
    }

    /// The read refresh of `reads` (`commit.rs` step 2) under a latch of this range: `Ok(Err)`
    /// with the reason when a version or a foreign intent appeared in `(read_ts, commit_ts]`.
    /// Own intents are made invisible (sequence 0) so that they do not hide versions committed
    /// by others below them.
    fn refresh(
        &self,
        txn_id: TxnId,
        epoch: u32,
        read_ts: Timestamp,
        reads: &ReadSet,
        commit_ts: Timestamp,
    ) -> Result<std::result::Result<(), String>> {
        let ctx = TxnContext {
            txn_id,
            epoch,
            seq: 0,
            ignored_seq_ranges: Vec::new(),
        };
        let opts = ReadOptions {
            read_ts,
            uncertainty_limit: commit_ts,
            txn: Some(&ctx),
        };
        let reader = self.replica().reader();
        let check = |result: std::result::Result<(), MvccError>| match result {
            Ok(()) => Ok(Ok(())),
            Err(MvccError::ReadWithinUncertainty { existing, read_ts }) => Ok(Err(format!(
                "read refresh failed: a key read at {read_ts} was written at {existing}"
            ))),
            Err(MvccError::IntentConflict(intents)) => Ok(Err(format!(
                "read refresh failed: {} key(s) read have pending writes",
                intents.len()
            ))),
            Err(e) => Err(TxnError::from(e)),
        };
        for key in reads.points() {
            if let Err(reason) = check(reader.get(key, &opts).map(|_| ()))? {
                return Ok(Err(reason));
            }
        }
        for span in reads.spans() {
            let scanned = reader.scan(&span.start, &span.end, &opts, usize::MAX);
            if let Err(reason) = check(scanned.map(|_| ()))? {
                return Ok(Err(reason));
            }
        }
        Ok(Ok(()))
    }

    /// Registers `reads` in the timestamp cache at `commit_ts`: the transaction now counts as
    /// having read them there, so no later writer may slip below its commit. Must hold a latch
    /// taken before the refresh that validated them.
    fn register_reads(&self, txn_id: TxnId, reads: &ReadSet, commit_ts: Timestamp) {
        let mut cache = self.ts_cache();
        for key in reads.points() {
            cache.record_point(key, commit_ts, Some(txn_id));
        }
        for span in reads.spans() {
            cache.record_span(&span.start, &span.end, commit_ts, Some(txn_id));
        }
    }

    /// Parallel commit step 2 on this range (`parallel.rs`).
    fn verify(
        &self,
        txn_id: TxnId,
        epoch: u32,
        commit_ts: Timestamp,
        keys: &[Vec<u8>],
    ) -> Result<RangeResponse> {
        let (_latch, floor) = self.write_latch_floor()?;
        if commit_ts <= floor {
            // As 1PC (PD-371): a restart writes the next epoch above it.
            return Ok(RangeResponse::Refused(format!(
                "commit timestamp {commit_ts} at or below the lease start {floor} of range {}: \
                 the transaction wrote under an earlier lease",
                self.range_id()
            )));
        }
        let reader = self.replica().reader();
        let mut in_flight = Vec::new();
        for key in keys {
            match reader.get_intent(key)? {
                Some(i) if i.meta.txn_id == txn_id => {
                    if i.meta.epoch == epoch {
                        in_flight.push(InFlightWrite {
                            key: key.clone(),
                            seq: i.meta.seq,
                        });
                    }
                }
                _ => {
                    return Err(TxnError::Internal(
                        "an intent of the committing transaction is missing".into(),
                    ));
                }
            }
        }
        // Still this participant's keys (PD-545): a split or merge since the plan re-plans the
        // commit before anything is staged.
        for key in keys {
            self.check_keys(key, None)?;
        }
        Ok(RangeResponse::Verified(in_flight))
    }

    /// The coordinator's own record write (heartbeat, `STAGING`): only over its `PENDING` or
    /// `STAGING` record, re-read under the latch (PD-553).
    fn put_own_record(
        &self,
        anchor: &[u8],
        txn_id: &TxnId,
        record: &TxnRecord,
        durable: bool,
    ) -> Result<RangeResponse> {
        let _latch = self.write_latch()?;
        let current = self.replica().reader().get_txn_record(anchor, txn_id)?;
        match current.map(|r| r.status) {
            Some(RecordStatus::Pending | RecordStatus::Staging) => {}
            other => return Ok(RangeResponse::RecordGone(other)),
        }
        let mut writer = self.replica().writer();
        writer.put_txn_record(anchor, txn_id, record);
        // Every timestamp written stays below the HLC (`ops.rs`).
        self.hlc().update(record.write_ts);
        let proposed = if durable {
            self.propose(writer)
        } else {
            // A lost heartbeat only matters after a crash, where the transaction is gone.
            self.propose_deferred(writer)
        };
        Ok(match proposed {
            Ok(_) => RangeResponse::Done,
            Err(e) => RangeResponse::ProposeFailed(e),
        })
    }

    /// Parallel commit step 5 (`parallel.rs`): `STAGING` → `COMMITTED`, durably.
    fn commit_record(&self, anchor: &[u8], txn_id: &TxnId) -> Result<RangeResponse> {
        let _latch = self.write_latch()?;
        match self.replica().reader().get_txn_record(anchor, txn_id)? {
            Some(mut r) if r.status == RecordStatus::Staging => {
                r.status = RecordStatus::Committed;
                let mut writer = self.replica().writer();
                writer.put_txn_record(anchor, txn_id, &r);
                self.propose(writer)?;
                Ok(RangeResponse::Done)
            }
            // A recoverer found every write present and decided first.
            Some(r) if r.status == RecordStatus::Committed => Ok(RangeResponse::Done),
            other => Ok(RangeResponse::RecordGone(other.map(|r| r.status))),
        }
    }

    /// [`RangeRequest::AbortExpired`] (`conflict.rs`): re-reads the record under the write
    /// latch; a `PENDING` record whose heartbeat is older than `txn.liveness_timeout` becomes
    /// `ABORTED`; once the record is aborted or missing (an intent without a record belongs to
    /// a transaction that never committed), the intents at `resolve` are resolved as aborted
    /// in the same command. A live or decided record changes nothing.
    fn abort_expired(
        &self,
        anchor: &[u8],
        txn_id: &TxnId,
        resolve: &[Vec<u8>],
        config: &TxnConfig,
    ) -> Result<RangeResponse> {
        let _latch = self.write_latch()?;
        let mut writer = self.replica().writer();
        let status = match self.replica().reader().get_txn_record(anchor, txn_id)? {
            Some(mut record)
                if record.status == RecordStatus::Pending
                    && record_expired(self.hlc().now(), &record, config) =>
            {
                record.status = RecordStatus::Aborted;
                writer.put_txn_record(anchor, txn_id, &record);
                Some(RecordStatus::Aborted)
            }
            other => other.map(|r| r.status),
        };
        if matches!(status, None | Some(RecordStatus::Aborted)) {
            let abort = IntentResolution::Abort { txn_id: *txn_id };
            for key in resolve {
                writer.resolve_intent(key, &abort).map_err(refused)?;
            }
        }
        self.propose(writer)?;
        Ok(RangeResponse::Status(status))
    }
}

/// Whether a persisted record's heartbeat is older than `txn.liveness_timeout` at `now` (HLC
/// wall time: records carry no monotonic time).
pub(crate) fn record_expired(now: Timestamp, record: &TxnRecord, config: &TxnConfig) -> bool {
    let liveness = u64::try_from(config.liveness_timeout.as_nanos()).unwrap_or(u64::MAX);
    now.wall.saturating_sub(record.heartbeat_ts.wall) > liveness
}

/// The response of a read: the value, or the conflict or uncertainty that stopped it.
/// What `RangeEvaluator::visit_part` read: `(fenced, resume)`, or the response that stopped it.
type Visited = std::result::Result<(bool, Option<Vec<u8>>), RangeResponse>;

/// Keys a fragment reads per page (`RangeEvaluator::fragment_part`).
const FRAGMENT_PAGE: usize = 1024;

fn read_outcome<T>(
    read: std::result::Result<T, MvccError>,
    done: impl FnOnce(T) -> RangeResponse,
) -> Result<RangeResponse> {
    match read {
        Ok(v) => Ok(done(v)),
        Err(MvccError::IntentConflict(intents)) => Ok(RangeResponse::Intents(intents)),
        Err(MvccError::ReadWithinUncertainty { existing, .. }) => {
            Ok(RangeResponse::Uncertain { existing })
        }
        Err(e) => Err(e.into()),
    }
}

/// An MVCC refusal of an intent resolution is a bug or corrupt data, not a caller error.
fn refused(e: MvccError) -> TxnError {
    match e {
        MvccError::InvalidArgument(msg) => {
            TxnError::Internal(format!("intent resolution refused: {msg}"))
        }
        e => e.into(),
    }
}

fn resolution_txn(resolution: &IntentResolution) -> &TxnId {
    match resolution {
        IntentResolution::Commit { txn_id, .. } | IntentResolution::Abort { txn_id } => txn_id,
    }
}
