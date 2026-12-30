// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The replica contract of a range (replication.md §3, "Command format v1"; FR-TXN-001,
//! TC-TXN-004): the transaction layer evaluates requests into an MVCC write batch, proposes it
//! as a [`ReplicaCommand`] and reads through the replica's engine. The M2 single-voter
//! `LocalReplica` (`rustegon-cluster`) and the M5 Raft replica implement the same trait, so the
//! transaction layer does not change when replication arrives.
//!
//! Placement: the trait lives here, below `rustegon-cluster` (which implements it) and
//! `rustegon-txn` (which uses it), because it is expressed in MVCC terms (writer, reader, GC
//! threshold, `RangeAppliedState`) and the crate graph (repository-structure.md) lets both
//! depend on `rustegon-mvcc` while `rustegon-raft` stays a pure log/consensus crate.
//!
//! **Synchronous by design.** [`Replica::propose`] blocks the calling thread until the command
//! is durable and applied, like the engine and the log store it drives (all synchronous over the
//! `rustegon-sim-api` file system). Callers in an async context run it on the I/O pool
//! (coding-standards.md §3.3 "no blocking in async"); deterministic simulation drives it
//! directly. A Raft implementation blocks the same way until its entry is committed and applied.
//!
//! **Group commit** (ADR-040). [`Replica::propose_unsynced`] applies a command without waiting
//! for its durability and [`Replica::sync_through`] waits for it later, so that the caller can
//! release its latches in between and several commands share one log sync. Until then the
//! command is visible to readers and may still be lost by a crash, together with everything
//! applied after it. The rule that keeps the guarantees of transaction-management.md §1:
//! **nothing computed from the replica's state may leave the node before
//! `sync_through(unsynced_index())` returned** ([`Replica::unsynced_index`]). The transaction
//! layer applies it; code that reads a replica directly must do the same.
//!
//! **Apply path** ([`apply_command`]): the command's operations and the new
//! [`RangeAppliedState`] go to the engine in one atomic batch — the invariant that makes log
//! replay after a crash exact (storage-engine.md §9).

mod applied;
mod codec;
mod command;

use std::time::Duration;

use bytes::Bytes;
use rustegon_common::{Error, ErrorCode};
use rustegon_storage::{LsmEngine, PreparedIngest, SeqNo, ingest::file_range, sst::SstReader};

pub use self::{
    applied::{
        APPLIED_STATE_ENCODED_LEN, APPLIED_STATE_FORMAT_VERSION, APPLIED_STATE_TAG,
        LOCAL_RANGE_ID_MARKER, RangeAppliedState,
    },
    command::{COMMAND_FORMAT_VERSION, COMMAND_FORMAT_VERSION_INGEST, IngestSst, ReplicaCommand},
};
use crate::{
    error::{MvccError, Result},
    gc::GcThreshold,
    hlc::Timestamp,
    read::{MvccReader, ReadOptions},
    write::MvccWriter,
};

/// Errors of a replica operation.
#[derive(Debug, thiserror::Error)]
pub enum ReplicaError {
    /// An MVCC or storage error (including corrupt commands or applied state).
    #[error(transparent)]
    Mvcc(#[from] MvccError),
    /// An error of the replicated log (the implementation converts it at this boundary).
    #[error("replica log: {0}")]
    Log(#[source] Error),
    /// A command was logged but could not be applied: the engine and the log may disagree until
    /// the replica is reopened, whose replay applies the logged command again.
    #[error("range {range_id}: replica unusable after a failed apply; reopen it")]
    Poisoned {
        /// Range of the replica.
        range_id: u64,
    },
    /// The replica does not lead its Raft group, or lost the leadership before the command
    /// committed (replication.md §2). Returned by a read fence or a refusal nothing was
    /// evaluated for, it is retryable on the leader. Returned by [`Replica::propose`] it means
    /// a leader change dropped or replaced a command that **was** logged: its outcome is
    /// unknown to the proposer (PD-611), a proposal refused before its log append is
    /// [`ReplicaError::Unproposed`] instead.
    #[error("range {range_id}: replica is not the leader (known leader: {leader:?})")]
    NotLeader {
        /// Range of the replica.
        range_id: u64,
        /// The leader's replica id, if this replica knows one.
        leader: Option<u64>,
    },
    /// [`Replica::propose`] refused the command **before anything was appended to the log**
    /// because the replica does not lead with its own term applied (yet), or no longer in the
    /// term it evaluated under (PD-610): the command provably never happened, so it is the
    /// retryable `RGN-3001` of [`ReplicaError::NotLeader`], never an unknown outcome. The
    /// transaction layer turns it into `NotLeader` before it leaves the evaluator.
    #[error(
        "range {range_id}: replica is not the leader (known leader: {leader:?}); nothing was proposed"
    )]
    Unproposed {
        /// Range of the replica.
        range_id: u64,
        /// The leader's replica id, if this replica knows one.
        leader: Option<u64>,
    },
}

impl ReplicaError {
    /// The catalog code the error maps to.
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Mvcc(e) => e.code(),
            Self::Log(e) => e.code(),
            Self::Poisoned { .. } => ErrorCode::Internal,
            Self::NotLeader { .. } | Self::Unproposed { .. } => ErrorCode::NotLeaseholder,
        }
    }

    /// Whether the replica refused a proposal before anything was logged
    /// ([`ReplicaError::Unproposed`]), and the [`ReplicaError::NotLeader`] it stands for.
    #[must_use]
    pub fn unproposed(&self) -> Option<Self> {
        match *self {
            Self::Unproposed { range_id, leader } => Some(Self::NotLeader { range_id, leader }),
            _ => None,
        }
    }

    /// Whether this is `RGN-3003`: the request named keys the range does not hold (any more),
    /// refused before anything was logged; retried after refreshing the routing (PD-545).
    #[must_use]
    pub fn is_range_mismatch(&self) -> bool {
        self.code() == ErrorCode::RangeKeyMismatch
    }
}

/// `RGN-3003` (retryable): range `range_id` does not hold meta1 ([`Replica::meta_scan`]).
#[must_use]
pub fn no_meta(range_id: u64) -> ReplicaError {
    ReplicaError::Log(
        Error::new(
            ErrorCode::RangeKeyMismatch,
            format!("range {range_id} does not hold the meta1 entries"),
        )
        .with_retryable(true),
    )
}

impl From<ReplicaError> for Error {
    fn from(err: ReplicaError) -> Self {
        match err {
            ReplicaError::Mvcc(e) => e.into(),
            ReplicaError::Log(e) => e,
            other @ (ReplicaError::Poisoned { .. }
            | ReplicaError::NotLeader { .. }
            | ReplicaError::Unproposed { .. }) => {
                Error::new(other.code(), other.to_string()).with_source(other)
            }
        }
    }
}

/// What a replica that may propose for its range proposes under ([`Replica::proposer_view`]):
/// per-range closed timestamps (replication.md §5, PD-578 (a), PD-580) keep an index of the
/// range's intents that is exact only while nobody else proposed and the range kept its span.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProposerView {
    /// The Raft term this replica leads in with its own term applied: within one term only
    /// this replica proposes, so the commands it saw succeed are every command of the term.
    pub term: u64,
    /// The generation of the range's applied descriptor (a split or merge raises it).
    pub generation: u64,
    /// First key of the range.
    pub start: Vec<u8>,
    /// End of the range (exclusive); empty: the end of the keyspace.
    pub end: Vec<u8>,
}

/// A closed timestamp proposed and not awaited yet ([`Replica::queue_closed`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueuedClosed {
    /// Index of its log entry.
    pub index: u64,
    /// Term it was proposed in.
    pub term: u64,
}

/// A range's replica as seen by the transaction layer (module docs).
///
/// Concurrency: implementations are `Sync`; proposals are serialised internally in log order.
/// Evaluation ([`Replica::writer`]) happens outside, under the key latches of the concurrency
/// manager, so the state a batch was evaluated against cannot change before it applies.
pub trait Replica: Send + Sync {
    /// The range this replica serves.
    fn range_id(&self) -> u64;

    /// The engine holding the range's data (shared by all ranges of the store).
    fn engine(&self) -> &LsmEngine;

    /// The store's MVCC GC threshold, if GC is enabled.
    fn gc_threshold(&self) -> Option<&GcThreshold>;

    /// The range's replicated GC floor (ADR-048 point 1), if the replica keeps one: reads and
    /// writes below it are refused like those below [`Self::gc_threshold`].
    fn gc_floor(&self) -> Option<&GcThreshold> {
        None
    }

    /// The closed timestamp this replica applied (replication.md §5): its state at or below
    /// it is final. `None` without closed timestamps (a single node, a range that published
    /// none yet).
    fn applied_closed(&self) -> Option<Timestamp> {
        None
    }

    /// Proposes `cmd` and blocks until it is committed (durable in the log) and applied to the
    /// engine together with the new applied state; returns that state. `Ok` is the
    /// acknowledgement: the command then survives any crash. On `Err` the command may or may not
    /// have been logged; if it was, it is applied at the latest by the replay of the next open
    /// (never partially).
    ///
    /// `deadline` is the request's deadline as a monotonic instant of the clock the store was
    /// opened with (`rustegon_sim_api::Clock::monotonic`; PD-301): a replica whose outcome
    /// depends on other nodes gives up waiting there and answers outcome unknown (`RGN-3002`,
    /// not retryable; a commit then answers `RGN-2006`). `None`: no deadline. A replica whose
    /// wait cannot hang (the single voter's own `fsync`) may ignore it.
    ///
    /// # Errors
    /// [`MvccError::InvalidArgument`] for a command that cannot be logged (nothing happened);
    /// [`ReplicaError::Log`] for log failures (and the outcome unknown at `deadline`); storage
    /// errors; [`ReplicaError::Poisoned`] once an apply failed (every later proposal fails until
    /// reopened); [`ReplicaError::Unproposed`] **only** for a refusal before the command was
    /// appended to the log (it never happened: retryable, PD-610), whereas
    /// [`ReplicaError::NotLeader`] here means a leader change dropped a logged command (outcome
    /// unknown, PD-611).
    fn propose(
        &self,
        cmd: ReplicaCommand,
        deadline: Option<Duration>,
    ) -> Result<RangeAppliedState, ReplicaError>;

    /// As [`Replica::propose`], but `Ok` does **not** promise durability: the command is applied
    /// and may become durable only with the next [`Replica::propose`] (which then makes every
    /// earlier deferred command durable with it, in order). A crash may lose it together with
    /// every command proposed after it, never a later command without it.
    ///
    /// Only for commands whose loss is harmless as long as nothing after them survived: the
    /// intents and record heartbeats of a transaction that has not committed (ADR-038). The
    /// default is a durable proposal.
    ///
    /// # Errors
    /// As [`Replica::propose`].
    fn propose_deferred(
        &self,
        cmd: ReplicaCommand,
        deadline: Option<Duration>,
    ) -> Result<RangeAppliedState, ReplicaError> {
        self.propose(cmd, deadline)
    }

    /// As [`Replica::propose`], but `Ok` does **not** promise durability: the command is applied
    /// (readers see it) and becomes durable with a later [`Replica::sync_through`] of its index
    /// (`applied_index` of the returned state), in log order with every command before it.
    /// Until then [`Replica::unsynced_index`] reports it, and a crash may lose it together with
    /// every command proposed after it, never a later command without it.
    ///
    /// Unlike a deferred command, this one matters to whoever saw it: the caller acknowledges
    /// it only after `sync_through` returned, and observers follow the rule of the module docs
    /// ("Group commit", ADR-040). The default is a durable proposal.
    ///
    /// # Errors
    /// As [`Replica::propose`].
    fn propose_unsynced(
        &self,
        cmd: ReplicaCommand,
        deadline: Option<Duration>,
    ) -> Result<RangeAppliedState, ReplicaError> {
        self.propose(cmd, deadline)
    }

    /// Blocks until the command applied at log index `index`, and every command before it, is
    /// durable. Returns at once when it already is. The default suits a replica whose
    /// proposals are all durable on return.
    ///
    /// # Errors
    /// [`ReplicaError::Log`] when the log cannot be written: `index` may or may not be durable,
    /// the log decides at the next open, and the replica is poisoned (the engine holds commands
    /// the log may lack); [`ReplicaError::Poisoned`] for an index that an earlier failure left
    /// undecided; [`MvccError::InvalidArgument`] for an index that was never applied.
    fn sync_through(&self, index: u64) -> Result<(), ReplicaError> {
        let _ = index;
        Ok(())
    }

    /// Waits, at most `limit`, until every voter of the range applied at least this replica's
    /// applied index as of the call (write concern `all`, consistency.md §3; PD-769): `true`
    /// once they did, `false` at the limit or when it cannot be known. Blocking. The default
    /// suits a replica that is the range's only voter.
    fn await_voters(&self, limit: std::time::Duration) -> bool {
        let _ = limit;
        true
    }

    /// The log index of the newest command that is applied and not durable yet, among those
    /// proposed with [`Replica::propose_unsynced`] or [`Replica::propose`]; `None` when there
    /// is none. Deferred commands ([`Replica::propose_deferred`]) do not count: nobody was
    /// promised them. Whoever read the replica's state waits for
    /// `sync_through(unsynced_index())` before its result leaves (module docs, "Group commit").
    ///
    /// The index is the one to wait for if it is read *after* the state was read: a command
    /// reports here before it becomes visible.
    fn unsynced_index(&self) -> Option<u64> {
        None
    }

    /// Waits, at most until `deadline` (as for [`Replica::propose`]), until no command whose
    /// proposer gave up at its own deadline may still be applied here (PD-830). Called under the
    /// range's latch before anything is evaluated: such a command was evaluated before, at lower
    /// timestamps, and applied after this evaluation it would change what was read. `false`: still
    /// undecided at the deadline. The default suits a replica whose proposals never end undecided.
    fn await_decided(&self, deadline: Option<Duration>) -> bool {
        let _ = deadline;
        true
    }

    /// The applied state of the last applied command (in memory, equal to the persisted one).
    fn applied_state(&self) -> RangeAppliedState;

    /// Index of the last applied log entry.
    fn applied_index(&self) -> u64 {
        self.applied_state().applied_index
    }

    /// Called by the range's only proposer when it starts evaluating a batch, under its write
    /// latch and before its first read. A replicated replica remembers whether, and in which
    /// leadership, the state it evaluates against is complete, and refuses the next proposal
    /// (`NotLeader`) if that no longer holds (replication.md §2 "Raft replica", PD-271).
    /// Returns the low-water mark the proposer must give its timestamp cache before it
    /// evaluates: the start of the lease it evaluates under (replication.md §4 "Timestamp
    /// cache"), below which another replica may have served reads this one knows nothing of.
    /// The default (one voter, no leader change) does nothing and returns [`Timestamp::MIN`].
    fn fence(&self) -> Timestamp {
        Timestamp::MIN
    }

    /// Called before every read at `read_ts` that must be linearizable, under the range's read
    /// latch: whether this replica may serve it now (replication.md §4 "Serving"). `Ok` is the
    /// low-water mark for the timestamp cache, as for [`Replica::fence`]. The default (one
    /// voter: its applied state is the range) always serves.
    ///
    /// # Errors
    /// [`ReplicaError::NotLeader`] (`RGN-3001`, retryable on the leaseholder) on a replica
    /// that holds no valid lease.
    fn read_fence(&self, read_ts: Timestamp) -> std::result::Result<Timestamp, ReplicaError> {
        let _ = read_ts;
        Ok(Timestamp::MIN)
    }

    /// Whether the range still holds the logical keys `[start, end)` (`end = None`: the key
    /// `start` alone) now, after a split or merge may have moved them (replication.md §2
    /// "Splits and merges", PD-545). Called by the transaction layer **after** it registered a
    /// read in the range's timestamp cache, and before it uses the result: a read that passes
    /// was registered before the range changed, so the cache that takes the keys over
    /// accounts for it. The default (a range that never splits) holds every key.
    ///
    /// # Errors
    /// `RGN-3003` (`RangeKeyMismatch`, retryable after refreshing the routing; detail
    /// `generation` = the range's descriptor generation) when a key is outside the range or
    /// the range is frozen for a merge.
    fn check_keys(
        &self,
        start: &[u8],
        end: Option<&[u8]>,
    ) -> std::result::Result<(), ReplicaError> {
        let _ = (start, end);
        Ok(())
    }

    /// Range addressing (distributed-architecture.md §3; PD-540 (d), PD-620): the meta1
    /// entries (encoded range descriptors) whose end is past `key`, at most `limit`, read from
    /// this replica's applied state. Only the replica of the range holding meta1 answers. The
    /// default (a store without range addressing) refuses.
    ///
    /// # Errors
    /// `RGN-3003` (retryable) on a replica of any other range; storage errors.
    fn meta_scan(
        &self,
        key: &[u8],
        limit: usize,
    ) -> std::result::Result<Vec<Vec<u8>>, ReplicaError> {
        let _ = (key, limit);
        Err(no_meta(self.range_id()))
    }

    /// Writes the meta1 update record `update` through this range's log (the range holding
    /// meta1; its leaseholder only) and waits, at most until `deadline` (as for
    /// [`Replica::propose`]), until it applied here. The default refuses.
    ///
    /// # Errors
    /// As [`Replica::meta_scan`]; [`ReplicaError::Unproposed`] on a replica without the
    /// lease (nothing logged); the errors of [`Replica::propose`].
    fn meta_put(
        &self,
        update: &[u8],
        deadline: Option<Duration>,
    ) -> std::result::Result<(), ReplicaError> {
        let _ = (update, deadline);
        Err(no_meta(self.range_id()))
    }

    /// Proposes `closed` as the range's closed timestamp for the other replicas (replication.md
    /// §5), without waiting for anything: the entry may leave with the next log write of the
    /// replica's store, so that the ranges of a node publish with one (PD-824 (b)).
    /// [`Replica::await_closed`] sees to it. `closed` must be a timestamp at or below which the
    /// range's only proposer can commit nothing any more, taken after its last
    /// [`Replica::fence`]. `None`: nothing to publish, a timestamp at or above it was published
    /// before. The default (one voter, nobody to tell) publishes nothing.
    ///
    /// # Errors
    /// [`ReplicaError::NotLeader`] on a replica that does not hold a lease it may publish
    /// under; the errors of [`Replica::propose`].
    ///
    /// `generation` is the descriptor generation of the [`Replica::proposer_view`] `closed` was
    /// computed under: nothing is published once the range split or merged since, or while a
    /// split or merge is in flight (a bound computed over the old span would be applied to the
    /// new one, PD-580).
    fn queue_closed(
        &self,
        closed: Timestamp,
        generation: u64,
    ) -> std::result::Result<Option<QueuedClosed>, ReplicaError> {
        let _ = (closed, generation);
        Ok(None)
    }

    /// Waits, at most until `deadline`, until this replica applied `queued`;
    /// [`Replica::applied_closed`] then tells its closed timestamp.
    ///
    /// # Errors
    /// The errors of [`Replica::propose`] after the append.
    fn await_closed(
        &self,
        queued: QueuedClosed,
        deadline: Option<Duration>,
    ) -> std::result::Result<(), ReplicaError> {
        let _ = (queued, deadline);
        Ok(())
    }

    /// The term, descriptor generation and span this replica proposes under now, `None` when
    /// it may not propose (it does not lead with its own term applied). The default is a
    /// single proposer over the whole keyspace that never splits (`LocalReplica`).
    fn proposer_view(&self) -> Option<ProposerView> {
        Some(ProposerView::default())
    }

    /// A writer that evaluates a batch against the current engine state (to be proposed).
    fn writer(&self) -> MvccWriter<'_> {
        MvccWriter::new(self.engine(), self.gc_threshold()).with_floor(self.gc_floor())
    }

    /// A reader of the replica's data. Each read pins an engine snapshot first, so it sees
    /// every command applied before it started and no part of any later one.
    fn reader(&self) -> MvccReader<'_> {
        MvccReader::new(self.engine(), self.gc_threshold()).with_floor(self.gc_floor())
    }

    /// The value of logical key `key` at `opts.read_ts` (see [`MvccReader::get`]).
    ///
    /// # Errors
    /// As [`MvccReader::get`].
    fn get(&self, key: &[u8], opts: &ReadOptions<'_>) -> Result<Option<Bytes>> {
        self.reader().get(key, opts)
    }
}

/// Reads the persisted applied state of `range_id` (the initial state when absent).
///
/// # Errors
/// Storage errors; [`MvccError::Corruption`] for an undecodable value or one of another range.
pub fn read_applied_state(engine: &LsmEngine, range_id: u64) -> Result<RangeAppliedState> {
    match engine.get(&RangeAppliedState::engine_key(range_id), None)? {
        None => Ok(RangeAppliedState::initial(range_id)),
        Some(bytes) => {
            let state = RangeAppliedState::decode(&bytes)?;
            if state.range_id != range_id {
                return Err(MvccError::Corruption(format!(
                    "applied state of range {range_id} names range {}",
                    state.range_id
                )));
            }
            Ok(state)
        }
    }
}

/// The sideloaded files of a store (bulk-import.md §4.1): where the SSTs named by the
/// `IngestSst` ops of command format v2 live, and how they are opened (with their DEK when the
/// store is encrypted at rest).
pub trait Sideload: Send + Sync {
    /// Opens the file of `op` for ingestion, after checking its length and BLAKE3 against the
    /// op (a mismatch is an error, which poisons the applying replica like any failed apply).
    ///
    /// # Errors
    /// [`MvccError::Corruption`] for a missing or mismatching file; storage and I/O errors.
    fn open(&self, op: &IngestSst) -> Result<SstReader>;
}

/// The apply path shared by every [`Replica`] implementation: applies committed entry
/// `(index, term)` holding `cmd` on top of `state`. The command's operations and the advanced
/// [`RangeAppliedState`] are written in **one** engine batch, so a crash keeps both or neither
/// (module docs). Returns the new state and the batch's last engine seqno (the caller keeps the
/// log entry until the engine's `flushed_seqno` reaches it).
///
/// # Errors
/// [`MvccError::InvalidArgument`] if `index` does not directly follow `state` (nothing is
/// written); storage errors (nothing is applied then).
pub fn apply_command(
    engine: &LsmEngine,
    state: &RangeAppliedState,
    index: u64,
    term: u64,
    cmd: ReplicaCommand,
) -> Result<(RangeAppliedState, SeqNo)> {
    apply_command_with(engine, None, state, index, term, cmd)
}

/// [`apply_command`] for a replica that has sideloaded files: the batch ops of `cmd`, then its
/// ingests (command format v2), then the advanced applied state.
///
/// The ingests are not atomic with the applied state (an ingest is its own MANIFEST edit): a
/// crash in between leaves the files ingested and the entry unapplied, and the replay applies
/// it again. That is harmless because an ingest is idempotent at the MVCC level (the same
/// version keys with the same values at a newer seqno), and the bulk import only ingests into
/// a span no reader or writer can reach until its publish transaction commits (bulk-import.md
/// §2). Without `sideload`, a command with ingests is refused before anything is written: a
/// replica that cannot apply op 6 (the Raft replica today) is poisoned by it deterministically.
///
/// # Errors
/// As [`apply_command`]; [`MvccError::InvalidArgument`] for ingests without `sideload` or a file
/// with a key outside its op's span (nothing written); the sideload's errors.
pub fn apply_command_with(
    engine: &LsmEngine,
    sideload: Option<&dyn Sideload>,
    state: &RangeAppliedState,
    index: u64,
    term: u64,
    cmd: ReplicaCommand,
) -> Result<(RangeAppliedState, SeqNo)> {
    let next = state.advance(index, term, cmd.ts)?;
    let readers = open_ingests(sideload, &cmd)?;
    if !cmd.batch.is_empty() && !readers.is_empty() {
        // Batch ops first (module docs of the command): never both in one command today.
        engine.write(&cmd.batch)?;
    }
    let mut batch = if readers.is_empty() {
        cmd.batch
    } else {
        engine.ingest_readers(&readers)?;
        rustegon_storage::WriteBatch::new()
    };
    // Last in the batch: no command operation can overwrite it (the key is range-local).
    batch.put(&RangeAppliedState::engine_key(next.range_id), next.encode());
    let seqno = engine.write(&batch)?;
    Ok((next, seqno))
}

/// The sideloaded files of `cmd`'s ingests, checked (length, BLAKE3, span) and open.
fn open_ingests(
    sideload: Option<&dyn Sideload>,
    cmd: &ReplicaCommand,
) -> Result<Vec<(String, SstReader)>> {
    let mut readers = Vec::with_capacity(cmd.ingests.len());
    if cmd.ingests.is_empty() {
        return Ok(readers);
    }
    let Some(sideload) = sideload else {
        return Err(MvccError::InvalidArgument(
            "this replica cannot apply sideloaded ingests (command format v2)".into(),
        ));
    };
    for op in &cmd.ingests {
        let reader = sideload.open(op)?;
        // A file with keys outside its declared span could overwrite live data.
        if let Some((lo, hi)) = file_range(&reader)?
            && (lo < op.span_start || hi >= op.span_end)
        {
            return Err(MvccError::InvalidArgument(
                "sideloaded file has keys outside its span".into(),
            ));
        }
        readers.push((format!("sideload {}", hex(&op.file_id)), reader));
    }
    Ok(readers)
}

/// The work of `cmd`'s ingests that has no visible effect, done **before** a proposer takes
/// its ordering lock (bulk import FR-BLK-002): the sideloaded files are checked (length,
/// BLAKE3, span) and copied into the store at a reserved seqno
/// ([`LsmEngine::prepare_ingest`]), while other proposals and writes go on.
/// [`apply_prepared_command`] then installs them in index order. `None` for a command without
/// ingests.
///
/// Only for ingests of the bulk import: their spans are unreachable until a later publish
/// commits (bulk-import.md §2), which is the precondition of `prepare_ingest`.
///
/// # Errors
/// As [`apply_command_with`] for the ingests (nothing applied; the files copied so far are
/// removed).
pub fn prepare_ingests(
    engine: &LsmEngine,
    sideload: Option<&dyn Sideload>,
    cmd: &ReplicaCommand,
) -> Result<Option<PreparedIngest>> {
    let readers = open_ingests(sideload, cmd)?;
    if readers.is_empty() {
        return Ok(None);
    }
    Ok(Some(engine.prepare_ingest(&readers)?))
}

/// [`apply_command_with`] for a command whose ingests were prepared by [`prepare_ingests`]:
/// the batch ops, the install of the prepared files (one MANIFEST edit), then the advanced
/// applied state, in that order, as [`apply_command_with`] does; a replay applies the same
/// command again through [`apply_command_with`].
///
/// # Errors
/// As [`apply_command_with`]; [`MvccError::InvalidArgument`] when `prepared` does not match
/// `cmd` (ingests without preparation, or the reverse). On error the prepared files are
/// removed unless a MANIFEST write may have named them.
pub fn apply_prepared_command(
    engine: &LsmEngine,
    state: &RangeAppliedState,
    index: u64,
    term: u64,
    cmd: ReplicaCommand,
    prepared: Option<PreparedIngest>,
) -> Result<(RangeAppliedState, SeqNo)> {
    let next = match state.advance(index, term, cmd.ts) {
        Ok(next) if prepared.is_some() != cmd.ingests.is_empty() => next,
        other => {
            if let Some(p) = prepared {
                engine.abort_ingest(p);
            }
            other?;
            return Err(MvccError::InvalidArgument(
                "the prepared ingest does not match the command".into(),
            ));
        }
    };
    let mut batch = cmd.batch;
    if let Some(p) = prepared {
        if !batch.is_empty() {
            // Batch ops first (module docs of the command): never both in one command today.
            if let Err(e) = engine.write(&batch) {
                engine.abort_ingest(p);
                return Err(e.into());
            }
        }
        engine.install_ingest(p)?;
        batch = rustegon_storage::WriteBatch::new();
    }
    // Last in the batch: no command operation can overwrite it (the key is range-local).
    batch.put(&RangeAppliedState::engine_key(next.range_id), next.encode());
    let seqno = engine.write(&batch)?;
    Ok((next, seqno))
}

/// Lowercase hex of `bytes` (sideloaded file names, `<hex(file_id)>.sst`).
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}
