// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! A transaction handle: lifecycle, liveness and limits, savepoints and restarts. Reads and
//! writes are in `ops`, waiting on intents in `wait`, commit and rollback in `commit`.
//!
//! # Lifecycle (specifications/transactions.md §3)
//! `Active` → `Committed` (commit) | `Aborted` (rollback, pushed, deadlock victim, limits) |
//! `RestartRequired` (a retryable conflict, `RGN-2001`: the intents stay as locks; only
//! [`Txn::restart`] — next epoch — or [`Txn::rollback`] are accepted) | `Unknown` (`RGN-2006`).
//! After `Aborted`, every operation returns `RGN-2002` with the reason; the first operation that
//! observes a deadlock, timeout or size abort returns `RGN-2005` / `RGN-2003` / `RGN-2004`.
//!
//! # Liveness (§7, §9)
//! Every operation — including each slice spent waiting for another transaction — is a
//! heartbeat of the in-memory state that pushers consult. A transaction idle for longer than
//! `txn.liveness_timeout` is aborted (`RGN-2002`, reason `timeout_pushed`), by a pusher or by
//! itself on its next operation; read-only transactions, which hold no intents, are exempt
//! (PD-049) and bounded by their maximum duration only. [`Txn::heartbeat`] additionally refreshes the heartbeat in the
//! persisted record at most every `txn.heartbeat_interval`, for recovery after a coordinator
//! crash.

mod buffer;
mod commit;
mod deadline;
pub(crate) use ops::unexpected;
mod ops;
pub(crate) mod parallel;
mod wait;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use rustegon_mvcc::{
    IntentResolution, SeqRange, Timestamp, TxnContext, TxnId, TxnRecord, TxnStatus as RecordStatus,
};

use crate::{
    config::{AccessMode, Isolation, TxnOptions},
    coordinator::Core,
    error::{AbortReason, Result, TxnError},
    eval::{RangeRequest, RangeResponse},
    range::Range,
    read_set::ReadSet,
    registry::{Status, TxnShared},
    uncertainty::Uncertainty,
};

pub use deadline::CommitDeadline;

/// Bit position of the restart count in a bumped priority (§5.3: `restart_count << 24`).
const RESTART_SHIFT: u32 = 24;
/// Largest restart count representable below the class bits (6 bits).
const MAX_RESTART_BUMP: u32 = 63;
/// Random low bits of a bumped priority (§5.3 `random_bits`).
const RANDOM_MASK: u32 = (1 << RESTART_SHIFT) - 1;

/// Keys of one range.
type RangeKeys = (Range, Vec<Vec<u8>>);

/// Where the handle is in its lifecycle (module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Active,
    RestartRequired,
    Committed(Timestamp),
    Aborted(AbortReason),
    Unknown,
}

/// A node-wide check run before each write of a transaction (ADR-049 point 7): it may read
/// through the transaction (e.g. [`Txn::leased_get`], which bounds the commit by the lease
/// of what it read) and refuse the write with [`TxnError::Refused`].
pub trait WriteFence: Send + Sync {
    /// `Ok` when `txn` may write `key`.
    ///
    /// # Errors
    /// The refusal, or the error of a read it made.
    fn check(&self, txn: &mut Txn, key: &[u8]) -> Result<()>;
}

/// An interactive transaction (crate docs): reads, scans and writes may span the coordinator's
/// ranges (writes in more than one range commit with parallel commit). Not `Sync`: one thread
/// drives it.
/// Dropping an unfinished transaction rolls it back.
// Independent per-transaction switches, each set by its own call: not a state machine.
#[allow(clippy::struct_excessive_bools)]
pub struct Txn {
    core: Arc<Core>,
    shared: Arc<TxnShared>,
    options: TxnOptions,
    /// Read timestamp of the current epoch (READ COMMITTED: of the transaction's start; each
    /// statement reads at a fresh one).
    read_ts: Timestamp,
    epoch: u32,
    /// Sequence number of the last write; writes use 1, 2, … (0 = before any write).
    seq: u32,
    /// Sequence ranges rolled back by savepoints (sorted, disjoint).
    ignored: Vec<SeqRange>,
    savepoints: Vec<(String, u32)>,
    /// First written key: the transaction record lives there (§3), in the anchor's range.
    anchor: Option<Vec<u8>>,
    /// Every key holding (or possibly holding) one of its intents, any epoch. Its participants
    /// (ranges) are found by routing these keys at use ([`Txn::writes_by_range`], PD-460).
    writes: BTreeSet<Vec<u8>>,
    write_bytes: u64,
    /// Writes are kept in `buffer` until something needs them in their ranges (`buffer.rs`).
    buffering: bool,
    /// The writes not sent yet.
    buffer: BTreeMap<Vec<u8>, buffer::Buffered>,
    /// A leaseholder of an older version refused a command of several writes.
    one_by_one: bool,
    /// Refresh spans (SERIALIZABLE only).
    reads: ReadSet,
    started: Duration,
    limit: Duration,
    heartbeat_persisted: Duration,
    restarts: u32,
    phase: Phase,
    /// Reads may come from this replica's applied state when it holds no lease
    /// ([`Txn::allow_local_reads`]).
    local_reads: bool,
    /// The node's write fence does not apply ([`Txn::bypass_write_fence`]).
    bypass_fence: bool,
    /// A read was served without a lease: the transaction saw a possibly stale state and must
    /// not commit writes (replication.md §4 "Local reads").
    unfenced: bool,
    /// Reads at a timestamp chosen by the caller ([`Txn::read_at`], PD-767): each range is
    /// served by this node's replica when its applied closed timestamp covers the read, else
    /// by the leaseholder at the same timestamp.
    stale_reads: bool,
    /// The uncertainty interval of its reads (`crate::uncertainty`), from its start; kept
    /// across restarts (READ COMMITTED statements take their own).
    uncertainty: Uncertainty,
    /// Commit deadlines of the schema leases it acts under (ADR-046; [`Txn::add_commit_deadline`]).
    deadlines: Vec<Arc<CommitDeadline>>,
}

impl fmt::Debug for Txn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Txn")
            .field("id", &self.shared.id)
            .field("isolation", &self.options.isolation)
            .field("read_ts", &self.read_ts)
            .field("epoch", &self.epoch)
            .field("phase", &self.phase)
            .finish_non_exhaustive()
    }
}

impl Txn {
    pub(crate) fn new(
        core: Arc<Core>,
        shared: Arc<TxnShared>,
        options: TxnOptions,
        restarts: u32,
    ) -> Self {
        let started = core.now();
        let limit = options.timeout.map_or(core.config.max_duration, |t| {
            t.min(core.config.max_duration)
        });
        let uncertainty = Uncertainty::new(shared.start_ts, core.config.max_clock_offset);
        Self {
            read_ts: shared.start_ts,
            core,
            shared,
            options,
            epoch: 0,
            seq: 0,
            ignored: Vec::new(),
            savepoints: Vec::new(),
            anchor: None,
            writes: BTreeSet::new(),
            write_bytes: 0,
            buffering: false,
            buffer: BTreeMap::new(),
            one_by_one: false,
            reads: ReadSet::default(),
            started,
            limit,
            heartbeat_persisted: started,
            restarts,
            phase: Phase::Active,
            local_reads: false,
            bypass_fence: false,
            unfenced: false,
            stale_reads: false,
            uncertainty,
            deadlines: Vec::new(),
        }
    }

    /// Lets this transaction read from the replica's applied state when the replica holds no
    /// lease, instead of failing with `RGN-3001`: what it reads may then be stale (anything
    /// acknowledged elsewhere since may be missing), so it is for internal reads that accept
    /// that, such as checking a session on a follower. A transaction that read this way
    /// refuses to commit writes (`RGN-3001`): the leaseholder alone decides what a write is
    /// based on (replication.md §4 "Local reads", PD-362).
    pub fn allow_local_reads(&mut self) {
        self.local_reads = true;
    }

    /// Makes this read-only transaction read at `ts` instead of its start, before its first
    /// read: the `follower`, `bounded_staleness`, `session` and `snapshot` levels
    /// (consistency.md §2, §5; PD-767). A range whose replica on this node applied a closed
    /// timestamp at or above `ts` is read there (its state at `ts` is final, replication.md §5),
    /// with or without a lease; any other range is read by its leaseholder at `ts`, which
    /// registers the read in its timestamp cache, so the reads of all ranges form one snapshot.
    /// No uncertainty interval: the caller chose a past timestamp, so a version above it is not
    /// one the read must see.
    ///
    /// # Errors
    /// `RGN-1001` for a read-write transaction (consistency.md §5: they read at the leaseholder).
    pub fn read_at(&mut self, ts: Timestamp) -> Result<()> {
        if self.options.access != AccessMode::ReadOnly {
            return Err(TxnError::InvalidArgument(
                "only a read-only transaction may read at a chosen timestamp".into(),
            ));
        }
        self.read_ts = ts;
        // Read-only: it commits (is serialized) at what it read, not at its start.
        {
            let mut st = self.shared.lock();
            st.write_ts = ts;
            st.read_ts = ts;
        }
        self.uncertainty = Uncertainty::new(ts, std::time::Duration::ZERO);
        self.stale_reads = true;
        Ok(())
    }

    /// Bounds this transaction's commit timestamp by `cell` (ADR-046 point 2): a read-write
    /// commit at or above the cell's value when the commit timestamp is fixed is refused as a
    /// restartable conflict, before anything is proposed.
    pub fn add_commit_deadline(&mut self, cell: Arc<CommitDeadline>) {
        if !self.deadlines.iter().any(|d| Arc::ptr_eq(d, &cell)) {
            self.deadlines.push(cell);
        }
    }

    /// The schema lease cache, when this transaction may use it for `key` (ADR-046 point 2 (a)):
    /// installed, covering `key`, and nothing written under its prefixes by this transaction.
    fn leases_for(&self, key: &[u8]) -> Option<Arc<crate::schema_lease::SchemaLeaseCache>> {
        let cache = self.core.schema.get()?;
        (cache.covers(key) && !cache.prefixes().iter().any(|p| self.wrote_under(p)))
            .then(|| Arc::clone(cache))
    }

    /// Reads `key` through the schema lease cache when allowed (module docs of
    /// [`crate::schema_lease`]): a usable cached value bounds this transaction's commit by its
    /// cell and is not added to the read set; otherwise a read in the transaction, which fills
    /// the cache at the read timestamp.
    ///
    /// # Errors
    /// As [`Txn::get`].
    pub fn leased_get(&mut self, key: &[u8]) -> Result<Option<Bytes>> {
        let Some(cache) = self.leases_for(key) else {
            return self.get(key);
        };
        if let Some((value, cell)) = cache.lookup_get(key, self.read_ts) {
            self.add_commit_deadline(cell);
            return Ok(value);
        }
        let value = self.get(key)?;
        cache.fill_get(key, value.clone(), self.read_ts);
        Ok(value)
    }

    /// Scans every key starting with `prefix` through the schema lease cache when allowed, as
    /// [`Txn::leased_get`]; `end` is the first key past the prefix.
    ///
    /// # Errors
    /// As [`Txn::scan`].
    pub fn leased_scan(&mut self, prefix: &[u8], end: &[u8]) -> Result<Vec<(Vec<u8>, Bytes)>> {
        let Some(cache) = self.leases_for(prefix) else {
            return self.scan(prefix, end, usize::MAX);
        };
        if let Some((rows, cell)) = cache.lookup_scan(prefix, self.read_ts) {
            self.add_commit_deadline(cell);
            return Ok(rows);
        }
        let rows = self.scan(prefix, end, usize::MAX)?;
        cache.fill_scan(prefix, rows.clone(), self.read_ts);
        Ok(rows)
    }

    /// Whether this transaction wrote a key starting with `prefix`.
    #[must_use]
    pub fn wrote_under(&self, prefix: &[u8]) -> bool {
        if self.buffered_under(prefix) {
            return true;
        }
        self.writes
            .range(prefix.to_vec()..)
            .next()
            .is_some_and(|k| k.starts_with(prefix))
    }

    /// The keys this transaction wrote under any of `prefixes`.
    pub(crate) fn written_under(&self, prefixes: &[Vec<u8>]) -> Vec<Vec<u8>> {
        prefixes
            .iter()
            .flat_map(|p| {
                self.writes
                    .range(p.clone()..)
                    .take_while(move |k| k.starts_with(p))
                    .cloned()
            })
            .collect()
    }

    /// Why `commit_ts` may not be used, if a deadline forbids it (ADR-046 point 2).
    pub(crate) fn past_deadline(&self, commit_ts: Timestamp) -> Option<String> {
        self.deadlines
            .iter()
            .map(|d| d.get())
            .find(|d| commit_ts >= *d)
            .map(|d| format!("schema lease: commit timestamp {commit_ts:?} is not below the descriptor deadline {d:?}"))
    }

    /// Transaction id.
    #[must_use]
    pub fn id(&self) -> TxnId {
        self.shared.id
    }

    /// The live state other threads see (`crate::registry`).
    #[must_use]
    pub fn live(&self) -> &Arc<TxnShared> {
        &self.shared
    }

    /// Isolation level.
    #[must_use]
    pub fn isolation(&self) -> Isolation {
        self.options.isolation
    }

    /// Read timestamp of the current epoch.
    #[must_use]
    pub fn read_ts(&self) -> Timestamp {
        self.read_ts
    }

    /// Current provisional commit timestamp (pushed by conflicts).
    #[must_use]
    pub fn write_ts(&self) -> Timestamp {
        self.shared.lock().write_ts.max(self.read_ts)
    }

    /// Current epoch (incremented by [`Txn::restart`]).
    #[must_use]
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Current numeric priority (§5.3).
    #[must_use]
    pub fn priority(&self) -> u32 {
        self.shared.lock().priority
    }

    /// Whether operations are accepted (not finished, no restart pending).
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.phase == Phase::Active
    }

    /// The commit timestamp, once committed.
    #[must_use]
    pub fn commit_ts(&self) -> Option<Timestamp> {
        match self.phase {
            Phase::Committed(ts) => Some(ts),
            _ => None,
        }
    }

    /// Time left before the transaction expires unless it runs another operation or
    /// heartbeat: the smaller of what remains of its maximum duration and, for a read-write
    /// transaction, of `txn.liveness_timeout` since its last sign of life (module docs). Zero
    /// once expired or finished. Interactive clients use it to schedule heartbeats.
    #[must_use]
    pub fn expires_in(&self) -> Duration {
        if !matches!(self.phase, Phase::Active | Phase::RestartRequired) {
            return Duration::ZERO;
        }
        let now = self.core.now();
        let left = (self.started + self.limit).saturating_sub(now);
        if !self.idle_abort_applies() {
            return left;
        }
        let last = self.shared.lock().last_heartbeat;
        left.min((last + self.core.config.liveness_timeout).saturating_sub(now))
    }

    /// Why the next operation will fail as aborted, without running one (and so without
    /// counting as a sign of life): the reason of an abort decided locally or by another
    /// transaction (push, deadlock victim), or an expiry (maximum duration, idleness) not yet
    /// observed. `None` while the transaction is usable or after it committed.
    #[must_use]
    pub fn pending_abort(&self) -> Option<AbortReason> {
        match self.phase {
            Phase::Aborted(reason) => return Some(reason),
            Phase::Active | Phase::RestartRequired => {}
            Phase::Committed(_) | Phase::Unknown => return None,
        }
        let now = self.core.now();
        if now.saturating_sub(self.started) > self.limit {
            return Some(AbortReason::MaxDuration);
        }
        let st = self.shared.lock();
        match st.status {
            Status::Aborted(reason) => Some(reason),
            Status::Pending
                if self.idle_abort_applies()
                    && now.saturating_sub(st.last_heartbeat)
                        > self.core.config.liveness_timeout =>
            {
                Some(AbortReason::TimeoutPushed)
            }
            _ => None,
        }
    }

    /// Whether idleness aborts the transaction (`txn.liveness_timeout`, §5.1, §7). The idle
    /// abort exists so that the intents (locks) of a vanished client or coordinator are
    /// released: a **read-only** transaction never holds intents and nobody waits for it, so
    /// it is bounded by its maximum duration only (PD-049; server-side cursors keep such a
    /// transaction open between `GetMore` calls without heartbeats).
    fn idle_abort_applies(&self) -> bool {
        self.options.access == AccessMode::ReadWrite
    }

    /// Records a sign of life (module docs) and, at most every `txn.heartbeat_interval`,
    /// persists it in the transaction record.
    ///
    /// # Errors
    /// As any operation when the transaction is no longer active; replica errors.
    pub fn heartbeat(&mut self) -> Result<()> {
        self.check_active()?;
        let now = self.core.now();
        let Some(anchor) = self.anchor.clone() else {
            return Ok(());
        };
        if now.saturating_sub(self.heartbeat_persisted) < self.core.config.heartbeat_interval {
            return Ok(());
        }
        let range = self.core.range_for(&anchor)?;
        if self.shared.lock().status != Status::Pending {
            return Ok(());
        }
        crate::fault::hit("txn.heartbeat.before_persist", self.core.config.fault_node)?;
        // The range writes it only over the transaction's PENDING record, re-read under its
        // latch: an ABORTED record (a pusher on another node found it expired, PD-553) is
        // final.
        let req = RangeRequest::PutRecord {
            anchor,
            txn_id: self.shared.id,
            record: self.record(RecordStatus::Pending),
            durable: false,
        };
        match self.core.eval(&range, &req)? {
            RangeResponse::Done => {}
            // A lost heartbeat only matters after a crash, where the transaction is gone anyway.
            RangeResponse::ProposeFailed(e) => return Err(TxnError::Replica(e)),
            RangeResponse::RecordGone(_) => {
                self.aborted_by_record();
                return self.check_active();
            }
            other => return Err(ops::unexpected(&other)),
        }
        self.heartbeat_persisted = now;
        Ok(())
    }

    /// Sets savepoint `name` at the current sequence number (§10). A name may be reused; the
    /// newest savepoint of that name wins.
    ///
    /// # Errors
    /// As any operation when the transaction is no longer active.
    pub fn savepoint(&mut self, name: &str) -> Result<()> {
        self.check_active()?;
        self.savepoints.push((name.to_owned(), self.seq));
        Ok(())
    }

    /// Rolls back every write made after savepoint `name` (their sequence numbers join
    /// `ignored_seq_ranges`, §10); the savepoint itself remains. Rolled-back writes stay intents
    /// (locks) but are invisible to the transaction and never committed.
    ///
    /// # Errors
    /// [`TxnError::InvalidArgument`] for an unknown savepoint; as any operation when the
    /// transaction is no longer active.
    pub fn rollback_to_savepoint(&mut self, name: &str) -> Result<()> {
        self.check_active()?;
        let index = self.savepoint_index(name)?;
        let since = self.savepoints[index].1;
        self.drop_buffered_since(since);
        if self.seq > since {
            add_ignored(
                &mut self.ignored,
                SeqRange {
                    start: since + 1,
                    end: self.seq,
                },
            );
        }
        self.savepoints.truncate(index + 1);
        Ok(())
    }

    /// Releases savepoint `name` and every later one; their writes stay.
    ///
    /// # Errors
    /// [`TxnError::InvalidArgument`] for an unknown savepoint; as any operation when the
    /// transaction is no longer active.
    pub fn release_savepoint(&mut self, name: &str) -> Result<()> {
        self.check_active()?;
        let index = self.savepoint_index(name)?;
        self.savepoints.truncate(index);
        Ok(())
    }

    fn savepoint_index(&self, name: &str) -> Result<usize> {
        self.savepoints
            .iter()
            .rposition(|(n, _)| n == name)
            .ok_or_else(|| TxnError::InvalidArgument(format!("no savepoint named {name:?}")))
    }

    /// Restarts the transaction in its next epoch (§3, §5.3): a new read timestamp at least its
    /// pushed write timestamp, no reads, no savepoints, a raised priority. Its intents stay as
    /// locks and are overwritten or discarded by the new epoch (older-epoch intents never
    /// commit).
    ///
    /// # Errors
    /// The abort error if the transaction was aborted meanwhile;
    /// [`TxnError::InvalidArgument`] after commit.
    pub fn restart(&mut self) -> Result<()> {
        match self.phase {
            Phase::Active | Phase::RestartRequired => {}
            Phase::Aborted(reason) => return Err(TxnError::Aborted { reason }),
            Phase::Committed(_) | Phase::Unknown => {
                return Err(TxnError::InvalidArgument(
                    "restart of a finished transaction".into(),
                ));
            }
        }
        self.phase = Phase::Active;
        self.check_active()?;
        let (priority, restarts) = self.bumped_priority();
        let now = self.core.hlc.now();
        let epoch = self
            .epoch
            .checked_add(1)
            .ok_or_else(|| TxnError::Internal("transaction epoch overflow".into()))?;
        {
            let mut st = self.shared.lock();
            st.epoch = epoch;
            st.priority = st.priority.max(priority);
            st.write_ts = st.write_ts.max(now);
            self.read_ts = st.write_ts;
            st.read_ts = self.read_ts;
        }
        self.epoch = epoch;
        self.restarts = restarts;
        self.reads.clear();
        self.buffer.clear();
        // The new epoch runs its statements again and takes their leases again.
        self.deadlines.clear();
        self.savepoints.clear();
        self.ignored.clear();
        self.write_bytes = self.writes.iter().map(|k| k.len() as u64).sum();
        Ok(())
    }

    /// The priority after one more restart and the new restart count (§5.3:
    /// `max(priority, random_bits | restart_count << 24)`, under the class bits).
    pub(crate) fn bumped_priority(&self) -> (u32, u32) {
        let restarts = self.restarts.saturating_add(1);
        let random =
            u32::try_from(self.core.rng.next_u64() & u64::from(RANDOM_MASK)).unwrap_or(RANDOM_MASK);
        let bump = self.options.priority.base()
            | (restarts.min(MAX_RESTART_BUMP) << RESTART_SHIFT)
            | random;
        (self.priority().max(bump), restarts)
    }

    /// Checks that the transaction may run an operation and records the heartbeat: phase,
    /// maximum duration, abort by others, idleness (module docs).
    fn check_active(&mut self) -> Result<()> {
        match self.phase {
            Phase::Active => {}
            Phase::RestartRequired => {
                return Err(TxnError::Conflict(
                    "the transaction must be restarted or rolled back".into(),
                ));
            }
            Phase::Aborted(reason) => return Err(TxnError::Aborted { reason }),
            Phase::Committed(_) => {
                return Err(TxnError::InvalidArgument(
                    "the transaction is already committed".into(),
                ));
            }
            Phase::Unknown => {
                return Err(TxnError::InvalidArgument(
                    "the transaction's commit outcome is unknown".into(),
                ));
            }
        }
        let now = self.core.now();
        if now.saturating_sub(self.started) > self.limit {
            return Err(self.abort(AbortReason::MaxDuration));
        }
        let idle_abort = self.idle_abort_applies();
        let aborted = {
            let mut st = self.shared.lock();
            match st.status {
                Status::Aborted(reason) => Some(reason),
                Status::Pending
                    if idle_abort
                        && now.saturating_sub(st.last_heartbeat)
                            > self.core.config.liveness_timeout =>
                {
                    self.shared
                        .set_status(&mut st, Status::Aborted(AbortReason::TimeoutPushed));
                    Some(AbortReason::TimeoutPushed)
                }
                _ => {
                    st.last_heartbeat = now;
                    None
                }
            }
        };
        match aborted {
            Some(reason) => Err(self.abort(reason)),
            None => Ok(()),
        }
    }

    /// Lets this transaction write where the node's write fence refuses user writes: only for
    /// the system writers it fences others out for (the XDC applier, ADR-049 point 7).
    pub fn bypass_write_fence(&mut self) {
        self.bypass_fence = true;
    }

    /// Runs the node's write fence for `key` (ADR-049 point 7).
    pub(crate) fn check_fence(&mut self, key: &[u8]) -> Result<()> {
        if self.bypass_fence {
            return Ok(());
        }
        let Some(fence) = self.core.fence.get().cloned() else {
            return Ok(());
        };
        fence.check(self, key)
    }

    fn check_writable(&self) -> Result<()> {
        match self.options.access {
            AccessMode::ReadWrite => Ok(()),
            AccessMode::ReadOnly => Err(TxnError::InvalidArgument(
                "write in a read-only transaction".into(),
            )),
        }
    }

    /// Aborts (cleaning up) and returns the error the operation that observed it reports.
    fn abort(&mut self, reason: AbortReason) -> TxnError {
        let reason = self.finish_aborted(reason);
        match reason {
            AbortReason::MaxDuration => TxnError::Timeout { limit: self.limit },
            AbortReason::Deadlock => TxnError::Deadlock,
            reason => TxnError::Aborted { reason },
        }
    }

    /// Marks the transaction aborted (keeping the reason of an abort decided by someone else),
    /// removes its intents and record in one command, and unregisters it. Must not be called
    /// under the range latch. If the cleanup fails the transaction stays registered as
    /// aborted, so whoever meets its intents resolves them at once.
    fn finish_aborted(&mut self, reason: AbortReason) -> AbortReason {
        let reason = {
            let mut st = self.shared.lock();
            if let Status::Aborted(existing) = st.status {
                existing
            } else {
                self.shared.set_status(&mut st, Status::Aborted(reason));
                reason
            }
        };
        self.phase = Phase::Aborted(reason);
        self.buffer.clear();
        self.core.stats.aborted(reason);
        match self.remove_own_intents() {
            Ok(()) => self.core.registry.remove(&self.shared.id),
            Err(e) => {
                tracing::warn!(error = %e, "transaction cleanup failed; intents resolved lazily");
                self.leave();
            }
        }
        reason
    }

    /// Leaves the transaction in the registry unfinished ([`crate::registry::SharedState::left`]).
    pub(super) fn leave(&self) {
        let anchor = self.anchor.clone().unwrap_or_default();
        self.shared.lock().left = Some((anchor, self.core.now()));
    }

    /// Removes the intents, one command per range, and the record with the anchor range's
    /// command, which goes last. Any order is safe — an intent without a record, or a `PENDING`
    /// record left alone, both end as aborted (`conflict.rs`) — but the record outliving every
    /// other intent is the order parallel commit keeps too (`parallel.rs`).
    fn remove_own_intents(&mut self) -> Result<()> {
        if self.writes.is_empty() {
            return Ok(());
        }
        let anchor_range = match &self.anchor {
            Some(anchor) => Some(self.core.range_for(anchor)?.range_id()),
            None => None,
        };
        let mut groups = self.writes_by_range()?;
        groups.sort_by_key(|(range, _)| Some(range.range_id()) == anchor_range);
        let abort = IntentResolution::Abort {
            txn_id: self.shared.id,
        };
        let node = self.core.config.fault_node;
        for (range, keys) in groups {
            crate::fault::hit("txn.rollback.before_range", node)?;
            let delete_record = if Some(range.range_id()) == anchor_range {
                self.anchor.clone()
            } else {
                None
            };
            let req = RangeRequest::Resolve {
                keys: keys.clone(),
                resolution: abort.clone(),
                delete_record,
            };
            match self.core.eval(&range, &req)? {
                RangeResponse::Done => {}
                other => return Err(ops::unexpected(&other)),
            }
            for key in &keys {
                self.writes.remove(key);
            }
            crate::fault::hit("txn.rollback.after_range", node)?;
        }
        Ok(())
    }

    /// Write concern `all` (consistency.md §3 "Write concern `all` as implemented", PD-769):
    /// after a commit, waits until every voter of every range the transaction wrote applied its
    /// entries there, `limit` in all (one `AwaitVoters` per range, each with what is left).
    /// `true` once they did; `false` past the limit, on any error (an older leaseholder refuses
    /// the request), or before a commit. A read-only transaction has nothing to wait for.
    #[must_use]
    pub fn await_voters(&self, limit: Duration) -> bool {
        if !matches!(self.phase, Phase::Committed(_)) {
            return false;
        }
        let deadline = self.core.now().saturating_add(limit);
        let Ok(groups) = self.writes_by_range() else {
            return false;
        };
        groups.iter().all(|(range, _)| {
            let left = deadline.saturating_sub(self.core.now());
            let limit_ms = u32::try_from(left.as_millis()).unwrap_or(u32::MAX);
            matches!(
                self.core
                    .eval(range, &RangeRequest::AwaitVoters { limit_ms }),
                Ok(RangeResponse::Present(true))
            )
        })
    }

    /// The write set grouped by the range holding each key now (the transaction's write
    /// participants), in range id order.
    fn writes_by_range(&self) -> Result<Vec<RangeKeys>> {
        let mut groups: BTreeMap<u64, RangeKeys> = BTreeMap::new();
        for key in &self.writes {
            let range = self.core.range_for(key)?;
            groups
                .entry(range.range_id())
                .or_insert_with(|| (range, Vec::new()))
                .1
                .push(key.clone());
        }
        Ok(groups.into_values().collect())
    }

    /// On a coordinator that routes ranges to other nodes, persists the heartbeat before an
    /// operation (at most every `txn.heartbeat_interval`, [`Txn::heartbeat`]): pushers on other
    /// nodes judge this transaction by its record, which would otherwise look expired after
    /// `txn.liveness_timeout` however busy it is (PD-563). A failed write of it only matters
    /// after a crash; an abort it reports is returned.
    fn keep_record_fresh(&mut self) -> Result<()> {
        if !self.core.remote_capable {
            return Ok(());
        }
        match self.heartbeat() {
            Err(
                e @ (TxnError::Deadlock
                | TxnError::Aborted { .. }
                | TxnError::Timeout { .. }
                | TxnError::Conflict(_)
                | TxnError::InvalidArgument(_)),
            ) => Err(e),
            Err(e) => {
                tracing::debug!(txn = ?self.shared.id, error = %e, "record heartbeat");
                Ok(())
            }
            Ok(()) => Ok(()),
        }
    }

    /// Its record says it is no longer running (`ABORTED` by a pusher on another node that
    /// found it expired, PD-553): the registry follows, so the next check aborts and cleans up.
    fn aborted_by_record(&self) {
        let mut st = self.shared.lock();
        if !matches!(st.status, Status::Aborted(_)) {
            self.shared
                .set_status(&mut st, Status::Aborted(AbortReason::TimeoutPushed));
        }
    }

    fn finish_committed(&mut self, commit_ts: Timestamp) {
        self.phase = Phase::Committed(commit_ts);
        self.core.stats.committed();
        self.core.registry.remove(&self.shared.id);
    }

    /// The reader context of the transaction at its current sequence number.
    fn ctx(&self) -> TxnContext {
        TxnContext {
            txn_id: self.shared.id,
            epoch: self.epoch,
            seq: self.seq,
            ignored_seq_ranges: self.ignored.clone(),
        }
    }

    /// The transaction record in `status` with the current timestamps.
    fn record(&self, status: RecordStatus) -> TxnRecord {
        let (write_ts, priority) = {
            let st = self.shared.lock();
            (st.write_ts.max(self.read_ts), st.priority)
        };
        TxnRecord {
            status,
            write_ts,
            read_ts: self.read_ts,
            priority,
            heartbeat_ts: self.core.hlc.now(),
            in_flight_writes: Vec::new(),
            lock_spans: Vec::new(),
            epoch: 0,
            ignored_seq_ranges: Vec::new(),
        }
    }
}

impl Drop for Txn {
    fn drop(&mut self) {
        if matches!(self.phase, Phase::Active | Phase::RestartRequired) {
            self.finish_aborted(AbortReason::Rollback);
        }
    }
}

/// Adds `range` to the sorted, disjoint `ranges`, merging overlapping and adjacent ones (the
/// `ignored_seq_ranges` invariant of `TxnMeta`).
fn add_ignored(ranges: &mut Vec<SeqRange>, range: SeqRange) {
    ranges.push(range);
    ranges.sort_unstable();
    let mut merged: Vec<SeqRange> = Vec::with_capacity(ranges.len());
    for r in ranges.drain(..) {
        match merged.last_mut() {
            Some(last) if r.start <= last.end.saturating_add(1) => last.end = last.end.max(r.end),
            _ => merged.push(r),
        }
    }
    *ranges = merged;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignored_ranges_stay_sorted_and_disjoint() {
        let mut r = Vec::new();
        add_ignored(&mut r, SeqRange { start: 5, end: 6 });
        add_ignored(&mut r, SeqRange { start: 2, end: 3 });
        assert_eq!(
            r,
            [SeqRange { start: 2, end: 3 }, SeqRange { start: 5, end: 6 }]
        );
        add_ignored(&mut r, SeqRange { start: 4, end: 4 });
        assert_eq!(r, [SeqRange { start: 2, end: 6 }]);
        add_ignored(&mut r, SeqRange { start: 3, end: 9 });
        assert_eq!(r, [SeqRange { start: 2, end: 9 }]);
    }
}
