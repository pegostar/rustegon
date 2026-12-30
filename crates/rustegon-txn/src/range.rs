// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Range-scoped evaluation (transaction-management.md §13 "M6: range-scoped evaluation",
//! PD-441, PD-444) and per-key routing to the leaseholder (§13.5, lane GW, PD-550…PD-552).
//!
//! - **[`RangeEvaluator`]**: the in-memory concurrency state of one local range — its
//!   [`Replica`], the range latch, the timestamp cache (with its low-water mark) and the wait
//!   queues. Everything that evaluates a request against a range's state goes through it, so
//!   two ranges never share a latch or a cache.
//! - **[`RangeHandle`]**: how the coordinator reaches a range: it sends one [`RangeRequest`]
//!   per step (`crate::eval`). A [`RangeEvaluator`] evaluates it in place; a [`RoutedRange`]
//!   evaluates it on its local evaluator while this node holds the range's lease and otherwise
//!   sends it, encoded (`crate::wire`), to the leaseholder through a [`RangeTransport`].
//! - **[`RangeRouter`]**: key → handle, span → handles with their sub-spans in key order.
//!   Defined here so that `rustegon-txn` keeps depending on `rustegon-mvcc` only; the cluster's
//!   descriptor-backed router implements it outside (PD-444). [`SingleRange`] is the one-range
//!   router of `TxnCoordinator::new`; [`StaticRouter`] cuts the keyspace at fixed split keys
//!   (tests, simulator, a pre-split store).
//!
//! Routing happens at use: the transaction keeps its write set and read set as keys and spans
//! and routes them again each time it acts on them (resolution, refresh, cleanup), so the
//! range that holds a key *now* is the one acting on it (PD-460).

use std::{
    fmt,
    sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard},
    time::Duration,
};

use rustegon_common::{Error, ErrorCode};
use rustegon_mvcc::{
    Hlc, MvccWriter, RangeAppliedState, Replica, ReplicaCommand, ReplicaError, Timestamp,
};
use rustegon_sim_api::Clock;

mod closed;

use crate::{
    config::TxnConfig,
    deadlock::{WaitEdge, WaitStates},
    error::{Result, TxnError},
    eval::{RangeRequest, RangeResponse},
    latch::{Exclusive, Latch, Shared},
    lock_table::LockTable,
    ts_cache::TsCache,
    wire,
};

/// The concurrency state of one local range (module docs). One evaluator per replica: the
/// latch and the timestamp cache are the range's, and a second evaluator over the same replica
/// would let a writer slip under a read the first one registered.
pub struct RangeEvaluator {
    replica: Arc<dyn Replica>,
    /// The node's HLC (the coordinator's): proposals take their command timestamp from it.
    hlc: Arc<Hlc>,
    /// Range latch (crate docs, "Latching"): shared for reads, exclusive for evaluating and
    /// proposing a write batch.
    latch: Latch,
    ts_cache: Mutex<TsCache>,
    pub(crate) locks: LockTable,
    /// Wait states of the transactions anchored here (distributed deadlock probes,
    /// `crate::deadlock`).
    waits: WaitStates,
    /// The load served here (the split queue's input, `crate::load`).
    load: crate::load::RangeLoad,
    /// The range's intents, for its closed timestamps (`closed`, PD-581). Taken only under the
    /// exclusive latch (leaf lock).
    intents: Mutex<closed::IntentIndex>,
}

impl fmt::Debug for RangeEvaluator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RangeEvaluator")
            .field("range_id", &self.replica.range_id())
            .finish_non_exhaustive()
    }
}

impl RangeEvaluator {
    /// An evaluator over `replica`. `hlc` must be the HLC of the coordinator that uses it. The
    /// timestamp cache starts with its low-water mark at the HLC's current time: reads served
    /// before (e.g. before a restart, whose HLC recovery puts every new timestamp above them)
    /// are covered by it (transaction-management.md §8).
    #[must_use]
    pub fn new(replica: Arc<dyn Replica>, hlc: Arc<Hlc>, ts_cache_capacity: usize) -> Self {
        // Also what keeps a merged range's former right keys above the right range's closed
        // timestamp after a restart (`rustegon-cluster` `merge_floor`, PD-582): the HLC was
        // recovered above the merge's applied `max_ts` before any evaluator exists.
        let ts_cache = TsCache::new(hlc.now(), ts_cache_capacity);
        Self {
            replica,
            hlc,
            latch: Latch::default(),
            ts_cache: Mutex::new(ts_cache),
            locks: LockTable::default(),
            waits: WaitStates::default(),
            load: crate::load::RangeLoad::default(),
            intents: Mutex::new(closed::IntentIndex::default()),
        }
    }

    fn intent_index(&self) -> MutexGuard<'_, closed::IntentIndex> {
        // Every index update completes before the guard drops: poison carries no information.
        self.intents.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The load this evaluator served (`crate::load`).
    #[must_use]
    pub fn load(&self) -> &crate::load::RangeLoad {
        &self.load
    }

    /// The replica the evaluator serves.
    #[must_use]
    pub fn replica(&self) -> &Arc<dyn Replica> {
        &self.replica
    }

    /// The range id.
    #[must_use]
    pub fn range_id(&self) -> u64 {
        self.replica.range_id()
    }

    /// The HLC proposals take their timestamps from (the node's).
    #[must_use]
    pub fn hlc(&self) -> &Arc<Hlc> {
        &self.hlc
    }

    /// The wait states of the transactions anchored in this range (`crate::deadlock`).
    #[must_use]
    pub fn wait_states(&self) -> &WaitStates {
        &self.waits
    }

    /// Publishes `waiter`'s wait-for edge, stamped with this range's HLC wall time: the edge
    /// ages on the clock of the range that keeps it, whichever node published it.
    pub(crate) fn publish_wait(&self, waiter: rustegon_mvcc::TxnId, edge: WaitEdge) {
        self.waits.publish(waiter, edge, self.hlc.now().wall);
    }

    /// `waiter`'s edge if published within `ttl` (one probe hop, `crate::deadlock`).
    pub(crate) fn wait_edge(
        &self,
        waiter: &rustegon_mvcc::TxnId,
        ttl: std::time::Duration,
    ) -> Option<WaitEdge> {
        self.waits.edge(waiter, self.hlc.now().wall, ttl)
    }

    /// Raises the timestamp cache's low-water mark (e.g. to a lease transfer timestamp, §8).
    pub fn raise_ts_cache_low_water(&self, ts: Timestamp) {
        self.ts_cache().raise_low_water(ts);
    }

    /// Whether the range still holds `[start, end)` (`end = None`: the key `start`)
    /// ([`Replica::check_keys`]): called after a read registered in the timestamp cache, before
    /// its result is used (transaction-management.md §13.6, PD-545).
    ///
    /// # Errors
    /// `RGN-3003` (retryable after the routing refreshed) when a split or merge moved the keys,
    /// or the range is frozen for a merge.
    pub(crate) fn check_keys(&self, start: &[u8], end: Option<&[u8]>) -> Result<()> {
        self.replica.check_keys(start, end).map_err(TxnError::from)
    }

    /// Runs `f` under the range's exclusive latch: nothing is evaluated on the range
    /// meanwhile. For a split or merge of the range proposed from this node (lane ST,
    /// `RaftStore::split_range`): the evaluations it would cut in two finish first, those
    /// after it meet the new bounds (`RGN-3003` and a retry on the new range).
    pub fn exclusive<T>(&self, f: impl FnOnce() -> T) -> T {
        // Without a deadline the latch is always got: the caller runs `f` or never returns.
        let _latch = self.latch.write(None);
        self.replica.await_decided(None);
        f()
    }

    /// The closed timestamp this replica applied (replication.md §5): its state at or below it
    /// is final. `None` without closed timestamps.
    pub(crate) fn applied_closed(&self) -> Option<Timestamp> {
        self.replica.applied_closed()
    }

    /// Takes the range latch for a read at `read_ts`, once the replica may serve it
    /// ([`Replica::read_fence`]: `RGN-3001` on a replica without a valid lease). With `local`
    /// a replica without a lease serves the read from its applied state instead (replication.md
    /// §4 "Local reads"). Returns the start of the lease the read is served under, `None` for
    /// an unfenced local read (the uncertainty interval needs it, `crate::uncertainty`).
    pub(crate) fn read_latch(
        &self,
        read_ts: Timestamp,
        local: bool,
    ) -> Result<(Shared<'_>, Option<Timestamp>), ReplicaError> {
        // A wait for a write's proposal is not busy time (`crate::load`, PD-711).
        let guard = crate::load::waiting(|| self.latch.read(self.latch_until()))
            .ok_or_else(|| self.latch_timeout())?;
        self.await_decided()?;
        match self.replica.read_fence(read_ts) {
            Ok(low_water) => {
                // Reads the previous leaseholder served are below the lease start
                // (replication.md §4).
                self.ts_cache().raise_low_water(low_water);
                Ok((guard, Some(low_water)))
            }
            Err(ReplicaError::NotLeader { .. }) if local => Ok((guard, None)),
            Err(e) => Err(e),
        }
    }

    /// Under a latch just taken: nothing is evaluated while a command that gave its latch back at
    /// its deadline may still be applied ([`Replica::await_decided`], PD-830).
    fn await_decided(&self) -> Result<(), ReplicaError> {
        crate::load::waiting(|| {
            self.replica
                .await_decided(crate::settle::request_deadline())
        })
        .then_some(())
        .ok_or_else(|| self.latch_timeout())
    }

    /// Until when this thread's request may wait for the latch: its deadline (PD-797), as
    /// for its own proposals (PD-301). A writer holds the latch while its proposal waits for a
    /// majority, and one without a deadline (an internal job) on a leader cut off from its
    /// peers holds it for the replica's whole wait limit. `None`: no deadline.
    fn latch_until(&self) -> Option<(&dyn Clock, Duration)> {
        crate::settle::request_deadline().map(|at| (self.hlc.clock(), at))
    }

    /// The request's deadline passed before it got the latch: nothing was evaluated.
    fn latch_timeout(&self) -> ReplicaError {
        ReplicaError::Log(
            Error::new(
                ErrorCode::Unavailable,
                format!(
                    "range {}: another write was still waiting for its replicas at the \
                     request's deadline; nothing was done",
                    self.replica.range_id()
                ),
            )
            .with_detail("reason", "range_busy")
            .with_retryable(true),
        )
    }

    /// Takes the range latch for evaluating and proposing a write batch; an error (nothing
    /// evaluated) when the request's deadline passes first.
    pub(crate) fn write_latch(&self) -> Result<Exclusive<'_>, ReplicaError> {
        Ok(self.write_latch_floor()?.0)
    }

    /// [`Self::write_latch`], with the start of the lease it evaluates under
    /// ([`Replica::fence`]): nothing may be written at or below it (replication.md §4, §5).
    pub(crate) fn write_latch_floor(&self) -> Result<(Exclusive<'_>, Timestamp), ReplicaError> {
        let guard = crate::load::waiting(|| self.latch.write(self.latch_until()))
            .ok_or_else(|| self.latch_timeout())?;
        self.await_decided()?;
        // Everything evaluated under this latch is proposed against the leadership and the
        // lease seen now; no write may land below a read the previous leaseholder served.
        let low_water = self.replica.fence();
        self.ts_cache().raise_low_water(low_water);
        Ok((guard, low_water))
    }

    /// The timestamp cache (leaf lock).
    pub(crate) fn ts_cache(&self) -> MutexGuard<'_, TsCache> {
        // Every cache operation completes its update before returning: poison is harmless.
        self.ts_cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Proposes the batch of `writer` (a no-op for an empty batch). Must be called under the
    /// write latch: the batch was evaluated against the state the latch protects.
    pub(crate) fn propose(
        &self,
        writer: MvccWriter<'_>,
    ) -> Result<Option<RangeAppliedState>, ReplicaError> {
        self.propose_with(writer, |cmd| {
            self.replica.propose(cmd, crate::settle::request_deadline())
        })
    }

    /// Proposes `writer`'s batch with `send` (a no-op for an empty batch) and keeps the intent
    /// index in step with what was proposed (`closed`, PD-581). Under the write latch.
    fn propose_with(
        &self,
        writer: MvccWriter<'_>,
        send: impl FnOnce(ReplicaCommand) -> Result<RangeAppliedState, ReplicaError>,
    ) -> Result<Option<RangeAppliedState>, ReplicaError> {
        if writer.is_empty() {
            return Ok(None);
        }
        let batch = writer.into_batch();
        // Read only while the index is kept: it changes only under this latch.
        let delta = self
            .intent_index()
            .is_tracking()
            .then(|| rustegon_mvcc::intents::intents_of(&batch));
        let command = ReplicaCommand::new(self.hlc.now(), batch);
        // Replication is a wait, not the range's CPU (`crate::load`, PD-711).
        let result = crate::load::waiting(|| send(command));
        if let Some(delta) = delta {
            self.intent_index()
                .note_proposed(delta, result.as_ref().map(|_| ()));
        }
        result.map(Some)
    }

    /// As [`Self::propose`] without its log sync ([`Replica::propose_unsynced`], ADR-040): for
    /// the commands that decide a transaction (its commit, a fast-path write). The caller
    /// releases the latch and acknowledges only after [`Replica::sync_through`] of the
    /// returned state's index.
    pub(crate) fn propose_unsynced(
        &self,
        writer: MvccWriter<'_>,
    ) -> Result<Option<RangeAppliedState>, ReplicaError> {
        self.propose_with(writer, |cmd| {
            self.replica
                .propose_unsynced(cmd, crate::settle::request_deadline())
        })
    }

    /// As [`Self::propose`] without waiting for durability ([`Replica::propose_deferred`],
    /// ADR-038). Only for the intents and the PENDING record of a transaction that has not
    /// committed: its commit, or any other durable proposal, makes them durable first.
    pub(crate) fn propose_deferred(
        &self,
        writer: MvccWriter<'_>,
    ) -> Result<Option<RangeAppliedState>, ReplicaError> {
        self.propose_with(writer, |cmd| {
            self.replica
                .propose_deferred(cmd, crate::settle::request_deadline())
        })
    }
}

/// How the coordinator reaches one range (module docs). Implementations evaluate each request
/// exactly once on the node holding the range's lease, or report an error without having
/// evaluated it — except a lost remote request, reported as
/// [`TxnError::CommitOutcomeUnknown`] (it may have been evaluated).
pub trait RangeHandle: Send + Sync + fmt::Debug {
    /// The range id.
    fn range_id(&self) -> u64;

    /// Evaluates `req` (module docs). `config` is the coordinator's; a remote leaseholder uses
    /// its own.
    ///
    /// # Errors
    /// As [`RangeEvaluator::evaluate`]; routing and transport errors (`RGN-3001` with the
    /// leader when no leaseholder answered, `RGN-3003` for a stale route).
    fn eval(&self, req: &RangeRequest, config: &TxnConfig) -> Result<RangeResponse>;

    /// This node's evaluator of the range, if this node has a replica of it: node-wide
    /// operations (closing timestamps, the timestamp cache low-water mark) and durability
    /// waits act on it.
    fn local(&self) -> Option<&Arc<RangeEvaluator>>;

    /// The wait queues of this node's transactions on the range's keys (best-effort FIFO per
    /// key, crate docs "Wait queues"; queues are per coordinator node).
    fn locks(&self) -> &LockTable;

    /// Whether the next request would be evaluated in this process, under its latch: a
    /// read-modify-write then runs atomically under one latch (`Txn::update`, PD-552).
    fn evaluates_locally(&self) -> bool {
        false
    }

    /// Whether the range may be evaluated by another node (a routed handle): transactions of
    /// such a coordinator may meet pushers on other nodes, which judge them by their persisted
    /// record (PD-563).
    fn may_be_remote(&self) -> bool {
        false
    }
}

/// A shared handle (routers hold `Arc`s).
pub type Range = Arc<dyn RangeHandle>;

/// A local evaluator as a handle (what [`SingleRange::local`] and [`StaticRouter::new`]
/// hold): every request is evaluated in place.
#[derive(Debug)]
pub struct LocalRange(pub Arc<RangeEvaluator>);

impl RangeHandle for LocalRange {
    fn range_id(&self) -> u64 {
        self.0.range_id()
    }

    fn eval(&self, req: &RangeRequest, config: &TxnConfig) -> Result<RangeResponse> {
        self.0.evaluate(req, config)
    }

    fn local(&self) -> Option<&Arc<RangeEvaluator>> {
        Some(&self.0)
    }

    fn locks(&self) -> &LockTable {
        &self.0.locks
    }

    fn evaluates_locally(&self) -> bool {
        true
    }
}

/// One range's part of a span (`[start, end)` within the range).
#[derive(Debug, Clone)]
pub struct RangeSpan {
    /// The range holding the part.
    pub range: Range,
    /// First key of the part.
    pub start: Vec<u8>,
    /// Exclusive end of the part.
    pub end: Vec<u8>,
}

/// Finds the range handle of a key or span (module docs, PD-444).
pub trait RangeRouter: Send + Sync {
    /// The range holding `key`.
    ///
    /// # Errors
    /// `RGN-3003` (or the implementation's routing error) for a key no known range holds.
    fn range_for(&self, key: &[u8]) -> Result<Range>;

    /// The parts of `[start, end)`, one per range, in key order; they cover the span exactly.
    /// An empty span (`start >= end`) yields the range of `start` with that span.
    ///
    /// # Errors
    /// As [`Self::range_for`].
    fn ranges_for_span(&self, start: &[u8], end: &[u8]) -> Result<Vec<RangeSpan>>;

    /// Every range, in key order (node-wide operations act on the [`RangeHandle::local`]
    /// evaluators; orphan lookups ask every range).
    fn ranges(&self) -> Vec<Range>;
}

/// The router of a coordinator over one replica: every key is in its range.
#[derive(Debug)]
pub struct SingleRange(pub Range);

impl SingleRange {
    /// The router over one local evaluator.
    #[must_use]
    pub fn local(range: Arc<RangeEvaluator>) -> Self {
        Self(Arc::new(LocalRange(range)))
    }
}

impl RangeRouter for SingleRange {
    fn range_for(&self, _key: &[u8]) -> Result<Range> {
        Ok(Arc::clone(&self.0))
    }

    fn ranges_for_span(&self, start: &[u8], end: &[u8]) -> Result<Vec<RangeSpan>> {
        Ok(vec![RangeSpan {
            range: Arc::clone(&self.0),
            start: start.to_vec(),
            end: end.to_vec(),
        }])
    }

    fn ranges(&self) -> Vec<Range> {
        vec![Arc::clone(&self.0)]
    }
}

/// A router over ranges cut at fixed split keys: range `i` holds `[start_i, start_{i+1})`, the
/// first starts at the empty key and the last reaches the end of the keyspace.
#[derive(Debug)]
pub struct StaticRouter {
    ranges: Vec<(Vec<u8>, Range)>,
}

impl StaticRouter {
    /// A router over local evaluators, given as `(start key, evaluator)`.
    ///
    /// # Errors
    /// [`TxnError::InvalidArgument`] unless the list is non-empty, starts at the empty key and
    /// has strictly increasing start keys.
    pub fn new(ranges: Vec<(Vec<u8>, Arc<RangeEvaluator>)>) -> Result<Self> {
        Self::with_handles(
            ranges
                .into_iter()
                .map(|(start, r)| (start, Arc::new(LocalRange(r)) as Range))
                .collect(),
        )
    }

    /// A router over any handles (e.g. [`RoutedRange`]s), as [`Self::new`].
    ///
    /// # Errors
    /// As [`Self::new`].
    pub fn with_handles(ranges: Vec<(Vec<u8>, Range)>) -> Result<Self> {
        let ordered = ranges.windows(2).all(|w| w[0].0 < w[1].0);
        if !ordered || ranges.first().is_none_or(|(start, _)| !start.is_empty()) {
            return Err(TxnError::InvalidArgument(
                "ranges must start at the empty key with strictly increasing start keys".into(),
            ));
        }
        Ok(Self { ranges })
    }

    /// Index of the range holding `key` (the last one starting at or before it).
    fn index(&self, key: &[u8]) -> usize {
        // The first range starts at the empty key, so at least one start is <= key.
        self.ranges
            .partition_point(|(start, _)| start.as_slice() <= key)
            .saturating_sub(1)
    }
}

impl RangeRouter for StaticRouter {
    fn range_for(&self, key: &[u8]) -> Result<Range> {
        Ok(Arc::clone(&self.ranges[self.index(key)].1))
    }

    fn ranges_for_span(&self, start: &[u8], end: &[u8]) -> Result<Vec<RangeSpan>> {
        let mut parts = Vec::new();
        let mut i = self.index(start);
        let mut from = start.to_vec();
        loop {
            let next = self.ranges.get(i + 1).map(|(s, _)| s.as_slice());
            match next {
                Some(next) if next < end => {
                    parts.push(RangeSpan {
                        range: Arc::clone(&self.ranges[i].1),
                        start: from,
                        end: next.to_vec(),
                    });
                    from = next.to_vec();
                    i += 1;
                }
                _ => {
                    parts.push(RangeSpan {
                        range: Arc::clone(&self.ranges[i].1),
                        start: from,
                        end: end.to_vec(),
                    });
                    return Ok(parts);
                }
            }
        }
    }

    fn ranges(&self) -> Vec<Range> {
        self.ranges.iter().map(|(_, r)| Arc::clone(r)).collect()
    }
}

/// Why a [`RangeTransport::send`] failed.
#[derive(Debug)]
pub enum SendError {
    /// The request never left this node (no connection to the leaseholder, no leaseholder
    /// known): nothing was evaluated. `RGN-3001`, with the `leader` detail when one is known.
    NotSent(Error),
    /// The request may have been evaluated, its answer is lost (`RGN-3002`).
    Lost(Error),
}

/// Carries encoded range requests to the node holding a range's lease (implemented over the
/// peer tunnels in `rustegond`, in memory in tests). Blocking: called from the coordinator's
/// thread, never from an async task.
pub trait RangeTransport: Send + Sync {
    /// Whether this node holds `range_id`'s lease now: its requests are evaluated here.
    fn serves(&self, range_id: u64) -> bool;

    /// Sends `request` (`crate::wire`, request frame v1) to the leaseholder of `range_id` and
    /// returns its response frame. `deadline`: what is left of the request's deadline.
    ///
    /// # Errors
    /// [`SendError`].
    fn send(
        &self,
        range_id: u64,
        request: Vec<u8>,
        deadline: Option<Duration>,
    ) -> std::result::Result<Vec<u8>, SendError>;

    /// Whether this node holds a replica of `range_id` (PD-623): a range without one is
    /// reached only through [`Self::send`], its handle offers no local evaluator
    /// ([`RangeHandle::local`] is `None`). Default: every range is local.
    fn holds(&self, range_id: u64) -> bool {
        let _ = range_id;
        true
    }

    /// The leaseholder refused a request of `range_id` before evaluating it (`RGN-3001` with
    /// its `leader` detail, `RGN-3003` with the range's `generation`): the next
    /// [`Self::send`] should route by it. Must not block.
    fn refused(&self, range_id: u64, error: &Error) {
        let _ = (range_id, error);
    }

    /// After a refusal of `range_id` that named no leader (a lease in transit, PD-751): blocks
    /// at most `slice` and returns whether the caller should keep waiting, `true` while this
    /// node still knows no leader of the range. Default: no wait, `false`.
    fn pause(&self, range_id: u64, slice: Duration) -> bool {
        let _ = (range_id, slice);
        false
    }
}

/// Attempts of one request through a [`RoutedRange`]: the first, then two after refusals (a
/// lease that just moved: the refusal names the new holder). Each attempt reaches one node,
/// which evaluates or refuses and never forwards (one hop). A refusal naming no leader is not
/// counted here but in [`NO_LEADER_ATTEMPTS`] (PD-751).
pub const ROUTED_ATTEMPTS: u32 = 3;

/// Attempts after a refusal that names no leader (PD-751), each after a
/// [`RangeTransport::pause`] of at most [`NO_LEADER_PAUSE`], on top of [`ROUTED_ATTEMPTS`].
pub const NO_LEADER_ATTEMPTS: u32 = 10;

/// Longest [`RangeTransport::pause`] before an attempt after a refusal that names no leader.
pub const NO_LEADER_PAUSE: Duration = Duration::from_millis(100);

/// Most [`RangeTransport::pause`] calls within one [`NO_LEADER_PAUSE`].
const PAUSE_TURNS: u32 = 64;

/// A range evaluated where its lease is (module docs; PD-550): on this node's evaluator while
/// [`RangeTransport::serves`], else on the leaseholder through the transport. Refusals before
/// evaluation (`RGN-3001`, `RGN-3003`) are reported to the transport and retried, at most
/// [`ROUTED_ATTEMPTS`] times, plus [`NO_LEADER_ATTEMPTS`] after a pause for refusals naming no
/// leader (PD-751), and never past the request's deadline.
pub struct RoutedRange {
    local: Arc<RangeEvaluator>,
    transport: Arc<dyn RangeTransport>,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for RoutedRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoutedRange")
            .field("range_id", &self.local.range_id())
            .finish_non_exhaustive()
    }
}

impl RoutedRange {
    /// A handle over this node's evaluator `local` of the range (created with the
    /// coordinator's HLC), routing through `transport`; `clock` is the store's (request
    /// deadlines are instants of it).
    #[must_use]
    pub fn new(
        local: Arc<RangeEvaluator>,
        transport: Arc<dyn RangeTransport>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            local,
            transport,
            clock,
        }
    }

    fn remote(&self, req: &RangeRequest, config: &TxnConfig) -> Result<RangeResponse> {
        let range_id = self.local.range_id();
        let deadline = crate::settle::request_deadline();
        let mut last = None;
        // Sends refused by a node naming the holder (rerouted at once), and refusals naming no
        // leader (paused on first): a lease in transit between its old holder and a new leader
        // that has not won its election yet (PD-751).
        let (mut rerouted, mut leaderless) = (0, 0);
        while rerouted < ROUTED_ATTEMPTS {
            let left = deadline.map(|d| d.saturating_sub(self.clock.monotonic()));
            if left == Some(Duration::ZERO) {
                break;
            }
            if (rerouted, leaderless) != (0, 0) && self.transport.serves(range_id) {
                // The lease came here meanwhile.
                match self.local.evaluate(req, config) {
                    // Not yet: the right range of a split holds its lease here before its
                    // replica leads, and nothing was evaluated (PD-823). It is a refusal naming
                    // no leader like any other: paused, counted, tried again; returned as it
                    // is, this node-internal refusal reached the client.
                    Err(TxnError::Replica(ReplicaError::NotLeader { .. })) => {
                        let e = Error::new(
                            ErrorCode::NotLeaseholder,
                            format!(
                                "range {range_id}: the lease is here, the replica does not lead yet"
                            ),
                        )
                        // Without it the error names range 0 once it is a `NotLeader` again.
                        .with_detail("range_id", range_id.to_string());
                        self.after_refusal(range_id, &e, left, &mut rerouted, &mut leaderless);
                        last = Some(e);
                        continue;
                    }
                    other => return other,
                }
            }
            let frame = wire::encode_request(
                range_id,
                self.local.hlc().now(),
                left,
                &req.clone().for_remote(),
            );
            let answer = match self.transport.send(range_id, frame, left) {
                Ok(answer) => answer,
                Err(SendError::NotSent(e)) => {
                    self.transport.refused(range_id, &e);
                    self.after_refusal(range_id, &e, left, &mut rerouted, &mut leaderless);
                    last = Some(e);
                    continue;
                }
                Err(SendError::Lost(e)) => {
                    return Err(TxnError::CommitOutcomeUnknown(ReplicaError::Log(e)));
                }
            };
            let (clock, outcome) = wire::decode_response(&answer).map_err(|e| {
                TxnError::CommitOutcomeUnknown(ReplicaError::Log(Error::new(
                    ErrorCode::Internal,
                    format!("undecodable range response: {e}"),
                )))
            })?;
            // The leaseholder's clock reading: what this node evaluates next is ordered after
            // everything the leaseholder answered (HLC received-timestamp rule, §2).
            self.local.hlc().update(clock);
            match outcome {
                Ok(response) => return Ok(response),
                // The range no longer holds the keys (a split or merge, PD-545): another node
                // cannot help, the coordinator's router must refresh (`txn::ops::rerouted`).
                Err(e) if e.code() == ErrorCode::RangeKeyMismatch => {
                    self.transport.refused(range_id, &e);
                    return Err(wire::txn_error(e));
                }
                Err(e) if is_refusal(&e) => {
                    self.transport.refused(range_id, &e);
                    self.after_refusal(range_id, &e, left, &mut rerouted, &mut leaderless);
                    last = Some(e);
                }
                Err(e) => return Err(wire::txn_error(e)),
            }
        }
        Err(wire::txn_error(last.unwrap_or_else(|| {
            Error::new(
                ErrorCode::DeadlineExceeded,
                format!("range {range_id}: request deadline passed before routing"),
            )
        })))
    }
}

impl RoutedRange {
    /// Counts a refusal of `range_id`: one naming no leader pauses (at most [`NO_LEADER_PAUSE`]
    /// and what is `left` of the deadline) and is not a rerouted attempt, up to
    /// [`NO_LEADER_ATTEMPTS`] times; any other is one of the [`ROUTED_ATTEMPTS`].
    fn after_refusal(
        &self,
        range_id: u64,
        e: &Error,
        left: Option<Duration>,
        rerouted: &mut u32,
        leaderless: &mut u32,
    ) {
        let names_leader = e.details().contains_key("leader");
        if e.code() == ErrorCode::NotLeaseholder
            && !names_leader
            && *leaderless < NO_LEADER_ATTEMPTS
        {
            *leaderless += 1;
            let slice = left.map_or(NO_LEADER_PAUSE, |l| l.min(NO_LEADER_PAUSE));
            let until = self.clock.monotonic().saturating_add(slice);
            // Bounded also in turns: a simulated clock may not move while this thread waits.
            for _ in 0..PAUSE_TURNS {
                let now = self.clock.monotonic();
                if now >= until || !self.transport.pause(range_id, until.saturating_sub(now)) {
                    break;
                }
            }
        } else {
            *rerouted += 1;
        }
    }
}

/// A refusal the leaseholder answers before evaluating anything: routing is stale.
fn is_refusal(e: &Error) -> bool {
    matches!(
        e.code(),
        ErrorCode::NotLeaseholder | ErrorCode::RangeKeyMismatch
    )
}

impl RangeHandle for RoutedRange {
    fn range_id(&self) -> u64 {
        self.local.range_id()
    }

    fn eval(&self, req: &RangeRequest, config: &TxnConfig) -> Result<RangeResponse> {
        if self.transport.serves(self.local.range_id()) {
            match self.local.evaluate(req, config) {
                // The lease moved between the check and the fence: nothing was evaluated
                // (fences refuse before any work; a failed proposal is a response), so the
                // request goes to the new holder.
                Err(TxnError::Replica(ReplicaError::NotLeader { .. })) => {}
                other => return other,
            }
        }
        // A read allowed to be served from the applied state (replication.md §4 "Local
        // reads") still goes to the leaseholder while one answers: it is then fenced, and the
        // transaction may write afterwards (a session check followed by the session write, as
        // when the whole call ran on the leaseholder, PD-555). Only when no leaseholder
        // answers is it served from this node's applied state, unfenced.
        let local_read = matches!(req, RangeRequest::Get(r) | RangeRequest::Scan(r) if r.local);
        match self.remote(req, config) {
            Err(TxnError::Replica(ReplicaError::NotLeader { .. })) if local_read => {
                self.local.evaluate(req, config)
            }
            other => other,
        }
    }

    fn local(&self) -> Option<&Arc<RangeEvaluator>> {
        // A remote-only handle (PD-623): no local replica, nothing to settle, sync or close
        // here. The evaluator stays with the handle (one per range id and node, `DynamicRouter`)
        // for when a replica comes here.
        self.transport
            .holds(self.local.range_id())
            .then_some(&self.local)
    }

    fn locks(&self) -> &LockTable {
        &self.local.locks
    }

    fn evaluates_locally(&self) -> bool {
        self.transport.serves(self.local.range_id())
    }

    fn may_be_remote(&self) -> bool {
        true
    }
}

/// The ranges a [`DynamicRouter`] routes over, as they are now (transaction-management.md
/// §13.6, PD-545): implemented over a store whose ranges split and merge (the cluster's
/// `RaftStore`, by whoever builds the coordinator and knows how its replicas wait and how its
/// requests reach other nodes).
pub trait RangeLayout: Send + Sync {
    /// A number that changes whenever the ranges change (`RaftStore::layout_version`).
    fn version(&self) -> u64;

    /// The ranges, as `(range id, start key)`, in key order, the first at the empty key.
    ///
    /// # Errors
    /// The implementation's errors reading the layout.
    fn ranges(&self) -> Result<Vec<(u64, Vec<u8>)>>;

    /// This node's replica of `range_id`.
    ///
    /// # Errors
    /// The implementation's errors (a range no longer held: `RGN-3003`).
    fn replica(&self, range_id: u64) -> Result<Arc<dyn Replica>>;

    /// The handle requests of a range go through, over this node's evaluator `local`: the
    /// evaluator itself ([`LocalRange`], the default) or a [`RoutedRange`] reaching the
    /// leaseholder elsewhere.
    fn handle(&self, local: Arc<RangeEvaluator>) -> Range {
        Arc::new(LocalRange(local))
    }
}

/// A router whose ranges change at runtime (splits and merges; transaction-management.md
/// §13.6, PD-545). Every routing call first compares the layout's version with the one it
/// routes by and, when it moved, rebuilds its table: an evaluator (and its handle) is kept
/// for every range id still there (its latch, timestamp cache, wait queues and wait states),
/// a new one is made for a new range.
///
/// **Timestamp caches across a change.** A write evaluated by the evaluator that now holds a
/// key must not land at or below a read another evaluator served on that key before the
/// change. So a new evaluator, and a kept one whose range grew (a merge), raise their
/// low-water mark to the largest read the evaluators that held their keys registered over
/// them (and the HLC). Why that read is complete: a read registers in its cache, then checks
/// with its replica that the range still holds the key ([`Replica::check_keys`]) and discards
/// its result if not; a read that passed checked before the replica applied the change, hence
/// registered before the layout version moved, before this rebuild looked at the caches.
/// Reads served afterwards fail that check (`RGN-3003`) and are retried on the new routing.
/// Remote requests are checked the same way on the node that serves them.
pub struct DynamicRouter {
    layout: Arc<dyn RangeLayout>,
    hlc: Arc<Hlc>,
    ts_cache_capacity: usize,
    table: RwLock<Table>,
}

/// One range of a [`DynamicRouter`]'s table.
struct Routed {
    start: Vec<u8>,
    end: Vec<u8>,
    local: Arc<RangeEvaluator>,
    handle: Range,
}

/// The version routed by, the ranges and the router over them.
type Table = (u64, Vec<Routed>, StaticRouter);

impl fmt::Debug for DynamicRouter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let table = self.table.read().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("DynamicRouter")
            .field("version", &table.0)
            .field("ranges", &table.1.len())
            .finish_non_exhaustive()
    }
}

impl DynamicRouter {
    /// A router over `layout`; evaluators use `hlc` (the coordinator's).
    ///
    /// # Errors
    /// As [`RangeLayout::ranges`] and [`RangeLayout::replica`]; [`TxnError::InvalidArgument`]
    /// for a layout that does not start at the empty key in increasing order.
    pub fn new(
        layout: Arc<dyn RangeLayout>,
        hlc: Arc<Hlc>,
        ts_cache_capacity: usize,
    ) -> Result<Self> {
        let router = Self {
            layout,
            hlc,
            ts_cache_capacity,
            table: RwLock::new((u64::MAX, Vec::new(), StaticRouter { ranges: Vec::new() })),
        };
        router.rebuild(&mut router.table.write().unwrap_or_else(PoisonError::into_inner))?;
        Ok(router)
    }

    /// The table of the current layout, rebuilt first if the layout moved (type docs).
    fn current(&self) -> Result<RwLockReadGuard<'_, Table>> {
        let version = self.layout.version();
        {
            let table = self.table.read().unwrap_or_else(PoisonError::into_inner);
            if table.0 == version {
                return Ok(table);
            }
        }
        {
            let mut table = self.table.write().unwrap_or_else(PoisonError::into_inner);
            if table.0 != version {
                self.rebuild(&mut table)?;
            }
        }
        Ok(self.table.read().unwrap_or_else(PoisonError::into_inner))
    }

    fn rebuild(&self, table: &mut Table) -> Result<()> {
        let version = self.layout.version();
        let listed = self.layout.ranges()?;
        let old = &table.1;
        let mut ranges = Vec::with_capacity(listed.len());
        for (i, (id, start)) in listed.iter().enumerate() {
            let end = listed
                .get(i + 1)
                .map(|(_, s)| s.clone())
                .unwrap_or_default();
            let kept = old.iter().find(|r| r.local.range_id() == *id);
            let overlap = |s: &[u8], e: &[u8]| {
                (e.is_empty() || start.as_slice() < e) && (end.is_empty() || s < end.as_slice())
            };
            // The largest read registered over the new range's keys by the evaluators that
            // held them and are not this one (type docs).
            let mut floor = Timestamp::MIN;
            let mut absorbed = false;
            for r in old {
                if kept.is_some_and(|k| Arc::ptr_eq(&k.local, &r.local))
                    || !overlap(&r.start, &r.end)
                {
                    continue;
                }
                let from = r.start.as_slice().max(start.as_slice());
                let to = match (r.end.is_empty(), end.is_empty()) {
                    (true, true) => vec![0xff],
                    (true, false) => end.clone(),
                    (false, true) => r.end.clone(),
                    (false, false) => r.end.as_slice().min(end.as_slice()).to_vec(),
                };
                floor = floor.max(r.local.ts_cache().max_span(from, &to).ts);
                absorbed = true;
            }
            // Also above every timestamp this node gave out (as any new evaluator).
            self.hlc.update(floor);
            let routed = if let Some(k) = kept {
                Routed {
                    start: start.clone(),
                    end: end.clone(),
                    local: Arc::clone(&k.local),
                    handle: Arc::clone(&k.handle),
                }
            } else {
                let local = Arc::new(RangeEvaluator::new(
                    self.layout.replica(*id)?,
                    Arc::clone(&self.hlc),
                    self.ts_cache_capacity,
                ));
                Routed {
                    start: start.clone(),
                    end: end.clone(),
                    handle: self.layout.handle(Arc::clone(&local)),
                    local,
                }
            };
            if absorbed {
                routed
                    .local
                    .raise_ts_cache_low_water(floor.max(self.hlc.now()));
            }
            ranges.push(routed);
        }
        let router = StaticRouter::with_handles(
            ranges
                .iter()
                .map(|r| (r.start.clone(), Arc::clone(&r.handle)))
                .collect(),
        )?;
        *table = (version, ranges, router);
        Ok(())
    }
}

impl RangeRouter for DynamicRouter {
    fn range_for(&self, key: &[u8]) -> Result<Range> {
        self.current()?.2.range_for(key)
    }

    fn ranges_for_span(&self, start: &[u8], end: &[u8]) -> Result<Vec<RangeSpan>> {
        self.current()?.2.ranges_for_span(start, end)
    }

    fn ranges(&self) -> Vec<Range> {
        match self.current() {
            Ok(table) => table.2.ranges(),
            // The last table: node-wide operations act on what they can reach.
            Err(_) => self
                .table
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .2
                .ranges(),
        }
    }
}
