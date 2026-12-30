// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The transaction coordinator of a node (crate docs): owns the live-transaction registry
//! shared by its local ranges and starts transactions; the per-range state (latch, timestamp
//! cache, wait queues) is in [`RangeEvaluator`]s found through a [`RangeRouter`].

use std::{fmt, sync::Arc, time::Duration};

use bytes::Bytes;
use rustegon_common::{Error, ErrorCode};
use rustegon_mvcc::{Hlc, Replica, ReplicaError, Timestamp, TxnId, VersionValue};
use rustegon_sim_api::{Clock, Rng};

use crate::{
    config::{TxnConfig, TxnOptions},
    error::{AbortReason, Result, TxnError},
    eval::{RangeRequest, RangeResponse},
    range::{Range, RangeEvaluator, RangeRouter, SingleRange},
    registry::{Registry, Status, TxnShared},
    settle,
    stats::{TxnStats, TxnStatsSnapshot},
    txn::Txn,
    wire,
};

/// Attempts of an implicit read ([`TxnCoordinator::get_latest`]): `txn.auto_retry_server_side`
/// (transaction-management.md §9).
pub const IMPLICIT_READ_ATTEMPTS: u32 = 3;

/// What a successful commit reports (transaction-management.md §10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitInfo {
    /// The commit timestamp: every write of the transaction is visible at it and above.
    pub commit_ts: Timestamp,
}

/// The node-level state shared by the coordinator and its transactions (crate docs): the clocks,
/// the registry of live transactions of every local range (so that a push finds its holder
/// whichever range it met the intent on), the statistics and the router to the per-range
/// evaluators ([`RangeEvaluator`]).
pub(crate) struct Core {
    pub(crate) router: Arc<dyn RangeRouter>,
    pub(crate) hlc: Arc<Hlc>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) rng: Arc<dyn Rng>,
    pub(crate) config: TxnConfig,
    pub(crate) registry: Registry,
    pub(crate) stats: TxnStats,
    /// Some range may be evaluated by another node (`RangeHandle::may_be_remote`): pushers on
    /// other nodes then judge this coordinator's transactions by their persisted records, so
    /// the transactions keep them fresh (PD-563).
    pub(crate) remote_capable: bool,
    /// Resolutions of committed transactions left to [`TxnCoordinator::resolve_deferred`]
    /// (`crate::gc`, PD-640).
    pub(crate) deferred: crate::gc::DeferredQueue,
    /// The schema lease cache (ADR-046; installed once by the engine).
    pub(crate) schema: std::sync::OnceLock<Arc<crate::schema_lease::SchemaLeaseCache>>,
    /// The write fence (ADR-049 point 7; installed once by the engine).
    pub(crate) fence: std::sync::OnceLock<Arc<dyn crate::txn::WriteFence>>,
    /// The open transactions of this node (`crate::admin`; installed once by the engine).
    pub(crate) admin: std::sync::OnceLock<Arc<dyn crate::TxnAdmin>>,
}

impl Core {
    /// The range holding `key`.
    pub(crate) fn range_for(&self, key: &[u8]) -> Result<Range> {
        self.router.range_for(key)
    }

    /// Monotonic time.
    pub(crate) fn now(&self) -> Duration {
        self.clock.monotonic()
    }

    /// A fresh transaction id (random UUID bytes, version 4 layout).
    pub(crate) fn new_txn_id(&self) -> TxnId {
        let mut id = [0; 16];
        self.rng.fill_bytes(&mut id);
        id[6] = (id[6] & 0x0F) | 0x40;
        id[8] = (id[8] & 0x3F) | 0x80;
        id
    }

    /// Waits until everything applied to every local range so far is durable.
    pub(crate) fn settle_all(&self) -> std::result::Result<(), ReplicaError> {
        self.router
            .ranges()
            .iter()
            .filter_map(|range| range.local())
            .try_for_each(|range| range.settle_now())
    }

    /// Evaluates `req` on `range` for a step that decides nothing by itself: a lost remote
    /// request is a retryable `RGN-3002` (its effects, if any, are what a retry or the
    /// transaction's cleanup handles anyway). Deciding steps (commits, fast path, `STAGING`)
    /// call [`crate::RangeHandle::eval`] and keep the unknown outcome.
    pub(crate) fn eval(&self, range: &Range, req: &RangeRequest) -> Result<RangeResponse> {
        match range.eval(req, &self.config) {
            Err(TxnError::CommitOutcomeUnknown(e)) => Err(TxnError::Replica(e)),
            other => other,
        }
    }

    /// Closes `ts` for writes on every local range, one range latch at a time (never two at
    /// once, crate docs "Lock order"): `ts` was taken from the HLC before, so every write
    /// evaluated on a range after its latch was taken here lands above it (the cache), and a
    /// write evaluated on it before left `has_intents` set under that latch, where the caller's
    /// registry scan (after this returns) sees it. A fast-path write needs no latch argument:
    /// it takes a fresh HLC timestamp, above `ts`.
    fn close_ranges(&self, ts: Timestamp) {
        for range in self.local_ranges() {
            range.exclusive(|| range.ts_cache().raise_low_water(ts));
        }
    }

    /// This node's evaluators of every range, in key order.
    fn local_ranges(&self) -> Vec<Arc<RangeEvaluator>> {
        self.router
            .ranges()
            .iter()
            .filter_map(|range| range.local().cloned())
            .collect()
    }
}

/// The transaction coordinator of a node (crate docs). Cheap to clone; all clones share the
/// same state. Exactly one coordinator may serve a replica: the registry and the range's
/// evaluator (timestamp cache, latch) are its in-memory concurrency state.
#[derive(Clone)]
pub struct TxnCoordinator {
    core: Arc<Core>,
}

impl fmt::Debug for TxnCoordinator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TxnCoordinator")
            .field("ranges", &self.core.router.ranges().len())
            .field("live_txns", &self.core.registry.len())
            .finish_non_exhaustive()
    }
}

impl TxnCoordinator {
    /// A coordinator over the one range of `replica` ([`SingleRange`]). The timestamp cache
    /// starts with its low-water mark at the HLC's current time: reads served before (e.g.
    /// before a restart, whose HLC recovery puts every new timestamp above them) are covered by
    /// it (§8).
    #[must_use]
    pub fn new(
        replica: Arc<dyn Replica>,
        hlc: Arc<Hlc>,
        clock: Arc<dyn Clock>,
        rng: Arc<dyn Rng>,
        config: TxnConfig,
    ) -> Self {
        let range = RangeEvaluator::new(replica, Arc::clone(&hlc), config.ts_cache_capacity);
        Self::with_router(
            Arc::new(SingleRange::local(Arc::new(range))),
            hlc,
            clock,
            rng,
            config,
        )
    }

    /// A coordinator over the local ranges `router` finds (transaction-management.md §13
    /// "M6: range-scoped evaluation"). Every evaluator of the router must have been created
    /// with `hlc`.
    #[must_use]
    pub fn with_router(
        router: Arc<dyn RangeRouter>,
        hlc: Arc<Hlc>,
        clock: Arc<dyn Clock>,
        rng: Arc<dyn Rng>,
        config: TxnConfig,
    ) -> Self {
        let remote_capable = router.ranges().iter().any(|r| r.may_be_remote());
        Self {
            core: Arc::new(Core {
                router,
                hlc,
                clock,
                rng,
                config,
                registry: Registry::default(),
                stats: TxnStats::default(),
                remote_capable,
                deferred: crate::gc::DeferredQueue::default(),
                schema: std::sync::OnceLock::new(),
                fence: std::sync::OnceLock::new(),
                admin: std::sync::OnceLock::new(),
            }),
        }
    }

    /// Installs the schema lease cache (ADR-046): transactions may then read its keys through
    /// it ([`crate::Txn::leased_get`]), and every commit that wrote under its prefixes drains
    /// it. A second call is ignored.
    pub fn set_schema_leases(&self, cache: Arc<crate::schema_lease::SchemaLeaseCache>) {
        let _ = self.core.schema.set(cache);
    }

    /// Installs the write fence every transaction consults before a write, unless it bypasses
    /// it ([`crate::Txn::bypass_write_fence`]). A second call is ignored.
    pub fn set_write_fence(&self, fence: Arc<dyn crate::txn::WriteFence>) {
        let _ = self.core.fence.set(fence);
    }

    /// Installs what answers other members about the open transactions of this node
    /// (`crate::admin`). A second call is ignored.
    pub fn set_txn_admin(&self, admin: Arc<dyn crate::TxnAdmin>) {
        let _ = self.core.admin.set(admin);
    }

    /// The schema lease cache, if installed.
    #[must_use]
    pub fn schema_leases(&self) -> Option<&Arc<crate::schema_lease::SchemaLeaseCache>> {
        self.core.schema.get()
    }

    /// The node-level state (crate-internal modules).
    pub(crate) fn core(&self) -> &Core {
        &self.core
    }

    /// The router to the coordinator's ranges.
    #[must_use]
    pub fn router(&self) -> &Arc<dyn RangeRouter> {
        &self.core.router
    }

    /// The configuration.
    #[must_use]
    pub fn config(&self) -> &TxnConfig {
        &self.core.config
    }

    /// The HLC the coordinator takes timestamps from.
    #[must_use]
    pub fn hlc(&self) -> &Arc<Hlc> {
        &self.core.hlc
    }

    /// Transaction outcome counters since the coordinator was created (`crate::stats`).
    #[must_use]
    pub fn stats(&self) -> TxnStatsSnapshot {
        self.core.stats.snapshot()
    }

    /// Number of live (registered) transactions.
    #[must_use]
    pub fn live_transactions(&self) -> usize {
        self.core.registry.len()
    }

    /// The transactions queued on `key`'s wait queue, head first (observability, tests).
    #[must_use]
    pub fn waiters(&self, key: &[u8]) -> Vec<TxnId> {
        self.core
            .range_for(key)
            .map(|range| range.locks().waiters(key))
            .unwrap_or_default()
    }

    /// Starts a transaction.
    #[must_use]
    pub fn begin(&self, options: TxnOptions) -> Txn {
        let priority = options.priority.base();
        self.begin_with_priority(options, priority, 0)
    }

    fn begin_with_priority(&self, options: TxnOptions, priority: u32, restarts: u32) -> Txn {
        let id = self.core.new_txn_id();
        let start_ts = self.core.hlc.now();
        let shared = Arc::new(TxnShared::new(id, start_ts, priority, self.core.now()));
        self.core.registry.insert(Arc::clone(&shared));
        Txn::new(Arc::clone(&self.core), shared, options, restarts)
    }

    /// Single-key fast path (§6): an implicit transaction writing one key commits its value
    /// directly as a version, with no intent and no transaction record. Waits for (or pushes)
    /// conflicting intents like any writer. Returns the commit timestamp.
    ///
    /// # Errors
    /// As [`Txn::put`]; the write is atomic (one proposal).
    pub fn put_single_key(&self, key: &[u8], value: &VersionValue) -> Result<Timestamp> {
        let mut txn = self.begin(TxnOptions::default());
        match txn.fast_path_write(key, value) {
            // The write waited for its own log record, or its outcome must stay unknown.
            done @ (Ok(_) | Err(TxnError::CommitOutcomeUnknown(_))) => done,
            // Routing failed before anything was read: nothing to settle.
            failed => match self.core.range_for(key) {
                Ok(range) => settle::settled_on(&range, failed),
                Err(_) => failed,
            },
        }
    }

    /// Reads `key` at a fresh timestamp outside any transaction (an implicit read-only
    /// transaction). An uncertainty restart is transparent (transaction-management.md §1.1):
    /// the read runs again, in the same transaction's next epoch, up to
    /// [`IMPLICIT_READ_ATTEMPTS`] times in all; one restart per lease is the most it needs
    /// (`crate::uncertainty`).
    ///
    /// # Errors
    /// As [`Txn::get`].
    pub fn get_latest(&self, key: &[u8]) -> Result<Option<Bytes>> {
        let mut txn = self.begin(TxnOptions::default());
        let mut attempt = 1;
        loop {
            match txn.get(key) {
                Ok(value) => {
                    txn.commit()?;
                    return Ok(value);
                }
                Err(e) if e.is_retryable() && attempt < IMPLICIT_READ_ATTEMPTS => {
                    attempt += 1;
                    // Not restartable (aborted meanwhile): the read's own error.
                    if txn.restart().is_err() {
                        return Err(e);
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Runs `body` in a transaction and commits it, retrying on retryable errors up to
    /// `max_attempts` times in total (the server-side retry of transactions.md §1; the driver
    /// helper of §5 has the same shape). A conflict restarts the same transaction (next epoch,
    /// intents kept as locks, priority raised, §5.3); an abort (deadlock victim, pushed) starts a
    /// new one that inherits the raised priority. `body` must be repeatable.
    ///
    /// # Errors
    /// The last error; non-retryable errors are returned at once (after a rollback).
    pub fn run<T, F>(
        &self,
        options: &TxnOptions,
        max_attempts: u32,
        mut body: F,
    ) -> Result<(T, CommitInfo)>
    where
        F: FnMut(&mut Txn) -> Result<T>,
    {
        let mut txn = self.begin(options.clone());
        let mut attempt = 1;
        loop {
            let result = body(&mut txn).and_then(|v| txn.commit().map(|c| (v, c)));
            match result {
                Ok(done) => return Ok(done),
                Err(e) if e.is_retryable() && attempt < max_attempts => {
                    attempt += 1;
                    if txn.restart().is_err() {
                        let (priority, restarts) = txn.bumped_priority();
                        txn = self.begin_with_priority(options.clone(), priority, restarts);
                    }
                }
                Err(e) => {
                    if let Err(rollback) = txn.rollback() {
                        tracing::warn!(error = %rollback, "rollback after a failed transaction");
                    }
                    return Err(e);
                }
            }
        }
    }

    /// Raises the timestamp cache's low-water mark of every local range (e.g. to a lease
    /// transfer timestamp, §8).
    pub fn raise_ts_cache_low_water(&self, ts: Timestamp) {
        for range in self.core.local_ranges() {
            range.raise_ts_cache_low_water(ts);
        }
    }

    /// Closes a fresh timestamp T for writes and returns it once no transaction can commit at
    /// or below it any more (the write fence of an online backup, PD-063): from then on, the
    /// committed state as of T never changes, so a storage checkpoint taken afterwards holds
    /// everything a read at T sees, and a reader at T may ignore every intent
    /// ([`rustegon_mvcc::MvccReader::scan_committed`]).
    ///
    /// Why it is sufficient:
    /// 1. T is taken from the HLC, then each local range in turn raises its timestamp cache's
    ///    low-water mark to T under its exclusive latch (`Core::close_ranges`, one latch at a
    ///    time). Every write a range evaluates afterwards, intent or single-key fast path, lands
    ///    strictly above T (it must be above the cache, §4.1), and so does every later commit of
    ///    a transaction that writes it. A write the range evaluated before is applied by then:
    ///    a fast path or commit at or below T is visible, an intent at or below T left
    ///    `has_intents` set (step 2 waits for its holder).
    /// 2. What remains are transactions that already hold an intent at a write timestamp
    ///    `<= T`: they could still commit at `<= T`. The fence waits until each of them has
    ///    committed, aborted, or moved above T (a later write or a timestamp push raises its
    ///    write timestamp; the commit timestamp is never below it). A holder idle for longer than
    ///    `txn.liveness_timeout` is aborted, as any pusher would (§5.1), so an abandoned client
    ///    cannot hold a backup for longer than that. Transactions without intents (`has_intents`
    ///    false) never block: their first write lands above T by step 1.
    ///
    /// Writers are never blocked; serializable transactions that read below T and write after
    /// the fence commit above T and may need a read refresh, exactly as after a lease transfer
    /// (§8). Intents left behind by transactions still running at a checkpoint taken after the
    /// fence commit above T or never: a restore at T aborts them all.
    ///
    /// # Errors
    /// [`TxnError::CloseTimedOut`] (`RGN-5006`) after `timeout` with blockers left;
    /// [`TxnError::Cancelled`] (`RGN-5005`) once `cancelled` returns `true`;
    /// [`TxnError::Internal`] if a blocker's commit outcome is unknown (`RGN-2006` earlier: the
    /// log decides, and `Core::forget_left` settles it after `txn.liveness_timeout`, PD-825). The
    /// raised low-water mark stays in every case; it only costs pushes.
    pub fn close_timestamp(
        &self,
        timeout: Duration,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Timestamp> {
        let closed = self.close_unsettled(timeout, cancelled);
        // Every commit at or below T is applied by now and must be durable before anyone
        // reads at T (ADR-040). Never left to a `settled` scope: a backup streams what it
        // reads at T while its engine call is still running.
        self.core.settle_all()?;
        closed
    }

    /// A resolved timestamp R for change data capture (FR-CDC-004, data-model.md §9, PD-311):
    /// once it returns, no transaction can commit at or below R any more and every commit at
    /// or below R is applied and durable. Unlike [`Self::close_timestamp`] it never waits.
    ///
    /// Why it holds (the argument of [`Self::close_timestamp`], without the wait):
    /// 1. T = HLC now − `lag` (the closed-timestamp target of replication.md §5), then every
    ///    local range raises its timestamp cache's low-water mark to T under its exclusive
    ///    latch, so every write evaluated afterwards, and every commit of a transaction that
    ///    writes it, lands above T (step 1 of [`Self::close_timestamp`]).
    /// 2. A transaction already holding an intent at a write timestamp `w <= T` may still commit
    ///    at `>= w` (a commit timestamp is never below the write timestamp, which only grows).
    ///    R is therefore `min(T, just_below(w))` over those holders, read after the latch was
    ///    released: one that committed in between is applied (its status becomes committed
    ///    under the latch, after its command applied); one still committing or of unknown
    ///    outcome counts as a holder.
    /// 3. `settle_now` makes every applied command durable before R is handed out.
    ///
    /// Successive calls never go backwards: a holder that bounded an earlier R had `w > R`, and
    /// every intent written after an earlier call lands above its T. A non-zero `lag` keeps
    /// long serializable transactions from being pushed by every call; it must exceed the
    /// maximum clock offset when another node may take the range over (replication.md §5).
    ///
    /// # Errors
    /// [`TxnError::Internal`] / replica errors when the applied commands cannot be made durable.
    pub fn resolved_timestamp(&self, lag: Duration) -> Result<Timestamp> {
        let mut resolved = {
            let ts = self.lagged_now(lag);
            self.core.close_ranges(ts);
            ts
        };
        for txn in self.core.registry.all() {
            let st = txn.lock();
            if st.has_intents
                && st.write_ts <= resolved
                && matches!(
                    st.status,
                    Status::Pending | Status::Committing | Status::Ambiguous
                )
            {
                resolved = resolved.min(rustegon_mvcc::just_below(st.write_ts));
            }
        }
        self.core.settle_all()?;
        Ok(resolved)
    }

    /// Publishes a closed timestamp, `target` behind the HLC, for every local range `publish`
    /// accepts (replication.md §5, TC-REP-006; per range, PD-578 (a)): each range's bound is
    /// computed from its own intents, whoever coordinates them (`RangeEvaluator::queue_closed`,
    /// `range/closed.rs` for the argument), and published through its log. Returns, per range,
    /// the closed timestamp its replica applied then (`None`: none yet, or a replica that
    /// publishes nothing, as on a single node) or why nothing was published (`RGN-3001` on a
    /// range this node may not propose to).
    ///
    /// After a range published, the owners of its intents written more than
    /// `txn.liveness_timeout` ago are pushed (PD-692 (a)): an intent of a transaction whose
    /// coordinator died holds the bound, hence every change stream's resolved timestamp, below
    /// it until someone resolves it. The push is the record GC's sweep of one intent
    /// (`Core::gc_intent`, lowest priority): a finished or expired owner's intent is resolved,
    /// a live owner (heartbeating) is left alone. A push that fails is retried next round.
    pub fn publish_closed_timestamps(
        &self,
        target: Duration,
        publish: &dyn Fn(u64) -> bool,
    ) -> Vec<(u64, Result<Option<Timestamp>>)> {
        let ts = self.lagged_now(target);
        // Every range's entry first, then the waits: the ranges of a raft worker share the log
        // write (PD-824 (b)), and no range's latch is taken while another's entry syncs.
        let queued: Vec<_> = self
            .core
            .local_ranges()
            .into_iter()
            .filter(|range| publish(range.range_id()))
            .map(|range| {
                let queued = range.queue_closed(ts);
                (range, queued)
            })
            .collect();
        let published = queued
            .into_iter()
            .map(|(range, queued)| {
                let published = queued.and_then(|queued| range.await_closed(queued));
                if published.is_ok() {
                    self.push_old_intents(&range);
                }
                (range.range_id(), published)
            })
            .collect();
        // Last: it may wait for a range without a quorum. The next round pushes what was left.
        self.core.forget_left();
        published
    }

    /// The push of [`Self::publish_closed_timestamps`] on one range (PD-692 (a)).
    fn push_old_intents(&self, range: &RangeEvaluator) {
        let liveness =
            u64::try_from(self.core.config.liveness_timeout.as_nanos()).unwrap_or(u64::MAX);
        let now = self.core.hlc.now();
        let before = Timestamp::new(now.wall.saturating_sub(liveness), 0);
        for key in range.intents_written_before(before) {
            let found = range.replica().reader().get_intent(&key);
            let intent = match found {
                Ok(Some(value)) => rustegon_mvcc::Intent {
                    key,
                    meta: value.meta,
                },
                Ok(None) => continue,
                Err(e) => {
                    tracing::debug!(range = range.range_id(), error = %e, "closed-timestamp push");
                    return;
                }
            };
            if let Err(e) = self.core.gc_intent(&intent) {
                tracing::debug!(range = range.range_id(), error = %e, "closed-timestamp push");
            }
        }
    }

    /// The HLC's current time minus `lag` (logical 0 below the wall time).
    fn lagged_now(&self, lag: Duration) -> Timestamp {
        let now = self.core.hlc.now();
        let lag = u64::try_from(lag.as_nanos()).unwrap_or(u64::MAX);
        if lag == 0 {
            now
        } else {
            Timestamp::new(now.wall.saturating_sub(lag), 0)
        }
    }

    fn close_unsettled(
        &self,
        timeout: Duration,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Timestamp> {
        let ts = self.core.hlc.now();
        self.core.close_ranges(ts);
        let started = self.core.now();
        loop {
            let mut first = None;
            let mut blockers = 0;
            for txn in self.core.registry.all() {
                let blocking = {
                    let mut st = txn.lock();
                    if !st.has_intents || st.write_ts > ts {
                        false
                    } else {
                        match st.status {
                            Status::Committed { .. } | Status::Aborted(_) => false,
                            Status::Ambiguous => {
                                return Err(TxnError::Internal(format!(
                                    "cannot close {ts}: a transaction's commit outcome is \
                                     still unknown"
                                )));
                            }
                            Status::Pending
                                if self.core.now().saturating_sub(st.last_heartbeat)
                                    > self.core.config.liveness_timeout =>
                            {
                                // Expired holder: abortable by anyone (§5.1); its owner
                                // cleans up its intents.
                                txn.set_status(
                                    &mut st,
                                    Status::Aborted(AbortReason::TimeoutPushed),
                                );
                                false
                            }
                            Status::Pending | Status::Committing => true,
                        }
                    }
                };
                if blocking {
                    blockers += 1;
                    first.get_or_insert(txn);
                }
            }
            let Some(blocker) = first else {
                return Ok(ts);
            };
            if cancelled() {
                return Err(TxnError::Cancelled);
            }
            let waited = self.core.now().saturating_sub(started);
            if waited >= timeout {
                return Err(TxnError::CloseTimedOut {
                    ts,
                    waited,
                    blockers,
                });
            }
            // Holds no lock but the blocker's own state mutex (lock order, crate docs).
            blocker.wait_for_change(self.core.config.wait_slice);
        }
    }

    /// The persisted outcome of a transaction whose coordinator is not in this process, e.g.
    /// one that ran before a restart (`None`: no record, or still live here). A missing record
    /// may mean committed: never read it as aborted. An expired `PENDING` record is aborted
    /// durably first. Why this is safe: `conflict.rs`, `Core::orphan_status` (PD-121).
    ///
    /// # Errors
    /// Storage, corruption and replica errors.
    pub fn orphan_status(&self, txn: &TxnId) -> Result<Option<crate::OrphanStatus>> {
        let status = self.core.orphan_status(txn);
        // What the record says (or its absence) may come from a commit not durable yet.
        self.core.settle_all()?;
        status
    }

    /// Whether `txn` is still registered (tests and observability).
    #[must_use]
    pub fn is_live(&self, txn: &TxnId) -> bool {
        self.core.registry.get(txn).is_some()
    }

    /// Serves one range request frame another node's coordinator sent to this node
    /// (`crate::wire`, PD-551) and returns the response frame. Runs on this node's evaluator of
    /// the range and never forwards (one hop): a replica without the lease refuses at its fence
    /// (`RGN-3001` naming the leader), a range this node does not hold or a key outside it is
    /// refused with `RGN-3003` before evaluation. The request runs with its deadline (what the
    /// sender had left, on this node's clock) and settles before the answer: a commit is durable
    /// and whatever a read saw is durable when the response leaves (ADR-040). Blocking: call it
    /// from a blocking thread.
    #[must_use]
    pub fn serve_range_request(&self, frame: &[u8]) -> Vec<u8> {
        let outcome = self.serve_decoded(frame);
        wire::encode_response(self.core.hlc.now(), &outcome)
    }

    /// The node-level requests about what runs on this node (`crate::admin`); `None` for the
    /// others.
    fn serve_admin(&self, request: &RangeRequest) -> Option<RangeResponse> {
        let admin = self.core.admin.get();
        Some(match request {
            RangeRequest::ListTxns => {
                RangeResponse::Txns(admin.map(|a| a.list()).unwrap_or_default())
            }
            RangeRequest::KillTxn { txn_id, only } => {
                RangeResponse::Kill(admin.map_or(crate::KillOutcome::Unknown, |a| {
                    a.kill(txn_id, only.as_deref())
                }))
            }
            RangeRequest::IndexUse(ids) => {
                RangeResponse::IndexUse(admin.map(|a| a.index_use(ids)).unwrap_or_default())
            }
            RangeRequest::ListQueries => {
                RangeResponse::Queries(admin.map(|a| a.queries()).unwrap_or_default())
            }
            RangeRequest::KillQuery(number) => {
                RangeResponse::QueryStopped(admin.is_some_and(|a| a.kill_query(*number)))
            }
            _ => return None,
        })
    }

    fn serve_decoded(&self, frame: &[u8]) -> std::result::Result<RangeResponse, Error> {
        let frame = wire::decode_request(frame)?;
        // Received-timestamp rule (§2): what this node evaluates is ordered after the sender.
        self.core.hlc.update(frame.clock);
        // A node-level request (ADR-046 point 4): no range, no lease, no fence.
        if let RangeRequest::SchemaDrain { commit_ts, keys } = &frame.request {
            let h = match self.core.schema.get() {
                Some(cache) => cache.retire(keys, *commit_ts),
                None => self.core.hlc.now(),
            };
            return Ok(RangeResponse::Drained(h));
        }
        if let Some(answer) = self.serve_admin(&frame.request) {
            return Ok(answer);
        }
        let mismatch = |why: &str| {
            Error::new(
                ErrorCode::RangeKeyMismatch,
                format!("range {}: {why}", frame.range_id),
            )
            .with_retryable(true)
        };
        let local = self
            .core
            .router
            .ranges()
            .into_iter()
            .find(|r| r.range_id() == frame.range_id)
            .and_then(|r| r.local().cloned())
            .ok_or_else(|| mismatch("not held by this node"))?;
        // The replica's own view first, which follows splits and merges as they apply (PD-545):
        // a key its range gave away, or any key of a range frozen for a merge, is refused here
        // as for a local request, with the range's `generation` for the sender's cache (reads
        // check again after they registered, `evaluate`).
        local
            .check_request(&frame.request)
            .map_err(wire::wire_error)?;
        // The sender routed by its own view of the ranges: every key must be in this range in
        // this node's view, or a read would see another range's (follower) data.
        for key in frame.request.keys() {
            let owner = self.core.range_for(key).map_err(wire::wire_error)?;
            if owner.range_id() != frame.range_id {
                return Err(mismatch("key outside the range"));
            }
        }
        for (start, end) in frame.request.spans() {
            let parts = self
                .core
                .router
                .ranges_for_span(start, end)
                .map_err(wire::wire_error)?;
            if parts.len() != 1 || parts[0].range.range_id() != frame.range_id {
                return Err(mismatch("span outside the range"));
            }
        }
        // Only the leaseholder evaluates (PD-550): a write fence never refuses (it evaluates
        // against the lease seen now and its proposal is refused before the log append, which
        // `evaluate` answers as `RGN-3001`, PD-610), so a replica that does not hold the lease
        // refuses here, before any work, naming the leader it knows; the sender reroutes. A local read was asked to be
        // served from the applied state and needs no lease.
        let local_read = matches!(
            &frame.request,
            RangeRequest::Get(r) | RangeRequest::Scan(r) | RangeRequest::Fragment { read: r, .. }
                if r.local
        );
        if !local_read {
            local
                .replica()
                .read_fence(self.core.hlc.now())
                .map_err(|e| wire::wire_error(e.into()))?;
        }
        let deadline = frame.deadline.map(|left| self.core.now() + left);
        let outcome = settle::with_deadline(deadline, || {
            settle::settled(|| -> Result<RangeResponse> {
                let response = local.evaluate(&frame.request, &self.core.config)?;
                Ok(match response {
                    // A commit is acknowledged only once durable (ADR-040); the sender cannot
                    // wait for this node's log, so the wait happens here.
                    RangeResponse::Written {
                        ts,
                        sync: Some(index),
                    } => match local.replica().sync_through(index) {
                        Ok(()) => RangeResponse::Written { ts, sync: None },
                        Err(e) => RangeResponse::ProposeFailed(e),
                    },
                    other => other,
                })
            })
        });
        outcome.map_err(wire::wire_error)
    }
}
