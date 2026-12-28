// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Background flush and compaction of the store (storage-engine.md §3 "the server's
//! scheduler", PD-061).
//!
//! The storage engine runs flushes and compactions on the caller's thread and never schedules
//! them itself; without this module a running node only rotated memtables (the write path does
//! that when the active one is full), so immutable memtables piled up in memory, the
//! replicated log (the WAL) was purged only by the shutdown checkpoint, and files written
//! before a switch to encryption were never rewritten.
//!
//! - **Flush loop** (one): every [`FLUSH_POLL`] — the write path has no hook to wake it, and
//!   the check is one mutex and a length — flushes the immutable memtables, oldest first,
//!   leaving the active one alone (`EmbeddedDb::flush_immutable`), then purges the log entries
//!   the flushed data covers. A flush wakes the compaction workers, since it adds an L0 file.
//! - **Compaction workers** (`max(2, num_cpus / 4)`, the `storage.max_compactions` default of
//!   storage-engine.md §3; each L0 compaction is further split into as many sub-ranges): each
//!   runs `compact_once` until the picker finds nothing, then waits for a flush or
//!   [`COMPACTION_POLL`]. Concurrent workers are safe: the picker skips files that a running
//!   compaction holds (storage-engine.md, compaction implementation).
//! - **MVCC GC loop** (one, PD-232; storage-engine.md §11): every [`GC_POLL`] advances the GC
//!   threshold to `wall clock − gc.ttl` and deletes the versions no read at or above it can see
//!   (`EmbeddedDb::collect_garbage_protected`, held back by backup pins, by unexpired
//!   protected timestamp records (ADR-048) and, for at most `cdc.subscription_retention_secs`,
//!   by the oldest acknowledged frontier of a data subscription, PD-338); compactions then drop them physically. Without it every overwritten or deleted version stayed on disk forever (first
//!   24 h soak: 6 GB for ~100 MB of live data). The physical clock is never ahead of the HLC,
//!   so the threshold is at most `HLC now − gc.ttl`; `gc.ttl ≥ 10 min` is far above
//!   `txn.max_duration` (60 s), so no read-write transaction reads below it.
//! - **TTL loop** (one, FR-TTL-002; database-engine.md §7 `ttl_delete`): every
//!   `ttl.interval_secs` (60 s) deletes the expired documents of the collections with TTL
//!   (`EmbeddedDb::ttl_sweep`, at most [`TTL_PASS_DOCS`] per pass in transactions of at most
//!   1000; the pass first finishes any expiry re-index a crash interrupted), and while
//!   documents are left runs again after `deleted / ttl.rate` (indexing.md §5.4), so a backlog
//!   is deleted at most at that rate instead of back to back. `ttl.max_lag_secs` bounds that
//!   throttle ([`TtlPacer`], PD-390): a pass that ends with nothing left deleted every document
//!   due when it started, so the oldest due document is at most as old as the start of the
//!   last such pass; once that is half of `max_lag` ago the loop stops pausing until a pass
//!   ends clear.
//! - **Revision prune loop** (one, FR-REV-001; database-engine.md §7 `revisions_prune`): every
//!   [`REVISIONS_POLL`] (hourly) deletes the revisions older than their collection's `maxAge`
//!   (`EmbeddedDb::prune_revisions`); writes prune their own document's revisions already.
//! - **Statistics loop** (one, PD-803): every [`STATISTICS_POLL`] reads the stored statistics
//!   again, so that every node plans with what `ANALYZE` collected on another.
//! - **Cluster mode**: GC runs on every node and collects the ranges that node serves (their
//!   deletions are replicated; PD-754 (2)); TTL and revision prune run on range 1's
//!   leaseholder only (their transactions reach every range); flush and compaction run on every
//!   node.
//! - **Errors** (I/O, ENOSPC, corruption): logged, then the loop waits [`ERROR_BACKOFF`]
//!   before retrying (storage-engine.md §11, "retries every 10 s"); a failed flush or
//!   compaction loses nothing (the log keeps every acknowledged commit, a failed compaction's
//!   inputs stay live). A poisoned engine keeps failing and the readiness probe reports it.
//! - **Shutdown**: [`Maintenance::stop`] runs before the shutdown checkpoint. The loops stop
//!   at their next step; a compaction already running cannot be interrupted, so the stop
//!   waits for it at most [`STOP_TIMEOUT`] and then lets the process exit under it — that is
//!   crash-equivalent (the next open deletes the orphan outputs, storage-engine.md §9 D) — and
//!   the shutdown checkpoint may flush concurrently with it, which the engine allows.
//!
//! Every engine call runs on the blocking pool: no blocking in async tasks.

use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use rustegon_engine::{EmbeddedDb, embedded::TtlSweepOutcome};
use rustegon_sim_api::{Clock, FileSystem};
use tokio::{
    sync::{Notify, watch},
    task::JoinHandle,
};

/// Period of the flush loop's check for immutable memtables.
pub const FLUSH_POLL: Duration = Duration::from_millis(100);
/// Longest idle wait of a compaction worker without a flush waking it (picks up compactions
/// that become due without a flush, e.g. after a snapshot was released).
pub const COMPACTION_POLL: Duration = Duration::from_secs(5);
/// Period of the MVCC GC loop: the history kept is `gc.ttl` plus at most this much.
// shortcut: each run scans the whole store (`collect_garbage` over every key), fine for one
// node's data; a per-range garbage score (storage-engine.md §11) replaces it with ranges (M6).
pub const GC_POLL: Duration = Duration::from_secs(300);
/// Period of the revision prune loop (`revisions_prune`, hourly, database-engine.md §7).
pub const REVISIONS_POLL: Duration = Duration::from_secs(3600);
/// Period of the statistics loop: how late a node plans with the statistics of another.
pub const STATISTICS_POLL: Duration = Duration::from_secs(60);
/// Documents one TTL pass deletes at most before yielding to the loop.
pub const TTL_PASS_DOCS: usize = 10_000;
/// Wait after a failed flush or compaction before the next attempt.
pub const ERROR_BACKOFF: Duration = Duration::from_secs(10);
/// Longest wait of [`Maintenance::stop`] for a running flush or compaction.
pub const STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// What the MVCC GC loop keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GcWindows {
    /// `gc.ttl_secs`: history kept for everyone.
    pub ttl: Duration,
    /// `cdc.subscription_retention_secs`: history kept for a data subscription that still
    /// needs it (no effect up to `ttl`).
    pub subscription_retention: Duration,
}

/// The TTL loop's `[ttl]` settings (database-engine.md §7, indexing.md §5.4, PD-390).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TtlPacing {
    /// `ttl.interval_secs`: wait after a pass that left nothing due.
    pub interval: Duration,
    /// `ttl.rate`: documents per second at most while the backlog is young.
    pub rate: u64,
    /// `ttl.max_lag_secs`: bound on the time from expiry to physical deletion.
    pub max_lag: Duration,
}

/// Paces the TTL loop (module docs, "TTL loop").
pub struct TtlPacer {
    pacing: TtlPacing,
    /// Monotonic nanoseconds at the start of the last pass that left nothing due; before the
    /// first one, the loop's start (a backlog found at startup counts as that young). Atomic
    /// only because the loop's step is `Fn + Sync`; one loop touches it, so `Relaxed` suffices.
    clear_ns: AtomicU64,
}

impl TtlPacer {
    /// A pacer created at `now` (monotonic).
    #[must_use]
    pub fn new(pacing: TtlPacing, now: Duration) -> Self {
        Self {
            pacing,
            clear_ns: AtomicU64::new(nanos(now)),
        }
    }

    /// What the loop does after a pass that started at `started` and ended at `now`
    /// (monotonic): wait `interval` when nothing is left; otherwise pause for `rate`, but never
    /// past the instant the oldest possible due document is half of `max_lag` old.
    pub fn after_pass(&self, started: Duration, now: Duration, outcome: TtlSweepOutcome) -> Step {
        if !outcome.more {
            self.clear_ns.store(nanos(started), Ordering::Relaxed);
            return Step::Idle;
        }
        let clear = Duration::from_nanos(self.clear_ns.load(Ordering::Relaxed));
        let lift_at = clear.saturating_add(self.pacing.max_lag / 2);
        Step::Pause(ttl_pause(outcome.deleted, self.pacing.rate).min(lift_at.saturating_sub(now)))
    }
}

fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// The running background loops of one node.
pub struct Maintenance {
    stop: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

/// What one loop iteration achieved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Work was done; run the next step at once.
    Busy,
    /// Nothing to do; wait for the poll period (or a wake-up).
    Idle,
    /// The step failed; wait [`ERROR_BACKOFF`].
    Failed,
    /// Work is left; run the next step after this pause (a rate limit).
    Pause(Duration),
}

/// How often a cluster looks for index builds at a standstill.
const BUILD_POLL: Duration = Duration::from_secs(30);
/// How often the free space is read (one system call).
const SPACE_POLL: Duration = Duration::from_secs(1);

/// What [`Maintenance::watch_space`] looks at.
pub struct SpaceWatch {
    pub fs: Arc<dyn FileSystem>,
    pub dir: PathBuf,
    /// `storage.min_free_space`.
    pub min_free_space: u64,
}

impl SpaceWatch {
    /// Tells `engine` the free space now. An unreadable volume leaves the last verdict: the
    /// writes themselves will say more.
    pub fn look(&self, engine: &EmbeddedDb) {
        match self.fs.volume_space(&self.dir) {
            Ok(Some(space)) => engine.note_disk_space(space, self.min_free_space),
            Ok(None) => {}
            Err(e) => tracing::warn!(error = %e, "free disk space not read"),
        }
    }
}

impl Maintenance {
    /// Starts the flush loop, `workers` compaction workers (at least one), the MVCC GC loop
    /// keeping `gc` of history, the revision prune loop and the TTL loop paced by `ttl`, on the
    /// current tokio runtime.
    pub fn start(
        engine: &Arc<EmbeddedDb>,
        clock: &Arc<dyn Clock>,
        workers: usize,
        gc: GcWindows,
        ttl: TtlPacing,
    ) -> Self {
        let (stop, stop_rx) = watch::channel(false);
        let flushed = Arc::new(Notify::new());
        let mut tasks = Vec::with_capacity(6 + workers.max(1));
        tasks.push(tokio::spawn(crate::slow_io::stall_probe(
            Arc::clone(clock),
            stop_rx.clone(),
        )));
        {
            let (engine, gc_clock) = (Arc::clone(engine), Arc::clone(clock));
            tasks.push(tokio::spawn(run_loop(
                "gc",
                Arc::clone(clock),
                stop_rx.clone(),
                None,
                GC_POLL,
                move || gc_step(&engine, gc_clock.as_ref(), gc),
            )));
        }
        {
            let engine = Arc::clone(engine);
            tasks.push(tokio::spawn(run_loop(
                "revisions",
                Arc::clone(clock),
                stop_rx.clone(),
                None,
                REVISIONS_POLL,
                move || revisions_step(&engine),
            )));
        }
        {
            let engine = Arc::clone(engine);
            tasks.push(tokio::spawn(run_loop(
                "statistics",
                Arc::clone(clock),
                stop_rx.clone(),
                None,
                STATISTICS_POLL,
                move || statistics_step(&engine),
            )));
        }
        {
            let (engine, ttl_clock) = (Arc::clone(engine), Arc::clone(clock));
            let pacer = TtlPacer::new(ttl, clock.monotonic());
            tasks.push(tokio::spawn(run_loop(
                "ttl",
                Arc::clone(clock),
                stop_rx.clone(),
                None,
                ttl.interval,
                move || ttl_step(&engine, ttl_clock.as_ref(), &pacer),
            )));
        }
        {
            let (engine, clock, flushed) =
                (Arc::clone(engine), Arc::clone(clock), Arc::clone(&flushed));
            tasks.push(tokio::spawn(run_loop(
                "flush",
                clock,
                stop_rx.clone(),
                None,
                FLUSH_POLL,
                move || flush_step(&engine, &flushed),
            )));
        }
        for _ in 0..workers.max(1) {
            let engine = Arc::clone(engine);
            tasks.push(tokio::spawn(run_loop(
                "compaction",
                Arc::clone(clock),
                stop_rx.clone(),
                Some(Arc::clone(&flushed)),
                COMPACTION_POLL,
                move || compaction_step(&engine),
            )));
        }
        Self { stop, tasks }
    }

    /// Watches the free space of the volume (NFR-REL-004, ADR-054) every [`SPACE_POLL`].
    pub fn watch_space(
        &mut self,
        engine: &Arc<EmbeddedDb>,
        clock: &Arc<dyn Clock>,
        watch: SpaceWatch,
    ) {
        let engine = Arc::clone(engine);
        self.tasks.push(tokio::spawn(run_loop(
            "disk space",
            Arc::clone(clock),
            self.stop.subscribe(),
            None,
            SPACE_POLL,
            move || {
                watch.look(&engine);
                Step::Idle
            },
        )));
    }

    /// Resumes the index builds that lost their node (FR-IDX-003, PD-813). A single node takes
    /// every unfinished one, once, at the start. In a cluster the node serving range 1 looks
    /// every [`BUILD_POLL`] for those at a standstill: a restarted node cannot tell whether
    /// another one drives a build, and several drivers only get in each other's way.
    // shortcut: a validation longer than two looks is run by a second driver too, which is
    // wasted work but safe; index builds as durable jobs (`rustegon-jobs`) would end that.
    pub fn resume_index_builds(&mut self, engine: &Arc<EmbeddedDb>, clock: &Arc<dyn Clock>) {
        let engine = Arc::clone(engine);
        let cluster = engine.raft_store().is_some();
        let seen = std::sync::Mutex::new(cluster.then(Vec::new));
        self.tasks.push(tokio::spawn(run_loop(
            "index builds",
            Arc::clone(clock),
            self.stop.subscribe(),
            None,
            BUILD_POLL,
            move || {
                let mut seen = seen
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let mine = if cluster { engine.serves_first_range() } else { seen.is_none() };
                if !mine {
                    return Step::Idle;
                }
                match engine.resume_stalled_index_builds(&rustegon_index::BuildConfig::default(), &mut seen) {
                    Ok(results) => {
                        for result in results {
                            match result {
                                Ok(index) => {
                                    tracing::info!(index = %index.name, "index build resumed and finished");
                                }
                                // Code only: a build error can quote an indexed value (duplicate
                                // key), and document contents never reach the log (PD-057). The
                                // reason is in the index's build status.
                                Err(e) => tracing::warn!(code = %e.code(), "resumed index build abandoned"),
                            }
                        }
                        Step::Idle
                    }
                    Err(e) => {
                        tracing::info!(code = %e.code(), "interrupted index builds not resumed yet; retrying");
                        Step::Failed
                    }
                }
            },
        )));
    }

    /// Stops every loop (module docs, "Shutdown"); waits at most [`STOP_TIMEOUT`] in total
    /// for running steps.
    pub async fn stop(self, clock: &dyn Clock) {
        let _ = self.stop.send(true);
        let all = async {
            for task in self.tasks {
                if let Err(e) = task.await {
                    tracing::error!(error = %e, "storage maintenance task failed");
                }
            }
        };
        tokio::select! {
            () = all => tracing::debug!("storage maintenance stopped"),
            () = clock.sleep(STOP_TIMEOUT) => tracing::warn!(
                "a flush or compaction is still running at shutdown; it is abandoned \
                 (crash-equivalent, cleaned up at the next start)"
            ),
        }
    }
}

/// Flushes the waiting immutable memtables and purges the log they covered.
fn flush_step(engine: &EmbeddedDb, flushed: &Notify) -> Step {
    match engine.flush_immutable() {
        Ok(0) => Step::Idle,
        Ok(n) => {
            tracing::debug!(memtables = n, "memtables flushed");
            flushed.notify_waiters();
            // More memtables may have been rotated meanwhile; check again at once.
            Step::Busy
        }
        Err(e) => {
            // Storage and log errors carry paths and codes, never document contents.
            tracing::error!(code = %e.code(), error = %e, "background flush failed; retrying");
            Step::Failed
        }
    }
}

/// Collects the MVCC versions shadowed for longer than `gc.ttl` (module docs, "MVCC GC loop").
fn gc_step(engine: &EmbeddedDb, clock: &dyn Clock, gc: GcWindows) -> Step {
    if !engine.serves_any_range() {
        return Step::Idle;
    }
    let now = clock
        .wall()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    // ADR-048 point 4: the threshold comes from the pass's serializable read of the protected
    // timestamps and subscription records, held back by both.
    match engine.collect_garbage_protected(gc.ttl, gc.subscription_retention) {
        Ok(outcome) => {
            // Info, one line per GC_POLL: the duration of the full-store scan is what PD-233
            // matches against the soak's latency bursts.
            let took = clock
                .wall()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .saturating_sub(now);
            tracing::info!(
                threshold = %outcome.threshold,
                versions = outcome.versions_removed,
                took_ms = u64::try_from(took.as_millis()).unwrap_or(u64::MAX),
                "MVCC garbage collected"
            );
            Step::Idle
        }
        Err(e) => {
            tracing::error!(code = %e.code(), error = %e, "MVCC garbage collection failed; retrying");
            Step::Failed
        }
    }
}

/// Cluster mode: whether this node does not lead the store's range. The jobs that write (GC,
/// TTL, revision prune) run on the leader only, whose deletions reach every replica through the
/// log; elsewhere their proposals would only fail with RGN-3001 (and GC would advance a
/// threshold no deletion follows). Flush and compaction are local and run everywhere.
fn is_follower(engine: &EmbeddedDb) -> bool {
    engine
        .raft_store()
        .is_some_and(|s| !s.serves(rustegon_engine::embedded::RANGE_ID))
}

/// Reads the stored statistics again (module docs, "Statistics loop"). Advisory: a failure
/// (no leaseholder yet) leaves the ones in use until the next round.
fn statistics_step(engine: &EmbeddedDb) -> Step {
    if let Err(e) = engine.refresh_statistics() {
        tracing::debug!(code = %e.code(), "statistics not refreshed");
    }
    Step::Idle
}

/// Prunes revisions past their `maxAge` (module docs, "Revision prune loop").
fn revisions_step(engine: &EmbeddedDb) -> Step {
    if is_follower(engine) {
        return Step::Idle;
    }
    match engine.prune_revisions() {
        Ok(n) => {
            if n > 0 {
                tracing::debug!(revisions = n, "old revisions pruned");
            }
            Step::Idle
        }
        Err(e) => {
            tracing::error!(code = %e.code(), error = %e, "revision prune failed; retrying");
            Step::Failed
        }
    }
}

/// Deletes expired documents (module docs, "TTL loop").
fn ttl_step(engine: &EmbeddedDb, clock: &dyn Clock, pacer: &TtlPacer) -> Step {
    if is_follower(engine) {
        return Step::Idle;
    }
    let started = clock.monotonic();
    match engine.ttl_sweep(TTL_PASS_DOCS) {
        Ok(outcome) => {
            if outcome.deleted > 0 {
                tracing::debug!(deleted = outcome.deleted, "expired documents deleted");
            }
            pacer.after_pass(started, clock.monotonic(), outcome)
        }
        Err(e) => {
            tracing::error!(code = %e.code(), error = %e, "TTL sweep failed; retrying");
            Step::Failed
        }
    }
}

/// The pause after a pass that deleted `deleted` documents with more left, so the loop stays
/// within `rate` documents per second.
fn ttl_pause(deleted: u64, rate: u64) -> Duration {
    Duration::from_nanos(deleted.saturating_mul(1_000_000_000) / rate.max(1))
}

/// Runs one compaction if one is due.
fn compaction_step(engine: &EmbeddedDb) -> Step {
    match engine.compact_once() {
        Ok(true) => Step::Busy,
        Ok(false) => Step::Idle,
        Err(e) => {
            tracing::error!(code = %e.code(), error = %e, "background compaction failed; retrying");
            Step::Failed
        }
    }
}

/// Runs `work` on the blocking pool until `stopping` turns true; idles `poll` (or until `wake`)
/// when there is nothing to do and [`ERROR_BACKOFF`] after a failure.
async fn run_loop<F>(
    name: &'static str,
    clock: Arc<dyn Clock>,
    mut stopping: watch::Receiver<bool>,
    wake: Option<Arc<Notify>>,
    poll: Duration,
    work: F,
) where
    F: Fn() -> Step + Send + Sync + 'static,
{
    let work = Arc::new(work);
    loop {
        if *stopping.borrow() {
            return;
        }
        // Registered before the step so a flush finishing during it is not missed.
        let woken = wake.as_ref().map(|w| Arc::clone(w).notified_owned());
        let run = Arc::clone(&work);
        let outcome = match tokio::task::spawn_blocking(move || run()).await {
            Ok(outcome) => outcome,
            Err(e) => {
                tracing::error!(task = name, error = %e, "storage maintenance step panicked");
                Step::Failed
            }
        };
        let wait = match outcome {
            Step::Busy => continue,
            Step::Pause(d) if d.is_zero() => continue,
            Step::Pause(d) => d,
            Step::Idle => poll,
            Step::Failed => ERROR_BACKOFF,
        };
        let wake_up = async move {
            match woken {
                Some(n) => n.await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = clock.sleep(wait) => {}
            () = wake_up => {}
            _ = stopping.changed() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    // The test drives a real engine on real time (bounded waits for the background loops).
    #![allow(clippy::disallowed_methods)]

    use std::time::Instant;

    use rustegon_query::Params;
    use rustegon_sim_api::{OsRng, Rng, StdFileSystem, SystemClock};
    use rustegon_storage::EngineOptions;

    use super::*;

    /// Small memtables so a few hundred KiB of writes produce many flushes and L0 files.
    fn small_options() -> EngineOptions {
        EngineOptions {
            memtable_size: 64 << 10,
            ..EngineOptions::default()
        }
    }

    async fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
        let started = Instant::now();
        while !done() {
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "timed out waiting for {what}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// PD-061: a running node flushes rotated memtables, purges the log they cover and compacts
    /// L0 while writes go on, and stops cleanly; the data stays readable after a reopen.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pd_061_background_flush_purge_and_compaction() {
        let dir = tempfile::tempdir().unwrap();
        let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
        let rng: Arc<dyn Rng> = Arc::new(OsRng);
        let open = || {
            Arc::new(
                EmbeddedDb::open_with_options(
                    Arc::new(StdFileSystem),
                    dir.path(),
                    Arc::clone(&clock),
                    Arc::clone(&rng),
                    small_options(),
                )
                .unwrap(),
            )
        };
        let engine = open();
        let none = Params::default();
        engine.query("shop", "CREATE DATABASE shop", &none).unwrap();
        engine
            .query("shop", "CREATE COLLECTION orders", &none)
            .unwrap();

        let maintenance = Maintenance::start(
            &engine,
            &clock,
            2,
            windows(Duration::from_secs(3600)),
            crate::config::TtlSettings::default().pacing(),
        );
        let pad = "x".repeat(1024);
        for i in 0..1500 {
            let statement = format!("INSERT INTO orders VALUE {{_id: {i}, pad: '{pad}'}}");
            let result = engine.query("shop", statement.as_str(), &none).unwrap();
            assert_eq!(result.inserted, 1);
        }

        wait_until("the flushes to catch up", || {
            let m = engine.storage_metrics();
            m.immutable_memtables == 0 && m.flushes >= 4
        })
        .await;
        wait_until("an L0 compaction", || {
            engine.storage_metrics().compactions >= 1
        })
        .await;
        let (first, _) = engine.replica().unwrap().log_bounds();
        assert!(first > 1, "the log covered by flushed memtables is purged");

        maintenance.stop(clock.as_ref()).await;
        let metrics = engine.storage_metrics();
        drop(engine);

        assert!(
            metrics.level_files.iter().skip(1).any(|&n| n > 0),
            "compaction moved data below L0: {:?}",
            metrics.level_files
        );

        let reopened = open();
        let rows = reopened.query("shop", "FROM orders", &none).unwrap().rows;
        assert_eq!(rows.len(), 1500, "every write survives the reopen");
    }

    /// GC windows without subscription retention beyond `ttl`.
    fn windows(ttl: Duration) -> GcWindows {
        GcWindows {
            ttl,
            subscription_retention: Duration::ZERO,
        }
    }

    fn wall_ns() -> u64 {
        u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        )
        .unwrap()
    }

    /// TC-TTL-012: a TTL backlog is deleted at most at `ttl.rate` (indexing.md §5.4): a full
    /// pass of 10 000 documents waits one second before the next.
    #[test]
    fn tc_ttl_012_ttl_loop_pauses_to_keep_the_rate() {
        assert_eq!(
            ttl_pause(TTL_PASS_DOCS as u64, 10_000),
            Duration::from_secs(1)
        );
        assert_eq!(ttl_pause(500, 10_000), Duration::from_millis(50));
        assert_eq!(ttl_pause(0, 10_000), Duration::ZERO);
    }

    /// TC-TTL-013 (FR-TTL-002, AC-TTL-001, PD-390): with a rate whose pause alone would far
    /// exceed `max_lag`, a backlog larger than one pass is still physically deleted within
    /// `max_lag` of its expiry while writes go on, because the pacer stops pausing at half of
    /// it. Simulated clock and file system: the pass work time is modelled as 1 ms per deleted
    /// document.
    #[test]
    fn tc_ttl_013_backlog_is_deleted_within_max_lag_under_write_load() {
        use rustegon_doc::{Document, Value};
        use rustegon_engine::embedded::EXPIRES_AT;
        use rustegon_sim::{
            SimFileSystem,
            workload::{clock::SimClock, rng::SimRng},
        };

        let clock = Arc::new(SimClock::new(
            // 2026-01-01T00:00:00Z; `from_days` is not stable yet.
            #[allow(clippy::duration_suboptimal_units)]
            Duration::from_secs(1_767_225_600),
            Duration::from_micros(1),
            Duration::from_micros(1),
        ));
        let engine = EmbeddedDb::open(
            Arc::new(SimFileSystem::new()),
            std::path::Path::new("/store"),
            Arc::clone(&clock) as Arc<dyn Clock>,
            Arc::new(SimRng::new(13)),
        )
        .unwrap();
        let none = Params::default();
        engine.query("shop", "CREATE DATABASE shop", &none).unwrap();
        engine
            .query("shop", "CREATE COLLECTION s WITH (ttl = true)", &none)
            .unwrap();
        let pacing = TtlPacing {
            interval: Duration::from_secs(10),
            rate: 1,
            max_lag: Duration::from_secs(60),
        };
        // Without the bound, one full pass would wait 10 000 s.
        assert!(ttl_pause(TTL_PASS_DOCS as u64, pacing.rate) > pacing.max_lag);

        let now_ms = || i64::try_from(clock.peek().as_millis()).unwrap();
        let mut expiries: Vec<i64> = Vec::new();
        let mut live = 0usize;
        let mut next_id = 0i64;
        let mut insert = |expiries: &mut Vec<i64>, expires_at: Option<i64>| {
            let mut d = Document::new();
            d.insert("_id", Value::Int64(next_id));
            next_id += 1;
            match expires_at {
                Some(ms) => {
                    d.insert(EXPIRES_AT, Value::DateTime(ms));
                    expiries.push(ms);
                }
                None => live += 1,
            }
            engine.insert("shop", "s", &d).unwrap();
        };
        // The backlog: more than one pass, all due in 1 s.
        let due = now_ms() + 1000;
        for _ in 0..TTL_PASS_DOCS + 2000 {
            insert(&mut expiries, Some(due));
        }

        let pacer = TtlPacer::new(pacing, clock.monotonic());
        let max_lag_ms = i64::try_from(pacing.max_lag.as_millis()).unwrap();
        let end = clock.peek() + Duration::from_secs(240);
        let mut next_pass = clock.peek();
        let mut deleted = 0u64;
        while clock.peek() < end {
            // Concurrent writes: 5 documents due 2 s later and 5 that never expire per step.
            for _ in 0..5 {
                insert(&mut expiries, Some(now_ms() + 2000));
                insert(&mut expiries, None);
            }
            if clock.peek() >= next_pass {
                let started = clock.monotonic();
                let outcome = engine.ttl_sweep(TTL_PASS_DOCS).unwrap();
                deleted += outcome.deleted;
                clock.advance(Duration::from_millis(outcome.deleted));
                let wait = match pacer.after_pass(started, clock.monotonic(), outcome) {
                    Step::Idle => pacing.interval,
                    Step::Pause(d) => d,
                    other => panic!("unexpected {other:?}"),
                };
                next_pass = clock.peek() + wait;
            }
            // The sweeper deletes in expiry order, so the documents due `max_lag` ago are all
            // gone exactly when at least as many were deleted.
            let cutoff = now_ms() - max_lag_ms;
            let overdue = expiries.iter().filter(|&&ms| ms <= cutoff).count() as u64;
            assert!(
                overdue <= deleted,
                "{overdue} documents due before {cutoff} ms, only {deleted} deleted"
            );
            let step = next_pass.saturating_sub(clock.peek());
            clock.advance(step.min(Duration::from_secs(1)));
        }

        // Physically gone, not hidden: with TTL off only the live documents remain.
        clock.advance(Duration::from_secs(3));
        deleted += engine.ttl_sweep(usize::MAX).unwrap().deleted;
        assert_eq!(deleted, expiries.len() as u64);
        engine
            .query("shop", "ALTER COLLECTION s SET (ttl = false)", &none)
            .unwrap();
        let rows = engine.query("shop", "FROM s", &none).unwrap().rows;
        assert_eq!(rows.len(), live);
    }

    /// PD-232: the GC step moves the threshold to `now − ttl` (never past the HLC), removes the
    /// shadowed versions of an updated document and keeps its latest value readable.
    #[test]
    fn pd_232_gc_step_collects_versions_older_than_the_ttl() {
        let dir = tempfile::tempdir().unwrap();
        let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
        let engine = EmbeddedDb::open_with_options(
            Arc::new(StdFileSystem),
            dir.path(),
            Arc::clone(&clock),
            Arc::new(OsRng),
            small_options(),
        )
        .unwrap();
        let none = Params::default();
        engine.query("shop", "CREATE DATABASE shop", &none).unwrap();
        engine
            .query("shop", "CREATE COLLECTION orders", &none)
            .unwrap();
        engine
            .query("shop", "INSERT INTO orders VALUE {_id: 1, n: 0}", &none)
            .unwrap();
        for n in 1..=20 {
            let statement = format!("UPDATE orders SET n = {n} WHERE _id = 1");
            engine.query("shop", statement.as_str(), &none).unwrap();
        }

        // A TTL of one hour: the threshold lands one hour back, below every write.
        let hour = Duration::from_secs(3600);
        let before = wall_ns();
        assert!(matches!(
            gc_step(&engine, clock.as_ref(), windows(hour)),
            Step::Idle
        ));
        let after = wall_ns();
        let t = engine.gc_threshold().wall;
        let hour_ns = u64::try_from(hour.as_nanos()).unwrap();
        assert!(
            (before - hour_ns..=after - hour_ns).contains(&t),
            "threshold {t}"
        );

        // A zero TTL (below the setting's minimum, test only): every write is old enough; after
        // the step nothing is left for a second pass at the same threshold (the deletion itself
        // is `collect_garbage`'s, covered in rustegon-sim tests/backup.rs).
        assert!(matches!(
            gc_step(&engine, clock.as_ref(), windows(Duration::ZERO)),
            Step::Idle
        ));
        let threshold = engine.gc_threshold();
        assert!(threshold.wall >= after);
        let again = engine.collect_garbage(threshold).unwrap();
        assert_eq!(again.versions_removed, 0);
        let rows = engine
            .query("shop", "FROM orders WHERE _id = 1", &none)
            .unwrap()
            .rows;
        assert_eq!(rows.len(), 1);
        assert!(format!("{:?}", rows[0]).contains("20"), "{:?}", rows[0]);
    }
}
