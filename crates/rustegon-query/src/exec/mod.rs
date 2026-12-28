// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The executor (query-engine.md §2 "Executor", §5, §9): batched pull iterators over a
//! [`QueryStore`] — one transaction of the caller.
//!
//! **Statement atomicity.** Every statement runs under a savepoint of the caller's
//! transaction: a request error after some writes (e.g. a duplicate key on the 5th row of an
//! `UPDATE`) rolls the statement's writes back and leaves the transaction usable. Transaction
//! errors are returned as [`ExecError::Txn`] for the caller's retry loop.
//!
//! **Batches.** Sources produce batches of at most [`ExecOptions::batch_rows`] rows (default
//! 1024) or [`ExecOptions::batch_bytes`] (default 1 MiB); index ranges are read by pages of
//! `batch_rows` entries.
//!
//! **Deadlines and cancellation** (FR-QL-008, TC-QL-008). The [`Interrupt`] (`RGN-5006`
//! deadline on the executor's [`Clock`], `RGN-5005` cancellation flag) is checked before every
//! source batch and index page, before and after an in-memory sort, before every batch drained
//! from a sort, and before every `batch_rows` written rows. The work done after a deadline passes
//! is therefore at most one batch (read or written) or one sort of rows already in memory; the
//! statement's writes are rolled back with the statement savepoint.
//! `OPTIONS (max_time_ms = n)` adds a deadline `n` ms after the statement starts (after
//! binding); a cursor's deadline covers all its batches.
//!
//! **Memory.** Blocking operators (`Sort`, `TopK`, `Group`) and the row set of a write
//! statement are bounded by [`ExecOptions::memory_limit`] (per stage, default 100 MiB,
//! database-engine.md §5); beyond it the query fails with `RGN-5004`, unless the statement or
//! the request allows disk use and the executor was given a spill directory
//! ([`ExecOptions::spill`]): `Sort`, `TopK` and `Group` then write sorted runs to temporary
//! files and merge them, with the results of the in-memory run (FR-AGG-002; `exec::spill`).
//!
//! **Aggregation** (FR-AGG-001, query-language.md §7.1). `GROUP BY` / `HAVING` and the `|>`
//! stages are operators over the projected rows of the read (`pipeline`).
//!
//! **Access paths.** Reads are planned with the cost-based chooser
//! ([`CostBasedChooser`]) over the statistics the store returns
//! ([`QueryStore::collection_stats`]); without statistics it applies the rule-based choice.
//! Every executed index access is counted in the store's [`IndexUsageRegistry`] (FR-IDX-004).

mod cursor;
mod explain;
pub(crate) mod partials;
mod pipeline;
mod project;
mod read;
mod sketch;
mod spill;
mod stages;
mod window;
mod write;

use std::{
    ops::Bound,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use rustegon_catalog::{CollectionDescriptor, IndexDescriptor};
use rustegon_common::{Error, ErrorCode};
use rustegon_doc::{Document, Value};
use rustegon_index::IndexPage;
use rustegon_sim_api::{Clock, Rng};

pub use self::{
    cursor::{
        CursorBatch, CursorLimits, DEFAULT_CURSOR_BATCH_BYTES, DEFAULT_CURSOR_BATCH_ROWS,
        QueryCursor, open_cursor,
    },
    explain::EXPLAIN_FORMAT,
    read::RowStream,
    spill::SpillConfig,
};
use crate::{
    ast::Statement,
    bind::{Binder, BoundQuery, BoundStatement, CatalogView, IndexHint},
    error::{ExecError, ExecResult},
    expr::EvalCtx,
    params::Params,
    plan::{CostBasedChooser, PhysicalPlan, plan_query},
    stats::{CollectionStats, CostConfig, IndexUsageRegistry},
};

/// Default rows per batch (query-engine.md §2).
pub const DEFAULT_BATCH_ROWS: usize = 1024;
/// Default bytes per batch (query-engine.md §2).
pub const DEFAULT_BATCH_BYTES: usize = 1 << 20;
/// Default memory limit of one blocking stage (database-engine.md §5: per-stage 100 MiB).
pub const DEFAULT_MEMORY_LIMIT: usize = 100 << 20;
/// Name of the per-statement savepoint.
pub(crate) const STATEMENT_SAVEPOINT: &str = "rustegon.query.statement";

/// Storage seen by the executor: reads and writes inside one transaction of the caller.
///
/// Writes go through the caller's single write path, which runs the collection's validators,
/// then maintains its indexes, then writes the document (FR-SCH-002, FR-IDX-002), and keeps the
/// server-maintained fields (`_rev`, `_createdAt`, `_updatedAt`).
pub trait QueryStore: CatalogView {
    /// The document whose `_id` is `id`.
    ///
    /// # Errors
    /// Transaction or decoding errors.
    fn get(&mut self, coll: &CollectionDescriptor, id: &Value) -> ExecResult<Option<Document>>;

    /// Documents of `coll` with keys in `[start, end)`, ascending, at most `max` (a store may
    /// leave out documents its readers must not see, e.g. expired ones, FR-TTL-002), and where
    /// to continue: `None` once the span is exhausted. A store may stop before `max` documents,
    /// even at none, with a key to continue from (range fragments pausing at their budget,
    /// PD-750 increment 4b), so that the caller checks its interrupt between calls.
    ///
    /// # Errors
    /// Transaction or decoding errors.
    fn scan(
        &mut self,
        coll: &CollectionDescriptor,
        start: &[u8],
        end: &[u8],
        max: usize,
    ) -> ExecResult<(KeyedDocs, Option<Vec<u8>>)>;

    /// The partial aggregates of the statement's `Group` stage over every document of `coll`
    /// (query-engine.md §6, PD-750): one encoded partial per range part (or per budget of a
    /// part, `interrupt` checked between fragment requests), in key order, read as
    /// [`QueryStore::scan`] reads, the hidden documents left out. `accept` is called first
    /// with the stages the store would push; `None` when it pushes none for `coll`, `accept`
    /// refused them, or a fragment could not compute them (the caller groups the documents).
    ///
    /// # Errors
    /// Transaction errors.
    fn group_partials(
        &mut self,
        coll: &CollectionDescriptor,
        accept: &mut dyn FnMut(&[u8]) -> bool,
        interrupt: &Interrupt,
    ) -> ExecResult<Option<Vec<Vec<u8>>>> {
        let _ = (coll, accept, interrupt);
        Ok(None)
    }

    /// The documents of `coll` that range fragments selected for the statement's `ORDER BY …
    /// LIMIT` (query-engine.md §6, PD-750 increment 3): a superset of the visible documents the
    /// sort keeps, read as [`QueryStore::scan`] reads. `accept` is called first with the stages
    /// the store would push; `None` when it pushes none for `coll`, `accept` refused them, or a
    /// fragment declined (the caller scans every document).
    ///
    /// # Errors
    /// Transaction or decoding errors.
    fn top_rows(
        &mut self,
        coll: &CollectionDescriptor,
        accept: &mut dyn FnMut(&[u8]) -> bool,
        interrupt: &Interrupt,
    ) -> ExecResult<Option<KeyedDocs>> {
        let _ = (coll, accept, interrupt);
        Ok(None)
    }

    /// The stages the store pushes to the range fragments of `coll` for the statement
    /// (PD-750): `EXPLAIN` reports which operators run in the fragments.
    ///
    /// # Errors
    /// Transaction errors.
    fn pushed_stages(&mut self, coll: &CollectionDescriptor) -> ExecResult<PushedStages> {
        let _ = coll;
        Ok(PushedStages::default())
    }

    /// At most `max` index entries within `[lower, upper]` strictly after the raw entry key
    /// `after` (`rustegon_index::scan_index_page`; the page's `resume` continues the range).
    /// Entries of documents `coll` hides from its readers may be left out (FR-TTL-002).
    ///
    /// # Errors
    /// Transaction errors, invalid bounds.
    fn scan_index(
        &mut self,
        coll: &CollectionDescriptor,
        index: &IndexDescriptor,
        lower: Bound<&[Option<Value>]>,
        upper: Bound<&[Option<Value>]>,
        after: Option<&[u8]>,
        max: usize,
    ) -> ExecResult<IndexPage>;

    /// The document an index entry points to (`id_element` = `enc(_id)`).
    ///
    /// # Errors
    /// Transaction or decoding errors.
    fn fetch(
        &mut self,
        coll: &CollectionDescriptor,
        id_element: &[u8],
    ) -> ExecResult<Option<Document>>;

    /// Inserts a user document into `database.collection` (created implicitly when allowed)
    /// and returns the stored document.
    ///
    /// # Errors
    /// `RGN-1005` (duplicate `_id` or unique key), validator and limit errors, transaction
    /// errors.
    fn insert(&mut self, database: &str, collection: &str, doc: Document) -> ExecResult<Document>;

    /// Replaces `old` by `new` (server-maintained fields of `new` are recomputed) and returns
    /// the stored document.
    ///
    /// # Errors
    /// `RGN-1001` (`_id` changed), validator, index and limit errors, transaction errors.
    fn replace(
        &mut self,
        coll: &CollectionDescriptor,
        old: &Document,
        new: Document,
    ) -> ExecResult<Document>;

    /// Deletes `old`.
    ///
    /// # Errors
    /// Transaction errors.
    fn delete(&mut self, coll: &CollectionDescriptor, old: &Document) -> ExecResult<()>;

    /// The counters `names` of the document `id` of `coll`, just read in this transaction
    /// (`counter(name)`, PD-321): `None` for a counter never incremented.
    ///
    /// # Errors
    /// `RGN-1009` (a value outside i64), transaction errors.
    fn counters(
        &mut self,
        coll: &CollectionDescriptor,
        id: &Value,
        names: &[String],
    ) -> ExecResult<Vec<Option<i64>>>;

    /// `now()`: the transaction timestamp in ms since the Unix epoch.
    fn now_ms(&self) -> i64;

    /// Sets a savepoint of the transaction.
    ///
    /// # Errors
    /// Transaction errors.
    fn savepoint(&mut self, name: &str) -> ExecResult<()>;

    /// Rolls back to a savepoint (which remains).
    ///
    /// # Errors
    /// Transaction errors.
    fn rollback_to_savepoint(&mut self, name: &str) -> ExecResult<()>;

    /// Releases a savepoint.
    ///
    /// # Errors
    /// Transaction errors.
    fn release_savepoint(&mut self, name: &str) -> ExecResult<()>;

    /// Optimizer statistics of `coll` (`None`: never analyzed, or the store keeps none; reads
    /// are then planned by the rules). Statistics are advisory: they may be stale or come from
    /// another snapshot than the transaction's, and must not be read through the transaction
    /// (they would join its read set).
    ///
    /// # Errors
    /// Store errors (the default implementation has none).
    fn collection_stats(
        &mut self,
        _coll: &CollectionDescriptor,
    ) -> ExecResult<Option<Arc<CollectionStats>>> {
        Ok(None)
    }

    /// The node's index usage counters (FR-IDX-004), `None` if the store does not keep them.
    fn index_usage(&self) -> Option<&IndexUsageRegistry> {
        None
    }
}

/// Deadline and cancellation hook (FR-QL-008, module docs "Deadlines and cancellation").
#[derive(Clone, Default)]
pub struct Interrupt {
    deadline: Option<(Arc<dyn Clock>, Duration)>,
    /// Every flag that cancels the work (a statement's own `KILL QUERY` flag, the remote
    /// cancel of the transaction or cursor it runs in, …): any one set cancels.
    cancel: Vec<Arc<AtomicBool>>,
}

impl std::fmt::Debug for Interrupt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Interrupt")
            .field("deadline", &self.deadline.as_ref().map(|(_, d)| *d))
            .field("cancel_flags", &self.cancel.len())
            .finish()
    }
}

impl Interrupt {
    /// No deadline, not cancellable.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// Fails once `clock.monotonic()` passes `at`.
    #[must_use]
    pub fn with_deadline(mut self, clock: Arc<dyn Clock>, at: Duration) -> Self {
        self.deadline = Some(match self.deadline.take() {
            Some((c, old)) if old <= at => (c, old),
            _ => (clock, at),
        });
        self
    }

    /// Also fails once `flag` is set (`KILL QUERY`, client disconnect, remote cancel of the
    /// enclosing transaction or cursor); flags added before keep cancelling.
    #[must_use]
    pub fn with_cancel(mut self, flag: Arc<AtomicBool>) -> Self {
        if !self.cancel.iter().any(|f| Arc::ptr_eq(f, &flag)) {
            self.cancel.push(flag);
        }
        self
    }

    /// The flags that cancel the work, for waits below the executor (locks).
    #[must_use]
    pub fn cancel_flags(&self) -> Vec<Arc<AtomicBool>> {
        self.cancel.clone()
    }

    /// Checks the deadline and the cancellation flag.
    ///
    /// # Errors
    /// `RGN-5005 Cancelled`, `RGN-5006 DeadlineExceeded`.
    pub fn check(&self) -> Result<(), Error> {
        // Relaxed: the flag carries no data; a late observation only delays the stop by one
        // batch.
        if self.cancel.iter().any(|c| c.load(Ordering::Relaxed)) {
            return Err(Error::new(ErrorCode::Cancelled, "query cancelled"));
        }
        if let Some((clock, at)) = &self.deadline
            && clock.monotonic() >= *at
        {
            return Err(Error::new(
                ErrorCode::DeadlineExceeded,
                "query deadline exceeded",
            ));
        }
        Ok(())
    }
}

/// Bytes of the rows the blocking stages of one execution hold between two batches
/// (approximate; PD-814): a cursor left open keeps them until they are read.
#[derive(Debug, Clone, Default)]
pub struct HeldBytes(Arc<AtomicUsize>);

impl HeldBytes {
    /// The bytes held now.
    #[must_use]
    pub fn get(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

/// Executor settings.
#[derive(Clone)]
pub struct ExecOptions {
    /// Rows per batch.
    pub batch_rows: usize,
    /// Bytes per batch (approximate).
    pub batch_bytes: usize,
    /// Memory of one blocking stage (approximate bytes).
    pub memory_limit: usize,
    /// What this execution holds. A clone counts into the same total: the embedded engine
    /// gives every execution its own.
    pub held: HeldBytes,
    /// Deadline / cancellation.
    pub interrupt: Interrupt,
    /// Clock for `OPTIONS (max_time_ms = …)` (no clock: the option is not enforced).
    pub clock: Option<Arc<dyn Clock>>,
    /// Overrides the access-path hint of reads (`IndexHint::CollectionScan` for
    /// index-vs-scan equivalence tests).
    pub index_override: Option<IndexHint>,
    /// Access-path chooser of reads.
    pub optimizer: Optimizer,
    /// `query.cost.*` constants of the cost model (query-engine.md §3).
    pub cost: CostConfig,
    /// The request allows blocking stages to spill (the `allow_disk_use` flag of the gRPC /
    /// REST `ExecOptions`); same effect as `OPTIONS (allow_disk_use = true)` in the statement.
    pub allow_disk_use: bool,
    /// Where blocking stages spill (FR-AGG-002). `None`: no spilling, a stage beyond
    /// [`ExecOptions::memory_limit`] fails with `RGN-5004` even when disk use is allowed. The
    /// embedded engine sets it to `<store>/query-spill` when the caller leaves it unset.
    pub spill: Option<SpillConfig>,
    /// The random source of `SAMPLE` (query-language.md §7.1; ADR-029: never a direct RNG).
    /// `None`: a statement that needs one fails. The embedded engine sets it to the store's
    /// when the caller leaves it unset.
    pub rng: Option<Arc<dyn Rng>>,
}

/// Which access-path chooser plans reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Optimizer {
    /// Cost-based with the store's statistics; rule-based when there are none (the default).
    #[default]
    CostBased,
    /// Always rule-based (ignores statistics).
    RuleBased,
}

impl std::fmt::Debug for ExecOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecOptions")
            .field("batch_rows", &self.batch_rows)
            .field("batch_bytes", &self.batch_bytes)
            .field("memory_limit", &self.memory_limit)
            .field("held", &self.held)
            .field("interrupt", &self.interrupt)
            .field("clock", &self.clock.is_some())
            .field("index_override", &self.index_override)
            .field("optimizer", &self.optimizer)
            .field("cost", &self.cost)
            .field("allow_disk_use", &self.allow_disk_use)
            .field("spill", &self.spill)
            .field("rng", &self.rng.is_some())
            .finish()
    }
}

impl Default for ExecOptions {
    fn default() -> Self {
        Self {
            batch_rows: DEFAULT_BATCH_ROWS,
            batch_bytes: DEFAULT_BATCH_BYTES,
            memory_limit: DEFAULT_MEMORY_LIMIT,
            held: HeldBytes::default(),
            interrupt: Interrupt::none(),
            clock: None,
            index_override: None,
            optimizer: Optimizer::default(),
            cost: CostConfig::default(),
            allow_disk_use: false,
            spill: None,
            rng: None,
        }
    }
}

/// The result of one statement.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct QueryResult {
    /// Result rows (`RETURNING` rows for writes; one plan row for `EXPLAIN`).
    pub rows: Vec<Value>,
    /// Documents inserted (an `UPSERT` that inserted counts here).
    pub inserted: u64,
    /// Documents updated (an `UPSERT` that replaced counts here).
    pub updated: u64,
    /// Documents deleted.
    pub deleted: u64,
    /// Warnings (total functions that returned `null` for invalid input, §4.2).
    pub warnings: u64,
}

impl QueryResult {
    /// Documents written.
    #[must_use]
    pub fn affected(&self) -> u64 {
        self.inserted + self.updated + self.deleted
    }

    /// The rows that are documents (objects), in order.
    #[must_use]
    pub fn documents(&self) -> Vec<Document> {
        self.rows
            .iter()
            .filter_map(|r| match r {
                Value::Object(d) => Some(d.clone()),
                _ => None,
            })
            .collect()
    }
}

/// The stages a store pushes to range fragments ([`QueryStore::pushed_stages`]; stages formats
/// of `crate::fragment`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PushedStages {
    /// Filter only (format 1).
    pub filter: Option<Vec<u8>>,
    /// Filter and projection (format 4).
    pub rows: Option<Vec<u8>>,
    /// Partial aggregates (format 2).
    pub group: Option<Vec<u8>>,
    /// Top rows (format 3).
    pub top: Option<Vec<u8>>,
}

/// Documents with their stored keys, in key order ([`QueryStore::top_rows`]).
pub type KeyedDocs = Vec<(Vec<u8>, Document)>;

/// Per-execution context shared by the operators.
pub(crate) struct ExecCtx<'a> {
    pub store: &'a mut dyn QueryStore,
    pub eval: &'a EvalCtx,
    pub opts: &'a ExecOptions,
    pub interrupt: Interrupt,
    /// Per-operator statistics of `EXPLAIN ANALYZE`.
    pub profile: Option<read::Profile>,
}

impl ExecCtx<'_> {
    /// Where a blocking stage may spill: the configured directory, when the statement
    /// (`statement`: its `OPTIONS (allow_disk_use = true)`) or the request allows disk use.
    pub(crate) fn spill(&self, statement: bool) -> Option<SpillConfig> {
        self.opts
            .spill
            .clone()
            .filter(|_| statement || self.opts.allow_disk_use)
    }
}

/// Binds, plans and executes `stmt` in the store's transaction (the stable entry point used by
/// the embedded API and by differential tests).
///
/// # Errors
/// [`ExecError::Query`] for request errors (the statement's writes are rolled back),
/// [`ExecError::Txn`] for transaction errors (retry the transaction).
pub fn execute(
    store: &mut dyn QueryStore,
    session_db: &str,
    stmt: &Statement,
    params: &Params,
    opts: &ExecOptions,
) -> ExecResult<QueryResult> {
    store.savepoint(STATEMENT_SAVEPOINT)?;
    let result = run(store, session_db, stmt, params, opts);
    match &result {
        Err(ExecError::Query(_)) => {
            store.rollback_to_savepoint(STATEMENT_SAVEPOINT)?;
            store.release_savepoint(STATEMENT_SAVEPOINT)?;
        }
        Ok(_) => store.release_savepoint(STATEMENT_SAVEPOINT)?,
        // The transaction will restart (or abort): its savepoints are gone anyway.
        Err(ExecError::Txn(_)) => {}
    }
    result
}

fn run(
    store: &mut dyn QueryStore,
    session_db: &str,
    stmt: &Statement,
    params: &Params,
    opts: &ExecOptions,
) -> ExecResult<QueryResult> {
    let bound = {
        let mut binder = Binder {
            catalog: store as &mut dyn CatalogView,
            session_db,
            params,
        };
        binder.bind(stmt)?
    };
    let eval = EvalCtx::new(store.now_ms());
    let mut interrupt = opts.interrupt.clone();
    if let (Some(ms), Some(clock)) = (statement_max_time(&bound), &opts.clock) {
        let at = clock.monotonic() + Duration::from_millis(ms);
        interrupt = interrupt.with_deadline(Arc::clone(clock), at);
    }
    interrupt.check()?;
    let mut cx = ExecCtx {
        store,
        eval: &eval,
        opts,
        interrupt,
        profile: None,
    };
    let mut result = match bound {
        BoundStatement::Query(q) => {
            let plan = Arc::new(plan_read(&mut *cx.store, &q, opts)?);
            QueryResult {
                rows: read::collect(&mut cx, &plan)?,
                ..QueryResult::default()
            }
        }
        BoundStatement::Explain { analyze, statement } => QueryResult {
            rows: vec![explain::explain(&mut cx, &statement, analyze)?],
            ..QueryResult::default()
        },
        BoundStatement::Sink(s) => write::sink(&mut cx, &s)?,
        BoundStatement::Insert(i) => write::insert(&mut cx, &i)?,
        BoundStatement::Update(u) => write::update(&mut cx, &u)?,
        BoundStatement::Delete(d) => write::delete(&mut cx, &d)?,
        BoundStatement::Upsert(u) => write::upsert(&mut cx, &u)?,
    };
    result.warnings = eval.warnings();
    Ok(result)
}

pub(crate) fn statement_max_time(s: &BoundStatement) -> Option<u64> {
    match s {
        BoundStatement::Query(q) => q.options.max_time_ms,
        BoundStatement::Sink(s) => s.source.options.max_time_ms,
        BoundStatement::Update(u) => u.source.options.max_time_ms,
        BoundStatement::Delete(d) => d.source.options.max_time_ms,
        BoundStatement::Explain { statement, .. } => statement_max_time(statement),
        BoundStatement::Insert(_) | BoundStatement::Upsert(_) => None,
    }
}

/// Plans a read (`SELECT`, the row source of `UPDATE` / `DELETE` / `INSERT … SELECT`): applies
/// [`ExecOptions::index_override`], then the chooser of [`ExecOptions::optimizer`] with the
/// target collection's statistics (FR-QL-001; query-engine.md §3).
///
/// # Errors
/// Store errors while reading the statistics, planning errors.
pub(crate) fn plan_read(
    store: &mut dyn QueryStore,
    q: &BoundQuery,
    opts: &ExecOptions,
) -> ExecResult<PhysicalPlan> {
    let overridden;
    let q = match &opts.index_override {
        Some(h) => {
            let mut c = q.clone();
            c.options.index = h.clone();
            overridden = c;
            &overridden
        }
        None => q,
    };
    let stats = match (opts.optimizer, &q.target.collection) {
        (Optimizer::CostBased, Some(coll)) => store.collection_stats(coll)?,
        _ => None,
    };
    let chooser = CostBasedChooser::new(stats.as_deref(), opts.cost);
    Ok(plan_query(q, &chooser)?)
}

#[cfg(test)]
mod interrupt_tests {
    use super::*;

    #[test]
    fn interrupt_cancels_on_any_of_its_flags() {
        let statement = Arc::new(AtomicBool::new(false));
        let transaction = Arc::new(AtomicBool::new(false));
        let i = Interrupt::none()
            .with_cancel(Arc::clone(&statement))
            .with_cancel(Arc::clone(&transaction))
            .with_cancel(Arc::clone(&transaction));
        assert!(i.check().is_ok());
        transaction.store(true, Ordering::Relaxed);
        assert_eq!(i.check().map_err(|e| e.code()), Err(ErrorCode::Cancelled));
        transaction.store(false, Ordering::Relaxed);
        statement.store(true, Ordering::Relaxed);
        assert_eq!(i.check().map_err(|e| e.code()), Err(ErrorCode::Cancelled));
    }
}
