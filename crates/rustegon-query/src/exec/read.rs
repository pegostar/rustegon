// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Read operators: `Source` (primary get/scan, index scan with fetch or covered, collection
//! scan) → `Filter` → `Resume` → `Sort` | `TopK` → `Limit` → `Project` → the pipeline stages
//! ([`super::pipeline`]), each a batched pull iterator.
//!
//! The pipeline owns its plan (`Arc`), so it can outlive one call: a cursor keeps it between
//! `getMore` calls (query-engine.md §7). Every source streams: collection and primary scans
//! resume after the last key read, index scans read their ranges by pages
//! ([`QueryStore::scan_index`](super::QueryStore::scan_index)), so memory is bounded by a batch
//! except in the blocking `Sort` (bounded by the memory limit; beyond it an external merge sort
//! when disk use is allowed, FR-AGG-002).
//!
//! `Resume` (keyset continuation, FR-QL-007) drops the rows up to and including a [`Position`]
//! in the stream's order — `(ORDER BY keys, _id)`, the order `Sort`, `TopK` and index order all
//! produce — so a resumed query returns exactly the rows after the last one returned.
//!
//! With a [`Profile`] every operator is wrapped in an `Instrumented` operator counting its rows,
//! batches and (inclusive) time on the executor's clock (`EXPLAIN ANALYZE`, FR-QL-005).

use std::{
    cmp::Ordering,
    collections::{BinaryHeap, HashSet, VecDeque},
    ops::Bound,
    sync::{Arc, Mutex, PoisonError, atomic::Ordering as AtomicOrdering},
    time::Duration,
};

use rustegon_catalog::IndexDescriptor;
use rustegon_common::{Error, ErrorCode};
use rustegon_doc::{
    Document, Value,
    compare::compare,
    keyspace::{Family, ShardHash, document_key, family_prefix},
};
use rustegon_index::IndexHit;

use super::{
    ExecCtx, HeldBytes,
    project::project_plan,
    spill::{Merger, Reader, RunReader, RunWriter, SpillConfig, put_val, put_value},
};
use crate::{
    bind::{BoundSelect, SortKey},
    error::ExecResult,
    expr::{EvalCtx, Scope, Val, eval, eval_predicate, ops::approx_size},
    plan::{AccessPath, KeyRange, OrderStrategy, PhysicalPlan},
    stats::IndexAccess,
};

/// A row flowing through the operators: the document (or covered fields) and whether it must
/// be re-checked against the whole predicate.
pub(crate) struct Row {
    pub value: Value,
    pub recheck: bool,
}

/// A batched pull iterator (`Send`: a cursor may move between threads between calls).
pub(crate) trait Operator: Send {
    /// The next batch, `None` when exhausted.
    fn next_batch(&mut self, cx: &mut ExecCtx<'_>) -> ExecResult<Option<Vec<Row>>>;
}

/// One operator of a read pipeline (shared by the executor and `EXPLAIN`, so that profile
/// slots and plan nodes correspond one to one).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    Source,
    Filter,
    Resume,
    Sort,
    TopK,
    Limit,
    Project,
    /// The pipeline stage at this index of [`PhysicalPlan::pipeline`].
    Pipe(usize),
}

/// The stages of `plan`, innermost (the source) first.
pub(crate) fn stages(plan: &PhysicalPlan, with_projection: bool, resume: bool) -> Vec<Stage> {
    let mut out = vec![Stage::Source];
    if plan.residual.is_some() || plan.recheck.is_some() {
        out.push(Stage::Filter);
    }
    if resume {
        out.push(Stage::Resume);
    }
    match &plan.order {
        OrderStrategy::Sort(_) => out.push(Stage::Sort),
        OrderStrategy::TopK { .. } => out.push(Stage::TopK),
        OrderStrategy::None | OrderStrategy::IndexOrder(_) => {}
    }
    if plan.limit.is_some() || plan.offset > 0 {
        out.push(Stage::Limit);
    }
    if with_projection {
        if plan.select != BoundSelect::Document {
            out.push(Stage::Project);
        }
        // Stages read projected rows, so they only exist in a projecting pipeline (writes
        // never have any).
        out.extend((0..plan.pipeline.len()).map(Stage::Pipe));
    }
    out
}

/// The `ORDER BY` keys of a plan (empty without `ORDER BY`).
pub(crate) fn order_keys(plan: &PhysicalPlan) -> &[SortKey] {
    match &plan.order {
        OrderStrategy::None => &[],
        OrderStrategy::IndexOrder(k)
        | OrderStrategy::Sort(k)
        | OrderStrategy::TopK { keys: k, .. } => k,
    }
}

/// Measured execution of one operator (`EXPLAIN ANALYZE`).
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct OpStats {
    /// Rows returned.
    pub rows: u64,
    /// Non-empty batches returned.
    pub batches: u64,
    /// Inclusive time (operator and its inputs); `None` without an executor clock.
    pub time: Option<Duration>,
}

/// Per-operator statistics of one execution, indexed like [`stages`].
#[derive(Debug, Clone, Default)]
pub(crate) struct Profile(Arc<Mutex<Vec<OpStats>>>);

impl Profile {
    fn record(&self, slot: usize, rows: usize, time: Option<Duration>) {
        // A poisoned lock only means a panic elsewhere; the counters are still usable.
        let mut v = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if v.len() <= slot {
            v.resize(slot + 1, OpStats::default());
        }
        if let Some(s) = v.get_mut(slot) {
            if rows > 0 {
                s.rows += u64::try_from(rows).unwrap_or(u64::MAX);
                s.batches += 1;
            }
            if let Some(t) = time {
                s.time = Some(s.time.unwrap_or_default() + t);
            }
        }
    }

    /// The statistics of every slot.
    pub(crate) fn snapshot(&self) -> Vec<OpStats> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// A row's place in the stream order `(ORDER BY keys, _id)` (keyset continuation).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Position {
    /// Values of the `ORDER BY` keys (`None`: `missing`).
    pub keys: Vec<Val>,
    /// `_id` of the row.
    pub id: Val,
}

impl Position {
    /// The position of `row` for `keys`.
    pub(crate) fn of(row: &Value, keys: &[SortKey], ctx: &EvalCtx) -> Result<Self, Error> {
        let scope = Scope::new(Some(row), ctx);
        let mut vals = Vec::with_capacity(keys.len());
        for k in keys {
            vals.push(eval(&k.expr, &scope)?);
        }
        Ok(Self {
            keys: vals,
            id: row_id(row),
        })
    }
}

fn row_id(row: &Value) -> Val {
    match row {
        Value::Object(d) => d.get("_id").cloned(),
        _ => None,
    }
}

/// Stream order of two rows: keys (each in its direction), then `_id` ascending (planner docs:
/// ties are ordered by `_id` both by `Sort` and by index order).
pub(super) fn order_by(
    a_keys: &[Val],
    a_id: &Val,
    b_keys: &[Val],
    b_id: &Val,
    desc: &[bool],
) -> Ordering {
    for ((a, b), d) in a_keys.iter().zip(b_keys).zip(desc) {
        let o = compare(a.as_ref(), b.as_ref());
        if o != Ordering::Equal {
            return if *d { o.reverse() } else { o };
        }
    }
    compare(a_id.as_ref(), b_id.as_ref())
}

/// Options of a pipeline beyond its plan.
#[derive(Debug, Clone, Default)]
pub(crate) struct StreamConfig {
    /// Return only the rows after this position.
    pub resume: Option<Position>,
    /// Record per-operator statistics.
    pub profile: Option<Profile>,
}

/// The operator pipeline of a plan (without projection when `with_projection` is false).
pub struct RowStream {
    root: Box<dyn Operator>,
}

impl std::fmt::Debug for RowStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RowStream").finish_non_exhaustive()
    }
}

impl RowStream {
    pub(crate) fn new(plan: &Arc<PhysicalPlan>, with_projection: bool, cfg: StreamConfig) -> Self {
        let mut resume = cfg.resume;
        let stages = stages(plan, with_projection, resume.is_some());
        let fragments = resume.is_none() && stages.contains(&Stage::TopK);
        // A sort reads its whole input whatever the limit; otherwise the limit bounds what
        // the source has to read (PD-233).
        let sorted = stages
            .iter()
            .any(|s| matches!(s, Stage::Sort | Stage::TopK));
        let cap = plan
            .limit
            .filter(|_| !sorted)
            .map(|l| usize::try_from(plan.offset.saturating_add(l)).unwrap_or(usize::MAX));
        let mut op: Box<dyn Operator> = Box::new(Source::new(Arc::clone(plan), cap, fragments));
        for (slot, stage) in stages.into_iter().enumerate() {
            op = match stage {
                Stage::Source => op,
                Stage::Filter => Box::new(FilterOp {
                    input: op,
                    plan: Arc::clone(plan),
                }),
                Stage::Resume => match resume.take() {
                    Some(after) => Box::new(ResumeOp {
                        input: op,
                        keys: order_keys(plan).to_vec(),
                        desc: order_keys(plan).iter().map(|k| k.descending).collect(),
                        after,
                    }),
                    None => op,
                },
                Stage::Sort | Stage::TopK => {
                    let k = match &plan.order {
                        OrderStrategy::TopK { k, .. } => Some(*k),
                        _ => None,
                    };
                    Box::new(SortOp::new(op, order_keys(plan), k, plan.allow_disk_use))
                }
                Stage::Limit => Box::new(LimitOp {
                    input: op,
                    skip: plan.offset,
                    left: plan.limit,
                }),
                Stage::Project => Box::new(ProjectOp {
                    input: op,
                    plan: Arc::clone(plan),
                }),
                Stage::Pipe(at) => super::pipeline::operator(op, plan, at),
            };
            if let Some(p) = &cfg.profile {
                op = Box::new(Instrumented {
                    input: op,
                    slot,
                    profile: p.clone(),
                });
            }
        }
        Self { root: op }
    }

    pub(crate) fn next_batch(&mut self, cx: &mut ExecCtx<'_>) -> ExecResult<Option<Vec<Row>>> {
        self.root.next_batch(cx)
    }
}

/// Runs a read plan and returns the projected rows.
pub(crate) fn collect(cx: &mut ExecCtx<'_>, plan: &Arc<PhysicalPlan>) -> ExecResult<Vec<Value>> {
    let cfg = StreamConfig {
        resume: None,
        profile: cx.profile.clone(),
    };
    let mut stream = RowStream::new(plan, true, cfg);
    let mut out = Vec::new();
    while let Some(batch) = stream.next_batch(cx)? {
        out.extend(batch.into_iter().map(|r| r.value));
    }
    Ok(out)
}

/// Runs a read plan and returns the matching documents (row source of writes), bounded by the
/// memory limit.
pub(crate) fn collect_documents(
    cx: &mut ExecCtx<'_>,
    plan: &Arc<PhysicalPlan>,
) -> ExecResult<Vec<Document>> {
    Ok(collect_bounded(cx, plan, false)?
        .into_iter()
        .filter_map(|v| match v {
            Value::Object(d) => Some(d),
            _ => None,
        })
        .collect())
}

/// Runs a read plan and returns its rows — projected and piped when `project` (the rows an
/// `OUT` / `MERGE` writes), else the matching documents — bounded by the memory limit: the
/// row set of a write statement is held in memory and never spilled (`RGN-5004`).
pub(crate) fn collect_bounded(
    cx: &mut ExecCtx<'_>,
    plan: &Arc<PhysicalPlan>,
    project: bool,
) -> ExecResult<Vec<Value>> {
    let cfg = StreamConfig {
        resume: None,
        profile: cx.profile.clone(),
    };
    let mut stream = RowStream::new(plan, project, cfg);
    let (mut out, mut bytes) = (Vec::new(), 0usize);
    while let Some(batch) = stream.next_batch(cx)? {
        for r in batch {
            bytes = bytes.saturating_add(approx_size(&r.value));
            if bytes > cx.opts.memory_limit {
                return Err(memory_exceeded("write statement").into());
            }
            out.push(r.value);
        }
    }
    Ok(out)
}

pub(super) fn memory_exceeded(stage: &str) -> Error {
    Error::new(
        ErrorCode::ResourceExhausted,
        format!("{stage} exceeded the query memory limit"),
    )
    .with_detail("stage", stage)
}

// ---------------------------------------------------------------------------------------------
// Instrumentation

struct Instrumented {
    input: Box<dyn Operator>,
    slot: usize,
    profile: Profile,
}

impl Operator for Instrumented {
    fn next_batch(&mut self, cx: &mut ExecCtx<'_>) -> ExecResult<Option<Vec<Row>>> {
        // Time comes from the executor's clock (rustegon-sim-api, ADR-029): simulated runs
        // measure simulated time.
        let clock = cx.opts.clock.clone();
        let start = clock.as_ref().map(|c| c.monotonic());
        let out = self.input.next_batch(cx);
        let time = match (clock, start) {
            (Some(c), Some(s)) => Some(c.monotonic().saturating_sub(s)),
            _ => None,
        };
        let rows = match &out {
            Ok(Some(b)) => b.len(),
            _ => 0,
        };
        self.profile.record(self.slot, rows, time);
        out
    }
}

// ---------------------------------------------------------------------------------------------
// Source

/// Whether `r` is one full key of `index` (a point lookup for the usage counters): equal
/// inclusive bounds covering every key field (a wildcard key is `(path, value)`).
fn is_full_key_point(index: &IndexDescriptor, r: &KeyRange) -> bool {
    let fields = if index.is_wildcard() {
        2
    } else {
        index.fields.len()
    };
    matches!((&r.lower, &r.upper), (Bound::Included(lo), Bound::Included(hi)) if lo == hi && lo.len() >= fields)
}

enum SourceState {
    Start,
    /// The documents range fragments selected for a `TopK` (PD-750 increment 3).
    Fetched(HeldRows),
    Ids(VecDeque<Value>),
    Keys {
        next: Vec<u8>,
        end: Vec<u8>,
    },
    /// Index ranges read by pages: the current range, where to continue in it, the hits read
    /// but not returned yet, and the `_id`s seen when deduplicating.
    Hits {
        range: usize,
        after: Option<Vec<u8>>,
        buffer: VecDeque<IndexHit>,
        seen: HashSet<Vec<u8>>,
        /// Whether the access was already counted in the index usage counters (FR-IDX-004).
        counted: bool,
    },
    Done,
}

struct Source {
    plan: Arc<PhysicalPlan>,
    state: SourceState,
    /// Rows of the next batch when a `LIMIT` bounds the read (`RowStream::new`): what the
    /// limit still needs if no row is dropped downstream. `None`: full batches.
    cap: Option<usize>,
    /// The rows of a `TopK` may come from range fragments (no resume point to apply first).
    fragments: bool,
    /// Documents to ask the store for next ([`page_after`]).
    page: usize,
}

impl Source {
    fn new(plan: Arc<PhysicalPlan>, cap: Option<usize>, fragments: bool) -> Self {
        Self {
            plan,
            state: SourceState::Start,
            cap,
            fragments,
            page: FIRST_PAGE,
        }
    }

    /// The first state: the documents range fragments selected (PD-750 increment 3), else
    /// [`Source::start`].
    fn begin(&self, cx: &mut ExecCtx<'_>) -> ExecResult<SourceState> {
        if self.fragments
            && let Some(rows) = super::partials::pushed_top_rows(cx, &self.plan)?
        {
            let rows = rows.into_iter().map(|(_, d)| Value::Object(d)).collect();
            return Ok(SourceState::Fetched(HeldRows::new(rows, &cx.opts.held)));
        }
        self.start()
    }

    fn start(&self) -> ExecResult<SourceState> {
        let coll = &self.plan.collection;
        let prefix = family_prefix(coll.database_id, coll.id, Family::Document);
        let end_of = |p: &[u8]| rustegon_index::scan::prefix_end(p).unwrap_or_default();
        Ok(match &self.plan.access {
            AccessPath::Empty => SourceState::Done,
            AccessPath::PrimaryGet { ids } => SourceState::Ids(ids.iter().cloned().collect()),
            AccessPath::CollectionScan => SourceState::Keys {
                end: end_of(&prefix),
                next: prefix,
            },
            AccessPath::PrimaryScan { lower, upper } => {
                let key =
                    |v: &Value| document_key(coll.database_id, coll.id, ShardHash::Unhashed, v);
                let next = match lower {
                    Bound::Unbounded => prefix.clone(),
                    Bound::Included(v) => key(v)?,
                    Bound::Excluded(v) => end_of(&key(v)?),
                };
                let end = match upper {
                    Bound::Unbounded => end_of(&prefix),
                    Bound::Included(v) => end_of(&key(v)?),
                    Bound::Excluded(v) => key(v)?,
                };
                SourceState::Keys { next, end }
            }
            AccessPath::IndexScan { .. } => SourceState::Hits {
                range: 0,
                after: None,
                buffer: VecDeque::new(),
                seen: HashSet::new(),
                counted: false,
            },
        })
    }
}

/// Refills an empty `buffer` with the next index page that has at least one new hit; `false`
/// when every range is exhausted. The interrupt is checked before every page.
///
/// FR-IDX-004: the access is counted once (lookup when every range is a full-key point, scan
/// otherwise) when its first page has been read, and every page adds the entries it read
/// (before deduplication). With paging an access may stop early (`LIMIT`, a cursor closed, a
/// deadline): it still counts, with the entries actually read.
#[allow(clippy::too_many_arguments)] // The fields of `SourceState::Hits`, borrowed separately.
fn next_hits(
    plan: &PhysicalPlan,
    cx: &mut ExecCtx<'_>,
    range: &mut usize,
    after: &mut Option<Vec<u8>>,
    buffer: &mut VecDeque<IndexHit>,
    seen: &mut HashSet<Vec<u8>>,
    counted: &mut bool,
    page_size: usize,
) -> ExecResult<bool> {
    let AccessPath::IndexScan {
        index,
        ranges,
        dedupe,
        ..
    } = &plan.access
    else {
        return Ok(false);
    };
    while buffer.is_empty() {
        let Some(r) = ranges.get(*range) else {
            return Ok(false);
        };
        cx.interrupt.check()?;
        let lower = r.lower.as_ref().map(Vec::as_slice);
        let upper = r.upper.as_ref().map(Vec::as_slice);
        let page = cx.store.scan_index(
            &plan.collection,
            index,
            lower,
            upper,
            after.as_deref(),
            page_size,
        )?;
        if let Some(usage) = cx.store.index_usage() {
            let entries = page.hits.len() as u64;
            let now = cx.store.now_ms();
            if *counted {
                usage.record_rows(index.id, entries, now);
            } else {
                let kind = if ranges.iter().all(|r| is_full_key_point(index, r)) {
                    IndexAccess::Lookup
                } else {
                    IndexAccess::Scan
                };
                usage.record(index.id, kind, entries, now);
            }
        }
        *counted = true;
        for h in page.hits {
            // The dedupe set grows with the distinct `_id`s of multikey / multi-range scans
            // only (single-range non-multikey scans never deduplicate).
            if !*dedupe || seen.insert(h.id_element.clone()) {
                buffer.push_back(h);
            }
        }
        if let Some(k) = page.resume {
            *after = Some(k);
        } else {
            *range += 1;
            *after = None;
        }
    }
    Ok(true)
}

impl Operator for Source {
    fn next_batch(&mut self, cx: &mut ExecCtx<'_>) -> ExecResult<Option<Vec<Row>>> {
        cx.interrupt.check()?;
        if matches!(self.state, SourceState::Start) {
            self.state = self.begin(cx)?;
        }
        let (batch_rows, max_bytes) = (cx.opts.batch_rows.max(1), cx.opts.batch_bytes.max(1));
        let max_rows = self.cap.map_or(batch_rows, |c| c.clamp(1, batch_rows));
        // Pulled again, rows were dropped downstream (a residual filter, a resume point):
        // double the batch rather than pay one round trip per limit's worth of rows.
        self.cap = self.cap.map(|c| c.max(1).saturating_mul(2));
        let plan = Arc::clone(&self.plan);
        let coll = &plan.collection;
        let mut out = Vec::new();
        let mut bytes = 0usize;
        match &mut self.state {
            SourceState::Start | SourceState::Done => return Ok(None),
            // Exhausted: the empty batch below ends the source.
            SourceState::Fetched(rows) => out = rows.take(max_rows, max_bytes),
            SourceState::Ids(ids) => {
                while out.len() < max_rows
                    && bytes < max_bytes
                    && let Some(id) = ids.pop_front()
                {
                    if let Some(d) = cx.store.get(coll, &id)? {
                        bytes = bytes.saturating_add(approx_size_doc(&d));
                        out.push(Row {
                            value: Value::Object(d),
                            recheck: false,
                        });
                    }
                }
            }
            SourceState::Keys { next, end } => {
                if next >= end {
                    self.state = SourceState::Done;
                    return Ok(None);
                }
                let page = max_rows.min(self.page);
                let (rows, resume) = cx.store.scan(coll, next, end, page)?;
                let (read, mut consumed) = (rows.len(), 0);
                for (key, d) in rows {
                    // Resume after the last key consumed (rows beyond the byte budget are read
                    // again next time). `key ‖ 0x01`, not `key ‖ 0x00`: the MVCC layer appends
                    // `0x00 ‖ timestamp` to logical keys, so a `0x00` bound falls inside the
                    // versions of `key` itself; no logical key starts with `key ‖ 0x00`
                    // (data-model.md §3.2), so nothing lies between `key` and `key ‖ 0x01`.
                    *next = key;
                    next.push(1);
                    consumed += 1;
                    bytes = bytes.saturating_add(approx_size_doc(&d));
                    out.push(Row {
                        value: Value::Object(d),
                        recheck: false,
                    });
                    if bytes >= max_bytes {
                        break;
                    }
                }
                // Every row consumed: continue where the store stopped (it may stop before
                // `max_rows` rows when range fragments pause, so that the interrupt is checked).
                if consumed == read {
                    *next = resume.unwrap_or_else(|| end.clone());
                }
                if consumed > 0 {
                    self.page = page_after(consumed, bytes, max_bytes);
                }
            }
            SourceState::Hits {
                range,
                after,
                buffer,
                seen,
                counted,
            } => {
                let fetch = matches!(&plan.access, AccessPath::IndexScan { fetch: true, .. });
                while out.len() < max_rows && bytes < max_bytes {
                    if buffer.is_empty()
                        && !next_hits(&plan, cx, range, after, buffer, seen, counted, max_rows)?
                    {
                        break;
                    }
                    let Some(h) = buffer.pop_front() else {
                        break;
                    };
                    let value = if fetch || h.truncated {
                        let Some(d) = cx.store.fetch(coll, &h.id_element)? else {
                            return Err(Error::new(
                                ErrorCode::StorageCorruption,
                                "index entry without its document",
                            )
                            .into());
                        };
                        Value::Object(d)
                    } else {
                        covered_row(&h)
                    };
                    bytes = bytes.saturating_add(approx_size(&value));
                    out.push(Row {
                        value,
                        recheck: h.truncated,
                    });
                }
            }
        }
        if out.is_empty() && !matches!(self.state, SourceState::Keys { .. }) {
            self.state = SourceState::Done;
            return Ok(None);
        }
        Ok(Some(out))
    }
}

/// Documents asked for before their size is known (PD-814).
const FIRST_PAGE: usize = 128;

/// The documents to ask for next, after `rows` of them had `bytes`: about `max_bytes` of them,
/// since what a batch does not take is read again (PD-814).
fn page_after(rows: usize, bytes: usize, max_bytes: usize) -> usize {
    // One more: a page that ends just short of the budget would cost a round trip for a row.
    max_bytes.saturating_mul(rows) / bytes.max(1) + 1
}

/// Rows a blocking stage has finished and still holds, counted in [`HeldBytes`] until they are
/// taken or dropped (PD-814).
pub(super) struct HeldRows {
    rows: VecDeque<Value>,
    bytes: usize,
    total: HeldBytes,
}

impl HeldRows {
    pub(super) fn new(rows: VecDeque<Value>, total: &HeldBytes) -> Self {
        let bytes = rows.iter().map(approx_size).sum();
        total.0.fetch_add(bytes, AtomicOrdering::Relaxed);
        Self {
            rows,
            bytes,
            total: total.clone(),
        }
    }

    fn release(&mut self, bytes: usize) {
        let bytes = bytes.min(self.bytes);
        self.bytes -= bytes;
        self.total.0.fetch_sub(bytes, AtomicOrdering::Relaxed);
    }

    /// The next batch, empty at the end: at most `max_rows` rows, ending with the one that
    /// reaches `max_bytes`.
    pub(super) fn take(&mut self, max_rows: usize, max_bytes: usize) -> Vec<Row> {
        let (mut out, mut bytes) = (Vec::new(), 0usize);
        while out.len() < max_rows
            && bytes < max_bytes
            && let Some(value) = self.rows.pop_front()
        {
            bytes = bytes.saturating_add(approx_size(&value));
            out.push(Row {
                value,
                recheck: false,
            });
        }
        self.release(bytes);
        out
    }
}

impl Drop for HeldRows {
    fn drop(&mut self) {
        self.release(self.bytes);
    }
}

fn approx_size_doc(d: &Document) -> usize {
    d.iter().map(|(n, v)| n.len() + approx_size(v)).sum()
}

/// A row rebuilt from the covered fields of an index entry (top-level fields only, see the
/// planner) plus `_id` for tie-breaking.
fn covered_row(h: &IndexHit) -> Value {
    let mut d = h.include.clone().unwrap_or_default();
    d.insert("_id", h.id.clone());
    Value::Object(d)
}

// ---------------------------------------------------------------------------------------------
// Filter

struct FilterOp {
    input: Box<dyn Operator>,
    plan: Arc<PhysicalPlan>,
}

impl Operator for FilterOp {
    fn next_batch(&mut self, cx: &mut ExecCtx<'_>) -> ExecResult<Option<Vec<Row>>> {
        // Pull until a batch keeps at least one row (or the input ends), so that a selective
        // filter does not hand empty batches upstream.
        while let Some(batch) = self.input.next_batch(cx)? {
            let mut out = Vec::with_capacity(batch.len());
            for row in batch {
                let pred = if row.recheck {
                    self.plan.recheck.as_ref()
                } else {
                    self.plan.residual.as_ref()
                };
                let keep = match pred {
                    Some(p) => {
                        eval_predicate(p, &Scope::new(Some(&row.value), cx.eval))? == Some(true)
                    }
                    None => true,
                };
                if keep {
                    out.push(Row {
                        value: row.value,
                        recheck: false,
                    });
                }
            }
            if !out.is_empty() {
                return Ok(Some(out));
            }
        }
        Ok(None)
    }
}

// ---------------------------------------------------------------------------------------------
// Resume (keyset continuation)

struct ResumeOp {
    input: Box<dyn Operator>,
    keys: Vec<SortKey>,
    desc: Vec<bool>,
    after: Position,
}

impl Operator for ResumeOp {
    fn next_batch(&mut self, cx: &mut ExecCtx<'_>) -> ExecResult<Option<Vec<Row>>> {
        while let Some(batch) = self.input.next_batch(cx)? {
            let mut out = Vec::with_capacity(batch.len());
            for row in batch {
                let p = Position::of(&row.value, &self.keys, cx.eval)?;
                let after = &self.after;
                if order_by(&p.keys, &p.id, &after.keys, &after.id, &self.desc) == Ordering::Greater
                {
                    out.push(row);
                }
            }
            if !out.is_empty() {
                return Ok(Some(out));
            }
        }
        Ok(None)
    }
}

// ---------------------------------------------------------------------------------------------
// ---------------------------------------------------------------------------------------------
// Sort / TopK

/// A row with its evaluated sort keys; ordered by the keys, then by `_id` (ties, see the
/// planner docs).
struct Keyed {
    keys: Vec<Val>,
    id: Val,
    row: Value,
    desc: Arc<[bool]>,
}

impl Keyed {
    /// Approximate bytes, keys included: a long sort key is a second copy of the field.
    fn size(&self) -> usize {
        let keys = self.keys.iter().chain([&self.id]).flatten();
        approx_size(&self.row) + keys.map(approx_size).sum::<usize>()
    }

    fn order(&self, other: &Self) -> Ordering {
        order_by(&self.keys, &self.id, &other.keys, &other.id, &self.desc)
    }
}

impl PartialEq for Keyed {
    fn eq(&self, other: &Self) -> bool {
        self.order(other) == Ordering::Equal
    }
}
impl Eq for Keyed {}
impl PartialOrd for Keyed {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Keyed {
    fn cmp(&self, other: &Self) -> Ordering {
        self.order(other)
    }
}

/// The output of a [`SortOp`] once its input is consumed.
enum Sorted {
    Memory(HeldRows),
    /// Spilled: the merge of the sorted runs (FR-AGG-002).
    Runs(Merger<Keyed>),
}

pub(super) struct SortOp {
    input: Box<dyn Operator>,
    keys: Vec<SortKey>,
    desc: Arc<[bool]>,
    /// `Some(k)`: keep only the first `k` rows (`TopK`).
    k: Option<u64>,
    /// The statement allows disk use.
    disk: bool,
    sorted: Option<Sorted>,
}

impl SortOp {
    pub(super) fn new(
        input: Box<dyn Operator>,
        keys: &[SortKey],
        k: Option<u64>,
        disk: bool,
    ) -> Self {
        Self {
            input,
            desc: keys.iter().map(|k| k.descending).collect(),
            keys: keys.to_vec(),
            k,
            disk,
            sorted: None,
        }
    }

    fn keyed(&self, row: Value, cx: &ExecCtx<'_>) -> ExecResult<Keyed> {
        let Position { keys, id } = Position::of(&row, &self.keys, cx.eval)?;
        Ok(Keyed {
            keys,
            id,
            row,
            desc: Arc::clone(&self.desc),
        })
    }

    /// Sorts `rows` (stable) and writes them as one run, leaving `rows` empty. The evaluated
    /// keys travel with the rows: evaluating them again while merging could warn twice.
    fn write_run(cfg: &SpillConfig, rows: &mut Vec<Keyed>) -> Result<RunReader, Error> {
        rows.sort();
        let mut run = RunWriter::create(cfg)?;
        let mut record = Vec::new();
        for r in rows.drain(..) {
            record.clear();
            for k in &r.keys {
                put_val(&mut record, k)?;
            }
            put_val(&mut record, &r.id)?;
            put_value(&mut record, &r.row)?;
            run.push(&record)?;
        }
        run.finish()
    }

    /// Reads a record of [`SortOp::write_run`].
    fn decode(desc: &Arc<[bool]>, record: &[u8]) -> Result<Keyed, Error> {
        let mut r = Reader(record);
        let mut keys = Vec::with_capacity(desc.len());
        for _ in 0..desc.len() {
            keys.push(r.val()?);
        }
        Ok(Keyed {
            keys,
            id: r.val()?,
            row: r.value()?,
            desc: Arc::clone(desc),
        })
    }

    /// Consumes the input (blocking) into sorted rows.
    fn fill(&mut self, cx: &mut ExecCtx<'_>) -> ExecResult<Sorted> {
        let limit = cx.opts.memory_limit;
        let spill = cx.spill(self.disk);
        let mut bytes = 0usize;
        let mut all: Vec<Keyed> = Vec::new();
        let mut heap: BinaryHeap<Keyed> = BinaryHeap::new();
        let mut runs: Vec<RunReader> = Vec::new();
        let mut k = self.k.and_then(|k| usize::try_from(k).ok());
        // The input checks the interrupt before every batch it reads.
        while let Some(batch) = self.input.next_batch(cx)? {
            for r in batch {
                let keyed = self.keyed(r.value, cx)?;
                let size = keyed.size();
                if let Some(n) = k {
                    // TopK: a max-heap of the best `k` rows; the worst is evicted.
                    heap.push(keyed);
                    bytes = bytes.saturating_add(size);
                    if heap.len() > n
                        && let Some(evicted) = heap.pop()
                    {
                        bytes = bytes.saturating_sub(evicted.size());
                    }
                    if bytes <= limit {
                        continue;
                    }
                    if spill.is_none() {
                        return Err(memory_exceeded("TopK").into());
                    }
                    // The `k` rows do not fit and disk use is allowed: sort externally from
                    // here on. The heap holds every row read so far that can still be among
                    // the first `k`, and the `Limit` operator above cuts the output.
                    all = std::mem::take(&mut heap).into_vec();
                    k = None;
                } else {
                    bytes = bytes.saturating_add(size);
                    all.push(keyed);
                }
                if bytes > limit {
                    let Some(cfg) = &spill else {
                        return Err(memory_exceeded("Sort").into());
                    };
                    cx.interrupt.check()?;
                    runs.push(Self::write_run(cfg, &mut all)?);
                    bytes = 0;
                }
            }
        }
        if let (Some(cfg), false) = (&spill, runs.is_empty()) {
            cx.interrupt.check()?;
            if !all.is_empty() {
                runs.push(Self::write_run(cfg, &mut all)?);
            }
            let desc = Arc::clone(&self.desc);
            return Ok(Sorted::Runs(Merger::new(runs, |r| Self::decode(&desc, r))?));
        }
        if k.is_some() {
            all = heap.into_sorted_vec();
        } else {
            cx.interrupt.check()?;
            all.sort();
        }
        // The in-memory sort itself is not interruptible; check once it is done (FR-QL-008).
        cx.interrupt.check()?;
        let rows = all.into_iter().map(|k| k.row).collect();
        Ok(Sorted::Memory(HeldRows::new(rows, &cx.opts.held)))
    }
}

impl Operator for SortOp {
    fn next_batch(&mut self, cx: &mut ExecCtx<'_>) -> ExecResult<Option<Vec<Row>>> {
        if self.sorted.is_none() {
            self.sorted = Some(self.fill(cx)?);
        }
        let (max_rows, max_bytes) = (cx.opts.batch_rows.max(1), cx.opts.batch_bytes.max(1));
        let row = |value| Row {
            value,
            recheck: false,
        };
        let out: Vec<Row> = match self.sorted.as_mut() {
            None => return Ok(None),
            Some(Sorted::Memory(sorted)) => {
                // A cursor drains the sorted rows over several calls: keep honouring the
                // interrupt.
                cx.interrupt.check()?;
                sorted.take(max_rows, max_bytes)
            }
            Some(Sorted::Runs(merge)) => {
                cx.interrupt.check()?;
                let desc = Arc::clone(&self.desc);
                let (mut out, mut bytes) = (Vec::new(), 0usize);
                // Merged rows come back from disk: bound the batch by bytes too.
                while out.len() < max_rows && bytes < max_bytes {
                    let Some((keyed, _)) = merge.next(|r| Self::decode(&desc, r))? else {
                        break;
                    };
                    bytes = bytes.saturating_add(approx_size(&keyed.row));
                    out.push(row(keyed.row));
                }
                out
            }
        };
        if out.is_empty() {
            // The merge is over: drop it, which removes its files.
            self.sorted = Some(Sorted::Memory(HeldRows::new(
                VecDeque::new(),
                &cx.opts.held,
            )));
            return Ok(None);
        }
        Ok(Some(out))
    }
}

// ---------------------------------------------------------------------------------------------
// Limit / Project

pub(super) struct LimitOp {
    pub(super) input: Box<dyn Operator>,
    pub(super) skip: u64,
    pub(super) left: Option<u64>,
}

impl Operator for LimitOp {
    fn next_batch(&mut self, cx: &mut ExecCtx<'_>) -> ExecResult<Option<Vec<Row>>> {
        loop {
            if self.left == Some(0) {
                // Stop pulling: the input is not read further.
                return Ok(None);
            }
            let Some(mut batch) = self.input.next_batch(cx)? else {
                return Ok(None);
            };
            let skip = usize::try_from(self.skip)
                .unwrap_or(usize::MAX)
                .min(batch.len());
            batch.drain(..skip);
            self.skip -= u64::try_from(skip).unwrap_or(0);
            if let Some(left) = self.left.as_mut() {
                let keep = usize::try_from(*left)
                    .unwrap_or(usize::MAX)
                    .min(batch.len());
                batch.truncate(keep);
                *left -= u64::try_from(keep).unwrap_or(0);
            }
            if !batch.is_empty() {
                return Ok(Some(batch));
            }
        }
    }
}

struct ProjectOp {
    input: Box<dyn Operator>,
    plan: Arc<PhysicalPlan>,
}

impl Operator for ProjectOp {
    fn next_batch(&mut self, cx: &mut ExecCtx<'_>) -> ExecResult<Option<Vec<Row>>> {
        let Some(batch) = self.input.next_batch(cx)? else {
            return Ok(None);
        };
        let mut out = Vec::with_capacity(batch.len());
        for r in batch {
            out.push(Row {
                value: project_plan(&self.plan, &r.value, cx)?,
                recheck: false,
            });
        }
        Ok(Some(out))
    }
}
