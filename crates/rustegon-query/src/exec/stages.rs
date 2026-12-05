// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Operators of the M7a stages built on the blocking operators of [`super::read`] and
//! [`super::pipeline`] (FR-AGG-001; query-language.md §7.1; query-engine.md §5 "remaining
//! stages").
//!
//! **Tagged rows.** A stage that must order its input by something that is not an expression of
//! the row — a random key (`SAMPLE`) — or whose keys must be evaluated exactly once (`BUCKET
//! AUTO`, `WINDOW` in [`super::window`]: a second evaluation after the sort would count its
//! warnings twice) wraps each row in a
//! *tagged row* `{"$<i>": key i, …, "$k": random key, "$r": row}` ([`TagOp`]), runs the
//! existing sort over the tag fields — with its memory limit and its spill — and unwraps the
//! result ([`UntagOp`]). `$` cannot start a stored field name (data-model §2.2), and a tagged
//! row never leaves the stage.

use std::{
    cmp::Ordering,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering as AtomicOrdering},
    },
};

use rustegon_common::Error;
use rustegon_doc::{Document, Value, compare::compare_values};

use super::{
    ExecCtx,
    pipeline::{AggState, prefer, row},
    read::{LimitOp, Operator, Row, RowStream, SortOp, StreamConfig, memory_exceeded},
    spill::{Reader, RunReader, RunWriter, put_value},
};
use crate::{
    bind::{BoundAgg, BoundStage, SortKey},
    error::{ExecResult, internal},
    expr::{BExpr, EvalCtx, Scope, Step, eval, ops::approx_size},
    plan::PhysicalPlan,
};

/// Field of a tagged row holding the original row.
pub(super) const ROW: &str = "$r";
/// Field of a tagged row holding its random key.
const RANDOM: &str = "$k";

/// Field of a tagged row holding the value of key `i` (absent when `missing`).
pub(super) fn key_field(i: usize) -> String {
    format!("${i}")
}

pub(super) fn field(name: impl Into<String>) -> BExpr {
    BExpr::Field(vec![Step::field(name.into())])
}

/// Wraps every row in a tagged row (module docs).
pub(super) struct TagOp {
    pub(super) input: Box<dyn Operator>,
    /// Expressions evaluated on the row, stored under [`key_field`].
    pub(super) keys: Vec<BExpr>,
    /// Adds a uniformly random `int64` under [`RANDOM`].
    pub(super) random: bool,
    /// Stores a `missing` key as `null` (the key field is then always present).
    pub(super) missing_as_null: bool,
    /// Counts the rows tagged: the operator above a blocking sort reads the total there.
    pub(super) seen: Option<Arc<AtomicU64>>,
}

impl Operator for TagOp {
    fn next_batch(&mut self, cx: &mut ExecCtx<'_>) -> ExecResult<Option<Vec<Row>>> {
        let Some(batch) = self.input.next_batch(cx)? else {
            return Ok(None);
        };
        let mut out = Vec::with_capacity(batch.len());
        for r in batch {
            let mut tagged = Document::new();
            let scope = Scope::new(Some(&r.value), cx.eval);
            for (i, key) in self.keys.iter().enumerate() {
                let v = eval(key, &scope)?;
                if let Some(v) = v.or(self.missing_as_null.then_some(Value::Null)) {
                    tagged.insert(key_field(i), v);
                }
            }
            if self.random {
                // All randomness comes through the executor's `Rng` (ADR-029): a simulated
                // run stays reproducible. No fallback to the OS when none was configured.
                let rng = cx.opts.rng.as_ref().ok_or_else(|| {
                    internal("SAMPLE needs a random source (ExecOptions::rng is not set)")
                })?;
                let bits = rng.next_u64();
                tagged.insert(RANDOM, Value::Int64(i64::from_ne_bytes(bits.to_ne_bytes())));
            }
            tagged.insert(ROW, r.value);
            out.push(row(Value::Object(tagged)));
        }
        if let Some(seen) = &self.seen {
            // Relaxed: a plain counter, written and read by the one thread running the query.
            seen.fetch_add(out.len() as u64, AtomicOrdering::Relaxed);
        }
        Ok(Some(out))
    }
}

/// The original row of a tagged row.
fn untag(tagged: Value) -> Value {
    match tagged {
        Value::Object(mut d) => d.remove(ROW).unwrap_or(Value::Null),
        other => other,
    }
}

/// Unwraps tagged rows.
struct UntagOp {
    input: Box<dyn Operator>,
}

impl Operator for UntagOp {
    fn next_batch(&mut self, cx: &mut ExecCtx<'_>) -> ExecResult<Option<Vec<Row>>> {
        Ok(self
            .input
            .next_batch(cx)?
            .map(|batch| batch.into_iter().map(|r| row(untag(r.value))).collect()))
    }
}

/// `UNION WITH (query)` (§7.1): the input rows, then the rows of the sub-query at stage `at`.
pub(super) fn union(
    input: Box<dyn Operator>,
    plan: &Arc<PhysicalPlan>,
    at: usize,
) -> Box<dyn Operator> {
    Box::new(UnionOp {
        input: Some(input),
        plan: Arc::clone(plan),
        at,
        sub: None,
    })
}

struct UnionOp {
    /// `None` once exhausted.
    input: Option<Box<dyn Operator>>,
    plan: Arc<PhysicalPlan>,
    at: usize,
    /// The sub-query, planned when the input is exhausted: a `LIMIT` above that the input
    /// satisfies never reads it.
    sub: Option<RowStream>,
}

impl Operator for UnionOp {
    fn next_batch(&mut self, cx: &mut ExecCtx<'_>) -> ExecResult<Option<Vec<Row>>> {
        if let Some(input) = &mut self.input {
            if let Some(batch) = input.next_batch(cx)? {
                return Ok(Some(batch));
            }
            self.input = None;
        }
        let Some(BoundStage::Union(query)) = self.plan.pipeline.get(self.at) else {
            return Ok(None);
        };
        if self.sub.is_none() {
            // The sub-query reads through the statement's store, i.e. its transaction: both
            // sides see one snapshot.
            let plan = Arc::new(super::plan_read(&mut *cx.store, query, cx.opts)?);
            self.sub = Some(RowStream::new(&plan, true, StreamConfig::default()));
        }
        match &mut self.sub {
            Some(sub) => sub.next_batch(cx),
            None => Ok(None),
        }
    }
}

/// `BUCKET AUTO BY e INTO n` (§7.1) at stage `at`: the rows tagged with the value of `e`, sorted
/// on it (stable: equal values stay in input order; the sort spills), then cut into buckets.
pub(super) fn bucket_auto(
    input: Box<dyn Operator>,
    plan: &Arc<PhysicalPlan>,
    at: usize,
) -> Box<dyn Operator> {
    let Some(BoundStage::BucketAuto { by, .. }) = plan.pipeline.get(at) else {
        return input;
    };
    let seen = Arc::new(AtomicU64::new(0));
    let tagged = Box::new(TagOp {
        input,
        keys: vec![by.clone()],
        random: false,
        missing_as_null: true,
        seen: Some(Arc::clone(&seen)),
    });
    let key = [SortKey {
        expr: field(key_field(0)),
        descending: false,
    }];
    Box::new(BucketAutoOp {
        input: Box::new(SortOp::new(tagged, &key, None, plan.allow_disk_use)),
        plan: Arc::clone(plan),
        at,
        seen,
        taken: 0,
        started: 0,
        open: None,
        done: false,
    })
}

/// The bucket being filled by a [`BucketAutoOp`].
struct OpenBucket {
    /// Representative of the smallest value (see [`prefer`]).
    min: Value,
    /// Representative of the largest value so far.
    max: Value,
    states: Vec<AggState>,
}

impl OpenBucket {
    fn new(first: &Value, aggs: &[BoundAgg]) -> Self {
        Self {
            min: first.clone(),
            max: first.clone(),
            states: aggs.iter().map(|a| AggState::new(a.func, false)).collect(),
        }
    }

    /// Adds a row (`input`) whose value is `value`, not below the bucket's largest.
    fn add(
        &mut self,
        value: Value,
        input: &Value,
        aggs: &[BoundAgg],
        ctx: &EvalCtx,
    ) -> Result<(), Error> {
        if compare_values(&self.max, &value) == Ordering::Equal {
            prefer(&mut self.max, &value);
            // Still the first value of the bucket: it is the smallest too.
            if compare_values(&self.min, &value) == Ordering::Equal {
                prefer(&mut self.min, &value);
            }
        } else {
            self.max = value;
        }
        let scope = Scope::new(Some(input), ctx);
        for (state, agg) in self.states.iter_mut().zip(aggs) {
            let v = match &agg.arg {
                Some(e) => eval(e, &scope)?,
                None => None,
            };
            // One bucket's states are held whatever their size, like one group's (§7.1).
            state.update(agg, v);
        }
        Ok(())
    }

    /// The output row `{_id: {min, max}, <aggregates>}`.
    fn finish(self, aggs: &[BoundAgg], ctx: &EvalCtx) -> Value {
        let mut id = Document::new();
        id.insert("min", self.min);
        id.insert("max", self.max);
        let mut d = Document::new();
        d.insert("_id", Value::Object(id));
        for (agg, state) in aggs.iter().zip(self.states) {
            if let Some(v) = state.finish(agg, ctx) {
                d.insert(agg.name.clone(), v);
            }
        }
        Value::Object(d)
    }
}

/// Cuts the tagged rows, sorted by value, into the buckets of §7.1 "`BUCKET AUTO`".
struct BucketAutoOp {
    /// The sort over the tagged rows.
    input: Box<dyn Operator>,
    plan: Arc<PhysicalPlan>,
    at: usize,
    /// Rows tagged: the total `N` once the (blocking) sort has returned its first batch.
    seen: Arc<AtomicU64>,
    /// Rows put into buckets so far (`c`).
    taken: u64,
    /// `taken` when the open bucket was started (`c₀`).
    started: u64,
    open: Option<OpenBucket>,
    done: bool,
}

impl Operator for BucketAutoOp {
    fn next_batch(&mut self, cx: &mut ExecCtx<'_>) -> ExecResult<Option<Vec<Row>>> {
        let Some(BoundStage::BucketAuto { buckets, aggs, .. }) = self.plan.pipeline.get(self.at)
        else {
            return Ok(None);
        };
        let mut out = Vec::new();
        while out.is_empty() && !self.done {
            let Some(batch) = self.input.next_batch(cx)? else {
                // The last bucket ends with the input (its threshold is `N` itself).
                self.done = true;
                out.extend(self.open.take().map(|b| row(b.finish(aggs, cx.eval))));
                break;
            };
            // The sort consumed its whole input before returning this batch.
            let total = u128::from(self.seen.load(AtomicOrdering::Relaxed)).max(1);
            // Multiples of `N / n` reached after `c` rows: ⌊c·n / N⌋.
            let reached = |c: u64| u128::from(c) * u128::from(*buckets) / total;
            for r in batch {
                let Value::Object(mut tagged) = r.value else {
                    continue;
                };
                let value = tagged.remove(&key_field(0)).unwrap_or(Value::Null);
                let input = tagged.remove(ROW).unwrap_or(Value::Null);
                // Equal values are never split: a bucket can only be closed before a new one.
                let new_value = self
                    .open
                    .as_ref()
                    .is_some_and(|b| compare_values(&b.max, &value) != Ordering::Equal);
                if new_value
                    && reached(self.taken) > reached(self.started)
                    && let Some(closed) = self.open.take()
                {
                    out.push(row(closed.finish(aggs, cx.eval)));
                    self.started = self.taken;
                }
                self.open
                    .get_or_insert_with(|| OpenBucket::new(&value, aggs))
                    .add(value, &input, aggs, cx.eval)?;
                self.taken += 1;
            }
        }
        Ok((!out.is_empty()).then_some(out))
    }
}

/// `FACET` (§7.1) at stage `at`.
pub(super) fn facet(
    input: Box<dyn Operator>,
    plan: &Arc<PhysicalPlan>,
    at: usize,
) -> Box<dyn Operator> {
    Box::new(FacetOp {
        input,
        plan: Arc::clone(plan),
        at,
        done: false,
    })
}

/// The input rows of a `FACET`, read by each of its sub-pipelines in turn.
#[derive(Clone)]
enum Buffer {
    Memory(Arc<Vec<Value>>),
    /// Spilled: one run of rows. The sub-pipelines run one after the other, each reading the
    /// run from its start, so the lock is never contended; it only makes the reader shareable
    /// with the source operator of the sub-pipeline being run.
    Run(Arc<Mutex<RunReader>>),
}

/// The source of a sub-pipeline of `FACET`: the buffered rows, in input order.
struct ReplayOp {
    buffer: Buffer,
    /// Rows of an in-memory buffer already returned.
    at: usize,
}

impl Operator for ReplayOp {
    fn next_batch(&mut self, cx: &mut ExecCtx<'_>) -> ExecResult<Option<Vec<Row>>> {
        // A source: it honours the interrupt before every batch, like a scan.
        cx.interrupt.check()?;
        let (max_rows, max_bytes) = (cx.opts.batch_rows.max(1), cx.opts.batch_bytes.max(1));
        let mut out = Vec::new();
        match &self.buffer {
            Buffer::Memory(rows) => {
                let rest = rows.get(self.at..).unwrap_or_default();
                out.extend(rest.iter().take(max_rows).cloned().map(row));
                self.at += out.len();
            }
            Buffer::Run(run) => {
                // A poisoned lock only means a panic elsewhere; the reader is still usable.
                let mut run = run.lock().unwrap_or_else(PoisonError::into_inner);
                let mut bytes = 0usize;
                while out.len() < max_rows && bytes < max_bytes {
                    let Some(record) = run.next()? else {
                        break;
                    };
                    let value = Reader(&record).value()?;
                    bytes = bytes.saturating_add(approx_size(&value));
                    out.push(row(value));
                }
            }
        }
        Ok((!out.is_empty()).then_some(out))
    }
}

struct FacetOp {
    input: Box<dyn Operator>,
    plan: Arc<PhysicalPlan>,
    at: usize,
    done: bool,
}

impl FacetOp {
    /// Consumes the input (blocking) into the buffer every sub-pipeline reads: in memory within
    /// the stage limit, beyond it in one run file when disk use is allowed (`RGN-5004`
    /// otherwise).
    fn buffer(&mut self, cx: &mut ExecCtx<'_>) -> ExecResult<Buffer> {
        let limit = cx.opts.memory_limit;
        let spill = cx.spill(self.plan.allow_disk_use);
        let (mut rows, mut bytes) = (Vec::new(), 0usize);
        let mut run: Option<RunWriter> = None;
        let mut record = Vec::new();
        let mut write = |run: &mut RunWriter, value: &Value| -> Result<(), Error> {
            record.clear();
            put_value(&mut record, value)?;
            run.push(&record)
        };
        // The input checks the interrupt before every batch it reads.
        while let Some(batch) = self.input.next_batch(cx)? {
            for r in batch {
                if let Some(run) = &mut run {
                    write(run, &r.value)?;
                    continue;
                }
                bytes = bytes.saturating_add(approx_size(&r.value));
                rows.push(r.value);
                if bytes > limit {
                    let Some(cfg) = &spill else {
                        return Err(memory_exceeded("Facet").into());
                    };
                    // The rows held so far open the file; the rest of the input follows them.
                    let mut spilled = RunWriter::create(cfg)?;
                    for value in rows.drain(..) {
                        write(&mut spilled, &value)?;
                    }
                    run = Some(spilled);
                }
            }
        }
        Ok(match run {
            Some(run) => Buffer::Run(Arc::new(Mutex::new(run.finish()?))),
            None => Buffer::Memory(Arc::new(rows)),
        })
    }
}

impl Operator for FacetOp {
    fn next_batch(&mut self, cx: &mut ExecCtx<'_>) -> ExecResult<Option<Vec<Row>>> {
        let plan = Arc::clone(&self.plan);
        let Some(BoundStage::Facet(facets)) = plan.pipeline.get(self.at) else {
            return Ok(None);
        };
        if self.done {
            return Ok(None);
        }
        self.done = true;
        let buffer = self.buffer(cx)?;
        let mut out = Document::new();
        for (name, stages) in facets {
            if let Buffer::Run(run) = &buffer {
                run.lock().unwrap_or_else(PoisonError::into_inner).rewind();
            }
            // The operators of a stage read it from their plan: the same plan, with the
            // stages of this sub-pipeline as its pipeline.
            let mut sub = PhysicalPlan::clone(&plan);
            sub.pipeline.clone_from(stages);
            let sub = Arc::new(sub);
            let mut op: Box<dyn Operator> = Box::new(ReplayOp {
                buffer: buffer.clone(),
                at: 0,
            });
            for stage in 0..stages.len() {
                op = super::pipeline::operator(op, &sub, stage);
            }
            // The output is one row: its arrays are held whatever their size (§7.1).
            let mut rows = Vec::new();
            while let Some(batch) = op.next_batch(cx)? {
                rows.extend(batch.into_iter().map(|r| r.value));
            }
            out.insert(name.clone(), Value::Array(rows));
        }
        Ok(Some(vec![row(Value::Object(out))]))
    }
}

/// `SAMPLE n` (§7.1): the `n` rows with the smallest of independent uniform 64-bit keys are a
/// uniform sample without replacement; `TopK` keeps them within the stage memory limit, or
/// sorts externally when disk use is allowed (`disk`: by the statement).
pub(super) fn sample(input: Box<dyn Operator>, n: u64, disk: bool) -> Box<dyn Operator> {
    let tagged = Box::new(TagOp {
        input,
        keys: Vec::new(),
        random: true,
        missing_as_null: false,
        seen: None,
    });
    let key = [SortKey {
        expr: field(RANDOM),
        descending: false,
    }];
    let top = Box::new(SortOp::new(tagged, &key, Some(n), disk));
    // A spilled `TopK` returns its whole sorted input: the limit cuts it.
    Box::new(UntagOp {
        input: Box::new(LimitOp {
            input: top,
            skip: 0,
            left: Some(n),
        }),
    })
}
