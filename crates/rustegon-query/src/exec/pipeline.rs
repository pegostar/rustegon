// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Pipeline operators (FR-AGG-001; query-language.md §7.1; query-engine.md §5): the stages of
//! [`PhysicalPlan::pipeline`] over the projected rows of a read.
//!
//! - `Map`: the streaming stages (`Match`, `Project`, `Set`, `Unwind`), row by row.
//! - `Group`: blocking, in memory. Groups live in an ordered map keyed by the key tuple in the
//!   data-model §2.1 order, so they come out in key order whatever the input order (PD-239);
//!   each group holds one small state per aggregate, never its rows.
//! - `Count`: blocking, one output row.
//! - `Sort` and `Limit` are the operators of [`super::read`].
//!
//! **Memory.** `Group` accounts the approximate bytes of its keys and of the values its
//! aggregates hold (`array_agg`, `set_agg`, `count_distinct`, `min` / `max`, `first`, and the
//! sketches of `count_distinct_approx`, `percentile`, `top_k`, [`super::sketch`]) against
//! [`ExecOptions::memory_limit`](super::ExecOptions::memory_limit) and fails with `RGN-5004`
//! beyond it — or, when disk use is allowed, spills (FR-AGG-002, TC-AGG-010).
//!
//! **Spill.** Beyond the limit `Group` writes its groups, in key order, as a run of
//! `(keys, aggregate states)` records and starts again with an empty map; at the end the runs
//! are merged by key and the states of one key folded in run order, which is input order. The
//! first run holds the states of a prefix of the input, as in memory. Later runs hold *deltas*:
//! the aggregates whose result depends on the order of the additions (`sum` / `avg`, the
//! variance family) log their numeric inputs instead of folding them, and the merge replays
//! the log onto the state of the earlier runs — so every aggregate sees exactly the sequence of
//! operations of the in-memory run and gives the same result, bit for bit.
//!
//! **Determinism.** Everything here except `first` / `last` / `array_agg`, the rounding of
//! `float64` sums and the variance family is independent of the input order: equal values that
//! are not identical (`1` / `1.0`) are represented by the one with the smallest extended JSON
//! text ([`prefer`]), and `sum` adds each numeric type apart ([`SumState`]).

use std::{
    cmp::Ordering,
    collections::{BTreeMap, VecDeque},
    sync::Arc,
};

use rustegon_common::Error;
use rustegon_doc::{
    Document, Value,
    compare::{compare, compare_values},
    json::{JsonMode, value_to_json},
};

use super::{
    ExecCtx,
    project::project,
    read::{HeldRows, LimitOp, Operator, Row, SortOp, memory_exceeded},
    sketch::{self, HyperLogLog, REGISTERS},
    spill::{Merger, Reader, RunReader, RunWriter, SpillConfig, put_uint, put_val, put_value},
    write::apply_ops,
};
use crate::{
    bind::{BoundAgg, BoundStage, BoundUpdateOp},
    error::ExecResult,
    expr::{
        AggFunc, ArithOp, BExpr, EvalCtx, Scope, Val, eval, eval_predicate,
        ops::{approx_size, arith},
    },
    plan::PhysicalPlan,
};

/// Approximate bytes of one group besides its keys and aggregate values (map node, states).
pub(super) const GROUP_OVERHEAD: usize = 96;

/// The operator of stage `at` of `plan` over `input`.
pub(super) fn operator(
    input: Box<dyn Operator>,
    plan: &Arc<PhysicalPlan>,
    at: usize,
) -> Box<dyn Operator> {
    match plan.pipeline.get(at) {
        // No top-K: the stable full sort keeps ties in input order, as §7.1 requires.
        Some(BoundStage::Sort(keys)) => {
            Box::new(SortOp::new(input, keys, None, plan.allow_disk_use))
        }
        Some(BoundStage::Limit { skip, limit }) => Box::new(LimitOp {
            input,
            skip: *skip,
            left: *limit,
        }),
        Some(BoundStage::Group { .. }) => Box::new(GroupOp {
            input,
            plan: Arc::clone(plan),
            at,
            out: None,
        }),
        Some(BoundStage::Count(_)) => Box::new(CountOp {
            input,
            plan: Arc::clone(plan),
            at,
            done: false,
        }),
        Some(BoundStage::Sample(n)) => super::stages::sample(input, *n, plan.allow_disk_use),
        Some(BoundStage::Union(_)) => super::stages::union(input, plan, at),
        Some(BoundStage::BucketAuto { .. }) => super::stages::bucket_auto(input, plan, at),
        Some(BoundStage::Facet(_)) => super::stages::facet(input, plan, at),
        Some(BoundStage::Window { .. }) => super::window::window(input, plan, at),
        Some(_) => Box::new(MapOp {
            input,
            plan: Arc::clone(plan),
            at,
        }),
        None => input,
    }
}

pub(super) fn row(value: Value) -> Row {
    Row {
        value,
        recheck: false,
    }
}

/// A stage that changes fields treats a row that is not an object as `{}` (§7.1).
pub(super) fn into_document(row: Value) -> Document {
    match row {
        Value::Object(d) => d,
        _ => Document::new(),
    }
}

// ---------------------------------------------------------------------------------------------
// Streaming stages

struct MapOp {
    input: Box<dyn Operator>,
    plan: Arc<PhysicalPlan>,
    at: usize,
}

impl Operator for MapOp {
    fn next_batch(&mut self, cx: &mut ExecCtx<'_>) -> ExecResult<Option<Vec<Row>>> {
        let Some(stage) = self.plan.pipeline.get(self.at) else {
            return Ok(None);
        };
        // Pull until a batch produces a row, so that a selective stage hands no empty batch on.
        while let Some(batch) = self.input.next_batch(cx)? {
            let mut out = Vec::with_capacity(batch.len());
            for r in batch {
                apply(stage, r.value, cx.eval, &mut out)?;
            }
            if !out.is_empty() {
                return Ok(Some(out));
            }
        }
        Ok(None)
    }
}

/// Applies a streaming stage to one row; also what a range fragment runs before its partial
/// aggregates (PD-750 increment 5, `exec::partials`).
pub(super) fn apply(
    stage: &BoundStage,
    value: Value,
    ctx: &EvalCtx,
    out: &mut Vec<Row>,
) -> Result<(), Error> {
    match stage {
        BoundStage::Match(p) => {
            if eval_predicate(p, &Scope::new(Some(&value), ctx))? == Some(true) {
                out.push(row(value));
            }
        }
        BoundStage::Project(select) => out.push(row(project(select, &value, ctx)?)),
        BoundStage::Set(ops) => {
            out.push(row(Value::Object(apply_ops(
                ctx,
                ops,
                &into_document(value),
            )?)));
        }
        BoundStage::Unwind {
            source,
            alias,
            index,
            preserve_empty,
        } => {
            let doc = Value::Object(into_document(value));
            let elements: Vec<Val> = match eval(source, &Scope::new(Some(&doc), ctx))? {
                Some(Value::Array(items)) if !items.is_empty() => {
                    items.into_iter().map(Some).collect()
                }
                None | Some(Value::Null | Value::Array(_)) => {
                    if *preserve_empty {
                        vec![None]
                    } else {
                        Vec::new()
                    }
                }
                Some(single) => vec![Some(single)],
            };
            let doc = into_document(doc);
            for (i, element) in elements.into_iter().enumerate() {
                let position = match &element {
                    Some(_) => Value::Int64(i64::try_from(i).unwrap_or(i64::MAX)),
                    None => Value::Null,
                };
                let mut d = match (alias, source) {
                    (Some(a), _) => {
                        let mut d = doc.clone();
                        match element {
                            Some(v) => {
                                d.insert(a.clone(), v);
                            }
                            None => {
                                d.remove(a);
                            }
                        }
                        d
                    }
                    // Stored with the update path rules (a `missing` element removes the path).
                    (None, BExpr::Field(path)) => {
                        let set = BoundUpdateOp::Set {
                            path: path.clone(),
                            value: BExpr::Const(element),
                        };
                        apply_ops(ctx, std::slice::from_ref(&set), &doc)?
                    }
                    (None, _) => return Err(crate::error::internal("UNWIND of a computed value")),
                };
                if let Some(ix) = index {
                    d.insert(ix.clone(), position);
                }
                out.push(row(Value::Object(d)));
            }
        }
        // Blocking stages have their own operators.
        BoundStage::Group { .. }
        | BoundStage::Sort(_)
        | BoundStage::Limit { .. }
        | BoundStage::Count(_)
        | BoundStage::Sample(_)
        | BoundStage::Union(_)
        | BoundStage::Facet(_)
        | BoundStage::Window { .. }
        | BoundStage::BucketAuto { .. } => out.push(row(value)),
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Count

struct CountOp {
    input: Box<dyn Operator>,
    plan: Arc<PhysicalPlan>,
    at: usize,
    done: bool,
}

impl Operator for CountOp {
    fn next_batch(&mut self, cx: &mut ExecCtx<'_>) -> ExecResult<Option<Vec<Row>>> {
        let Some(BoundStage::Count(name)) = self.plan.pipeline.get(self.at) else {
            return Ok(None);
        };
        if self.done {
            return Ok(None);
        }
        let mut n = 0i64;
        while let Some(batch) = self.input.next_batch(cx)? {
            n = n.saturating_add(i64::try_from(batch.len()).unwrap_or(i64::MAX));
        }
        self.done = true;
        let mut d = Document::new();
        d.insert(name.clone(), Value::Int64(n));
        Ok(Some(vec![row(Value::Object(d))]))
    }
}

// ---------------------------------------------------------------------------------------------
// Group

/// A key tuple ordered by the §2.1 total order (`missing` first), component by component.
pub(super) struct KeyTuple(pub(super) Vec<Val>);

pub(super) fn cmp_keys(a: &[Val], b: &[Val]) -> Ordering {
    a.iter()
        .zip(b)
        .map(|(a, b)| compare(a.as_ref(), b.as_ref()))
        .find(|o| o.is_ne())
        .unwrap_or(Ordering::Equal)
}

impl Ord for KeyTuple {
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_keys(&self.0, &other.0)
    }
}
impl PartialOrd for KeyTuple {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for KeyTuple {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for KeyTuple {}

/// One group; ordered by its keys (the merge of spilled runs).
pub(super) struct Group {
    /// The key values output (see [`prefer`]).
    pub(super) keys: Vec<Val>,
    pub(super) states: Vec<AggState>,
}

impl Ord for Group {
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_keys(&self.keys, &other.keys)
    }
}
impl PartialOrd for Group {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for Group {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for Group {}

impl Group {
    /// Keeps the representative of every key (see [`prefer`]).
    pub(super) fn prefer_keys(&mut self, other: &[Val]) {
        for (kept, new) in self.keys.iter_mut().zip(other) {
            if let (Some(kept), Some(new)) = (kept, new) {
                prefer(kept, new);
            }
        }
    }

    /// The output row.
    pub(super) fn finish(
        self,
        keys: &[(String, BExpr)],
        aggs: &[BoundAgg],
        ctx: &EvalCtx,
    ) -> Value {
        let mut d = Document::new();
        for ((name, _), v) in keys.iter().zip(self.keys) {
            if let Some(v) = v {
                d.insert(name.clone(), v);
            }
        }
        for (agg, state) in aggs.iter().zip(self.states) {
            if let Some(v) = state.finish(agg, ctx) {
                d.insert(agg.name.clone(), v);
            }
        }
        Value::Object(d)
    }

    /// Reads a record of [`write_run`] (`keys` key values, `aggs` states).
    fn decode(keys: usize, aggs: usize, record: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(record);
        let mut group = Self {
            keys: Vec::with_capacity(keys),
            states: Vec::with_capacity(aggs),
        };
        for _ in 0..keys {
            group.keys.push(r.val()?);
        }
        for _ in 0..aggs {
            group.states.push(AggState::decode(&mut r)?);
        }
        Ok(group)
    }
}

/// Writes `groups` (in key order) as one run.
fn write_run(cfg: &SpillConfig, groups: BTreeMap<KeyTuple, Group>) -> Result<RunReader, Error> {
    let mut run = RunWriter::create(cfg)?;
    let mut record = Vec::new();
    for group in groups.into_values() {
        record.clear();
        for k in &group.keys {
            put_val(&mut record, k)?;
        }
        for state in &group.states {
            state.encode(&mut record)?;
        }
        run.push(&record)?;
    }
    run.finish()
}

/// The output of a [`GroupOp`] once its input is consumed.
enum Grouped {
    Memory(HeldRows),
    /// Spilled: the merge of the runs (module docs, "Spill").
    Runs(Merger<Group>),
}

struct GroupOp {
    input: Box<dyn Operator>,
    plan: Arc<PhysicalPlan>,
    at: usize,
    out: Option<Grouped>,
}

impl GroupOp {
    /// Consumes the input (blocking) into the group rows, in key order.
    fn fill(&mut self, cx: &mut ExecCtx<'_>) -> ExecResult<Grouped> {
        let Some(BoundStage::Group {
            keys,
            aggs,
            buckets,
        }) = self.plan.pipeline.get(self.at)
        else {
            return Ok(Grouped::Memory(HeldRows::new(
                VecDeque::new(),
                &cx.opts.held,
            )));
        };
        // Range fragments may have grouped the documents already (PD-750): their input is then
        // never read.
        if let Some(groups) = super::partials::pushed_groups(cx, &self.plan, self.at)? {
            let rows = groups.into_values().map(|g| g.finish(keys, aggs, cx.eval));
            return Ok(Grouped::Memory(HeldRows::new(
                rows.collect(),
                &cx.opts.held,
            )));
        }
        let limit = cx.opts.memory_limit;
        let spill = cx.spill(self.plan.allow_disk_use);
        let mut bytes = 0usize;
        let mut groups: BTreeMap<KeyTuple, Group> = BTreeMap::new();
        let mut runs: Vec<RunReader> = Vec::new();
        // The input checks the interrupt before every batch it reads.
        while let Some(batch) = self.input.next_batch(cx)? {
            for r in batch {
                let scope = Scope::new(Some(&r.value), cx.eval);
                let mut key = Vec::with_capacity(keys.len());
                for (_, e) in keys {
                    key.push(eval(e, &scope)?);
                }
                // `BUCKET`: the group of a row is the bucket of its value (§7.1).
                if let (Some(buckets), Some(value)) = (buckets, key.first_mut()) {
                    *value = Some(buckets.place(value.as_ref())?);
                }
                let key = KeyTuple(key);
                if !groups.contains_key(&key) {
                    let size: usize = key.0.iter().flatten().map(approx_size).sum();
                    bytes = bytes.saturating_add(GROUP_OVERHEAD + size);
                    // After the first run, groups hold deltas (module docs, "Spill").
                    let delta = !runs.is_empty();
                    groups.insert(
                        KeyTuple(key.0.clone()),
                        Group {
                            keys: key.0.clone(),
                            states: aggs.iter().map(|a| AggState::new(a.func, delta)).collect(),
                        },
                    );
                }
                let Some(group) = groups.get_mut(&key) else {
                    continue;
                };
                group.prefer_keys(&key.0);
                for (state, agg) in group.states.iter_mut().zip(aggs) {
                    let v = match &agg.arg {
                        Some(e) => eval(e, &scope)?,
                        None => None,
                    };
                    bytes = bytes.saturating_add(state.update(agg, v));
                }
                if bytes > limit {
                    let Some(cfg) = &spill else {
                        return Err(memory_exceeded("Group").into());
                    };
                    cx.interrupt.check()?;
                    runs.push(write_run(cfg, std::mem::take(&mut groups))?);
                    bytes = 0;
                }
            }
        }
        cx.interrupt.check()?;
        if keys.is_empty() && groups.is_empty() && runs.is_empty() {
            // The implicit group of a query without `GROUP BY` exists even without rows
            // (§7.1 "Implicit group"): one output row of aggregates over nothing.
            groups.insert(
                KeyTuple(Vec::new()),
                Group {
                    keys: Vec::new(),
                    states: aggs.iter().map(|a| AggState::new(a.func, false)).collect(),
                },
            );
        }
        if let (Some(cfg), false) = (&spill, runs.is_empty()) {
            if !groups.is_empty() {
                runs.push(write_run(cfg, groups)?);
            }
            let (k, a) = (keys.len(), aggs.len());
            return Ok(Grouped::Runs(Merger::new(runs, |r| {
                Group::decode(k, a, r)
            })?));
        }
        let rows = groups.into_values().map(|g| g.finish(keys, aggs, cx.eval));
        Ok(Grouped::Memory(HeldRows::new(
            rows.collect(),
            &cx.opts.held,
        )))
    }

    /// The next group of the merge: the states of its key from every run, folded in run order.
    fn merged(
        merge: &mut Merger<Group>,
        keys: usize,
        aggs: &[BoundAgg],
    ) -> Result<Option<Group>, Error> {
        let decode = |r: &[u8]| Group::decode(keys, aggs.len(), r);
        let Some((first, run)) = merge.next(decode)? else {
            return Ok(None);
        };
        // Run 0 holds real states; a group that starts in a later run starts from nothing.
        let mut group = if run == 0 {
            first
        } else {
            let mut group = Group {
                keys: first.keys.clone(),
                states: aggs.iter().map(|a| AggState::new(a.func, false)).collect(),
            };
            group.absorb(first, aggs)?;
            group
        };
        while merge.peek().is_some_and(|next| *next == group) {
            if let Some((next, _)) = merge.next(decode)? {
                group.absorb(next, aggs)?;
            }
        }
        Ok(Some(group))
    }
}

impl Group {
    /// Folds the delta `later` (the same key in a later run) into this group.
    fn absorb(&mut self, later: Self, aggs: &[BoundAgg]) -> Result<(), Error> {
        self.prefer_keys(&later.keys);
        for ((state, delta), agg) in self.states.iter_mut().zip(later.states).zip(aggs) {
            state.absorb(agg, delta)?;
        }
        Ok(())
    }
}

impl Operator for GroupOp {
    fn next_batch(&mut self, cx: &mut ExecCtx<'_>) -> ExecResult<Option<Vec<Row>>> {
        if self.out.is_none() {
            self.out = Some(self.fill(cx)?);
        }
        let max = cx.opts.batch_rows.max(1);
        let out: Vec<Row> = match self.out.as_mut() {
            None => return Ok(None),
            Some(Grouped::Memory(out)) => {
                // A cursor drains the groups over several calls: keep honouring the interrupt.
                cx.interrupt.check()?;
                out.take(max, cx.opts.batch_bytes.max(1))
            }
            Some(Grouped::Runs(merge)) => {
                let Some(BoundStage::Group { keys, aggs, .. }) = self.plan.pipeline.get(self.at)
                else {
                    return Ok(None);
                };
                cx.interrupt.check()?;
                let mut out = Vec::new();
                while out.len() < max {
                    let Some(group) = Self::merged(merge, keys.len(), aggs)? else {
                        break;
                    };
                    out.push(row(group.finish(keys, aggs, cx.eval)));
                }
                out
            }
        };
        if out.is_empty() {
            // The merge is over: drop it, which removes its files.
            self.out = Some(Grouped::Memory(HeldRows::new(
                VecDeque::new(),
                &cx.opts.held,
            )));
            return Ok(None);
        }
        Ok(Some(out))
    }
}

// ---------------------------------------------------------------------------------------------
// Aggregates (query-language.md §7.1 "Aggregates")

/// Of two values equal in the §2.1 order, keeps in `kept` the one with the smallest extended
/// JSON text, so that the value output does not depend on the input order (PD-239).
pub(super) fn prefer(kept: &mut Value, other: &Value) {
    // Identical values (the common case) need no text.
    if *kept != *other
        && value_to_json(other, JsonMode::Extended) < value_to_json(kept, JsonMode::Extended)
    {
        *kept = other.clone();
    }
}

/// Adds `v` to the §2.1-sorted set of distinct values; returns the bytes added.
// shortcut: O(n) insertion per new value, fine for sets within the stage memory limit; move to
// an ordered map if distinct sets of millions of values must be fast.
fn insert_distinct(set: &mut Vec<Value>, v: Value) -> usize {
    match set.binary_search_by(|x| compare_values(x, &v)) {
        Ok(at) => {
            if let Some(kept) = set.get_mut(at) {
                prefer(kept, &v);
            }
            0
        }
        Err(at) => {
            let size = approx_size(&v);
            set.insert(at, v);
            size
        }
    }
}

/// `int64`, `float64` or `decimal128` as `f64` (a decimal through its text).
fn numeric_f64(v: &Value) -> Option<f64> {
    match v {
        // Exactness is not required: the callers compute in float64.
        #[allow(clippy::cast_precision_loss)]
        Value::Int64(i) => Some(*i as f64),
        Value::Float64(f) => Some(*f),
        Value::Decimal(d) => d.to_string().parse().ok(),
        _ => None,
    }
}

/// Partial sums of `sum` / `avg`, one per numeric type: adding each type apart makes the
/// result independent of the input order (up to `float64` rounding) and mergeable.
#[derive(Default)]
pub(super) struct SumState {
    /// Numeric values seen.
    n: u64,
    /// Exact sum of the `int64` values (cannot overflow below 2^64 rows).
    ints: i128,
    any_int: bool,
    floats: f64,
    any_float: bool,
    decimals: Option<Value>,
    /// A decimal addition failed.
    invalid: bool,
}

impl SumState {
    pub(super) fn add(&mut self, v: &Value) {
        match v {
            Value::Int64(i) => {
                self.ints += i128::from(*i);
                self.any_int = true;
            }
            Value::Float64(f) => {
                self.floats += f;
                self.any_float = true;
            }
            Value::Decimal(_) => match &self.decimals {
                None => self.decimals = Some(v.clone()),
                Some(acc) => match arith(ArithOp::Add, acc, v) {
                    Some(sum) => self.decimals = Some(sum),
                    None => self.invalid = true,
                },
            },
            _ => return,
        }
        self.n += 1;
    }

    /// Adds the `int64` part of `other`, a state fed only `int64` values (a range fragment's,
    /// `super::partials`): exact, so independent of where the values were added.
    pub(super) fn absorb_ints(&mut self, other: &Self) {
        self.ints += other.ints;
        self.any_int |= other.any_int;
        self.n += other.n;
    }

    /// The sum; `None` is `null` (no numeric value, or — with a warning — not representable).
    pub(super) fn total(&self, ctx: &EvalCtx) -> Option<Value> {
        if self.n == 0 {
            return None;
        }
        let checked = |v: Option<Value>| {
            if v.is_none() {
                ctx.warn();
            }
            v
        };
        if self.invalid {
            return checked(None);
        }
        let ints = match (self.any_int, i64::try_from(self.ints)) {
            (false, _) => None,
            (true, Ok(i)) => Some(i),
            (true, Err(_)) => return checked(None),
        };
        match (&self.decimals, self.any_float) {
            (Some(d), _) => {
                let mut acc = d.clone();
                if let Some(i) = ints {
                    acc = checked(arith(ArithOp::Add, &acc, &Value::Int64(i)))?;
                }
                if self.any_float {
                    acc = checked(arith(ArithOp::Add, &acc, &Value::Float64(self.floats)))?;
                }
                Some(acc)
            }
            // IEEE conversion of the exact integer sum, as `float64 + int64` does (§4.3).
            #[allow(clippy::cast_precision_loss)]
            (None, true) => Some(Value::Float64(match ints {
                Some(i) => self.floats + i as f64,
                None => self.floats,
            })),
            (None, false) => ints.map(Value::Int64),
        }
    }
}

/// The running state of one aggregate of one group.
pub(super) enum AggState {
    /// `count(*)`, `count(e)`.
    Count(i64),
    /// `count_distinct`, `set_agg`: the distinct values, sorted.
    Distinct(Vec<Value>),
    /// `sum`, `avg`.
    Sum(SumState),
    /// `min`, `max`.
    Extreme(Option<Value>),
    /// `first`: `None` until the first row.
    First(Option<Val>),
    /// `last`.
    Last(Val),
    /// `array_agg`.
    Array(Vec<Value>),
    /// The variance family: Welford's running mean and sum of squared deviations.
    Moments { n: u64, mean: f64, m2: f64 },
    /// `sum` / `avg` / the variance family in a spilled delta (module docs, "Spill"): the
    /// numeric inputs in input order, replayed onto the earlier state by the merge.
    // shortcut: a delta of these aggregates grows with its rows (it spills again), so a spilled
    // sum costs like a sort of its inputs; keep exact partial sums for the `int64` values
    // (order-free) and log only floats and decimals if that I/O matters.
    Log(Vec<Value>),
    /// `count_distinct_approx`: the registers, allocated with the first present value
    /// (query-language.md §7.2).
    // shortcut: a dense 4 KiB sketch per group with a value; add the sparse HLL form if many
    // small groups must fit the stage limit.
    Hll(Option<Box<HyperLogLog>>),
    /// `percentile`: the `DDSketch` counts per bucket key (§7.2).
    Sketch(BTreeMap<i32, u64>),
    /// `top_k`: the distinct present values, sorted, with their counts (§7.2, PD-290).
    Tally(Vec<(Value, u64)>),
}

fn is_numeric(v: &Value) -> bool {
    matches!(v, Value::Int64(_) | Value::Float64(_) | Value::Decimal(_))
}

impl AggState {
    /// The empty state of `func`; `delta`: of a group spilled after the first run.
    pub(super) fn new(func: AggFunc, delta: bool) -> Self {
        match func {
            AggFunc::Count => Self::Count(0),
            AggFunc::CountDistinct | AggFunc::SetAgg => Self::Distinct(Vec::new()),
            AggFunc::Min | AggFunc::Max => Self::Extreme(None),
            AggFunc::First => Self::First(None),
            AggFunc::Last => Self::Last(None),
            AggFunc::ArrayAgg => Self::Array(Vec::new()),
            // Order-free states: a delta is the same state, merged exactly.
            AggFunc::CountDistinctApprox => Self::Hll(None),
            AggFunc::Percentile => Self::Sketch(BTreeMap::new()),
            AggFunc::TopK => Self::Tally(Vec::new()),
            _ if delta => Self::Log(Vec::new()),
            AggFunc::Sum | AggFunc::Avg => Self::Sum(SumState::default()),
            AggFunc::StddevPop | AggFunc::StddevSamp | AggFunc::VarPop | AggFunc::VarSamp => {
                Self::Moments {
                    n: 0,
                    mean: 0.0,
                    m2: 0.0,
                }
            }
        }
    }

    /// Feeds the argument value of one input row; returns the bytes the state grew by.
    pub(super) fn update(&mut self, agg: &BoundAgg, v: Val) -> usize {
        let present = !matches!(v, None | Some(Value::Null));
        match self {
            Self::Count(n) => {
                if agg.arg.is_none() || present {
                    *n = n.saturating_add(1);
                }
                0
            }
            Self::Distinct(set) => match v {
                // `count_distinct` skips `null`; `set_agg` keeps it.
                Some(v) if present || agg.func == AggFunc::SetAgg => insert_distinct(set, v),
                _ => 0,
            },
            Self::Sum(sum) => {
                if let Some(v) = &v {
                    sum.add(v);
                }
                0
            }
            Self::Extreme(best) => {
                let Some(v) = v.filter(|_| present) else {
                    return 0;
                };
                let Some(kept) = best else {
                    let size = approx_size(&v);
                    *best = Some(v);
                    return size;
                };
                match (compare_values(&v, kept), agg.func) {
                    (Ordering::Equal, _) => prefer(kept, &v),
                    (Ordering::Less, AggFunc::Min) | (Ordering::Greater, AggFunc::Max) => {
                        *kept = v;
                    }
                    _ => {}
                }
                0
            }
            Self::First(slot) => {
                if slot.is_some() {
                    return 0;
                }
                let size = v.as_ref().map_or(0, approx_size);
                *slot = Some(v);
                size
            }
            // One value per group, replaced row by row: not accounted (the batch holds it).
            Self::Last(slot) => {
                *slot = v;
                0
            }
            Self::Array(items) => match v {
                Some(v) => {
                    let size = approx_size(&v);
                    items.push(v);
                    size
                }
                None => 0,
            },
            Self::Moments { n, mean, m2 } => {
                if let Some(x) = v.as_ref().and_then(numeric_f64) {
                    *n += 1;
                    // Welford's recurrence (query-language.md §7.1).
                    #[allow(clippy::cast_precision_loss)]
                    let count = *n as f64;
                    let d = x - *mean;
                    *mean += d / count;
                    *m2 += d * (x - *mean);
                }
                0
            }
            // What `SumState::add` and the moments use: the numeric values.
            Self::Log(values) => match v {
                Some(v) if is_numeric(&v) => {
                    let size = approx_size(&v);
                    values.push(v);
                    size
                }
                _ => 0,
            },
            Self::Hll(hll) => {
                let Some(bytes) = v.filter(|_| present).as_ref().and_then(sketch::hll_bytes) else {
                    return 0;
                };
                let grown = if hll.is_none() { REGISTERS } else { 0 };
                hll.get_or_insert_with(Box::default).add(&bytes);
                grown
            }
            Self::Sketch(counts) => {
                let Some(x) = v.as_ref().and_then(numeric_f64).filter(|x| !x.is_nan()) else {
                    return 0;
                };
                let count = counts.entry(sketch::dd_key(x)).or_insert(0);
                *count += 1;
                // A new bucket: key, count and map node.
                if *count == 1 { 32 } else { 0 }
            }
            Self::Tally(tally) => match v {
                Some(v) if present => sketch::tally_add(tally, v, 1, prefer),
                _ => 0,
            },
        }
    }

    /// Folds `later` — the state of the same aggregate over the rows that follow this state's
    /// rows — into this state, with the result of having fed those rows one by one.
    pub(super) fn absorb(&mut self, agg: &BoundAgg, later: Self) -> Result<(), Error> {
        match (&mut *self, later) {
            (Self::Count(n), Self::Count(m)) => *n = n.saturating_add(m),
            (Self::Distinct(set), Self::Distinct(more)) => {
                for v in more {
                    insert_distinct(set, v);
                }
            }
            (Self::Extreme(_), Self::Extreme(v)) => {
                self.update(agg, v);
            }
            (Self::First(slot), Self::First(v)) => {
                if slot.is_none() {
                    *slot = v;
                }
            }
            (Self::Last(slot), Self::Last(v)) => *slot = v,
            (Self::Array(items), Self::Array(more)) => items.extend(more),
            (Self::Hll(hll), Self::Hll(Some(more))) => match hll {
                Some(h) => h.merge(&more),
                None => *hll = Some(more),
            },
            (Self::Hll(_), Self::Hll(None)) => {}
            (Self::Sketch(counts), Self::Sketch(more)) => {
                for (key, n) in more {
                    let count = counts.entry(key).or_insert(0);
                    *count = count.saturating_add(n);
                }
            }
            (Self::Tally(tally), Self::Tally(more)) => {
                for (v, n) in more {
                    sketch::tally_add(tally, v, n, prefer);
                }
            }
            (Self::Sum(_) | Self::Moments { .. }, Self::Log(values)) => {
                for v in values {
                    self.update(agg, Some(v));
                }
            }
            _ => {
                return Err(crate::error::internal(
                    "mismatched spilled aggregate states",
                ));
            }
        }
        Ok(())
    }

    /// Appends the state to a spill record (temporary format, [`super::spill`]).
    pub(super) fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let values = |out: &mut Vec<u8>, tag: u8, items: &[Value]| {
            out.push(tag);
            put_uint(out, items.len() as u64);
            items.iter().try_for_each(|v| put_value(out, v))
        };
        match self {
            Self::Count(n) => {
                out.push(0);
                out.extend_from_slice(&n.to_le_bytes());
            }
            Self::Distinct(set) => values(out, 1, set)?,
            Self::Sum(sum) => {
                out.push(2);
                out.extend_from_slice(&sum.n.to_le_bytes());
                out.extend_from_slice(&sum.ints.to_le_bytes());
                out.extend_from_slice(&sum.floats.to_bits().to_le_bytes());
                out.extend_from_slice(&[
                    u8::from(sum.any_int),
                    u8::from(sum.any_float),
                    u8::from(sum.invalid),
                ]);
                put_val(out, &sum.decimals)?;
            }
            Self::Extreme(best) => {
                out.push(3);
                put_val(out, best)?;
            }
            Self::First(slot) => {
                out.extend_from_slice(&[4, u8::from(slot.is_some())]);
                if let Some(v) = slot {
                    put_val(out, v)?;
                }
            }
            Self::Last(slot) => {
                out.push(5);
                put_val(out, slot)?;
            }
            Self::Array(items) => values(out, 6, items)?,
            Self::Moments { n, mean, m2 } => {
                out.push(7);
                out.extend_from_slice(&n.to_le_bytes());
                out.extend_from_slice(&mean.to_bits().to_le_bytes());
                out.extend_from_slice(&m2.to_bits().to_le_bytes());
            }
            Self::Log(items) => values(out, 8, items)?,
            Self::Hll(hll) => {
                out.extend_from_slice(&[9, u8::from(hll.is_some())]);
                if let Some(h) = hll {
                    out.extend_from_slice(h.registers());
                }
            }
            Self::Sketch(counts) => {
                out.push(10);
                put_uint(out, counts.len() as u64);
                for (key, n) in counts {
                    out.extend_from_slice(&key.to_le_bytes());
                    out.extend_from_slice(&n.to_le_bytes());
                }
            }
            Self::Tally(tally) => {
                out.push(11);
                put_uint(out, tally.len() as u64);
                for (v, n) in tally {
                    put_value(out, v)?;
                    out.extend_from_slice(&n.to_le_bytes());
                }
            }
        }
        Ok(())
    }

    /// Reads a state written by [`AggState::encode`].
    pub(super) fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        fn values(r: &mut Reader<'_>) -> Result<Vec<Value>, Error> {
            let n = r.len()?;
            let mut items = Vec::with_capacity(n);
            for _ in 0..n {
                items.push(r.value()?);
            }
            Ok(items)
        }
        let float =
            |r: &mut Reader<'_>| Ok::<_, Error>(f64::from_bits(u64::from_le_bytes(r.array()?)));
        Ok(match r.u8()? {
            0 => Self::Count(i64::from_le_bytes(r.array()?)),
            1 => Self::Distinct(values(r)?),
            2 => {
                let n = u64::from_le_bytes(r.array()?);
                let ints = i128::from_le_bytes(r.array()?);
                let floats = float(r)?;
                let [any_int, any_float, invalid] = r.array::<3>()?.map(|b| b != 0);
                Self::Sum(SumState {
                    n,
                    ints,
                    any_int,
                    floats,
                    any_float,
                    decimals: r.val()?,
                    invalid,
                })
            }
            3 => Self::Extreme(r.val()?),
            4 => Self::First(match r.u8()? {
                0 => None,
                _ => Some(r.val()?),
            }),
            5 => Self::Last(r.val()?),
            6 => Self::Array(values(r)?),
            7 => Self::Moments {
                n: u64::from_le_bytes(r.array()?),
                mean: float(r)?,
                m2: float(r)?,
            },
            8 => Self::Log(values(r)?),
            9 => Self::Hll(match r.u8()? {
                0 => None,
                _ => Some(Box::new(
                    HyperLogLog::from_registers(r.array::<REGISTERS>()?.to_vec())
                        .ok_or_else(|| crate::error::internal("corrupt query spill record"))?,
                )),
            }),
            10 => {
                let n = r.len()?;
                let mut counts = BTreeMap::new();
                for _ in 0..n {
                    let key = i32::from_le_bytes(r.array()?);
                    counts.insert(key, u64::from_le_bytes(r.array()?));
                }
                Self::Sketch(counts)
            }
            11 => {
                let n = r.len()?;
                let mut tally = Vec::with_capacity(n);
                for _ in 0..n {
                    let v = r.value()?;
                    tally.push((v, u64::from_le_bytes(r.array()?)));
                }
                Self::Tally(tally)
            }
            _ => return Err(crate::error::internal("corrupt query spill record")),
        })
    }

    /// The result (`None`: `missing`, the output field is omitted).
    pub(super) fn finish(self, agg: &BoundAgg, ctx: &EvalCtx) -> Val {
        let func = agg.func;
        // Row counts stay far below 2^53.
        #[allow(clippy::cast_precision_loss)]
        let float = |n: u64| n as f64;
        Some(match self {
            Self::Count(n) => Value::Int64(n),
            Self::Distinct(set) if func == AggFunc::CountDistinct => {
                Value::Int64(i64::try_from(set.len()).unwrap_or(i64::MAX))
            }
            Self::Distinct(set) => Value::Array(set),
            Self::Sum(sum) => match (sum.total(ctx), func) {
                (None, _) => Value::Null,
                (Some(total), AggFunc::Sum) => total,
                (Some(total), _) => {
                    numeric_f64(&total).map_or(Value::Null, |t| Value::Float64(t / float(sum.n)))
                }
            },
            Self::Extreme(best) => best.unwrap_or(Value::Null),
            Self::First(slot) => return slot.flatten(),
            Self::Last(slot) => return slot,
            Self::Array(items) => Value::Array(items),
            // A delta is never finished: the merge replays it onto a real state first.
            Self::Log(_) => Value::Null,
            Self::Hll(hll) => sketch::hll_result(hll.as_deref()),
            Self::Sketch(counts) => match agg.param {
                Some(Value::Float64(p)) => sketch::percentile(&counts, p),
                _ => Value::Null,
            },
            Self::Tally(tally) => match agg.param {
                Some(Value::Int64(k)) => sketch::top_k(tally, usize::try_from(k).unwrap_or(0)),
                _ => Value::Null,
            },
            Self::Moments { n, m2, .. } => {
                let variance = match func {
                    AggFunc::VarPop | AggFunc::StddevPop if n >= 1 => Some(m2 / float(n)),
                    AggFunc::VarSamp | AggFunc::StddevSamp if n >= 2 => Some(m2 / float(n - 1)),
                    _ => None,
                };
                let deviation = matches!(func, AggFunc::StddevPop | AggFunc::StddevSamp);
                variance.map_or(Value::Null, |v| {
                    Value::Float64(if deviation { v.sqrt() } else { v })
                })
            }
        })
    }
}
