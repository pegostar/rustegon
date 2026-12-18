// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Partial aggregates of range fragments (query-engine.md §6, PD-750 increment 2): a
//! leaseholder folds the documents of its part of a collection into the states of the query's
//! `Group` stage, and the gateway folds those states, part after part in key order, instead of
//! the documents.
//!
//! **Combinable aggregates only**: `count`, `min`, `max`, `sum` and `avg` (a sum and a count),
//! and the sketches of query-language.md §7.2 (`count_distinct_approx`, `percentile`, `top_k`;
//! DEC-029: their states merge exactly, whatever the order). **Same result, bit for bit**, as
//! the documents grouped at the gateway:
//! - `count` adds exact counts; `min` / `max` keep the extreme in the §2.1 order, equal values
//!   represented by [`prefer`](super::pipeline::prefer)'s choice, which ignores the order;
//! - `count_distinct_approx` takes the register-wise maximum of the HLL registers, `percentile`
//!   adds the `DDSketch` bucket counts, `top_k` adds the exact counts per value (equal values
//!   represented as `min` / `max` represent them): the states of one range scan;
//! - `sum` / `avg` add their `int64` values exactly (`i128`) in the fragment, but `float64`
//!   and `decimal128` additions round, so a fragment returns those values themselves, in key
//!   order, and the gateway adds them in the order of the parts: the sequence of additions of
//!   a single range scan.
//!
//! A fragment **declines** — and the gateway groups the documents itself — when its states
//! would exceed [`FRAGMENT_LIMIT`] bytes, or when evaluating the filter, a key or an argument
//! fails or warns (the gateway then fails or warns itself, as without fragments).
//!
//! **Top rows** (increment 3): for `ORDER BY … LIMIT k` over a whole collection scan a fragment
//! returns only the best `k` visible documents of its part that pass the `WHERE`, in the
//! gateway's sort order (keys, then `_id`: a total order, `_id`s being unique). Every row of
//! the global top `k` is among the top `k` of its own part, so the gateway's filter and `TopK`
//! over the union give exactly the result of reading every document. Format 1 of the answer:
//! `u8 1 ‖ u8 status (0 rows, 1 declined) ‖ [uint n ‖ n × (uint len ‖ key ‖ uint len ‖ value)]`,
//! rows in key order.
//!
//! **Projection** (increment 4): a fragment answering documents may answer them with only the
//! top-level fields the gateway reads ([`kept_fields`]: `_id`, and the first field of every
//! path of the `WHERE`, the sort keys and the projection), when no expression reads the row as
//! a whole. Expressions on the trimmed document give what they give on the whole one; the
//! fragment applies the visibility rule first (the expiry fields may be trimmed away).
//!
//! **Partial, format 1** (between nodes; fixture `tests/fixtures/formats/fragment/1/`):
//! `u8 1 ‖ u8 status (0 groups, 1 declined) ‖ [uint n ‖ n × group]`; a group is its key values
//! (`put_val`, one per key) then, per aggregate, its state ([`AggState::encode`]: `Count`,
//! `Extreme`, `Hll` (tag 9), `Sketch` (tag 10), `Tally` (tag 11), or for `sum` / `avg` a `Sum` of
//! the `int64` values followed by a `Log` of the others). The sketch states (2026-12-11) are an
//! addition: a node that does not compute them declines their stages, so it never sends one.

use std::{
    cmp::Ordering as Order,
    collections::{BTreeMap, BinaryHeap},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use rustegon_common::Error;
use rustegon_doc::Value;

use super::{
    ExecCtx,
    pipeline::{AggState, GROUP_OVERHEAD, Group, KeyTuple, prefer},
    read::{Position, order_by},
    spill::{Reader, put_uint, put_val},
};
use crate::{
    bind::{BoundAgg, BoundProjection, BoundSelect, BoundStage, SortKey},
    error::ExecResult,
    expr::{AggFunc, BExpr, EvalCtx, Scope, Step, Val, eval, eval_predicate, ops::approx_size},
    plan::{AccessPath, OrderStrategy, PhysicalPlan},
};

/// Format version of a partial.
const PARTIAL_FORMAT: u8 = 1;

static MERGED: AtomicU64 = AtomicU64::new(0);

/// `Group` stages of this process computed from fragments' partials (tests and diagnostics).
pub(crate) fn merged() -> u64 {
    MERGED.load(Ordering::Relaxed)
}

static TOPS: AtomicU64 = AtomicU64::new(0);

/// Collection scans of this process read from top-rows fragments (tests and diagnostics).
pub(crate) fn tops() -> u64 {
    TOPS.load(Ordering::Relaxed)
}

/// Bytes of states a fragment holds at most before it declines (module docs).
pub const FRAGMENT_LIMIT: usize = 8 << 20;

/// Whether `func` has a partial state (module docs).
pub(crate) fn combinable(func: AggFunc) -> bool {
    matches!(
        func,
        AggFunc::Count
            | AggFunc::Min
            | AggFunc::Max
            | AggFunc::Sum
            | AggFunc::Avg
            | AggFunc::CountDistinctApprox
            | AggFunc::Percentile
            | AggFunc::TopK
    )
}

fn is_sum(func: AggFunc) -> bool {
    matches!(func, AggFunc::Sum | AggFunc::Avg)
}

/// What a fragment computes: the query's `WHERE`, the row stages before its `Group` stage
/// (`|> MATCH`, `|> UNWIND`; increment 5) and the `Group` stage, as the binder made them.
#[derive(Debug, Clone, PartialEq)]
pub struct GroupSpec {
    pub(crate) filter: Option<BExpr>,
    pub(crate) prefix: Vec<BoundStage>,
    pub(crate) keys: Vec<(String, BExpr)>,
    pub(crate) aggs: Vec<BoundAgg>,
}

/// One group of a fragment: the states, and for `sum` / `avg` the non-`int64` values in order.
struct FragmentGroup {
    keys: Vec<Val>,
    states: Vec<AggState>,
    logs: Vec<Vec<Value>>,
}

/// The partial aggregates of one fragment (module docs).
pub(crate) struct Partials {
    groups: BTreeMap<KeyTuple, FragmentGroup>,
    bytes: usize,
    declined: bool,
    ctx: EvalCtx,
}

impl Partials {
    pub(crate) fn new() -> Self {
        Self {
            groups: BTreeMap::new(),
            bytes: 0,
            declined: false,
            // Nothing volatile is pushed, so `now()` is never read.
            ctx: EvalCtx::new(0),
        }
    }

    /// Folds one document; `false` once the fragment declined (module docs).
    pub(crate) fn add(&mut self, spec: &GroupSpec, row: &Value) -> bool {
        if !self.declined && self.fold(spec, row).is_err() {
            self.declined = true;
        }
        if self.ctx.warnings() > 0 || self.bytes > FRAGMENT_LIMIT {
            self.declined = true;
        }
        !self.declined
    }

    fn fold(&mut self, spec: &GroupSpec, doc: &Value) -> Result<(), Error> {
        if let Some(f) = &spec.filter
            && eval_predicate(f, &Scope::new(Some(doc), &self.ctx))? != Some(true)
        {
            return Ok(());
        }
        if spec.prefix.is_empty() {
            return self.fold_row(spec, doc);
        }
        // The gateway's own streaming stages, row by row (`pipeline::apply`).
        let mut rows = vec![super::pipeline::row(doc.clone())];
        for stage in &spec.prefix {
            let mut next = Vec::with_capacity(rows.len());
            for r in rows {
                super::pipeline::apply(stage, r.value, &self.ctx, &mut next)?;
            }
            rows = next;
        }
        rows.iter().try_for_each(|r| self.fold_row(spec, &r.value))
    }

    /// Folds one row of the group's input into its group.
    fn fold_row(&mut self, spec: &GroupSpec, row: &Value) -> Result<(), Error> {
        let scope = Scope::new(Some(row), &self.ctx);
        let mut key = Vec::with_capacity(spec.keys.len());
        for (_, e) in &spec.keys {
            key.push(eval(e, &scope)?);
        }
        let key = KeyTuple(key);
        if !self.groups.contains_key(&key) {
            let size: usize = key.0.iter().flatten().map(approx_size).sum();
            self.bytes = self.bytes.saturating_add(GROUP_OVERHEAD + size);
            let group = FragmentGroup {
                keys: key.0.clone(),
                states: spec
                    .aggs
                    .iter()
                    .map(|a| AggState::new(a.func, false))
                    .collect(),
                logs: vec![Vec::new(); spec.aggs.len()],
            };
            self.groups.insert(KeyTuple(key.0.clone()), group);
        }
        let Some(group) = self.groups.get_mut(&key) else {
            return Ok(());
        };
        for (kept, new) in group.keys.iter_mut().zip(&key.0) {
            if let (Some(kept), Some(new)) = (kept, new) {
                prefer(kept, new);
            }
        }
        for ((state, log), agg) in group.states.iter_mut().zip(&mut group.logs).zip(&spec.aggs) {
            let v = match &agg.arg {
                Some(e) => eval(e, &scope)?,
                None => None,
            };
            let grown = match v {
                // The order-dependent additions travel as values (module docs).
                Some(v @ (Value::Float64(_) | Value::Decimal(_))) if is_sum(agg.func) => {
                    let size = approx_size(&v);
                    log.push(v);
                    size
                }
                v => state.update(agg, v),
            };
            self.bytes = self.bytes.saturating_add(grown);
        }
        Ok(())
    }

    /// The encoded partial (module docs).
    pub(crate) fn finish(self, spec: &GroupSpec) -> Vec<u8> {
        if self.declined {
            return declined();
        }
        let mut out = vec![PARTIAL_FORMAT, 0];
        put_uint(&mut out, self.groups.len() as u64);
        let encoded = self.groups.into_values().try_for_each(|g| {
            for k in &g.keys {
                put_val(&mut out, k)?;
            }
            for ((state, log), agg) in g.states.iter().zip(g.logs).zip(&spec.aggs) {
                state.encode(&mut out)?;
                if is_sum(agg.func) {
                    AggState::Log(log).encode(&mut out)?;
                }
            }
            Ok::<_, Error>(())
        });
        match encoded {
            Ok(()) => out,
            Err(_) => declined(),
        }
    }
}

/// A declined partial (module docs).
pub(crate) fn declined() -> Vec<u8> {
    vec![PARTIAL_FORMAT, 1]
}

/// Folds the encoded partials `parts` (in key order) into the groups of `aggs`; `None` when a
/// part declined or cannot be read, or the groups exceed `limit` bytes: the gateway then groups
/// the documents itself.
fn merge(
    parts: &[Vec<u8>],
    keys: usize,
    aggs: &[BoundAgg],
    limit: usize,
) -> Result<Option<BTreeMap<KeyTuple, Group>>, Error> {
    let mut groups: BTreeMap<KeyTuple, Group> = BTreeMap::new();
    let mut bytes = 0usize;
    for part in parts {
        bytes = bytes.saturating_add(part.len());
        if bytes > limit {
            return Ok(None);
        }
        let mut r = Reader(part);
        if r.u8().ok() != Some(PARTIAL_FORMAT) || r.u8().ok() != Some(0) {
            return Ok(None);
        }
        let Ok(n) = r.len() else {
            return Ok(None);
        };
        for _ in 0..n {
            let Some((key, states)) = read_group(&mut r, keys, aggs) else {
                return Ok(None);
            };
            let group = groups
                .entry(KeyTuple(key.clone()))
                .or_insert_with(|| Group {
                    keys: key.clone(),
                    states: aggs.iter().map(|a| AggState::new(a.func, false)).collect(),
                });
            group.prefer_keys(&key);
            for ((state, (part, log)), agg) in group.states.iter_mut().zip(states).zip(aggs) {
                match (&mut *state, part) {
                    (AggState::Sum(sum), AggState::Sum(ints)) => sum.absorb_ints(&ints),
                    (_, part) => state.absorb(agg, part)?,
                }
                if let Some(log) = log {
                    // The non-`int64` values, replayed in key order (module docs).
                    state.absorb(agg, log)?;
                }
            }
        }
        if !r.0.is_empty() {
            return Ok(None);
        }
    }
    Ok(Some(groups))
}

/// One group of a partial: its keys and, per aggregate, its state and (`sum` / `avg`) its log.
type PartGroup = (Vec<Val>, Vec<(AggState, Option<AggState>)>);

fn read_group(r: &mut Reader<'_>, keys: usize, aggs: &[BoundAgg]) -> Option<PartGroup> {
    let mut key = Vec::with_capacity(keys);
    for _ in 0..keys {
        key.push(r.val().ok()?);
    }
    let mut states = Vec::with_capacity(aggs.len());
    for agg in aggs {
        let state = AggState::decode(r).ok()?;
        let expected = match agg.func {
            AggFunc::Count => matches!(state, AggState::Count(_)),
            AggFunc::Min | AggFunc::Max => matches!(state, AggState::Extreme(_)),
            AggFunc::CountDistinctApprox => matches!(state, AggState::Hll(_)),
            AggFunc::Percentile => matches!(state, AggState::Sketch(_)),
            AggFunc::TopK => matches!(state, AggState::Tally(_)),
            _ => matches!(state, AggState::Sum(_)),
        };
        if !expected {
            return None;
        }
        let log = if is_sum(agg.func) {
            match AggState::decode(r).ok()? {
                log @ AggState::Log(_) => Some(log),
                _ => return None,
            }
        } else {
            None
        };
        states.push((state, log));
    }
    Some((key, states))
}

/// The top-level fields the gateway reads of the documents it filters, sorts and projects
/// with `filter`, `order` and `select`, `_id` first; `None` when one of them reads the row as
/// a whole (module docs, "Projection").
pub(crate) fn kept_fields(
    filter: Option<&BExpr>,
    order: &[SortKey],
    select: &BoundSelect,
) -> Option<Vec<String>> {
    let mut exprs: Vec<&BExpr> = filter.into_iter().collect();
    exprs.extend(order.iter().map(|k| &k.expr));
    match select {
        BoundSelect::Document => return None,
        BoundSelect::Value(e) => exprs.push(e),
        BoundSelect::Items(items) => {
            // Only exclusions: the whole document minus them.
            if items
                .iter()
                .all(|p| matches!(p, BoundProjection::Exclude(_)))
            {
                return None;
            }
            for item in items {
                match item {
                    BoundProjection::Field { expr, .. } | BoundProjection::Wildcard(expr) => {
                        exprs.push(expr);
                    }
                    // Removed from the output, never read from the row.
                    BoundProjection::Exclude(_) => {}
                }
            }
        }
    }
    let mut keep = vec!["_id".to_owned()];
    let mut whole = false;
    for e in exprs {
        e.walk(&mut |e| match e {
            BExpr::Field(steps) => match steps.first() {
                Some(Step::Field { name, .. }) => {
                    if !keep.contains(name) {
                        keep.push(name.clone());
                    }
                }
                _ => whole = true,
            },
            BExpr::Call { func, .. } if func.reads_row() => whole = true,
            _ => {}
        });
    }
    (!whole).then_some(keep)
}

/// `value`, a stored document, with only its top-level fields `keep`; `None` when it is not a
/// document.
pub(crate) fn trim(value: &[u8], keep: &[String]) -> Option<Vec<u8>> {
    let doc = rustegon_doc::rdoc::decode(value).ok()?;
    let mut out = rustegon_doc::Document::new();
    for (name, v) in doc.into_fields() {
        if keep.contains(&name) {
            out.insert(name, v);
        }
    }
    rustegon_doc::rdoc::encode(&out).ok()
}

/// What a top-rows fragment selects (module docs, "Top rows").
#[derive(Debug, Clone, PartialEq)]
pub struct TopSpec {
    pub(crate) filter: Option<BExpr>,
    pub(crate) order: Vec<SortKey>,
    pub(crate) k: u64,
    /// The fields of the documents answered, `None`: whole documents ("Projection").
    pub(crate) keep: Option<Vec<String>>,
}

/// What a fragment answering rows filters and projects (increment 4, "Projection").
#[derive(Debug, Clone, PartialEq)]
pub struct RowsSpec {
    pub(crate) filter: Option<BExpr>,
    pub(crate) keep: Vec<String>,
}

/// A candidate row of a top-rows fragment, ordered as the gateway's sort orders rows.
struct Picked {
    keys: Vec<Val>,
    id: Val,
    desc: Arc<[bool]>,
    key: Vec<u8>,
    value: Vec<u8>,
}

impl Ord for Picked {
    fn cmp(&self, other: &Self) -> Order {
        order_by(&self.keys, &self.id, &other.keys, &other.id, &self.desc)
    }
}
impl PartialOrd for Picked {
    fn partial_cmp(&self, other: &Self) -> Option<Order> {
        Some(self.cmp(other))
    }
}
impl PartialEq for Picked {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Order::Equal
    }
}
impl Eq for Picked {}

/// The best rows of one fragment (module docs, "Top rows").
pub(crate) struct TopRows {
    /// A max-heap: the worst kept row on top, evicted first.
    heap: BinaryHeap<Picked>,
    desc: Arc<[bool]>,
    bytes: usize,
    declined: bool,
    ctx: EvalCtx,
}

impl TopRows {
    pub(crate) fn new(spec: &TopSpec) -> Self {
        Self {
            heap: BinaryHeap::new(),
            desc: spec.order.iter().map(|k| k.descending).collect(),
            bytes: 0,
            declined: false,
            ctx: EvalCtx::new(0),
        }
    }

    /// Considers the stored row `key` → `value`, the visible document `row`; `false` once the
    /// fragment declined.
    pub(crate) fn add(&mut self, spec: &TopSpec, key: &[u8], value: &[u8], row: &Value) -> bool {
        if !self.declined && self.consider(spec, key, value, row).is_err() {
            self.declined = true;
        }
        if self.ctx.warnings() > 0 || self.bytes > FRAGMENT_LIMIT {
            self.declined = true;
        }
        !self.declined
    }

    fn consider(
        &mut self,
        spec: &TopSpec,
        key: &[u8],
        value: &[u8],
        row: &Value,
    ) -> Result<(), Error> {
        let scope = Scope::new(Some(row), &self.ctx);
        if let Some(f) = &spec.filter
            && eval_predicate(f, &scope)? != Some(true)
        {
            return Ok(());
        }
        let pos = Position::of(row, &spec.order, &self.ctx)?;
        let picked = Picked {
            keys: pos.keys,
            id: pos.id,
            desc: Arc::clone(&self.desc),
            key: key.to_vec(),
            value: Vec::new(),
        };
        let value = match &spec.keep {
            Some(keep) => trim(value, keep).unwrap_or_else(|| value.to_vec()),
            None => value.to_vec(),
        };
        let picked = Picked { value, ..picked };
        let k = usize::try_from(spec.k).unwrap_or(usize::MAX);
        let size = key.len() + picked.value.len();
        if self.heap.len() < k {
            self.bytes = self.bytes.saturating_add(size);
            self.heap.push(picked);
        } else if self.heap.peek().is_some_and(|worst| picked < *worst) {
            self.bytes = self.bytes.saturating_add(size);
            if let Some(out) = self.heap.pop() {
                self.bytes = self.bytes.saturating_sub(out.key.len() + out.value.len());
            }
            self.heap.push(picked);
        }
        Ok(())
    }

    /// The encoded answer (module docs, "Top rows").
    pub(crate) fn finish(self) -> Vec<u8> {
        if self.declined {
            return declined();
        }
        let mut rows: Vec<Picked> = self.heap.into_vec();
        rows.sort_by(|a, b| a.key.cmp(&b.key));
        let mut out = vec![PARTIAL_FORMAT, 0];
        put_uint(&mut out, rows.len() as u64);
        for r in rows {
            for bytes in [&r.key, &r.value] {
                put_uint(&mut out, bytes.len() as u64);
                out.extend_from_slice(bytes);
            }
        }
        out
    }
}

/// The rows of a top-rows answer, `None` when it declined or cannot be read.
pub(crate) fn top_rows(answer: &[u8]) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    let mut r = Reader(answer);
    if r.u8().ok()? != PARTIAL_FORMAT || r.u8().ok()? != 0 {
        return None;
    }
    let n = r.len().ok()?;
    let mut rows = Vec::with_capacity(n.min(1024));
    for _ in 0..n {
        let k = r.len().ok()?;
        let key = r.bytes(k).ok()?.to_vec();
        let v = r.len().ok()?;
        rows.push((key, r.bytes(v).ok()?.to_vec()));
    }
    r.0.is_empty().then_some(rows)
}

/// Whether top-rows `stages` select for `plan` exactly what its `TopK` keeps: a whole collection
/// scan sorted by a `TopK`, and the filter, keys, `k` and kept fields rebound by the fragments
/// equal to the plan's.
pub(crate) fn top_applies(plan: &PhysicalPlan, stages: &[u8]) -> bool {
    let OrderStrategy::TopK { keys, k } = &plan.order else {
        return false;
    };
    let expected = TopSpec {
        filter: plan.recheck.clone(),
        order: keys.clone(),
        k: *k,
        keep: kept_fields(plan.recheck.as_ref(), keys, &plan.select),
    };
    plan.access == AccessPath::CollectionScan
        && crate::fragment::compile_top(stages).is_ok_and(|(s, _)| s == expected)
}

/// The documents a whole collection scan feeding a `TopK` reads, from top-rows fragments, when
/// the store pushed this very selection (filter, keys and `k` rebound by the fragments equal
/// the plan's); `None`: scan every document.
pub(super) fn pushed_top_rows(
    cx: &mut ExecCtx<'_>,
    plan: &PhysicalPlan,
) -> ExecResult<Option<super::KeyedDocs>> {
    if !matches!(plan.order, OrderStrategy::TopK { .. }) {
        return Ok(None);
    }
    let mut accept = |stages: &[u8]| top_applies(plan, stages);
    cx.interrupt.check()?;
    let rows = cx
        .store
        .top_rows(&plan.collection, &mut accept, &cx.interrupt)?;
    if rows.is_some() {
        TOPS.fetch_add(1, Ordering::Relaxed);
    }
    Ok(rows)
}

/// Whether partial-aggregate `stages` compute stage `at` of `plan`: a `Group` reading the
/// documents of a whole collection scan, unprojected, and the filter, keys and aggregates
/// rebound by the fragments equal to the plan's.
pub(crate) fn group_applies(plan: &PhysicalPlan, at: usize, stages: &[u8]) -> bool {
    let Some(BoundStage::Group {
        keys,
        aggs,
        buckets: None,
    }) = plan.pipeline.get(at)
    else {
        return false;
    };
    // Such a scan implements no conjunct: its rows are kept by all of them, the bound `WHERE`
    // (`recheck`). Before the group only row stages a fragment can run (increment 5).
    let prefix = &plan.pipeline[..at];
    let row_stages = prefix
        .iter()
        .all(|s| matches!(s, BoundStage::Match(_) | BoundStage::Unwind { .. }));
    let whole_scan = row_stages
        && plan.access == AccessPath::CollectionScan
        && plan.order == OrderStrategy::None
        && plan.limit.is_none()
        && plan.offset == 0
        && plan.select == BoundSelect::Document
        && plan.counters.is_empty();
    let expected = GroupSpec {
        filter: plan.recheck.clone(),
        prefix: prefix.to_vec(),
        keys: keys.clone(),
        aggs: aggs.clone(),
    };
    whole_scan
        && aggs.iter().all(|a| combinable(a.func))
        && crate::fragment::compile_group(stages).is_ok_and(|(s, _)| s == expected)
}

/// The groups of stage `at` of `plan` from the partial aggregates of range fragments, when the
/// store pushed this very stage (its filter, keys and aggregates bound by the fragments equal
/// the plan's) and every fragment answered; `None`: group the documents.
pub(super) fn pushed_groups(
    cx: &mut ExecCtx<'_>,
    plan: &PhysicalPlan,
    at: usize,
) -> ExecResult<Option<BTreeMap<KeyTuple, Group>>> {
    let Some(BoundStage::Group {
        keys,
        aggs,
        buckets: None,
    }) = plan.pipeline.get(at)
    else {
        return Ok(None);
    };
    let mut accept = |stages: &[u8]| group_applies(plan, at, stages);
    cx.interrupt.check()?;
    let Some(parts) = cx
        .store
        .group_partials(&plan.collection, &mut accept, &cx.interrupt)?
    else {
        return Ok(None);
    };
    cx.interrupt.check()?;
    let Some(mut groups) = merge(&parts, keys.len(), aggs, cx.opts.memory_limit)? else {
        return Ok(None);
    };
    MERGED.fetch_add(1, Ordering::Relaxed);
    if keys.is_empty() && groups.is_empty() {
        // The implicit group exists even without rows (§7.1 "Implicit group").
        groups.insert(
            KeyTuple(Vec::new()),
            Group {
                keys: Vec::new(),
                states: aggs.iter().map(|a| AggState::new(a.func, false)).collect(),
            },
        );
    }
    Ok(Some(groups))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::{
        ast::{Statement, query::Source},
        bind::bind_fragment_group,
        params::Params,
        parse::parse_statement,
    };

    fn spec(text: &str) -> GroupSpec {
        let Statement::Query(q) = parse_statement(text).unwrap() else {
            panic!("{text}");
        };
        assert!(matches!(q.from.source, Source::Collection(_)));
        let (filter, prefix, keys, aggs) = bind_fragment_group(&Params::new(), &q).unwrap();
        GroupSpec {
            filter,
            prefix,
            keys,
            aggs,
        }
    }

    fn row(json: &str) -> Value {
        Value::Object(rustegon_doc::json::parse_document(json).unwrap())
    }

    /// The group rows of `rows` cut into parts at `cuts`, through partials and the merge.
    fn through_parts(spec: &GroupSpec, rows: &[Value], cuts: &[usize]) -> Vec<Value> {
        let mut parts = Vec::new();
        let mut from = 0;
        for &to in cuts.iter().chain(std::iter::once(&rows.len())) {
            let mut p = Partials::new();
            for r in &rows[from..to] {
                assert!(p.add(spec, r));
            }
            parts.push(p.finish(spec));
            from = to;
        }
        let groups = merge(&parts, spec.keys.len(), &spec.aggs, usize::MAX)
            .unwrap()
            .unwrap();
        let ctx = EvalCtx::new(0);
        groups
            .into_values()
            .map(|g| g.finish(&spec.keys, &spec.aggs, &ctx))
            .collect()
    }

    #[test]
    fn pd_750_partials_give_the_single_range_result_bit_for_bit() {
        let s = spec(
            "FROM c WHERE n >= 0 GROUP BY g \
             SELECT g, count(*) AS c, count(x) AS cx, sum(x) AS s, avg(x) AS a, \
             min(x) AS lo, max(x) AS hi",
        );
        // Floats whose sum depends on the association, decimals, ints, a non-number, nulls.
        let mut rows = Vec::new();
        for i in 0..90 {
            let x = match i % 6 {
                0 => format!("{}", i * 7),
                1 => "0.1".to_owned(),
                2 => "1e16".to_owned(),
                3 => "0".to_owned(), // replaced by a decimal below
                4 => "null".to_owned(),
                _ => r#""text""#.to_owned(),
            };
            let mut r = row(&format!(r#"{{"g": {}, "n": {}, "x": {x}}}"#, i % 4, i - 3));
            if i % 6 == 3
                && let Value::Object(d) = &mut r
            {
                let third = rustegon_doc::Decimal128::parse("0.3333333333333333333333333333333333");
                d.insert("x", Value::Decimal(third.unwrap()));
            }
            rows.push(r);
        }
        let single = through_parts(&s, &rows, &[]);
        for cuts in [&[1][..], &[17, 40], &[5, 6, 7, 80], &[45]] {
            assert_eq!(through_parts(&s, &rows, cuts), single, "cuts {cuts:?}");
        }
        // A sum that depends on the association: the partials still give the sequential sum,
        // which adding the parts' float totals would not (negative control).
        let s = spec("FROM c SELECT sum(x) AS s");
        let xs: [f64; 5] = [1e16, 1.0, 1.0, 1.0, 1.0];
        let rows: Vec<Value> = xs
            .iter()
            .map(|x| row(&format!(r#"{{"x": {x:?}}}"#)))
            .collect();
        assert_eq!(
            through_parts(&s, &rows, &[1]),
            through_parts(&s, &rows, &[])
        );
        let sequential = xs.iter().fold(0.0, |a, x| a + x);
        let of_totals = xs[0] + xs[1..].iter().fold(0.0, |a, x| a + x);
        assert_ne!(
            sequential.to_bits(),
            of_totals.to_bits(),
            "negative control"
        );
    }

    /// The sketches of query-language.md §7.2 merge exactly (DEC-029): `count_distinct_approx`,
    /// `percentile` and `top_k` through partials cut anywhere give the single-range result, with
    /// repeated values, equal values of different types (`1` and `1.0`), floats, strings, nulls
    /// and missing fields.
    #[test]
    fn pd_750_sketch_partials_give_the_single_range_result() {
        let s = spec(
            "FROM c GROUP BY g SELECT g, count_distinct_approx(x) AS d, \
             percentile(x, 0.9) AS p90, percentile(x, 0.5) AS p50, top_k(x, 3) AS t",
        );
        let mut rows = Vec::new();
        for i in 0..400 {
            let x = match i % 7 {
                0 => format!("{}", i % 50),
                1 => format!("{}.0", i % 50),
                2 => format!("{}", f64::from(i) * 0.37),
                3 => format!(r#""s{}""#, i % 9),
                4 => "null".to_owned(),
                5 => format!("{}", -(i % 13)),
                _ => String::new(),
            };
            let x = if x.is_empty() {
                String::new()
            } else {
                format!(r#", "x": {x}"#)
            };
            rows.push(row(&format!(r#"{{"g": {}{x}}}"#, i % 3)));
        }
        let single = through_parts(&s, &rows, &[]);
        assert_eq!(single.len(), 3);
        for cuts in [&[1][..], &[133, 266], &[7, 8, 9, 390], &[200]] {
            assert_eq!(through_parts(&s, &rows, cuts), single, "cuts {cuts:?}");
        }
    }

    /// Increment 5: `|> UNWIND` and `|> MATCH` before a `|> GROUP BY` run in the fragment, with
    /// the gateway's own row stages: an empty array gives no row, a single value one, the
    /// `MATCH` drops rows after the unwind; every cut gives the hand-computed groups.
    #[test]
    fn pd_750_unwind_and_match_before_a_pipeline_group_run_in_fragments() {
        let s = spec(
            "FROM c WHERE status = 'paid' |> UNWIND items AS it |> MATCH it.qty > 0 \
             |> GROUP BY it.sku AGG qty = sum(it.qty), n = count(*)",
        );
        assert_eq!(s.prefix.len(), 2);
        let rows: Vec<Value> = [
            r#"{"status": "paid", "items": [{"sku": "a", "qty": 2}, {"sku": "b", "qty": 1}]}"#,
            r#"{"status": "paid", "items": [{"sku": "a", "qty": 3}, {"sku": "b", "qty": 0}]}"#,
            r#"{"status": "open", "items": [{"sku": "a", "qty": 100}]}"#,
            r#"{"status": "paid", "items": []}"#,
            r#"{"status": "paid", "items": {"sku": "c", "qty": 4}}"#,
        ]
        .iter()
        .map(|r| row(r))
        .collect();
        let single = through_parts(&s, &rows, &[]);
        let fields = |v: &Value| -> Vec<Value> {
            let Value::Object(d) = v else { panic!("{v:?}") };
            d.iter().map(|(_, v)| v.clone()).collect()
        };
        let expected = [("a", 5, 2), ("b", 1, 1), ("c", 4, 1)].map(|(k, q, n)| {
            vec![
                Value::String(k.to_owned()),
                Value::Int64(q),
                Value::Int64(n),
            ]
        });
        assert_eq!(single.iter().map(fields).collect::<Vec<_>>(), expected);
        for cuts in [&[1][..], &[2, 3], &[1, 2, 3, 4]] {
            assert_eq!(through_parts(&s, &rows, cuts), single, "cuts {cuts:?}");
        }
    }

    /// Partial format 1 (module docs) is exchanged between nodes: the encoder reproduces the
    /// committed fixtures byte for byte (a change means a new format version, never a
    /// regeneration) and every truncation is refused without a panic. Missing fixtures are
    /// written with `RUSTEGON_WRITE_FIXTURES=1`.
    #[test]
    fn pd_750_partial_format_1_matches_its_fixtures() {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/formats/fragment/1");
        let check = |name: &str, bytes: &[u8]| {
            let path = dir.join(name);
            if !path.exists() && std::env::var_os("RUSTEGON_WRITE_FIXTURES").is_some() {
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(&path, bytes).unwrap();
            }
            let fixture = std::fs::read(&path)
                .unwrap_or_else(|e| panic!("fixture {} missing ({e})", path.display()));
            assert_eq!(fixture, bytes, "{name}: encoder output changed");
        };
        let s = spec("FROM c GROUP BY g SELECT g, count(*) AS c, sum(x) AS s, min(x) AS lo");
        let mut p = Partials::new();
        for r in [
            r#"{"g": "a", "x": 1}"#,
            r#"{"g": "a", "x": 2.5}"#,
            r#"{"g": "b", "x": null}"#,
        ] {
            assert!(p.add(&s, &row(r)));
        }
        let groups = p.finish(&s);
        check("partial_groups.bin", &groups);
        check("partial_declined.bin", &declined());
        assert!(
            merge(std::slice::from_ref(&groups), 1, &s.aggs, usize::MAX)
                .unwrap()
                .is_some()
        );
        for len in 0..groups.len() {
            let cut = groups[..len].to_vec();
            assert!(
                merge(&[cut], 1, &s.aggs, usize::MAX).unwrap().is_none(),
                "{len}"
            );
        }
        let mut longer = groups;
        longer.push(0);
        assert!(merge(&[longer], 1, &s.aggs, usize::MAX).unwrap().is_none());
        // The sketch states (tags 9, 10, 11), an addition to format 1.
        let s = spec(
            "FROM c GROUP BY g SELECT g, count_distinct_approx(x) AS d, \
             percentile(x, 0.5) AS p, top_k(x, 2) AS t",
        );
        let mut p = Partials::new();
        for r in [
            r#"{"g": "a", "x": 1}"#,
            r#"{"g": "a", "x": 2.5}"#,
            r#"{"g": "a", "x": 1}"#,
            r#"{"g": "b", "x": "s"}"#,
            r#"{"g": "b"}"#,
        ] {
            assert!(p.add(&s, &row(r)));
        }
        let sketches = p.finish(&s);
        check("partial_sketches.bin", &sketches);
        assert!(
            merge(std::slice::from_ref(&sketches), 1, &s.aggs, usize::MAX)
                .unwrap()
                .is_some()
        );
        for len in 0..sketches.len() {
            let cut = sketches[..len].to_vec();
            assert!(
                merge(&[cut], 1, &s.aggs, usize::MAX).unwrap().is_none(),
                "{len}"
            );
        }
    }

    fn top_spec(text: &str) -> TopSpec {
        let Statement::Query(q) = parse_statement(text).unwrap() else {
            panic!("{text}");
        };
        let (filter, (_, order, limit, offset)) =
            crate::bind::bind_fragment_rows(&Params::new(), &q).unwrap();
        let k = limit.unwrap() + offset;
        TopSpec {
            filter,
            order,
            k,
            keep: None,
        }
    }

    /// The gateway's answer over `rows` (filter, then the first `k` in sort order), as `_id`s.
    fn gateway_top(spec: &TopSpec, rows: &[Value]) -> Vec<Val> {
        let ctx = EvalCtx::new(0);
        let desc: Vec<bool> = spec.order.iter().map(|k| k.descending).collect();
        let mut kept: Vec<Position> = rows
            .iter()
            .filter(|r| {
                spec.filter.as_ref().is_none_or(|f| {
                    eval_predicate(f, &Scope::new(Some(r), &ctx)).unwrap() == Some(true)
                })
            })
            .map(|r| Position::of(r, &spec.order, &ctx).unwrap())
            .collect();
        kept.sort_by(|a, b| order_by(&a.keys, &a.id, &b.keys, &b.id, &desc));
        kept.truncate(usize::try_from(spec.k).unwrap());
        kept.into_iter().map(|p| p.id).collect()
    }

    #[test]
    fn pd_750_top_rows_of_the_parts_hold_the_global_top() {
        let mut rows = Vec::new();
        for i in 0..80i64 {
            // Ties on `a`, a missing `b` every fifth row, a filter dropping some rows.
            let b = if i % 5 == 0 {
                String::new()
            } else {
                format!(r#", "b": {}"#, (i * 37) % 11)
            };
            rows.push(row(&format!(
                r#"{{"_id": {i}, "a": {}{b}, "n": {}}}"#,
                i % 4,
                i % 9
            )));
        }
        let key = |i: usize| format!("k{i:03}").into_bytes();
        for text in [
            "FROM c ORDER BY a LIMIT 5",
            "FROM c WHERE n > 2 ORDER BY b DESC, a LIMIT 7 OFFSET 3",
            "FROM c ORDER BY b LIMIT 1",
            "FROM c WHERE n < 0 ORDER BY a LIMIT 4",
        ] {
            let spec = top_spec(text);
            let expected = gateway_top(&spec, &rows);
            for cuts in [&[][..], &[1], &[10, 40], &[3, 4, 5, 70]] {
                let mut union = Vec::new();
                let mut from = 0;
                for &to in cuts.iter().chain(std::iter::once(&rows.len())) {
                    let mut t = TopRows::new(&spec);
                    for (i, r) in rows.iter().enumerate().take(to).skip(from) {
                        assert!(t.add(&spec, &key(i), &i.to_le_bytes(), r));
                    }
                    for (k, v) in top_rows(&t.finish()).unwrap() {
                        assert!(k.starts_with(b"k"));
                        let i = usize::from_le_bytes(v.try_into().unwrap());
                        union.push(rows[i].clone());
                    }
                    from = to;
                }
                assert!(union.len() <= (cuts.len() + 1) * usize::try_from(spec.k).unwrap());
                assert_eq!(gateway_top(&spec, &union), expected, "{text} cuts {cuts:?}");
            }
        }
        // Negative control: parts keeping fewer rows than `k` lose rows of the global top.
        let spec = top_spec("FROM c ORDER BY a LIMIT 5");
        let short = TopSpec {
            k: 1,
            ..spec.clone()
        };
        let mut union = Vec::new();
        for part in rows.chunks(40) {
            let mut t = TopRows::new(&short);
            for r in part {
                t.add(&short, b"k", b"", r);
            }
            union.extend(top_rows(&t.finish()).unwrap());
        }
        assert!(union.len() < gateway_top(&spec, &rows).len());
    }

    /// The top-rows answer, format 1: a committed fixture, refused truncations.
    #[test]
    fn pd_750_top_rows_format_1_matches_its_fixture() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/formats/fragment/1/top_rows.bin");
        let spec = top_spec("FROM c ORDER BY a DESC LIMIT 2");
        let mut t = TopRows::new(&spec);
        for (k, a) in [(b"k1", 1), (b"k2", 3), (b"k3", 2)] {
            assert!(t.add(
                &spec,
                k,
                &[a],
                &row(&format!(r#"{{"_id": {a}, "a": {a}}}"#))
            ));
        }
        let answer = t.finish();
        if !path.exists() && std::env::var_os("RUSTEGON_WRITE_FIXTURES").is_some() {
            std::fs::write(&path, &answer).unwrap();
        }
        assert_eq!(
            std::fs::read(&path).unwrap(),
            answer,
            "top rows format changed"
        );
        let rows = top_rows(&answer).unwrap();
        assert_eq!(rows, [(b"k2".to_vec(), vec![3]), (b"k3".to_vec(), vec![2])]);
        for len in 0..answer.len() {
            assert!(top_rows(&answer[..len]).is_none(), "{len}");
        }
        assert!(top_rows(&declined()).is_none());
    }

    #[test]
    fn pd_750_implicit_group_and_declines() {
        let s = spec("FROM c SELECT count(*) AS c, sum(x) AS s");
        let empty = Partials::new().finish(&s);
        let groups = merge(&[empty], 0, &s.aggs, usize::MAX).unwrap().unwrap();
        assert!(groups.is_empty(), "the gateway adds the implicit group");
        // A warning or an error in the fragment declines: the gateway redoes the work.
        let s = spec("FROM c SELECT sum(1 / x) AS s");
        let mut p = Partials::new();
        p.add(&s, &row(r#"{"x": "a"}"#));
        let part = p.finish(&s);
        assert_eq!(part, declined());
        assert!(merge(&[part], 0, &s.aggs, usize::MAX).unwrap().is_none());
        assert!(
            merge(&[b"junk".to_vec()], 0, &s.aggs, usize::MAX)
                .unwrap()
                .is_none()
        );
        // Beyond the gateway's memory limit: grouped from the documents instead.
        let mut p = Partials::new();
        p.add(&s, &row(r#"{"x": 2}"#));
        assert!(merge(&[p.finish(&s)], 0, &s.aggs, 3).unwrap().is_none());
    }
}
