// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The `WINDOW … COMPUTE` stage (`set_window_fields`; FR-AGG-001; query-language.md §7.1;
//! query-engine.md §5 "Window").
//!
//! Three operators: [`TagOp`] evaluates, once and on the input row, the partition keys, the
//! order keys and every argument of the window functions; the stable [`SortOp`] orders the
//! tagged rows by partition keys, order keys and `_id` — within the stage memory limit, or
//! spilling; [`WindowOp`] then makes one pass over the sorted stream.
//!
//! **Memory of the pass.** Per partition: three counters, one ring of the last `offset` values
//! per `lag`, of the last `n` values per `moving_avg`, one running sum per `cumulative_sum`,
//! and the queue of the last finished rows that still wait for a `lead` value (as many as the
//! largest `lead` offset). All of it is bounded by the constants of the statement, whatever
//! the size of a partition, so it is not counted against the stage limit.

use std::{cmp::Ordering, collections::VecDeque, sync::Arc};

use rustegon_doc::{Document, Value};

use super::{
    ExecCtx,
    pipeline::{AggState, SumState, cmp_keys, into_document, row},
    read::{Operator, Row, SortOp},
    stages::{ROW, TagOp, field, key_field},
};
use crate::{
    bind::{BoundAgg, BoundStage, SortKey, WindowFn},
    error::ExecResult,
    expr::{AggFunc, BExpr, EvalCtx, Step, Val},
    plan::PhysicalPlan,
};

/// `WINDOW` at stage `at` of `plan` over `input` (module docs).
pub(super) fn window(
    input: Box<dyn Operator>,
    plan: &Arc<PhysicalPlan>,
    at: usize,
) -> Box<dyn Operator> {
    let Some(BoundStage::Window {
        partition,
        order,
        compute,
    }) = plan.pipeline.get(at)
    else {
        return input;
    };
    // Tag layout: partition keys, order keys, then the arguments of each function.
    let mut keys: Vec<BExpr> = partition.clone();
    keys.extend(order.iter().map(|k| k.expr.clone()));
    let mut slots = Vec::with_capacity(compute.len());
    for (_, f) in compute {
        let mut slot = |e: &BExpr| {
            keys.push(e.clone());
            keys.len() - 1
        };
        slots.push(match f {
            WindowFn::RowNumber | WindowFn::Rank | WindowFn::DenseRank => (None, None),
            WindowFn::Shift { expr, default, .. } => {
                (Some(slot(expr)), default.as_ref().map(&mut slot))
            }
            WindowFn::CumulativeSum(expr) | WindowFn::MovingAvg { expr, .. } => {
                (Some(slot(expr)), None)
            }
        });
    }
    let tagged = Box::new(TagOp {
        input,
        keys,
        random: false,
        missing_as_null: false,
        seen: None,
    });
    // `SORT partition keys, order keys`: ties by the row's `_id`, then input order (stable).
    let mut sort: Vec<SortKey> = (0..partition.len())
        .map(|i| SortKey {
            expr: field(key_field(i)),
            descending: false,
        })
        .collect();
    sort.extend(order.iter().enumerate().map(|(i, k)| SortKey {
        expr: field(key_field(partition.len() + i)),
        descending: k.descending,
    }));
    sort.push(SortKey {
        expr: BExpr::Field(vec![Step::field(ROW), Step::field("_id")]),
        descending: false,
    });
    let max_lead = compute
        .iter()
        .filter_map(|(_, f)| match f {
            WindowFn::Shift {
                lead: true, offset, ..
            } => usize::try_from(*offset).ok(),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    Box::new(WindowOp {
        input: Box::new(SortOp::new(tagged, &sort, None, plan.allow_disk_use)),
        plan: Arc::clone(plan),
        at,
        slots,
        max_lead,
        partition: None,
        peers: Vec::new(),
        number: 0,
        rank: 0,
        dense: 0,
        states: Vec::new(),
        waiting: VecDeque::new(),
        done: false,
    })
}

/// What one window function remembers of the partition so far.
enum FnState {
    /// The counters of the operator are enough.
    None,
    /// `lag`, `moving_avg`: the last argument values, oldest first.
    Last(VecDeque<Val>),
    /// `cumulative_sum`.
    Sum(SumState),
}

impl FnState {
    fn new(f: &WindowFn) -> Self {
        match f {
            WindowFn::Shift { lead: false, .. } | WindowFn::MovingAvg { .. } => {
                Self::Last(VecDeque::new())
            }
            WindowFn::CumulativeSum(_) => Self::Sum(SumState::default()),
            _ => Self::None,
        }
    }
}

/// Stores a computed value in a row: a `missing` value removes the field (§7.1).
fn set(doc: &mut Document, name: &str, value: Val) {
    match value {
        Some(v) => {
            doc.insert(name, v);
        }
        None => {
            doc.remove(name);
        }
    }
}

fn int(n: u64) -> Value {
    Value::Int64(i64::try_from(n).unwrap_or(i64::MAX))
}

/// `avg` of `values` with the rules of the aggregate (§7.1), computed from scratch in window
/// order so that its `float64` additions are those of the specification.
fn average(values: &VecDeque<Val>, ctx: &EvalCtx) -> Val {
    let avg = BoundAgg {
        name: String::new(),
        func: AggFunc::Avg,
        arg: None,
        param: None,
    };
    let mut state = AggState::new(AggFunc::Avg, false);
    for v in values {
        state.update(&avg, v.clone());
    }
    state.finish(&avg, ctx)
}

/// A finished row whose `lead` values may still come.
struct Waiting {
    /// The row, with a placeholder at every pending `lead` field: computed fields keep the
    /// order of the `COMPUTE` items whenever their values become known.
    doc: Document,
    /// Per `COMPUTE` item: `Some(value so far)` for a `lead` with a positive offset — its
    /// default, replaced when the partition reaches the row `offset` rows ahead.
    leads: Vec<Option<Val>>,
}

impl Waiting {
    /// The output row: the `lead` fields get their final values.
    fn finish(mut self, compute: &[(String, WindowFn)]) -> Row {
        for ((name, _), lead) in compute.iter().zip(self.leads) {
            if let Some(value) = lead {
                set(&mut self.doc, name, value);
            }
        }
        row(Value::Object(self.doc))
    }
}

/// The streaming pass over the sorted tagged rows (module docs).
struct WindowOp {
    /// The sort over the tagged rows.
    input: Box<dyn Operator>,
    plan: Arc<PhysicalPlan>,
    at: usize,
    /// Per `COMPUTE` item: the tag slots of its argument and of its default.
    slots: Vec<(Option<usize>, Option<usize>)>,
    /// The largest `lead` offset: how many finished rows wait for later values.
    max_lead: usize,
    /// Key of the current partition (`None` before the first row).
    partition: Option<Vec<Val>>,
    /// Order key of the previous row: an equal key is a peer.
    peers: Vec<Val>,
    /// `row_number`, `rank` and `dense_rank` of the previous row.
    number: u64,
    rank: u64,
    dense: u64,
    states: Vec<FnState>,
    /// The last rows of the partition, complete but for `lead` values not yet seen.
    waiting: VecDeque<Waiting>,
    done: bool,
}

impl WindowOp {
    /// Starts the partition `key`; the rows still waiting keep their `lead` defaults.
    fn start(&mut self, key: Vec<Val>, compute: &[(String, WindowFn)], out: &mut Vec<Row>) {
        out.extend(self.waiting.drain(..).map(|w| w.finish(compute)));
        self.partition = Some(key);
        (self.number, self.rank, self.dense) = (0, 0, 0);
        self.states = compute.iter().map(|(_, f)| FnState::new(f)).collect();
    }

    /// Computes the fields of one row of the current partition.
    fn compute(
        &mut self,
        mut tagged: Document,
        order: usize,
        compute: &[(String, WindowFn)],
        ctx: &EvalCtx,
        out: &mut Vec<Row>,
    ) {
        let first = self.number == 0;
        let base = self.partition.as_ref().map_or(0, Vec::len);
        let peers: Vec<Val> = (base..base + order)
            .map(|i| tagged.remove(&key_field(i)))
            .collect();
        self.number += 1;
        if first || cmp_keys(&self.peers, &peers) != Ordering::Equal {
            self.rank = self.number;
            self.dense += 1;
            self.peers = peers;
        }
        // The arguments leave the tagged row first, then the row itself.
        let mut slot = |at: Option<usize>| at.and_then(|i| tagged.remove(&key_field(i)));
        let args: Vec<(Val, Val)> = self
            .slots
            .iter()
            .map(|(arg, default)| {
                // What `lag` / `lead` give without a row: the default, `null` when omitted.
                let fallback = match default {
                    Some(_) => slot(*default),
                    None => Some(Value::Null),
                };
                (slot(*arg), fallback)
            })
            .collect();
        let mut doc = into_document(tagged.remove(ROW).unwrap_or(Value::Null));
        let mut leads: Vec<Option<Val>> = vec![None; compute.len()];
        for (item, (((name, f), state), (arg, fallback))) in
            compute.iter().zip(&mut self.states).zip(args).enumerate()
        {
            let value = match (f, state) {
                (WindowFn::RowNumber, _) => Some(int(self.number)),
                (WindowFn::Rank, _) => Some(int(self.rank)),
                (WindowFn::DenseRank, _) => Some(int(self.dense)),
                (
                    WindowFn::Shift {
                        lead: true, offset, ..
                    },
                    _,
                ) => {
                    let back = usize::try_from(*offset).unwrap_or(usize::MAX);
                    if back == 0 {
                        arg
                    } else {
                        // The argument of this row is the `lead` of the row `back` rows
                        // before it, which is still waiting (`back <= max_lead`) …
                        if let Some(earlier) = self
                            .waiting
                            .len()
                            .checked_sub(back)
                            .and_then(|i| self.waiting.get_mut(i))
                            .and_then(|w| w.leads.get_mut(item))
                        {
                            *earlier = Some(arg);
                        }
                        // … and its own `lead` is the default until the partition gets
                        // that far: a placeholder keeps the place of the field.
                        if let Some(lead) = leads.get_mut(item) {
                            *lead = Some(fallback);
                        }
                        Some(Value::Null)
                    }
                }
                (WindowFn::Shift { offset, .. }, FnState::Last(last)) => {
                    let back = usize::try_from(*offset).unwrap_or(usize::MAX);
                    let value = if back == 0 {
                        arg.clone()
                    } else if last.len() == back {
                        last.front().cloned().flatten()
                    } else {
                        fallback
                    };
                    last.push_back(arg);
                    if last.len() > back {
                        last.pop_front();
                    }
                    value
                }
                (WindowFn::MovingAvg { n, .. }, FnState::Last(last)) => {
                    last.push_back(arg);
                    if last.len() > usize::try_from(*n).unwrap_or(usize::MAX) {
                        last.pop_front();
                    }
                    average(last, ctx)
                }
                (WindowFn::CumulativeSum(_), FnState::Sum(sum)) => {
                    if let Some(v) = &arg {
                        sum.add(v);
                    }
                    Some(sum.total(ctx).unwrap_or(Value::Null))
                }
                // `FnState::new` gives every function its state.
                _ => None,
            };
            set(&mut doc, name, value);
        }
        self.waiting.push_back(Waiting { doc, leads });
        while self.waiting.len() > self.max_lead {
            out.extend(self.waiting.pop_front().map(|w| w.finish(compute)));
        }
    }
}

impl Operator for WindowOp {
    fn next_batch(&mut self, cx: &mut ExecCtx<'_>) -> ExecResult<Option<Vec<Row>>> {
        let plan = Arc::clone(&self.plan);
        let Some(BoundStage::Window {
            partition,
            order,
            compute,
        }) = plan.pipeline.get(self.at)
        else {
            return Ok(None);
        };
        let mut out = Vec::new();
        while out.is_empty() && !self.done {
            // The sort checks the interrupt before every batch it returns.
            let Some(batch) = self.input.next_batch(cx)? else {
                self.done = true;
                out.extend(self.waiting.drain(..).map(|w| w.finish(compute)));
                break;
            };
            for r in batch {
                let Value::Object(mut tagged) = r.value else {
                    continue;
                };
                let key: Vec<Val> = (0..partition.len())
                    .map(|i| tagged.remove(&key_field(i)))
                    .collect();
                let same = self
                    .partition
                    .as_ref()
                    .is_some_and(|k| cmp_keys(k, &key) == Ordering::Equal);
                if !same {
                    self.start(key, compute, &mut out);
                }
                self.compute(tagged, order.len(), compute, cx.eval, &mut out);
            }
        }
        Ok((!out.is_empty()).then_some(out))
    }
}
