// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Logical plans (query-engine.md §1): the relational shape of a bound read before access
//! paths are chosen — `Scan → Filter → Sort → Limit → Project`.

use std::fmt::Write as _;

use rustegon_doc::Value;

use crate::{
    bind::{
        BoundAgg, BoundProjection, BoundQuery, BoundSelect, BoundStage, BoundUpdateOp, SortKey,
        WindowFn,
    },
    expr::{BExpr, path_text, print_bexpr},
};

/// A logical operator tree.
#[derive(Debug, Clone, PartialEq)]
pub enum LogicalPlan {
    /// All documents of a collection.
    Scan {
        /// `database.collection`.
        collection: String,
    },
    /// Keeps rows whose predicate is true.
    Filter {
        /// Predicate (normalised).
        predicate: crate::expr::BExpr,
        /// Input.
        input: Box<LogicalPlan>,
    },
    /// Orders rows (ties by `_id`).
    Sort {
        /// Keys.
        keys: Vec<SortKey>,
        /// Input.
        input: Box<LogicalPlan>,
    },
    /// Skips `offset` rows, then returns at most `limit`.
    Limit {
        /// Maximum rows.
        limit: Option<u64>,
        /// Skipped rows.
        offset: u64,
        /// Input.
        input: Box<LogicalPlan>,
    },
    /// Shapes the output rows.
    Project {
        /// Projection.
        select: BoundSelect,
        /// Input.
        input: Box<LogicalPlan>,
    },
    /// A pipeline stage (query-language.md §7.1), by its rendering.
    Stage {
        /// Operator name.
        op: &'static str,
        /// Operator detail.
        detail: String,
        /// Input.
        input: Box<LogicalPlan>,
    },
}

impl LogicalPlan {
    /// The logical plan of a bound query.
    #[must_use]
    pub fn of(q: &BoundQuery) -> Self {
        let mut plan = Self::Scan {
            collection: format!("{}.{}", q.target.database.name, q.target.name),
        };
        if let Some(p) = &q.filter {
            plan = Self::Filter {
                predicate: p.clone(),
                input: Box::new(plan),
            };
        }
        if !q.order.is_empty() {
            plan = Self::Sort {
                keys: q.order.clone(),
                input: Box::new(plan),
            };
        }
        if q.limit.is_some() || q.offset > 0 {
            plan = Self::Limit {
                limit: q.limit,
                offset: q.offset,
                input: Box::new(plan),
            };
        }
        if q.select != BoundSelect::Document {
            plan = Self::Project {
                select: q.select.clone(),
                input: Box::new(plan),
            };
        }
        for stage in &q.pipeline {
            let (op, detail) = render_stage(stage);
            plan = Self::Stage {
                op,
                detail,
                input: Box::new(plan),
            };
        }
        plan
    }

    /// Indented text rendering (one operator per line, input below).
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::new();
        let mut node = Some(self);
        let mut depth = 0;
        while let Some(n) = node {
            let pad = "  ".repeat(depth);
            node = match n {
                Self::Scan { collection } => {
                    let _ = writeln!(out, "{pad}Scan {collection}");
                    None
                }
                Self::Filter { predicate, input } => {
                    let _ = writeln!(out, "{pad}Filter {}", print_bexpr(predicate));
                    Some(input)
                }
                Self::Sort { keys, input } => {
                    let _ = writeln!(out, "{pad}Sort {}", render_keys(keys));
                    Some(input)
                }
                Self::Limit {
                    limit,
                    offset,
                    input,
                } => {
                    let _ = writeln!(out, "{pad}Limit {}", render_limit(*limit, *offset));
                    Some(input)
                }
                Self::Project { select, input } => {
                    let _ = writeln!(out, "{pad}Project {}", render_select(select));
                    Some(input)
                }
                Self::Stage { op, detail, input } => {
                    let _ = writeln!(out, "{pad}{}", format!("{op} {detail}").trim_end());
                    Some(input)
                }
            };
            depth += 1;
        }
        out.trim_end().to_owned()
    }
}

/// `a ASC, b DESC`.
#[must_use]
pub fn render_keys(keys: &[SortKey]) -> String {
    keys.iter()
        .map(|k| {
            format!(
                "{} {}",
                print_bexpr(&k.expr),
                if k.descending { "DESC" } else { "ASC" }
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// `limit=10 offset=5`.
#[must_use]
pub fn render_limit(limit: Option<u64>, offset: u64) -> String {
    let mut s = match limit {
        Some(l) => format!("limit={l}"),
        None => "limit=all".to_owned(),
    };
    if offset > 0 {
        let _ = write!(s, " offset={offset}");
    }
    s
}

/// ` agg name = func(arg), …` (empty without aggregates).
fn render_aggs(aggs: &[BoundAgg]) -> String {
    if aggs.is_empty() {
        return String::new();
    }
    let aggs: Vec<String> = aggs
        .iter()
        .map(|a| {
            let arg = a.arg.as_ref().map_or_else(|| "*".to_owned(), print_bexpr);
            match &a.param {
                Some(p) => format!(
                    "{} = {}({arg}, {})",
                    a.name,
                    a.func.name(),
                    print_bexpr(&BExpr::value(p.clone()))
                ),
                None => format!("{} = {}({arg})", a.name, a.func.name()),
            }
        })
        .collect();
    format!(" agg {}", aggs.join(", "))
}

/// Detail of a `WINDOW` stage: `partition … order … compute f = wf(…), …`.
fn render_window(partition: &[BExpr], order: &[SortKey], compute: &[(String, WindowFn)]) -> String {
    let mut detail = String::new();
    if !partition.is_empty() {
        let keys: Vec<String> = partition.iter().map(print_bexpr).collect();
        let _ = write!(detail, "partition {} ", keys.join(", "));
    }
    if !order.is_empty() {
        let _ = write!(detail, "order {} ", render_keys(order));
    }
    let items: Vec<String> = compute
        .iter()
        .map(|(name, f)| {
            let args = match f {
                WindowFn::RowNumber | WindowFn::Rank | WindowFn::DenseRank => String::new(),
                WindowFn::Shift {
                    expr,
                    offset,
                    default,
                    ..
                } => {
                    let default = default
                        .as_ref()
                        .map(|d| format!(", {}", print_bexpr(d)))
                        .unwrap_or_default();
                    format!("{}, {offset}{default}", print_bexpr(expr))
                }
                WindowFn::CumulativeSum(expr) => print_bexpr(expr),
                WindowFn::MovingAvg { expr, n } => format!("{}, {n}", print_bexpr(expr)),
            };
            format!("{name} = {}({args})", f.name())
        })
        .collect();
    let _ = write!(detail, "compute {}", items.join(", "));
    detail
}

/// Operator name and one-line detail of a pipeline stage (text plans and `EXPLAIN` nodes).
#[must_use]
pub fn render_stage(stage: &BoundStage) -> (&'static str, String) {
    match stage {
        BoundStage::Match(p) => ("Filter", print_bexpr(p)),
        BoundStage::Project(select) => ("Project", render_select(select)),
        BoundStage::Set(ops) => {
            let items: Vec<String> = ops
                .iter()
                .filter_map(|op| match op {
                    BoundUpdateOp::Set { path, value } => {
                        Some(format!("{} = {}", path_text(path), print_bexpr(value)))
                    }
                    _ => None,
                })
                .collect();
            ("Set", items.join(", "))
        }
        BoundStage::Group {
            keys,
            aggs,
            buckets,
        } => {
            let keys: Vec<String> = keys
                .iter()
                .map(|(name, e)| format!("{} AS {name}", print_bexpr(e)))
                .collect();
            // No keys: the implicit group of a query without `GROUP BY` (§7.1).
            let mut detail = if keys.is_empty() {
                "all".to_owned()
            } else {
                format!("by {}", keys.join(", "))
            };
            if let Some(b) = buckets {
                let constant = |v: &Value| print_bexpr(&BExpr::value(v.clone()));
                detail = format!(
                    "bucket {} boundaries {}",
                    keys.join(", "),
                    constant(&Value::Array(b.boundaries.clone()))
                );
                if let Some(d) = &b.default {
                    let _ = write!(detail, " default {}", constant(d));
                }
            }
            detail.push_str(&render_aggs(aggs));
            ("Group", detail)
        }
        BoundStage::BucketAuto { by, buckets, aggs } => (
            "BucketAuto",
            format!("by {} into {buckets}{}", print_bexpr(by), render_aggs(aggs)),
        ),
        BoundStage::Sort(keys) => ("Sort", render_keys(keys)),
        BoundStage::Limit { skip, limit } => ("Limit", render_limit(*limit, *skip)),
        BoundStage::Unwind {
            source,
            alias,
            index,
            preserve_empty,
        } => {
            let mut detail = print_bexpr(source);
            if let Some(a) = alias {
                let _ = write!(detail, " AS {a}");
            }
            if let Some(i) = index {
                let _ = write!(detail, " WITH INDEX {i}");
            }
            if *preserve_empty {
                detail.push_str(" PRESERVE EMPTY");
            }
            ("Unwind", detail)
        }
        BoundStage::Count(name) => ("Count", format!("AS {name}")),
        BoundStage::Sample(n) => ("Sample", format!("n={n}")),
        BoundStage::Window {
            partition,
            order,
            compute,
        } => ("Window", render_window(partition, order, compute)),
        BoundStage::Facet(facets) => {
            let facets: Vec<String> = facets
                .iter()
                .map(|(name, stages)| {
                    let stages: Vec<String> = stages
                        .iter()
                        .map(|s| {
                            let (op, detail) = render_stage(s);
                            format!("{op} {detail}").trim_end().to_owned()
                        })
                        .collect();
                    format!("{name} ({})", stages.join(" |> "))
                })
                .collect();
            ("Facet", facets.join(", "))
        }
        BoundStage::Union(q) => {
            let plan = LogicalPlan::of(q).render();
            let lines: Vec<&str> = plan.lines().map(str::trim).collect();
            ("Union", lines.join(" <- "))
        }
    }
}

/// Text of a projection.
#[must_use]
pub fn render_select(select: &BoundSelect) -> String {
    match select {
        BoundSelect::Document => "*".to_owned(),
        BoundSelect::Value(e) => format!("VALUE {}", print_bexpr(e)),
        BoundSelect::Items(items) => items
            .iter()
            .map(|p| match p {
                BoundProjection::Field { name, expr } => format!("{} AS {name}", print_bexpr(expr)),
                BoundProjection::Wildcard(e) => format!("{}.*", print_bexpr(e)),
                BoundProjection::Exclude(steps) => format!("-{}", path_text(steps)),
            })
            .collect::<Vec<_>>()
            .join(", "),
    }
}
