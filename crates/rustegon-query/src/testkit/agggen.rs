// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Seeded generator of grouped queries and pipelines (query-language.md §7.1; TC-AGG-001,
//! AC-AGG-001), enabled by [`GenConfig::agg_percent`].
//!
//! **Determinism.** Engines scan in different orders, so a generated statement must have one
//! correct result whatever the order of its unordered inputs. [`ordered`] tells whether the
//! rows reaching a stage are in a defined order (a base query ending `ORDER BY …, _id`, or
//! anything after a `GROUP BY`, `COUNT` or `SORT BY COUNT`); while they are not:
//! - no `LIMIT` / `SKIP` (any subset would be correct);
//! - only the aggregates that §7.1 makes independent of the input order (`count`,
//!   `count_distinct`, `min`, `max`, `set_agg`, `sum`, `avg`, and the sketches
//!   `count_distinct_approx`, `percentile`, `top_k` of §7.2), never `first`, `last`,
//!   `array_agg` or the variance family;
//! - `sum` / `avg` only over a document path, and not after a `SET` stage: the generated data
//!   holds integers, decimals and floats whose sums are exact (multiples of 0.5), so even the
//!   `float64` partial sum cannot depend on the order — a computed value such as `a / 3` could.
//!
//! - `SET` only on top-level fields (a nested path fails on some documents, and which failure
//!   comes first depends on the order).
//!
//! The campaign must run with [`GenConfig::write_percent`] `= 0` for the `sum` / `avg` point to
//! hold (an `UPDATE` may store computed floats).
//!
//! **`WINDOW`** is generated on rows in a defined order only (the order of rows with equal keys
//! and `_id`s is the input order).
//!
//! **`SAMPLE`** is generated only where its result is defined: with a size above any input, or
//! followed by `COUNT AS`; its output is unordered ([`ordered`]).
//!
//! **Spill** (TC-AGG-010). A quarter of the statements carry `OPTIONS (allow_disk_use = true)`;
//! an engine adapter runs those with a tiny stage memory limit, so their blocking stages spill
//! and merge several runs, and must still agree with the reference.

use super::{
    Params,
    casegen::{Step, count_expr, finish, read_query, select_items, target},
    datagen::{ExprGen, GenConfig, bin, call, lit_int, path},
    oracle::ordered,
    rng::Rng,
};
use crate::ast::{
    AggItem, BinaryOp, Expr, Facet, GroupKey, GroupSpec, IsTest, Literal, OptionItem, OrderItem,
    Projection, Query, Segment, Select, SetItem, Source, Stage, Statement,
};

/// Aggregates whose result does not depend on the input order (module docs).
const ORDER_FREE: &[&str] = &[
    "count",
    "count_distinct",
    "sum",
    "avg",
    "min",
    "max",
    "set_agg",
    // The sketches of §7.2 merge exactly: their results depend on the multiset only.
    "count_distinct_approx",
    "percentile",
    "top_k",
];
/// Aggregates defined by the input order.
const ORDER_BOUND: &[&str] = &[
    "first",
    "last",
    "array_agg",
    "stddev_pop",
    "stddev_samp",
    "var_pop",
    "var_samp",
];

/// More rows than any generated pipeline produces (at most 12 documents, unwound a few times).
const ALL_ROWS: i64 = 1_000_000;

/// A grouped query (SQL form) or a query followed by 1–4 stages.
pub(super) fn agg_step(rng: &mut Rng, config: &GenConfig) -> Step {
    let alias = rng.chance(30).then(|| "r".to_owned());
    let mut g = ExprGen {
        rng,
        alias,
        params: Params::new(),
        config: config.clone(),
    };
    let depth = config.max_depth.saturating_sub(1);
    let mut names = Vec::new();
    let (mut q, stages) = if g.rng.chance(35) {
        let mut q = grouped_query(&mut g, depth, &mut names);
        // One implicit group (§7.1, PD-237): no keys, at least one aggregate in `SELECT`.
        if g.rng.chance(15) {
            implicit_group(&mut g, depth, &mut q, &mut names);
        }
        let stages = if g.rng.chance(70) {
            0
        } else {
            g.rng.range(1, 4)
        };
        (q, stages)
    } else {
        (read_query(&mut g), g.rng.range(1, 4))
    };
    for _ in 0..stages {
        if g.rng.chance(6) {
            sample(&mut g, &mut q, &mut names);
            continue;
        }
        if g.rng.chance(8) {
            let stage = bucket(&mut g, &q, &mut names, depth);
            q.pipeline.push(stage);
            continue;
        }
        // Which of several rows with equal keys and `_id`s comes first is the input order:
        // window functions are generated on rows in a defined order only.
        if ordered(&q) && g.rng.chance(15) {
            let stage = window(&mut g, &names, depth);
            q.pipeline.push(stage);
            continue;
        }
        if g.rng.chance(6) {
            let stage = facet(&mut g, &q, &names, depth);
            q.pipeline.push(stage);
            names = vec!["fa".to_owned(), "fb".to_owned()];
            continue;
        }
        if g.rng.chance(6) {
            // An M3 read of the same collection (a `LIMIT` there always has a total order).
            let query = Box::new(read_query(&mut g));
            q.pipeline.push(Stage::UnionWith { query });
            continue;
        }
        let stage = stage(&mut g, &q, &mut names, depth);
        q.pipeline.push(stage);
    }
    if g.rng.chance(25) {
        q.options.push(OptionItem {
            name: "allow_disk_use".into(),
            value: Expr::Literal(Literal::Bool(true)),
        });
    }
    finish(&Statement::Query(q), g.params, None)
}

/// A `BUCKET` (mostly with a `DEFAULT`: without one any row outside the boundaries is an
/// error) or a `BUCKET AUTO`, over a numeric field or any value.
fn bucket(g: &mut ExprGen<'_>, q: &Query, names: &mut Vec<String>, depth: usize) -> Stage {
    let in_order = ordered(q);
    let exact_sums = !q.pipeline.iter().any(|s| matches!(s, Stage::Set { .. }));
    let by = if names.is_empty() && g.rng.chance(60) {
        Expr::Path {
            path: path(g.rng.pick(&["n", "a", "c.y.z", "c.x", "b"])),
        }
    } else {
        value(g, names, depth)
    };
    let aggs: Vec<AggItem> = (0..g.rng.range(0, 2))
        .map(|i| AggItem {
            name: format!("g{i}"),
            expr: agg_expr(g, in_order, exact_sums, names, depth),
        })
        .collect();
    *names = std::iter::once("_id".to_owned())
        .chain(aggs.iter().map(|a| a.name.clone()))
        .collect();
    if aggs.is_empty() {
        names.push("count".to_owned());
    }
    if g.rng.chance(50) {
        return Stage::BucketAuto {
            by,
            buckets: count_expr(g, 1, 5),
            aggs,
        };
    }
    // Ascending in the §2.1 order across types: numbers, then strings.
    let all = [
        Literal::Int(-3),
        Literal::Int(0),
        Literal::Int(2),
        Literal::Int(5),
        Literal::String("a".into()),
        Literal::String("m".into()),
    ];
    let first = g.rng.below(3);
    let last = first + 1 + g.rng.below(all.len() - first - 1);
    let boundaries = Expr::Array {
        elements: all[first..=last]
            .iter()
            .filter(|_| g.rng.chance(80))
            .cloned()
            .map(Expr::Literal)
            .collect(),
    };
    Stage::Bucket {
        by,
        boundaries,
        // Sorts after every boundary: outside them.
        default: g
            .rng
            .chance(80)
            .then(|| Expr::Literal(Literal::String("other".into()))),
        aggs,
    }
}

/// A `WINDOW` with 0–1 partition keys, 0–2 order keys and 1–3 window functions (fields
/// `w0` …). `cumulative_sum` / `moving_avg` read a numeric field mostly.
fn window(g: &mut ExprGen<'_>, names: &[String], depth: usize) -> Stage {
    let numeric = |g: &mut ExprGen<'_>| {
        if names.is_empty() && g.rng.chance(70) {
            Expr::Path {
                path: path(g.rng.pick(&["n", "a", "c.y.z", "items.qty", "c.x"])),
            }
        } else {
            value(g, names, depth)
        }
    };
    let compute = (0..g.rng.range(1, 3))
        .map(|i| {
            let expr = match g.rng.below(7) {
                0 => call("row_number", Vec::new()),
                1 => call("rank", Vec::new()),
                2 => call("dense_rank", Vec::new()),
                3 | 4 => {
                    let mut args = vec![value(g, names, depth)];
                    if g.rng.chance(60) {
                        args.push(count_expr(g, 0, 3));
                        if g.rng.chance(50) {
                            args.push(value(g, names, depth));
                        }
                    }
                    call(if g.rng.chance(50) { "lag" } else { "lead" }, args)
                }
                5 => call("cumulative_sum", vec![numeric(g)]),
                _ => {
                    let over = numeric(g);
                    call("moving_avg", vec![over, count_expr(g, 1, 4)])
                }
            };
            AggItem {
                name: format!("w{i}"),
                expr,
            }
        })
        .collect();
    Stage::Window {
        partition_by: (0..g.rng.range(0, 1))
            .map(|_| value(g, names, depth))
            .collect(),
        order_by: (0..g.rng.range(0, 2))
            .map(|_| OrderItem {
                expr: value(g, names, depth),
                descending: g.rng.chance(40),
            })
            .collect(),
        compute,
    }
}

/// A `FACET` of 1–2 sub-pipelines of 1–2 stages over the rows of `q`. The array of a facet is
/// compared element by element, so a sub-pipeline whose output order is not defined ends with
/// a `COUNT AS`.
fn facet(g: &mut ExprGen<'_>, q: &Query, names: &[String], depth: usize) -> Stage {
    let facets = ["fa", "fb"]
        .iter()
        .take(usize::try_from(g.rng.range(1, 2)).unwrap_or(1))
        .map(|name| {
            // The query so far plus the sub-pipeline: what `stage` needs to know about the
            // rows a sub-stage reads (their order, the exactness of their sums).
            let mut sub = q.clone();
            let mut sub_names = names.to_vec();
            let start = sub.pipeline.len();
            for _ in 0..g.rng.range(1, 2) {
                let s = stage(g, &sub, &mut sub_names, depth);
                sub.pipeline.push(s);
            }
            if !ordered(&sub) {
                sub.pipeline.push(Stage::Count { name: "n".into() });
            }
            Facet {
                name: (*name).to_owned(),
                pipeline: sub.pipeline.split_off(start),
            }
        })
        .collect();
    Stage::Facet { facets }
}

/// Appends a `SAMPLE` whose result is defined (§7.1): a size above any generated input (every
/// row, in an undefined order), or any size followed by `COUNT AS`.
fn sample(g: &mut ExprGen<'_>, q: &mut Query, names: &mut Vec<String>) {
    if g.rng.chance(50) {
        q.pipeline.push(Stage::Sample {
            size: count_expr(g, ALL_ROWS, 2 * ALL_ROWS),
        });
    } else {
        // Not 0: like `LIMIT 0`, a `SAMPLE 0` need not read its input, which hides the errors
        // of the stages before it, or not (§7.1).
        q.pipeline.push(Stage::Sample {
            size: count_expr(g, 1, 6),
        });
        q.pipeline.push(Stage::Count { name: "n".into() });
        *names = vec!["n".to_owned()];
    }
}

/// A reference to an output field of an earlier grouping, sometimes through the `FROM` alias.
fn name_expr(g: &mut ExprGen<'_>, names: &[String]) -> Expr {
    let mut p = path(g.rng.pick(names));
    if let Some(a) = &g.alias
        && g.rng.chance(30)
    {
        p.0.insert(0, Segment::Field(a.clone()));
    }
    Expr::Path { path: p }
}

/// A value: mostly a field of the last grouping when there is one (`names`), else any scalar.
fn value(g: &mut ExprGen<'_>, names: &[String], depth: usize) -> Expr {
    if !names.is_empty() && g.rng.chance(70) {
        name_expr(g, names)
    } else if g.rng.chance(50) {
        g.path_expr()
    } else {
        g.scalar(depth.saturating_sub(1))
    }
}

/// One aggregate call legal for rows in a defined order (`in_order`) or not (module docs).
fn aggregate(
    g: &mut ExprGen<'_>,
    in_order: bool,
    exact_sums: bool,
    names: &[String],
    depth: usize,
) -> Expr {
    if g.rng.chance(15) {
        return call("count", vec![Expr::Star]);
    }
    let name = if in_order && g.rng.chance(45) {
        *g.rng.pick(ORDER_BOUND)
    } else {
        *g.rng.pick(ORDER_FREE)
    };
    let summed = matches!(name, "sum" | "avg");
    let arg = if summed && !in_order {
        if !exact_sums {
            return call("count", vec![g.path_expr()]);
        }
        g.path_expr()
    } else if summed && names.is_empty() && g.rng.chance(60) {
        // Mostly numeric fields, so that sums are not all `null`.
        Expr::Path {
            path: path(g.rng.pick(&["n", "a", "c.y.z", "items.qty", "c.x"])),
        }
    } else if name == "percentile" && names.is_empty() && g.rng.chance(60) {
        Expr::Path {
            path: path(g.rng.pick(&["n", "a", "c.y.z", "items.qty", "c.x"])),
        }
    } else {
        value(g, names, depth)
    };
    let mut args = vec![arg];
    match name {
        "percentile" => args.push(Expr::Literal(Literal::Float(
            *g.rng.pick(&[0.0, 0.25, 0.5, 0.9, 1.0]),
        ))),
        "top_k" => args.push(lit_int(g.rng.range(1, 3))),
        _ => {}
    }
    call(name, args)
}

/// An expression over aggregates (an `AGG` item, a `SELECT` item or `ORDER BY` key of a grouped
/// query).
fn agg_expr(
    g: &mut ExprGen<'_>,
    in_order: bool,
    exact_sums: bool,
    names: &[String],
    depth: usize,
) -> Expr {
    let base = aggregate(g, in_order, exact_sums, names, depth);
    match g.rng.below(8) {
        0 => {
            let op = *g
                .rng
                .pick(&[BinaryOp::Add, BinaryOp::Sub, BinaryOp::Mul, BinaryOp::Div]);
            let other = aggregate(g, in_order, exact_sums, names, depth);
            bin(op, base, other)
        }
        1 => call("coalesce", vec![base, lit_int(0)]),
        2 => call("type_of", vec![base]),
        _ => base,
    }
}

/// The output name of a group key (query-language.md §7.1), for later references.
fn key_name(key: &GroupKey, position: usize) -> String {
    if let Some(a) = &key.alias {
        return a.clone();
    }
    if let Expr::Path { path } = &key.expr
        && let Some(Segment::Field(name)) =
            path.0.iter().rev().find(|s| matches!(s, Segment::Field(_)))
    {
        return name.clone();
    }
    format!("_{}", position + 1)
}

/// 1–2 group keys over the current rows.
fn group_keys(g: &mut ExprGen<'_>, names: &[String], depth: usize) -> Vec<GroupKey> {
    (0..g.rng.range(1, 2))
        .map(|i| GroupKey {
            expr: value(g, names, depth),
            alias: g.rng.chance(60).then(|| format!("k{i}")),
        })
        .collect()
}

/// `FROM t [WHERE] GROUP BY … [HAVING] [SELECT] [ORDER BY] [LIMIT [OFFSET]]`; `names` receives
/// the fields of its output rows.
fn grouped_query(g: &mut ExprGen<'_>, depth: usize, names: &mut Vec<String>) -> Query {
    let mut q = Query::from_source(Source::Collection(target()));
    q.from.alias.clone_from(&g.alias);
    q.filter = g.rng.chance(60).then(|| g.predicate(depth));
    q.group_by = group_keys(g, &[], depth);
    let keys: Vec<String> = q
        .group_by
        .iter()
        .enumerate()
        .map(|(i, k)| key_name(k, i))
        .collect();
    // The input rows of a grouped query are never in a defined order (module docs).
    let agg = |g: &mut ExprGen<'_>| agg_expr(g, false, true, &[], depth);
    if g.rng.chance(40) {
        q.having = Some(if g.rng.chance(75) {
            let op = *g.rng.pick(&[BinaryOp::Gt, BinaryOp::Le, BinaryOp::Ne]);
            let left = agg(g);
            bin(op, left, g.constant())
        } else {
            Expr::Is {
                expr: Box::new(name_expr(g, &keys)),
                negated: true,
                test: IsTest::Null,
            }
        });
    }
    names.clone_from(&keys);
    q.select = match g.rng.below(5) {
        0 => None,
        1 => {
            names.clear();
            Some(Select::Value { expr: agg(g) })
        }
        _ => {
            let mut items = Vec::new();
            names.clear();
            for k in &keys {
                if g.rng.chance(75) {
                    items.push(Projection::Expr {
                        expr: Expr::Path { path: path(k) },
                        alias: None,
                    });
                    names.push(k.clone());
                }
            }
            for i in 0..g.rng.range(1, 2) {
                items.push(Projection::Expr {
                    expr: agg(g),
                    alias: Some(format!("f{i}")),
                });
                names.push(format!("f{i}"));
            }
            Some(Select::Items { items })
        }
    };
    if g.rng.chance(50) {
        for _ in 0..g.rng.range(1, 2) {
            let expr = match g.rng.below(3) {
                0 => agg(g),
                // An explicit SELECT alias when there is one, else a key.
                1 if names.iter().any(|n| n == "f0") => Expr::Path { path: path("f0") },
                _ => name_expr(g, &keys),
            };
            q.order_by.push(OrderItem {
                expr,
                descending: g.rng.chance(40),
            });
        }
    }
    if g.rng.chance(30) {
        q.limit = Some(count_expr(g, 0, 4));
        if g.rng.chance(30) {
            q.offset = Some(count_expr(g, 0, 2));
        }
    }
    q
}

/// Turns the grouped query `q` into one without `GROUP BY` whose `SELECT` calls aggregates;
/// clauses that named the keys are dropped.
fn implicit_group(g: &mut ExprGen<'_>, depth: usize, q: &mut Query, names: &mut Vec<String>) {
    q.group_by.clear();
    q.order_by.clear();
    if g.rng.chance(50) {
        q.having = None;
    } else if q.having.is_some() {
        let left = agg_expr(g, false, true, &[], depth);
        q.having = Some(bin(BinaryOp::Ne, left, g.constant()));
    }
    names.clear();
    q.select = Some(Select::Items {
        items: (0..g.rng.range(1, 2))
            .map(|i| {
                names.push(format!("f{i}"));
                Projection::Expr {
                    expr: agg_expr(g, false, true, &[], depth),
                    alias: Some(format!("f{i}")),
                }
            })
            .collect(),
    });
}

/// The next stage after `q`; `names` tracks the fields of the last grouping (a hint only:
/// later reshaping stages are not followed).
// One arm per stage kind: a flat table keeps the stage mix easy to audit.
#[allow(clippy::too_many_lines)]
fn stage(g: &mut ExprGen<'_>, q: &Query, names: &mut Vec<String>, depth: usize) -> Stage {
    let in_order = ordered(q);
    let exact_sums = !q.pipeline.iter().any(|s| matches!(s, Stage::Set { .. }));
    match g.rng.below(15) {
        0 | 1 => Stage::Match {
            predicate: if !names.is_empty() && g.rng.chance(70) {
                let op = *g
                    .rng
                    .pick(&[BinaryOp::Gt, BinaryOp::Le, BinaryOp::Eq, BinaryOp::Ne]);
                let left = name_expr(g, names);
                bin(op, left, g.constant())
            } else {
                g.predicate(depth)
            },
        },
        2 => {
            if !names.is_empty() && g.rng.chance(60) {
                let n = usize::try_from(g.rng.range(1, 2)).unwrap_or(1);
                names.truncate(n.min(names.len()));
                Stage::Project {
                    items: names
                        .iter()
                        .map(|n| Projection::Expr {
                            expr: Expr::Path { path: path(n) },
                            alias: None,
                        })
                        .collect(),
                }
            } else {
                match select_items(g, depth) {
                    Select::Items { items } => Stage::Project { items },
                    _ => Stage::Count { name: "n".into() },
                }
            }
        }
        3 => Stage::Set {
            items: (0..g.rng.range(1, 2))
                .map(|_| SetItem {
                    // A nested path fails on some documents (a field inside a scalar, an index
                    // past the end), each with its own code: which error a statement reports
                    // then depends on the row order.
                    path: path(if in_order {
                        g.rng
                            .pick(&["a", "b", "c.x", "c.y.z", "new", "n", "tags.0"])
                    } else {
                        g.rng.pick(&["a", "b", "new", "n"])
                    }),
                    value: value(g, names, depth),
                })
                .collect(),
        },
        4 => Stage::Unset {
            paths: (0..g.rng.range(1, 2))
                .map(|_| path(g.rng.pick(&["b", "c.x", "tags", "nope", "_id", "n", "k0"])))
                .collect(),
        },
        5..=7 => {
            let keys = group_keys(g, names, depth);
            let aggs: Vec<AggItem> = (0..g.rng.range(0, 3))
                .map(|i| AggItem {
                    name: format!("g{i}"),
                    expr: agg_expr(g, in_order, exact_sums, names, depth),
                })
                .collect();
            *names = keys
                .iter()
                .enumerate()
                .map(|(i, k)| key_name(k, i))
                .chain(aggs.iter().map(|a| a.name.clone()))
                .collect();
            Stage::Group(GroupSpec { keys, aggs })
        }
        8 => Stage::Sort {
            items: (0..g.rng.range(1, 2))
                .map(|_| OrderItem {
                    expr: value(g, names, depth),
                    descending: g.rng.chance(40),
                })
                .collect(),
        },
        // Any subset of unordered rows would be a correct LIMIT / SKIP (module docs).
        9 if in_order => {
            // An engine may stop reading at a satisfied LIMIT (§7.1): `LIMIT 0` then hides the
            // errors of an earlier stage that can fail on a row (path writes, a value outside
            // the boundaries of a `BUCKET`), or not — also inside a `FACET`.
            fn writes(s: &Stage) -> bool {
                match s {
                    Stage::Set { .. } | Stage::Unwind { .. } | Stage::Bucket { .. } => true,
                    Stage::Facet { facets } => facets.iter().any(|f| f.pipeline.iter().any(writes)),
                    _ => false,
                }
            }
            let least = i64::from(q.pipeline.iter().any(writes));
            Stage::Limit {
                count: count_expr(g, least, 5),
            }
        }
        10 if in_order => Stage::Skip {
            count: count_expr(g, 0, 3),
        },
        9..=11 => Stage::Unwind {
            path: path(g.rng.pick(&["tags", "items", "a", "c", "c.x", "nope"])),
            alias: g.rng.chance(40).then(|| "it".to_owned()),
            index: g.rng.chance(30).then(|| "ix".to_owned()),
            preserve_empty: g.rng.chance(40),
        },
        12 => {
            *names = vec!["n".to_owned()];
            Stage::Count { name: "n".into() }
        }
        13 => Stage::ReplaceRoot {
            expr: if g.rng.chance(40) {
                Expr::Path {
                    path: path(g.rng.pick(&["c", "items.0", "c.y"])),
                }
            } else {
                value(g, names, depth)
            },
        },
        _ => {
            let expr = value(g, names, depth);
            *names = vec!["_id".to_owned(), "count".to_owned()];
            Stage::SortByCount { expr }
        }
    }
}
