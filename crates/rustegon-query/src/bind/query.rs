// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Binding of read queries (query-language.md §3 `query`, §5).

use rustegon_common::Error;

use std::cmp::Ordering;

use rustegon_doc::{Value, compare::compare_values};

use super::{
    Binder, BoundAgg, BoundMerge, BoundProjection, BoundQuery, BoundSelect, BoundSink, BoundStage,
    BoundStatement, Buckets, ExprBinder, SortKey, WindowFn, bind_options,
    write::{bind_ops, static_path},
};
use crate::{
    ast::{
        AggItem, Expr, GroupKey, MergeMatched, MergeNotMatched, Projection, Query, Segment, Select,
        Source, Stage, UpdateOp,
    },
    error::{ExecResult, invalid, type_error, unsupported},
    expr::{AggFunc, BExpr, Step},
    plan::rewrite::{fold_constant, normalize},
};

/// Binds a read query.
///
/// # Errors
/// See [`Binder::bind`](super::Binder::bind).
pub fn bind_query(b: &mut Binder<'_>, q: &Query) -> ExecResult<BoundQuery> {
    bind_query_in(b, q, &q.pipeline, None)
}

/// Binds a `FROM …` statement: a read, or — when its last stage is `OUT INTO` / `MERGE INTO`
/// — a write of the rows of the stages before it (query-language.md §7.1 "`OUT` and
/// `MERGE`"). Only here is such a stage accepted: every other position (`bind_stage`) is
/// `RGN-1001`, so a sub-query, a facet or the source of `INSERT … FROM` never writes.
pub(super) fn bind_query_statement(b: &mut Binder<'_>, q: &Query) -> ExecResult<BoundStatement> {
    let (target, merge, stages) = match q.pipeline.split_last() {
        Some((Stage::Out { collection }, rest)) => (collection, None, rest),
        Some((
            Stage::Merge {
                collection,
                on,
                when_matched,
                when_not_matched,
            },
            rest,
        )) => {
            let mut eb = ExprBinder::new(b.params, None);
            let on = on
                .iter()
                .map(|p| static_path(&mut eb, p))
                .collect::<Result<Vec<_>, _>>()?;
            let merge = BoundMerge {
                on,
                matched: when_matched.unwrap_or(MergeMatched::Replace),
                not_matched: when_not_matched.unwrap_or(MergeNotMatched::Insert),
            };
            (collection, Some(merge), rest)
        }
        _ => return Ok(BoundStatement::Query(bind_query(b, q)?)),
    };
    let source = bind_query_in(b, q, stages, None)?;
    Ok(BoundStatement::Sink(BoundSink {
        source,
        target: b.target(target, false)?,
        merge,
    }))
}

/// Binds a read query with the `|>` stages `stages`; `outer` is `Some` for a sub-query
/// (`UNION WITH`): whether the enclosing statement allows disk use, which its sub-queries
/// inherit (query-language.md §7.1).
fn bind_query_in(
    b: &mut Binder<'_>,
    q: &Query,
    stages: &[Stage],
    outer: Option<bool>,
) -> ExecResult<BoundQuery> {
    reject_joins(q)?;
    let Source::Collection(name) = &q.from.source else {
        return Err(unsupported("sub-query and map-reduce index sources", "M7").into());
    };
    if q.from.as_of.is_some() {
        return Err(
            unsupported("AS OF SYSTEM TIME (historical reads)", "a later milestone").into(),
        );
    }
    let target = b.target(name, true)?;
    let mut options = bind_options(b, &q.options, Some(&target))?;
    if let Some(disk) = outer {
        if options.max_time_ms.is_some() {
            // One deadline per statement: a second one inside it would be silently ignored.
            return Err(invalid("max_time_ms is not allowed in a sub-query")
                .with_detail("option", "max_time_ms")
                .into());
        }
        options.allow_disk_use |= disk;
    }
    let disk = options.allow_disk_use;
    let mut eb = ExprBinder::new(b.params, q.from.alias.clone());
    let filter = match &q.filter {
        Some(f) => Some(normalize(eb.bind(f)?)),
        None => None,
    };
    let mut bound = BoundQuery {
        target,
        filter,
        select: BoundSelect::Document,
        order: Vec::new(),
        limit: None,
        offset: 0,
        options,
        pipeline: Vec::new(),
    };
    // Without `GROUP BY`, a `HAVING` or an aggregate call makes the rows one group (§7.1
    // "Implicit group", PD-237): the query is then lowered like a grouped one, without keys.
    let implicit =
        q.implicit_group(&|name| AggFunc::lookup(name).is_some_and(|a| !a.has_scalar_form()));
    if q.group_by.is_empty() && !implicit {
        eb.allow_counters(true);
        let select = bind_select(&mut eb, q.select.as_ref());
        eb.allow_counters(false);
        bound.select = select?;
        for item in &q.order_by {
            let expr = match projection_alias(q.select.as_ref(), &bound.select, &item.expr) {
                // Rows are sorted before they are projected, when no counter is read (PD-321).
                Some(e) if e.uses_counter() => {
                    return Err(type_error("ORDER BY cannot use counter()")
                        .with_detail("function", "counter")
                        .into());
                }
                Some(e) => e.clone(),
                None => normalize(eb.bind(&item.expr)?),
            };
            bound.order.push(SortKey {
                expr,
                descending: item.descending,
            });
        }
        (bound.limit, bound.offset) = bounds(&mut eb, q)?;
    } else {
        // Everything after `WHERE` works on group rows: it is lowered to stages.
        bind_grouped(&mut eb, q, &mut bound.pipeline)?;
    }
    for stage in stages {
        bind_stage(b, &mut eb, stage, disk, &mut bound.pipeline)?;
    }
    Ok(bound)
}

/// `LIMIT` and `OFFSET` of a query.
fn bounds(eb: &mut ExprBinder<'_>, q: &Query) -> ExecResult<(Option<u64>, u64)> {
    let limit = match &q.limit {
        Some(e) => Some(count(eb, e, "LIMIT")?),
        None => None,
    };
    let offset = match &q.offset {
        Some(e) => count(eb, e, "OFFSET")?,
        None => 0,
    };
    Ok((limit, offset))
}

/// Joins are M7b (PD-243).
fn reject_joins(q: &Query) -> Result<(), Error> {
    let feature = if !q.lookups.is_empty() {
        Some("LOOKUP (joins)")
    } else if !q.include.is_empty() {
        Some("INCLUDE (related documents)")
    } else {
        None
    };
    feature.map_or(Ok(()), |f| Err(unsupported(f, "M7b")))
}

/// The keys of a `GROUP BY`, bound on the input rows, with their output names (the alias, else
/// the name an un-aliased projection item would get, query-language.md §7.1).
fn bind_keys(eb: &mut ExprBinder<'_>, keys: &[GroupKey]) -> Result<Vec<(String, BExpr)>, Error> {
    let mut out: Vec<(String, BExpr)> = Vec::with_capacity(keys.len());
    for (i, key) in keys.iter().enumerate() {
        let name = match &key.alias {
            Some(a) => a.clone(),
            None => derived_name(&key.expr).unwrap_or_else(|| format!("_{}", i + 1)),
        };
        if out.iter().any(|(n, _)| *n == name) {
            return Err(duplicate(name));
        }
        out.push((name, normalize(eb.bind(&key.expr)?)));
    }
    Ok(out)
}

fn duplicate(name: String) -> Error {
    invalid(format!("duplicate output field {name}")).with_detail("field", name)
}

/// The group-row fields of `keys` as projection items.
fn key_items(keys: &[(String, BExpr)]) -> Vec<BoundProjection> {
    keys.iter()
        .map(|(name, _)| BoundProjection::Field {
            name: name.clone(),
            expr: BExpr::Field(vec![Step::field(name.clone())]),
        })
        .collect()
}

/// Lowers `GROUP BY … [HAVING] [ORDER BY] [LIMIT/OFFSET] [SELECT]` to stages over the group
/// rows (query-language.md §7.1 "`GROUP BY` (SQL form)").
fn bind_grouped(eb: &mut ExprBinder<'_>, q: &Query, out: &mut Vec<BoundStage>) -> ExecResult<()> {
    let keys = bind_keys(eb, &q.group_by)?;
    eb.begin_group(Some(keys.iter().map(|(name, _)| name.clone()).collect()));
    let having = match &q.having {
        Some(h) => Some(normalize(eb.bind(h)?)),
        None => None,
    };
    let mut order = Vec::with_capacity(q.order_by.len());
    for item in &q.order_by {
        // An explicit `SELECT … AS` alias means the aliased expression (§4.3).
        let expr = select_alias(q.select.as_ref(), &item.expr).unwrap_or(&item.expr);
        order.push(SortKey {
            expr: normalize(eb.bind(expr)?),
            descending: item.descending,
        });
    }
    let mut select = match bind_select(eb, q.select.as_ref())? {
        BoundSelect::Document => BoundSelect::Items(key_items(&keys)),
        other => other,
    };
    let aggs = eb.end_group();
    let (limit, offset) = bounds(eb, q)?;
    if let BoundSelect::Items(items) = &mut select
        && items
            .iter()
            .all(|p| matches!(p, BoundProjection::Exclude(_)))
    {
        // An exclusion-only projection copies the row: the hidden aggregate fields go too.
        items.extend(
            aggs.iter()
                .map(|a| BoundProjection::Exclude(vec![Step::field(a.name.clone())])),
        );
    }
    out.push(BoundStage::Group {
        keys,
        aggs,
        buckets: None,
    });
    out.extend(having.map(BoundStage::Match));
    if !order.is_empty() {
        out.push(BoundStage::Sort(order));
    }
    if limit.is_some() || offset > 0 {
        out.push(BoundStage::Limit {
            skip: offset,
            limit,
        });
    }
    out.push(BoundStage::Project(select));
    Ok(())
}

/// The `SELECT … AS name` expression an `ORDER BY name` key stands for.
fn select_alias<'q>(select: Option<&'q Select>, key: &Expr) -> Option<&'q Expr> {
    let (Expr::Path { path }, Some(Select::Items { items })) = (key, select) else {
        return None;
    };
    let [Segment::Field(name)] = path.0.as_slice() else {
        return None;
    };
    items.iter().find_map(|p| match p {
        Projection::Expr {
            expr,
            alias: Some(a),
        } if a == name => Some(expr),
        _ => None,
    })
}

/// Binds one `|>` stage, appending its lowering to `out` (see [`BoundStage`]); `disk`: the
/// statement allows disk use (inherited by sub-queries).
// One arm per normative stage of query-language.md §7.
#[allow(clippy::too_many_lines)]
fn bind_stage(
    b: &mut Binder<'_>,
    eb: &mut ExprBinder<'_>,
    stage: &Stage,
    disk: bool,
    out: &mut Vec<BoundStage>,
) -> ExecResult<()> {
    match stage {
        Stage::Match { predicate } => out.push(BoundStage::Match(normalize(eb.bind(predicate)?))),
        Stage::Project { items } => out.push(BoundStage::Project(BoundSelect::Items(bind_items(
            eb, items,
        )?))),
        Stage::Set { items } => {
            let set = UpdateOp::Set {
                items: items.clone(),
            };
            out.push(BoundStage::Set(bind_ops(eb, std::slice::from_ref(&set))?));
        }
        Stage::Unset { paths } => {
            let items: Vec<Projection> = paths
                .iter()
                .map(|path| Projection::Exclude { path: path.clone() })
                .collect();
            out.push(BoundStage::Project(BoundSelect::Items(bind_items(
                eb, &items,
            )?)));
        }
        Stage::Group(spec) => {
            let keys = bind_keys(eb, &spec.keys)?;
            let (aggs, items) = bind_agg_items(eb, &keys, &spec.aggs, true)?;
            out.push(BoundStage::Group {
                keys,
                aggs,
                buckets: None,
            });
            out.push(BoundStage::Project(BoundSelect::Items(items)));
        }
        Stage::Bucket {
            by,
            boundaries,
            default,
            aggs,
        } => {
            let buckets = Some(bind_buckets(eb, boundaries, default.as_ref())?);
            let keys = vec![("_id".to_owned(), normalize(eb.bind(by)?))];
            let (aggs, project) = bucket_aggs(eb, aggs)?;
            out.push(BoundStage::Group {
                keys,
                aggs,
                buckets,
            });
            out.extend(project);
        }
        Stage::BucketAuto { by, buckets, aggs } => {
            let buckets = count(eb, buckets, "INTO")?;
            if buckets == 0 {
                return Err(invalid("BUCKET AUTO needs at least one bucket").into());
            }
            let by = normalize(eb.bind(by)?);
            let (aggs, project) = bucket_aggs(eb, aggs)?;
            out.push(BoundStage::BucketAuto { by, buckets, aggs });
            out.extend(project);
        }
        Stage::Sort { items } => {
            let mut keys = Vec::with_capacity(items.len());
            for item in items {
                keys.push(SortKey {
                    expr: normalize(eb.bind(&item.expr)?),
                    descending: item.descending,
                });
            }
            out.push(BoundStage::Sort(keys));
        }
        Stage::Limit { count: n } => out.push(BoundStage::Limit {
            skip: 0,
            limit: Some(count(eb, n, "LIMIT")?),
        }),
        Stage::Skip { count: n } => out.push(BoundStage::Limit {
            skip: count(eb, n, "SKIP")?,
            limit: None,
        }),
        Stage::Unwind {
            path,
            alias,
            index,
            preserve_empty,
        } => out.push(BoundStage::Unwind {
            source: BExpr::Field(static_path(eb, path)?),
            alias: alias.clone(),
            index: index.clone(),
            preserve_empty: *preserve_empty,
        }),
        Stage::Count { name } => out.push(BoundStage::Count(name.clone())),
        Stage::ReplaceRoot { expr } => out.push(BoundStage::Project(BoundSelect::Value(
            normalize(eb.bind(expr)?),
        ))),
        Stage::SortByCount { expr } => {
            // ≡ GROUP BY expr AS _id AGG count = count(*) |> SORT count DESC (§7.1).
            out.push(BoundStage::Group {
                keys: vec![("_id".to_owned(), normalize(eb.bind(expr)?))],
                aggs: vec![count_rows()],
                buckets: None,
            });
            out.push(BoundStage::Sort(vec![SortKey {
                expr: BExpr::Field(vec![Step::field("count")]),
                descending: true,
            }]));
        }
        Stage::Lookup { .. } | Stage::GraphLookup { .. } => {
            return Err(unsupported("LOOKUP / GRAPH LOOKUP stages (joins)", "M7b").into());
        }
        Stage::Sample { size } => out.push(BoundStage::Sample(count(eb, size, "SAMPLE")?)),
        Stage::UnionWith { query } => {
            out.push(BoundStage::Union(Box::new(bind_query_in(
                b,
                query,
                &query.pipeline,
                Some(disk),
            )?)));
        }
        Stage::Facet { facets } => {
            let mut bound: Vec<(String, Vec<BoundStage>)> = Vec::with_capacity(facets.len());
            for facet in facets {
                if bound.iter().any(|(name, _)| *name == facet.name) {
                    return Err(duplicate(facet.name.clone()).into());
                }
                let mut stages = Vec::new();
                for stage in &facet.pipeline {
                    bind_stage(b, eb, stage, disk, &mut stages)?;
                }
                bound.push((facet.name.clone(), stages));
            }
            out.push(BoundStage::Facet(bound));
        }
        Stage::Window {
            partition_by,
            order_by,
            compute,
        } => {
            let mut partition = Vec::with_capacity(partition_by.len());
            for key in partition_by {
                partition.push(normalize(eb.bind(key)?));
            }
            let mut order = Vec::with_capacity(order_by.len());
            for item in order_by {
                order.push(SortKey {
                    expr: normalize(eb.bind(&item.expr)?),
                    descending: item.descending,
                });
            }
            let mut items: Vec<(String, WindowFn)> = Vec::with_capacity(compute.len());
            for item in compute {
                if items.iter().any(|(name, _)| *name == item.name) {
                    return Err(duplicate(item.name.clone()).into());
                }
                items.push((item.name.clone(), bind_window_fn(eb, &item.expr)?));
            }
            out.push(BoundStage::Window {
                partition,
                order,
                compute: items,
            });
        }
        Stage::Out { .. } | Stage::Merge { .. } => {
            // A write in the middle of a pipeline, in a facet or in a sub-query would make a
            // part of a statement write (`bind_query_statement` takes the legal position).
            return Err(invalid(
                "OUT INTO / MERGE INTO must be the last stage of the statement's pipeline",
            )
            .into());
        }
    }
    Ok(())
}

/// A `COMPUTE` item of `WINDOW`: exactly one call of a window function (query-language.md
/// §7.1); its arguments are bound on the input rows.
fn bind_window_fn(eb: &mut ExprBinder<'_>, e: &Expr) -> ExecResult<WindowFn> {
    let not_a_call = || type_error("a COMPUTE item must be one call of a window function");
    let Expr::Call { name, args } = e else {
        return Err(not_a_call().into());
    };
    let lower = name.to_ascii_lowercase();
    // Minimum and maximum number of arguments.
    let (min, max) = match lower.as_str() {
        "row_number" | "rank" | "dense_rank" => (0, 0),
        "lag" | "lead" => (1, 3),
        "cumulative_sum" => (1, 1),
        "moving_avg" => (2, 2),
        // Defined on a time axis: they come with the time-series functions (PD-255).
        "rate" | "derivative" | "interpolate" | "gap_fill" => {
            return Err(unsupported(&format!("the window function {lower}"), "M8b").into());
        }
        _ => return Err(not_a_call().into()),
    };
    if args.len() < min || args.len() > max {
        return Err(
            type_error(format!("wrong number of arguments for {lower}()"))
                .with_detail("function", lower)
                .into(),
        );
    }
    Ok(match (lower.as_str(), args.as_slice()) {
        ("row_number", _) => WindowFn::RowNumber,
        ("rank", _) => WindowFn::Rank,
        ("dense_rank", _) => WindowFn::DenseRank,
        ("cumulative_sum", [expr]) => WindowFn::CumulativeSum(normalize(eb.bind(expr)?)),
        ("moving_avg", [expr, n]) => {
            let n = count(eb, n, "the window of moving_avg")?;
            if n == 0 {
                return Err(invalid("the window of moving_avg must be at least 1").into());
            }
            WindowFn::MovingAvg {
                expr: normalize(eb.bind(expr)?),
                n,
            }
        }
        // `lag` / `lead`.
        (_, [expr, rest @ ..]) => WindowFn::Shift {
            lead: lower == "lead",
            expr: normalize(eb.bind(expr)?),
            offset: match rest.first() {
                Some(offset) => count(eb, offset, "the offset of lag / lead")?,
                None => 1,
            },
            default: match rest.get(1) {
                Some(default) => Some(normalize(eb.bind(default)?)),
                None => None,
            },
        },
        _ => return Err(not_a_call().into()),
    })
}

/// `count = count(*)`: the output of `SORT BY COUNT`, and of a bucket stage without `AGG`.
fn count_rows() -> BoundAgg {
    BoundAgg {
        name: "count".to_owned(),
        func: AggFunc::Count,
        arg: None,
        param: None,
    }
}

/// Binds the `AGG` items of a grouping stage whose group row has the fields of `keys`: the
/// aggregates to compute per group, and the projection of the group row (keys and hidden
/// aggregate fields) to the output row — the keys, then one field per item.
fn bind_agg_items(
    eb: &mut ExprBinder<'_>,
    keys: &[(String, BExpr)],
    aggs: &[AggItem],
    strict: bool,
) -> Result<(Vec<BoundAgg>, Vec<BoundProjection>), Error> {
    let mut items = key_items(keys);
    eb.begin_group(strict.then(|| keys.iter().map(|(name, _)| name.clone()).collect()));
    for agg in aggs {
        if keys.iter().any(|(n, _)| *n == agg.name)
            || aggs.iter().filter(|a| a.name == agg.name).count() > 1
        {
            return Err(duplicate(agg.name.clone()));
        }
        items.push(BoundProjection::Field {
            name: agg.name.clone(),
            expr: normalize(eb.bind(&agg.expr)?),
        });
    }
    Ok((eb.end_group(), items))
}

/// The aggregates of a `BUCKET` / `BUCKET AUTO` stage, whose group row is `{_id}`, and the
/// projection to its output row; without `AGG` the output is `{_id, count}` as it is (§7.1).
fn bucket_aggs(
    eb: &mut ExprBinder<'_>,
    aggs: &[AggItem],
) -> Result<(Vec<BoundAgg>, Option<BoundStage>), Error> {
    if aggs.is_empty() {
        return Ok((vec![count_rows()], None));
    }
    // Only the name of the key matters to the projection.
    let keys = [("_id".to_owned(), BExpr::Const(None))];
    // A bucket has no SQL counterpart: its items keep reading other paths as `missing`.
    let (aggs, items) = bind_agg_items(eb, &keys, aggs, false)?;
    Ok((aggs, Some(BoundStage::Project(BoundSelect::Items(items)))))
}

/// `BOUNDARIES b [DEFAULT d]` of a `BUCKET` stage, checked (query-language.md §7.1).
fn bind_buckets(
    eb: &mut ExprBinder<'_>,
    boundaries: &Expr,
    default: Option<&Expr>,
) -> Result<Buckets, Error> {
    let constant = |eb: &mut ExprBinder<'_>, e: &Expr, what: &str| {
        fold_constant(eb.bind(e)?).ok_or_else(|| type_error(format!("{what} must be a constant")))
    };
    let Value::Array(boundaries) = constant(eb, boundaries, "BOUNDARIES")? else {
        return Err(type_error("BOUNDARIES must be an array"));
    };
    let ascending = boundaries
        .iter()
        .zip(boundaries.iter().skip(1))
        .all(|(a, b)| compare_values(a, b) == Ordering::Less);
    let ([first, _, ..], Some(last), true) = (boundaries.as_slice(), boundaries.last(), ascending)
    else {
        return Err(invalid(
            "BOUNDARIES needs at least two values in strictly ascending order",
        ));
    };
    let default = match default {
        Some(e) => Some(constant(eb, e, "DEFAULT")?),
        None => None,
    };
    if let Some(d) = &default
        && compare_values(d, first) != Ordering::Less
        && compare_values(d, last) == Ordering::Less
    {
        // Its rows could not be told from those of a boundary's bucket.
        return Err(invalid("DEFAULT must lie outside the BOUNDARIES"));
    }
    Ok(Buckets {
        boundaries,
        default,
    })
}

/// `ORDER BY name` where `name` is an explicit `AS` alias of the projection: the aliased
/// expression (SQL resolves output aliases in `ORDER BY`). Only explicit aliases count: the
/// derived name of an unaliased item (`tags.0` is named `tags`) must not shadow the document
/// field of the same name (query-language.md §4.3; TC-QL-010 seed 6840335469013534960).
fn projection_alias<'s>(
    ast: Option<&Select>,
    select: &'s BoundSelect,
    e: &Expr,
) -> Option<&'s BExpr> {
    let Expr::Path { path } = e else { return None };
    let [Segment::Field(name)] = path.0.as_slice() else {
        return None;
    };
    let (Some(Select::Items { items: ast_items }), BoundSelect::Items(items)) = (ast, select)
    else {
        return None;
    };
    // `bind_items` binds one item per AST item, in order, so positions correspond.
    let at = ast_items
        .iter()
        .position(|p| matches!(p, Projection::Expr { alias: Some(a), .. } if a == name))?;
    match items.get(at) {
        Some(BoundProjection::Field { expr, .. }) => Some(expr),
        _ => None,
    }
}

/// A `LIMIT` / `OFFSET` count: a non-negative `int64` constant (parameters allowed); another
/// type is `RGN-1011`, a negative value `RGN-1001` (query-language.md §4.3).
pub(super) fn count(eb: &mut ExprBinder<'_>, e: &Expr, what: &str) -> ExecResult<u64> {
    match fold_constant(eb.bind(e)?) {
        Some(rustegon_doc::Value::Int64(i)) => {
            u64::try_from(i).map_err(|_| invalid(format!("{what} must not be negative")).into())
        }
        _ => Err(type_error(format!("{what} must be an integer")).into()),
    }
}

/// Binds a `SELECT` clause (also `RETURNING` items).
///
/// Output names: the alias, else the last field name of a path, else `_<position>` (1-based).
/// *Provisional (PD pending)*: the specification does not name unaliased computed columns;
/// duplicate output names are `RGN-1001`.
///
/// # Errors
/// `RGN-1011` / `RGN-1012` from expressions, `RGN-1001` for duplicate names or a computed
/// excluded path.
pub fn bind_select(eb: &mut ExprBinder<'_>, select: Option<&Select>) -> Result<BoundSelect, Error> {
    match select {
        None | Some(Select::Star) => Ok(BoundSelect::Document),
        Some(Select::Value { expr }) => Ok(BoundSelect::Value(normalize(eb.bind(expr)?))),
        Some(Select::Items { items }) => Ok(BoundSelect::Items(bind_items(eb, items)?)),
    }
}

/// Binds projection items (see [`bind_select`]).
///
/// # Errors
/// As [`bind_select`].
pub fn bind_items(
    eb: &mut ExprBinder<'_>,
    items: &[Projection],
) -> Result<Vec<BoundProjection>, Error> {
    let mut out = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        out.push(match item {
            Projection::Expr { expr, alias } => {
                let name = match alias {
                    Some(a) => a.clone(),
                    None => derived_name(expr).unwrap_or_else(|| format!("_{}", i + 1)),
                };
                let dup = out
                    .iter()
                    .any(|p| matches!(p, BoundProjection::Field { name: n, .. } if *n == name));
                if dup {
                    return Err(invalid(format!("duplicate output field {name}"))
                        .with_detail("field", name));
                }
                BoundProjection::Field {
                    name,
                    expr: normalize(eb.bind(expr)?),
                }
            }
            Projection::Wildcard { path } => BoundProjection::Wildcard(eb.bind_path(path)?),
            Projection::Exclude { path } => match eb.bind_path(path)? {
                BExpr::Field(steps) if steps.iter().all(|s| matches!(s, Step::Field { .. })) => {
                    BoundProjection::Exclude(steps)
                }
                _ => return Err(invalid("an excluded path must be a field path of the row")),
            },
        });
    }
    Ok(out)
}

/// The last field-name segment of a path (positions and `[expr]` are skipped: `tags.0` is
/// named `tags`), query-language.md §4.3.
fn derived_name(e: &Expr) -> Option<String> {
    match e {
        Expr::Path { path } | Expr::Access { path, .. } => {
            path.0.iter().rev().find_map(|s| match s {
                Segment::Field(n) => Some(n.clone()),
                _ => None,
            })
        }
        _ => None,
    }
}
