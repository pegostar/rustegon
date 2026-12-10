// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The bucket and window stages (query-language.md §7.1) of the reference interpreter.
//!
//! - **`BUCKET BY e BOUNDARIES b [DEFAULT d] [AGG …]`**: `b` is a constant array of at least two
//!   values in strictly ascending §2.1 order, `d` a constant outside `[b₀, b_last)`. A row is in
//!   the bucket `bᵢ` with `bᵢ ≤ e < bᵢ₊₁` (whole values, `missing` first), else in the bucket
//!   `d`, else the statement fails. Output: one row `{_id: bucket, …AGG}` per non-empty bucket,
//!   in ascending `_id`; without `AGG`, `count`.
//! - **`BUCKET AUTO BY e INTO n [AGG …]`**: the rows sorted by `e` (`missing` as `null`; equal
//!   values in input order) are cut after a whole value whenever the rows taken reach the next
//!   multiple of `N / n`: `⌊c·n / N⌋ > ⌊c₀·n / N⌋`. Output: `{_id: {min, max}, …AGG}` per
//!   bucket, both bounds inclusive.
//!
//! The `AGG` items are those of the group stage, on the group row `{_id}`.
//!
//! - **`WINDOW [PARTITION BY k…] [ORDER BY o…] COMPUTE f = wf(…), …`**: the rows are sorted by
//!   the partition keys, the `ORDER BY` keys and `_id` (stable); a *partition* is a run of rows
//!   with equal partition keys, *peers* are its rows with equal `ORDER BY` keys. Every row is
//!   output, in that order, with each `f` set to its window function — computed here from
//!   scratch for every row, from the whole partition:
//!   `row_number` (position `i`), `rank` (position of the first peer), `dense_rank` (peer
//!   groups up to the row), `lag` / `lead` (`e` on the row `offset` away, else the default on
//!   the current row, else `null`), `cumulative_sum` (the aggregate `sum` over rows `1..=i`),
//!   `moving_avg` (the aggregate `avg` over the last `n` rows up to `i`).

use std::cmp::Ordering;

use rustegon_common::Error;
use rustegon_doc::{
    Document, Value,
    compare::{compare, compare_values},
};

use super::{
    agg::{aggregate, prefer},
    error::{invalid, type_error, unsupported},
    eval::{Ctx, Env, Val, eval},
    pipeline::{Group, compare_tuples, into_document, reads_row, row_id},
    query::count,
};
use crate::ast::{AggItem, Expr, OrderItem};

/// The window functions this interpreter evaluates (as `COMPUTE` items only).
pub(crate) const WINDOW_FUNCTIONS: &[&str] = &[
    "row_number",
    "rank",
    "dense_rank",
    "lag",
    "lead",
    "cumulative_sum",
    "moving_avg",
];

/// The value of a constant expression (`what` names it in errors).
fn constant(e: &Expr, what: &str, ctx: &Ctx<'_>) -> Result<Value, Error> {
    let not_constant = || type_error(format!("{what} must be a constant"));
    if reads_row(e, &mut Vec::new()) {
        return Err(not_constant());
    }
    let empty = Value::Object(Document::new());
    eval(e, &Env::new(ctx, &empty, None))?.ok_or_else(not_constant)
}

/// The boundaries and the default bucket of a `BUCKET` stage, checked (module docs).
///
/// # Errors
/// `RGN-1011` for a non-constant or a `BOUNDARIES` that is not an array, `RGN-1001` for
/// boundaries that are not at least two ascending values or a `DEFAULT` inside them.
pub(crate) fn bounds(
    boundaries: &Expr,
    default: Option<&Expr>,
    ctx: &Ctx<'_>,
) -> Result<(Vec<Value>, Option<Value>), Error> {
    let Value::Array(bounds) = constant(boundaries, "BOUNDARIES", ctx)? else {
        return Err(type_error("BOUNDARIES must be an array"));
    };
    let ascending = bounds
        .windows(2)
        .all(|w| compare_values(&w[0], &w[1]) == Ordering::Less);
    if bounds.len() < 2 || !ascending {
        return Err(invalid(
            "BOUNDARIES needs at least two values in strictly ascending order",
        ));
    }
    let default = default.map(|d| constant(d, "DEFAULT", ctx)).transpose()?;
    if let Some(d) = &default
        && compare_values(d, &bounds[0]) != Ordering::Less
        && compare_values(d, &bounds[bounds.len() - 1]) == Ordering::Less
    {
        return Err(invalid("DEFAULT must lie outside the BOUNDARIES"));
    }
    Ok((bounds, default))
}

/// The number of buckets of a `BUCKET AUTO` stage: a count of at least 1.
///
/// # Errors
/// `RGN-1011` / `RGN-1001` as for `LIMIT`, `RGN-1001` for `0`.
pub(crate) fn bucket_count(n: &Expr, ctx: &Ctx<'_>) -> Result<usize, Error> {
    match count(Some(n), ctx)? {
        Some(n) if n > 0 => Ok(n),
        _ => Err(invalid("BUCKET AUTO needs at least one bucket")),
    }
}

/// The output names of a bucket stage are `_id`, then the `AGG` items: no duplicates.
///
/// # Errors
/// `RGN-1001` for a duplicate name.
pub(crate) fn check_names(aggs: &[AggItem]) -> Result<(), Error> {
    let mut names = vec!["_id"];
    for a in aggs {
        if names.contains(&a.name.as_str()) {
            return Err(invalid(format!("duplicate output field {}", a.name)));
        }
        names.push(&a.name);
    }
    Ok(())
}

/// One output row per bucket `(_id, rows)`: `_id`, then the `AGG` items over its rows — or,
/// without `AGG`, `count`.
fn output(
    buckets: Vec<(Value, Vec<Value>)>,
    aggs: &[AggItem],
    alias: Option<&str>,
    ctx: &Ctx<'_>,
) -> Result<Vec<Value>, Error> {
    let mut out = Vec::with_capacity(buckets.len());
    for (id, members) in buckets {
        let mut d = Document::new();
        d.insert("_id", id);
        if aggs.is_empty() {
            let n = i64::try_from(members.len()).unwrap_or(i64::MAX);
            d.insert("count", Value::Int64(n));
        }
        let group = Group {
            row: Value::Object(d.clone()),
            members,
        };
        for a in aggs {
            if let Some(v) = eval(&a.expr, &group.env(ctx, alias))? {
                d.insert(a.name.clone(), v);
            }
        }
        out.push(Value::Object(d));
    }
    Ok(out)
}

/// `BUCKET` (module docs).
///
/// # Errors
/// The errors of [`bounds`] and [`check_names`], expression errors, `RGN-1001` for a row
/// outside the boundaries without `DEFAULT`.
pub(crate) fn bucket(
    rows: Vec<Value>,
    by: &Expr,
    (bounds, default): &(Vec<Value>, Option<Value>),
    aggs: &[AggItem],
    alias: Option<&str>,
    ctx: &Ctx<'_>,
) -> Result<Vec<Value>, Error> {
    let mut buckets: Vec<(Value, Vec<Value>)> = Vec::new();
    for row in rows {
        let v = eval(by, &Env::new(ctx, &row, alias))?;
        let inside = bounds.windows(2).find(|w| {
            compare(Some(&w[0]), v.as_ref()) != Ordering::Greater
                && compare(v.as_ref(), Some(&w[1])) == Ordering::Less
        });
        let id = match (inside, default) {
            (Some(w), _) => w[0].clone(),
            (None, Some(d)) => d.clone(),
            (None, None) => {
                return Err(invalid(
                    "a value is outside the BOUNDARIES of a BUCKET stage without DEFAULT",
                ));
            }
        };
        match buckets
            .iter_mut()
            .find(|(k, _)| compare_values(k, &id) == Ordering::Equal)
        {
            Some((_, members)) => members.push(row),
            None => buckets.push((id, vec![row])),
        }
    }
    buckets.sort_by(|(a, _), (b, _)| compare_values(a, b));
    output(buckets, aggs, alias, ctx)
}

/// `BUCKET AUTO` (module docs).
///
/// # Errors
/// The errors of [`bucket_count`] and [`check_names`], expression errors.
pub(crate) fn bucket_auto(
    rows: Vec<Value>,
    by: &Expr,
    n: usize,
    aggs: &[AggItem],
    alias: Option<&str>,
    ctx: &Ctx<'_>,
) -> Result<Vec<Value>, Error> {
    let mut keyed = Vec::with_capacity(rows.len());
    for row in rows {
        let v = eval(by, &Env::new(ctx, &row, alias))?.unwrap_or(Value::Null);
        keyed.push((v, row));
    }
    // Stable: rows with equal values stay in input order.
    keyed.sort_by(|(a, _), (b, _)| compare_values(a, b));
    let total = keyed.len();
    // Multiples of `N / n` reached after `c` rows.
    let reached = |c: usize| (c as u128) * (n as u128) / (total as u128);
    let (mut cuts, mut start, mut end) = (Vec::new(), 0, 0);
    while end < total {
        // A bucket takes all the rows of a value.
        let value = &keyed[end].0;
        end += keyed[end..]
            .iter()
            .take_while(|(v, _)| compare_values(v, value) == Ordering::Equal)
            .count();
        if reached(end) > reached(start) {
            cuts.push(start..end);
            start = end;
        }
    }
    let mut buckets = Vec::with_capacity(cuts.len());
    for cut in cuts {
        let rows = &keyed[cut];
        // The representative of the values equal to `of` (their smallest extended JSON text).
        let representative = |of: &Value| {
            rows.iter()
                .map(|(v, _)| v)
                .filter(|v| compare_values(v, of) == Ordering::Equal)
                .cloned()
                .reduce(prefer)
                .unwrap_or(Value::Null)
        };
        let mut id = Document::new();
        id.insert("min", representative(&rows[0].0));
        id.insert("max", representative(&rows[rows.len() - 1].0));
        buckets.push((
            Value::Object(id),
            rows.iter().map(|(_, row)| row.clone()).collect(),
        ));
    }
    output(buckets, aggs, alias, ctx)
}

/// The name and the arguments of a `COMPUTE` item: one call of a window function with a
/// legal number of arguments.
fn window_call(e: &Expr) -> Result<(String, &[Expr]), Error> {
    let not_a_call = || type_error("a COMPUTE item must be one call of a window function");
    let Expr::Call { name, args } = e else {
        return Err(not_a_call());
    };
    let name = name.to_ascii_lowercase();
    let arity = match name.as_str() {
        "row_number" | "rank" | "dense_rank" => 0..=0,
        "lag" | "lead" => 1..=3,
        "cumulative_sum" => 1..=1,
        "moving_avg" => 2..=2,
        "rate" | "derivative" | "interpolate" | "gap_fill" => {
            return Err(unsupported("time-series window functions"));
        }
        _ => return Err(not_a_call()),
    };
    if !arity.contains(&args.len()) {
        return Err(type_error(format!(
            "wrong number of arguments for {name}()"
        )));
    }
    Ok((name, args))
}

/// The constant counts of a `COMPUTE` item: the offset of `lag` / `lead` (default 1) or the
/// window of `moving_avg` (at least 1); 0 for the other functions.
fn window_count(name: &str, args: &[Expr], ctx: &Ctx<'_>) -> Result<usize, Error> {
    match name {
        "lag" | "lead" => Ok(count(args.get(1), ctx)?.unwrap_or(1)),
        "moving_avg" => match count(args.get(1), ctx)? {
            Some(n) if n > 0 => Ok(n),
            _ => Err(invalid("the window of moving_avg must be at least 1")),
        },
        _ => Ok(0),
    }
}

/// The static checks of a `WINDOW` stage.
///
/// # Errors
/// `RGN-1001` for a duplicate name or a bad count, `RGN-1011` for an item that is not one
/// window-function call with a legal number of arguments, unsupported time-series functions.
pub(crate) fn check_window(compute: &[AggItem], ctx: &Ctx<'_>) -> Result<(), Error> {
    for (i, item) in compute.iter().enumerate() {
        if compute.iter().take(i).any(|c| c.name == item.name) {
            return Err(invalid(format!("duplicate output field {}", item.name)));
        }
        let (name, args) = window_call(&item.expr)?;
        window_count(&name, args, ctx)?;
    }
    Ok(())
}

/// A row of a partition with its `ORDER BY` key.
struct Ordered {
    order: Vec<Val>,
    row: Value,
}

/// The window function `e` for row `i` of `partition` (whose rows are also in `rows`).
fn window_fn(
    e: &Expr,
    partition: &[Ordered],
    rows: &[Value],
    i: usize,
    alias: Option<&str>,
    ctx: &Ctx<'_>,
) -> Result<Val, Error> {
    let (name, args) = window_call(e)?;
    let n = window_count(&name, args, ctx)?;
    let int = |n: usize| Some(Value::Int64(i64::try_from(n).unwrap_or(i64::MAX)));
    let peers =
        |a: usize, b: usize| compare_tuples(&partition[a].order, &partition[b].order).is_eq();
    let on = |row: usize, e: &Expr| eval(e, &Env::new(ctx, &rows[row], alias));
    // The aggregate `name(e)` over the rows `from..=i`.
    let over = |name: &str, e: &Expr, from: usize| {
        let empty = Value::Object(Document::new());
        aggregate(
            name,
            std::slice::from_ref(e),
            &rows[from..=i],
            &Env::new(ctx, &empty, alias),
        )
    };
    match (name.as_str(), args) {
        ("row_number", _) => Ok(int(i + 1)),
        ("rank", _) => Ok(int(1 + (0..=i).position(|j| peers(j, i)).unwrap_or(i))),
        ("dense_rank", _) => Ok(int(1 + (1..=i).filter(|j| !peers(j - 1, *j)).count())),
        ("lag" | "lead", [value, rest @ ..]) => {
            let other = if name == "lag" {
                i.checked_sub(n)
            } else {
                i.checked_add(n).filter(|j| *j < rows.len())
            };
            match (other, rest.get(1)) {
                (Some(j), _) => on(j, value),
                (None, Some(default)) => on(i, default),
                (None, None) => Ok(Some(Value::Null)),
            }
        }
        ("cumulative_sum", [value]) => over("sum", value, 0),
        ("moving_avg", [value, _]) => over("avg", value, (i + 1).saturating_sub(n)),
        _ => Err(type_error(
            "a COMPUTE item must be one call of a window function",
        )),
    }
}

/// `WINDOW` (module docs).
///
/// # Errors
/// The errors of [`check_window`], expression errors.
pub(crate) fn window(
    rows: Vec<Value>,
    partition_by: &[Expr],
    order_by: &[OrderItem],
    compute: &[AggItem],
    alias: Option<&str>,
    ctx: &Ctx<'_>,
) -> Result<Vec<Value>, Error> {
    check_window(compute, ctx)?;
    let mut keyed = Vec::with_capacity(rows.len());
    for row in rows {
        let env = Env::new(ctx, &row, alias);
        let keys = |exprs: &mut dyn Iterator<Item = &Expr>| {
            exprs
                .map(|e| eval(e, &env))
                .collect::<Result<Vec<Val>, Error>>()
        };
        let partition = keys(&mut partition_by.iter())?;
        let order = keys(&mut order_by.iter().map(|o| &o.expr))?;
        keyed.push((partition, Ordered { order, row }));
    }
    // Stable: remaining ties stay in input order.
    keyed.sort_by(|(a_part, a), (b_part, b)| {
        compare_tuples(a_part, b_part)
            .then_with(|| {
                order_by
                    .iter()
                    .zip(a.order.iter().zip(&b.order))
                    .map(|(o, (x, y))| {
                        let c = compare(x.as_ref(), y.as_ref());
                        if o.descending { c.reverse() } else { c }
                    })
                    .find(|c| c.is_ne())
                    .unwrap_or(Ordering::Equal)
            })
            .then_with(|| compare(row_id(&a.row).as_ref(), row_id(&b.row).as_ref()))
    });
    let mut out = Vec::with_capacity(keyed.len());
    let mut start = 0;
    while start < keyed.len() {
        let key = &keyed[start].0;
        let len = keyed[start..]
            .iter()
            .take_while(|(k, _)| compare_tuples(k, key).is_eq())
            .count();
        let partition: Vec<Ordered> = keyed[start..start + len]
            .iter()
            .map(|(_, o)| Ordered {
                order: o.order.clone(),
                row: o.row.clone(),
            })
            .collect();
        let rows: Vec<Value> = partition.iter().map(|o| o.row.clone()).collect();
        for i in 0..len {
            let mut d = into_document(rows[i].clone());
            for item in compute {
                // Evaluated on the input rows: an item never sees another's result.
                match window_fn(&item.expr, &partition, &rows, i, alias, ctx)? {
                    Some(v) => {
                        d.insert(item.name.clone(), v);
                    }
                    None => {
                        d.remove(&item.name);
                    }
                }
            }
            out.push(Value::Object(d));
        }
        start += len;
    }
    Ok(out)
}
