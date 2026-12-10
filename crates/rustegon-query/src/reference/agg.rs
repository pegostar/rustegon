// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Aggregate functions (query-language.md §4.2 "Aggregates", §7.1) of the reference
//! interpreter.
//!
//! An aggregate is evaluated the naive way: its argument is evaluated on every input row of the
//! group, then the list of values is reduced. "Numeric" is `int64`, `float64`, `decimal128`;
//! "present" is neither `missing` nor `null`.
//!
//! - `count(*)` rows; `count(e)` present values; `count_distinct(e)` distinct present values.
//! - `sum(e)`: the numeric values, each type added apart (`int64` exactly, `float64` in input
//!   order from `0.0`, `decimal128` with the §2.3 addition), then `decimals + ints + floats`
//!   (a `decimal128` if one was seen), `floats + ints` (`float64`), or the `int64` total;
//!   `null` without a numeric value, when the integer total leaves `int64`, or when a decimal
//!   step fails. `avg(e)`: that sum as `float64` over the number of numeric values.
//! - `min` / `max`: the extreme present value in the §2.1 order; `null` when there is none.
//! - `first` / `last`: the value on the first / last row, as is.
//! - `array_agg`: the values that are not `missing`, in input order; `set_agg`: the distinct
//!   ones, in §2.1 order.
//! - `var_pop`, `var_samp`, `stddev_pop`, `stddev_samp`: Welford's recurrence over the numeric
//!   values as `float64`, in input order.
//!
//! - The approximate aggregates of §7.2, written from the specification and not from the
//!   engine's states: `count_distinct_approx` fills the 4096 `HyperLogLog` registers from the
//!   XXH3-64 of each value's key encoding and evaluates the estimator in the order of §7.2;
//!   `percentile` sorts the values and returns the bucket midpoint of the value of rank
//!   `⌊p·(n − 1)⌋` (the bucket whose cumulative count first exceeds that rank holds that value);
//!   `top_k` counts the distinct values and sorts by count, then value.
//!
//! Among values equal in §2.1 but not identical (`1`, `1.0`), the one with the smallest extended
//! JSON text represents them ([`prefer`]).

use std::cmp::Ordering;

use rustegon_common::Error;
use rustegon_doc::{
    Document, Value,
    compare::compare_values,
    json::{JsonMode, value_to_json},
    keyenc::{Direction, encode_element},
};
use twox_hash::XxHash3_64;

use super::{
    arith,
    error::{invalid, type_error},
    eval::{Env, Val, eval},
};
use crate::ast::{BinaryOp, Expr};

/// The aggregate names this interpreter evaluates.
pub(crate) const NAMES: &[&str] = &[
    "count",
    "count_distinct",
    "sum",
    "avg",
    "min",
    "max",
    "first",
    "last",
    "array_agg",
    "set_agg",
    "stddev_pop",
    "stddev_samp",
    "var_pop",
    "var_samp",
    "count_distinct_approx",
    "percentile",
    "top_k",
];

/// Evaluates aggregate `name(args)` over the input rows `members` of a group.
///
/// # Errors
/// `RGN-1011` for a wrong number of arguments, `*` outside `count`, or a call inside a lambda or
/// quantifier body; errors of the argument expression (a nested aggregate is one of them).
pub(crate) fn aggregate(
    name: &str,
    args: &[Expr],
    members: &[Value],
    env: &Env<'_>,
) -> Result<Val, Error> {
    if env.has_vars() {
        return Err(type_error(format!(
            "{name}() cannot be used inside a lambda or quantifier"
        )));
    }
    let with_param = matches!(name, "percentile" | "top_k");
    let (Some(arg), true) = (args.first(), args.len() == 1 + usize::from(with_param)) else {
        return Err(type_error(format!("wrong number of arguments for {name}")));
    };
    // The constant second argument, evaluated without a row (§7.2).
    let param = match args.get(1) {
        Some(e) => {
            let empty = Value::Object(Document::new());
            eval(e, &Env::new(env.ctx, &empty, None))?
        }
        None => None,
    };
    if matches!(arg, Expr::Star) {
        return if name == "count" {
            Ok(Some(int(members.len())))
        } else {
            Err(type_error("`*` is only allowed in count(*)"))
        };
    }
    let mut values = Vec::with_capacity(members.len());
    for row in members {
        // The argument sees an input row, outside the grouped context.
        values.push(eval(arg, &Env::new(env.ctx, row, env.alias))?);
    }
    let present = || {
        values
            .iter()
            .flatten()
            .filter(|v| **v != Value::Null)
            .cloned()
    };
    let given = || values.iter().flatten().cloned();
    Ok(Some(match name {
        "count" => int(present().count()),
        "count_distinct" => int(distinct(present()).len()),
        "sum" => sum(&values).0.unwrap_or(Value::Null),
        "avg" => {
            let (total, n) = sum(&values);
            total
                .as_ref()
                .and_then(to_f64)
                .map_or(Value::Null, |t| Value::Float64(t / float(n)))
        }
        "min" => extreme(present(), Ordering::Less),
        "max" => extreme(present(), Ordering::Greater),
        "first" => return Ok(values.first().cloned().flatten()),
        "last" => return Ok(values.last().cloned().flatten()),
        "array_agg" => Value::Array(given().collect()),
        "set_agg" => Value::Array(distinct(given())),
        "count_distinct_approx" => hyperloglog(present()),
        "percentile" => percentile(&values, &param)?,
        "top_k" => top_k(present(), &param)?,
        _ => moments(name, &values),
    }))
}

fn int(n: usize) -> Value {
    Value::Int64(i64::try_from(n).unwrap_or(i64::MAX))
}

// Counts of rows stay far below 2^53.
#[allow(clippy::cast_precision_loss)]
fn float(n: usize) -> f64 {
    n as f64
}

/// Of two values equal in §2.1, the one with the smallest extended JSON text (`kept` on a tie).
pub(crate) fn prefer(kept: Value, other: Value) -> Value {
    if value_to_json(&other, JsonMode::Extended) < value_to_json(&kept, JsonMode::Extended) {
        other
    } else {
        kept
    }
}

/// The distinct values (§2.1 equality), in §2.1 order.
fn distinct(values: impl Iterator<Item = Value>) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    for v in values {
        match out
            .iter()
            .position(|x| compare_values(x, &v) == Ordering::Equal)
        {
            Some(at) => out[at] = prefer(out[at].clone(), v),
            None => out.push(v),
        }
    }
    out.sort_by(compare_values);
    out
}

/// The smallest (`Less`) or largest (`Greater`) value; `null` for none.
fn extreme(values: impl Iterator<Item = Value>, wanted: Ordering) -> Value {
    let mut best: Option<Value> = None;
    for v in values {
        best = Some(match best {
            None => v,
            Some(b) => match compare_values(&v, &b) {
                Ordering::Equal => prefer(b, v),
                o if o == wanted => v,
                _ => b,
            },
        });
    }
    best.unwrap_or(Value::Null)
}

/// A numeric value as `f64` (a decimal through its text).
fn to_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Int64(_) | Value::Float64(_) => Some(arith::as_f64(v)),
        Value::Decimal(d) => d.to_string().parse().ok(),
        _ => None,
    }
}

/// `sum` (module docs) and the number of numeric values; `None` is `null`.
fn sum(values: &[Val]) -> (Option<Value>, usize) {
    let (mut ints, mut floats, mut decimals) = (Vec::new(), Vec::new(), Vec::new());
    for v in values.iter().flatten() {
        match v {
            Value::Int64(i) => ints.push(*i),
            Value::Float64(f) => floats.push(*f),
            Value::Decimal(_) => decimals.push(v.clone()),
            _ => {}
        }
    }
    let n = ints.len() + floats.len() + decimals.len();
    let exact: i128 = ints.iter().map(|i| i128::from(*i)).sum();
    let Ok(int_total) = i64::try_from(exact) else {
        return (None, n);
    };
    let float_total = floats.iter().fold(0.0, |acc, f| acc + f);
    let add = |acc: Option<Value>, v: Value| match arith::binary(BinaryOp::Add, acc, Some(v)) {
        Ok(Some(sum)) if sum != Value::Null => Some(sum),
        _ => None,
    };
    let total = if let Some((first, rest)) = decimals.split_first() {
        let mut acc = Some(first.clone());
        for d in rest {
            acc = add(acc, d.clone());
        }
        if !ints.is_empty() {
            acc = add(acc, Value::Int64(int_total));
        }
        if !floats.is_empty() {
            acc = add(acc, Value::Float64(float_total));
        }
        acc
    } else if !floats.is_empty() {
        Some(Value::Float64(if ints.is_empty() {
            float_total
        } else {
            float_total + arith::as_f64(&Value::Int64(int_total))
        }))
    } else if !ints.is_empty() {
        Some(Value::Int64(int_total))
    } else {
        None
    };
    (total, n)
}

/// The variance family: Welford's recurrence in input order.
fn moments(name: &str, values: &[Val]) -> Value {
    let (mut n, mut mean, mut m2) = (0usize, 0.0f64, 0.0f64);
    for x in values.iter().flatten().filter_map(to_f64) {
        n += 1;
        let d = x - mean;
        mean += d / float(n);
        m2 += d * (x - mean);
    }
    let sample = matches!(name, "var_samp" | "stddev_samp");
    let variance = match (sample, n) {
        (false, 1..) => m2 / float(n),
        (true, 2..) => m2 / float(n - 1),
        _ => return Value::Null,
    };
    Value::Float64(if name.starts_with("stddev") {
        variance.sqrt()
    } else {
        variance
    })
}

/// `count_distinct_approx` (§7.2): `HyperLogLog` with 2^12 registers over XXH3-64 of the key
/// encoding.
fn hyperloglog(values: impl Iterator<Item = Value>) -> Value {
    let mut registers = [0u8; 4096];
    for v in values {
        let v = match v {
            Value::Counter(i) => Value::Int64(i),
            v => v,
        };
        let mut bytes = Vec::new();
        if encode_element(&mut bytes, Some(&v), Direction::Ascending).is_err() {
            continue;
        }
        let h = XxHash3_64::oneshot(&bytes);
        let j = usize::try_from(h >> 52).unwrap_or(0);
        let rho = (h << 12).leading_zeros().min(52) + 1;
        let rho = u8::try_from(rho).unwrap_or(53);
        if registers[j] < rho {
            registers[j] = rho;
        }
    }
    let m = 4096.0_f64;
    let alpha = 0.7213 / (1.0 + 1.079 / m);
    let mut sum = 0.0_f64;
    let mut zeros = 0u32;
    for r in registers {
        // 2^-r built from its exponent: exactly the power of two.
        sum += f64::from_bits((1023 - u64::from(r)) << 52);
        zeros += u32::from(r == 0);
    }
    let mut e = alpha * m * m / sum;
    if e <= 2.5 * m && zeros > 0 {
        e = m * (m / f64::from(zeros)).ln();
    }
    // Non-negative and far below 2^63.
    #[allow(clippy::cast_possible_truncation)]
    Value::Int64(e.round() as i64)
}

/// `percentile(e, p)` (§7.2): the midpoint of the 1/64-binade bucket of the value of rank
/// `⌊p·(n − 1)⌋`.
fn percentile(values: &[Val], p: &Val) -> Result<Value, Error> {
    let p = match p {
        Some(v @ (Value::Int64(_) | Value::Float64(_))) => arith::as_f64(v),
        Some(Value::Decimal(d)) => d.to_string().parse().unwrap_or(f64::NAN),
        _ => return Err(type_error("p of percentile must be a constant number")),
    };
    if !(0.0..=1.0).contains(&p) {
        return Err(invalid("p of percentile must be between 0 and 1"));
    }
    let mut xs: Vec<f64> = values
        .iter()
        .flatten()
        .filter_map(to_f64)
        .filter(|x| !x.is_nan())
        .collect();
    if xs.is_empty() {
        return Ok(Value::Null);
    }
    xs.sort_by(f64::total_cmp);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let rank = (p * float(xs.len() - 1)).floor() as usize;
    let y = xs[rank.min(xs.len() - 1)];
    let magnitude = if y.abs() < f64::MIN_POSITIVE {
        0.0
    } else if y.is_infinite() {
        f64::INFINITY
    } else {
        // Keep the exponent and 6 mantissa bits, then set the 7th: the bucket midpoint.
        f64::from_bits((y.abs().to_bits() & !((1u64 << 46) - 1)) | (1u64 << 45))
    };
    Ok(Value::Float64(if y < 0.0 && magnitude != 0.0 {
        -magnitude
    } else {
        magnitude
    }))
}

/// `top_k(e, k)` (§7.2): `{value, count}` of the `k` most frequent present values, ties by
/// value ascending.
fn top_k(values: impl Iterator<Item = Value>, k: &Val) -> Result<Value, Error> {
    let k = match k {
        Some(Value::Int64(k)) if *k >= 1 => usize::try_from(*k).unwrap_or(usize::MAX),
        Some(Value::Int64(_)) => return Err(invalid("k of top_k must be at least 1")),
        _ => return Err(type_error("k of top_k must be a constant integer")),
    };
    let mut counts: Vec<(Value, usize)> = Vec::new();
    for v in values {
        match counts
            .iter()
            .position(|(x, _)| compare_values(x, &v) == Ordering::Equal)
        {
            Some(at) => {
                counts[at].0 = prefer(counts[at].0.clone(), v);
                counts[at].1 += 1;
            }
            None => counts.push((v, 1)),
        }
    }
    counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| compare_values(&a.0, &b.0)));
    Ok(Value::Array(
        counts
            .into_iter()
            .take(k)
            .map(|(value, count)| {
                let mut d = Document::new();
                d.insert("value".to_owned(), value);
                d.insert("count".to_owned(), int(count));
                Value::Object(d)
            })
            .collect(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The values the engine's `HyperLogLog` gives (`exec::sketch` tests): the two
    /// implementations of §7.2 agree in the linear-counting and in the raw range.
    #[test]
    fn hyperloglog_matches_the_pinned_engine_estimates() {
        for (n, pinned) in [(5_000_i64, 5_111), (100_000, 101_739)] {
            let values = (0..n).flat_map(|i| [Value::Int64(i), Value::Float64(1.0)]);
            assert_eq!(hyperloglog(values), Value::Int64(pinned), "{n}");
        }
        assert_eq!(hyperloglog(std::iter::empty()), Value::Int64(0));
    }
}
