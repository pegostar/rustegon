// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The approximate aggregates of the engine (FR-AGG-001; query-language.md §7.2, DEC-029):
//! the pieces of [`super::pipeline::AggState`] that are specific to the sketches.
//!
//! Every state here merges exactly (register maximum, count additions), so in-memory, spilled
//! and — later — distributed runs agree bit for bit; nothing depends on the input order.
//!
//! - `count_distinct_approx`: the `HyperLogLog` of the NDV statistic ([`HyperLogLog`], 2¹²
//!   registers, XXH3-64) over the key encoding of the value ([`hll_bytes`]).
//! - `percentile`: a `DDSketch` whose bucket is the top 17 bits of the `float64` pattern
//!   ([`dd_key`]): integer arithmetic only, so no platform `ln` decides a bucket edge.
//! - `top_k`: exact counts per distinct value (PD-290), ranked by [`top_k`].

use std::collections::BTreeMap;

use rustegon_doc::{
    Document, Value,
    compare::compare_values,
    keyenc::{Direction, encode_element},
};

pub(super) use crate::stats::hll::{HyperLogLog, REGISTERS};

/// Bits of the `float64` pattern dropped by [`dd_key`]: 52 mantissa bits − 6 kept.
const DD_SHIFT: u32 = 46;
/// The key of `±∞` (exponent 2047, mantissa 0, shifted).
const DD_INF: i32 = 2047 << 6;
/// Smallest normal magnitude, `2⁻¹⁰²²`: below it (zero, subnormals) the key is 0.
const MIN_NORMAL: f64 = f64::MIN_POSITIVE;

/// The bytes hashed by `count_distinct_approx`: the key encoding of the value, so values equal
/// in §2.1 (`1`, `1.0`, `1.00m`) hash alike; a `counter` as its `int64`. `None`: a value the key
/// encoding rejects (skipped, §7.2).
pub(super) fn hll_bytes(v: &Value) -> Option<Vec<u8>> {
    let counter;
    let v = match v {
        Value::Counter(i) => {
            counter = Value::Int64(*i);
            &counter
        }
        v => v,
    };
    let mut out = Vec::new();
    encode_element(&mut out, Some(v), Direction::Ascending).ok()?;
    Some(out)
}

/// The `count_distinct_approx` result: the estimate rounded half away from zero.
pub(super) fn hll_result(hll: Option<&HyperLogLog>) -> Value {
    // The estimate is non-negative and far below 2^63.
    #[allow(clippy::cast_possible_truncation)]
    Value::Int64(hll.map_or(0, |h| h.estimate().round() as i64))
}

/// The `DDSketch` key of a non-NaN `x` (§7.2): `±(bits(|x|) >> 46)`, 0 below `2⁻¹⁰²²`. Keys
/// order like the values: within a sign the IEEE pattern of a magnitude is monotonic.
pub(super) fn dd_key(x: f64) -> i32 {
    if x.abs() < MIN_NORMAL {
        return 0;
    }
    // At most 2047 << 6 after the shift: fits an i32.
    let kappa = i32::try_from(x.abs().to_bits() >> DD_SHIFT).unwrap_or(DD_INF);
    if x < 0.0 { -kappa } else { kappa }
}

/// The representative of a key: the exact midpoint of its bucket — the pattern of the key with
/// the next mantissa bit set — `0.0` for key 0, `±∞` for the infinite keys.
fn dd_value(key: i32) -> f64 {
    let kappa = key.unsigned_abs();
    let magnitude = match kappa {
        0 => return 0.0,
        k if k == DD_INF.unsigned_abs() => f64::INFINITY,
        k => f64::from_bits((u64::from(k) << DD_SHIFT) | (1 << (DD_SHIFT - 1))),
    };
    if key < 0 { -magnitude } else { magnitude }
}

/// The `percentile` result: the representative of the first key, ascending, whose cumulative
/// count exceeds the rank `⌊p·(n − 1)⌋`; `null` without values.
pub(super) fn percentile(counts: &BTreeMap<i32, u64>, p: f64) -> Value {
    let n: u64 = counts.values().sum();
    if n == 0 {
        return Value::Null;
    }
    // n < 2^53: the conversion is exact; p ∈ [0, 1] keeps the rank within [0, n − 1].
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    let rank = (p * (n - 1) as f64).floor() as u64;
    let mut seen = 0u64;
    for (key, count) in counts {
        seen += count;
        if seen > rank {
            return Value::Float64(dd_value(*key));
        }
    }
    Value::Null
}

/// The `top_k` result: `{value, count}` for at most `k` values, count descending, then value
/// ascending (§2.1).
pub(super) fn top_k(mut tally: Vec<(Value, u64)>, k: usize) -> Value {
    // Stable: the tally is in ascending value order, so equal counts stay in value order.
    tally.sort_by_key(|a| std::cmp::Reverse(a.1));
    Value::Array(
        tally
            .into_iter()
            .take(k)
            .map(|(value, count)| {
                let mut d = Document::new();
                d.insert("value".to_owned(), value);
                d.insert(
                    "count".to_owned(),
                    Value::Int64(i64::try_from(count).unwrap_or(i64::MAX)),
                );
                Value::Object(d)
            })
            .collect(),
    )
}

/// Adds `count` occurrences of `v` to the value-sorted tally (the representative kept by
/// `prefer`); returns the bytes added.
pub(super) fn tally_add(
    tally: &mut Vec<(Value, u64)>,
    v: Value,
    count: u64,
    prefer: impl Fn(&mut Value, &Value),
) -> usize {
    match tally.binary_search_by(|(x, _)| compare_values(x, &v)) {
        Ok(at) => {
            if let Some((kept, n)) = tally.get_mut(at) {
                prefer(kept, &v);
                *n = n.saturating_add(count);
            }
            0
        }
        Err(at) => {
            let size = crate::expr::ops::approx_size(&v) + 8;
            tally.insert(at, (v, count));
            size
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dd_keys_order_like_values_and_bound_the_error() {
        let xs = [
            f64::NEG_INFINITY,
            -1e300,
            -3.5,
            -1.0,
            -1e-300,
            -0.0,
            0.0,
            1e-310,
            1e-300,
            1.0,
            1.015,
            3.5,
            1e300,
            f64::MAX,
            f64::INFINITY,
        ];
        for w in xs.windows(2) {
            assert!(dd_key(w[0]) <= dd_key(w[1]), "{w:?}");
        }
        for x in xs {
            let r = dd_value(dd_key(x));
            if x.is_infinite() {
                assert_eq!(r, x);
            } else if x.abs() < MIN_NORMAL {
                assert_eq!(r.to_bits(), 0);
            } else {
                assert!((r - x).abs() <= x.abs() / 128.0, "{x} -> {r}");
            }
        }
        assert_eq!(dd_key(f64::INFINITY), DD_INF);
        assert_eq!(dd_key(f64::MAX), DD_INF - 1);
        assert_eq!(dd_key(1.0), 1023 << 6);
        // The midpoint of [1, 1 + 1/64).
        assert_eq!(dd_value(1023 << 6), 1.0 + 1.0 / 128.0);
    }

    #[test]
    fn percentile_ranks() {
        let mut counts = BTreeMap::new();
        for x in [1.0, 2.0, 3.0, 4.0] {
            *counts.entry(dd_key(x)).or_insert(0) += 1;
        }
        let at = |p| match percentile(&counts, p) {
            Value::Float64(f) => f,
            other => panic!("{other:?}"),
        };
        assert!((at(0.0) - 1.0).abs() < 0.01);
        assert!((at(0.5) - 2.0).abs() < 0.02);
        assert!((at(1.0) - 4.0).abs() < 0.04);
        assert_eq!(percentile(&BTreeMap::new(), 0.5), Value::Null);
    }

    #[test]
    fn hll_bytes_equal_for_equal_numbers() {
        let one = hll_bytes(&Value::Int64(1));
        assert_eq!(one, hll_bytes(&Value::Float64(1.0)));
        assert_eq!(one, hll_bytes(&Value::Counter(1)));
        assert_ne!(one, hll_bytes(&Value::Int64(2)));
        assert_eq!(
            hll_bytes(&Value::Float64(0.0)),
            hll_bytes(&Value::Float64(-0.0))
        );
    }

    /// The raw-estimator range (beyond 2.5·m registers' worth): within 3 σ, and the value the
    /// reference interpreter's independent implementation pins too.
    #[test]
    fn hll_large_cardinality() {
        for (n, pinned) in [(5_000_i64, PIN_5K), (100_000, PIN_100K)] {
            let mut h = HyperLogLog::new();
            for i in 0..n {
                if let Some(b) = hll_bytes(&Value::Int64(i)) {
                    h.add(&b);
                }
                // `1.0` is `1`: no new value.
                if let Some(b) = hll_bytes(&Value::Float64(1.0)) {
                    h.add(&b);
                }
            }
            let Value::Int64(est) = hll_result(Some(&h)) else {
                panic!()
            };
            #[allow(clippy::cast_precision_loss)]
            let (e, t) = (est as f64, n as f64);
            assert!((e - t).abs() <= 3.0 * 1.04 / 64.0 * t, "{n}: {est}");
            assert_eq!(est, pinned, "{n}");
        }
    }
    const PIN_5K: i64 = 5111;
    const PIN_100K: i64 = 101_739;

    #[test]
    fn tally_orders_by_count_then_value() {
        let mut t = Vec::new();
        for v in [3, 1, 2, 3, 1, 4] {
            tally_add(&mut t, Value::Int64(v), 1, |_, _| {});
        }
        let Value::Array(top) = top_k(t, 3) else {
            panic!()
        };
        let firsts: Vec<_> = top
            .iter()
            .map(|o| match o {
                Value::Object(d) => d.get("value").cloned(),
                _ => None,
            })
            .collect();
        assert_eq!(
            firsts,
            vec![
                Some(Value::Int64(1)),
                Some(Value::Int64(3)),
                Some(Value::Int64(2))
            ]
        );
    }
}
