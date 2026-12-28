// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Golden tests of aggregation (FR-AGG-001; query-language.md §7.1; TC-AGG-002…009): SQL
//! `GROUP BY` / `HAVING`, the pipeline stages and the aggregates of the M7a slice; and
//! TC-AGG-010 (FR-AGG-002, AC-AGG-002): blocking stages spilling to disk with the results of
//! the in-memory run.
//!
//! Every golden statement runs on the embedded engine **and** on the reference interpreter
//! (`rustegon_query::reference`); [`both`] fails when the two disagree, so an expectation pins
//! the shared semantics. Row order is only asserted where §7.1 defines it (after an
//! `ORDER BY` / `SORT`, or from a `GROUP BY`, whose groups come out in key order).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::{path::Path, sync::Arc};

use common::{DB, js, load, open, plan, q, q_err};
use rustegon_catalog::DatabaseOptions;
use rustegon_common::ErrorCode;
use rustegon_doc::{Document, Value, json::parse_document};
use rustegon_engine::embedded::{CursorOptions, EmbeddedDb};
use rustegon_query::{
    CursorLimits, ExecOptions, Params, SpillConfig, parse_statement,
    reference::{Reference, is_unsupported},
};
use rustegon_sim::{SimFileSystem, workload::rng::SimRng};
use rustegon_sim_api::{FileSystem, OpenMode, SystemClock};

/// Server-maintained fields the engine adds to stored documents.
const SYSTEM_FIELDS: &[&str] = &["_rev", "_createdAt", "_updatedAt"];

/// The same collections in the engine and in the reference.
struct Pair {
    db: EmbeddedDb,
    reference: Reference,
}

impl Pair {
    fn new(seed: u64) -> Self {
        Self {
            db: open(seed),
            reference: Reference::new(),
        }
    }

    fn load(&mut self, coll: &str, docs: &[&str]) {
        load(&self.db, coll, docs);
        self.reference
            .load(coll, docs.iter().map(|d| parse_document(d).unwrap()));
    }

    fn reference(&mut self, text: &str) -> Result<Vec<Value>, rustegon_common::Error> {
        let stmt = parse_statement(text).unwrap_or_else(|e| panic!("{text}: {e}"));
        self.reference
            .execute(&stmt, &rustegon_query::reference::Params::new())
            .map(|o| o.rows)
    }
}

fn strip(v: Value) -> Value {
    match v {
        Value::Object(d) => {
            let mut out = Document::new();
            for (name, value) in d.into_fields() {
                if !SYSTEM_FIELDS.contains(&name.as_str()) {
                    out.insert(name, strip(value));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(strip).collect()),
        other => other,
    }
}

fn text_of(rows: Vec<Value>) -> String {
    rows.into_iter()
        .map(|r| js(&strip(r)))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The rows of `text` (canonical JSON joined by spaces), identical on both sides.
fn both(p: &mut Pair, text: &str) -> String {
    let engine = text_of(q(&p.db, text).rows);
    let reference = text_of(
        p.reference(text)
            .unwrap_or_else(|e| panic!("reference: {text}: {e}")),
    );
    assert_eq!(engine, reference, "engine vs reference: {text}");
    engine
}

/// The error code of `text`, identical on both sides.
fn both_err(p: &mut Pair, text: &str) -> ErrorCode {
    let engine = q_err(&p.db, text).code();
    let reference = match p.reference(text) {
        Ok(rows) => panic!("reference: {text}: expected an error, got {rows:?}"),
        Err(e) => e.code(),
    };
    assert_eq!(engine, reference, "engine vs reference: {text}");
    engine
}

fn data() -> Pair {
    let mut p = Pair::new(31);
    p.load(
        "t",
        &[
            r#"{"_id":1,"k":"a","n":1,"x":1.5,"tags":["p","q"]}"#,
            r#"{"_id":2,"k":"a","n":2,"x":2.5,"tags":[]}"#,
            r#"{"_id":3,"k":"b","n":3,"tags":"solo"}"#,
            r#"{"_id":4,"k":"b","n":null,"x":{"$decimal":"1.25"}}"#,
            r#"{"_id":5,"n":5,"x":"str","tags":null}"#,
            r#"{"_id":6,"k":null,"n":6}"#,
        ],
    );
    p
}

#[test]
fn tc_agg_002_sql_group_by_having_order_limit_select() {
    let mut p = data();
    // Groups come out in key order: missing, null, then values.
    assert_eq!(
        both(
            &mut p,
            "FROM t GROUP BY k SELECT k, count(*) AS c, sum(n) AS s"
        ),
        r#"{"c":1,"s":5} {"k":null,"c":1,"s":6} {"k":"a","c":2,"s":3} {"k":"b","c":2,"s":3}"#
    );
    assert_eq!(
        both(
            &mut p,
            "FROM t GROUP BY k HAVING count(*) > 1 AND k != 'b' SELECT k"
        ),
        r#"{"k":"a"}"#
    );
    // ORDER BY sees SELECT aliases and aggregates; LIMIT / OFFSET apply to groups.
    assert_eq!(
        both(
            &mut p,
            "FROM t GROUP BY k SELECT k, sum(n) AS s ORDER BY s DESC, k LIMIT 2 OFFSET 1"
        ),
        r#"{"s":5} {"k":"a","s":3}"#
    );
    assert_eq!(
        both(&mut p, "FROM t GROUP BY k SELECT VALUE k ORDER BY max(n)"),
        r#""a" "b" null null"#
    );
    // WHERE filters the input rows; without SELECT the row is the group row.
    assert_eq!(
        both(&mut p, "FROM t WHERE n > 1 GROUP BY k AS key"),
        r#"{} {"key":null} {"key":"a"} {"key":"b"}"#
    );
    assert_eq!(
        both(&mut p, "FROM t WHERE n > 1 GROUP BY k AS key SELECT *"),
        r#"{} {"key":null} {"key":"a"} {"key":"b"}"#
    );
    // The FROM alias names the current row, before and after grouping.
    assert_eq!(
        both(
            &mut p,
            "FROM t AS r WHERE r.k IS NOT NULL GROUP BY r.k SELECT r.k, max(r.n) AS m"
        ),
        r#"{"k":"a","m":2} {"k":"b","m":3}"#
    );
    // Un-aliased computed keys are named by position; expressions over aggregates and keys.
    assert_eq!(
        both(
            &mut p,
            "FROM t WHERE k IS NOT NULL GROUP BY upper(k), k SELECT _1, k, sum(n) * 10 + count(*) AS v"
        ),
        r#"{"_1":"A","k":"a","v":32} {"_1":"B","k":"b","v":32}"#
    );
    // A path that is not a key is missing after grouping; the same aggregate written twice.
    assert_eq!(
        both(
            &mut p,
            "FROM t AS r WHERE k = 'a' GROUP BY k HAVING sum(n) = 3 SELECT r.k, sum(n) AS s"
        ),
        r#"{"k":"a","s":3}"#
    );
    // As in SQL, a field that is neither a key nor inside an aggregate is an error (DEC-025):
    // after GROUP BY, in the AGG items of the GROUP BY stage, through the alias too.
    for text in [
        "FROM t GROUP BY k SELECT k, n, sum(n) AS s",
        "FROM t GROUP BY k HAVING n > 1",
        "FROM t GROUP BY k ORDER BY n",
        "FROM t AS r GROUP BY k SELECT r.n, count(*)",
        "FROM t GROUP BY k AS key SELECT k, count(*)",
        "FROM t |> GROUP BY k AGG s = sum(n) + n",
    ] {
        assert_eq!(both_err(&mut p, text), ErrorCode::QueryTypeError, "{text}");
    }
    assert_eq!(
        both(
            &mut p,
            "FROM t WHERE k = 'a' |> GROUP BY k AGG s = [k, sum(n)]"
        ),
        r#"{"k":"a","s":["a",3]}"#
    );
    // An exclusion-only SELECT returns the group row minus the fields, nothing hidden.
    assert_eq!(
        both(
            &mut p,
            "FROM t WHERE _id <= 2 GROUP BY k AS a, n AS b HAVING count(*) = 1 SELECT -b"
        ),
        r#"{"a":"a"} {"a":"a"}"#
    );
    assert_eq!(
        both(&mut p, "FROM t WHERE _id > 100 GROUP BY k SELECT k"),
        ""
    );
}

#[test]
fn tc_agg_003_aggregates_missing_null_and_empty() {
    let mut p = data();
    assert_eq!(
        both(
            &mut p,
            "FROM t ORDER BY _id |> GROUP BY 1 AS g AGG c = count(*), cn = count(n), \
             cd = count_distinct(k), s = sum(n), a = avg(n), mn = min(n), mx = max(n), \
             f = first(k), l = last(k), arr = array_agg(k), st = set_agg(k)"
        ),
        r#"{"g":1,"c":6,"cn":5,"cd":2,"s":17,"a":3.4,"mn":1,"mx":6,"f":"a","l":null,"arr":["a","a","b","b",null],"st":[null,"a","b"]}"#
    );
    // No usable input: null, zero or empty; `first` of a missing value omits the field.
    assert_eq!(
        both(
            &mut p,
            "FROM t |> GROUP BY 1 AS g AGG s = sum(nope), a = avg(nope), mn = min(nope), \
             mx = max(nope), c = count(nope), cd = count_distinct(nope), arr = array_agg(nope), \
             st = set_agg(nope), v = var_pop(nope), sd = stddev_samp(nope), f = first(nope)"
        ),
        r#"{"g":1,"s":null,"a":null,"mn":null,"mx":null,"c":0,"cd":0,"arr":[],"st":[],"v":null,"sd":null}"#
    );
    // Non-numeric values are skipped by sum / avg; min / max compare across types.
    assert_eq!(
        both(
            &mut p,
            "FROM t |> GROUP BY 1 AS g AGG s = sum(k), mn = min(x), mx = max(x), c = count(x)"
        ),
        r#"{"g":1,"s":null,"mn":{"$decimal":"1.25"},"mx":"str","c":4}"#
    );
    // An empty input has no group.
    assert_eq!(
        both(
            &mut p,
            "FROM t WHERE _id > 100 |> GROUP BY k AGG c = count(*)"
        ),
        ""
    );
    // Aggregates per group, expressions over aggregates, scalar functions inside arguments.
    assert_eq!(
        both(
            &mut p,
            "FROM t WHERE k IS NOT NULL ORDER BY _id \
             |> GROUP BY k AGG r = sum(n) / count(*), f = first(tags), m = max(first(tags)), \
                z = sum(size(tags))"
        ),
        r#"{"k":"a","r":1.5,"f":["p","q"],"m":"p","z":2} {"k":"b","r":1.5,"f":"solo","m":null,"z":null}"#
    );
    // Outside a grouped context `first` is the scalar array function.
    assert_eq!(
        both(&mut p, "FROM t WHERE _id = 1 SELECT VALUE first(tags)"),
        r#""p""#
    );
}

#[test]
fn tc_agg_003_numeric_types_overflow_and_variance() {
    let mut p = data();
    p.load(
        "big",
        &[
            r#"{"_id":1,"v":9223372036854775807,"w":1,"d":{"$decimal":"0.10"}}"#,
            r#"{"_id":2,"v":1,"w":2.5,"d":{"$decimal":"0.2"}}"#,
            r#"{"_id":3,"v":-1,"w":3,"d":7}"#,
        ],
    );
    // int64 only: exact; float64 with int64: float64; any decimal128: decimal128.
    assert_eq!(
        both(
            &mut p,
            "FROM big |> GROUP BY 1 AS g AGG i = sum(v), f = sum(w), d = sum(d), \
             ti = type_of(sum(v)), tf = type_of(sum(w)), td = type_of(sum(d))"
        ),
        r#"{"g":1,"i":{"$int64":"9223372036854775807"},"f":6.5,"d":{"$decimal":"7.30"},"ti":"int64","tf":"float64","td":"decimal128"}"#
    );
    // The total is exact whatever the order of the partial sums; out of range is null.
    assert_eq!(
        both(
            &mut p,
            "FROM big WHERE _id <= 2 |> GROUP BY 1 AS g AGG i = sum(v), a = avg(v)"
        ),
        r#"{"g":1,"i":null,"a":null}"#
    );
    // Mixed float64 / decimal128 input: decimal sum, float64 average.
    assert_eq!(
        both(
            &mut p,
            "FROM t |> GROUP BY 1 AS g AGG s = sum(x), a = avg(x), ta = type_of(avg(x)), \
             ad = avg(n), tn = type_of(avg(n))"
        ),
        r#"{"g":1,"s":{"$decimal":"5.25"},"a":1.75,"ta":"float64","ad":3.4,"tn":"float64"}"#
    );
    // n = 1, 2, 3, 5, 6: mean 3.4, sum of squared deviations 17.2.
    assert_eq!(
        both(
            &mut p,
            "FROM t ORDER BY _id |> GROUP BY 1 AS g AGG vp = var_pop(n), vs = var_samp(n), \
             sp = stddev_pop(n), ss = stddev_samp(n) \
             |> PROJECT round(vp, 6) AS vp, round(vs, 6) AS vs, round(sp, 6) AS sp, round(ss, 6) AS ss"
        ),
        r#"{"vp":3.44,"vs":4.3,"sp":1.854724,"ss":2.073644}"#
    );
    // One value: population variance 0, sample variance undefined.
    assert_eq!(
        both(
            &mut p,
            "FROM t WHERE _id = 1 |> GROUP BY 1 AS g AGG vp = var_pop(n), vs = var_samp(n), \
             sp = stddev_pop(n), ss = stddev_samp(n)"
        ),
        r#"{"g":1,"vp":0.0,"vs":null,"sp":0.0,"ss":null}"#
    );
}

#[test]
fn tc_agg_004_group_keys_equality_order_and_representative() {
    let mut p = Pair::new(32);
    p.load(
        "g",
        &[
            r#"{"_id":1,"k":1,"j":"x"}"#,
            r#"{"_id":2,"k":1.0,"j":"x"}"#,
            r#"{"_id":3,"k":{"$decimal":"1.00"},"j":"y"}"#,
            r#"{"_id":4,"k":[1,2]}"#,
            r#"{"_id":5,"k":[1,2]}"#,
            r#"{"_id":6,"k":{"a":1}}"#,
            r#"{"_id":7,"k":{"a":1.0}}"#,
            r#"{"_id":8,"k":null}"#,
            r#"{"_id":9}"#,
            r#"{"_id":10,"k":"x"}"#,
            r#"{"_id":11,"k":[2]}"#,
        ],
    );
    // §2.1 order of the keys: missing, null, numbers, strings, objects, arrays. Arrays and
    // objects are whole values; 1 / 1.0 / 1.00m are one group, represented by the value with
    // the smallest extended JSON text ({"$decimal"…} < {"$float"…} < an int64).
    assert_eq!(
        both(&mut p, "FROM g GROUP BY k SELECT k, count(*) AS c"),
        r#"{"c":1} {"k":null,"c":1} {"k":{"$decimal":"1.00"},"c":3} {"k":"x","c":1} {"k":{"a":1.0},"c":2} {"k":[1,2],"c":2} {"k":[2],"c":1}"#
    );
    // Several keys: tuples; a missing key is not a null key.
    assert_eq!(
        both(
            &mut p,
            "FROM g WHERE _id <= 3 OR _id >= 8 GROUP BY j, k IS MISSING AS m SELECT j, m, count(*) AS c"
        ),
        r#"{"m":false,"c":3} {"m":true,"c":1} {"j":"x","m":false,"c":2} {"j":"y","m":false,"c":1}"#
    );
    // The same representative rule for min / max / set_agg; distinct counts equal values once.
    assert_eq!(
        both(
            &mut p,
            "FROM g WHERE is_number(k) |> GROUP BY 1 AS g AGG mn = min(k), mx = max(k), \
             st = set_agg(k), cd = count_distinct(k)"
        ),
        r#"{"g":1,"mn":{"$decimal":"1.00"},"mx":{"$decimal":"1.00"},"st":[{"$decimal":"1.00"}],"cd":1}"#
    );
    // A multikey comparison in WHERE, a whole-value key in GROUP BY.
    assert_eq!(
        both(&mut p, "FROM g WHERE k = 2 GROUP BY k SELECT VALUE k"),
        "[1,2] [2]"
    );
}

#[test]
fn tc_agg_005_streaming_stages() {
    let mut p = data();
    assert_eq!(
        both(
            &mut p,
            "FROM t |> MATCH n > 2 |> SORT _id |> REPLACE ROOT WITH _id"
        ),
        "3 5 6"
    );
    assert_eq!(
        both(
            &mut p,
            "FROM t WHERE _id = 1 |> PROJECT k, n * 2 AS m, x, -x |> PROJECT -k"
        ),
        r#"{"m":2}"#
    );
    // SET: values see the input row, a missing value removes the path, nested paths are made.
    assert_eq!(
        both(
            &mut p,
            "FROM t WHERE _id = 1 |> SET n = n + 1, m = n, z.w = k, k = nope |> PROJECT k, n, m, z"
        ),
        r#"{"n":2,"m":1,"z":{"w":"a"}}"#
    );
    assert_eq!(
        both(
            &mut p,
            "FROM t WHERE _id = 1 |> UNSET tags, x, nope |> PROJECT -_id"
        ),
        r#"{"k":"a","n":1}"#
    );
    // SORT: keys in the §2.1 order (missing first ascending), ties by _id.
    assert_eq!(
        both(&mut p, "FROM t |> SORT k DESC |> REPLACE ROOT WITH _id"),
        "3 4 1 2 6 5"
    );
    assert_eq!(
        both(&mut p, "FROM t |> SORT k, n DESC |> REPLACE ROOT WITH _id"),
        "5 6 2 1 3 4"
    );
    assert_eq!(
        both(
            &mut p,
            "FROM t ORDER BY _id |> SKIP 1 |> LIMIT 2 |> REPLACE ROOT WITH _id"
        ),
        "2 3"
    );
    // Stages read what the query produced (its SELECT, ORDER BY and LIMIT included).
    assert_eq!(
        both(
            &mut p,
            "FROM t AS r SELECT r.n AS v ORDER BY r._id DESC LIMIT 3 |> MATCH r.v > 3 |> SET w = r.v + 1"
        ),
        r#"{"v":6,"w":7} {"v":5,"w":6}"#
    );
    // REPLACE ROOT takes any value; missing becomes null.
    assert_eq!(
        both(
            &mut p,
            "FROM t WHERE _id <= 2 ORDER BY _id |> REPLACE ROOT WITH {id: _id, t: tags}"
        ),
        r#"{"id":1,"t":["p","q"]} {"id":2,"t":[]}"#
    );
    assert_eq!(
        both(
            &mut p,
            "FROM t WHERE _id >= 5 ORDER BY _id |> REPLACE ROOT WITH k"
        ),
        "null null"
    );
    // Rows that are not objects: paths are missing, field stages start from {}.
    let values = "FROM t SELECT VALUE n ORDER BY _id LIMIT 2";
    assert_eq!(
        both(&mut p, &format!("{values} |> SET a = 1")),
        r#"{"a":1} {"a":1}"#
    );
    assert_eq!(
        both(&mut p, &format!("{values} |> PROJECT nope IS MISSING AS a")),
        r#"{"a":true} {"a":true}"#
    );
    assert_eq!(both(&mut p, &format!("{values} |> UNSET a")), "{} {}");
    assert_eq!(
        both(&mut p, &format!("{values} |> UNWIND a PRESERVE EMPTY")),
        "{} {}"
    );
    assert_eq!(
        both(
            &mut p,
            &format!("{values} |> MATCH nope IS MISSING |> COUNT AS c")
        ),
        r#"{"c":2}"#
    );
    assert_eq!(
        both_err(&mut p, "FROM t |> LIMIT -1"),
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        both_err(&mut p, "FROM t |> SKIP 'a'"),
        ErrorCode::QueryTypeError
    );
}

#[test]
fn tc_agg_006_unwind() {
    let mut p = data();
    p.load(
        "u",
        &[
            r#"{"_id":1,"c":{"arr":[10,20]},"items":[{"sku":"s1","qty":2},{"sku":"s2","qty":3}]}"#,
            r#"{"_id":2,"c":{"arr":[]},"items":[{"sku":"s1","qty":5}]}"#,
        ],
    );
    // One row per element; a scalar is one element; [], null and missing give no row.
    assert_eq!(
        both(
            &mut p,
            "FROM t ORDER BY _id |> UNWIND tags |> PROJECT _id, tags"
        ),
        r#"{"_id":1,"tags":"p"} {"_id":1,"tags":"q"} {"_id":3,"tags":"solo"}"#
    );
    // AS keeps the array; WITH INDEX adds the position.
    assert_eq!(
        both(
            &mut p,
            "FROM t ORDER BY _id |> UNWIND tags AS e WITH INDEX i |> PROJECT _id, e, i, tags"
        ),
        r#"{"_id":1,"e":"p","i":0,"tags":["p","q"]} {"_id":1,"e":"q","i":1,"tags":["p","q"]} {"_id":3,"e":"solo","i":0,"tags":"solo"}"#
    );
    // PRESERVE EMPTY: the element is missing, the index null.
    assert_eq!(
        both(
            &mut p,
            "FROM t WHERE _id IN [2, 4, 5] ORDER BY _id \
             |> UNWIND tags WITH INDEX i PRESERVE EMPTY |> PROJECT _id, tags, i"
        ),
        r#"{"_id":2,"i":null} {"_id":4,"i":null} {"_id":5,"i":null}"#
    );
    assert_eq!(
        both(
            &mut p,
            "FROM t WHERE _id IN [1, 2] ORDER BY _id \
             |> SET e = 'old' |> UNWIND tags AS e PRESERVE EMPTY |> PROJECT _id, e"
        ),
        r#"{"_id":1,"e":"p"} {"_id":1,"e":"q"} {"_id":2}"#
    );
    // A nested path is replaced in place.
    assert_eq!(
        both(
            &mut p,
            "FROM u AS r ORDER BY _id |> UNWIND r.c.arr PRESERVE EMPTY |> PROJECT _id, c"
        ),
        r#"{"_id":1,"c":{"arr":10}} {"_id":1,"c":{"arr":20}} {"_id":2,"c":{}}"#
    );
    // The example of query-language.md §7.
    assert_eq!(
        both(
            &mut p,
            "FROM u |> UNWIND items AS it |> GROUP BY it.sku AGG qty = sum(it.qty), \
             revenue = sum(it.qty * 2) |> SORT revenue DESC |> LIMIT 10"
        ),
        r#"{"sku":"s1","qty":7,"revenue":14} {"sku":"s2","qty":3,"revenue":6}"#
    );
}

#[test]
fn tc_agg_007_count_and_sort_by_count() {
    let mut p = data();
    assert_eq!(both(&mut p, "FROM t |> COUNT AS n"), r#"{"n":6}"#);
    assert_eq!(
        both(&mut p, "FROM t WHERE _id > 100 |> COUNT AS n"),
        r#"{"n":0}"#
    );
    assert_eq!(
        both(
            &mut p,
            "FROM t |> MATCH k = 'a' |> COUNT AS rows |> COUNT AS n"
        ),
        r#"{"n":1}"#
    );
    // Largest count first, equal counts in ascending _id (missing first).
    assert_eq!(
        both(&mut p, "FROM t |> SORT BY COUNT k"),
        r#"{"_id":"a","count":2} {"_id":"b","count":2} {"count":1} {"_id":null,"count":1}"#
    );
    assert_eq!(
        both(&mut p, "FROM t |> SORT BY COUNT k IS NULL |> LIMIT 1"),
        r#"{"_id":false,"count":4}"#
    );
    assert_eq!(
        both(&mut p, "FROM t WHERE _id > 100 |> SORT BY COUNT k"),
        ""
    );
}

#[test]
fn tc_agg_008_stage_memory_limit_is_rgn_5004() {
    let mut p = Pair::new(33);
    let docs: Vec<String> = (0..200)
        .map(|i| format!(r#"{{"_id":{i},"n":{},"pad":"{}"}}"#, i % 7, "x".repeat(40)))
        .collect();
    p.load("m", &docs.iter().map(String::as_str).collect::<Vec<_>>());
    let tiny = ExecOptions {
        memory_limit: 4096,
        ..ExecOptions::default()
    };
    let run = |text: &str, opts: &ExecOptions| p.db.query_with(DB, text, &Params::new(), opts);
    for text in [
        // Many groups, the values an aggregate holds, a sort of the whole input.
        "FROM m |> GROUP BY _id AGG c = count(*)",
        "FROM m |> GROUP BY 1 AS g AGG a = array_agg(pad)",
        "FROM m |> GROUP BY 1 AS g AGG a = count_distinct(_id)",
        "FROM m GROUP BY _id SELECT _id",
        "FROM m |> SORT n",
        "FROM m |> SORT BY COUNT _id",
    ] {
        let err = run(text, &tiny).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ResourceExhausted, "{text}");
        assert!(err.details().contains_key("stage"), "{text}: {err}");
        // The default limit (100 MiB) is far away.
        run(text, &ExecOptions::default()).unwrap();
    }
    // A group keeps aggregate states, not its rows: few groups fit whatever the input size.
    let r = run(
        "FROM m |> GROUP BY n AGG s = sum(_id), c = count(*), mx = max(pad) |> COUNT AS groups",
        &tiny,
    )
    .unwrap();
    assert_eq!(js(&r.rows[0]), r#"{"groups":7}"#);
    // `allow_disk_use = false` is the default; a non-boolean value is refused.
    let off = "FROM m OPTIONS (allow_disk_use = false) |> SORT n";
    assert_eq!(
        run(off, &tiny).unwrap_err().code(),
        ErrorCode::ResourceExhausted
    );
    assert_eq!(
        q_err(&p.db, "FROM m OPTIONS (allow_disk_use = 1) |> COUNT AS n").code(),
        ErrorCode::InvalidArgument
    );
}

/// PD-814 (TC-CHAOS-019): what a blocking stage holds between two batches is known, falls as
/// the rows go and is nothing at the end; the sort keys count too, and a `TopK` stops at its
/// limit while it reads, not after it holds everything.
#[test]
fn pd_814_the_rows_a_stage_holds_are_counted() {
    let mut p = Pair::new(34);
    let docs: Vec<String> = (0..200)
        .map(|i| format!(r#"{{"_id":{i},"n":{},"pad":"{i:0>1000}"}}"#, i % 7))
        .collect();
    p.load("m", &docs.iter().map(String::as_str).collect::<Vec<_>>());
    let options = CursorOptions {
        limits: CursorLimits {
            batch_rows: 1,
            ..CursorLimits::default()
        },
        exec: ExecOptions {
            batch_rows: 10,
            ..ExecOptions::default()
        },
        ..CursorOptions::default()
    };
    for (text, most) in [
        ("FROM m ORDER BY pad", 190_000),
        ("FROM m |> GROUP BY pad AGG c = count(*)", 190_000),
        // It streams: nothing held.
        ("FROM m", 0),
    ] {
        let mut cursor =
            p.db.open_cursor(DB, text, &Params::new(), &options)
                .unwrap();
        cursor.next_batch().unwrap();
        let first = cursor.held_bytes();
        assert!(first >= most && first < 2 * most + 1, "{text}: {first}");
        let mut last = first;
        while !cursor.next_batch().unwrap().exhausted {
            assert!(cursor.held_bytes() <= last, "{text}");
            last = cursor.held_bytes();
        }
        assert_eq!(cursor.held_bytes(), 0, "{text}");
    }
    // 200 rows of 1 KB: they fit 300 KB without their keys, not with them.
    let tight = ExecOptions {
        memory_limit: 300_000,
        ..ExecOptions::default()
    };
    let run = |text: &str| p.db.query_with(DB, text, &Params::new(), &tight);
    run("FROM m ORDER BY n").unwrap();
    for text in ["FROM m ORDER BY pad", "FROM m ORDER BY pad LIMIT 199"] {
        let e = run(text).unwrap_err();
        assert_eq!(e.code(), ErrorCode::ResourceExhausted, "{text}");
    }
    run("FROM m ORDER BY pad LIMIT 100").unwrap();
}

// ---------------------------------------------------------------------------------------------
// TC-AGG-010: spill to disk (FR-AGG-002, AC-AGG-002; query-language.md §7.1 "Memory")

/// Directory of the spill files of [`SpillRig`], on a file system of its own (so its fault
/// injection and operation counter see the spill files only).
const SPILL: &str = "/spill";

/// A store with 300 documents whose aggregates are sensitive to the input order (floats that
/// do not add exactly, decimals, strings), its reference twin, and a spill directory.
struct SpillRig {
    pair: Pair,
    fs: Arc<SimFileSystem>,
}

impl SpillRig {
    fn new(seed: u64) -> Self {
        let mut pair = Pair::new(seed);
        let docs: Vec<String> = (0..300u32)
            .map(|i| {
                let decimal = if i % 5 == 0 {
                    format!(r#","d":{{"$decimal":"{}.{:02}"}}"#, i % 11, i % 100)
                } else {
                    String::new()
                };
                format!(
                    r#"{{"_id":{i},"g":{},"h":{},"f":{},"n":{},"pad":"{}","tags":["t{}","t{}"]{decimal}}}"#,
                    i % 7,
                    (i * 37) % 23,
                    f64::from(i) * 0.1 + 1e-9 * f64::from(i % 13),
                    if i % 9 == 0 { "null".to_owned() } else { (i % 4).to_string() },
                    "p".repeat(usize::try_from(20 + (i * 7) % 30).unwrap()),
                    i % 3,
                    i % 5,
                )
            })
            .collect();
        pair.load("m", &docs.iter().map(String::as_str).collect::<Vec<_>>());
        Self {
            pair,
            fs: Arc::new(SimFileSystem::new()),
        }
    }

    /// A 2 KiB stage limit and the spill directory; disk use allowed by the request or not.
    fn tiny(&self, allow_disk_use: bool) -> ExecOptions {
        ExecOptions {
            memory_limit: 2048,
            allow_disk_use,
            spill: Some(SpillConfig::new(
                Arc::clone(&self.fs) as Arc<dyn FileSystem>,
                SPILL,
            )),
            ..ExecOptions::default()
        }
    }

    fn run(
        &self,
        text: &str,
        opts: &ExecOptions,
    ) -> Result<rustegon_query::QueryResult, rustegon_common::Error> {
        self.pair.db.query_with(DB, text, &Params::new(), opts)
    }

    /// The files in the spill directory.
    fn files(&self) -> usize {
        self.fs.read_dir(Path::new(SPILL)).map_or(0, |f| f.len())
    }
}

/// The exact rendering of rows: types and representations, not only §2.1 equality.
fn exact(rows: &[Value]) -> Vec<String> {
    rows.iter()
        .map(|r| {
            rustegon_doc::json::value_to_json(
                &strip(r.clone()),
                rustegon_doc::json::JsonMode::Extended,
            )
        })
        .collect()
}

/// Statements whose blocking stages exceed 2 KiB on the [`SpillRig`] data. The base rows are in
/// `_id` order wherever a result depends on the input order, so the reference agrees too.
const SPILLING: &[&str] = &[
    // Many groups: the runs hold disjoint keys.
    "FROM m |> GROUP BY _id AGG c = count(*), s = sum(f)",
    // Few groups, every aggregate: each key is in every run and its states are merged in
    // input order (float sums, Welford, first / last, array_agg).
    "FROM m ORDER BY _id |> GROUP BY g AGG s = sum(f), a = avg(f), vs = var_samp(f), \
     vp = var_pop(f), ss = stddev_samp(f), sp = stddev_pop(f), fi = first(pad), la = last(f), \
     arr = array_agg(_id), mn = min(f), mx = max(pad), cd = count_distinct(h), st = set_agg(h), \
     sd = sum(d), ad = avg(d), sm = sum(f + n), c = count(*), cn = count(n), miss = first(nope)",
    // Mixed numeric types in one sum; a group key that is sometimes null.
    "FROM m ORDER BY _id |> SET x = CASE WHEN _id % 3 = 0 THEN d ELSE f END \
     |> GROUP BY n AGG s = sum(x), a = avg(x), v = var_samp(x), ids = array_agg(_id)",
    // SQL form: Group, Filter, Sort (the blocking ORDER BY of a grouped query), Project.
    "FROM m GROUP BY _id HAVING count(*) = 1 SELECT _id, sum(f) AS s ORDER BY s DESC, _id",
    "FROM m GROUP BY h, g SELECT h, g, max(f) AS mf, count(*) AS c ORDER BY c DESC, mf",
    // Sort stage: ties by `_id`.
    "FROM m |> SORT g DESC, n",
    // Sort stage of rows without `_id`: ties in input order, across runs too.
    "FROM m ORDER BY _id |> PROJECT g, f |> SORT g",
    // A blocking ORDER BY, without and with LIMIT (TopK).
    "FROM m ORDER BY pad DESC, f",
    "FROM m ORDER BY f DESC LIMIT 150 OFFSET 20",
    "FROM m |> SORT BY COUNT h",
    "FROM m ORDER BY _id |> UNWIND tags |> GROUP BY tags AGG n = count(*), ids = array_agg(_id) \
     |> SORT n DESC, tags",
];

#[test]
fn tc_agg_010_blocking_stages_spill_with_identical_results() {
    let mut rig = SpillRig::new(41);
    for text in SPILLING {
        // Without the option: RGN-5004, and nothing written.
        let before = rig.fs.op_count();
        let err = rig.run(text, &rig.tiny(false)).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ResourceExhausted, "{text}");
        assert!(err.details().contains_key("stage"), "{text}: {err}");
        assert_eq!(rig.fs.op_count(), before, "{text}");
        // In memory (default limit), then spilled: identical rows and warnings.
        let memory = rig.run(text, &ExecOptions::default()).unwrap();
        let before = rig.fs.op_count();
        let spilled = rig.run(text, &rig.tiny(true)).unwrap();
        assert_eq!(exact(&spilled.rows), exact(&memory.rows), "{text}");
        assert_eq!(spilled.warnings, memory.warnings, "{text}");
        assert!(!memory.rows.is_empty(), "{text}");
        // Several runs were written and merged (a run is at least create, append, remove),
        // and the directory is empty again.
        assert!(rig.fs.op_count() - before >= 12, "{text}");
        assert_eq!(rig.files(), 0, "{text}");
        // The reference interpreter (no memory limit) gives the same rows.
        let reference = rig.pair.reference(text).unwrap();
        assert_eq!(exact(&spilled.rows), exact(&reference), "{text}");
    }
}

#[test]
fn tc_agg_010_allow_disk_use_in_rgql_options() {
    let rig = SpillRig::new(42);
    for (plain, with_option) in [
        (
            "FROM m |> GROUP BY _id AGG c = count(*)",
            "FROM m OPTIONS (allow_disk_use = true) |> GROUP BY _id AGG c = count(*)",
        ),
        (
            "FROM m GROUP BY g SELECT g, array_agg(h) AS hs ORDER BY g DESC",
            "FROM m GROUP BY g SELECT g, array_agg(h) AS hs ORDER BY g DESC \
             OPTIONS (allow_disk_use = true)",
        ),
        (
            "FROM m ORDER BY f DESC",
            "FROM m ORDER BY f DESC OPTIONS (allow_disk_use = true)",
        ),
    ] {
        // The statement option alone allows the spill (the request flag is off).
        let memory = rig.run(plain, &ExecOptions::default()).unwrap();
        let spilled = rig.run(with_option, &rig.tiny(false)).unwrap();
        assert_eq!(exact(&spilled.rows), exact(&memory.rows), "{plain}");
        assert!(rig.fs.op_count() > 0, "{plain}");
        assert_eq!(rig.files(), 0, "{plain}");
    }
    // Below the limit nothing is written, whatever the option.
    let ops = rig.fs.op_count();
    rig.run(
        "FROM m WHERE _id < 2 OPTIONS (allow_disk_use = true) |> SORT f",
        &rig.tiny(true),
    )
    .unwrap();
    assert_eq!(rig.fs.op_count(), ops);
}

#[test]
fn tc_agg_010_spill_io_failure_is_an_error_and_cleans_up() {
    let rig = SpillRig::new(43);
    let opts = rig.tiny(true);
    for text in [
        "FROM m |> SORT f DESC",
        "FROM m ORDER BY _id |> GROUP BY g AGG a = array_agg(pad), s = sum(f)",
    ] {
        let expected = exact(&rig.run(text, &ExecOptions::default()).unwrap().rows);
        // The first append fails.
        rig.fs.fail_next_appends(1);
        let err = rig.run(text, &opts).unwrap_err();
        assert_eq!(err.code(), ErrorCode::Internal, "{text}: {err}");
        assert_eq!(rig.files(), 0, "{text}");
        // The disk fills up after some runs were written: they are removed too.
        rig.fs.set_quota(Some(6000));
        let err = rig.run(text, &opts).unwrap_err();
        assert_eq!(err.code(), ErrorCode::Internal, "{text}: {err}");
        assert_eq!(rig.files(), 0, "{text}");
        rig.fs.set_quota(None);
        // The store is unaffected: the same statement then succeeds.
        assert_eq!(
            exact(&rig.run(text, &opts).unwrap().rows),
            expected,
            "{text}"
        );
        assert_eq!(rig.files(), 0, "{text}");
    }
}

#[test]
fn tc_agg_010_spill_files_follow_the_cursor() {
    let rig = SpillRig::new(44);
    for text in [
        "FROM m |> SORT f DESC",
        "FROM m |> GROUP BY _id AGG c = count(*), p = max(pad)",
    ] {
        let expected = exact(&rig.run(text, &ExecOptions::default()).unwrap().rows);
        let options = CursorOptions {
            limits: CursorLimits {
                batch_rows: 7,
                ..CursorLimits::default()
            },
            exec: ExecOptions {
                batch_rows: 16,
                ..rig.tiny(true)
            },
            ..CursorOptions::default()
        };
        // Read to the end: the merge streams from the runs, which go when it is done.
        let mut cursor = rig
            .pair
            .db
            .open_cursor(DB, text, &Params::new(), &options)
            .unwrap();
        let mut rows = Vec::new();
        let first = cursor.next_batch().unwrap();
        assert!(rig.files() >= 4, "{text}: {}", rig.files());
        rows.extend(first.rows);
        loop {
            let b = cursor.next_batch().unwrap();
            rows.extend(b.rows);
            if b.exhausted {
                break;
            }
        }
        assert_eq!(exact(&rows), expected, "{text}");
        assert_eq!(rig.files(), 0, "{text}");
        drop(cursor);
        // Abandoned after one batch (a client that goes away, a killed cursor): removed.
        let mut cursor = rig
            .pair
            .db
            .open_cursor(DB, text, &Params::new(), &options)
            .unwrap();
        cursor.next_batch().unwrap();
        assert!(rig.files() >= 4, "{text}");
        drop(cursor);
        assert_eq!(rig.files(), 0, "{text}");
        // Cancelled while the runs are being written.
        let clock = common::TestClock::new(std::time::Duration::from_micros(1));
        clock.arm_kill_after(12);
        let cancelled = ExecOptions {
            batch_rows: 16,
            interrupt: rustegon_query::Interrupt::none().with_cancel(Arc::clone(&clock.flag)),
            clock: Some(clock.clone()),
            ..rig.tiny(true)
        };
        // EXPLAIN ANALYZE reads the clock around every operator batch, which fires the kill.
        let explain = format!("EXPLAIN ANALYZE {text}");
        let err = rig.run(&explain, &cancelled).unwrap_err();
        assert_eq!(err.code(), ErrorCode::Cancelled, "{text}");
        assert_eq!(rig.files(), 0, "{text}");
    }
}

#[test]
fn tc_agg_010_store_spill_directory() {
    let open_on = |fs: &Arc<SimFileSystem>| {
        let db = EmbeddedDb::open(
            Arc::clone(fs) as Arc<dyn FileSystem>,
            Path::new("/store"),
            Arc::new(SystemClock::new()),
            Arc::new(SimRng::new(45)),
        )
        .unwrap();
        let _ = db.create_database(DB, &DatabaseOptions::default());
        db
    };
    let fs = Arc::new(SimFileSystem::new());
    let dir = Path::new("/store/query-spill");
    // A run left behind by a crashed process is removed when the store opens.
    fs.create_dir_all(dir).unwrap();
    fs.open(&dir.join("run-00000000.tmp"), OpenMode::CreateNew)
        .unwrap()
        .append(b"leftover")
        .unwrap();
    let db = open_on(&fs);
    assert_eq!(fs.read_dir(dir).unwrap().len(), 0);
    let docs: Vec<String> = (0..200)
        .map(|i| {
            format!(
                r#"{{"_id":{i},"n":{},"pad":"{}"}}"#,
                (i * 7) % 13,
                "x".repeat(40)
            )
        })
        .collect();
    load(
        &db,
        "m",
        &docs.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    // The embedded engine spills under the store directory without being told where.
    let tiny = ExecOptions {
        memory_limit: 2048,
        ..ExecOptions::default()
    };
    let text = "FROM m OPTIONS (allow_disk_use = true) |> SORT n DESC |> PROJECT _id, n";
    let ops = fs.op_count();
    let spilled = db.query_with(DB, text, &Params::new(), &tiny).unwrap();
    assert!(fs.op_count() > ops);
    assert_eq!(spilled.rows, q(&db, text).rows);
    assert_eq!(fs.read_dir(dir).unwrap().len(), 0);
    assert_eq!(
        db.query_with(DB, "FROM m |> SORT n", &Params::new(), &tiny)
            .unwrap_err()
            .code(),
        ErrorCode::ResourceExhausted
    );
}

/// PD-247 (b), AC-AGG-002, FR-EAR-001: a store encrypted at rest spills too, with the results
/// of no spill at all, and its run files show none of the data.
#[test]
fn tc_agg_010_encrypted_store_spills_ciphertext() {
    use rustegon_storage::encryption::{FileKekProvider, KekProvider, SecretKey};
    const DIR: &str = "/store/query-spill";
    let open = |encrypted: bool| {
        let fs = Arc::new(SimFileSystem::new());
        let kek: Option<Arc<dyn KekProvider>> = encrypted.then(|| {
            Arc::new(FileKekProvider::from_key(SecretKey::from_bytes([9; 32])))
                as Arc<dyn KekProvider>
        });
        let db = EmbeddedDb::open_with_kek(
            Arc::clone(&fs) as Arc<dyn FileSystem>,
            Path::new("/store"),
            Arc::new(SystemClock::new()),
            Arc::new(SimRng::new(46)),
            rustegon_storage::EngineOptions::default(),
            kek,
        )
        .unwrap();
        db.create_database(DB, &DatabaseOptions::default()).unwrap();
        // Some rows larger than a block of a run file.
        let docs: Vec<String> = (0..300)
            .map(|i| {
                let pad = "canary".repeat(if i % 100 == 7 { 30_000 } else { 10 });
                format!(r#"{{"_id":{i},"k":{},"pad":"{pad}"}}"#, i * 7 % 300)
            })
            .collect();
        load(
            &db,
            "m",
            &docs.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        (fs, db)
    };
    let tiny = ExecOptions {
        memory_limit: 2048,
        allow_disk_use: true,
        ..ExecOptions::default()
    };
    let (plain_fs, plain) = open(false);
    let (cipher_fs, cipher) = open(true);
    let queries = [
        "FROM m |> SORT k",
        "FROM m |> GROUP BY k AGG c = count(*), p = max(pad) |> SORT k",
        "FROM m |> FACET a (SORT k |> LIMIT 3), b (GROUP BY k % 7 AS r AGG n = count(*))",
    ];
    for text in queries {
        let of = |db: &EmbeddedDb, options: &ExecOptions| {
            db.query_with(DB, text, &Params::new(), options)
                .unwrap_or_else(|e| panic!("{text}: {e}"))
                .rows
        };
        for db in [&plain, &cipher] {
            let in_memory = of(db, &ExecOptions::default());
            assert!(of(db, &tiny) == in_memory, "{text}");
        }
    }
    // The run files while a merge reads them: the plaintext store shows what is looked for.
    let shows_data = |fs: &SimFileSystem, db: &EmbeddedDb| {
        let options = CursorOptions {
            limits: CursorLimits {
                batch_rows: 1,
                ..CursorLimits::default()
            },
            // The merge goes on batch by batch: its files are there after the first.
            exec: ExecOptions {
                batch_rows: 10,
                ..tiny.clone()
            },
            ..CursorOptions::default()
        };
        let mut cursor = db
            .open_cursor(DB, "FROM m |> SORT k", &Params::new(), &options)
            .unwrap();
        cursor.next_batch().unwrap();
        let files = fs.read_dir(Path::new(DIR)).unwrap();
        assert!(files.len() > 1, "{files:?}");
        let shown = files.iter().any(|path| {
            let file = fs.open(path, OpenMode::Read).unwrap();
            let mut bytes = vec![0; usize::try_from(file.size().unwrap()).unwrap()];
            file.read_exact_at(&mut bytes, 0).unwrap();
            bytes.windows(6).any(|w| w == b"canary")
        });
        drop(cursor);
        assert_eq!(fs.read_dir(Path::new(DIR)).unwrap().len(), 0);
        shown
    };
    assert!(shows_data(&plain_fs, &plain));
    assert!(!shows_data(&cipher_fs, &cipher));
}

/// TC-AGG-011 (query-language.md §7.1 "Implicit group", PD-237): without `GROUP BY`, a `HAVING`
/// or an aggregate call makes all the rows one group — one output row, also for no rows.
#[test]
fn tc_agg_011_implicit_single_group() {
    let mut p = data();
    // No GROUP BY, no key: a row field outside an aggregate is an error, as in SQL (PD-237);
    // lambda variables and explicit `SELECT ... AS` names in `ORDER BY` are not row fields.
    for text in [
        "FROM t SELECT k, count(*) AS c",
        "FROM t AS r SELECT r.k, count(*)",
        "FROM t AS r SELECT r, count(*)",
        "FROM t SELECT VALUE [count(*), n]",
        "FROM t SELECT count(*) AS c ORDER BY n",
        "FROM t HAVING n > 1",
        "FROM t HAVING count(*) > 0 SELECT k",
        "FROM t WHERE _id > 100 SELECT k, count(*)",
        "FROM t SELECT sum(n) + n AS s",
    ] {
        assert_eq!(both_err(&mut p, text), ErrorCode::QueryTypeError, "{text}");
    }
    for (text, expected) in [
        ("FROM t SELECT count(*)", r#"{"_1":6}"#),
        (
            "FROM t SELECT count(*) AS c, sum(n) AS s, min(k) AS mn, max(x) AS mx, count(k) AS ck",
            r#"{"c":6,"s":17,"mn":"a","mx":"str","ck":4}"#,
        ),
        ("FROM t SELECT VALUE count(*)", "6"),
        (
            "FROM t SELECT map([1, 2], x -> x * 2) AS m, ANY y IN [1, 2] SATISFIES y > 1 AS a, \n             count(*) AS c",
            r#"{"m":[2,4],"a":true,"c":6}"#,
        ),
        (
            "FROM t WHERE k = 'a' SELECT sum(n) / count(*) AS mean",
            r#"{"mean":1.5}"#,
        ),
        // The name is case-insensitive, and the call may be anywhere in the expression.
        (
            "FROM t SELECT {n: COUNT(*), big: [max(n)]} AS o",
            r#"{"o":{"n":6,"big":[6]}}"#,
        ),
        // No rows: still one group.
        (
            "FROM t WHERE _id > 100 SELECT count(*) AS c, sum(n) AS s, min(n) AS mn, \
             avg(n) AS a, array_agg(n) AS arr, set_agg(n) AS st, var_pop(n) AS v, first(n) AS f",
            r#"{"c":0,"s":null,"mn":null,"a":null,"arr":[],"st":[],"v":null}"#,
        ),
        ("FROM t WHERE _id > 100 SELECT VALUE count(*)", "0"),
        // HAVING alone, and HAVING / ORDER BY / LIMIT / OFFSET on the one group row.
        ("FROM t HAVING true", "{}"),
        ("FROM t HAVING count(*) > 1", "{}"),
        ("FROM t HAVING count(*) > 100", ""),
        ("FROM t HAVING sum(n) = 17 SELECT max(n) AS m", r#"{"m":6}"#),
        ("FROM t WHERE _id > 100 HAVING count(*) = 0 SELECT *", "{}"),
        ("FROM t ORDER BY max(n)", "{}"),
        (
            "FROM t SELECT count(*) AS c ORDER BY c DESC LIMIT 1",
            r#"{"c":6}"#,
        ),
        ("FROM t SELECT count(*) AS c LIMIT 0", ""),
        ("FROM t SELECT count(*) AS c OFFSET 1", ""),
        // With an alias, and followed by stages.
        (
            "FROM t AS r SELECT max(r.n) AS m |> SET twice = m * 2",
            r#"{"m":6,"twice":12}"#,
        ),
        (
            "FROM t SELECT count(*) AS c |> COUNT AS rows",
            r#"{"rows":1}"#,
        ),
        // In the implicit group `first` / `last` are the aggregates (one row here)...
        (
            "FROM t WHERE _id = 1 SELECT count(*) AS c, first(tags) AS f, last(n) AS l",
            r#"{"c":1,"f":["p","q"],"l":1}"#,
        ),
        // ...but alone they do not make one: they stay the scalar array functions (PD-238).
        (
            "FROM t WHERE _id = 1 SELECT first(tags) AS f",
            r#"{"f":"p"}"#,
        ),
    ] {
        assert_eq!(both(&mut p, text), expected, "{text}");
    }
    // A cursor and EXPLAIN see the group stage.
    assert_eq!(
        plan(&p.db, "FROM t WHERE n > 1 SELECT count(*) AS c"),
        "Project `$agg0` AS c\n  Group all agg $agg0 = count(*)\n    Filter (n > 1)\n      \
         CollectionScan shop.t"
    );
    let mut cursor =
        p.db.open_cursor(
            DB,
            "FROM t SELECT count(*) AS c",
            &Params::new(),
            &CursorOptions::default(),
        )
        .unwrap();
    assert_eq!(text_of(cursor.next_batch().unwrap().rows), r#"{"c":6}"#);
}

#[test]
fn tc_agg_009_binder_errors_and_unsupported_stages() {
    let mut p = data();
    for text in [
        // An aggregate needs a grouped context: `WHERE`, key expressions and streaming stages
        // have none (the implicit group of TC-AGG-011 covers HAVING / SELECT / ORDER BY).
        "FROM t WHERE sum(n) > 1",
        "FROM t |> MATCH count(*) > 1",
        "FROM t SELECT count(*) AS c |> SET d = sum(c)",
        "FROM t GROUP BY sum(n) SELECT 1 AS one",
        // Arity, `*`, nesting.
        "FROM t GROUP BY k SELECT sum(n, 1) AS s",
        "FROM t GROUP BY k SELECT sum() AS s",
        "FROM t GROUP BY k SELECT sum(*) AS s",
        "FROM t GROUP BY k SELECT sum(max(n)) AS s",
        "FROM t |> GROUP BY k AGG s = avg(count(*))",
    ] {
        assert_eq!(both_err(&mut p, text), ErrorCode::QueryTypeError, "{text}");
    }
    for text in [
        "FROM t GROUP BY k, k",
        "FROM t GROUP BY k AS a, n AS a",
        "FROM t |> GROUP BY k AGG k = count(*)",
        "FROM t |> GROUP BY k AGG a = count(*), a = sum(n)",
        "FROM t GROUP BY k SELECT k, sum(n) AS k",
    ] {
        assert_eq!(both_err(&mut p, text), ErrorCode::InvalidArgument, "{text}");
    }
    // An aggregate inside a lambda body has no group to read (bind-time check).
    assert_eq!(
        q_err(
            &p.db,
            "FROM t GROUP BY k SELECT VALUE map([1], x -> sum(x))"
        )
        .code(),
        ErrorCode::QueryTypeError
    );
    // Later stages, aggregates and joins: unsupported, with the milestone.
    for (text, milestone) in [
        ("FROM t |> WINDOW ORDER BY n COMPUTE r = rate(n)", "M8b"),
        ("FROM t SELECT gap_fill(n) AS g", "M8b"),
        ("FROM t |> LOOKUP c ON k = c._id INTO f", "M7b"),
        ("FROM t LOOKUP c ON k = c._id INTO f", "M7b"),
    ] {
        let err = q_err(&p.db, text);
        assert_eq!(err.code(), ErrorCode::InvalidArgument, "{text}");
        assert!(is_unsupported(&err), "{text}: {err}");
        assert_eq!(
            err.details().get("milestone").map(String::as_str),
            Some(milestone),
            "{text}"
        );
        assert!(is_unsupported(&p.reference(text).unwrap_err()), "{text}");
    }
}

#[test]
fn tc_agg_009_cursor_and_explain_of_a_pipeline() {
    let p = data();
    let text = "FROM t WHERE n > 0 |> GROUP BY k AGG s = sum(n) |> SORT s DESC |> LIMIT 3";
    // A cursor serves the stage output batch by batch, without continuation tokens.
    let opts = CursorOptions {
        limits: CursorLimits {
            batch_rows: 2,
            ..CursorLimits::default()
        },
        ..CursorOptions::default()
    };
    let mut cursor = p.db.open_cursor(DB, text, &Params::new(), &opts).unwrap();
    let mut rows = Vec::new();
    loop {
        let b = cursor.next_batch().unwrap();
        assert!(b.rows.len() <= 2);
        assert!(b.continuation_token.is_none());
        rows.extend(b.rows);
        if b.exhausted {
            break;
        }
    }
    assert_eq!(rows, q(&p.db, text).rows);
    assert_eq!(text_of(rows), r#"{"k":null,"s":6} {"s":5} {"k":"a","s":3}"#);
    let resumed = CursorOptions {
        resume_token: Some(vec![1, 2, 3]),
        ..CursorOptions::default()
    };
    assert_eq!(
        p.db.open_cursor(DB, text, &Params::new(), &resumed)
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::InvalidArgument)
    );
    // EXPLAIN shows one operator per stage above the access path.
    assert_eq!(
        plan(&p.db, text),
        "Limit limit=3\n  Sort s DESC\n    Project k AS k, `$agg0` AS s\n      \
         Group by k AS k agg $agg0 = sum(n)\n        Filter (n > 0)\n          \
         CollectionScan shop.t"
    );
    let explained = q(&p.db, &format!("EXPLAIN ANALYZE {text}"));
    let Value::Object(d) = &explained.rows[0] else {
        panic!("{explained:?}");
    };
    let Some(Value::Object(root)) = d.get("plan") else {
        panic!("{d:?}");
    };
    assert_eq!(root.get("op"), Some(&Value::String("Limit".into())));
    assert_eq!(root.get("actual_rows"), Some(&Value::Int64(3)));
    assert_eq!(root.get("est_rows"), Some(&Value::Null));
}

// ---------------------------------------------------------------------------------------------
// TC-AGG-012 …: the remaining stages of M7a (lane AG3; query-language.md §7.1)

/// The integer `_id`s of `rows`, sorted.
fn ids(rows: &[Value]) -> Vec<i64> {
    let mut out: Vec<i64> = rows
        .iter()
        .map(|r| match r {
            Value::Object(d) => match d.get("_id") {
                Some(Value::Int64(i)) => *i,
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        })
        .collect();
    out.sort_unstable();
    out
}

/// Reads a cursor of `text` to the end in batches of `batch_rows`.
fn drain_cursor(db: &EmbeddedDb, text: &str, batch_rows: usize) -> Vec<Value> {
    let opts = CursorOptions {
        limits: CursorLimits {
            batch_rows,
            ..CursorLimits::default()
        },
        ..CursorOptions::default()
    };
    let mut cursor = db.open_cursor(DB, text, &Params::new(), &opts).unwrap();
    let mut rows = Vec::new();
    loop {
        let b = cursor.next_batch().unwrap();
        assert!(b.rows.len() <= batch_rows, "{text}");
        assert!(b.continuation_token.is_none(), "{text}");
        rows.extend(b.rows);
        if b.exhausted {
            return rows;
        }
    }
}

#[test]
fn tc_agg_012_sample_size_and_membership() {
    let mut p = data();
    let all = q(&p.db, "FROM t").rows;
    for (n, size) in [(0, 0), (1, 1), (4, 4), (6, 6), (7, 6), (1000, 6)] {
        let text = format!("FROM t |> SAMPLE {n}");
        let rows = q(&p.db, &text).rows;
        assert_eq!(rows.len(), size, "{text}");
        // Every sampled row is an input row, unchanged, and none is returned twice.
        let mut seen = ids(&rows);
        seen.dedup();
        assert_eq!(seen.len(), size, "{text}");
        assert!(rows.iter().all(|r| all.contains(r)), "{text}");
        // Which rows is not defined: the reference agrees on the size, and on every stage
        // that does not depend on the choice.
        assert_eq!(p.reference(&text).unwrap().len(), size, "{text}");
        assert_eq!(
            both(&mut p, &format!("{text} |> COUNT AS n")),
            format!(r#"{{"n":{size}}}"#)
        );
    }
    // A sample at least as large as its input is the input.
    assert_eq!(
        both(&mut p, "FROM t |> SAMPLE 6 |> SORT _id |> PROJECT _id"),
        r#"{"_id":1} {"_id":2} {"_id":3} {"_id":4} {"_id":5} {"_id":6}"#
    );
    // It samples the rows of the previous stage (three elements here), whatever they are.
    assert_eq!(
        both(&mut p, "FROM t |> UNWIND tags |> SAMPLE 2 |> COUNT AS n"),
        r#"{"n":2}"#
    );
    assert_eq!(
        both(&mut p, "FROM t SELECT VALUE n |> SAMPLE 9 |> COUNT AS n"),
        r#"{"n":6}"#
    );
    // The size is a count, as for LIMIT.
    for (text, code) in [
        ("FROM t |> SAMPLE -1", ErrorCode::InvalidArgument),
        ("FROM t |> SAMPLE 'x'", ErrorCode::QueryTypeError),
        ("FROM t |> SAMPLE 1.5", ErrorCode::QueryTypeError),
        ("FROM t |> SAMPLE n", ErrorCode::QueryTypeError),
    ] {
        assert_eq!(both_err(&mut p, text), code, "{text}");
    }
    assert_eq!(
        plan(&p.db, "FROM t WHERE n > 0 |> SAMPLE 2"),
        "Sample n=2\n  Filter (n > 0)\n    CollectionScan shop.t"
    );
}

#[test]
fn tc_agg_012_sample_draws_from_the_executor_rng() {
    let mut p = Pair::new(35);
    let docs: Vec<String> = (0..40).map(|i| format!(r#"{{"_id":{i}}}"#)).collect();
    p.load("s", &docs.iter().map(String::as_str).collect::<Vec<_>>());
    // Five samples of five rows drawn from a source seeded with `seed`.
    let draws = |seed: u64| -> Vec<Vec<i64>> {
        let opts = ExecOptions {
            rng: Some(Arc::new(SimRng::new(seed)) as Arc<dyn rustegon_sim_api::Rng>),
            ..ExecOptions::default()
        };
        (0..5)
            .map(|_| {
                let r =
                    p.db.query_with(DB, "FROM s |> SAMPLE 5", &Params::new(), &opts);
                ids(&r.unwrap().rows)
            })
            .collect()
    };
    // The same source gives the same samples (a simulated run is reproducible) …
    let first = draws(5);
    assert_eq!(first, draws(5));
    // … another source, and successive draws from one source, give other samples; a sample is
    // not a prefix of the input.
    assert_ne!(first, draws(6));
    assert!(first.iter().any(|s| *s != first[0]), "{first:?}");
    assert!(first.iter().any(|s| *s != [0, 1, 2, 3, 4]), "{first:?}");
    // Every row can be chosen: 200 draws of one row out of 40 see most of them.
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..200 {
        seen.extend(ids(&q(&p.db, "FROM s |> SAMPLE 1").rows));
    }
    assert!(seen.len() > 30, "{seen:?}");
}

#[test]
fn tc_agg_012_sample_memory_limit_spill_and_cursor() {
    let rig = SpillRig::new(43);
    // A small sample is held in memory whatever the size of the input …
    let small = rig.run("FROM m |> SAMPLE 3", &rig.tiny(false)).unwrap();
    assert_eq!(small.rows.len(), 3);
    // … a sample beyond the stage limit fails, or sorts externally when disk use is allowed.
    let text = "FROM m |> SAMPLE 200";
    let err = rig.run(text, &rig.tiny(false)).unwrap_err();
    assert_eq!(err.code(), ErrorCode::ResourceExhausted);
    assert!(err.details().contains_key("stage"), "{err}");
    let spilled = rig.run(text, &rig.tiny(true)).unwrap();
    let mut seen = ids(&spilled.rows);
    seen.dedup();
    assert_eq!(seen.len(), 200);
    assert_eq!(rig.files(), 0);
    // A cursor serves the sample batch by batch.
    let rows = drain_cursor(&rig.pair.db, "FROM m |> SAMPLE 10", 4);
    let mut seen = ids(&rows);
    seen.dedup();
    assert_eq!(seen.len(), 10);
}

/// [`data`] plus a second collection `u`.
fn two_collections() -> Pair {
    let mut p = data();
    p.load(
        "u",
        &[
            r#"{"_id":10,"k":"z","n":10}"#,
            r#"{"_id":11,"k":"a","n":11}"#,
        ],
    );
    p
}

#[test]
fn tc_agg_013_union_with_appends_the_sub_query() {
    let mut p = two_collections();
    // The input rows in their order, then the rows of the sub-query in its order.
    assert_eq!(
        both(
            &mut p,
            "FROM t WHERE n <= 2 SELECT _id ORDER BY _id \
             |> UNION WITH (FROM u SELECT _id ORDER BY _id DESC)"
        ),
        r#"{"_id":1} {"_id":2} {"_id":11} {"_id":10}"#
    );
    // UNION ALL: nothing is removed; rows may be any value.
    assert_eq!(
        both(
            &mut p,
            "FROM u SELECT VALUE k ORDER BY _id |> UNION WITH (FROM u SELECT VALUE k ORDER BY _id)"
        ),
        r#""z" "a" "z" "a""#
    );
    // Later stages read both sides; the sub-query has its own alias, clauses and stages.
    assert_eq!(
        both(
            &mut p,
            "FROM t AS r WHERE r.k = 'a' SELECT r.k, r.n \
             |> UNION WITH (FROM u AS x SELECT x.k, x.n |> MATCH x.n > 10) \
             |> GROUP BY k AGG s = sum(n)"
        ),
        r#"{"k":"a","s":14}"#
    );
    // Grouped and nested sub-queries; the implicit group of a sub-query.
    assert_eq!(
        both(
            &mut p,
            "FROM u GROUP BY k SELECT k, count(*) AS c \
             |> UNION WITH (FROM t SELECT count(*) AS c |> UNION WITH (FROM u |> COUNT AS c))"
        ),
        r#"{"k":"a","c":1} {"k":"z","c":1} {"c":6} {"c":2}"#
    );
    // Not correlated: the outer alias is no row of the sub-query (there `o` is a field).
    assert_eq!(
        both(
            &mut p,
            "FROM u AS o ORDER BY _id |> PROJECT o.n \
             |> UNION WITH (FROM u SELECT VALUE o.n ORDER BY _id)"
        ),
        r#"{"n":10} {"n":11} null null"#
    );
    // LIMIT / SKIP run across the two sides.
    let text = "FROM u SELECT VALUE n ORDER BY _id \
                |> UNION WITH (FROM t WHERE n > 0 SELECT VALUE n ORDER BY _id)";
    assert_eq!(both(&mut p, &format!("{text} |> LIMIT 3")), "10 11 1");
    assert_eq!(
        both(&mut p, &format!("{text} |> SKIP 1 |> LIMIT 3")),
        "11 1 2"
    );
    assert_eq!(both(&mut p, &format!("{text} |> COUNT AS c")), r#"{"c":7}"#);
    // The statement's parameters are visible in the sub-query.
    let r = p.db.query(
        DB,
        "FROM u WHERE n = $a SELECT VALUE n |> UNION WITH (FROM u WHERE n > $a SELECT VALUE n)",
        &Params::new().with("a", Value::Int64(10)),
    );
    assert_eq!(text_of(r.unwrap().rows), "10 11");
    // A cursor streams both sides.
    assert_eq!(drain_cursor(&p.db, text, 2), q(&p.db, text).rows, "{text}");
    assert_eq!(
        plan(
            &p.db,
            "FROM t WHERE n > 5 |> UNION WITH (FROM u SELECT _id)"
        ),
        "Union Project _id AS _id <- Scan shop.u\n  Filter (n > 5)\n    CollectionScan shop.t"
    );
}

#[test]
fn tc_agg_013_union_with_errors_and_options() {
    let mut p = two_collections();
    // The sub-query is bound with the statement.
    assert_eq!(
        q_err(&p.db, "FROM t |> LIMIT 0 |> UNION WITH (FROM nothing)").code(),
        ErrorCode::NotFound
    );
    for (text, code) in [
        (
            "FROM t |> UNION WITH (FROM u |> SAMPLE -1)",
            ErrorCode::InvalidArgument,
        ),
        (
            "FROM t |> UNION WITH (FROM u WHERE sum(n) > 1)",
            ErrorCode::QueryTypeError,
        ),
        (
            "FROM t |> UNION WITH (FROM u GROUP BY k, k)",
            ErrorCode::InvalidArgument,
        ),
        // One deadline per statement.
        (
            "FROM t |> UNION WITH (FROM u OPTIONS (max_time_ms = 5))",
            ErrorCode::InvalidArgument,
        ),
        (
            "FROM t |> UNION WITH (FROM u |> UNION WITH (FROM t OPTIONS (max_time_ms = 5)))",
            ErrorCode::InvalidArgument,
        ),
    ] {
        assert_eq!(both_err(&mut p, text), code, "{text}");
    }
    assert_eq!(
        both(
            &mut p,
            "FROM u OPTIONS (max_time_ms = 60000) |> UNION WITH (FROM u) |> COUNT AS c"
        ),
        r#"{"c":4}"#
    );
    // Sources of a later milestone stay unsupported inside a sub-query too.
    let err = q_err(&p.db, "FROM t |> UNION WITH (FROM (FROM u) AS s)");
    assert!(is_unsupported(&err), "{err}");

    // `allow_disk_use` of the statement covers the stages of its sub-queries; a sub-query may
    // also allow it for itself.
    let rig = SpillRig::new(45);
    let spill = rig.tiny(false);
    let no = "FROM m WHERE _id < 0 |> UNION WITH (FROM m |> SORT g)";
    assert_eq!(
        rig.run(no, &spill).unwrap_err().code(),
        ErrorCode::ResourceExhausted
    );
    for text in [
        "FROM m WHERE _id < 0 OPTIONS (allow_disk_use = true) |> UNION WITH (FROM m |> SORT g)",
        "FROM m WHERE _id < 0 |> UNION WITH (FROM m OPTIONS (allow_disk_use = true) |> SORT g)",
        "FROM m WHERE _id < 0 OPTIONS (allow_disk_use = true) \
         |> UNION WITH (FROM m WHERE _id < 0 |> UNION WITH (FROM m |> SORT g))",
    ] {
        let spilled = rig.run(text, &spill).unwrap();
        assert_eq!(
            exact(&spilled.rows),
            exact(
                &rig.run("FROM m |> SORT g", &ExecOptions::default())
                    .unwrap()
                    .rows
            ),
            "{text}"
        );
        assert_eq!(rig.files(), 0, "{text}");
    }
}

/// Runs `text` on the [`SpillRig`]: it must fail with `RGN-5004` under the 2 KiB stage limit,
/// and with disk use allowed return exactly the rows of the in-memory run and of the
/// reference, leaving no file behind.
fn spills_with_identical_results(rig: &mut SpillRig, text: &str) {
    let err = rig.run(text, &rig.tiny(false)).unwrap_err();
    assert_eq!(err.code(), ErrorCode::ResourceExhausted, "{text}");
    let memory = rig.run(text, &ExecOptions::default()).unwrap();
    let spilled = rig.run(text, &rig.tiny(true)).unwrap();
    assert_eq!(exact(&spilled.rows), exact(&memory.rows), "{text}");
    assert_eq!(spilled.warnings, memory.warnings, "{text}");
    assert_eq!(
        exact(&spilled.rows),
        exact(&rig.pair.reference(text).unwrap()),
        "{text}"
    );
    assert_eq!(rig.files(), 0, "{text}");
}

#[test]
fn tc_agg_014_bucket_boundaries_default_and_aggregates() {
    let mut p = data();
    // `bᵢ ≤ n < bᵢ₊₁`: the lower boundary is inclusive, the last one exclusive; `null` sorts
    // below every number, so it is outside, like 6. Rows come out in ascending `_id`.
    assert_eq!(
        both(
            &mut p,
            "FROM t |> BUCKET BY n BOUNDARIES [1, 3, 6] DEFAULT 'other'"
        ),
        r#"{"_id":1,"count":2} {"_id":3,"count":2} {"_id":"other","count":2}"#
    );
    // AGG items are those of the group stage: expressions over aggregates and `_id`.
    assert_eq!(
        both(
            &mut p,
            "FROM t WHERE n IS NOT NULL ORDER BY _id \
             |> BUCKET BY n BOUNDARIES [0, 4, 10] \
                AGG c = count(*), ids = array_agg(_id), avg = sum(n) / count(*), next = _id + 1"
        ),
        r#"{"_id":0,"c":3,"ids":[1,2,3],"avg":2.0,"next":1} {"_id":4,"c":2,"ids":[5,6],"avg":5.5,"next":5}"#
    );
    // Boundaries of several types, in the §2.1 order; a default below the first boundary; a
    // `missing` value is below everything. A bucket without rows outputs nothing.
    assert_eq!(
        both(
            &mut p,
            "FROM t |> BUCKET BY x BOUNDARIES [0, 2, 'a', 'm', 'z'] DEFAULT null"
        ),
        r#"{"_id":null,"count":2} {"_id":0,"count":2} {"_id":2,"count":1} {"_id":"m","count":1}"#
    );
    // Whole values, no multikey: the array `["p","q"]` is not in the bucket of `"p"`.
    assert_eq!(
        both(
            &mut p,
            "FROM t |> BUCKET BY tags BOUNDARIES ['a', 'z'] DEFAULT 0"
        ),
        r#"{"_id":0,"count":5} {"_id":"a","count":1}"#
    );
    // The `_id` is the boundary as written; a default equal to the last boundary is outside.
    assert_eq!(
        both(
            &mut p,
            "FROM t |> BUCKET BY n BOUNDARIES [1.0, 3] DEFAULT 3 AGG s = sum(n)"
        ),
        r#"{"_id":1.0,"s":3} {"_id":3,"s":14}"#
    );
    // Any expression can be bucketed; later stages read the output rows.
    assert_eq!(
        both(
            &mut p,
            "FROM t |> BUCKET BY coalesce(n, 0) * 10 BOUNDARIES [0, 25, 100] |> MATCH count > 2"
        ),
        r#"{"_id":0,"count":3} {"_id":25,"count":3}"#
    );
    // Constants may be parameters.
    let r = p.db.query(
        DB,
        "FROM t |> BUCKET BY n BOUNDARIES $b DEFAULT $d",
        &Params::new()
            .with("b", common::val("[2, 4]"))
            .with("d", Value::Int64(-1)),
    );
    assert_eq!(
        text_of(r.unwrap().rows),
        r#"{"_id":-1,"count":4} {"_id":2,"count":2}"#
    );
    assert_eq!(
        plan(
            &p.db,
            "FROM t |> BUCKET BY n BOUNDARIES [1, 3] DEFAULT 'x' AGG s = sum(n)"
        ),
        "Project _id AS _id, `$agg0` AS s\n  \
         Group bucket n AS _id boundaries [1,3] default 'x' agg $agg0 = sum(n)\n    \
         CollectionScan shop.t"
    );
}

#[test]
fn tc_agg_014_bucket_errors_memory_and_spill() {
    let mut p = data();
    for (text, code) in [
        // Without DEFAULT a row outside the boundaries fails the statement.
        (
            "FROM t |> BUCKET BY n BOUNDARIES [1, 3, 6]",
            ErrorCode::InvalidArgument,
        ),
        // BOUNDARIES: a constant array of at least two strictly ascending values.
        (
            "FROM t |> BUCKET BY n BOUNDARIES 5",
            ErrorCode::QueryTypeError,
        ),
        (
            "FROM t |> BUCKET BY n BOUNDARIES [n, 5]",
            ErrorCode::QueryTypeError,
        ),
        (
            "FROM t |> BUCKET BY n BOUNDARIES []",
            ErrorCode::InvalidArgument,
        ),
        (
            "FROM t |> BUCKET BY n BOUNDARIES [1]",
            ErrorCode::InvalidArgument,
        ),
        (
            "FROM t |> BUCKET BY n BOUNDARIES [2, 1]",
            ErrorCode::InvalidArgument,
        ),
        (
            "FROM t |> BUCKET BY n BOUNDARIES [1, 1.0]",
            ErrorCode::InvalidArgument,
        ),
        // DEFAULT: a constant outside the boundaries.
        (
            "FROM t |> BUCKET BY n BOUNDARIES [0, 10] DEFAULT n",
            ErrorCode::QueryTypeError,
        ),
        (
            "FROM t |> BUCKET BY n BOUNDARIES [0, 10] DEFAULT 5",
            ErrorCode::InvalidArgument,
        ),
        (
            "FROM t |> BUCKET BY n BOUNDARIES [0, 10] DEFAULT 0",
            ErrorCode::InvalidArgument,
        ),
        // Output names: `_id` is taken.
        (
            "FROM t |> BUCKET BY n BOUNDARIES [0, 10] DEFAULT 10 AGG _id = count(*)",
            ErrorCode::InvalidArgument,
        ),
        (
            "FROM t |> BUCKET BY n BOUNDARIES [0, 10] DEFAULT 10 AGG a = count(*), a = sum(n)",
            ErrorCode::InvalidArgument,
        ),
        // The bucketed value is evaluated on the input rows: no aggregate there.
        (
            "FROM t |> BUCKET BY sum(n) BOUNDARIES [0, 10] DEFAULT 10",
            ErrorCode::QueryTypeError,
        ),
    ] {
        assert_eq!(both_err(&mut p, text), code, "{text}");
    }
    // The error of a row outside the boundaries names the stage.
    let err = q_err(&p.db, "FROM t |> BUCKET BY n BOUNDARIES [1, 3, 6]");
    assert_eq!(
        err.details().get("stage").map(String::as_str),
        Some("Bucket")
    );
    // A static error is reported even when no row is read.
    assert_eq!(
        both_err(&mut p, "FROM t WHERE n > 100 |> BUCKET BY n BOUNDARIES [1]"),
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        both(
            &mut p,
            "FROM t WHERE n > 100 |> BUCKET BY n BOUNDARIES [1, 2]"
        ),
        ""
    );

    // A bucket is a group: it holds aggregate states, within the stage limit or spilled.
    let mut rig = SpillRig::new(47);
    spills_with_identical_results(
        &mut rig,
        "FROM m ORDER BY _id \
         |> BUCKET BY g BOUNDARIES [0, 2, 4] DEFAULT 'rest' \
            AGG a = array_agg(pad), s = sum(f), v = var_samp(f), la = last(f), c = count(*)",
    );
    let few = rig.run(
        "FROM m |> BUCKET BY _id BOUNDARIES [0, 100, 200, 300] AGG s = sum(_id)",
        &rig.tiny(false),
    );
    assert_eq!(
        text_of(few.unwrap().rows),
        r#"{"_id":0,"s":4950} {"_id":100,"s":14950} {"_id":200,"s":24950}"#
    );
}

#[test]
fn tc_agg_015_bucket_auto_split_rule() {
    let mut p = data();
    // n: null, 1, 2, 3, 5, 6 — six rows in three buckets of two.
    assert_eq!(
        both(&mut p, "FROM t |> BUCKET AUTO BY n INTO 3"),
        r#"{"_id":{"min":null,"max":1},"count":2} {"_id":{"min":2,"max":3},"count":2} {"_id":{"min":5,"max":6},"count":2}"#
    );
    // A bucket is closed when the rows taken reach the next multiple of 6 / 4: after 2, 3, 5
    // and 6 rows.
    assert_eq!(
        both(&mut p, "FROM t |> BUCKET AUTO BY n INTO 4 AGG c = count(*)"),
        r#"{"_id":{"min":null,"max":1},"c":2} {"_id":{"min":2,"max":2},"c":1} {"_id":{"min":3,"max":5},"c":2} {"_id":{"min":6,"max":6},"c":1}"#
    );
    // More buckets than distinct values: one bucket per value. One bucket: everything.
    assert_eq!(
        both(
            &mut p,
            "FROM t |> BUCKET AUTO BY n INTO 10 |> COUNT AS buckets"
        ),
        r#"{"buckets":6}"#
    );
    assert_eq!(
        both(&mut p, "FROM t |> BUCKET AUTO BY n INTO 1 AGG s = sum(n)"),
        r#"{"_id":{"min":null,"max":6},"s":17}"#
    );
    // Equal values are never split, and `missing` counts as `null`: k is null twice, then
    // "a" twice, "b" twice; the first threshold (3 rows) is reached inside "a".
    assert_eq!(
        both(&mut p, "FROM t |> BUCKET AUTO BY k INTO 2"),
        r#"{"_id":{"min":null,"max":"a"},"count":4} {"_id":{"min":"b","max":"b"},"count":2}"#
    );
    assert_eq!(
        both(&mut p, "FROM t |> BUCKET AUTO BY 1 INTO 5"),
        r#"{"_id":{"min":1,"max":1},"count":6}"#
    );
    // The rows of a bucket are aggregated in ascending value, equal values in input order.
    assert_eq!(
        both(
            &mut p,
            "FROM t ORDER BY _id DESC \
             |> BUCKET AUTO BY k INTO 2 AGG ids = array_agg(_id), f = first(_id), w = _id.max"
        ),
        r#"{"_id":{"min":null,"max":"a"},"ids":[6,5,2,1],"f":6,"w":"a"} {"_id":{"min":"b","max":"b"},"ids":[4,3],"f":4,"w":"b"}"#
    );
    // No input row: no bucket.
    assert_eq!(
        both(&mut p, "FROM t WHERE n > 100 |> BUCKET AUTO BY n INTO 3"),
        ""
    );
    // `min` / `max` are representatives of equal values (of 1 and 1.0 the one with the
    // smallest extended JSON text, `1.0`, as for group keys), whatever the order.
    p.load(
        "v",
        &[
            r#"{"_id":1,"v":1.0}"#,
            r#"{"_id":2,"v":1}"#,
            r#"{"_id":3,"v":2}"#,
            r#"{"_id":4,"v":2.0}"#,
        ],
    );
    let up = both(&mut p, "FROM v ORDER BY _id |> BUCKET AUTO BY v INTO 2");
    let down = both(
        &mut p,
        "FROM v ORDER BY _id DESC |> BUCKET AUTO BY v INTO 2",
    );
    assert_eq!(up, down);
    assert_eq!(
        up,
        r#"{"_id":{"min":1.0,"max":1.0},"count":2} {"_id":{"min":2.0,"max":2.0},"count":2}"#
    );
    for (text, code) in [
        (
            "FROM t |> BUCKET AUTO BY n INTO 0",
            ErrorCode::InvalidArgument,
        ),
        (
            "FROM t |> BUCKET AUTO BY n INTO -1",
            ErrorCode::InvalidArgument,
        ),
        (
            "FROM t |> BUCKET AUTO BY n INTO 'x'",
            ErrorCode::QueryTypeError,
        ),
        (
            "FROM t |> BUCKET AUTO BY n INTO 2 AGG _id = count(*)",
            ErrorCode::InvalidArgument,
        ),
        (
            "FROM t |> BUCKET AUTO BY n INTO 2 AGG a = count(*), a = sum(n)",
            ErrorCode::InvalidArgument,
        ),
        (
            "FROM t |> BUCKET AUTO BY max(n) INTO 2",
            ErrorCode::QueryTypeError,
        ),
    ] {
        assert_eq!(both_err(&mut p, text), code, "{text}");
    }
}

#[test]
fn tc_agg_015_bucket_auto_spill_cursor_and_explain() {
    // The stage sorts its input: beyond the stage limit it fails or, with disk use, spills
    // and returns exactly the in-memory result.
    let mut rig = SpillRig::new(49);
    for text in [
        "FROM m ORDER BY _id |> BUCKET AUTO BY h INTO 5 \
         AGG s = sum(f), a = array_agg(_id), v = var_samp(f), fi = first(pad), c = count(*)",
        "FROM m ORDER BY _id |> BUCKET AUTO BY f INTO 7 AGG s = sum(f), d = sum(d)",
        "FROM m ORDER BY _id |> BUCKET AUTO BY n INTO 3",
    ] {
        spills_with_identical_results(&mut rig, text);
    }
    let p = data();
    let text = "FROM t |> BUCKET AUTO BY n INTO 6 AGG s = sum(n)";
    assert_eq!(drain_cursor(&p.db, text, 2), q(&p.db, text).rows);
    assert_eq!(
        plan(&p.db, text),
        "Project _id AS _id, `$agg0` AS s\n  BucketAuto by n into 6 agg $agg0 = sum(n)\n    \
         CollectionScan shop.t"
    );
    let explained = q(&p.db, &format!("EXPLAIN ANALYZE {text}"));
    let Value::Object(d) = &explained.rows[0] else {
        panic!("{explained:?}");
    };
    let Some(Value::Object(root)) = d.get("plan") else {
        panic!("{d:?}");
    };
    assert_eq!(root.get("actual_rows"), Some(&Value::Int64(6)));
}

#[test]
fn tc_agg_016_facet_runs_sub_pipelines_over_the_same_rows() {
    let mut p = data();
    // Each sub-pipeline reads the input rows, in input order, on its own.
    assert_eq!(
        both(
            &mut p,
            "FROM t ORDER BY _id \
             |> FACET total (COUNT AS n), \
                      by_k (GROUP BY k AGG c = count(*)), \
                      top (SORT n DESC |> LIMIT 2 |> PROJECT _id), \
                      ids (PROJECT _id |> LIMIT 3)"
        ),
        concat!(
            r#"{"total":[{"n":6}],"#,
            r#""by_k":[{"c":1},{"k":null,"c":1},{"k":"a","c":2},{"k":"b","c":2}],"#,
            r#""top":[{"_id":6},{"_id":5}],"#,
            r#""ids":[{"_id":1},{"_id":2},{"_id":3}]}"#
        )
    );
    // Exactly one row, also for an empty input: what each sub-pipeline outputs for no rows.
    assert_eq!(
        both(
            &mut p,
            "FROM t WHERE n > 100 |> FACET c (COUNT AS n), rows (MATCH true), g (GROUP BY k)"
        ),
        r#"{"c":[{"n":0}],"rows":[],"g":[]}"#
    );
    // Rows that are not objects are array elements like any other.
    assert_eq!(
        both(
            &mut p,
            "FROM t SELECT VALUE n ORDER BY _id |> FACET v (LIMIT 2), c (COUNT AS n)"
        ),
        r#"{"v":[1,2],"c":[{"n":6}]}"#
    );
    // Nested FACET and UNION WITH; the FROM alias names the row inside a sub-pipeline.
    assert_eq!(
        both(
            &mut p,
            "FROM t AS r ORDER BY _id \
             |> FACET a (FACET b (MATCH r.n > 4 |> COUNT AS n) |> SET x = 1), \
                      u (LIMIT 1 |> PROJECT _id |> UNION WITH (FROM t WHERE _id = 6 SELECT _id))"
        ),
        r#"{"a":[{"b":[{"n":2}],"x":1}],"u":[{"_id":1},{"_id":6}]}"#
    );
    // The output row flows on like any row.
    assert_eq!(
        both(
            &mut p,
            "FROM t |> FACET c (COUNT AS n), s (GROUP BY k AGG s = sum(n)) \
             |> UNWIND s |> REPLACE ROOT WITH {k: s.k, s: s.s, of: c[0].n} |> MATCH s > 3"
        ),
        r#"{"s":5,"of":6} {"k":null,"s":6,"of":6}"#
    );
    for (text, code) in [
        (
            "FROM t |> FACET a (COUNT AS n), a (LIMIT 1)",
            ErrorCode::InvalidArgument,
        ),
        // Static errors of a sub-pipeline, also when no row is read.
        ("FROM t |> FACET a (LIMIT -1)", ErrorCode::InvalidArgument),
        (
            "FROM t WHERE n > 100 |> FACET a (GROUP BY k, k)",
            ErrorCode::InvalidArgument,
        ),
        (
            "FROM t |> FACET a (MATCH sum(n) > 1)",
            ErrorCode::QueryTypeError,
        ),
        (
            "FROM t |> FACET a (FACET b (COUNT AS n), b (COUNT AS n))",
            ErrorCode::InvalidArgument,
        ),
        (
            "FROM t |> FACET a (UNION WITH (FROM t OPTIONS (max_time_ms = 1)))",
            ErrorCode::InvalidArgument,
        ),
    ] {
        assert_eq!(both_err(&mut p, text), code, "{text}");
    }
    let text = "FROM t |> FACET c (COUNT AS n), big (MATCH n > 2 |> LIMIT 1)";
    assert_eq!(drain_cursor(&p.db, text, 1).len(), 1);
    assert_eq!(
        plan(&p.db, text),
        "Facet c (Count AS n), big (Filter (n > 2) |> Limit limit=1)\n  CollectionScan shop.t"
    );
}

#[test]
fn tc_agg_016_facet_memory_limit_and_spill() {
    let mut rig = SpillRig::new(51);
    // The stage holds its input rows: beyond the limit it fails, naming itself …
    let text = "FROM m |> FACET c (COUNT AS n), s (GROUP BY g AGG s = sum(_id), c = count(*))";
    let err = rig.run(text, &rig.tiny(false)).unwrap_err();
    assert_eq!(err.code(), ErrorCode::ResourceExhausted);
    assert_eq!(
        err.details().get("stage").map(String::as_str),
        Some("Facet")
    );
    // … or, with disk use, replays one file to every sub-pipeline, whose own blocking stages
    // spill too (the sort of `top`, the sort and the group of `runs`).
    for text in [
        text,
        "FROM m ORDER BY _id \
         |> FACET top (SORT f DESC, _id |> LIMIT 3 |> PROJECT _id), c (COUNT AS n), \
                         first (LIMIT 2 |> PROJECT g)",
        "FROM m |> FACET runs (SORT _id |> GROUP BY h AGG s = sum(f), a = array_agg(_id), \
                               v = var_pop(f)), \
                         nested (FACET n (COUNT AS n) |> UNWIND n)",
    ] {
        spills_with_identical_results(&mut rig, text);
    }
    // An input within the limit needs no disk, whatever the sub-pipelines output.
    let small = rig
        .run(
            "FROM m WHERE _id < 3 ORDER BY _id \
             |> FACET a (PROJECT _id), b (PROJECT _id), c (PROJECT _id)",
            &rig.tiny(false),
        )
        .unwrap();
    assert_eq!(
        text_of(small.rows),
        concat!(
            r#"{"a":[{"_id":0},{"_id":1},{"_id":2}],"b":[{"_id":0},{"_id":1},{"_id":2}],"#,
            r#""c":[{"_id":0},{"_id":1},{"_id":2}]}"#
        )
    );
}

#[test]
fn tc_agg_017_window_functions() {
    let mut p = data();
    // The rows come out in window order (here: n ascending, `null` first), each with its
    // computed fields. `lag` / `lead` give `null` where the partition has no such row.
    assert_eq!(
        both(
            &mut p,
            "FROM t |> WINDOW ORDER BY n COMPUTE rn = row_number(), prev = lag(n), next = lead(n) \
             |> PROJECT _id, rn, prev, next"
        ),
        concat!(
            r#"{"_id":4,"rn":1,"prev":null,"next":1} {"_id":1,"rn":2,"prev":null,"next":2} "#,
            r#"{"_id":2,"rn":3,"prev":1,"next":3} {"_id":3,"rn":4,"prev":2,"next":5} "#,
            r#"{"_id":5,"rn":5,"prev":3,"next":6} {"_id":6,"rn":6,"prev":5,"next":null}"#
        )
    );
    // Partitions in ascending key order (`missing`, `null`, "a", "b"), each ordered by n
    // descending; running totals and moving averages restart with the partition.
    assert_eq!(
        both(
            &mut p,
            "FROM t |> WINDOW PARTITION BY k ORDER BY n DESC \
                       COMPUTE r = rank(), d = dense_rank(), c = cumulative_sum(n), \
                               m = moving_avg(n, 2) \
             |> PROJECT _id, k, r, d, c, m"
        ),
        concat!(
            r#"{"_id":5,"r":1,"d":1,"c":5,"m":5.0} {"_id":6,"k":null,"r":1,"d":1,"c":6,"m":6.0} "#,
            r#"{"_id":2,"k":"a","r":1,"d":1,"c":2,"m":2.0} {"_id":1,"k":"a","r":2,"d":2,"c":3,"m":1.5} "#,
            r#"{"_id":3,"k":"b","r":1,"d":1,"c":3,"m":3.0} {"_id":4,"k":"b","r":2,"d":2,"c":3,"m":3.0}"#
        )
    );
    // Peers (equal ORDER BY keys) share a rank; `rank` leaves gaps, `dense_rank` does not;
    // ties are ordered by `_id`.
    assert_eq!(
        both(
            &mut p,
            "FROM t |> WINDOW ORDER BY k COMPUTE r = rank(), d = dense_rank(), rn = row_number() \
             |> PROJECT _id, r, d, rn"
        ),
        concat!(
            r#"{"_id":5,"r":1,"d":1,"rn":1} {"_id":6,"r":2,"d":2,"rn":2} "#,
            r#"{"_id":1,"r":3,"d":3,"rn":3} {"_id":2,"r":3,"d":3,"rn":4} "#,
            r#"{"_id":3,"r":5,"d":4,"rn":5} {"_id":4,"r":5,"d":4,"rn":6}"#
        )
    );
    // Without ORDER BY every row of the partition is a peer; rows are in `_id` order.
    assert_eq!(
        both(
            &mut p,
            "FROM t |> WINDOW PARTITION BY k COMPUTE rn = row_number(), r = rank(), \
                                                     d = dense_rank() \
             |> MATCH k = 'b' |> PROJECT _id, rn, r, d"
        ),
        r#"{"_id":3,"rn":1,"r":1,"d":1} {"_id":4,"rn":2,"r":1,"d":1}"#
    );
    // Offsets (0 is the current row), defaults evaluated on the current row, and a `missing`
    // value: it removes the field, unlike a row that does not exist.
    assert_eq!(
        both(
            &mut p,
            "FROM t |> WINDOW ORDER BY _id \
                       COMPUTE a = lag(_id, 2, -1), b = lead(_id, 2, _id * 10), c = lag(n, 0), \
                               d = lead(nope), e = lead(nope, 1, 'end'), f = lag(_id, 9, nope) \
             |> PROJECT _id, a, b, c, d, e, f"
        ),
        concat!(
            r#"{"_id":1,"a":-1,"b":3,"c":1} {"_id":2,"a":-1,"b":4,"c":2} "#,
            r#"{"_id":3,"a":1,"b":5,"c":3} {"_id":4,"a":2,"b":6,"c":null} "#,
            r#"{"_id":5,"a":3,"b":50,"c":5} {"_id":6,"a":4,"b":60,"c":6,"d":null,"e":"end"}"#
        )
    );
    // `cumulative_sum` / `moving_avg` are the aggregates `sum` / `avg`: non-numeric values
    // are skipped, numeric types mix as in `sum`, no value gives `null`.
    assert_eq!(
        both(
            &mut p,
            "FROM t |> WINDOW ORDER BY _id DESC \
                       COMPUTE s = cumulative_sum(x), m = moving_avg(x, 3) \
             |> PROJECT _id, s, m"
        ),
        concat!(
            r#"{"_id":6,"s":null,"m":null} {"_id":5,"s":null,"m":null} "#,
            r#"{"_id":4,"s":{"$decimal":"1.25"},"m":1.25} {"_id":3,"s":{"$decimal":"1.25"},"m":1.25} "#,
            r#"{"_id":2,"s":{"$decimal":"3.75"},"m":1.875} {"_id":1,"s":{"$decimal":"5.25"},"m":2.0}"#
        )
    );
}

#[test]
fn tc_agg_017_window_output_rows() {
    let mut p = data();
    // New fields follow those of the row in the order of the items, also when a `lead` value
    // is only known rows later or is `missing`.
    assert_eq!(
        both(
            &mut p,
            "FROM t WHERE _id < 4 |> PROJECT _id \
             |> WINDOW ORDER BY _id COMPUTE a = lead(_id, 2, nope), b = row_number(), \
                                            c = lead(_id), d = lag(_id)"
        ),
        r#"{"_id":1,"a":3,"b":1,"c":2,"d":null} {"_id":2,"b":2,"c":3,"d":1} {"_id":3,"b":3,"c":null,"d":2}"#
    );
    // A computed field replaces a field of the row; items read the input row, not each other.
    assert_eq!(
        both(
            &mut p,
            "FROM t WHERE _id < 3 \
             |> WINDOW ORDER BY _id DESC COMPUTE n = row_number(), was = lag(n) \
             |> PROJECT _id, n, was"
        ),
        r#"{"_id":2,"n":1,"was":null} {"_id":1,"n":2,"was":2}"#
    );
    // Rows that are not objects are `{}`; without `_id` and keys they stay in input order.
    assert_eq!(
        both(
            &mut p,
            "FROM t SELECT VALUE n ORDER BY _id DESC |> LIMIT 2 |> WINDOW COMPUTE rn = row_number()"
        ),
        r#"{"rn":1} {"rn":2}"#
    );
    assert_eq!(
        both(
            &mut p,
            "FROM t WHERE n > 100 |> WINDOW COMPUTE rn = row_number()"
        ),
        ""
    );
}

#[test]
fn tc_agg_017_window_errors_and_unsupported_functions() {
    let mut p = data();
    for (text, code) in [
        (
            "FROM t |> WINDOW COMPUTE a = row_number(), a = rank()",
            ErrorCode::InvalidArgument,
        ),
        // An item is exactly one call of a window function.
        (
            "FROM t |> WINDOW COMPUTE a = n + 1",
            ErrorCode::QueryTypeError,
        ),
        (
            "FROM t |> WINDOW COMPUTE a = row_number() + 1",
            ErrorCode::QueryTypeError,
        ),
        (
            "FROM t |> WINDOW COMPUTE a = sum(n)",
            ErrorCode::QueryTypeError,
        ),
        (
            "FROM t |> WINDOW COMPUTE a = upper(k)",
            ErrorCode::QueryTypeError,
        ),
        // Arguments.
        (
            "FROM t |> WINDOW COMPUTE a = row_number(1)",
            ErrorCode::QueryTypeError,
        ),
        (
            "FROM t |> WINDOW COMPUTE a = lag()",
            ErrorCode::QueryTypeError,
        ),
        (
            "FROM t |> WINDOW COMPUTE a = lag(n, 1, 2, 3)",
            ErrorCode::QueryTypeError,
        ),
        (
            "FROM t |> WINDOW COMPUTE a = lag(n, -1)",
            ErrorCode::InvalidArgument,
        ),
        (
            "FROM t |> WINDOW COMPUTE a = lead(n, 'x')",
            ErrorCode::QueryTypeError,
        ),
        (
            "FROM t |> WINDOW COMPUTE a = moving_avg(n)",
            ErrorCode::QueryTypeError,
        ),
        (
            "FROM t |> WINDOW COMPUTE a = moving_avg(n, 0)",
            ErrorCode::InvalidArgument,
        ),
        (
            "FROM t |> WINDOW COMPUTE a = cumulative_sum(n, 1)",
            ErrorCode::QueryTypeError,
        ),
        // A window function is only valid as a COMPUTE item.
        ("FROM t WHERE row_number() > 1", ErrorCode::QueryTypeError),
        ("FROM t |> SET a = lag(n)", ErrorCode::QueryTypeError),
        (
            "FROM t |> WINDOW COMPUTE a = lag(rank())",
            ErrorCode::QueryTypeError,
        ),
    ] {
        assert_eq!(both_err(&mut p, text), code, "{text}");
    }
    // The time-series window functions come with time series (PD-255).
    for function in ["rate(n)", "derivative(n)", "interpolate(n)", "gap_fill(5)"] {
        let text = format!("FROM t |> WINDOW ORDER BY n COMPUTE a = {function}");
        let err = q_err(&p.db, &text);
        assert!(is_unsupported(&err), "{text}: {err}");
        assert_eq!(
            err.details().get("milestone").map(String::as_str),
            Some("M8b"),
            "{text}"
        );
        assert!(is_unsupported(&p.reference(&text).unwrap_err()), "{text}");
    }
}

#[test]
fn tc_agg_017_window_spill_cursor_and_explain() {
    // The stage sorts its input: beyond the stage limit it fails or, with disk use, spills
    // and returns exactly the in-memory result. The pass after the sort is streaming.
    let mut rig = SpillRig::new(53);
    for text in [
        "FROM m |> WINDOW PARTITION BY g ORDER BY f DESC \
                   COMPUTE rn = row_number(), r = rank(), s = cumulative_sum(f), \
                           m = moving_avg(f, 4), p = lag(_id, 2), nx = lead(_id, 3, -1) \
         |> PROJECT _id, rn, r, s, m, p, nx",
        "FROM m |> WINDOW ORDER BY h, n COMPUTE d = dense_rank(), s = cumulative_sum(d), \
                                                 nx = lead(pad, 40) \
         |> PROJECT _id, d, s, nx",
        "FROM m ORDER BY _id |> PROJECT g, f |> WINDOW PARTITION BY g COMPUTE rn = row_number()",
    ] {
        spills_with_identical_results(&mut rig, text);
    }
    let p = data();
    let text = "FROM t |> WINDOW PARTITION BY k ORDER BY n DESC, x \
                          COMPUTE rn = row_number(), l = lead(n, 2, 0), m = moving_avg(x, 3)";
    assert_eq!(drain_cursor(&p.db, text, 2), q(&p.db, text).rows);
    assert_eq!(
        plan(&p.db, text),
        "Window partition k order n DESC, x ASC compute rn = row_number(), l = lead(n, 2, 0), \
         m = moving_avg(x, 3)\n  CollectionScan shop.t"
    );
}

#[test]
fn tc_agg_018_a_pipeline_feeds_insert() {
    let mut p = data();
    // The rows of a pipeline are written with INSERT … FROM, atomically like any statement.
    assert_eq!(
        both(
            &mut p,
            "INSERT INTO totals FROM t WHERE k IS NOT NULL \
             |> GROUP BY k AGG s = sum(n), c = count(*) |> PROJECT k AS _id, s, c"
        ),
        ""
    );
    assert_eq!(
        both(&mut p, "FROM totals ORDER BY _id"),
        r#"{"_id":"a","s":3,"c":2} {"_id":"b","s":3,"c":2}"#
    );
    assert_eq!(
        both(
            &mut p,
            "INSERT INTO totals FROM t |> BUCKET AUTO BY n INTO 2 |> PROJECT _id.max AS _id, count \
             ON CONFLICT DO NOTHING"
        ),
        ""
    );
    assert_eq!(
        both(&mut p, "FROM totals ORDER BY _id"),
        r#"{"_id":2,"count":3} {"_id":6,"count":3} {"_id":"a","s":3,"c":2} {"_id":"b","s":3,"c":2}"#
    );
}

// ---------------------------------------------------------------------------------------------
// TC-AGG-019 …: the stages that write, `OUT` and `MERGE` (lane AG4; query-language.md §7.1)

/// Runs the writing query `text` on both sides: it returns no row, and the number of
/// documents it wrote is the same.
fn writes(p: &mut Pair, text: &str) -> u64 {
    let engine = q(&p.db, text);
    assert!(engine.rows.is_empty(), "{text}: {engine:?}");
    let stmt = parse_statement(text).unwrap();
    assert!(stmt.writes(), "{text}");
    let reference = p
        .reference
        .execute(&stmt, &rustegon_query::reference::Params::new())
        .unwrap_or_else(|e| panic!("reference: {text}: {e}"));
    assert!(reference.rows.is_empty(), "{text}: {reference:?}");
    assert_eq!(
        Some(engine.affected()),
        reference.affected,
        "engine vs reference: {text}"
    );
    engine.affected()
}

#[test]
fn tc_agg_019_out_replaces_the_target_collection() {
    let mut p = data();
    // The target is created; the result has no row and counts the documents written.
    let totals = "FROM t WHERE k IS NOT NULL |> GROUP BY k AGG s = sum(n) \
                  |> PROJECT k AS _id, s |> OUT INTO totals";
    assert_eq!(writes(&mut p, totals), 2);
    let result = q(&p.db, totals);
    assert_eq!(
        (result.deleted, result.inserted, result.updated),
        (2, 2, 0),
        "a second run replaces what the first wrote"
    );
    p.reference(totals).unwrap();
    assert_eq!(
        both(&mut p, "FROM totals ORDER BY _id"),
        r#"{"_id":"a","s":3} {"_id":"b","s":3}"#
    );
    // Whatever the target held is gone, not merged.
    assert_eq!(
        writes(
            &mut p,
            "FROM t WHERE n > 4 |> PROJECT _id, n |> OUT INTO totals"
        ),
        4
    );
    assert_eq!(
        both(&mut p, "FROM totals ORDER BY _id"),
        r#"{"_id":5,"n":5} {"_id":6,"n":6}"#
    );
    // Stored documents are rows like any other: their server-maintained fields are dropped
    // and recomputed (PD-258), so a collection is copied as it is.
    assert_eq!(writes(&mut p, "FROM t |> OUT INTO copy"), 6);
    assert_eq!(
        both(&mut p, "FROM copy ORDER BY _id"),
        both(&mut p, "FROM t ORDER BY _id")
    );
    let Value::Object(copied) = &q(&p.db, "FROM copy WHERE _id = 1").rows[0] else {
        panic!("not a document");
    };
    assert!(copied.get("_rev").is_some() && copied.get("_createdAt").is_some());
    // The source may be the target: every row is read before the first write.
    assert_eq!(
        writes(&mut p, "FROM copy WHERE n >= 5 |> SORT n |> OUT INTO copy"),
        8
    );
    assert_eq!(
        both(&mut p, "FROM copy SELECT _id, n ORDER BY _id"),
        r#"{"_id":5,"n":5} {"_id":6,"n":6}"#
    );
    // No row empties the target; a target that does not exist is not created for no row.
    assert_eq!(writes(&mut p, "FROM t WHERE n > 100 |> OUT INTO copy"), 2);
    assert_eq!(both(&mut p, "FROM copy"), "");
    assert_eq!(writes(&mut p, "FROM t WHERE n > 100 |> OUT INTO never"), 0);
    assert_eq!(q_err(&p.db, "FROM never").code(), ErrorCode::NotFound);
    // An `_id` is generated for a row without one.
    assert_eq!(
        writes(&mut p, "FROM t WHERE _id = 1 |> PROJECT n |> OUT INTO gen"),
        1
    );
    assert_eq!(both(&mut p, "FROM gen SELECT n"), r#"{"n":1}"#);
    assert_eq!(q(&p.db, "FROM gen WHERE _id IS NOT NULL").rows.len(), 1);
    // A qualified target (the reference keys its collections by the written name).
    assert_eq!(
        q(&p.db, "FROM t |> COUNT AS c |> OUT INTO shop.counted").inserted,
        1
    );
    assert_eq!(
        text_of(q(&p.db, "FROM counted SELECT c").rows),
        r#"{"c":6}"#
    );
}

#[test]
fn tc_agg_019_out_is_all_or_nothing() {
    let mut p = data();
    assert_eq!(
        writes(&mut p, "FROM t |> PROJECT _id, n |> OUT INTO keep"),
        6
    );
    let before = both(&mut p, "FROM keep ORDER BY _id");
    // A row that is not an object, two rows with one `_id`: the statement fails after the
    // old documents were deleted, and the target is as before.
    assert_eq!(
        both_err(&mut p, "FROM t SELECT VALUE n |> OUT INTO keep"),
        ErrorCode::QueryTypeError
    );
    assert_eq!(
        both_err(
            &mut p,
            "FROM t WHERE k IS NOT NULL |> PROJECT k AS _id |> OUT INTO keep"
        ),
        ErrorCode::DuplicateKey
    );
    assert_eq!(both(&mut p, "FROM keep ORDER BY _id"), before);
    // Indexes and validators apply as for INSERT: a unique index rejects the new contents.
    q(&p.db, "CREATE UNIQUE INDEX keep_n ON keep (n)");
    assert_eq!(
        q_err(&p.db, "FROM t |> PROJECT _id, k AS n |> OUT INTO keep").code(),
        ErrorCode::DuplicateKey
    );
    assert_eq!(text_of(q(&p.db, "FROM keep ORDER BY _id").rows), before);
    // … and is maintained for the documents that replace the old ones.
    q(
        &p.db,
        "FROM t WHERE _id <= 2 |> PROJECT _id, n |> OUT INTO keep",
    );
    assert_eq!(
        text_of(q(&p.db, "FROM keep WHERE n = 2").rows),
        r#"{"_id":2,"n":2}"#
    );
    assert_eq!(q(&p.db, "FROM keep WHERE n = 6").rows.len(), 0);
    assert!(
        plan(&p.db, "FROM keep WHERE n = 2").contains("keep_n"),
        "the lookup above went through the index"
    );
    // The rows are held in memory within the stage limit and never spilled (RGN-5004).
    let tight = ExecOptions {
        memory_limit: 64,
        allow_disk_use: true,
        ..ExecOptions::default()
    };
    let err =
        p.db.query_with(DB, "FROM t |> OUT INTO keep", &Params::new(), &tight)
            .unwrap_err();
    assert_eq!(err.code(), ErrorCode::ResourceExhausted);
    assert_eq!(q(&p.db, "FROM keep").rows.len(), 2);
    // The statement is part of the caller's transaction: rolled back with it.
    let rolled_back = p.db.transaction(|s| {
        s.query(DB, "FROM t |> PROJECT _id |> OUT INTO keep", &Params::new())?;
        assert_eq!(
            s.query(DB, "FROM keep", &Params::new())?.rows.len(),
            6,
            "visible inside the transaction"
        );
        Err::<(), _>(rustegon_common::Error::new(
            ErrorCode::InvalidArgument,
            "give up",
        ))
    });
    assert!(rolled_back.is_err());
    assert_eq!(q(&p.db, "FROM keep").rows.len(), 2);
}

#[test]
fn tc_agg_019_out_and_merge_only_end_the_statement_pipeline() {
    let mut p = data();
    for text in [
        "FROM t |> OUT INTO t2 |> LIMIT 1",
        "FROM t |> MERGE INTO t2 ON _id |> COUNT AS c",
        "FROM t |> FACET a (OUT INTO t2)",
        "FROM t |> FACET a (MATCH n > 1 |> MERGE INTO t2 ON _id)",
        "FROM t |> UNION WITH (FROM t |> OUT INTO t2)",
        "INSERT INTO t3 FROM t |> OUT INTO t2",
    ] {
        assert_eq!(both_err(&mut p, text), ErrorCode::InvalidArgument, "{text}");
        assert!(!is_unsupported(&q_err(&p.db, text)), "{text}");
    }
    // Nothing was created or written.
    assert_eq!(q_err(&p.db, "FROM t2").code(), ErrorCode::NotFound);
    assert_eq!(q_err(&p.db, "FROM t3").code(), ErrorCode::NotFound);
    // A sub-query that writes is not a write of the statement either way.
    assert!(
        !parse_statement("FROM t |> UNION WITH (FROM t |> OUT INTO t2)")
            .unwrap()
            .writes()
    );
}

#[test]
fn tc_agg_020_merge_matches_rows_with_documents() {
    let mut p = data();
    p.load(
        "m",
        &[r#"{"_id":1,"k":"a","v":1}"#, r#"{"_id":2,"k":"b","v":2}"#],
    );
    // Defaults: a matched document is replaced, an unmatched row inserted.
    assert_eq!(
        writes(
            &mut p,
            "FROM t WHERE _id <= 3 |> PROJECT _id, n |> MERGE INTO m ON _id"
        ),
        3
    );
    assert_eq!(
        both(&mut p, "FROM m ORDER BY _id"),
        r#"{"_id":1,"n":1} {"_id":2,"n":2} {"_id":3,"n":3}"#
    );
    // UPDATE sets the row's fields on the document; DISCARD drops the unmatched rows.
    let update = "FROM t WHERE _id <= 2 OR _id = 6 |> PROJECT _id, x, n AS m \
                  |> MERGE INTO m ON _id WHEN MATCHED UPDATE WHEN NOT MATCHED DISCARD";
    let result = q(&p.db, update);
    assert_eq!((result.inserted, result.updated, result.deleted), (0, 2, 0));
    p.reference(update).unwrap();
    assert_eq!(
        both(&mut p, "FROM m ORDER BY _id"),
        r#"{"_id":1,"n":1,"x":1.5,"m":1} {"_id":2,"n":2,"x":2.5,"m":2} {"_id":3,"n":3}"#
    );
    // KEEP leaves a matched document alone; the other rows are inserted.
    assert_eq!(
        writes(
            &mut p,
            "FROM t WHERE _id >= 3 AND _id <= 4 |> PROJECT _id, k \
             |> MERGE INTO m ON _id WHEN MATCHED KEEP"
        ),
        1
    );
    assert_eq!(
        both(&mut p, "FROM m WHERE _id >= 3 ORDER BY _id"),
        r#"{"_id":3,"n":3} {"_id":4,"k":"b"}"#
    );
    // FAIL: a match is a duplicate (RGN-1005) and the statement changes nothing, the row
    // inserted before the failing one included.
    assert_eq!(
        both_err(
            &mut p,
            "FROM t WHERE _id = 4 OR _id = 5 |> SORT _id DESC |> PROJECT _id \
             |> MERGE INTO m ON _id WHEN MATCHED FAIL"
        ),
        ErrorCode::DuplicateKey
    );
    assert_eq!(both(&mut p, "FROM m |> COUNT AS c"), r#"{"c":4}"#);
    assert_eq!(
        writes(
            &mut p,
            "FROM t WHERE _id = 5 |> PROJECT _id |> MERGE INTO m ON _id WHEN MATCHED FAIL"
        ),
        1
    );
    // Another path than `_id`: the replaced document keeps its `_id`, a new one gets one.
    p.load("by_k", &[r#"{"_id":10,"k":"a","old":true}"#]);
    assert_eq!(
        writes(
            &mut p,
            "FROM t WHERE k IS NOT NULL |> GROUP BY k AGG s = sum(n) |> MERGE INTO by_k ON k"
        ),
        2
    );
    assert_eq!(
        both(&mut p, "FROM by_k WHERE k = 'a'"),
        r#"{"_id":10,"k":"a","s":3}"#
    );
    assert_eq!(
        both(&mut p, "FROM by_k SELECT k, s ORDER BY k"),
        r#"{"k":"a","s":3} {"k":"b","s":3}"#
    );
    // A row sees what the rows before it wrote: the second row matches the first one's.
    assert_eq!(
        writes(
            &mut p,
            "FROM t WHERE k = 'a' |> SORT _id |> PROJECT k, n |> MERGE INTO seen ON k"
        ),
        2
    );
    assert_eq!(both(&mut p, "FROM seen SELECT k, n"), r#"{"k":"a","n":2}"#);
    // The source may be the target, and stored documents are rows (PD-258).
    assert_eq!(
        writes(
            &mut p,
            "FROM t WHERE _id = 1 |> SET n = 100 |> MERGE INTO t ON _id WHEN MATCHED UPDATE"
        ),
        1
    );
    assert_eq!(
        both(&mut p, "FROM t WHERE _id = 1 SELECT _id, k, n"),
        r#"{"_id":1,"k":"a","n":100}"#
    );
}

#[test]
fn tc_agg_020_merge_errors_change_nothing() {
    let mut p = data();
    p.load("dup", &[r#"{"_id":1,"k":"a"}"#, r#"{"_id":2,"k":"a"}"#]);
    p.load("one", &[r#"{"_id":1,"k":"a"}"#]);
    let before = (
        both(&mut p, "FROM dup ORDER BY _id"),
        both(&mut p, "FROM one ORDER BY _id"),
    );
    for (text, expected) in [
        // An ON field `missing` or `null` in a row (as UPSERT … ON, §4.3), after rows that
        // were kept and inserted …
        (
            "FROM t |> SORT _id |> PROJECT k, n |> MERGE INTO one ON k WHEN MATCHED KEEP",
            ErrorCode::InvalidArgument,
        ),
        // … also while the target does not exist yet.
        (
            "FROM t WHERE _id = 5 |> PROJECT k, n |> MERGE INTO fresh ON k",
            ErrorCode::InvalidArgument,
        ),
        // Several documents match one row.
        (
            "FROM t WHERE _id = 1 |> PROJECT k |> MERGE INTO dup ON k",
            ErrorCode::InvalidArgument,
        ),
        // `_id` is immutable: a row matched on another path cannot change it.
        (
            "FROM t WHERE _id = 2 |> PROJECT _id, k |> MERGE INTO one ON k",
            ErrorCode::InvalidArgument,
        ),
        (
            "FROM t WHERE _id = 2 |> PROJECT _id, k |> MERGE INTO one ON k WHEN MATCHED UPDATE",
            ErrorCode::InvalidArgument,
        ),
        // A row that is not an object.
        (
            "FROM t SELECT VALUE k |> MERGE INTO dup ON k",
            ErrorCode::QueryTypeError,
        ),
        // A computed ON path.
        (
            "FROM t |> MERGE INTO dup ON tags[n]",
            ErrorCode::QueryTypeError,
        ),
    ] {
        assert_eq!(both_err(&mut p, text), expected, "{text}");
    }
    let after = (
        both(&mut p, "FROM dup ORDER BY _id"),
        both(&mut p, "FROM one ORDER BY _id"),
    );
    assert_eq!(after, before);
    assert_eq!(q_err(&p.db, "FROM fresh").code(), ErrorCode::NotFound);
}

/// TC-AGG-021: a result beyond the transaction limits (transactions.md §9: 64 MiB of writes)
/// is `RGN-2004` and nothing changes — neither the old documents nor a created target.
#[test]
fn tc_agg_021_out_beyond_the_transaction_limits_changes_nothing() {
    let p = data();
    q(&p.db, "FROM t |> PROJECT _id, n |> OUT INTO small");
    // Five 14 MiB documents: each fits a document and a transaction, together they do not.
    let pad = "x".repeat(14 << 20);
    for id in 0..5 {
        let mut d = Document::new();
        d.insert("_id", Value::Int64(id));
        d.insert("pad", Value::String(pad.clone()));
        p.db.query(
            DB,
            "INSERT INTO big VALUE $d",
            &Params::new().with("d", Value::Object(d)),
        )
        .unwrap();
    }
    for text in [
        "FROM big |> OUT INTO small",
        "FROM big |> OUT INTO created",
        "FROM big |> MERGE INTO small ON _id",
    ] {
        assert_eq!(
            q_err(&p.db, text).code(),
            ErrorCode::TransactionTooLarge,
            "{text}"
        );
    }
    assert_eq!(
        text_of(q(&p.db, "FROM small SELECT _id, n ORDER BY _id").rows),
        text_of(q(&p.db, "FROM t SELECT _id, n ORDER BY _id").rows)
    );
    assert_eq!(q_err(&p.db, "FROM created").code(), ErrorCode::NotFound);
    // Within the limits the same statement works.
    assert_eq!(
        q(&p.db, "FROM big WHERE _id < 2 |> OUT INTO small").inserted,
        2
    );
}

#[test]
fn tc_agg_022_writing_query_cursor_and_explain() {
    let p = data();
    let out = "FROM t WHERE n > 1 |> PROJECT _id, n |> OUT INTO target";
    let merge = "FROM t WHERE n > 1 |> PROJECT _id, n |> MERGE INTO target ON _id";
    // A cursor pages through rows: a statement that writes has none (RGN-1001), and is
    // refused before anything runs.
    for text in [out, merge] {
        let err =
            p.db.open_cursor(DB, text, &Params::new(), &CursorOptions::default())
                .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument, "{text}");
    }
    // EXPLAIN shows the write above the plan of the rows; ANALYZE runs it and rolls it back.
    for (text, statement, op) in [(out, "out", "Out"), (merge, "merge", "Merge")] {
        for analyze in [false, true] {
            let explain = if analyze {
                "EXPLAIN ANALYZE"
            } else {
                "EXPLAIN"
            };
            let explained = q(&p.db, &format!("{explain} {text}"));
            let Value::Object(d) = &explained.rows[0] else {
                panic!("{explained:?}");
            };
            assert_eq!(d.get("statement"), Some(&Value::String(statement.into())));
            let Some(Value::Object(root)) = d.get("plan") else {
                panic!("{d:?}");
            };
            assert_eq!(root.get("op"), Some(&Value::String(op.into())));
            assert_eq!(
                root.get("detail"),
                Some(&Value::String("shop.target".into()))
            );
            let Some(Value::Array(children)) = root.get("children") else {
                panic!("{root:?}");
            };
            let Some(Value::Object(child)) = children.first() else {
                panic!("{root:?}");
            };
            assert_eq!(child.get("op"), Some(&Value::String("Project".into())));
            if analyze {
                assert_eq!(root.get("actual_rows"), Some(&Value::Int64(4)));
                let Some(Value::Object(execution)) = d.get("execution") else {
                    panic!("{d:?}");
                };
                assert_eq!(execution.get("rows"), Some(&Value::Int64(0)));
                assert_eq!(execution.get("affected"), Some(&Value::Int64(4)));
            }
            assert_eq!(explained.affected(), 0);
            assert_eq!(q_err(&p.db, "FROM target").code(), ErrorCode::NotFound);
        }
    }
    assert_eq!(
        plan(&p.db, out),
        "Project _id AS _id, n AS n\n  Filter (n > 1)\n    CollectionScan shop.t"
    );
    // … also over a target that exists: its documents stay.
    q(&p.db, out);
    q(&p.db, "EXPLAIN ANALYZE FROM t |> OUT INTO target");
    assert_eq!(q(&p.db, "FROM target").rows.len(), 4);
    assert_eq!(
        text_of(q(&p.db, "FROM target WHERE _id = 2").rows),
        r#"{"_id":2,"n":2}"#
    );
}

// ---------------------------------------------------------------------------------------------
// Approximate aggregates (query-language.md §7.2, DEC-029; TC-AGG-009)

/// A small deterministic generator for the sketch tests (xorshift64*).
struct Xs(u64);

impl Xs {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// The single row of `text` as a document, identical on both sides.
fn one_row(p: &mut Pair, text: &str) -> Document {
    let rows = q(&p.db, text).rows;
    let reference = p.reference(text).unwrap();
    assert_eq!(
        exact(&rows),
        exact(&reference),
        "engine vs reference: {text}"
    );
    match rows.as_slice() {
        [Value::Object(d)] => d.clone(),
        other => panic!("{text}: {other:?}"),
    }
}

fn float_of(d: &Document, name: &str) -> f64 {
    match d.get(name) {
        Some(Value::Float64(f)) => *f,
        other => panic!("{name}: {other:?}"),
    }
}

fn int_of(d: &Document, name: &str) -> i64 {
    match d.get(name) {
        Some(Value::Int64(i)) => *i,
        other => panic!("{name}: {other:?}"),
    }
}

#[test]
fn tc_agg_009_approximate_aggregates_golden() {
    let mut p = data();
    // n: 1, 2, 3, null, 5, 6; x: 1.5, 2.5, 1.25m, "str" (skipped by percentile).
    assert_eq!(
        both(
            &mut p,
            "FROM t SELECT count_distinct_approx(n) AS d, percentile(n, 0) AS p0, \
             percentile(n, 1) AS p1, percentile(x, 0.5) AS px, top_k(k, 2) AS tk"
        ),
        r#"{"d":5,"p0":1.0078125,"p1":6.03125,"px":1.5078125,"tk":[{"value":"a","count":2},{"value":"b","count":2}]}"#
    );
    // Groups; the same aggregate with another parameter is another aggregate.
    assert_eq!(
        both(
            &mut p,
            "FROM t WHERE k IN ['a', 'b'] |> GROUP BY k AGG a = percentile(n, 0), b = percentile(n, 1), \
             c = top_k(n, 1), d = count_distinct_approx(tags)"
        ),
        r#"{"k":"a","a":1.0078125,"b":2.015625,"c":[{"value":1,"count":1}],"d":2} {"k":"b","a":3.015625,"b":3.015625,"c":[{"value":3,"count":1}],"d":1}"#
    );
    // Empty input (implicit group): 0, null, [].
    assert_eq!(
        both(
            &mut p,
            "FROM t WHERE _id < 0 SELECT count_distinct_approx(n) AS d, percentile(n, 0.5) AS p, \
             top_k(n, 3) AS t"
        ),
        r#"{"d":0,"p":null,"t":[]}"#
    );
    // Only missing / null / non-numeric values.
    assert_eq!(
        both(
            &mut p,
            "FROM t SELECT count_distinct_approx(nope) AS d, percentile(k, 0.5) AS p, \
             top_k(nope, 3) AS t"
        ),
        r#"{"d":0,"p":null,"t":[]}"#
    );
    // A folded constant as `k`, a decimal as `p`.
    assert_eq!(
        both(
            &mut p,
            "FROM t SELECT percentile(n, 0.5m) AS p, top_k(n, 1 + 1) AS t"
        ),
        r#"{"p":3.015625,"t":[{"value":1,"count":1},{"value":2,"count":1}]}"#
    );

    let mut eq = Pair::new(32);
    eq.load(
        "e",
        &[
            r#"{"_id":1,"v":1}"#,
            r#"{"_id":2,"v":1.0}"#,
            r#"{"_id":3,"v":{"$decimal":"1.00"}}"#,
            r#"{"_id":4,"v":0}"#,
            r#"{"_id":5,"v":-0.0}"#,
            r#"{"_id":6,"v":{"$decimal":"0E+10"}}"#,
            r#"{"_id":7,"v":{"$float":"NaN"}}"#,
            r#"{"_id":8,"v":{"$float":"NaN"}}"#,
            r#"{"_id":9,"v":{"$float":"-Infinity"}}"#,
            r#"{"_id":10,"v":{"$float":"Infinity"}}"#,
            r#"{"_id":11,"v":{"$decimal":"1E+6144"}}"#,
            r#"{"_id":12,"v":{"$decimal":"10.0E+6143"}}"#,
            r#"{"_id":13,"v":[1, 1.0]}"#,
            r#"{"_id":14,"v":[1, 1]}"#,
            r#"{"_id":15,"v":null}"#,
        ],
    );
    // Values equal in §2.1 hash alike: on so few values the estimate is the exact count.
    let d = one_row(
        &mut eq,
        "FROM e SELECT count_distinct_approx(v) AS a, count_distinct(v) AS c",
    );
    assert_eq!(int_of(&d, "a"), int_of(&d, "c"));
    assert_eq!(int_of(&d, "c"), 7);
    // NaN is skipped by percentile; ±∞ are exact; zeros give 0.0.
    let d = one_row(
        &mut eq,
        "FROM e WHERE _id < 11 SELECT percentile(v, 0) AS lo, percentile(v, 1) AS hi, \
         percentile(v, 0.5) AS mid",
    );
    assert_eq!(float_of(&d, "lo"), f64::NEG_INFINITY);
    assert_eq!(float_of(&d, "hi"), f64::INFINITY);
    // Sorted: -inf, -0, 0, 0, 1, 1, 1, inf (8 values): rank ⌊0.5·7⌋ = 3 is a zero.
    assert_eq!(float_of(&d, "mid").to_bits(), 0);
    // top_k: counts across the equal representations, representative as for group keys.
    assert_eq!(
        both(&mut eq, "FROM e WHERE _id <= 8 SELECT top_k(v, 3) AS t"),
        r#"{"t":[{"value":{"$decimal":"0E+10"},"count":3},{"value":{"$decimal":"1.00"},"count":3},{"value":{"$float":"NaN"},"count":2}]}"#
    );
    assert_eq!(
        both(&mut eq, "FROM e WHERE _id >= 13 SELECT top_k(v, 5) AS t"),
        r#"{"t":[{"value":[1,1.0],"count":2}]}"#
    );
}

#[test]
fn tc_agg_009_approximate_aggregate_argument_errors() {
    let mut p = data();
    for text in [
        "FROM t SELECT percentile(n) AS p",
        "FROM t SELECT percentile(n, 0.5, 1) AS p",
        "FROM t SELECT percentile(n, 'a') AS p",
        "FROM t SELECT percentile(n, null) AS p",
        "FROM t SELECT percentile(n, n) AS p",
        "FROM t SELECT top_k(n) AS t",
        "FROM t SELECT top_k(n, 1.5) AS t",
        "FROM t SELECT top_k(n, n) AS t",
        "FROM t SELECT count_distinct_approx(n, 1) AS d",
        "FROM t SELECT count_distinct_approx(*) AS d",
        "FROM t SELECT percentile(*, 0.5) AS d",
    ] {
        assert_eq!(both_err(&mut p, text), ErrorCode::QueryTypeError, "{text}");
    }
    for text in [
        "FROM t SELECT percentile(n, 1.5) AS p",
        "FROM t SELECT percentile(n, -0.1) AS p",
        "FROM t SELECT top_k(n, 0) AS t",
        "FROM t SELECT top_k(n, -2) AS t",
    ] {
        assert_eq!(both_err(&mut p, text), ErrorCode::InvalidArgument, "{text}");
    }
    // Outside a grouped context: an aggregate without a scalar form.
    assert_eq!(
        both_err(&mut p, "FROM t WHERE top_k(n, 1) = [] SELECT n"),
        ErrorCode::QueryTypeError
    );
}

/// `n` documents `{_id, g, v, f}`: `v` integers with repetitions, `f` floats of both signs over
/// many magnitudes; the `_id`s (the scan order) are a permutation drawn from `order`.
fn sketch_docs(n: u64, order: u64) -> Vec<String> {
    let mut rng = Xs(0x9E37_79B9_7F4A_7C15);
    let mut docs: Vec<String> = (0..n)
        .map(|i| {
            let v = rng.below(n / 2 + 1);
            let mantissa = f64::from(u32::try_from(rng.below(1_000_000)).unwrap()) / 1e5;
            let exponent = i32::try_from(rng.below(13)).unwrap() - 6;
            let sign = if rng.below(4) == 0 { -1.0 } else { 1.0 };
            let f = sign * mantissa * 10f64.powi(exponent);
            format!(r#""g":{},"v":{v},"f":{f:e}"#, i % 3)
        })
        .collect();
    let mut shuffle = Xs(order.wrapping_mul(0x1234_5678_9ABC_DEF1) | 1);
    for i in (1..docs.len()).rev() {
        let j = usize::try_from(shuffle.below(i as u64 + 1)).unwrap();
        docs.swap(i, j);
    }
    docs.into_iter()
        .enumerate()
        .map(|(id, body)| format!(r#"{{"_id":{id},{body}}}"#))
        .collect()
}

fn sketch_pair(seed: u64, order: u64) -> Pair {
    let mut p = Pair::new(seed);
    let docs = sketch_docs(4000, order);
    p.load("s", &docs.iter().map(String::as_str).collect::<Vec<_>>());
    p
}

const SKETCHES: &str = "FROM s |> GROUP BY g AGG d = count_distinct_approx(v), \
     dv = count_distinct_approx(f), p0 = percentile(f, 0), p1 = percentile(f, 0.01), \
     p25 = percentile(f, 0.25), p50 = percentile(f, 0.5), p90 = percentile(v, 0.9), \
     p99 = percentile(f, 0.99), p100 = percentile(f, 1), t = top_k(v, 4)";

// Test arithmetic on small counts and generated floats.
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
#[test]
fn tc_agg_009_approximate_aggregates_are_order_free_and_within_bounds() {
    let mut a = sketch_pair(33, 1);
    let first = q(&a.db, SKETCHES).rows;
    assert_eq!(exact(&first), exact(&a.reference(SKETCHES).unwrap()));
    // The same multiset in other input orders: the same bits.
    for order in [2, 3] {
        let b = sketch_pair(33 + order, order);
        assert_eq!(
            exact(&q(&b.db, SKETCHES).rows),
            exact(&first),
            "order {order}"
        );
    }
    // Against exact answers.
    let exact_rows = q(
        &a.db,
        "FROM s |> GROUP BY g AGG d = count_distinct(v), dv = count_distinct(f), \
         fs = array_agg(f), vs = array_agg(v)",
    )
    .rows;
    let sigma = 1.04 / 64.0;
    assert_eq!(first.len(), 3);
    for (row, want) in first.iter().zip(&exact_rows) {
        let (Value::Object(row), Value::Object(want)) = (row, want) else {
            panic!("{row:?}");
        };
        for name in ["d", "dv"] {
            let (est, truth) = (int_of(row, name) as f64, int_of(want, name) as f64);
            assert!(
                (est - truth).abs() <= 3.0 * sigma * truth,
                "{name}: {est} vs {truth}"
            );
        }
        let sorted = |name: &str| {
            let Some(Value::Array(items)) = want.get(name) else {
                panic!("{name}")
            };
            let mut xs: Vec<f64> = items
                .iter()
                .map(|v| match v {
                    Value::Float64(f) => *f,
                    Value::Int64(i) => *i as f64,
                    other => panic!("{other:?}"),
                })
                .collect();
            xs.sort_by(f64::total_cmp);
            xs
        };
        let (fs, vs) = (sorted("fs"), sorted("vs"));
        for (name, p, xs) in [
            ("p0", 0.0, &fs),
            ("p1", 0.01, &fs),
            ("p25", 0.25, &fs),
            ("p50", 0.5, &fs),
            ("p90", 0.9, &vs),
            ("p99", 0.99, &fs),
            ("p100", 1.0, &fs),
        ] {
            let y = xs[(p * (xs.len() - 1) as f64).floor() as usize];
            let got = float_of(row, name);
            assert!((got - y).abs() <= y.abs() / 128.0, "{name}: {got} vs {y}");
        }
        // top_k is exact: the four largest counts of v, ties by value.
        let mut counts: Vec<(i64, i64)> = Vec::new();
        for v in &vs {
            let v = *v as i64;
            match counts.iter_mut().find(|(x, _)| *x == v) {
                Some((_, c)) => *c += 1,
                None => counts.push((v, 1)),
            }
        }
        counts.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let want_top: Vec<String> = counts
            .iter()
            .take(4)
            .map(|(v, c)| format!(r#"{{"value":{v},"count":{c}}}"#))
            .collect();
        assert_eq!(
            js(row.get("t").unwrap()),
            format!("[{}]", want_top.join(","))
        );
    }
}

#[test]
fn tc_agg_009_approximate_aggregates_spill_with_identical_results() {
    let mut rig = SpillRig::new(47);
    for text in [
        "FROM m |> GROUP BY g AGG d = count_distinct_approx(h), dp = count_distinct_approx(pad), \
         p = percentile(f, 0.5), q = percentile(d, 0.9), r = percentile(n, 0), \
         t = top_k(tags, 2), u = top_k(n, 3), c = count(*)",
        "FROM m |> GROUP BY h AGG d = count_distinct_approx(f), p = percentile(f, 0.75), \
         t = top_k(g, 1)",
        "FROM m |> BUCKET AUTO BY f INTO 3 AGG d = count_distinct_approx(g), \
         p = percentile(f, 0.1), t = top_k(n, 2)",
    ] {
        spills_with_identical_results(&mut rig, text);
    }
}
