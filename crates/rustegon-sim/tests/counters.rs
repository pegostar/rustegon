// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Document counters (M8a, FR-CNT-001, AC-CNT-001; data-model.md §10, PD-282): commutative
//! increments without conflicts, i128 sums with `RGN-1009` at read, lifetime tied to the
//! document, and the document span staying a span of documents for every scan.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{path::Path, sync::Arc, thread};

use rustegon_catalog::DatabaseOptions;
use rustegon_common::ErrorCode;
use rustegon_doc::{Document, Value};
use rustegon_engine::{TxnOptions, embedded::EmbeddedDb};
use rustegon_query::{Params, stats::StatsConfig};
use rustegon_sim::{SimFileSystem, workload::rng::SimRng};
use rustegon_sim_api::SystemClock;

const DB: &str = "shop";

fn open(seed: u64) -> EmbeddedDb {
    let db = EmbeddedDb::open(
        Arc::new(SimFileSystem::new()),
        Path::new("/store"),
        Arc::new(SystemClock::new()),
        Arc::new(SimRng::new(seed)),
    )
    .unwrap();
    db.create_database(DB, &DatabaseOptions::default()).unwrap();
    db
}

fn doc(id: i64) -> Document {
    let mut d = Document::new();
    d.insert("_id", Value::Int64(id));
    d.insert("k", Value::Int64(id));
    d
}

fn counter(db: &EmbeddedDb, id: i64, name: &str) -> Option<i64> {
    db.get_counters(DB, "p", &Value::Int64(id), &[name])
        .unwrap()[0]
        .1
}

/// A scale knob of AC-CNT-001 from the environment (test-only), `default` when unset.
fn scale(name: &str, default: i64) -> i64 {
    std::env::var(name).map_or(default, |v| {
        v.parse()
            .unwrap_or_else(|e| panic!("{name}={v:?} is not a number: {e}"))
    })
}

/// AC-CNT-001: the final value is exact and no transaction aborted or retried. The suite runs
/// 16 clients × 250 increments; the acceptance size (64 × 10⁴) is
/// `RGN_CNT_001_CLIENTS=64 RGN_CNT_001_INCREMENTS=10000` (docs/testing/chaos-testing.md §6).
#[test]
fn tc_cnt_001_concurrent_increments_are_exact_without_aborts() {
    let db = Arc::new(open(1));
    db.insert(DB, "p", &doc(1)).unwrap();
    let before = db.txn_stats();
    let (clients, per_client, delta) = (
        scale("RGN_CNT_001_CLIENTS", 16),
        scale("RGN_CNT_001_INCREMENTS", 250),
        3,
    );
    let workers: Vec<_> = (0..clients)
        .map(|_| {
            let db = Arc::clone(&db);
            thread::spawn(move || {
                for _ in 0..per_client {
                    db.increment_counter(DB, "p", &Value::Int64(1), "views", delta)
                        .unwrap();
                }
            })
        })
        .collect();
    for w in workers {
        w.join().unwrap();
    }
    let after = db.txn_stats();
    // The scale in the output (`--no-capture`) is the evidence of an acceptance run.
    eprintln!("AC-CNT-001: {clients} clients x {per_client} increments done");
    assert_eq!(counter(&db, 1, "views"), Some(clients * per_client * delta));
    assert_eq!(after.aborts, before.aborts, "increments aborted");
    assert_eq!(after.restarts, before.restarts, "increments restarted");
    assert_eq!(
        after.commits - before.commits,
        u64::try_from(clients * per_client).unwrap()
    );
}

/// Increments inside one transaction see their own operands; deleting a counter restarts it.
#[test]
fn tc_cnt_004_get_list_delete_and_negative_deltas() {
    let db = open(4);
    db.insert(DB, "p", &doc(1)).unwrap();
    let id = Value::Int64(1);
    db.increment_counter(DB, "p", &id, "likes", 5).unwrap();
    db.increment_counter(DB, "p", &id, "likes", -7).unwrap();
    db.increment_counter(DB, "p", &id, "views", 1).unwrap();
    assert_eq!(counter(&db, 1, "likes"), Some(-2));
    assert_eq!(counter(&db, 1, "never"), None);
    assert_eq!(
        db.get_counters(DB, "p", &id, &[]).unwrap(),
        vec![
            ("likes".to_owned(), Some(-2)),
            ("views".to_owned(), Some(1))
        ]
    );
    assert!(db.delete_counter(DB, "p", &id, "likes").unwrap());
    assert!(!db.delete_counter(DB, "p", &id, "likes").unwrap());
    assert_eq!(counter(&db, 1, "likes"), None);
    db.increment_counter(DB, "p", &id, "likes", 2).unwrap();
    assert_eq!(counter(&db, 1, "likes"), Some(2));
    // Counters do not show in the document, and a replace keeps them.
    let stored = db.get(DB, "p", &id).unwrap().unwrap();
    assert!(stored.get("likes").is_none());
    db.replace(DB, "p", &id, &Document::new()).unwrap();
    assert_eq!(counter(&db, 1, "views"), Some(1));
    // A missing document or collection, an empty name.
    let missing = Value::Int64(9);
    for err in [
        db.increment_counter(DB, "p", &missing, "x", 1).unwrap_err(),
        db.increment_counter(DB, "nope", &id, "x", 1).unwrap_err(),
        db.get_counters(DB, "p", &missing, &[]).unwrap_err(),
    ] {
        assert_eq!(err.code(), ErrorCode::NotFound, "{err}");
    }
    assert_eq!(
        db.increment_counter(DB, "p", &id, "", 1)
            .unwrap_err()
            .code(),
        ErrorCode::InvalidArgument
    );
}

/// ADR-022: increments past i64 never fail; the read reports `RGN-1009` until the value is
/// back in range, then the exact value.
#[test]
fn tc_cnt_002_overflow_is_reported_at_read() {
    let db = open(2);
    db.insert(DB, "p", &doc(1)).unwrap();
    let id = Value::Int64(1);
    db.increment_counter(DB, "p", &id, "c", i64::MAX).unwrap();
    db.increment_counter(DB, "p", &id, "c", 10).unwrap();
    let err = db.get_counters(DB, "p", &id, &["c"]).unwrap_err();
    assert_eq!(err.code(), ErrorCode::CounterOverflow, "{err}");
    db.increment_counter(DB, "p", &id, "c", -20).unwrap();
    assert_eq!(counter(&db, 1, "c"), Some(i64::MAX - 10));
    // Flushed and compacted: operands merge in storage, same value.
    db.flush().unwrap();
    while db.compact_once().unwrap() {}
    assert_eq!(counter(&db, 1, "c"), Some(i64::MAX - 10));
    // An overflowing counter can still be deleted.
    db.increment_counter(DB, "p", &id, "c", 100).unwrap();
    assert!(db.delete_counter(DB, "p", &id, "c").unwrap());
}

/// Deleting the document deletes its counters (data-model.md §10); scans of the document span
/// (queries, index builds, statistics) never see counter keys.
#[test]
fn tc_cnt_003_counters_live_and_die_with_the_document() {
    let db = open(3);
    for i in 0..20 {
        db.insert(DB, "p", &doc(i)).unwrap();
        db.increment_counter(DB, "p", &Value::Int64(i), "views", i)
            .unwrap();
        db.increment_counter(DB, "p", &Value::Int64(i), "likes", 1)
            .unwrap();
    }
    let rows = db
        .query(DB, "FROM p WHERE k >= 0", &Params::new())
        .unwrap()
        .rows;
    assert_eq!(rows.len(), 20);
    db.query(DB, "CREATE INDEX ix_k ON p (k)", &Params::new())
        .unwrap();
    db.analyze(DB, "p", &StatsConfig::default()).unwrap();
    assert_eq!(
        db.query(DB, "FROM p WHERE k = 7", &Params::new())
            .unwrap()
            .rows
            .len(),
        1
    );
    db.delete(DB, "p", &Value::Int64(7)).unwrap();
    // The same `_id` again: no counter survives the delete.
    db.insert(DB, "p", &doc(7)).unwrap();
    assert_eq!(
        db.get_counters(DB, "p", &Value::Int64(7), &[]).unwrap(),
        vec![]
    );
    assert_eq!(counter(&db, 8, "views"), Some(8));
    let deleted = db
        .query(DB, "DELETE FROM p WHERE k < 5", &Params::new())
        .unwrap();
    assert_eq!(deleted.deleted, 5);
    assert_eq!(
        db.query(DB, "FROM p", &Params::new()).unwrap().rows.len(),
        15
    );
}

/// The RGQL surface (data-model §10, PD-282): `INCREMENT COUNTER … BY` and
/// `GET COUNTERS [(…)] FROM …`, in implicit and explicit transactions, with parameters.
#[test]
fn fr_cnt_001_rgql_increment_and_get_counters() {
    let db = open(6);
    db.insert(DB, "p", &doc(1)).unwrap();
    let q = |text: &str, params: &Params| db.query(DB, text, params);
    let none = Params::new();
    let r = q("INCREMENT COUNTER views ON p WHERE _id = 1 BY 3", &none).unwrap();
    assert_eq!(r.rows, Vec::<Value>::new());
    assert_eq!(r.affected(), 0, "no document is written");
    let params = Params::new()
        .with("id", Value::Int64(1))
        .with("d", Value::Int64(-5));
    q(
        "INCREMENT COUNTER likes ON shop.p WHERE _id = $id BY $d",
        &params,
    )
    .unwrap();
    assert_eq!(counter(&db, 1, "views"), Some(3));
    let row = |name: &str, value: Value| {
        let mut d = Document::new();
        d.insert("name", Value::String(name.to_owned()));
        d.insert("value", value);
        Value::Object(d)
    };
    assert_eq!(
        q("GET COUNTERS (views, nope) FROM p WHERE _id = 1", &none)
            .unwrap()
            .rows,
        vec![row("views", Value::Int64(3)), row("nope", Value::Null)]
    );
    assert_eq!(
        q("GET COUNTERS FROM p WHERE _id = 1", &none).unwrap().rows,
        vec![
            row("likes", Value::Int64(-5)),
            row("views", Value::Int64(3))
        ]
    );
    // In an explicit transaction the increment is visible to the transaction's own read.
    let seen = db
        .transaction(|s| {
            s.query(
                DB,
                "INCREMENT COUNTER views ON p WHERE _id = 1 BY 10",
                &none,
            )?;
            s.query(DB, "GET COUNTERS (views) FROM p WHERE _id = 1", &none)
        })
        .unwrap();
    assert_eq!(seen.rows, vec![row("views", Value::Int64(13))]);
    // Errors: missing document, non-integer delta.
    for (text, code) in [
        (
            "INCREMENT COUNTER v ON p WHERE _id = 9 BY 1",
            ErrorCode::NotFound,
        ),
        ("GET COUNTERS FROM p WHERE _id = 9", ErrorCode::NotFound),
        (
            "INCREMENT COUNTER v ON p WHERE _id = 1 BY 1.5",
            ErrorCode::QueryTypeError,
        ),
    ] {
        assert_eq!(q(text, &none).unwrap_err().code(), code, "{text}");
    }
}

/// `DELETE COUNTER name ON c WHERE _id = x` (PD-320): removes one counter (a later increment
/// restarts at 0), writes no document, needs the document, and an absent counter is no error.
#[test]
fn fr_cnt_001_rgql_delete_counter() {
    let db = open(7);
    db.insert(DB, "p", &doc(1)).unwrap();
    let none = Params::new();
    let q = |text: &str| db.query(DB, text, &none);
    q("INCREMENT COUNTER views ON p WHERE _id = 1 BY 5").unwrap();
    q("INCREMENT COUNTER likes ON p WHERE _id = 1 BY 2").unwrap();
    let r = q("DELETE COUNTER views ON p WHERE _id = 1").unwrap();
    assert_eq!(r.rows, Vec::<Value>::new());
    assert_eq!(r.affected(), 0, "no document is written");
    assert_eq!(counter(&db, 1, "views"), None);
    assert_eq!(counter(&db, 1, "likes"), Some(2));
    q("DELETE COUNTER views ON p WHERE _id = 1").unwrap();
    q("INCREMENT COUNTER views ON p WHERE _id = 1 BY 1").unwrap();
    assert_eq!(counter(&db, 1, "views"), Some(1));
    // Inside a transaction: delete then increment = reset to the increment.
    db.transaction(|s| {
        s.query(DB, "DELETE COUNTER likes ON p WHERE _id = 1", &none)?;
        s.query(DB, "INCREMENT COUNTER likes ON p WHERE _id = 1 BY 7", &none)
    })
    .unwrap();
    assert_eq!(counter(&db, 1, "likes"), Some(7));
    assert_eq!(
        q("DELETE COUNTER views ON p WHERE _id = 9")
            .unwrap_err()
            .code(),
        ErrorCode::NotFound
    );
}

/// Several writes of one counter in one transaction add up (PD-322): increment + increment,
/// delete + increment (a reset), increment + delete, and a savepoint rolled back.
#[test]
fn tc_cnt_004_writes_of_one_counter_in_one_transaction_add_up() {
    let db = Arc::new(open(9));
    db.insert(DB, "p", &doc(1)).unwrap();
    let none = Params::new();
    db.query(DB, "INCREMENT COUNTER c ON p WHERE _id = 1 BY 100", &none)
        .unwrap();
    let run = |stmts: &[&str]| {
        let txn = db.begin(&TxnOptions::default());
        for text in stmts {
            txn.query(DB, *text, &none).unwrap();
        }
        txn.commit().unwrap();
        counter(&db, 1, "c")
    };
    let inc = |n: i64| format!("INCREMENT COUNTER c ON p WHERE _id = 1 BY {n}");
    let (i1, i2, i5) = (inc(1), inc(2), inc(5));
    let del = "DELETE COUNTER c ON p WHERE _id = 1";
    assert_eq!(run(&[&i1, &i2]), Some(103));
    assert_eq!(run(&[del, &i5, &i1]), Some(6));
    assert_eq!(run(&[&i1, del]), None);
    assert_eq!(run(&[del, &i2]), Some(2));
    assert_eq!(
        run(&[&i1, "SAVEPOINT s", &i5, "ROLLBACK TO SAVEPOINT s", &i2]),
        Some(5)
    );
}

/// `counter(name)` in the `SELECT` list (data-model §10, PD-321): the engine (plain execution
/// and cursors) and the reference interpreter agree on values and on the binding errors.
#[test]
fn fr_cnt_001_counter_projection_matches_the_reference() {
    use rustegon_engine::embedded::CursorOptions;
    use rustegon_query::{
        parse_statement,
        reference::{Params as RefParams, Reference},
    };

    let db = open(8);
    let mut reference = Reference::new();
    let docs: Vec<Document> = (1..=4).map(doc).collect();
    for d in &docs {
        db.insert(DB, "p", d).unwrap();
    }
    reference.load("p", docs);
    for (id, name, value) in [(1, "views", 10), (1, "likes", -3), (3, "views", 7)] {
        db.increment_counter(DB, "p", &Value::Int64(id), name, value)
            .unwrap();
        reference.set_counter("p", Value::Int64(id), name, value);
    }
    let params = Params::new().with("n", Value::String("views".into()));
    let ref_params: RefParams = [("n".to_owned(), Value::String("views".into()))]
        .into_iter()
        .collect();
    for text in [
        "FROM p SELECT _id, counter('views') AS v, counter($n) AS w, counter('likes') ORDER BY _id",
        "FROM p WHERE k >= 2 SELECT VALUE counter('views') ORDER BY k DESC",
        "FROM p SELECT k, [counter('views'), counter('nope')] AS c ORDER BY _id LIMIT 2 OFFSET 1",
    ] {
        let engine = db.query(DB, text, &params).unwrap().rows;
        let expected = reference
            .execute(&parse_statement(text).unwrap(), &ref_params)
            .unwrap()
            .rows;
        assert_eq!(engine, expected, "{text}");
        let mut cursor = db
            .open_cursor(DB, text, &params, &CursorOptions::default())
            .unwrap();
        assert_eq!(cursor.collect_rows().unwrap(), expected, "cursor: {text}");
    }
    let first = db
        .query(
            DB,
            "FROM p WHERE _id = 1 SELECT VALUE counter('views')",
            &params,
        )
        .unwrap()
        .rows;
    assert_eq!(first, vec![Value::Counter(10)]);
    for text in [
        "FROM p WHERE counter('views') > 1",
        "FROM p SELECT counter('views') AS v ORDER BY v",
        "FROM p GROUP BY k SELECT k, counter('views') AS v",
        "FROM p SELECT counter(k) AS v",
        "FROM p SELECT counter('') AS v",
        "FROM p SELECT counter() AS v",
        "UPDATE p SET k = 1 WHERE _id = 1 RETURNING NEW counter('views') AS v",
    ] {
        let engine = db.query(DB, text, &params).unwrap_err();
        assert_eq!(engine.code(), ErrorCode::QueryTypeError, "{text}: {engine}");
        let expected = reference
            .clone()
            .execute(&parse_statement(text).unwrap(), &ref_params)
            .unwrap_err();
        assert_eq!(
            expected.code(),
            ErrorCode::QueryTypeError,
            "reference {text}: {expected}"
        );
    }
}
