// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Document revisions (M8a, FR-REV-001/002, AC-REV-001/002; data-model.md §11, PD-283):
//! configuration honoured (max, max age, purge on delete), list / get / revert / revision bin,
//! and a seeded random workload against a model. Time is the simulated clock.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::assert_is_empty,
    clippy::single_match_else
)]

use std::{collections::BTreeMap, path::Path, sync::Arc, time::Duration};

use rustegon_catalog::DatabaseOptions;
use rustegon_common::ErrorCode;
use rustegon_doc::{Document, Value};
use rustegon_engine::embedded::{EmbeddedDb, REV};
use rustegon_query::{Params, QueryResult};
use rustegon_sim::{
    SimFileSystem,
    workload::{clock::SimClock, rng::SimRng},
};

const DB: &str = "shop";
/// 2026-01-01T00:00:00Z.
#[allow(clippy::duration_suboptimal_units)] // `from_days` is not const-stable.
const START: Duration = Duration::from_secs(1_767_225_600);

struct Env {
    db: EmbeddedDb,
    clock: Arc<SimClock>,
}

fn env(seed: u64) -> Env {
    let clock = Arc::new(SimClock::new(
        START,
        Duration::from_micros(1),
        Duration::from_micros(1),
    ));
    let db = EmbeddedDb::open(
        Arc::new(SimFileSystem::new()),
        Path::new("/store"),
        Arc::clone(&clock) as Arc<dyn rustegon_sim_api::Clock>,
        Arc::new(SimRng::new(seed)),
    )
    .unwrap();
    db.create_database(DB, &DatabaseOptions::default()).unwrap();
    Env { db, clock }
}

impl Env {
    fn q(&self, text: &str) -> QueryResult {
        self.db
            .query(DB, text, &Params::new())
            .unwrap_or_else(|e| panic!("{text}: {e}"))
    }

    fn put(&self, coll: &str, id: i64, v: i64) -> Document {
        let mut d = Document::new();
        d.insert("v", Value::Int64(v));
        let key = Value::Int64(id);
        match self.db.get(DB, coll, &key).unwrap() {
            Some(_) => self.db.replace(DB, coll, &key, &d).unwrap(),
            None => {
                d.insert("_id", key);
                self.db.insert(DB, coll, &d).unwrap()
            }
        }
    }

    fn values(&self, coll: &str, id: i64) -> Vec<i64> {
        self.db
            .revisions(DB, coll, &Value::Int64(id), None)
            .unwrap()
            .iter()
            .map(v)
            .collect()
    }
}

fn v(d: &Document) -> i64 {
    match d.get("v") {
        Some(Value::Int64(x)) => *x,
        other => panic!("{other:?}"),
    }
}

fn rev(d: &Document) -> String {
    match d.get(REV) {
        Some(Value::String(r)) => r.clone(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn tc_rev_001_previous_versions_kept_up_to_max() {
    let e = env(1);
    e.q("CREATE COLLECTION c WITH (revisions = {max: 3})");
    for x in 0..6 {
        e.put("c", 1, x);
    }
    // Newest first, the current version (5) is not a revision.
    assert_eq!(e.values("c", 1), vec![4, 3, 2]);
    // `UPDATE` goes through the same write path.
    e.q("UPDATE c SET v = 99 WHERE _id = 1");
    assert_eq!(e.values("c", 1), vec![5, 4, 3]);
    // Revisions off: nothing more recorded, the existing ones stay readable.
    e.q("ALTER COLLECTION c SET (revisions = false)");
    e.put("c", 1, 100);
    assert_eq!(e.values("c", 1), vec![5, 4, 3]);
    // A collection without revisions records nothing.
    e.q("CREATE COLLECTION plain");
    e.put("plain", 1, 1);
    e.put("plain", 1, 2);
    assert!(e.values("plain", 1).is_empty());
}

#[test]
fn tc_rev_002_max_age_prunes_on_write_and_in_the_prune_pass() {
    let e = env(2);
    e.q("CREATE COLLECTION c WITH (revisions = {max: 100, max_age: '1 hour'})");
    e.put("c", 1, 0);
    e.put("c", 1, 1);
    e.put("c", 2, 0);
    e.put("c", 2, 1);
    e.clock.advance(Duration::from_secs(7200));
    // On write: the revision superseded two hours ago goes; the one superseded now stays,
    // although its version is two hours old (age counts from supersession, PD-283).
    e.put("c", 1, 2);
    assert_eq!(e.values("c", 1), vec![1]);
    // Document 2 is not written: the prune pass removes its old revision.
    assert_eq!(e.values("c", 2), vec![0]);
    assert_eq!(e.db.prune_revisions().unwrap(), 1);
    assert!(e.values("c", 2).is_empty());
    assert_eq!(e.values("c", 1), vec![1]);
    e.clock.advance(Duration::from_secs(7200));
    assert_eq!(e.db.prune_revisions().unwrap(), 1);
    assert!(e.values("c", 1).is_empty());
}

#[test]
fn tc_rev_003_purge_on_delete_and_revision_bin() {
    let e = env(3);
    e.q("CREATE COLLECTION keep WITH (revisions = true)");
    e.q("CREATE COLLECTION purge WITH (revisions = {purge_on_delete: true})");
    for coll in ["keep", "purge"] {
        e.put(coll, 1, 0);
        e.put(coll, 1, 1);
        e.put(coll, 2, 0);
        e.db.delete(DB, coll, &Value::Int64(1)).unwrap();
    }
    // Kept: the deleted version is the newest revision, in the bin.
    assert_eq!(e.values("keep", 1), vec![1, 0]);
    let bin = e.db.deleted_revisions(DB, "keep").unwrap();
    assert_eq!(bin.len(), 1);
    assert_eq!((bin[0].get("_id"), v(&bin[0])), (Some(&Value::Int64(1)), 1));
    // Purged: nothing left of document 1, document 2 untouched.
    assert!(e.values("purge", 1).is_empty());
    assert!(e.db.deleted_revisions(DB, "purge").unwrap().is_empty());
    // A TTL delete is a delete like any other (FR-TTL-002 x FR-REV-001).
    e.q("CREATE COLLECTION t WITH (revisions = true, ttl = 60)");
    e.put("t", 1, 7);
    e.clock.advance(Duration::from_secs(120));
    assert_eq!(e.db.ttl_sweep(usize::MAX).unwrap().deleted, 1);
    assert_eq!(e.values("t", 1), vec![7]);
}

#[test]
fn tc_rev_005_get_revision_by_rev() {
    let e = env(5);
    e.q("CREATE COLLECTION c WITH (revisions = true)");
    let first = e.put("c", 1, 10);
    e.put("c", 1, 11);
    let got =
        e.db.revision(DB, "c", &Value::Int64(1), &rev(&first))
            .unwrap()
            .unwrap();
    assert_eq!(got, first);
    // The current version is not a revision; an unknown `_rev` is absent; text that is not a
    // `_rev` is rejected.
    let current = e.db.get(DB, "c", &Value::Int64(1)).unwrap().unwrap();
    assert!(
        e.db.revision(DB, "c", &Value::Int64(1), &rev(&current))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        e.db.revision(DB, "c", &Value::Int64(1), "nope")
            .unwrap_err()
            .code(),
        ErrorCode::InvalidArgument
    );
    // LIMIT.
    e.put("c", 1, 12);
    let two = e.db.revisions(DB, "c", &Value::Int64(1), Some(1)).unwrap();
    assert_eq!(two.iter().map(v).collect::<Vec<_>>(), vec![11]);
}

#[test]
fn tc_rev_006_revert_writes_a_new_version() {
    let e = env(6);
    e.q("CREATE COLLECTION c WITH (revisions = true)");
    let first = e.put("c", 1, 10);
    let second = e.put("c", 1, 20);
    let reverted =
        e.db.revert(DB, "c", &Value::Int64(1), &rev(&first))
            .unwrap();
    assert_eq!(v(&reverted), 10);
    assert!(
        rev(&reverted) > rev(&second),
        "a new version, not the old one"
    );
    assert_eq!(reverted.get("_createdAt"), first.get("_createdAt"));
    // The replaced version became a revision.
    assert_eq!(e.values("c", 1), vec![20, 10]);
    let missing = e.db.revert(DB, "c", &Value::Int64(1), &rev(&reverted));
    assert_eq!(missing.unwrap_err().code(), ErrorCode::NotFound);
}

#[test]
fn tc_rev_007_revert_restores_a_deleted_document() {
    let e = env(7);
    e.q("CREATE COLLECTION c WITH (revisions = true)");
    e.put("c", 1, 10);
    let last = e.put("c", 1, 20);
    e.db.delete(DB, "c", &Value::Int64(1)).unwrap();
    assert_eq!(e.db.deleted_revisions(DB, "c").unwrap().len(), 1);
    let back = e.db.revert(DB, "c", &Value::Int64(1), &rev(&last)).unwrap();
    assert_eq!(v(&back), 20);
    assert_eq!(e.db.get(DB, "c", &Value::Int64(1)).unwrap(), Some(back));
    assert!(e.db.deleted_revisions(DB, "c").unwrap().is_empty());
}

/// AC-REV-001 under random workloads: random puts and deletes on a few documents with random
/// limits; after every step each document's revisions equal the model's (newest first, at most
/// `max`, deleted versions kept unless purging).
#[test]
fn tc_rev_004_random_workload_matches_model() {
    for seed in 0..8 {
        let e = env(100 + seed);
        let rng = SimRng::new(seed);
        let max = 1 + rng.below(4);
        let purge = rng.chance(500);
        e.q(&format!(
            "CREATE COLLECTION c WITH (revisions = {{max: {max}, purge_on_delete: {purge}}})"
        ));
        // id -> (live value, revisions newest first)
        let mut model: BTreeMap<i64, (Option<i64>, Vec<i64>)> = BTreeMap::new();
        for step in 0..200 {
            e.clock.begin_step();
            let id = i64::try_from(rng.below(4)).unwrap();
            let entry = model.entry(id).or_default();
            if rng.chance(250) {
                let deleted = e.db.delete(DB, "c", &Value::Int64(id)).unwrap();
                assert_eq!(deleted.map(|d| v(&d)), entry.0, "seed {seed} step {step}");
                if let Some(old) = entry.0.take() {
                    if purge {
                        entry.1.clear();
                    } else {
                        entry.1.insert(0, old);
                    }
                }
            } else {
                let x = i64::from(step);
                e.put("c", id, x);
                if let Some(old) = entry.0.replace(x) {
                    entry.1.insert(0, old);
                }
            }
            entry.1.truncate(usize::try_from(max).unwrap());
            for (id, (_, revs)) in &model {
                assert_eq!(&e.values("c", *id), revs, "seed {seed} step {step} id {id}");
            }
        }
    }
}

fn row_values(r: &QueryResult) -> Vec<i64> {
    r.rows
        .iter()
        .map(|row| match row {
            Value::Object(d) => v(d),
            other => panic!("not a document: {other:?}"),
        })
        .collect()
}

/// The RGQL surface (data-model §11, PD-283): `ALTER COLLECTION … SET REVISIONS (…)`,
/// `GET REVISIONS`, `GET REVISION … AT`, `REVERT … TO`, `LIST DELETED REVISIONS`.
#[test]
fn fr_rev_002_rgql_statements() {
    let e = env(9);
    e.q("CREATE COLLECTION c");
    e.q("ALTER COLLECTION c SET REVISIONS (ENABLED, MAX 2, MAX AGE 30 DAYS)");
    let opts = |e: &Env| e.db.collection(DB, "c").unwrap().unwrap().options.revisions;
    let o = opts(&e).unwrap();
    assert_eq!((o.max_revisions, o.max_age_secs), (2, Some(30 * 86_400)));
    assert!(!o.purge_on_delete);
    // Only the items given change.
    e.q("ALTER COLLECTION c SET REVISIONS (PURGE ON DELETE false, MAX 3)");
    let o = opts(&e).unwrap();
    assert_eq!((o.max_revisions, o.max_age_secs), (3, Some(30 * 86_400)));
    let first = e.put("c", 1, 10);
    let second = e.put("c", 1, 11);
    e.put("c", 1, 12);
    assert_eq!(
        row_values(&e.q("GET REVISIONS FROM c WHERE _id = 1")),
        vec![11, 10]
    );
    assert_eq!(
        row_values(&e.q("GET REVISIONS FROM shop.c WHERE _id = 1 LIMIT 1")),
        vec![11]
    );
    let at = format!("GET REVISION FROM c WHERE _id = 1 AT '{}'", rev(&first));
    assert_eq!(row_values(&e.q(&at)), vec![10]);
    // The statement writes a new version and returns it.
    let r = e.q(&format!("REVERT c WHERE _id = 1 TO '{}'", rev(&second)));
    assert_eq!((r.updated, r.inserted), (1, 0));
    assert_eq!(row_values(&r), vec![11]);
    assert_eq!(e.values("c", 1), vec![12, 11, 10]);
    // The revision bin, and bringing a deleted document back.
    e.db.delete(DB, "c", &Value::Int64(1)).unwrap();
    let bin = e.q("LIST DELETED REVISIONS FROM c");
    assert_eq!(row_values(&bin), vec![11]);
    let Value::Object(last) = &bin.rows[0] else {
        panic!("not a document")
    };
    let r = e.q(&format!("REVERT c WHERE _id = 1 TO '{}'", rev(last)));
    assert_eq!((r.updated, r.inserted), (0, 1));
    assert!(e.q("LIST DELETED REVISIONS FROM c").rows.is_empty());
    // Disabling, and the errors.
    e.q("ALTER COLLECTION c SET REVISIONS (DISABLED)");
    assert!(opts(&e).is_none());
    for (text, code) in [
        (
            "GET REVISION FROM c WHERE _id = 1 AT 'nope'",
            ErrorCode::InvalidArgument,
        ),
        (
            "GET REVISIONS FROM absent WHERE _id = 1",
            ErrorCode::NotFound,
        ),
        ("REVERT c WHERE _id = 1 TO 1", ErrorCode::QueryTypeError),
        (
            "ALTER COLLECTION c SET REVISIONS (MAX 0)",
            ErrorCode::InvalidArgument,
        ),
    ] {
        let err = e.db.query(DB, text, &Params::new()).unwrap_err();
        assert_eq!(err.code(), code, "{text}: {err}");
    }
}
