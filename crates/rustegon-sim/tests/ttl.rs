// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! TTL on collections (M8a, FR-TTL-001/002, AC-TTL-001; data-model.md §8, PD-280): expiry
//! sources, invisibility to every read path at the expiry instant, physical deletion by the
//! sweeper through ordinary transactions, TTL changes, and a seeded simulation against a model.
//! Time is the simulated clock only: every expiry is driven by `SimClock::advance`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{collections::BTreeMap, path::Path, sync::Arc, time::Duration};

use rustegon_catalog::DatabaseOptions;
use rustegon_common::ErrorCode;
use rustegon_doc::{Document, Value};
use rustegon_engine::embedded::{EXPIRES_AT, EmbeddedDb, SWEEP_BATCH};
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
    // One microsecond per reading, also past `FREE_CALLS`: only `advance` moves time far.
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
        self.q_with(text, &Params::new())
    }

    fn q_with(&self, text: &str, params: &Params) -> QueryResult {
        self.db
            .query(DB, text, params)
            .unwrap_or_else(|e| panic!("{text}: {e}"))
    }

    fn count(&self, text: &str) -> usize {
        self.q(text).rows.len()
    }

    fn now_ms(&self) -> i64 {
        i64::try_from(self.clock.peek().as_millis()).unwrap()
    }

    fn advance_secs(&self, s: u64) {
        self.clock.advance(Duration::from_secs(s));
    }

    fn insert(&self, coll: &str, id: i64, k: i64, expires_in_secs: Option<i64>) {
        let d = doc(id, k, expires_in_secs.map(|s| self.now_ms() + s * 1000));
        self.db.insert(DB, coll, &d).unwrap();
    }

    fn get(&self, coll: &str, id: i64) -> Option<Document> {
        self.db.get(DB, coll, &Value::Int64(id)).unwrap()
    }
}

fn doc(id: i64, k: i64, expires_at_ms: Option<i64>) -> Document {
    let mut d = Document::new();
    d.insert("_id", Value::Int64(id));
    d.insert("k", Value::Int64(k));
    if let Some(ms) = expires_at_ms {
        d.insert(EXPIRES_AT, Value::DateTime(ms));
    }
    d
}

#[test]
fn tc_ttl_002_expired_documents_are_invisible_to_every_read_path() {
    let e = env(1);
    e.q("CREATE COLLECTION s WITH (ttl = true)");
    e.q("CREATE INDEX ix_k ON s (k) WITH (`include` = ['k'])");
    e.insert("s", 1, 1, Some(10));
    e.insert("s", 2, 2, None);
    assert!(e.get("s", 1).is_some());
    assert_eq!(e.count("FROM s"), 2);
    assert_eq!(e.count("FROM s WHERE k = 1"), 1);

    e.advance_secs(10);
    // Point read, collection scan, index scan (fetching and covered), the index API.
    assert!(e.get("s", 1).is_none());
    assert_eq!(e.count("FROM s"), 1);
    assert_eq!(e.count("FROM s WHERE k = 1"), 0);
    assert_eq!(e.count("FROM s WHERE k >= 0 SELECT k"), 1);
    let explain = format!("{:?}", e.q("EXPLAIN FROM s WHERE k >= 0 SELECT k").rows);
    assert!(explain.contains("covered"), "{explain}");
    let hits =
        e.db.index_scan(
            DB,
            "s",
            "ix_k",
            std::ops::Bound::Unbounded,
            std::ops::Bound::Unbounded,
        )
        .unwrap();
    assert_eq!(hits.len(), 1);
    // Update and delete targets: absent.
    assert_eq!(e.q("UPDATE s SET x = 1 WHERE _id = 1").affected(), 0);
    assert!(e.db.delete(DB, "s", &Value::Int64(1)).unwrap().is_none());
    let err =
        e.db.replace(DB, "s", &Value::Int64(1), &Document::new())
            .unwrap_err();
    assert_eq!(err.code(), ErrorCode::NotFound);
    // An insert with the expired `_id` succeeds and leaves no stale index entry behind.
    e.insert("s", 1, 5, None);
    assert_eq!(e.count("FROM s WHERE k = 1"), 0);
    assert_eq!(e.count("FROM s WHERE k = 5"), 1);
    assert_eq!(e.count("FROM s"), 2);
}

#[test]
fn tc_ttl_002_expires_at_is_plain_data_with_ttl_off() {
    let e = env(2);
    e.q("CREATE COLLECTION plain");
    e.insert("plain", 1, 1, Some(-3600));
    assert!(e.get("plain", 1).is_some());
    assert_eq!(e.db.ttl_sweep(usize::MAX).unwrap().deleted, 0);
    assert_eq!(e.count("FROM plain"), 1);
}

#[test]
fn tc_ttl_003_sweeper_deletes_expired_documents_physically_in_batches() {
    let e = env(3);
    e.q("CREATE COLLECTION s WITH (ttl = '1 hour')");
    e.q("CREATE INDEX ix_k ON s (k) WITH (`include` = ['k'])");
    let old = 2 * SWEEP_BATCH + 500;
    for i in 0..old {
        e.insert("s", i64::try_from(i).unwrap(), 7, None);
    }
    e.advance_secs(1800);
    for i in 0..10 {
        e.insert("s", 100_000 + i, 7, None);
    }
    e.advance_secs(1860);
    assert_eq!(e.count("FROM s"), 10);
    // A limited pass stops early and says so.
    let first = e.db.ttl_sweep(SWEEP_BATCH).unwrap();
    assert_eq!(e.db.ttl_deleted(), first.deleted);
    assert_eq!(first.deleted, SWEEP_BATCH as u64);
    assert!(first.more);
    let rest = e.db.ttl_sweep(usize::MAX).unwrap();
    assert_eq!(rest.deleted, (old - SWEEP_BATCH) as u64);
    assert!(!rest.more);
    assert_eq!(e.db.ttl_sweep(usize::MAX).unwrap().deleted, 0);
    // With TTL off nothing is filtered: only the 10 live documents and their index entries
    // remain, so the expired ones are gone from storage, not just hidden.
    e.q("ALTER COLLECTION s SET (ttl = false)");
    assert_eq!(e.count("FROM s"), 10);
    assert_eq!(e.count("FROM s WHERE k = 7"), 10);
}

#[test]
fn tc_ttl_004_updating_expiry_takes_effect_at_once() {
    let e = env(4);
    e.q("CREATE COLLECTION s WITH (ttl = true)");
    e.insert("s", 1, 1, Some(60));
    // Into the past: invisible immediately (feature-analysis F20 edge case).
    let past = Params::new().with("t", Value::DateTime(e.now_ms() - 1000));
    e.q_with("UPDATE s SET _expiresAt = $t WHERE _id = 1", &past);
    assert!(e.get("s", 1).is_none());
    // Postponed before it expires: the old entry is stale and must not delete it.
    e.insert("s", 2, 2, Some(10));
    let later = Params::new().with("t", Value::DateTime(e.now_ms() + 3_600_000));
    e.q_with("UPDATE s SET _expiresAt = $t WHERE _id = 2", &later);
    e.advance_secs(20);
    assert_eq!(e.db.ttl_sweep(usize::MAX).unwrap().deleted, 1);
    assert!(e.get("s", 2).is_some());
    e.advance_secs(3600);
    assert_eq!(e.db.ttl_sweep(usize::MAX).unwrap().deleted, 1);
    assert_eq!(e.count("FROM s"), 0);

    // Default TTL from the last update.
    e.q("CREATE COLLECTION r WITH (ttl = 10, ttl_reset_on_update = true)");
    e.insert("r", 1, 1, None);
    e.advance_secs(8);
    e.q("UPDATE r SET k = 2 WHERE _id = 1");
    e.advance_secs(8);
    assert!(e.get("r", 1).is_some());
    e.advance_secs(3);
    assert!(e.get("r", 1).is_none());
}

#[test]
fn tc_ttl_005_ttl_change_applies_to_existing_documents() {
    let e = env(5);
    e.q("CREATE COLLECTION s");
    for i in 0..10 {
        e.insert("s", i, 0, Some(-60));
        e.insert("s", 100 + i, 0, Some(3600 * 24));
        e.insert("s", 200 + i, 0, None);
    }
    assert_eq!(e.count("FROM s"), 30);
    e.q("ALTER COLLECTION s SET (ttl = true)");
    assert_eq!(e.count("FROM s"), 20);
    assert_eq!(e.db.ttl_sweep(usize::MAX).unwrap().deleted, 10);
    // A default TTL now covers the documents without `_expiresAt` as well.
    e.q("ALTER COLLECTION s SET (ttl = '1 hour')");
    assert_eq!(e.count("FROM s"), 20);
    e.advance_secs(7200);
    assert_eq!(e.count("FROM s"), 0);
    assert_eq!(e.db.ttl_sweep(usize::MAX).unwrap().deleted, 20);
    e.q("ALTER COLLECTION s SET (ttl = null)");
    assert_eq!(e.count("FROM s"), 0);
    // Invalid options.
    for bad in [
        "ALTER COLLECTION s SET (ttl = 0)",
        "ALTER COLLECTION s SET (ttl = 'soon')",
        "ALTER COLLECTION s SET (ttl_reset_on_update = true)",
    ] {
        assert_eq!(
            e.db.query(DB, bad, &Params::new()).unwrap_err().code(),
            ErrorCode::InvalidArgument,
            "{bad}"
        );
    }
}

/// Seeded simulation (AC-TTL-001): random inserts, replaces, deletes, clock jumps and sweeps on
/// a collection with TTL; after every step the visible documents equal the model's unexpired
/// ones, and once everything expired and was swept nothing is left in storage.
#[test]
fn tc_ttl_006_simulation_matches_model() {
    for seed in 0..6 {
        let e = env(1000 + seed);
        let rng = SimRng::new(seed);
        e.q("CREATE COLLECTION s WITH (ttl = true)");
        e.q("CREATE INDEX ix_k ON s (k) WITH (`include` = ['k'])");
        // id -> expiry (ms) of the stored version, `None` = never.
        let mut model: BTreeMap<i64, Option<i64>> = BTreeMap::new();
        for step in 0..300 {
            e.clock.begin_step();
            let id = i64::try_from(rng.below(40)).unwrap();
            // Whole seconds away from now, never within a second of a read.
            let expiry = match rng.below(3) {
                0 => None,
                1 => Some(e.now_ms() - 1000 * (1 + i64::try_from(rng.below(30)).unwrap())),
                _ => Some(e.now_ms() + 1000 * (2 + i64::try_from(rng.below(30)).unwrap())),
            };
            let now = e.now_ms();
            let visible = |m: &BTreeMap<i64, Option<i64>>, id: i64| {
                m.get(&id).is_some_and(|x| x.is_none_or(|ms| ms > now))
            };
            match rng.below(10) {
                0..=3 => {
                    let r = e.db.insert(DB, "s", &doc(id, id % 7, expiry));
                    if visible(&model, id) {
                        assert_eq!(r.unwrap_err().code(), ErrorCode::DuplicateKey);
                    } else {
                        r.unwrap();
                        model.insert(id, expiry);
                    }
                }
                4 | 5 => {
                    let mut d = doc(id, id % 7, expiry);
                    d.remove("_id");
                    let r = e.db.replace(DB, "s", &Value::Int64(id), &d);
                    if visible(&model, id) {
                        r.unwrap();
                        model.insert(id, expiry);
                    } else {
                        assert_eq!(r.unwrap_err().code(), ErrorCode::NotFound);
                    }
                }
                6 => {
                    let r = e.db.delete(DB, "s", &Value::Int64(id)).unwrap();
                    assert_eq!(r.is_some(), visible(&model, id), "seed {seed} step {step}");
                    if r.is_some() {
                        model.remove(&id);
                    }
                }
                7 | 8 => e.advance_secs(1 + rng.below(4)),
                _ => {
                    e.db.ttl_sweep(usize::MAX).unwrap();
                    let now = e.now_ms();
                    model.retain(|_, x| x.is_none_or(|ms| ms > now));
                }
            }
            // Every read path agrees with the model (reads within a second of the step).
            e.clock.begin_step();
            let now = e.now_ms();
            let live = model
                .values()
                .filter(|x| x.is_none_or(|ms| ms > now))
                .count();
            assert_eq!(e.count("FROM s"), live, "seed {seed} step {step}");
            assert_eq!(
                e.count("FROM s WHERE k >= 0 SELECT k"),
                live,
                "seed {seed} step {step}"
            );
        }
        // Everything with an expiry expires and is swept; turning TTL off then shows exactly
        // the documents that never expire.
        e.advance_secs(3600);
        e.db.ttl_sweep(usize::MAX).unwrap();
        e.q("ALTER COLLECTION s SET (ttl = false)");
        let never = model.values().filter(|x| x.is_none()).count();
        assert_eq!(e.count("FROM s"), never, "seed {seed}");
        assert_eq!(
            e.count("FROM s WHERE k >= 0 SELECT k"),
            never,
            "seed {seed}"
        );
    }
}

/// A document with `_id` = `id` and `seen` = `seen` (absent for `None`).
fn seen_doc(id: i64, seen: Option<Value>) -> Document {
    let mut d = Document::new();
    d.insert("_id", Value::Int64(id));
    d.insert("k", Value::Int64(id));
    if let Some(v) = seen {
        d.insert("seen", v);
    }
    d
}

/// TTL index (indexing.md §5.4): built over existing documents, then maintained; a document
/// expires `EXPIRE AFTER` past the earliest datetime of the field (array: min), non-datetime
/// values are ignored; hidden on every read path once the index is public, deleted by the
/// sweeper from the index's own entries, in limited passes.
#[test]
fn tc_ttl_009_ttl_index_expires_by_the_earliest_datetime_and_is_swept() {
    let e = env(9);
    e.q("CREATE COLLECTION s WITH (ttl = true)");
    let now = e.now_ms();
    let at = |secs: i64| Value::DateTime(now + secs * 1000);
    // Before the index: the build indexes them.
    e.db.insert(DB, "s", &seen_doc(1, Some(at(0)))).unwrap();
    e.db.insert(
        DB,
        "s",
        &seen_doc(
            2,
            Some(Value::Array(vec![at(500), at(-30), Value::Int64(1)])),
        ),
    )
    .unwrap();
    e.db.insert(DB, "s", &seen_doc(3, Some(Value::String("x".into()))))
        .unwrap();
    e.db.insert(DB, "s", &seen_doc(4, None)).unwrap();
    e.q("CREATE INDEX ix_k ON s (k)");
    e.q("CREATE TTL INDEX tx_seen ON s (seen) EXPIRE AFTER '1 minute'");
    // After the index: maintained by the write path.
    e.db.insert(DB, "s", &seen_doc(5, Some(at(100)))).unwrap();
    e.db.insert(DB, "s", &seen_doc(6, Some(at(-3600)))).unwrap();
    assert_eq!(e.count("FROM s"), 5, "6 expired at insert");
    assert!(e.get("s", 6).is_none());

    // 1 and 2 (min = -30 s) expire 60 s after their datetime.
    e.advance_secs(30);
    assert!(e.get("s", 2).is_none());
    assert!(e.get("s", 1).is_some());
    e.advance_secs(30);
    assert!(e.get("s", 1).is_none());
    assert_eq!(e.count("FROM s"), 3);
    assert_eq!(e.count("FROM s WHERE k >= 0 SELECT k"), 3);
    // A limited pass stops early and says so; the rest follows.
    let first = e.db.ttl_sweep(2).unwrap();
    assert_eq!((first.deleted, first.more), (2, true));
    let rest = e.db.ttl_sweep(usize::MAX).unwrap();
    assert_eq!((rest.deleted, rest.more), (1, false));

    // 5 expires 160 s after the start; 3 and 4 never.
    e.advance_secs(100);
    assert_eq!(e.db.ttl_sweep(usize::MAX).unwrap().deleted, 1);
    // TTL off: nothing hidden any more, so the swept documents are gone from storage.
    e.q("ALTER COLLECTION s SET (ttl = false)");
    assert_eq!(e.count("FROM s"), 2);
    assert!(e.get("s", 3).is_some() && e.get("s", 4).is_some());
    assert_eq!(e.count("FROM s WHERE k >= 0 SELECT k"), 2);
    // Still an ordinary index: listed with its kind, and nothing expires with TTL off.
    e.db.insert(DB, "s", &seen_doc(7, Some(at(-3600)))).unwrap();
    assert!(e.get("s", 7).is_some());
    assert_eq!(e.db.ttl_sweep(usize::MAX).unwrap().deleted, 0);
    let ix = e.db.list_indexes(DB, "s").unwrap();
    assert!(
        ix.iter().any(|i| i.name == "tx_seen"
            && i.kind
                == rustegon_catalog::IndexKind::Ttl {
                    expire_after_secs: 60
                }),
        "{ix:?}"
    );
}

/// `CREATE TTL INDEX` rules (DEC-027, indexing.md §5.4): TTL on in the collection, one
/// ascending non-wildcard field, neither unique nor partial, `EXPIRE AFTER` ≥ 0 s and only on
/// TTL indexes.
#[test]
fn tc_ttl_009_create_ttl_index_rules() {
    let e = env(10);
    e.q("CREATE COLLECTION plain");
    e.q("CREATE COLLECTION s WITH (ttl = true)");
    for bad in [
        "CREATE TTL INDEX t ON plain (seen) EXPIRE AFTER 60",
        "CREATE TTL INDEX t ON s (seen)",
        "CREATE TTL INDEX t ON s (seen) EXPIRE AFTER -1",
        "CREATE TTL INDEX t ON s (seen) EXPIRE AFTER 'soon'",
        "CREATE TTL INDEX t ON s (seen DESC) EXPIRE AFTER 60",
        "CREATE TTL INDEX t ON s (seen, k) EXPIRE AFTER 60",
        "CREATE TTL INDEX t ON s (`a.**`) EXPIRE AFTER 60",
        "CREATE TTL INDEX t ON s (seen) EXPIRE AFTER 60 WITH (unique = true)",
        "CREATE INDEX t ON s (seen) EXPIRE AFTER 60",
    ] {
        assert_eq!(
            e.db.query(DB, bad, &Params::new()).unwrap_err().code(),
            ErrorCode::InvalidArgument,
            "{bad}"
        );
    }
    // On a missing collection: refused without creating it implicitly.
    assert_eq!(
        e.db.query(
            DB,
            "CREATE TTL INDEX t ON nosuch (seen) EXPIRE AFTER 60",
            &Params::new()
        )
        .unwrap_err()
        .code(),
        ErrorCode::InvalidArgument
    );
    assert!(e.db.collection(DB, "nosuch").unwrap().is_none());
    // 0 s: expires at the datetime itself.
    e.q("CREATE TTL INDEX t ON s (seen) EXPIRE AFTER 0");
    e.db.insert(
        DB,
        "s",
        &seen_doc(1, Some(Value::DateTime(e.now_ms() + 5000))),
    )
    .unwrap();
    e.advance_secs(4);
    assert!(e.get("s", 1).is_some());
    e.advance_secs(2);
    assert!(e.get("s", 1).is_none());
}

/// An expired, not yet swept document does not hold its unique keys: an insert or an update
/// taking one deletes it first instead of failing `RGN-1005` (PROGRESS Known Issue of M8a).
#[test]
fn tc_ttl_010_expired_documents_release_their_unique_keys() {
    let e = env(11);
    e.q("CREATE COLLECTION s WITH (ttl = true)");
    e.q("CREATE UNIQUE INDEX ux ON s (k)");
    e.insert("s", 1, 7, Some(10));
    e.insert("s", 2, 8, None);
    assert_eq!(
        e.db.insert(DB, "s", &doc(3, 7, None)).unwrap_err().code(),
        ErrorCode::DuplicateKey
    );
    e.advance_secs(10);
    // Insert taking the key of expired document 1.
    e.insert("s", 3, 7, None);
    // Update taking the key of expired document 4.
    e.insert("s", 4, 9, Some(5));
    e.advance_secs(5);
    assert_eq!(e.q("UPDATE s SET k = 9 WHERE _id = 2").affected(), 1);
    // A live owner still conflicts.
    assert_eq!(
        e.db.insert(DB, "s", &doc(5, 9, None)).unwrap_err().code(),
        ErrorCode::DuplicateKey
    );
    // The expired owners were deleted, not only hidden: nothing left for the sweeper.
    assert_eq!(e.db.ttl_sweep(usize::MAX).unwrap().deleted, 0);
    e.q("ALTER COLLECTION s SET (ttl = false)");
    assert_eq!(e.count("FROM s"), 2);
    assert_eq!(e.count("FROM s WHERE k = 7"), 1);
    assert_eq!(e.count("FROM s WHERE k = 9"), 1);
}
