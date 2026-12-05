// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Change streams on the engine (M8a; FR-CDC-001…004, AC-CDC-001…004, TC-CDC-001…004 and
//! TC-CDC-009/010; data-model.md §9, PD-311).
//!
//! TC-CDC-001 is a seeded simulation: single-key writes, multi-key `UPDATE`s and rolled-back
//! transactions, interleaved with consumers polling in small windows, consumers restarting from
//! an older resume token (duplicates) and node crashes in every `CrashMode`, some in the middle
//! of a write. Checked against a model of the acknowledged commits: after dedup by
//! `(key, commitTs)` every committed change appears exactly once, in commit order per key,
//! nothing that did not commit appears, and no event follows a resolved timestamp at or above
//! its own.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::duration_suboptimal_units
)]

use std::{collections::BTreeMap, path::Path, sync::Arc, time::Duration};

use rustegon_catalog::DatabaseOptions;
use rustegon_cdc::{ChangeEvent, ChangeSource, ChangeStream, Op, Position, Scope, StreamItem};
use rustegon_common::{Error, ErrorCode};
use rustegon_doc::{Document, Value, json};
use rustegon_engine::embedded::{EmbeddedDb, EngineChangeSource};
use rustegon_mvcc::Timestamp;
use rustegon_query::Params;
use rustegon_sim::{
    CrashMode, SimFileSystem,
    workload::{clock::SimClock, rng::SimRng},
};

const DB: &str = "shop";
const COLLS: [&str; 2] = ["a", "b"];
const IDS: i64 = 6;
/// 2026-01-01T00:00:00Z.
const START: Duration = Duration::from_secs(1_767_225_600);

fn open(fs: &Arc<SimFileSystem>, start: Duration, seed: u64) -> Result<Arc<EmbeddedDb>, Error> {
    let db = EmbeddedDb::open(
        Arc::clone(fs) as Arc<dyn rustegon_sim_api::FileSystem>,
        Path::new("/store"),
        Arc::new(SimClock::new(
            start,
            Duration::from_micros(10),
            Duration::from_micros(10),
        )),
        Arc::new(SimRng::new(seed)),
    )?;
    // These tests read their own writes back at once: resolved timestamps without the default
    // lag of 3 s (PD-335; the lag itself is covered in `cdc_followups.rs`).
    db.set_cdc_lag(Duration::ZERO);
    Ok(Arc::new(db))
}

/// splitmix64: the workload's own decisions (the engine has its own `SimRng`).
struct Dice(u64);

impl Dice {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn doc(id: i64, v: i64) -> Document {
    let mut d = Document::new();
    d.insert("_id", Value::Int64(id));
    d.insert("v", Value::Int64(v));
    d
}

fn v_of(d: &Document) -> i64 {
    match d.get("v") {
        Some(Value::Int64(v)) => *v,
        other => panic!("v = {other:?}"),
    }
}

/// `(collection, id)` → states in commit order (`None` = deleted).
type Model = BTreeMap<(String, i64), Vec<Option<i64>>>;

/// The current state of a key in the model.
fn current(model: &Model, coll: &str, id: i64) -> Option<i64> {
    model
        .get(&(coll.to_owned(), id))
        .and_then(|s| s.last().copied().flatten())
}

/// A consumer: a stream, what it received, and its checks.
struct Consumer {
    stream: ChangeStream,
    /// Every position delivered so far (restart points).
    tokens: Vec<Position>,
    /// Deduplicated events by `(collection, id, commitTs)`.
    seen: BTreeMap<(String, i64, Timestamp), ChangeEvent>,
    /// Last resolved timestamp of the current session.
    resolved: Option<Timestamp>,
    duplicates: u64,
}

impl Consumer {
    fn new() -> Self {
        Self {
            stream: ChangeStream::new(
                Scope::Database(DB.into()),
                None,
                Position::resolved(Timestamp::MIN),
            ),
            tokens: Vec::new(),
            seen: BTreeMap::new(),
            resolved: None,
            duplicates: 0,
        }
    }

    fn poll(&mut self, src: &dyn ChangeSource, max: usize) {
        for item in self.stream.poll(src, max).unwrap() {
            self.tokens.push(item.position());
            match item {
                StreamItem::Resolved { ts, .. } => {
                    assert!(self.resolved.is_none_or(|r| ts >= r), "resolved went back");
                    self.resolved = Some(ts);
                }
                StreamItem::Change(e) => {
                    if let Some(r) = self.resolved {
                        assert!(
                            e.commit_ts > r,
                            "event at {} after resolved {r}",
                            e.commit_ts
                        );
                    }
                    let Some(Value::Int64(id)) = Some(&e.id).cloned() else {
                        panic!("id {:?}", e.id);
                    };
                    let k = (e.coll.clone(), id, e.commit_ts);
                    if let Some(old) = self.seen.insert(k, e.clone()) {
                        assert_eq!(old, e, "same (key, commitTs), different event");
                        self.duplicates += 1;
                    }
                }
            }
        }
    }

    /// Restarts from a token delivered earlier (a consumer that lost its progress).
    fn restart(&mut self, dice: &mut Dice) {
        if self.tokens.is_empty() {
            return;
        }
        let at = usize::try_from(dice.below(self.tokens.len() as u64)).unwrap();
        let pos = self.tokens[at].clone();
        self.stream = ChangeStream::new(Scope::Database(DB.into()), None, pos);
        self.resolved = None;
    }

    /// Exactly the model's history, per key in commit order, with consistent ops and images.
    fn check(&self, model: &Model, ctx: &str) {
        let mut got: Model = BTreeMap::new();
        let mut last_ts: BTreeMap<(String, i64), Timestamp> = BTreeMap::new();
        let mut by_key: BTreeMap<(String, i64), Vec<&ChangeEvent>> = BTreeMap::new();
        for ((c, id, _), e) in &self.seen {
            by_key.entry((c.clone(), *id)).or_default().push(e);
        }
        for (k, events) in by_key {
            let mut prev: Option<i64> = None;
            for e in events {
                if let Some(t) = last_ts.insert(k.clone(), e.commit_ts) {
                    assert!(t < e.commit_ts, "{ctx}: {k:?} out of order");
                }
                let after = e.full_document.as_ref().map(v_of);
                let before = e.before.as_ref().map(v_of);
                assert_eq!(before, prev, "{ctx}: {k:?} pre-image");
                let op = match (prev, after) {
                    (None, Some(_)) => Op::Insert,
                    (Some(_), Some(_)) => Op::Update,
                    (Some(_), None) => Op::Delete,
                    (None, None) => panic!("{ctx}: {k:?} delete of nothing"),
                };
                assert_eq!(e.op, op, "{ctx}: {k:?}");
                got.entry(k.clone()).or_default().push(after);
                prev = after;
            }
        }
        let expected: Model = model
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        assert_eq!(
            got, expected,
            "{ctx}: events differ from the committed history"
        );
    }
}

fn run_seed(seed: u64, stats: &mut Stats) {
    let mut dice = Dice(seed);
    let fs = Arc::new(SimFileSystem::new());
    let mut clock = START;
    let mut db = open(&fs, clock, seed).unwrap();
    db.create_database(DB, &DatabaseOptions::default()).unwrap();
    for c in COLLS {
        db.query(
            DB,
            format!("CREATE COLLECTION {c}").as_str(),
            &Params::new(),
        )
        .unwrap();
    }
    let mut model: Model = BTreeMap::new();
    let mut consumers = [Consumer::new(), Consumer::new()];
    let mut next_v = 0;
    let mut crashes = 0;
    for step in 0..120 {
        let src = EngineChangeSource::new(Arc::clone(&db));
        match dice.below(10) {
            0..=3 => {
                // Single-key write; its intended state, decided before issuing it.
                let coll = COLLS[usize::try_from(dice.below(2)).unwrap()].to_owned();
                let id = i64::try_from(dice.below(IDS as u64)).unwrap();
                next_v += 1;
                let v = next_v;
                let (intent, result) = match current(&model, &coll, id) {
                    None => (Some(v), db.insert(DB, &coll, &doc(id, v)).map(|_| ())),
                    Some(_) if dice.below(3) == 0 => {
                        (None, db.delete(DB, &coll, &Value::Int64(id)).map(|_| ()))
                    }
                    Some(_) => (
                        Some(v),
                        db.replace(DB, &coll, &Value::Int64(id), &doc(id, v))
                            .map(|_| ()),
                    ),
                };
                result.unwrap();
                model.entry((coll, id)).or_default().push(intent);
            }
            4 => {
                // A multi-key transaction: every live document of `a` gets one new value.
                next_v += 1;
                let v = next_v;
                db.query(
                    DB,
                    "UPDATE a SET v = $v WHERE v >= 0",
                    &Params::new().with("v", Value::Int64(v)),
                )
                .unwrap();
                for id in 0..IDS {
                    if current(&model, "a", id).is_some() {
                        model.entry(("a".into(), id)).or_default().push(Some(v));
                    }
                }
            }
            5 => {
                // A transaction that writes, then rolls back: none of it may appear.
                let r: Result<(), Error> = db.transaction(|s| {
                    s.query(DB, "UPDATE b SET v = -1 WHERE v >= 0", &Params::new())?;
                    s.query(
                        DB,
                        "INSERT INTO b VALUES {_id: 1000, v: -1}",
                        &Params::new(),
                    )?;
                    Err(Error::new(ErrorCode::InvalidArgument, "roll back"))
                });
                assert!(r.is_err());
            }
            6..=7 => {
                let c = &mut consumers[usize::try_from(dice.below(2)).unwrap()];
                let max = usize::try_from(1 + dice.below(4)).unwrap();
                c.poll(&src, max);
            }
            8 => consumers[usize::try_from(dice.below(2)).unwrap()].restart(&mut dice),
            _ => {
                // A node crash, sometimes in the middle of a single-key replace.
                crashes += 1;
                let mode = CrashMode::ALL
                    [usize::try_from(dice.below(CrashMode::ALL.len() as u64)).unwrap()];
                let pending = if dice.below(2) == 0 {
                    let id = i64::try_from(dice.below(IDS as u64)).unwrap();
                    current(&model, "b", id).map(|_| {
                        next_v += 1;
                        fs.halt_after_ops(dice.below(6));
                        let r = db.replace(DB, "b", &Value::Int64(id), &doc(id, next_v));
                        (id, next_v, r.is_ok())
                    })
                } else {
                    None
                };
                fs.halt_after_ops(0);
                drop(src);
                drop(db);
                fs.crash(seed ^ step, mode);
                clock += Duration::from_secs(5);
                db = open(&fs, clock, seed ^ step).unwrap();
                if let Some((id, v, acked)) = pending {
                    // The outcome of an interrupted write: what the reopened store holds.
                    let now = db
                        .get(DB, "b", &Value::Int64(id))
                        .unwrap()
                        .map(|d| v_of(&d));
                    if acked {
                        assert_eq!(now, Some(v), "acknowledged write lost");
                    } else {
                        stats.interrupted += 1;
                    }
                    if now == Some(v) {
                        model.entry(("b".into(), id)).or_default().push(Some(v));
                    }
                }
            }
        }
    }
    // Drain both consumers to the end.
    let src = EngineChangeSource::new(Arc::clone(&db));
    for c in &mut consumers {
        c.resolved = None;

        loop {
            let n = c.seen.len() + usize::try_from(c.duplicates).unwrap();
            c.poll(&src, 64);
            if c.seen.len() + usize::try_from(c.duplicates).unwrap() == n {
                break;
            }
        }

        c.check(&model, &format!("seed {seed}, {crashes} crashes"));
        stats.events += c.seen.len() as u64;
        stats.duplicates += c.duplicates;
    }
    stats.crashes += crashes;
}

/// What the seeds exercised, so that a silent no-op cannot pass.
#[derive(Debug, Default)]
struct Stats {
    crashes: u64,
    interrupted: u64,
    events: u64,
    duplicates: u64,
}

#[test]
fn tc_cdc_001_every_committed_change_exactly_once_per_key_order_under_crashes() {
    let mut stats = Stats::default();
    for seed in 0..24 {
        run_seed(seed, &mut stats);
    }
    assert!(
        stats.crashes > 20 && stats.interrupted > 0 && stats.events > 500 && stats.duplicates > 0,
        "{stats:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// Engine-level checks of single features.
// ---------------------------------------------------------------------------------------------

fn fresh() -> (Arc<SimFileSystem>, Arc<EmbeddedDb>) {
    let fs = Arc::new(SimFileSystem::new());
    let db = open(&fs, START, 1).unwrap();
    db.create_database(DB, &DatabaseOptions::default()).unwrap();
    for c in COLLS {
        db.query(
            DB,
            format!("CREATE COLLECTION {c}").as_str(),
            &Params::new(),
        )
        .unwrap();
    }
    (fs, db)
}

fn drain(stream: &mut ChangeStream, src: &dyn ChangeSource) -> Vec<StreamItem> {
    let mut out = Vec::new();
    loop {
        let items = stream.poll(src, 1000).unwrap();
        let more = items.iter().any(|i| matches!(i, StreamItem::Change(_)));
        out.extend(items);
        if !more {
            return out;
        }
    }
}

fn changes(items: &[StreamItem]) -> Vec<&ChangeEvent> {
    items
        .iter()
        .filter_map(|i| match i {
            StreamItem::Change(e) => Some(e),
            StreamItem::Resolved { .. } => None,
        })
        .collect()
}

#[test]
fn tc_cdc_002_event_documents_match_the_data_model_fixture() {
    let (_fs, db) = fresh();
    let src = EngineChangeSource::new(Arc::clone(&db));
    let mut d = doc(42, 1);
    d.insert("status", Value::String("new".into()));
    d.insert("tmp", Value::Bool(true));
    db.insert(DB, "a", &d).unwrap();
    let mut d2 = doc(42, 1);
    d2.insert("status", Value::String("paid".into()));
    db.replace(DB, "a", &Value::Int64(42), &d2).unwrap();
    db.delete(DB, "a", &Value::Int64(42)).unwrap();
    let mut s = ChangeStream::new(
        Scope::Collection(DB.into(), "a".into()),
        None,
        Position::resolved(Timestamp::MIN),
    );
    let items = drain(&mut s, &src);
    let events = changes(&items);
    assert_eq!(
        events.iter().map(|e| e.op).collect::<Vec<_>>(),
        vec![Op::Insert, Op::Update, Op::Delete]
    );
    // The §9 shape, with the volatile parts (timestamps, tokens, server fields) normalised.
    let rendered: Vec<String> = events
        .iter()
        .map(|e| {
            let mut d = e.to_document(true, true);
            d.insert("commitTs", Value::String("<ts>".into()));
            d.insert("resumeToken", Value::String("<token>".into()));
            for image in ["fullDocument", "fullDocumentBeforeChange"] {
                if let Some(Value::Object(doc)) = d.get_mut(image) {
                    strip_server_fields(doc);
                }
            }
            if let Some(Value::Object(u)) = d.get_mut("updateDescription")
                && let Some(Value::Object(updated)) = u.get_mut("updated")
            {
                strip_server_fields(updated);
            }
            json::to_json(&d, json::JsonMode::Canonical)
        })
        .collect();
    let fixture = include_str!("fixtures/cdc/events_v1.ndjson");
    let expected: Vec<&str> = fixture.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(rendered, expected);
    // Without images, only the §9 fields that are always present.
    let bare = events[1].to_document(false, false);
    assert!(bare.get("fullDocument").is_none() && bare.get("fullDocumentBeforeChange").is_none());
}

/// Drops `_rev`, `_createdAt`, `_updatedAt` (they carry write timestamps).
fn strip_server_fields(doc: &mut Document) {
    let keep: Vec<(String, Value)> = doc
        .iter()
        .filter(|(n, _)| !matches!(*n, "_rev" | "_createdAt" | "_updatedAt"))
        .map(|(n, v)| (n.to_owned(), v.clone()))
        .collect();
    *doc = Document::new();
    for (n, v) in keep {
        doc.insert(n, v);
    }
}

#[test]
fn tc_cdc_003_resume_from_every_token_has_no_gap_and_expired_tokens_fail() {
    let (_fs, db) = fresh();
    let src = EngineChangeSource::new(Arc::clone(&db));
    for i in 0..5 {
        db.insert(DB, "a", &doc(i, i)).unwrap();
        db.replace(DB, "b", &Value::Int64(i), &doc(i, i)).ok();
        db.insert(DB, "b", &doc(i, i)).ok();
    }
    let mut s = ChangeStream::new(
        Scope::Database(DB.into()),
        None,
        Position::resolved(Timestamp::MIN),
    );
    let mut items = Vec::new();
    for _ in 0..20 {
        items.extend(s.poll(&src, 2).unwrap());
    }
    let all: Vec<(Timestamp, Vec<u8>)> = changes(&items)
        .iter()
        .map(|e| (e.commit_ts, e.key.clone()))
        .collect();
    assert_eq!(all.len(), 10);
    for (i, item) in items.iter().enumerate() {
        // Through its text form, as a client would keep it.
        let pos = Position::from_text(&item.position().to_text()).unwrap();
        let mut r = ChangeStream::new(Scope::Database(DB.into()), None, pos);
        let rest: Vec<(Timestamp, Vec<u8>)> = changes(&drain(&mut r, &src))
            .iter()
            .map(|e| (e.commit_ts, e.key.clone()))
            .collect();
        let done = changes(&items[..=i]).len();
        assert_eq!(rest, all[done..].to_vec(), "resumed after item {i}");
    }
    // Past the retained history: RGN-1032.
    let first = items[0].position();
    db.query(DB, "INSERT INTO a VALUES {_id: 99, v: 99}", &Params::new())
        .unwrap();
    let ts = db.cdc_resolved(Duration::ZERO).unwrap();
    db.collect_garbage(ts).unwrap();
    let mut late = ChangeStream::new(Scope::Database(DB.into()), None, first);
    let err = late.poll(&src, 10).unwrap_err();
    assert_eq!(err.code(), ErrorCode::ResumeTokenExpired, "{err}");
}

#[test]
fn tc_cdc_004_resolved_checkpoints_hold_back_for_open_transactions() {
    let (_fs, db) = fresh();
    let src = EngineChangeSource::new(Arc::clone(&db));
    let mut s = ChangeStream::new(
        Scope::Database(DB.into()),
        None,
        Position::resolved(Timestamp::MIN),
    );
    // An open interactive transaction holding an intent keeps the resolved timestamp below it.
    let t = db.begin(&rustegon_txn::TxnOptions::default());
    t.insert(DB, "a", &doc(1, 1)).unwrap();
    db.insert(DB, "b", &doc(2, 2)).unwrap();
    let before = drain(&mut s, &src);
    assert!(
        changes(&before).is_empty(),
        "the later commit must wait for the open intent"
    );
    let r1 = last_resolved(&before);
    t.commit().unwrap();
    let after = drain(&mut s, &src);
    let got = changes(&after);
    assert_eq!(got.len(), 2);
    assert!(got.iter().all(|e| e.commit_ts > r1));
    assert!(got[0].commit_ts <= got[1].commit_ts);
    assert!(last_resolved(&after) >= got[1].commit_ts);
}

fn last_resolved(items: &[StreamItem]) -> Timestamp {
    items
        .iter()
        .rev()
        .find_map(|i| match i {
            StreamItem::Resolved { ts, .. } => Some(*ts),
            StreamItem::Change(_) => None,
        })
        .unwrap()
}

#[test]
fn tc_cdc_009_scopes_and_filters_select_events() {
    let (_fs, db) = fresh();
    let src = EngineChangeSource::new(Arc::clone(&db));
    db.create_database("other", &DatabaseOptions::default())
        .unwrap();
    db.query("other", "CREATE COLLECTION a", &Params::new())
        .unwrap();
    db.insert(DB, "a", &doc(1, 10)).unwrap();
    db.insert(DB, "b", &doc(2, 20)).unwrap();
    db.insert("other", "a", &doc(3, 30)).unwrap();
    db.replace(DB, "a", &Value::Int64(1), &doc(1, 11)).unwrap();
    // Counters are not document changes.
    db.increment_counter(DB, "a", &Value::Int64(1), "views", 1)
        .unwrap();
    let count = |scope: Scope, filter: Option<&str>| {
        let mut s = ChangeStream::new(
            scope,
            filter.map(str::to_owned),
            Position::resolved(Timestamp::MIN),
        );
        changes(&drain(&mut s, &src)).len()
    };
    assert_eq!(count(Scope::Cluster, None), 4);
    assert_eq!(count(Scope::Database(DB.into()), None), 3);
    assert_eq!(count(Scope::Collection(DB.into(), "a".into()), None), 2);
    assert_eq!(count(Scope::Cluster, Some("op = 'update'")), 1);
    assert_eq!(count(Scope::Cluster, Some("fullDocument.v >= 20")), 2);
    assert_eq!(count(Scope::Cluster, Some("ns.db = 'other'")), 1);
    let missing = Scope::Collection(DB.into(), "missing".into());
    let err = db.check_change_scope(&missing).unwrap_err();
    assert_eq!(err.code(), ErrorCode::NotFound);
    // A window over a scope that does not exist (yet) is empty, not an error.
    assert_eq!(count(missing, None), 0);
    db.check_change_scope(&Scope::Database(DB.into())).unwrap();
    assert!(EmbeddedDb::check_change_filter("op = ").is_err());
}

#[test]
fn tc_cdc_010_dropped_collections_and_imports_never_break_the_order() {
    let (_fs, db) = fresh();
    let src = EngineChangeSource::new(Arc::clone(&db));
    let mut s = ChangeStream::new(Scope::Cluster, None, Position::resolved(Timestamp::MIN));
    db.insert(DB, "a", &doc(1, 1)).unwrap();
    let first = drain(&mut s, &src);
    assert_eq!(changes(&first).len(), 1);
    assert!(db.drop_collection(DB, "a").unwrap());
    db.insert(DB, "b", &doc(1, 1)).unwrap();
    let r = last_resolved(&first);
    let second = drain(&mut s, &src);
    let got = changes(&second);
    // Versions of a dropped collection are left out; nothing at or below `r` comes back.
    assert_eq!(got.len(), 1);
    assert!(got.iter().all(|e| e.commit_ts > r && e.coll == "b"));
}
