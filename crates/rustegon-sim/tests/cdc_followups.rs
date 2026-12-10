// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Change data capture, server-side follow-ups (M8a lane CS; data-model.md §9, §12):
//! - TC-CDC-013 (FR-CDC-004, PD-335): the lag of resolved timestamps, 3 s by default — an
//!   open change stream no longer pushes a serializable transaction that lives 1–2 s, and
//!   events arrive once the lag has passed;
//! - TC-CDC-014 (FR-CDC-005, PD-336): RGQL `CREATE CHANGE SUBSCRIPTION`;
//! - TC-TTL-008 (FR-TTL-002, PD-337): `reason: "ttl"` on the delete events of TTL deletes,
//!   also after a crash;
//! - TC-CDC-015 (FR-CDC-005, PD-338): a subscription holds MVCC GC back at its oldest
//!   acknowledged frontier, up to the retention bound, also after a crash.

#![allow(
    clippy::many_single_char_names,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::duration_suboptimal_units
)]

use std::{path::Path, sync::Arc, time::Duration};

use rustegon_catalog::DatabaseOptions;
use rustegon_cdc::{
    ChangeEvent, ChangeSource, ChangeStream, Op, Position, Reason, Scope, StreamItem,
    subscription::{
        DEFAULT_ACK_TIMEOUT, MAX_BATCH, Mode, SubscriptionOptions, SubscriptionSpec, Subscriptions,
    },
};
use rustegon_common::ErrorCode;
use rustegon_doc::{Document, Value};
use rustegon_engine::{
    Isolation, TxnOptions,
    embedded::{DEFAULT_CDC_LAG, EmbeddedDb, EngineChangeSource, EngineSubscriptionStore},
};
use rustegon_mvcc::{Timestamp, just_below};
use rustegon_query::Params;
use rustegon_sim::{
    CrashMode, SimFileSystem,
    workload::{clock::SimClock, rng::SimRng},
};

const DB: &str = "shop";
/// 2026-01-01T00:00:00Z.
const START: Duration = Duration::from_secs(1_767_225_600);
const T: Duration = Duration::ZERO;

struct Env {
    fs: Arc<SimFileSystem>,
    db: Arc<EmbeddedDb>,
    clock: Arc<SimClock>,
}

fn open(fs: &Arc<SimFileSystem>, start: Duration) -> Env {
    // 10 µs per clock reading: only `advance` moves time far.
    let clock = Arc::new(SimClock::new(
        start,
        Duration::from_micros(10),
        Duration::from_micros(10),
    ));
    let db = Arc::new(
        EmbeddedDb::open(
            Arc::clone(fs) as Arc<dyn rustegon_sim_api::FileSystem>,
            Path::new("/store"),
            Arc::clone(&clock) as Arc<dyn rustegon_sim_api::Clock>,
            Arc::new(SimRng::new(start.as_secs())),
        )
        .unwrap(),
    );
    Env {
        fs: Arc::clone(fs),
        db,
        clock,
    }
}

fn fresh() -> Env {
    let e = open(&Arc::new(SimFileSystem::new()), START);
    e.db.create_database(DB, &DatabaseOptions::default())
        .unwrap();
    e.q("CREATE COLLECTION a");
    e
}

impl Env {
    fn q(&self, text: &str) {
        self.db
            .query(DB, text, &Params::new())
            .unwrap_or_else(|e| panic!("{text}: {e}"));
    }

    fn now(&self) -> Timestamp {
        Timestamp::new(u64::try_from(self.clock.peek().as_nanos()).unwrap(), 0)
    }

    /// Crashes the node and reopens the store `later` after the crash.
    fn crash(self, seed: u64, mode: CrashMode, later: Duration) -> Self {
        let at = self.clock.peek() + later;
        let fs = Arc::clone(&self.fs);
        fs.halt_after_ops(0);
        drop(self);
        fs.crash(seed, mode);
        open(&fs, at)
    }

    fn put(&self, coll: &str, id: i64, v: i64) {
        let d = doc(id, v);
        if self.db.get(DB, coll, &Value::Int64(id)).unwrap().is_some() {
            self.db.replace(DB, coll, &Value::Int64(id), &d).unwrap();
        } else {
            self.db.insert(DB, coll, &d).unwrap();
        }
    }

    fn subs(&self) -> Subscriptions {
        Subscriptions::new(
            Arc::new(EngineSubscriptionStore::new(Arc::clone(&self.db))),
            Arc::new(EngineChangeSource::new(Arc::clone(&self.db))),
            SubscriptionOptions {
                persist_interval: Duration::ZERO,
                read_interval: Duration::ZERO,
                ..SubscriptionOptions::default()
            },
        )
    }
}

fn doc(id: i64, v: i64) -> Document {
    let mut d = Document::new();
    d.insert("_id", Value::Int64(id));
    d.insert("v", Value::Int64(v));
    d
}

fn scope(coll: &str) -> Scope {
    Scope::Collection(DB.into(), coll.into())
}

fn spec(name: &str) -> SubscriptionSpec {
    SubscriptionSpec {
        name: name.into(),
        scope: scope("a"),
        filter: None,
        full_document: true,
        before: true,
        mode: Mode::Single,
        ack_timeout: Duration::from_secs(10),
        batch_max: MAX_BATCH,
    }
}

fn changes(items: Vec<StreamItem>) -> Vec<ChangeEvent> {
    items
        .into_iter()
        .filter_map(|i| match i {
            StreamItem::Change(e) => Some(e),
            StreamItem::Resolved { .. } => None,
        })
        .collect()
}

fn resolved(items: &[StreamItem]) -> Timestamp {
    items
        .iter()
        .rev()
        .find_map(|i| match i {
            StreamItem::Resolved { ts, .. } => Some(*ts),
            StreamItem::Change(_) => None,
        })
        .expect("every poll ends with a checkpoint")
}

fn int(v: &Value) -> i64 {
    match v {
        Value::Int64(i) => *i,
        other => panic!("{other:?}"),
    }
}

/// A serializable transaction that reads, lives 1.5 s while a change stream polls every
/// 100 ms, then writes and commits: how far its commit timestamp is from its start.
fn commit_distance(e: &Env) -> Duration {
    let src = EngineChangeSource::new(Arc::clone(&e.db));
    let mut stream = ChangeStream::new(
        scope("a"),
        None,
        Position::resolved(src.resolved().unwrap()),
    );
    let begun = e.clock.peek();
    let t =
        e.db.begin(&TxnOptions::with_isolation(Isolation::Serializable));
    assert!(t.get(DB, "a", &Value::Int64(1)).unwrap().is_some());
    for _ in 0..15 {
        e.clock.advance(Duration::from_millis(100));
        stream.poll(&src, 100).unwrap();
    }
    let id = i64::try_from(begun.as_nanos() % 1_000_000_007).unwrap();
    t.insert(DB, "a", &doc(id, 0)).unwrap();
    let commit = t.commit().unwrap().commit_ts;
    Duration::from_nanos(commit.wall).saturating_sub(begun)
}

#[test]
fn tc_cdc_013_default_lag_does_not_push_a_transaction_of_two_seconds() {
    let e = fresh();
    e.put("a", 1, 0);
    assert_eq!(e.db.cdc_lag(), DEFAULT_CDC_LAG);
    assert_eq!(DEFAULT_CDC_LAG, Duration::from_secs(3));
    // Default: the stream's resolved timestamps stay 3 s back, below the transaction, which
    // commits at its own timestamp.
    let d = commit_distance(&e);
    assert!(d < Duration::from_millis(50), "pushed by {d:?}");
    // Lag 0 (still allowed): every poll raises the low-water mark to now, so the write lands
    // above the last poll, 1.5 s after the transaction began.
    e.db.set_cdc_lag(Duration::ZERO);
    let d = commit_distance(&e);
    assert!(d >= Duration::from_millis(1400), "not pushed: {d:?}");
}

#[test]
fn tc_cdc_013_events_arrive_once_the_configured_lag_has_passed() {
    let e = fresh();
    let src = EngineChangeSource::new(Arc::clone(&e.db));
    let mut stream = ChangeStream::new(
        scope("a"),
        None,
        Position::resolved(src.resolved().unwrap()),
    );
    for (lag, id) in [(DEFAULT_CDC_LAG, 1), (Duration::from_millis(500), 2)] {
        e.db.set_cdc_lag(lag);
        e.put("a", id, 0);
        // Not yet: the checkpoint trails the clock by the lag.
        let items = stream.poll(&src, 100).unwrap();
        let behind = Duration::from_nanos(e.now().wall - resolved(&items).wall);
        assert!(changes(items).is_empty(), "lag {lag:?}: delivered early");
        assert!(
            behind >= lag && behind < lag + Duration::from_millis(10),
            "lag {lag:?}: checkpoint {behind:?} behind"
        );
        e.clock
            .advance(lag.saturating_sub(Duration::from_millis(10)));
        assert_eq!(changes(stream.poll(&src, 100).unwrap()).len(), 0);
        e.clock.advance(Duration::from_millis(20));
        let got = changes(stream.poll(&src, 100).unwrap());
        assert_eq!(got.iter().map(|c| int(&c.id)).collect::<Vec<_>>(), [id]);
    }
    // A source with a lag of its own ignores the store's.
    e.put("a", 3, 0);
    let now = EngineChangeSource::new(Arc::clone(&e.db)).with_lag(Duration::ZERO);
    assert_eq!(changes(stream.poll(&now, 100).unwrap()).len(), 1);
}

#[test]
fn tc_cdc_014_create_change_subscription_statement() {
    let e = fresh();
    e.db.set_cdc_lag(Duration::ZERO);
    e.q("CREATE CHANGE SUBSCRIPTION paid ON a WHERE op = 'update' AND fullDocument.v = 2");
    e.q("CREATE CHANGE SUBSCRIPTION everything ON shop.a");
    let s = e.subs();
    let list = s.list().unwrap();
    assert_eq!(
        list.iter()
            .map(|r| r.spec.name.as_str())
            .collect::<Vec<_>>(),
        ["everything", "paid"]
    );
    let paid = &list[1];
    assert_eq!(paid.spec.scope, scope("a"));
    assert_eq!(paid.spec.mode, Mode::Single);
    assert_eq!(paid.spec.ack_timeout, DEFAULT_ACK_TIMEOUT);
    assert_eq!(paid.spec.batch_max, MAX_BATCH);
    assert!(!paid.spec.full_document && !paid.spec.before);
    assert_eq!(paid.frontiers.len(), 1);
    // The stored filter is RGQL text a `CreateSubscription` filter accepts.
    EmbeddedDb::check_change_filter(paid.spec.filter.as_deref().unwrap()).unwrap();
    assert_eq!(list[0].spec.filter, None);

    // From now, filtered.
    e.put("a", 1, 1);
    e.put("a", 1, 2);
    e.put("a", 2, 2);
    let w = s.attach("paid").unwrap();
    let b = s.next_batch("paid", w, T).unwrap().unwrap();
    assert_eq!(
        b.events
            .iter()
            .map(|c| (c.op, int(&c.id)))
            .collect::<Vec<_>>(),
        [(Op::Update, 1)]
    );
    let w = s.attach("everything").unwrap();
    assert_eq!(
        s.next_batch("everything", w, T)
            .unwrap()
            .unwrap()
            .events
            .len(),
        3
    );

    // The errors of `CreateSubscription`.
    let err = |text: &str| e.db.query(DB, text, &Params::new()).unwrap_err().code();
    assert_eq!(
        err("CREATE CHANGE SUBSCRIPTION paid ON a"),
        ErrorCode::AlreadyExists
    );
    assert_eq!(
        err("CREATE CHANGE SUBSCRIPTION x ON ghost"),
        ErrorCode::NotFound
    );
    assert_eq!(
        err("CREATE CHANGE SUBSCRIPTION x ON nodb.a"),
        ErrorCode::NotFound
    );
    assert_eq!(
        err("CREATE CHANGE SUBSCRIPTION x ON a WHERE commitTs < now()"),
        ErrorCode::InvalidArgument
    );
    let long = "n".repeat(129);
    assert_eq!(
        err(&format!("CREATE CHANGE SUBSCRIPTION {long} ON a")),
        ErrorCode::InvalidArgument
    );
    // DDL: not inside an interactive transaction.
    let t = e.db.begin(&TxnOptions::default());
    let in_txn = t
        .query(DB, "CREATE CHANGE SUBSCRIPTION y ON a", &Params::new())
        .unwrap_err();
    assert_eq!(in_txn.code(), ErrorCode::InvalidArgument, "{in_txn}");
    assert_eq!(e.subs().list().unwrap().len(), 2);
}

/// Expiring documents and a user delete, swept: `(id, reason)` of the delete events.
fn delete_reasons(e: &Env, filter: Option<&str>) -> Vec<(i64, Reason)> {
    let src = EngineChangeSource::new(Arc::clone(&e.db)).with_lag(Duration::ZERO);
    let mut stream = ChangeStream::new(
        scope("s"),
        filter.map(str::to_owned),
        Position::resolved(Timestamp::MIN),
    );
    let events = changes(stream.poll(&src, 1000).unwrap());
    for c in events.iter().filter(|c| c.op != Op::Delete) {
        assert_eq!(c.reason, Reason::User, "{:?} of {:?}", c.op, c.id);
    }
    events
        .iter()
        .filter(|c| c.op == Op::Delete)
        .map(|c| {
            let text = c.to_document(false, false);
            assert_eq!(
                text.get("reason"),
                Some(&Value::String(c.reason.as_str().into()))
            );
            (int(&c.id), c.reason)
        })
        .collect()
}

#[test]
fn tc_ttl_008_ttl_deletes_carry_reason_ttl_also_after_a_crash() {
    for (n, mode) in CrashMode::ALL.into_iter().enumerate() {
        let e = fresh();
        e.q("CREATE COLLECTION s WITH (ttl = true)");
        e.q("CREATE UNIQUE INDEX ux ON s (v)");
        let expiring = |id: i64, v: i64, secs: u64| {
            let mut d = doc(id, v);
            let at = e.clock.peek() + Duration::from_secs(secs);
            d.insert(
                "_expiresAt",
                Value::DateTime(i64::try_from(at.as_millis()).unwrap()),
            );
            e.db.insert(DB, "s", &d).unwrap();
        };
        expiring(1, 1, 10);
        e.put("s", 2, 2);
        expiring(3, 3, 10);
        expiring(4, 4, 10);
        e.clock.advance(Duration::from_secs(11));
        // A client's delete; a write taking the unique key of expired document 4 deletes it
        // (PD-297); the sweeper deletes 1 and 3.
        e.db.delete(DB, "s", &Value::Int64(2)).unwrap();
        e.put("s", 5, 4);
        assert_eq!(e.db.ttl_sweep(usize::MAX).unwrap().deleted, 2);
        let expected = [
            (1, Reason::Ttl),
            (2, Reason::User),
            (3, Reason::Ttl),
            (4, Reason::Ttl),
        ];
        let sorted = |mut v: Vec<(i64, Reason)>| {
            v.sort_by_key(|(id, _)| *id);
            v
        };
        assert_eq!(sorted(delete_reasons(&e, None)), expected);
        // `reason` is part of the event document a filter sees.
        assert_eq!(
            sorted(delete_reasons(&e, Some("reason = 'ttl'"))),
            [(1, Reason::Ttl), (3, Reason::Ttl), (4, Reason::Ttl)]
        );
        // The markers are invisible: the collection holds document 5 only, with TTL off too.
        e.q("ALTER COLLECTION s SET (ttl = false)");
        let rows = e.db.query(DB, "FROM s", &Params::new()).unwrap().rows;
        assert_eq!(rows.len(), 1, "{rows:?}");

        // The same history after a crash: the marker committed with its delete.
        let e = e.crash(n as u64, mode, Duration::from_secs(1));
        assert_eq!(sorted(delete_reasons(&e, None)), expected, "{mode:?}");
        // A new document under an id the TTL deleted, deleted by a client: a user delete.
        e.put("s", 1, 9);
        e.db.delete(DB, "s", &Value::Int64(1)).unwrap();
        let again = delete_reasons(&e, None);
        assert_eq!(
            again
                .iter()
                .filter(|r| r.0 == 1)
                .map(|r| r.1)
                .collect::<Vec<_>>(),
            [Reason::Ttl, Reason::User],
            "{mode:?}"
        );
        // GC collects the markers with the history: nothing is left for a second pass.
        e.clock.advance(Duration::from_secs(60));
        assert!(e.db.collect_garbage(e.now()).unwrap().versions_removed > 0);
        assert_eq!(e.db.collect_garbage(e.now()).unwrap().versions_removed, 0);
    }
}

#[test]
fn tc_cdc_015_a_subscription_holds_gc_at_its_frontier_up_to_the_retention() {
    let e = fresh();
    e.db.set_cdc_lag(Duration::ZERO);
    // History older than the subscription: garbage.
    for v in 0..5 {
        e.put("a", 1, v);
    }
    // Without subscriptions the pass is `collect_garbage`.
    let before = e.now();
    let out =
        e.db.collect_garbage_holding_subscriptions(just_below(before), Timestamp::MIN)
            .unwrap();
    assert_eq!(out.threshold, just_below(before));
    assert!(out.versions_removed >= 4, "{}", out.versions_removed);

    let s = e.subs();
    let record = s.create(spec("s"), None, 0).unwrap();
    let frontier = record.frontiers[0].lower_bound();
    // A start below the retained history is refused at creation.
    let old = Position::resolved(just_below(out.threshold));
    assert_eq!(
        s.create(spec("old"), Some(old), 0).unwrap_err().code(),
        ErrorCode::ResumeTokenExpired
    );
    for v in 5..9 {
        e.put("a", 1, v);
    }
    e.put("a", 2, 0);
    e.db.delete(DB, "a", &Value::Int64(2)).unwrap();
    let src = EngineChangeSource::new(Arc::clone(&e.db));
    let expected = changes(
        ChangeStream::new(scope("a"), None, record.frontiers[0].clone())
            .poll(&src, 1000)
            .unwrap(),
    );
    assert_eq!(expected.len(), 6);
    assert!(
        expected
            .iter()
            .skip(1)
            .all(|c| c.op == Op::Insert || c.before.is_some())
    );

    // An hour later, well past any `gc.ttl` asked for: the threshold stops at the frontier.
    e.clock.advance(Duration::from_secs(3600));
    let out =
        e.db.collect_garbage_holding_subscriptions(e.now(), Timestamp::MIN)
            .unwrap();
    assert_eq!(out.threshold, frontier);
    assert_eq!(e.db.gc_threshold(), frontier);

    // The same after a crash: the hold comes from the persisted frontier.
    drop(s);
    let e = e.crash(1, CrashMode::Clean, Duration::from_secs(3600));
    e.db.set_cdc_lag(Duration::ZERO);
    let out =
        e.db.collect_garbage_holding_subscriptions(e.now(), Timestamp::MIN)
            .unwrap();
    assert_eq!(out.threshold, frontier);
    // Every change since the frontier is delivered, with the version it replaced.
    let s = e.subs();
    let w = s.attach("s").unwrap();
    let batch = s.next_batch("s", w, T).unwrap().unwrap();
    assert_eq!(batch.events, expected);

    // An acknowledgement moves the frontier, and GC follows it — not further.
    s.ack("s", batch.id).unwrap();
    let last = expected.last().unwrap().commit_ts;
    let out =
        e.db.collect_garbage_holding_subscriptions(e.now(), Timestamp::MIN)
            .unwrap();
    assert_eq!(out.threshold, just_below(last));
    assert!(out.versions_removed > 0);
    e.put("a", 1, 100);
    let next = s.next_batch("s", w, T).unwrap().unwrap();
    assert_eq!(next.events.len(), 1);
    assert_eq!(
        next.events[0].before.as_ref().and_then(|d| d.get("v")),
        Some(&Value::Int64(8))
    );
    s.ack("s", next.id).unwrap();

    // The bound: a frontier older than the floor no longer holds GC, and the subscription
    // then fails with RGN-1032 (data-model.md §9).
    let held = s.list().unwrap()[0].frontiers[0].lower_bound();
    e.put("a", 1, 101);
    drop(s);
    e.clock.advance(Duration::from_secs(48 * 3600));
    let floor = Timestamp::new(e.now().wall - 24 * 3_600_000_000_000, 0);
    assert!(held < floor);
    let out =
        e.db.collect_garbage_holding_subscriptions(e.now(), floor)
            .unwrap();
    assert_eq!(out.threshold, e.db.gc_threshold());
    assert!(out.threshold > floor, "held at {}", out.threshold);
    let s = e.subs();
    let w = s.attach("s").unwrap();
    assert_eq!(
        s.next_batch("s", w, T).unwrap_err().code(),
        ErrorCode::ResumeTokenExpired
    );
}
