// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Durable data subscriptions on the engine (M8a; FR-CDC-005, AC-CDC-005, TC-CDC-005…008;
//! data-model.md §9, PD-313): acknowledged batches are never delivered again (also after a
//! node crash), unacknowledged ones are redelivered after `ack_timeout`, a detached worker's
//! batch goes to another worker at once, and `concurrent` subscriptions spread partitions over
//! workers while keeping each key's changes in order. Monotonic time is passed explicitly.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::duration_suboptimal_units
)]

use std::{collections::BTreeMap, path::Path, sync::Arc, time::Duration};

use rustegon_catalog::DatabaseOptions;
use rustegon_cdc::{
    ChangeEvent, Scope,
    subscription::{Batch, Mode, SubscriptionOptions, SubscriptionSpec, Subscriptions},
};
use rustegon_common::ErrorCode;
use rustegon_doc::{Document, Value};
use rustegon_engine::embedded::{EmbeddedDb, EngineChangeSource, EngineSubscriptionStore};
use rustegon_mvcc::Timestamp;
use rustegon_query::Params;
use rustegon_sim::{
    CrashMode, SimFileSystem,
    workload::{clock::SimClock, rng::SimRng},
};

const DB: &str = "shop";
const START: Duration = Duration::from_secs(1_767_225_600);

fn open(fs: &Arc<SimFileSystem>, start: Duration) -> Arc<EmbeddedDb> {
    let db = EmbeddedDb::open(
        Arc::clone(fs) as Arc<dyn rustegon_sim_api::FileSystem>,
        Path::new("/store"),
        Arc::new(SimClock::new(
            start,
            Duration::from_micros(10),
            Duration::from_micros(10),
        )),
        Arc::new(SimRng::new(start.as_secs())),
    )
    .unwrap();
    // Batches are read back at once: no resolved-timestamp lag (PD-335).
    db.set_cdc_lag(Duration::ZERO);
    Arc::new(db)
}

fn fresh() -> (Arc<SimFileSystem>, Arc<EmbeddedDb>) {
    let fs = Arc::new(SimFileSystem::new());
    let db = open(&fs, START);
    db.create_database(DB, &DatabaseOptions::default()).unwrap();
    db.query(DB, "CREATE COLLECTION a", &Params::new()).unwrap();
    (fs, db)
}

fn subs(db: &Arc<EmbeddedDb>) -> Subscriptions {
    Subscriptions::new(
        Arc::new(EngineSubscriptionStore::new(Arc::clone(db))),
        Arc::new(EngineChangeSource::new(Arc::clone(db))),
        SubscriptionOptions {
            persist_interval: Duration::ZERO,
            read_interval: Duration::ZERO,
            ..SubscriptionOptions::default()
        },
    )
}

fn spec(name: &str, mode: Mode, batch_max: usize) -> SubscriptionSpec {
    SubscriptionSpec {
        name: name.into(),
        scope: Scope::Collection(DB.into(), "a".into()),
        filter: None,
        full_document: true,
        before: false,
        mode,
        ack_timeout: Duration::from_secs(10),
        batch_max,
    }
}

fn put(db: &EmbeddedDb, id: i64, v: i64) {
    let mut d = Document::new();
    d.insert("_id", Value::Int64(id));
    d.insert("v", Value::Int64(v));
    if db.get(DB, "a", &Value::Int64(id)).unwrap().is_some() {
        db.replace(DB, "a", &Value::Int64(id), &d).unwrap();
    } else {
        db.insert(DB, "a", &d).unwrap();
    }
}

fn ids(b: &Batch) -> Vec<i64> {
    b.events
        .iter()
        .map(|e| match e.id {
            Value::Int64(i) => i,
            ref other => panic!("{other:?}"),
        })
        .collect()
}

const T: Duration = Duration::ZERO;

#[test]
fn tc_cdc_005_acked_batches_are_never_redelivered_also_after_a_crash() {
    let (fs, db) = fresh();
    let s = subs(&db);
    s.create(spec("s", Mode::Single, 3), None, 0).unwrap();
    for id in 0..5 {
        put(&db, id, id);
    }
    let w = s.attach("s").unwrap();
    let b1 = s.next_batch("s", w, T).unwrap().unwrap();
    assert_eq!(ids(&b1), vec![0, 1, 2]);
    s.ack("s", b1.id).unwrap();
    let b2 = s.next_batch("s", w, T).unwrap().unwrap();
    assert_eq!(ids(&b2), vec![3, 4]);
    // b2 is not acknowledged when the node crashes.
    fs.halt_after_ops(0);
    drop(s);
    drop(db);
    fs.crash(7, CrashMode::Clean);
    let db = open(&fs, START + Duration::from_secs(10));
    let s = subs(&db);
    let w = s.attach("s").unwrap();
    let again = s.next_batch("s", w, T).unwrap().unwrap();
    assert_eq!(
        ids(&again),
        vec![3, 4],
        "the unacknowledged batch comes again, b1 never"
    );
    s.ack("s", again.id).unwrap();
    assert!(s.next_batch("s", w, T).unwrap().is_none());
    put(&db, 9, 9);
    assert_eq!(ids(&s.next_batch("s", w, T).unwrap().unwrap()), vec![9]);
    // The listing shows the persisted progress; a deleted subscription refuses its workers.
    assert_eq!(s.list().unwrap().len(), 1);
    assert!(s.delete("s").unwrap());
    let err = s.next_batch("s", w, T).unwrap_err();
    assert_eq!(err.code(), ErrorCode::NotFound);
    let err = s.create(spec("", Mode::Single, 3), None, 0).unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
}

#[test]
fn tc_cdc_006_unacked_batches_are_redelivered_after_the_ack_timeout() {
    let (_fs, db) = fresh();
    let s = subs(&db);
    s.create(spec("s", Mode::Single, 100), None, 0).unwrap();
    let err = s.create(spec("s", Mode::Single, 100), None, 0).unwrap_err();
    assert_eq!(err.code(), ErrorCode::AlreadyExists);
    put(&db, 1, 1);
    let w1 = s.attach("s").unwrap();
    let w2 = s.attach("s").unwrap();
    let b = s.next_batch("s", w1, T).unwrap().unwrap();
    // Before the timeout nobody gets anything more.
    let t5 = Duration::from_secs(5);
    assert!(s.next_batch("s", w2, t5).unwrap().is_none());
    assert!(s.next_batch("s", w1, t5).unwrap().is_none());
    // After it, the same batch goes to the next worker asking.
    let t11 = Duration::from_secs(11);
    let again = s.next_batch("s", w2, t11).unwrap().unwrap();
    assert_eq!((again.id, ids(&again)), (b.id, ids(&b)));
    s.ack("s", again.id).unwrap();
    // The late acknowledgement of the first delivery is harmless.
    s.ack("s", b.id).unwrap();
    assert!(s.next_batch("s", w1, t11).unwrap().is_none());
}

#[test]
fn tc_cdc_007_a_detached_workers_batch_fails_over_at_once() {
    let (_fs, db) = fresh();
    let s = subs(&db);
    s.create(spec("s", Mode::Single, 100), None, 0).unwrap();
    put(&db, 1, 1);
    let w1 = s.attach("s").unwrap();
    let w2 = s.attach("s").unwrap();
    let b = s.next_batch("s", w1, T).unwrap().unwrap();
    // Single mode: one active worker.
    put(&db, 2, 2);
    assert!(s.next_batch("s", w2, T).unwrap().is_none());
    s.detach("s", w1);
    let taken = s.next_batch("s", w2, T).unwrap().unwrap();
    assert_eq!(taken.id, b.id);
    s.ack("s", taken.id).unwrap();
    assert_eq!(ids(&s.next_batch("s", w2, T).unwrap().unwrap()), vec![2]);
}

#[test]
fn tc_cdc_008_concurrent_workers_keep_per_key_order_and_resume_after_restart() {
    let (fs, db) = fresh();
    let s = subs(&db);
    s.create(spec("s", Mode::Concurrent { partitions: 4 }, 5), None, 0)
        .unwrap();
    for round in 0..4 {
        for id in 0..12 {
            put(&db, id, round * 100 + id);
        }
    }
    let workers = [s.attach("s").unwrap(), s.attach("s").unwrap()];
    let mut delivered: Vec<(usize, ChangeEvent)> = Vec::new();
    let mut acked = 0;
    let mut used = [false; 2];
    // Round-robin until both are idle; stop acknowledging half way to leave work in flight.
    loop {
        let mut any = false;
        for (wi, w) in workers.iter().enumerate() {
            if let Some(b) = s.next_batch("s", *w, T).unwrap() {
                any = true;
                used[wi] = true;
                delivered.extend(b.events.iter().cloned().map(|e| (wi, e)));
                if acked < 4 {
                    s.ack("s", b.id).unwrap();
                    acked += 1;
                }
            }
        }
        if !any {
            break;
        }
    }
    assert!(used[0] && used[1], "both workers must get partitions");
    // Restart: acknowledged batches stay done, the rest comes again.
    drop(s);
    let s = subs(&db);
    let w = s.attach("s").unwrap();
    while let Some(b) = s.next_batch("s", w, T).unwrap() {
        delivered.extend(b.events.iter().cloned().map(|e| (9, e)));
        s.ack("s", b.id).unwrap();
    }
    // Exactly the 48 changes after dedup, each key's in commit order in delivery order.
    // A redelivery repeats events, but a key's new events never come before its older ones.
    let mut seen: BTreeMap<(Vec<u8>, Timestamp), usize> = BTreeMap::new();
    let mut newest: BTreeMap<Vec<u8>, Timestamp> = BTreeMap::new();
    for (_, e) in &delivered {
        let n = seen.entry((e.key.clone(), e.commit_ts)).or_default();
        *n += 1;
        if *n == 1 {
            if let Some(t) = newest.get(&e.key) {
                assert!(e.commit_ts > *t, "a key's change came before an older one");
            }
            newest.insert(e.key.clone(), e.commit_ts);
        }
    }
    assert_eq!(seen.len(), 48);
    assert!(
        seen.values().any(|n| *n > 1),
        "the restart must redeliver the unacked batches"
    );
    drop(fs);
}
