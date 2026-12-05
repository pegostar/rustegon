// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Crash during the expiry re-index after a TTL change (M8a, FR-TTL-002, TC-TTL-011;
//! data-model.md §8 "TTL change").
//!
//! Turning TTL on commits the option and a re-index record in one transaction; the expiry
//! entries of the existing documents follow in their own transactions. `SimFileSystem` halts at
//! every mutating file-system operation of that sequence in turn and then crashes in every
//! [`CrashMode`] (pattern of `index_build_crash.rs`). After reopening far ahead, one sweep pass
//! must leave exactly: every document when the change did not commit, else only the documents
//! that never expire — checked with TTL turned off again, so nothing is merely hidden.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{path::Path, sync::Arc, time::Duration};

use rustegon_catalog::DatabaseOptions;
use rustegon_common::Error;
use rustegon_doc::{Document, Value};
use rustegon_engine::embedded::{EXPIRES_AT, EmbeddedDb};
use rustegon_query::Params;
use rustegon_sim::{
    CrashMode, SimFileSystem,
    workload::{clock::SimClock, rng::SimRng},
};

const DB: &str = "shop";
const COLL: &str = "s";
const T0: Duration = Duration::from_secs(1_000_000);
const DOCS: i64 = 6;

fn open_at(fs: &Arc<SimFileSystem>, start: Duration) -> Result<EmbeddedDb, Error> {
    EmbeddedDb::open(
        Arc::clone(fs) as Arc<dyn rustegon_sim_api::FileSystem>,
        Path::new("/store"),
        Arc::new(SimClock::new(
            start,
            Duration::from_micros(10),
            Duration::from_micros(10),
        )),
        Arc::new(SimRng::new(start.as_secs())),
    )
}

/// Even ids carry an `_expiresAt` already past at `T0`, odd ids none; TTL is off, so all are
/// visible and none has an expiry entry.
fn bootstrapped() -> Arc<SimFileSystem> {
    let fs = Arc::new(SimFileSystem::new());
    let db = open_at(&fs, T0).unwrap();
    db.create_database(DB, &DatabaseOptions::default()).unwrap();
    db.query(DB, "CREATE COLLECTION s", &Params::new()).unwrap();
    for id in 0..DOCS {
        let mut d = Document::new();
        d.insert("_id", Value::Int64(id));
        if id % 2 == 0 {
            let ms = i64::try_from(T0.as_millis()).unwrap() - 60_000;
            d.insert(EXPIRES_AT, Value::DateTime(ms));
        }
        db.insert(DB, COLL, &d).unwrap();
    }
    drop(db);
    fs
}

fn run(fs: &Arc<SimFileSystem>) -> Result<(), Error> {
    let db = open_at(fs, T0 + Duration::from_secs(60))?;
    db.query(DB, "ALTER COLLECTION s SET (ttl = true)", &Params::new())?;
    Ok(())
}

fn count(db: &EmbeddedDb) -> usize {
    db.query(DB, "FROM s", &Params::new()).unwrap().rows.len()
}

fn check(fs: &Arc<SimFileSystem>, ctx: &str) {
    let db = open_at(fs, T0 + Duration::from_secs(7200))
        .unwrap_or_else(|e| panic!("{ctx}: reopen failed: {e}"));
    let on = db
        .collection(DB, COLL)
        .unwrap()
        .unwrap()
        .options
        .ttl
        .is_some();
    let swept = db.ttl_sweep(usize::MAX).unwrap().deleted;
    db.query(DB, "ALTER COLLECTION s SET (ttl = false)", &Params::new())
        .unwrap();
    let all = usize::try_from(DOCS).unwrap();
    if on {
        assert_eq!(count(&db), all / 2, "{ctx}: expired documents left unswept");
        assert!(swept <= (all / 2) as u64, "{ctx}");
    } else {
        assert_eq!((count(&db), swept), (all, 0), "{ctx}");
    }
}

#[test]
fn tc_ttl_011_crash_during_the_expiry_reindex_is_resumed_by_the_sweeper() {
    let fs = bootstrapped();
    let start = fs.op_count();
    run(&fs).unwrap();
    let total = fs.op_count() - start;
    assert!(total > 3, "only {total} crash points");
    for point in 0..total {
        for mode in CrashMode::ALL {
            let fs = bootstrapped();
            fs.halt_after_ops(point);
            let result = run(&fs);
            assert!(fs.is_halted(), "point {point} did not halt ({result:?})");
            fs.crash(point, mode);
            check(&fs, &format!("point {point}/{total} {mode:?}"));
        }
    }
}
