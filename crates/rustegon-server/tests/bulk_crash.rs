// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! AC-BLK-001 crash injection (FR-BLK-001, transactions.md §6, PD-272; TC-BLK-001 crash
//! variant): `DocumentService::bulk_write` runs over an engine on the simulated file system;
//! the process dies after `n` mutating file-system operations of the bulk (every `n` from the
//! first operation to past the acknowledgement) and the machine loses power in each
//! [`CrashMode`] (clean, torn log tail, zero-filled tail, journaled namespace). After reopening:
//! - `ATOMIC` / `AUTO` (one transaction): every operation's effect is visible or none is, never
//!   a prefix; an acknowledged bulk is fully visible.
//! - `NON_ATOMIC`: each chunk is all or nothing, the chunks that reached the disk are a prefix
//!   of the chunks, and every chunk acknowledged without errors is visible.
//!
//! The bulk mixes every operation kind (insert, replace, update, upsert of an existing and of a
//! new document, delete), each on its own document, and pads the documents so a commit record
//! spans many bytes (torn writes land inside it). `RUSTEGON_BLK_CRASH_SEEDS` (default 8) sets
//! how many crash seeds (which unsynced bytes survive) run per (crash point, mode).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{collections::BTreeSet, path::Path, sync::Arc, time::Duration};

use rustegon_catalog::DatabaseOptions;
use rustegon_common::{Error, ErrorCode};
use rustegon_doc::{Document, Value};
use rustegon_engine::EmbeddedDb;
use rustegon_query::{
    Params,
    ast::{Expr, Literal, Path as FieldPath, UpdateOp},
};
use rustegon_server::{
    Executor,
    services::{
        AtomicMode, BulkOp, BulkOptions, BulkWriteOutput, DataPlaneConfig, NodeIdentity,
        RequestContext, ServiceDeps, Services, Target, WriteOptions,
    },
};
use rustegon_sim::{
    CrashMode, SimFileSystem,
    workload::{clock::SimClock, rng::SimRng},
};
use rustegon_sim_api::{Clock, FileSystem, SystemClock};

const T0: Duration = Duration::from_secs(1_700_000_000);
const ROOT: &str = "/store";
const DB: &str = "shop";
const COLL: &str = "items";
/// Operations of the bulk; each touches its own document `_id = index`.
const OPS: i64 = 24;
/// `chunk_size` of the `NON_ATOMIC` runs: 6 chunks, each mixing operation kinds.
const CHUNK: u32 = 4;

/// One simulated machine.
struct World {
    fs: Arc<SimFileSystem>,
    clock: Arc<SimClock>,
}

impl World {
    fn new() -> Self {
        Self {
            fs: Arc::new(SimFileSystem::new()),
            clock: Arc::new(SimClock::new(
                T0,
                Duration::from_micros(10),
                Duration::from_micros(10),
            )),
        }
    }

    fn open(&self) -> Arc<EmbeddedDb> {
        Arc::new(
            EmbeddedDb::open(
                Arc::clone(&self.fs) as Arc<dyn FileSystem>,
                Path::new(ROOT),
                Arc::clone(&self.clock) as Arc<dyn Clock>,
                Arc::new(SimRng::new(3)),
            )
            .unwrap_or_else(|e| panic!("open: {e}")),
        )
    }

    /// The data-plane services over `db`. They get the real clock: their background sweep
    /// sleeps in a loop, and on the simulated clock every sleep jumps time forward, so the
    /// engine's transactions would outlive `txn.max_duration` at once.
    fn services(db: &Arc<EmbeddedDb>) -> Services {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
        Services::new(
            ServiceDeps {
                executor: Executor::new(Arc::clone(&clock), 4),
                clock,
                rng: Arc::new(SimRng::new(5)),
            },
            NodeIdentity::default(),
        )
        .with_engine(Arc::clone(db), DataPlaneConfig::default())
    }
}

/// The kind of operation `i` of the bulk.
fn kind(i: i64) -> i64 {
    i % 6
}

fn doc(id: i64, v: i64) -> Document {
    Document::try_from_fields(vec![
        ("_id".to_owned(), Value::Int64(id)),
        ("v".to_owned(), Value::Int64(v)),
        (
            "pad".to_owned(),
            Value::String(format!("{id}-{}", "x".repeat(300))),
        ),
    ])
    .unwrap()
}

/// `v` of every document the bulk touches before it runs (`None`: absent).
fn before(id: i64) -> Option<i64> {
    match kind(id) {
        0 | 4 => None, // insert, upsert of a new document
        _ => Some(0),
    }
}

/// `v` of every document the bulk touches once it is applied.
fn after(id: i64) -> Option<i64> {
    match kind(id) {
        5 => None, // delete
        _ => Some(1),
    }
}

fn operations() -> Vec<BulkOp> {
    (0..OPS)
        .map(|i| match kind(i) {
            0 => BulkOp::Insert {
                document: doc(i, 1),
            },
            1 => BulkOp::Replace {
                id: Value::Int64(i),
                document: doc(i, 1),
                if_rev: None,
            },
            2 => BulkOp::Update {
                id: Value::Int64(i),
                operations: vec![UpdateOp::Inc {
                    path: FieldPath::fields(["v"]),
                    by: Expr::Literal(Literal::Int(1)),
                }],
                if_rev: None,
            },
            3 | 4 => BulkOp::Upsert {
                document: doc(i, 1),
            },
            _ => BulkOp::Delete {
                id: Value::Int64(i),
                if_rev: None,
            },
        })
        .collect()
}

/// A store holding the documents the bulk expects (acknowledged, hence durable).
fn populated(world: &World) -> Arc<EmbeddedDb> {
    let db = world.open();
    db.create_database(DB, &DatabaseOptions::default()).unwrap();
    for id in (0..OPS).filter(|id| before(*id).is_some()) {
        db.insert(DB, COLL, &doc(id, 0)).unwrap();
    }
    db
}

/// Whether the effect of operation `id` is visible; panics on a state that is neither the
/// before nor the after image (a torn document).
fn applied(db: &EmbeddedDb, id: i64, ctx: &str) -> bool {
    let got = db
        .get(DB, COLL, &Value::Int64(id))
        .unwrap_or_else(|e| panic!("{ctx}: get {id}: {e}"))
        .map(|d| match d.get("v") {
            Some(Value::Int64(v)) => *v,
            other => panic!("{ctx}: {id} has v = {other:?}"),
        });
    if got == after(id) {
        true
    } else {
        assert_eq!(got, before(id), "{ctx}: document {id}");
        false
    }
}

async fn run_bulk(services: &Services, atomic: AtomicMode) -> Result<BulkWriteOutput, Error> {
    let data = services.data().unwrap();
    let deps = services.deps();
    let ctx = RequestContext::internal(deps.clock.as_ref(), deps.rng.as_ref());
    data.document
        .bulk_write(
            &ctx,
            &Target {
                database: DB.into(),
                collection: COLL.into(),
                txn_id: None,
            },
            operations(),
            BulkOptions {
                ordered: false,
                atomic,
                chunk_size: CHUNK,
            },
            Params::default(),
            WriteOptions::default(),
        )
        .await
}

fn seeds() -> u64 {
    std::env::var("RUSTEGON_BLK_CRASH_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8)
        .max(1)
}

/// Mutating file-system operations of one uncrashed bulk (the crash points to sweep), after
/// checking that it applies every operation.
async fn ops_of_bulk(atomic: AtomicMode) -> u64 {
    let world = World::new();
    let db = populated(&world);
    let services = World::services(&db);
    let start = world.fs.op_count();
    let out = run_bulk(&services, atomic).await.unwrap();
    assert!(out.errors.is_empty(), "{:?}", out.errors);
    let total = world.fs.op_count() - start;
    for id in 0..OPS {
        assert!(applied(&db, id, "no crash"), "operation {id} not applied");
    }
    assert!(total > 0, "the bulk wrote nothing");
    total
}

/// Runs the bulk with a crash after `n` of its file-system operations (`n >= total`: after the
/// acknowledgement), then reopens the store and returns the call's outcome and, per operation,
/// whether its effect survived.
async fn crash_at(
    atomic: AtomicMode,
    n: u64,
    mode: CrashMode,
    seed: u64,
) -> (Result<BulkWriteOutput, Error>, Vec<bool>, String) {
    let world = World::new();
    let db = populated(&world);
    let services = World::services(&db);
    world.fs.halt_after_ops(n);
    let result = run_bulk(&services, atomic).await;
    drop(services);
    world.fs.crash(seed, mode);
    world.clock.advance(Duration::from_secs(5));
    drop(db);
    let ctx = format!("{atomic:?} op {n} {mode:?} seed {seed}");
    let db = world.open();
    let survived = (0..OPS).map(|id| applied(&db, id, &ctx)).collect();
    (result, survived, ctx)
}

/// TC-BLK-001 crash variant (AC-BLK-001, FR-BLK-001): an `ATOMIC` (and an `AUTO`, single
/// transaction) bulk crashed at any file-system operation — before, during or after its commit,
/// with clean or torn log tails — recovers to all of its effects or none; an acknowledged bulk
/// survives whole.
#[tokio::test]
async fn ac_blk_001_atomic_bulk_is_all_or_nothing_under_crash_injection() {
    for atomic in [AtomicMode::Atomic, AtomicMode::Auto] {
        let total = ops_of_bulk(atomic).await;
        let (mut none, mut all, mut errors) = (0, 0, BTreeSet::new());
        for n in 0..=total {
            for mode in CrashMode::ALL {
                for s in 0..seeds() {
                    let (result, seen, ctx) = crash_at(atomic, n, mode, n * 1000 + s).await;
                    let visible = seen.iter().filter(|v| **v).count();
                    assert!(
                        visible == 0 || visible == seen.len(),
                        "{ctx}: partial bulk visible: {seen:?} (call: {result:?})"
                    );
                    if let Ok(out) = &result {
                        assert!(out.errors.is_empty(), "{ctx}: {:?}", out.errors);
                        assert_eq!(visible, seen.len(), "{ctx}: acknowledged bulk lost");
                    }
                    if visible == 0 {
                        none += 1;
                    } else {
                        all += 1;
                    }
                    if let Err(e) = result {
                        errors.insert(e.to_string());
                    }
                }
            }
        }
        eprintln!("{atomic:?}: {total} crash points, none {none}, all {all}, errors {errors:?}");
        // The sweep reaches both outcomes, so it really crosses the commit point.
        assert!(none > 0 && all > 0, "{atomic:?}: none {none}, all {all}");
    }
}

/// AC-BLK-001 (FR-BLK-001): a `NON_ATOMIC` bulk crashed at any file-system operation recovers
/// with every chunk all or nothing, the surviving chunks a prefix of the chunks, and every
/// chunk acknowledged without errors durable.
#[tokio::test]
async fn ac_blk_001_non_atomic_chunks_are_all_or_nothing_and_acknowledged_chunks_survive_crash() {
    let size = usize::try_from(CHUNK).unwrap();
    let total = ops_of_bulk(AtomicMode::NonAtomic).await;
    let (mut partial_runs, mut outcome_unknown, mut errors) = (0, 0, BTreeSet::new());
    for n in 0..=total {
        for mode in CrashMode::ALL {
            for s in 0..seeds() {
                let (result, seen, ctx) =
                    crash_at(AtomicMode::NonAtomic, n, mode, n * 1000 + s).await;
                let chunks: Vec<bool> = seen
                    .chunks(size)
                    .enumerate()
                    .map(|(k, c)| {
                        assert!(
                            c.iter().all(|v| *v == c[0]),
                            "{ctx}: chunk {k} partially visible: {seen:?}"
                        );
                        c[0]
                    })
                    .collect();
                let survived = chunks.iter().take_while(|c| **c).count();
                assert!(
                    chunks[survived..].iter().all(|c| !c),
                    "{ctx}: surviving chunks are not a prefix: {chunks:?}"
                );
                if survived > 0 && survived < chunks.len() {
                    partial_runs += 1;
                }
                // A failed log write poisons the replica (ADR-040), so the call fails as a whole
                // at its final durability wait. Once a chunk committed that failure is
                // RGN-2006 with the number of committed chunks (PD-292): never an error that
                // reads as "nothing written" while a chunk survives. In an `Ok` reply a chunk
                // without errors was acknowledged (unordered NON_ATOMIC reports a failed chunk
                // and goes on).
                let out = match result {
                    Ok(out) => out,
                    Err(e) => {
                        if survived > 0 {
                            assert_eq!(e.code(), ErrorCode::CommitOutcomeUnknown, "{ctx}: {e}");
                        }
                        if e.code() == ErrorCode::CommitOutcomeUnknown {
                            let committed: usize = e.details()["chunks_committed"].parse().unwrap();
                            assert!(committed > 0, "{ctx}: {e}");
                            assert!(
                                committed >= survived,
                                "{ctx}: {survived} chunks survived: {e}"
                            );
                            assert_eq!(e.details()["chunks"], chunks.len().to_string());
                            outcome_unknown += 1;
                        }
                        errors.insert(e.code().to_string());
                        continue;
                    }
                };
                for (k, visible) in chunks.iter().enumerate() {
                    let range = k * size..(k + 1) * size;
                    let acked = !out
                        .errors
                        .iter()
                        .any(|e| range.contains(&usize::try_from(e.index).unwrap()));
                    assert!(!acked || *visible, "{ctx}: acknowledged chunk {k} lost");
                }
            }
        }
    }
    eprintln!(
        "NON_ATOMIC: {total} crash points, {partial_runs} runs kept a strict prefix of the chunks, \
         {outcome_unknown} outcome-unknown calls, failed calls: {errors:?}"
    );
    // Some crash points fall between chunk commits, so a strict subset of chunks survives.
    assert!(partial_runs > 0, "no crash point split the chunks");
    // Some calls failed after chunks committed: the RGN-2006 path ran.
    assert!(
        outcome_unknown > 0,
        "no call failed after a committed chunk"
    );
}
