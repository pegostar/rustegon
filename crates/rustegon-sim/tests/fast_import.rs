// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Bulk import fast path (M7a, FR-BLK-002, AC-BLK-002; bulk-import.md §9, DEC-030) through the
//! embedded API on `SimFileSystem`:
//! - TC-BLK-006: the fast path and `import_documents` give equal collections (documents without
//!   their time fields, every index's entry set, the TTL expiry entries, the multikey flags),
//!   with TTL, unique, multikey and TTL indexes;
//! - TC-BKP-017 (dump format v2, PD-340): the counters and revisions of a logical dump staged
//!   into the import (`add_counter`, `add_revision`) equal what `import_counters` /
//!   `import_revisions` write and what the source held;
//! - crash at every mutating file-system operation of a small import × every `CrashMode`: all
//!   or nothing after reopen, no orphan span, staging or sideloaded file, no job record;
//! - readers never see a document before the publish; a snapshot at `T_pub` sees all;
//! - duplicate `_id`, unique violation, validator failure, cancel, deadline, quota: nothing
//!   visible, nothing left;
//! - `REPLACE_EMPTY`, and `REPLACE_EMPTY` with a concurrent insert (`RGN-1031 not_empty`);
//! - EAR canary over everything written to `import/` and `sideload/`;
//! - a write elsewhere on the node completes while an ingest copies its files into the store
//!   (the copy runs outside the replica's proposal lock and the engine's write lock).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::assert_is_empty
)]

use std::{
    collections::BTreeSet,
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Duration,
};

use rustegon_catalog::{
    CollectionOptions, CollectionSpec, DatabaseOptions, IndexField, IndexKind, IndexSpec,
    RevisionOptions, TtlOptions, ValidationAction, ValidationLevel,
};
use rustegon_common::{Error, ErrorCode};
use rustegon_doc::{Document, Value, rdoc};
use rustegon_engine::embedded::FenceOptions;
use rustegon_engine::embedded::{
    DumpedCounter, EmbeddedDb, FastImportOptions, ImportOptions, ImportTarget, PinnedSnapshot,
    ScanOptions,
};
use rustegon_mvcc::{MvccReader, Replica, Timestamp, read::ReadOptions};
use rustegon_sim::{
    CrashMode, SimFileSystem,
    workload::{clock::SimClock, rng::SimRng},
};
use rustegon_sim_api::{File, FileLock, FileSystem, OpenMode};
use rustegon_storage::{
    EngineOptions,
    encryption::{FileKekProvider, KekProvider, SecretKey},
};

const ROOT: &str = "/store";
const DB: &str = "shop";
const T0: Duration = Duration::from_secs(1_000_000);

fn open_with(
    fs: Arc<dyn FileSystem>,
    start: Duration,
    kek: Option<Arc<dyn KekProvider>>,
) -> Result<Arc<EmbeddedDb>, Error> {
    EmbeddedDb::open_with_kek(
        fs,
        Path::new(ROOT),
        Arc::new(SimClock::new(
            start,
            Duration::from_micros(10),
            Duration::from_micros(10),
        )),
        Arc::new(SimRng::new(start.as_secs())),
        EngineOptions::default(),
        kek,
    )
    .map(Arc::new)
}

fn open_at(fs: &Arc<SimFileSystem>, start: Duration) -> Result<Arc<EmbeddedDb>, Error> {
    open_with(Arc::clone(fs) as Arc<dyn FileSystem>, start, None)
}

fn small() -> FastImportOptions {
    // Tiny buffers and files: several runs (each written by the spill thread), a merge cut
    // into three key ranges, several sideloaded files, several ingest commands.
    FastImportOptions {
        sort_buffer: 1024,
        target_file_size: 1024,
        ingest_group_bytes: 2048,
        merge_threads: 3,
        ..FastImportOptions::default()
    }
}

fn doc(id: i64) -> Document {
    let mut d = Document::new();
    d.insert("_id", Value::Int64(id));
    d.insert("email", Value::String(format!("user{id}@example.com")));
    d.insert(
        "tags",
        Value::Array(vec![
            Value::String(format!("t{}", id % 3)),
            Value::String("all".into()),
        ]),
    );
    d.insert("n", Value::Int64(id % 5));
    d.insert("seen", Value::DateTime(1_700_000_000_000 + id));
    if id % 2 == 0 {
        d.insert("_expiresAt", Value::DateTime(4_000_000_000_000 + id));
    }
    d
}

fn docs(n: i64) -> Vec<Document> {
    (0..n).map(doc).collect()
}

/// TTL on (only `_expiresAt` expires), a unique, a multikey and a TTL index.
fn spec(name: &str) -> (CollectionSpec, Vec<IndexSpec>) {
    let mut spec = CollectionSpec::document(name);
    spec.options.ttl = Some(TtlOptions {
        expire_after_secs: None,
        reset_on_update: false,
    });
    let mut ttl_index = IndexSpec::new("by_seen", vec![IndexField::asc("seen")]);
    ttl_index.kind = IndexKind::Ttl {
        expire_after_secs: 86_400 * 365 * 100,
    };
    let indexes = vec![
        IndexSpec::new("by_email", vec![IndexField::asc("email")]).unique(),
        IndexSpec::new("by_tags", vec![IndexField::asc("tags")]),
        IndexSpec::new(
            "by_n",
            vec![IndexField::desc("n"), IndexField::asc("email")],
        ),
        ttl_index,
    ];
    (spec, indexes)
}

fn create_target(spec: CollectionSpec, indexes: Vec<IndexSpec>) -> ImportTarget {
    ImportTarget::Create { spec, indexes }
}

fn far() -> Timestamp {
    Timestamp::new(u64::MAX >> 2, 0)
}

/// Every visible `(logical key, value)` of `span` at the latest time.
fn rows(db: &EmbeddedDb, start: &[u8], end: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let engine = db.replica().unwrap().engine();
    MvccReader::new(engine, None)
        .scan(start, end, &ReadOptions::at(far()), usize::MAX)
        .unwrap()
        .into_iter()
        .map(|(k, v)| (k, v.to_vec()))
        .collect()
}

fn span_of(prefix: Vec<u8>) -> (Vec<u8>, Vec<u8>) {
    let mut end = prefix.clone();
    *end.last_mut().unwrap() += 1;
    (prefix, end)
}

/// The key span of every collection of database `name`.
fn database_rows(db: &EmbeddedDb, name: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
    let id = db.database(name).unwrap().unwrap().id;
    let mut prefix = vec![0x03, 0x00];
    prefix.extend_from_slice(&id.to_be_bytes());
    let (start, end) = span_of(prefix);
    rows(db, &start, &end)
}

/// A collection's content in a form independent of its ids and write times: documents without
/// `_rev` / `_createdAt` / `_updatedAt`, index entries by index name (expiry entries as index
/// 0), plus each index's multikey flag.
fn content(db: &EmbeddedDb, coll: &str) -> BTreeSet<(String, Vec<u8>, Vec<u8>)> {
    let c = db.collection(DB, coll).unwrap().unwrap();
    let mut prefix = vec![0x03, 0x00];
    prefix.extend_from_slice(&c.database_id.to_be_bytes());
    prefix.extend_from_slice(&c.id.to_be_bytes());
    let (start, end) = span_of(prefix);
    let indexes = db.list_indexes(DB, coll).unwrap();
    let mut out = BTreeSet::new();
    for (k, v) in rows(db, &start, &end) {
        let rest = &k[10..];
        match rest[0] {
            b'D' => {
                let mut d = rdoc::decode(&v).unwrap();
                for f in ["_rev", "_createdAt", "_updatedAt"] {
                    d.remove(f);
                }
                out.insert(("D".into(), rest.to_vec(), rdoc::encode(&d).unwrap()));
            }
            b'I' | b'U' => {
                let id = u32::from_be_bytes(rest[1..5].try_into().unwrap());
                let name = indexes
                    .iter()
                    .find(|i| i.id == id)
                    .map_or_else(|| format!("#{id}"), |i| i.name.clone());
                out.insert((
                    format!("{}:{name}", char::from(rest[0])),
                    rest[5..].to_vec(),
                    v,
                ));
            }
            other => panic!("unexpected family {other}"),
        }
    }
    for i in indexes {
        out.insert((
            format!("multikey:{}", i.name),
            vec![u8::from(i.multikey)],
            Vec::new(),
        ));
    }
    out
}

/// Files left in `import/` and `sideload/`.
fn files_left(fs: &dyn FileSystem) -> Vec<PathBuf> {
    ["import", "sideload"]
        .iter()
        .flat_map(|d| fs.read_dir(&Path::new(ROOT).join(d)).unwrap_or_default())
        .collect()
}

fn assert_nothing_left(db: &EmbeddedDb, fs: &dyn FileSystem, coll: &str, ctx: &str) {
    assert!(db.collection(DB, coll).unwrap().is_none(), "{ctx}: visible");
    assert!(database_rows(db, DB).is_empty(), "{ctx}: span not empty");
    assert!(
        db.import_jobs().unwrap().is_empty(),
        "{ctx}: job record left"
    );
    assert!(
        files_left(fs).is_empty(),
        "{ctx}: files left {:?}",
        files_left(fs)
    );
}

fn fresh() -> (Arc<SimFileSystem>, Arc<EmbeddedDb>) {
    let fs = Arc::new(SimFileSystem::new());
    let db = open_at(&fs, T0).unwrap();
    db.create_database(DB, &DatabaseOptions::default()).unwrap();
    (fs, db)
}

fn fast(
    db: &Arc<EmbeddedDb>,
    coll: &str,
    target: &ImportTarget,
    options: FastImportOptions,
    input: Vec<Document>,
) -> Result<rustegon_engine::embedded::FastImportOutcome, Error> {
    let mut import = db.start_fast_import(DB, coll, target, options)?;
    import.add_all(input)?;
    import.finish()
}

#[test]
fn tc_blk_006_fast_path_equals_import_documents() {
    let (fs, db) = fresh();
    let input = docs(40);
    // Reference: collection and indexes first, then bounded transactions.
    let (s, idx) = spec("slow");
    db.create_collection(DB, &s).unwrap();
    for i in &idx {
        db.create_index(DB, "slow", i).unwrap();
    }
    db.import_documents(DB, "slow", input.clone(), &ImportOptions::default())
        .unwrap();
    let (s, idx) = spec("quick");
    let outcome = fast(&db, "quick", &create_target(s, idx), small(), input).unwrap();
    assert_eq!(outcome.documents, 40);
    assert!(outcome.files > 1, "{outcome:?}");
    let slow = content(&db, "slow");
    let quick = content(&db, "quick");
    assert_eq!(slow, quick);
    // The comparison covers every kind of entry.
    for prefix in [
        "D",
        "U:by_email",
        "I:by_tags",
        "I:by_n",
        "I:by_seen",
        "I:#0",
    ] {
        assert!(
            quick.iter().any(|(k, ..)| k == prefix),
            "no {prefix} entry compared"
        );
    }
    assert!(quick.contains(&("multikey:by_tags".into(), vec![1], Vec::new())));
    assert!(files_left(fs.as_ref()).is_empty());
    assert!(db.import_jobs().unwrap().is_empty());
    // Survives a reopen (the ingest commands are behind the flushed applied state).
    drop(db);
    let db = open_at(&fs, T0 + Duration::from_secs(60)).unwrap();
    assert_eq!(content(&db, "quick"), quick);
    // Writes go on through the normal path, with the imported unique index enforced.
    let err = db.insert(DB, "quick", &{
        let mut d = doc(1000);
        d.insert("email", Value::String("user3@example.com".into()));
        d
    });
    assert_eq!(err.unwrap_err().code(), ErrorCode::DuplicateKey);
    db.insert(DB, "quick", &doc(1001)).unwrap();
}

/// Documents of `coll` by `_id`, without `_rev` (a revision names a write of this store).
fn documents_without_rev(db: &EmbeddedDb, coll: &str) -> Vec<Document> {
    (0..40)
        .filter_map(|id| db.get(DB, coll, &Value::Int64(id)).unwrap())
        .map(|mut d| {
            d.remove("_rev");
            d
        })
        .collect()
}

/// Bulk-import.md §4, §8 (PD-325): with `keep_timestamps` (the logical-restore use) the input
/// `_createdAt` / `_updatedAt` are kept and an input `_rev` is regenerated, exactly as
/// `import_documents` loads a dump; without it they are refused like in any write.
#[test]
fn tc_blk_006_keep_timestamps_stores_what_import_documents_stores() {
    let (_fs, db) = fresh();
    let dumped: Vec<Document> = (0..40)
        .map(|id| {
            let mut d = doc(id);
            d.insert("_rev", Value::String("from-the-source-store".into()));
            d.insert("_createdAt", Value::DateTime(1_600_000_000_000 + id));
            if id % 3 != 0 {
                // Absent on some: set from the import time, as `import_documents` does.
                d.insert("_updatedAt", Value::DateTime(1_650_000_000_000 + id));
            }
            d
        })
        .collect();
    let (s, idx) = spec("slow");
    db.create_collection(DB, &s).unwrap();
    for i in &idx {
        db.create_index(DB, "slow", i).unwrap();
    }
    db.import_documents(DB, "slow", dumped.clone(), &ImportOptions::default())
        .unwrap();
    let (s, idx) = spec("quick");
    let options = FastImportOptions {
        keep_timestamps: true,
        generate_ids: false,
        ..small()
    };
    fast(
        &db,
        "quick",
        &create_target(s, idx),
        options,
        dumped.clone(),
    )
    .unwrap();
    let quick = documents_without_rev(&db, "quick");
    assert_eq!(quick.len(), 40);
    for (got, input) in quick.iter().zip(&dumped) {
        assert_eq!(got.get("_createdAt"), input.get("_createdAt"));
        if let Some(updated) = input.get("_updatedAt") {
            assert_eq!(got.get("_updatedAt"), Some(updated));
        }
    }
    // Equal to the dump loader except the import times of the absent `_updatedAt`.
    let strip = |docs: Vec<Document>| -> Vec<Document> {
        docs.into_iter()
            .map(|mut d| {
                if d.get("_id")
                    .is_some_and(|v| matches!(v, Value::Int64(i) if i % 3 == 0))
                {
                    d.remove("_updatedAt");
                }
                d
            })
            .collect()
    };
    assert_eq!(strip(quick), strip(documents_without_rev(&db, "slow")));
    assert_eq!(content(&db, "quick"), content(&db, "slow"));
    // Off (the public API): server-maintained fields are refused, nothing is left.
    let err = fast(
        &db,
        "refused",
        &create_target(CollectionSpec::document("refused"), Vec::new()),
        small(),
        dumped,
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidFieldName, "{err}");
    assert!(db.collection(DB, "refused").unwrap().is_none());
    assert!(db.import_jobs().unwrap().is_empty());
}

/// The counters (`{_id, name, value}`) and the revisions of `coll` as a logical dump reads them.
fn dump_records(db: &Arc<EmbeddedDb>, coll: &str) -> (Vec<Document>, Vec<Document>) {
    let snapshot = Arc::new(db.pin_snapshot(&FenceOptions::default()).unwrap());
    let o = ScanOptions {
        batch_docs: 7,
        ..ScanOptions::default()
    };
    let counters = db
        .scan_counters_at(&snapshot, DB, coll, o)
        .unwrap()
        .flat_map(Result::unwrap)
        .collect();
    let revisions = db
        .scan_revisions_at(&snapshot, DB, coll, o)
        .unwrap()
        .flat_map(Result::unwrap)
        .collect();
    (counters, revisions)
}

/// TC-BKP-017 (FR-BKP-007, FR-CNT-001, FR-REV-001; dump format v2, PD-340; bulk-import.md §8):
/// the counters and revisions of a logical dump come back through the fast path
/// (`add_counter`, `add_revision`, published with the collection) and through the fallback
/// (`import_counters`, `import_revisions`) exactly as the source held them; counters go on
/// counting from their value; a revision that is not older than the restored version and a
/// counter staged twice are refused, and the fast import is undone.
#[test]
#[allow(clippy::too_many_lines)]
fn tc_bkp_017_fast_import_stages_counters_and_revisions() {
    let (fs, db) = fresh();
    let with_revisions = |name: &str| {
        let mut spec = CollectionSpec::document(name);
        spec.options.revisions = Some(RevisionOptions::default());
        spec
    };
    let body = |id: i64| {
        let mut d = doc(id);
        d.remove("_id");
        d
    };
    db.create_collection(DB, &with_revisions("src")).unwrap();
    for id in 0..30 {
        db.insert(DB, "src", &doc(id)).unwrap();
    }
    for id in 0..10 {
        let key = Value::Int64(id);
        for _ in 0..2 {
            db.replace(DB, "src", &key, &body(id)).unwrap();
        }
        for name in ["views", "likes"] {
            db.increment_counter(DB, "src", &key, name, id + 1).unwrap();
            db.increment_counter(DB, "src", &key, name, 100).unwrap();
        }
    }
    db.delete(DB, "src", &Value::Int64(29)).unwrap();
    let snapshot = Arc::new(db.pin_snapshot(&FenceOptions::default()).unwrap());
    let documents: Vec<Document> = db
        .scan_at(&snapshot, DB, "src", ScanOptions::default())
        .unwrap()
        .flat_map(Result::unwrap)
        .collect();
    drop(snapshot);
    let want = dump_records(&db, "src");
    assert_eq!((want.0.len(), want.1.len()), (20, 10 * 2 + 1));
    assert_eq!(documents.len(), 29, "counters are not documents");
    let counters: Vec<DumpedCounter> = want
        .0
        .iter()
        .map(|r| match (r.get("_id"), r.get("name"), r.get("value")) {
            (Some(id), Some(Value::String(name)), Some(Value::Int64(value))) => DumpedCounter {
                id: id.clone(),
                name: name.clone(),
                value: *value,
            },
            other => panic!("{other:?}"),
        })
        .collect();

    // Tiny buffers: counters and revisions spill into runs like documents.
    let options = FastImportOptions {
        generate_ids: false,
        skip_validation: true,
        keep_timestamps: true,
        ..small()
    };
    let start = |coll: &str| {
        db.start_fast_import(
            DB,
            coll,
            &create_target(with_revisions(coll), Vec::new()),
            options.clone(),
        )
        .unwrap()
    };
    // The database holds other collections, so `assert_nothing_left` does not apply.
    let undone = |coll: &str| {
        assert!(
            db.collection(DB, coll).unwrap().is_none(),
            "{coll}: visible"
        );
        assert!(db.import_jobs().unwrap().is_empty(), "{coll}: job left");
        assert!(files_left(fs.as_ref()).is_empty(), "{coll}: files left");
    };
    let mut import = start("fast");
    import.add_all(documents.clone()).unwrap();
    for counter in &counters {
        import.add_counter(counter).unwrap();
    }
    for revision in &want.1 {
        import.add_revision(revision).unwrap();
    }
    assert!(db.collection(DB, "fast").unwrap().is_none());
    import.finish().unwrap();

    // The fallback: revisions are switched on only afterwards, as the restore does.
    db.create_collection(DB, &CollectionSpec::document("slow"))
        .unwrap();
    db.import_documents(DB, "slow", documents.clone(), &ImportOptions::default())
        .unwrap();
    db.import_counters(DB, "slow", &counters).unwrap();
    db.import_revisions(DB, "slow", &want.1).unwrap();

    for coll in ["fast", "slow"] {
        assert_eq!(dump_records(&db, coll), want, "{coll}");
        let key = Value::Int64(4);
        db.increment_counter(DB, coll, &key, "views", 10).unwrap();
        assert_eq!(
            db.get_counters(DB, coll, &key, &["views", "likes", "none"])
                .unwrap(),
            [
                ("views".to_owned(), Some(5 + 100 + 10)),
                ("likes".to_owned(), Some(5 + 100)),
                ("none".to_owned(), None)
            ],
            "{coll}"
        );
        assert_eq!(db.deleted_revisions(DB, coll).unwrap().len(), 1, "{coll}");
    }

    // A version written after the restore of document 0 cannot be one of its revisions.
    let mut import = start("future");
    import.add_all(documents.clone()).unwrap();
    let newer = db.replace(DB, "src", &Value::Int64(0), &body(0)).unwrap();
    for err in [
        import.add_revision(&newer).unwrap_err(),
        db.import_revisions(DB, "slow", std::slice::from_ref(&newer))
            .unwrap_err(),
    ] {
        assert_eq!(err.code(), ErrorCode::InvalidArgument, "{err}");
        assert_eq!(
            err.details().get("reason").map(String::as_str),
            Some("revision_from_the_future")
        );
    }
    undone("future");
    assert_eq!(dump_records(&db, "slow").1.len(), want.1.len());
    // Neither does a revision without a usable `_rev`.
    let mut no_rev = want.1[0].clone();
    no_rev.remove("_rev");
    let err = db
        .import_revisions(DB, "slow", std::slice::from_ref(&no_rev))
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument, "{err}");

    // The same counter twice is a duplicate key of the import.
    let mut import = start("twice");
    import.add_all(documents).unwrap();
    import.add_counter(&counters[0]).unwrap();
    import.add_counter(&counters[0]).unwrap();
    let err = import.finish().unwrap_err();
    assert_eq!(err.code(), ErrorCode::DuplicateKey, "{err}");
    undone("twice");
}

#[test]
fn tc_blk_002_readers_never_see_documents_before_the_publish() {
    let (_fs, db) = fresh();
    let (s, idx) = spec("c");
    let mut import = db
        .start_fast_import(DB, "c", &create_target(s, idx), small())
        .unwrap();
    import.add_all(docs(10)).unwrap();
    let before = db.pin_snapshot(&FenceOptions::default()).unwrap();
    assert!(db.collection(DB, "c").unwrap().is_none());
    assert!(db.get(DB, "c", &Value::Int64(1)).unwrap().is_none());
    let ts = import.ingest_ts().unwrap();
    let outcome = import.finish().unwrap();
    assert!(
        ts < outcome.visible_at,
        "T_ing {ts} < T_pub {}",
        outcome.visible_at
    );
    let pin_before: Arc<PinnedSnapshot> = Arc::new(before);
    assert!(db.collections_at(&pin_before, DB).unwrap().is_empty());
    assert!(pin_before.ts() < outcome.visible_at);
    let after = Arc::new(
        db.pin_snapshot_at(outcome.visible_at, &FenceOptions::default())
            .unwrap(),
    );
    let mut scan = db
        .scan_at(
            &after,
            DB,
            "c",
            rustegon_engine::embedded::ScanOptions::default(),
        )
        .unwrap();
    let mut seen = 0;
    while let Some(batch) = scan.next_batch().unwrap() {
        seen += batch.len();
    }
    assert_eq!(seen, 10);
    assert!(db.get(DB, "c", &Value::Int64(9)).unwrap().is_some());
}

fn failing(
    target: &ImportTarget,
    options: FastImportOptions,
    input: Vec<Document>,
    code: ErrorCode,
) -> Error {
    let (fs, db) = fresh();
    let err = fast(&db, "c", target, options, input).unwrap_err();
    assert_eq!(err.code(), code, "{err}");
    assert_nothing_left(&db, fs.as_ref(), "c", &format!("{code:?}"));
    // Nothing is left after a reopen either.
    drop(db);
    let db = open_at(&fs, T0 + Duration::from_secs(60)).unwrap();
    assert_nothing_left(&db, fs.as_ref(), "c", &format!("{code:?} reopened"));
    err
}

#[test]
fn tc_blk_002_duplicate_id_in_one_run_and_across_runs_undoes_everything() {
    let (s, idx) = spec("c");
    // Same buffer.
    let mut input = docs(5);
    input.push(doc(2));
    let err = failing(
        &create_target(s.clone(), idx.clone()),
        FastImportOptions::default(),
        input,
        ErrorCode::DuplicateKey,
    );
    assert!(err.to_string().contains("duplicate _id"), "{err}");
    // Different runs, met by the merge.
    let mut input = docs(30);
    input.push(doc(0));
    failing(
        &create_target(s, idx),
        small(),
        input,
        ErrorCode::DuplicateKey,
    );
}

#[test]
fn tc_blk_002_unique_violation_undoes_everything() {
    let (s, idx) = spec("c");
    let mut input = docs(30);
    let mut d = doc(99);
    d.insert("email", Value::String("user7@example.com".into()));
    input.push(d);
    let err = failing(
        &create_target(s, idx),
        small(),
        input,
        ErrorCode::DuplicateKey,
    );
    assert!(err.to_string().contains("unique"), "{err}");
}

#[test]
fn tc_blk_002_validator_failure_undoes_everything() {
    let (mut s, idx) = spec("c");
    s.options = CollectionOptions {
        validator: Some(r#"{"$jsonSchema":{"type":"object","required":["email"]}}"#.into()),
        validation_level: ValidationLevel::Strict,
        validation_action: ValidationAction::Error,
        ..s.options
    };
    let mut input = docs(20);
    let mut bad = doc(50);
    bad.remove("email");
    input.push(bad);
    failing(
        &create_target(s, idx),
        small(),
        input,
        ErrorCode::SchemaValidationFailed,
    );
}

#[test]
fn tc_blk_002_quota_and_deadline_undo_everything() {
    let (s, idx) = spec("c");
    failing(
        &create_target(s.clone(), idx.clone()),
        FastImportOptions {
            max_staging_bytes: 1500,
            ..small()
        },
        docs(40),
        ErrorCode::ResourceExhausted,
    );
    failing(
        &create_target(s, idx),
        FastImportOptions {
            max_duration: Duration::ZERO,
            ..small()
        },
        docs(40),
        ErrorCode::DeadlineExceeded,
    );
}

#[test]
fn tc_blk_002_cancel_and_drop_undo_everything() {
    let (fs, db) = fresh();
    let (s, idx) = spec("c");
    let mut import = db
        .start_fast_import(DB, "c", &create_target(s.clone(), idx.clone()), small())
        .unwrap();
    import.add_all(docs(30)).unwrap();
    assert!(!files_left(fs.as_ref()).is_empty(), "runs were spilled");
    import.abort().unwrap();
    assert_nothing_left(&db, fs.as_ref(), "c", "abort");
    let mut import = db
        .start_fast_import(DB, "c", &create_target(s, idx), small())
        .unwrap();
    import.add_all(docs(30)).unwrap();
    drop(import);
    assert_nothing_left(&db, fs.as_ref(), "c", "drop");
}

#[test]
fn tc_blk_002_refusals_at_start() {
    let (_fs, db) = fresh();
    let (s, idx) = spec("c");
    db.insert(DB, "c", &doc(1)).unwrap();
    let err = db
        .start_fast_import(DB, "c", &create_target(s.clone(), idx.clone()), small())
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::AlreadyExists);
    assert!(err.to_string().contains("not empty"), "{err}");
    let err = db
        .start_fast_import(DB, "c", &ImportTarget::ReplaceEmpty, small())
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::AlreadyExists);
    // One import per name.
    let (s, idx) = spec("d");
    let running = db
        .start_fast_import(DB, "d", &create_target(s.clone(), idx.clone()), small())
        .unwrap();
    let err = db
        .start_fast_import(DB, "d", &create_target(s, idx), small())
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::TransactionAborted);
    drop(running);
    assert!(db.import_jobs().unwrap().is_empty());
}

#[test]
fn tc_blk_002_replace_empty_keeps_the_spec_and_refuses_a_concurrent_insert() {
    let (fs, db) = fresh();
    let (s, idx) = spec("c");
    db.create_collection(DB, &s).unwrap();
    for i in &idx {
        db.create_index(DB, "c", i).unwrap();
    }
    let old = db.collection(DB, "c").unwrap().unwrap();
    // A write lands in the old collection during the import: the publish refuses.
    let mut import = db
        .start_fast_import(DB, "c", &ImportTarget::ReplaceEmpty, small())
        .unwrap();
    import.add_all(docs(20)).unwrap();
    db.insert(DB, "c", &doc(500)).unwrap();
    let err = import.finish().unwrap_err();
    assert_eq!(err.code(), ErrorCode::AlreadyExists);
    assert!(err.to_string().contains("not empty"), "{err}");
    assert_eq!(db.collection(DB, "c").unwrap().unwrap().id, old.id);
    assert!(db.get(DB, "c", &Value::Int64(500)).unwrap().is_some());
    assert!(db.get(DB, "c", &Value::Int64(1)).unwrap().is_none());
    assert!(db.import_jobs().unwrap().is_empty());
    assert!(files_left(fs.as_ref()).is_empty());
    // Emptied again, the import replaces it with the same indexes.
    db.delete(DB, "c", &Value::Int64(500)).unwrap();
    let outcome = fast(&db, "c", &ImportTarget::ReplaceEmpty, small(), docs(20)).unwrap();
    assert_eq!(outcome.documents, 20);
    let new = db.collection(DB, "c").unwrap().unwrap();
    assert_ne!(new.id, old.id);
    assert_eq!(new.options, old.options);
    let names: Vec<String> = db
        .list_indexes(DB, "c")
        .unwrap()
        .into_iter()
        .map(|i| i.name)
        .collect();
    assert_eq!(names.len(), 4, "{names:?}");
    assert!(db.get(DB, "c", &Value::Int64(19)).unwrap().is_some());
}

// ---------------------------------------------------------------------------------------------
// Crash injection.
// ---------------------------------------------------------------------------------------------

const CRASH_DOCS: i64 = 12;

/// `merge_threads` 1: every file-system operation of the import happens in one order, so a
/// crash point is the same operation in every run. More: the merge threads interleave theirs.
fn crash_options(merge_threads: usize) -> FastImportOptions {
    FastImportOptions {
        sort_buffer: 2048,
        target_file_size: 1024,
        ingest_group_bytes: 1024,
        merge_threads,
        ..FastImportOptions::default()
    }
}

fn bootstrapped() -> Arc<SimFileSystem> {
    let (fs, db) = fresh();
    drop(db);
    fs
}

fn crash_run(fs: &Arc<SimFileSystem>, start: Duration, merge_threads: usize) -> Result<(), Error> {
    let db = open_at(fs, start)?;
    let mut spec = CollectionSpec::document("c");
    spec.options.ttl = None;
    let indexes = vec![IndexSpec::new("by_email", vec![IndexField::asc("email")]).unique()];
    fast(
        &db,
        "c",
        &create_target(spec, indexes),
        crash_options(merge_threads),
        docs(CRASH_DOCS),
    )?;
    Ok(())
}

/// Checks the state after a crash and reopen; returns whether the import was published.
fn crash_check(fs: &Arc<SimFileSystem>, ctx: &str, merge_threads: usize) -> bool {
    let db = open_at(fs, T0 + Duration::from_secs(7200))
        .unwrap_or_else(|e| panic!("{ctx}: reopen failed: {e}"));
    assert!(db.import_jobs().unwrap().is_empty(), "{ctx}: job left");
    assert!(files_left(fs.as_ref()).is_empty(), "{ctx}: files left");
    let published = db.collection(DB, "c").unwrap().is_some();
    if published {
        for id in 0..CRASH_DOCS {
            assert!(
                db.get(DB, "c", &Value::Int64(id)).unwrap().is_some(),
                "{ctx}: document {id} missing"
            );
        }
        // 12 documents + 12 unique entries, nothing else.
        assert_eq!(database_rows(&db, DB).len(), 24, "{ctx}");
    } else {
        assert!(database_rows(&db, DB).is_empty(), "{ctx}: orphan span");
    }
    drop(db);
    if !published {
        // Nothing blocks a new attempt.
        crash_run(fs, T0 + Duration::from_secs(10_800), merge_threads)
            .unwrap_or_else(|e| panic!("{ctx}: retry failed: {e}"));
    }
    published
}

/// Crashes the import at every mutating file-system operation, in every crash mode.
fn crash_sweep(merge_threads: usize) {
    let fs = bootstrapped();
    let start = fs.op_count();
    crash_run(&fs, T0 + Duration::from_secs(60), merge_threads).unwrap();
    let total = fs.op_count() - start;
    assert!(total > 10, "only {total} crash points");
    let mut outcomes = [0usize; 2];
    for point in 0..total {
        for mode in CrashMode::ALL {
            let fs = bootstrapped();
            fs.halt_after_ops(point);
            let result = crash_run(&fs, T0 + Duration::from_secs(60), merge_threads);
            assert!(fs.is_halted(), "point {point} did not halt ({result:?})");
            fs.crash(point, mode);
            let ctx = format!("{merge_threads} threads, point {point}/{total} {mode:?}");
            let published = crash_check(&fs, &ctx, merge_threads);
            outcomes[usize::from(published)] += 1;
        }
    }
    // Both sides of the publish commit were reached.
    assert!(
        outcomes[0] > 0 && outcomes[1] > 0,
        "{outcomes:?} of {total} points"
    );
}

#[test]
fn tc_blk_002_crash_at_every_operation_is_all_or_nothing() {
    crash_sweep(1);
}

/// The same sweep with the merge on three threads (NFR-PERF-009, PD-332): whichever way their
/// file-system operations interleave before the crash, the import is all or nothing.
#[test]
fn tc_blk_002_crash_at_every_operation_of_a_parallel_merge_is_all_or_nothing() {
    crash_sweep(3);
}

// ---------------------------------------------------------------------------------------------
// Encryption at rest: no plaintext user data in staging or sideloaded files.
// ---------------------------------------------------------------------------------------------

/// A file system that records every byte appended to a file under `import/` or `sideload/`.
struct Probe {
    inner: Arc<SimFileSystem>,
    seen: Arc<Mutex<Vec<u8>>>,
}

struct ProbeFile {
    inner: Box<dyn File>,
    seen: Option<Arc<Mutex<Vec<u8>>>>,
}

impl File for ProbeFile {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        self.inner.read_exact_at(buf, offset)
    }
    fn append(&mut self, buf: &[u8]) -> io::Result<()> {
        if let Some(seen) = &self.seen {
            seen.lock().unwrap().extend_from_slice(buf);
        }
        self.inner.append(buf)
    }
    fn sync_data(&self) -> io::Result<()> {
        self.inner.sync_data()
    }
    fn size(&self) -> io::Result<u64> {
        self.inner.size()
    }
}

impl FileSystem for Probe {
    fn open(&self, path: &Path, mode: OpenMode) -> io::Result<Box<dyn File>> {
        let watched = ["import", "sideload"]
            .iter()
            .any(|d| path.starts_with(Path::new(ROOT).join(d)));
        Ok(Box::new(ProbeFile {
            inner: self.inner.open(path, mode)?,
            seen: watched.then(|| Arc::clone(&self.seen)),
        }))
    }
    fn create_new_private(&self, path: &Path) -> io::Result<Box<dyn File>> {
        self.inner.create_new_private(path)
    }
    fn create_dir_all(&self, path: &Path) -> io::Result<()> {
        self.inner.create_dir_all(path)
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.inner.rename(from, to)
    }
    fn remove_file(&self, path: &Path) -> io::Result<()> {
        self.inner.remove_file(path)
    }
    fn hard_link(&self, original: &Path, link: &Path) -> io::Result<()> {
        self.inner.hard_link(original, link)
    }
    fn read_dir(&self, path: &Path) -> io::Result<Vec<PathBuf>> {
        self.inner.read_dir(path)
    }
    fn sync_dir(&self, path: &Path) -> io::Result<()> {
        self.inner.sync_dir(path)
    }
    fn permission_mode(&self, path: &Path) -> io::Result<Option<u32>> {
        self.inner.permission_mode(path)
    }
    fn try_lock_exclusive(&self, path: &Path) -> io::Result<FileLock> {
        self.inner.try_lock_exclusive(path)
    }
    fn remove_dir(&self, path: &Path) -> io::Result<()> {
        self.inner.remove_dir(path)
    }
}

// ---------------------------------------------------------------------------------------------
// Concurrency: the copy of an ingest does not hold up the node's other writes.
// ---------------------------------------------------------------------------------------------

/// Holds the first append to a store SST (not a staging or sideloaded file) once armed, until
/// released: while an import finishes, that is the ingest copying a sideloaded file into the
/// store (`LsmEngine::prepare_ingest`).
#[derive(Default)]
struct GateState {
    armed: AtomicBool,
    /// `(reached, released)`.
    state: Mutex<(bool, bool)>,
    changed: Condvar,
}

impl GateState {
    fn hold(&self) {
        if !self.armed.swap(false, Ordering::SeqCst) {
            return;
        }
        let mut s = self.state.lock().unwrap();
        s.0 = true;
        self.changed.notify_all();
        // Bounded, so that a broken test fails instead of hanging.
        let (_s, _) = self
            .changed
            .wait_timeout_while(s, Duration::from_secs(60), |s| !s.1)
            .unwrap();
    }

    fn wait_reached(&self) -> bool {
        let s = self.state.lock().unwrap();
        let (s, _) = self
            .changed
            .wait_timeout_while(s, Duration::from_secs(60), |s| !s.0)
            .unwrap();
        s.0
    }

    fn release(&self) {
        self.state.lock().unwrap().1 = true;
        self.changed.notify_all();
    }
}

struct Gate {
    inner: Arc<SimFileSystem>,
    state: Arc<GateState>,
}

struct GateFile {
    inner: Box<dyn File>,
    state: Option<Arc<GateState>>,
}

impl File for GateFile {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        self.inner.read_exact_at(buf, offset)
    }
    fn append(&mut self, buf: &[u8]) -> io::Result<()> {
        if let Some(state) = &self.state {
            state.hold();
        }
        self.inner.append(buf)
    }
    fn sync_data(&self) -> io::Result<()> {
        self.inner.sync_data()
    }
    fn size(&self) -> io::Result<u64> {
        self.inner.size()
    }
}

impl FileSystem for Gate {
    fn open(&self, path: &Path, mode: OpenMode) -> io::Result<Box<dyn File>> {
        let staged = ["import", "sideload"]
            .iter()
            .any(|d| path.starts_with(Path::new(ROOT).join(d)));
        let store_sst = !staged && path.extension().is_some_and(|e| e == "sst");
        Ok(Box::new(GateFile {
            inner: self.inner.open(path, mode)?,
            state: store_sst.then(|| Arc::clone(&self.state)),
        }))
    }
    fn create_new_private(&self, path: &Path) -> io::Result<Box<dyn File>> {
        self.inner.create_new_private(path)
    }
    fn create_dir_all(&self, path: &Path) -> io::Result<()> {
        self.inner.create_dir_all(path)
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.inner.rename(from, to)
    }
    fn remove_file(&self, path: &Path) -> io::Result<()> {
        self.inner.remove_file(path)
    }
    fn hard_link(&self, original: &Path, link: &Path) -> io::Result<()> {
        self.inner.hard_link(original, link)
    }
    fn read_dir(&self, path: &Path) -> io::Result<Vec<PathBuf>> {
        self.inner.read_dir(path)
    }
    fn sync_dir(&self, path: &Path) -> io::Result<()> {
        self.inner.sync_dir(path)
    }
    fn permission_mode(&self, path: &Path) -> io::Result<Option<u32>> {
        self.inner.permission_mode(path)
    }
    fn try_lock_exclusive(&self, path: &Path) -> io::Result<FileLock> {
        self.inner.try_lock_exclusive(path)
    }
    fn remove_dir(&self, path: &Path) -> io::Result<()> {
        self.inner.remove_dir(path)
    }
}

/// Bulk-import.md §9a, PD-308 follow-up (FR-BLK-002): while an ingest copies a sideloaded
/// file into the store, a write to another collection of the node is applied, synced and
/// acknowledged; the import then publishes everything. Before, the copy ran under the local
/// replica's proposal lock and the engine's write lock, and the write waited for it.
#[test]
fn tc_blk_002_a_write_proceeds_while_an_ingest_copies() {
    let gate = Arc::new(GateState::default());
    let fs: Arc<dyn FileSystem> = Arc::new(Gate {
        inner: Arc::new(SimFileSystem::new()),
        state: Arc::clone(&gate),
    });
    let db = open_with(fs, T0, None).unwrap();
    db.create_database(DB, &DatabaseOptions::default()).unwrap();
    db.insert(DB, "other", &doc(1)).unwrap();
    let (s, idx) = spec("c");
    let mut import = db
        .start_fast_import(DB, "c", &create_target(s, idx), small())
        .unwrap();
    import.add_all(docs(40)).unwrap();
    gate.armed.store(true, Ordering::SeqCst);
    let importer = std::thread::spawn(move || import.finish());
    assert!(gate.wait_reached(), "the ingest never copied a file");
    let (tx, rx) = mpsc::channel();
    let writer = Arc::clone(&db);
    std::thread::spawn(move || tx.send(writer.insert(DB, "other", &doc(2))));
    let written = rx.recv_timeout(Duration::from_secs(20));
    gate.release();
    assert!(
        matches!(written, Ok(Ok(_))),
        "the write waited for the ingest's copy: {written:?}"
    );
    let outcome = importer.join().unwrap().unwrap();
    assert_eq!(outcome.documents, 40);
    assert!(outcome.files > 1, "{outcome:?}");
    for id in 0..40 {
        assert!(db.get(DB, "c", &Value::Int64(id)).unwrap().is_some());
    }
    assert!(db.get(DB, "other", &Value::Int64(2)).unwrap().is_some());
    assert!(db.import_jobs().unwrap().is_empty());
}

const CANARY: &str = "EAR-IMPORT-CANARY";

fn canary_import(kek: Option<Arc<dyn KekProvider>>) -> Vec<u8> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let fs = Arc::new(Probe {
        inner: Arc::new(SimFileSystem::new()),
        seen: Arc::clone(&seen),
    });
    let db = open_with(fs, T0, kek).unwrap();
    db.create_database(DB, &DatabaseOptions::default()).unwrap();
    let input: Vec<Document> = (0..30)
        .map(|i| {
            let mut d = doc(i);
            d.insert("secret", Value::String(format!("{CANARY}-{i:04}")));
            d
        })
        .collect();
    let (s, idx) = spec("c");
    fast(&db, "c", &create_target(s, idx), small(), input).unwrap();
    let mut probe = db
        .query(DB, "FROM c", &rustegon_query::Params::new())
        .unwrap();
    assert_eq!(probe.rows.len(), 30);
    probe.rows.clear();
    seen.lock().unwrap().clone()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn tc_ear_001_import_staging_and_sideloaded_files_hold_no_plaintext() {
    // Control: without encryption the probe does see the canary in the staged files.
    let plain = canary_import(None);
    assert!(contains(&plain, CANARY.as_bytes()), "probe saw no canary");
    let kek: Arc<dyn KekProvider> =
        Arc::new(FileKekProvider::from_key(SecretKey::from_bytes([7; 32])));
    let encrypted = canary_import(Some(kek));
    assert!(
        encrypted.len() > 4096,
        "nothing staged ({} bytes)",
        encrypted.len()
    );
    assert!(
        !contains(&encrypted, CANARY.as_bytes()),
        "plaintext canary in import/ or sideload/"
    );
}
