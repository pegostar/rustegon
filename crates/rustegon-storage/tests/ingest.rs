// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! External SST ingestion (storage-engine.md §12; TC-STO-006 ingestion with overlapping
//! memtables).

// Test helpers outside `#[test]` functions may unwrap (coding-standards.md §3.1).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use rustegon_sim::{CrashMode, SimFileSystem};
use rustegon_sim_api::{FileSystem, OpenMode};
use rustegon_storage::{
    EngineOptions, InternalKey, LsmEngine, StorageError, ValueKind, WriteBatch,
    range_del::RangeTombstone,
    sst::{SstReader, SstReaderOptions, SstWriter, SstWriterOptions},
    version::NUM_LEVELS,
};

const DIR: &str = "/store";
const EXT: &str = "/ext";

fn engine(fs: &Arc<SimFileSystem>) -> LsmEngine {
    LsmEngine::open(fs.clone(), Path::new(DIR), EngineOptions::default()).unwrap()
}

/// Writes an external SST with `entries` (sorted by key; seqnos are irrelevant, ingestion
/// replaces them) and `tombstones`.
fn external(
    fs: &SimFileSystem,
    name: &str,
    entries: &[(&str, ValueKind, &str)],
    tombstones: &[(&str, &str)],
) -> PathBuf {
    fs.create_dir_all(Path::new(EXT)).unwrap();
    let path = Path::new(EXT).join(name);
    let mut w = SstWriter::new(
        fs.open(&path, OpenMode::CreateNew).unwrap(),
        SstWriterOptions::default(),
    );
    for (k, kind, v) in entries {
        w.add(
            InternalKey::new(k.as_bytes(), 0, *kind).as_bytes(),
            v.as_bytes(),
        )
        .unwrap();
    }
    for (s, e) in tombstones {
        w.add_range_tombstone(RangeTombstone {
            start: s.as_bytes().to_vec(),
            end: e.as_bytes().to_vec(),
            seqno: 0,
        })
        .unwrap();
    }
    w.finish().unwrap();
    path
}

fn put(engine: &LsmEngine, key: &str, value: &str) {
    let mut b = WriteBatch::new();
    b.put(key.as_bytes(), value.as_bytes().to_vec());
    engine.write(&b).unwrap();
}

fn get(engine: &LsmEngine, key: &str, snap: Option<&rustegon_storage::Snapshot>) -> Option<String> {
    engine
        .get(key.as_bytes(), snap)
        .unwrap()
        .map(|v| String::from_utf8(v.to_vec()).unwrap())
}

/// TC-STO-006: the overlapping memtable is flushed first, the ingested values become visible
/// atomically at one new seqno, and an earlier snapshot keeps reading the old values.
#[test]
fn tc_sto_006_ingest_over_overlapping_memtable() {
    let fs = Arc::new(SimFileSystem::new());
    let e = engine(&fs);
    put(&e, "a", "old-a");
    put(&e, "m", "old-m");
    let before = e.snapshot();
    let flushed_before = e.flushed_seqno();
    let file = external(
        &fs,
        "1.sst",
        &[
            ("m", ValueKind::Put, "new-m"),
            ("n", ValueKind::Put, "new-n"),
        ],
        &[],
    );
    let seqno = e.ingest(&[file]).unwrap();
    assert_eq!(seqno, before.seqno() + 1);
    assert_eq!(e.last_seqno(), seqno);
    assert!(
        e.flushed_seqno() > flushed_before,
        "overlapping memtable flushed"
    );

    assert_eq!(get(&e, "a", None).as_deref(), Some("old-a"));
    assert_eq!(get(&e, "m", None).as_deref(), Some("new-m"));
    assert_eq!(get(&e, "n", None).as_deref(), Some("new-n"));
    assert_eq!(get(&e, "m", Some(&before)).as_deref(), Some("old-m"));
    assert_eq!(get(&e, "n", Some(&before)), None);

    // Newer writes win over ingested data; everything survives a reopen.
    put(&e, "n", "newest-n");
    e.flush().unwrap();
    drop(before);
    drop(e);
    let e = engine(&fs);
    assert_eq!(get(&e, "m", None).as_deref(), Some("new-m"));
    assert_eq!(get(&e, "n", None).as_deref(), Some("newest-n"));
}

/// Without overlap the file goes to the deepest level; ingested tombstones delete older data.
#[test]
fn ingest_places_deep_and_applies_tombstones() {
    let fs = Arc::new(SimFileSystem::new());
    let e = engine(&fs);
    let first = external(&fs, "1.sst", &[("k1", ValueKind::Put, "v1")], &[]);
    e.ingest(&[first]).unwrap();
    assert_eq!(e.current_version().files(NUM_LEVELS - 1).len(), 1);

    put(&e, "k2", "v2");
    e.flush().unwrap();
    let deleting = external(
        &fs,
        "2.sst",
        &[("k3", ValueKind::Put, "v3")],
        &[("k1", "k3")],
    );
    e.ingest(&[deleting]).unwrap();
    assert_eq!(get(&e, "k1", None), None);
    assert_eq!(get(&e, "k2", None), None);
    assert_eq!(get(&e, "k3", None).as_deref(), Some("v3"));
}

#[test]
fn ingest_rejects_overlapping_duplicate_and_empty_inputs() {
    let fs = Arc::new(SimFileSystem::new());
    let e = engine(&fs);
    let a = external(
        &fs,
        "a.sst",
        &[("a", ValueKind::Put, "1"), ("c", ValueKind::Put, "1")],
        &[],
    );
    let b = external(&fs, "b.sst", &[("b", ValueKind::Put, "2")], &[]);
    assert!(matches!(
        e.ingest(&[a, b]),
        Err(StorageError::InvalidArgument(_))
    ));

    fs.create_dir_all(Path::new(EXT)).unwrap();
    let dup = Path::new(EXT).join("dup.sst");
    let mut w = SstWriter::new(
        fs.open(&dup, OpenMode::CreateNew).unwrap(),
        SstWriterOptions::default(),
    );
    w.add(InternalKey::new(b"k", 2, ValueKind::Put).as_bytes(), b"x")
        .unwrap();
    w.add(InternalKey::new(b"k", 1, ValueKind::Put).as_bytes(), b"y")
        .unwrap();
    w.finish().unwrap();
    assert!(matches!(
        e.ingest(&[dup]),
        Err(StorageError::InvalidArgument(_))
    ));

    let empty = external(&fs, "empty.sst", &[], &[]);
    assert!(matches!(
        e.ingest(&[empty]),
        Err(StorageError::InvalidArgument(_))
    ));
    // Nothing was installed and no store file leaked.
    assert_eq!(e.current_version().all_files().count(), 0);
    let leftovers = fs
        .read_dir(Path::new(DIR))
        .unwrap()
        .iter()
        .filter(|p| p.extension().is_some_and(|x| x == "sst"))
        .count();
    assert_eq!(leftovers, 0);
}

fn reader(fs: &SimFileSystem, path: &Path) -> (String, SstReader) {
    let file = fs.open(path, OpenMode::Read).unwrap();
    (
        path.display().to_string(),
        SstReader::open(file, SstReaderOptions::default()).unwrap(),
    )
}

fn store_ssts(fs: &SimFileSystem) -> usize {
    fs.read_dir(Path::new(DIR))
        .unwrap()
        .iter()
        .filter(|p| p.extension().is_some_and(|e| e == "sst"))
        .count()
}

/// FR-BLK-002 (bulk import): `prepare_ingest` copies at a reserved seqno while writes go on
/// (they take later seqnos), `install_ingest` makes the data visible in one edit, at the
/// deepest level, durable across a reopen; a write into the prepared ranges is refused at the
/// install instead of being misordered; an aborted or uninstalled preparation leaves no file
/// (an orphan is deleted at open).
#[test]
fn fr_blk_002_prepared_ingest_copies_outside_the_write_lock_and_installs_atomically() {
    let fs = Arc::new(SimFileSystem::new());
    let e = engine(&fs);
    put(&e, "a", "va");
    let file = external(
        &fs,
        "p1.sst",
        &[("x1", ValueKind::Put, "v1"), ("x2", ValueKind::Put, "v2")],
        &[],
    );
    let prepared = e.prepare_ingest(&[reader(&fs, &file)]).unwrap();
    let reserved = prepared.seqno();
    // The reserved seqno is taken: writes go on above it, the data is not visible yet.
    put(&e, "b", "vb");
    assert!(e.last_seqno() > reserved);
    assert_eq!(get(&e, "x1", None), None);
    let installed = e.install_ingest(prepared).unwrap();
    assert_eq!(installed, reserved);
    assert_eq!(get(&e, "x1", None).as_deref(), Some("v1"));
    assert_eq!(get(&e, "b", None).as_deref(), Some("vb"));
    assert_eq!(e.current_version().files(NUM_LEVELS - 1).len(), 1);
    e.flush().unwrap();
    drop(e);
    let e = engine(&fs);
    assert_eq!(get(&e, "x2", None).as_deref(), Some("v2"));

    // A write that reached the ranges after the reservation: refused, nothing installed.
    let before = store_ssts(&fs);
    let file = external(&fs, "p2.sst", &[("y1", ValueKind::Put, "w1")], &[]);
    let prepared = e.prepare_ingest(&[reader(&fs, &file)]).unwrap();
    assert_eq!(store_ssts(&fs), before + 1);
    put(&e, "y1", "concurrent");
    let err = e.install_ingest(prepared).unwrap_err();
    assert!(matches!(err, StorageError::InvalidArgument(_)), "{err}");
    assert_eq!(get(&e, "y1", None).as_deref(), Some("concurrent"));
    assert_eq!(store_ssts(&fs), before);

    // Aborted: the copy is removed; dropped without install: an orphan gone at reopen.
    let file = external(&fs, "p3.sst", &[("z1", ValueKind::Put, "u1")], &[]);
    let prepared = e.prepare_ingest(&[reader(&fs, &file)]).unwrap();
    e.abort_ingest(prepared);
    assert_eq!(store_ssts(&fs), before);
    let prepared = e.prepare_ingest(&[reader(&fs, &file)]).unwrap();
    drop(prepared);
    drop(e);
    let e = engine(&fs);
    assert_eq!(store_ssts(&fs), before);
    assert_eq!(get(&e, "z1", None), None);
}

const PARALLEL_FILES: usize = 8;

fn engine_copying(fs: &Arc<SimFileSystem>, parallel: bool) -> LsmEngine {
    let mut options = EngineOptions::default();
    options.compaction.max_subcompactions = 4;
    options.compaction.parallel_subcompactions = parallel;
    LsmEngine::open(fs.clone(), Path::new(DIR), options).unwrap()
}

/// `PARALLEL_FILES` disjoint external files of two keys each, `k<i>a` and `k<i>b`.
fn disjoint_files(fs: &SimFileSystem) -> Vec<(String, SstReader)> {
    (0..PARALLEL_FILES)
        .map(|i| {
            let (a, b) = (format!("k{i}a"), format!("k{i}b"));
            let entries = [
                (a.as_str(), ValueKind::Put, "va"),
                (b.as_str(), ValueKind::Put, "vb"),
            ];
            reader(fs, &external(fs, &format!("par{i}.sst"), &entries, &[]))
        })
        .collect()
}

fn ingested_keys(e: &LsmEngine) -> usize {
    (0..PARALLEL_FILES)
        .flat_map(|i| [format!("k{i}a"), format!("k{i}b")])
        .filter(|k| get(e, k, None).is_some())
        .count()
}

/// FR-BLK-002, NFR-PERF-009 (BM-BLK-02): the files of one prepared ingest are copied by
/// several threads. The outcome is that of the sequential copy; a file that cannot be copied
/// takes the copies of all the others with it.
#[test]
fn fr_blk_002_prepared_ingest_copies_its_files_on_several_threads() {
    for parallel in [false, true] {
        let fs = Arc::new(SimFileSystem::new());
        let e = engine_copying(&fs, parallel);
        let prepared = e.prepare_ingest(&disjoint_files(&fs)).unwrap();
        assert_eq!(ingested_keys(&e), 0, "not visible before the install");
        e.install_ingest(prepared).unwrap();
        assert_eq!(ingested_keys(&e), 2 * PARALLEL_FILES, "parallel={parallel}");
        assert_eq!(
            e.current_version().files(NUM_LEVELS - 1).len(),
            PARALLEL_FILES
        );
        drop(e);
        let e = engine_copying(&fs, parallel);
        assert_eq!(ingested_keys(&e), 2 * PARALLEL_FILES, "after a reopen");
    }

    // One file of the group holds two versions of a key: nothing is prepared, nothing left.
    let fs = Arc::new(SimFileSystem::new());
    let e = engine_copying(&fs, true);
    let mut files = disjoint_files(&fs);
    let dup = Path::new(EXT).join("dup.sst");
    let mut w = SstWriter::new(
        fs.open(&dup, OpenMode::CreateNew).unwrap(),
        SstWriterOptions::default(),
    );
    for seqno in [2, 1] {
        w.add(
            InternalKey::new(b"z", seqno, ValueKind::Put).as_bytes(),
            b"x",
        )
        .unwrap();
    }
    w.finish().unwrap();
    files.push(reader(&fs, &dup));
    let err = e.prepare_ingest(&files).unwrap_err();
    assert!(matches!(err, StorageError::InvalidArgument(_)), "{err}");
    assert_eq!(store_ssts(&fs), 0);
    assert_eq!(ingested_keys(&e), 0);
}

/// A crash at any file-system operation of a parallel copy and its install leaves every file
/// of the ingest or none (one MANIFEST edit), and no copy that the store does not reference.
#[test]
fn fr_blk_002_crash_during_a_parallel_ingest_copy_is_all_or_nothing() {
    // The external files exist before the crash points: they are the caller's.
    let prepared_store = || {
        let fs = Arc::new(SimFileSystem::new());
        let e = engine_copying(&fs, true);
        let files = disjoint_files(&fs);
        fs.sync_dir(Path::new(EXT)).unwrap();
        (fs, e, files)
    };
    let run = |e: &LsmEngine, files: &[(String, SstReader)]| {
        let prepared = e.prepare_ingest(files)?;
        e.install_ingest(prepared).map(drop)
    };
    let (fs, e, files) = prepared_store();
    let start = fs.op_count();
    run(&e, &files).unwrap();
    let total = fs.op_count() - start;
    let mut outcomes = [0usize; 2];
    // The last point is past the install: the ingest is durable and every file survives.
    for point in 0..=total {
        for mode in CrashMode::ALL {
            let (fs, e, files) = prepared_store();
            fs.halt_after_ops(point);
            let result = run(&e, &files);
            assert_eq!(fs.is_halted(), point < total, "point {point}: {result:?}");
            drop((e, files));
            fs.crash(point, mode);
            let e = engine_copying(&fs, true);
            let keys = ingested_keys(&e);
            let ctx = format!("point {point}/{total} {mode:?}");
            assert!(
                keys == 0 || keys == 2 * PARALLEL_FILES,
                "{ctx}: {keys} keys"
            );
            assert_eq!(store_ssts(&fs), keys / 2, "{ctx}: orphan copies");
            outcomes[usize::from(keys > 0)] += 1;
        }
    }
    assert!(outcomes[0] > 0 && outcomes[1] > 0, "{outcomes:?}");
}
