// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! A data block that fails its checksum (NFR-REL-003, ADR-052): the engine names the key span it
//! may have lost, and neither reads nor compactions need the block once a newer range tombstone
//! hides every key of it.

#![allow(clippy::unwrap_used, clippy::expect_used)] // test code

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use rustegon_sim::SimFileSystem;
use rustegon_sim_api::{FileSystem as _, OpenMode, StdFileSystem};
use rustegon_storage::{
    EngineOptions, LsmEngine, StorageError, WriteBatch, compaction::CompactionOptions,
    sst::SstWriterOptions,
};

fn options() -> EngineOptions {
    EngineOptions {
        compaction: CompactionOptions {
            l0_trigger: 2,
            writer: SstWriterOptions {
                block_size: 256,
                ..SstWriterOptions::default()
            },
            ..CompactionOptions::default()
        },
        ..EngineOptions::default()
    }
}

fn open(dir: &Path) -> LsmEngine {
    LsmEngine::open(Arc::new(StdFileSystem), dir, options()).unwrap()
}

fn key(i: u32) -> Vec<u8> {
    format!("k{i:04}").into_bytes()
}

fn fill(engine: &LsmEngine, keys: std::ops::Range<u32>, value: &str) {
    let mut batch = WriteBatch::new();
    for i in keys {
        batch.put(&key(i), format!("{value}-{i}").into_bytes());
    }
    engine.write(&batch).unwrap();
}

/// A store of 200 keys in one SST whose first data block has a flipped bit, reopened.
fn damaged(dir: &Path) -> LsmEngine {
    let engine = open(dir);
    fill(&engine, 0..200, "old");
    engine.flush().unwrap();
    drop(engine);
    let sst = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|e| e == "sst"))
        .unwrap();
    let mut bytes = std::fs::read(&sst).unwrap();
    bytes[20] ^= 0x10;
    std::fs::write(&sst, bytes).unwrap();
    open(dir)
}

fn scan(engine: &LsmEngine) -> Result<Vec<Vec<u8>>, StorageError> {
    let mut it = engine.iterator(None)?;
    it.seek_to_first()?;
    let mut out = Vec::new();
    while it.valid() {
        out.push(it.key().to_vec());
        it.next()?;
    }
    Ok(out)
}

fn scan_back(engine: &LsmEngine) -> Result<usize, StorageError> {
    let mut it = engine.iterator(None)?;
    it.seek_to_last()?;
    let mut n = 0;
    while it.valid() {
        n += 1;
        it.prev()?;
    }
    Ok(n)
}

fn delete_all(engine: &LsmEngine) {
    let mut batch = WriteBatch::new();
    batch.delete_range(b"k", b"l");
    engine.write(&batch).unwrap();
}

#[test]
fn nfr_rel_003_a_corrupt_block_is_reported_with_the_keys_it_may_hold() {
    let dir = tempfile::tempdir().unwrap();
    let engine = damaged(dir.path());
    assert_eq!(engine.corrupt_spans().unwrap(), [], "nothing read yet");
    // A key of another block reads fine and reports nothing.
    assert!(engine.get(&key(199), None).unwrap().is_some());
    assert_eq!(engine.corrupt_spans().unwrap(), []);

    assert!(engine.get(&key(0), None).unwrap_err().is_corruption());
    let spans = engine.corrupt_spans().unwrap();
    assert_eq!(spans.len(), 1, "{spans:?}");
    assert_eq!(spans[0].start, key(0));
    assert!(
        spans[0].end > key(1) && spans[0].end < key(100),
        "only the block's own keys: {:?}",
        spans[0]
    );
    // Read again: still one block.
    assert!(engine.get(&key(0), None).is_err());
    assert_eq!(engine.corrupt_spans().unwrap().len(), 1);
    assert_eq!(engine.metrics().corrupt_blocks, 1);
}

#[test]
fn nfr_rel_003_a_block_hidden_by_a_newer_range_tombstone_is_not_needed_by_reads() {
    let dir = tempfile::tempdir().unwrap();
    let engine = damaged(dir.path());
    assert!(scan(&engine).unwrap_err().is_corruption());
    let old = engine.snapshot();
    delete_all(&engine);
    fill(&engine, 0..10, "new");

    assert_eq!(scan(&engine).unwrap(), (0..10).map(key).collect::<Vec<_>>());
    assert_eq!(scan_back(&engine).unwrap(), 10);
    assert_eq!(engine.get(&key(3), None).unwrap().unwrap(), &b"new-3"[..]);
    assert_eq!(engine.get(&key(12), None).unwrap(), None);
    assert_eq!(engine.corrupt_spans().unwrap(), [], "recovered");
    // A snapshot from before the tombstone still needs the block: an error, never "absent".
    assert!(engine.get(&key(0), Some(&old)).unwrap_err().is_corruption());
    let mut it = engine.iterator(Some(&old)).unwrap();
    assert!(it.seek_to_first().unwrap_err().is_corruption());
}

#[test]
fn nfr_rel_003_a_partly_hidden_block_is_still_corrupt() {
    let dir = tempfile::tempdir().unwrap();
    let engine = damaged(dir.path());
    let mut batch = WriteBatch::new();
    batch.delete_range(&key(1), b"l");
    engine.write(&batch).unwrap();
    assert!(scan(&engine).unwrap_err().is_corruption());
    let spans = engine.corrupt_spans().unwrap();
    assert_eq!(spans.len(), 1);
    assert_eq!((&spans[0].start, &spans[0].end), (&key(0), &key(1)));
    // A read bounded to the hidden part does not need the block.
    let mut it = engine.iterator_within(&key(1), b"l", None, None).unwrap();
    it.seek(&key(1)).unwrap();
    assert!(!it.valid());
    // The rest belongs to nobody: once declared so, the block is not needed at all.
    engine.disown(&spans[0], engine.last_seqno());
    assert_eq!(engine.corrupt_spans().unwrap(), []);
    assert_eq!(scan(&engine).unwrap().len(), 0);
}

/// The store may be idle since the block's own file was written: the declaration then has the
/// seqno of the file's newest entry.
#[test]
fn nfr_rel_003_nobodys_keys_are_given_up_in_an_idle_store() {
    let dir = tempfile::tempdir().unwrap();
    let engine = damaged(dir.path());
    assert!(scan(&engine).unwrap_err().is_corruption());
    let spans = engine.corrupt_spans().unwrap();
    engine.disown(&spans[0], engine.last_seqno());
    assert_eq!(engine.corrupt_spans().unwrap(), []);
    assert!(scan(&engine).unwrap().len() < 200);
    assert!(engine.get(&key(199), None).unwrap().is_some());
}

#[test]
fn nfr_rel_003_compaction_drops_a_hidden_corrupt_block_and_waits_for_a_needed_one() {
    let dir = tempfile::tempdir().unwrap();
    let engine = damaged(dir.path());
    fill(&engine, 0..10, "mid");
    engine.flush().unwrap();
    assert!(engine.compact().unwrap_err().is_corruption());
    // The file is known to be bad: not picked again until its keys are recovered.
    assert!(!engine.compact_once().unwrap());

    let old = engine.snapshot();
    delete_all(&engine);
    fill(&engine, 0..10, "new");
    engine.flush().unwrap();
    assert!(
        !engine.compact_once().unwrap(),
        "a live snapshot still needs the block"
    );
    drop(old);
    assert!(engine.compact().unwrap() > 0);
    assert_eq!(scan(&engine).unwrap().len(), 10);
    assert_eq!(engine.get(&key(3), None).unwrap().unwrap(), &b"new-3"[..]);
    drop(engine);
    // Nothing of the damaged file is left.
    assert_eq!(scan(&open(dir.path())).unwrap().len(), 10);
}

// ---------------------------------------------------------------------------------------------
// Damaged file metadata (ADR-053 point 5): one corrupt block as wide as the file's bounds
// ---------------------------------------------------------------------------------------------

const DIR: &str = "/lsm";

fn open_sim(fs: &Arc<SimFileSystem>) -> LsmEngine {
    LsmEngine::open(Arc::clone(fs) as _, Path::new(DIR), options()).unwrap()
}

/// Paths and contents of the SSTs, oldest first.
fn ssts(fs: &SimFileSystem) -> Vec<(PathBuf, Vec<u8>)> {
    let mut paths = fs.read_dir(Path::new(DIR)).unwrap();
    paths.retain(|p| p.extension().is_some_and(|e| e == "sst"));
    paths.sort();
    paths
        .into_iter()
        .map(|p| {
            let file = fs.open(&p, OpenMode::Read).unwrap();
            let mut bytes = vec![0; usize::try_from(file.size().unwrap()).unwrap()];
            file.read_exact_at(&mut bytes, 0).unwrap();
            (p, bytes)
        })
        .collect()
}

fn rewrite(fs: &SimFileSystem, path: &Path, bytes: &[u8]) {
    let mut file = fs.open(path, OpenMode::Truncate).unwrap();
    file.append(bytes).unwrap();
    file.sync_data().unwrap();
}

/// Keys in `[lower, upper)`.
fn within(engine: &LsmEngine, lower: &[u8], upper: &[u8]) -> Result<usize, StorageError> {
    let mut it = engine.iterator_within(lower, upper, None, None)?;
    it.seek(lower)?;
    let mut n = 0;
    while it.valid() {
        n += 1;
        it.next()?;
    }
    Ok(n)
}

/// Every bit of a file flipped in turn, its metadata included: the damage is found, concerns
/// only the keys within the file's bounds, and is gone once those were restored.
#[test]
fn nfr_rel_003_any_flipped_bit_of_a_file_is_recovered_by_restoring_its_keys() {
    let fs = Arc::new(SimFileSystem::new());
    let engine = open_sim(&fs);
    fill(&engine, 0..12, "old");
    engine.flush().unwrap();
    let mut other = WriteBatch::new();
    other.put(b"z", b"other".to_vec());
    engine.write(&other).unwrap();
    engine.flush().unwrap();
    drop(engine);
    let files = ssts(&fs);
    assert_eq!(files.len(), 2);
    let image: Vec<(PathBuf, Vec<u8>)> = fs
        .read_dir(Path::new(DIR))
        .unwrap()
        .into_iter()
        .map(|p| {
            let file = fs.open(&p, OpenMode::Read).unwrap();
            let mut bytes = vec![0; usize::try_from(file.size().unwrap()).unwrap()];
            file.read_exact_at(&mut bytes, 0).unwrap();
            (p, bytes)
        })
        .collect();
    let (victim, good) = &files[0];

    for bit in 0..good.len() * 8 {
        let fs = Arc::new(SimFileSystem::new());
        fs.create_dir_all(Path::new(DIR)).unwrap();
        for (path, bytes) in &image {
            let mut file = fs.open(path, OpenMode::CreateNew).unwrap();
            file.append(bytes).unwrap();
            file.sync_data().unwrap();
        }
        fs.sync_dir(Path::new(DIR)).unwrap();
        let mut bad = good.clone();
        bad[bit / 8] ^= 1 << (bit % 8);
        rewrite(&fs, victim, &bad);

        let engine = open_sim(&fs);
        let e = scan(&engine).unwrap_err();
        assert!(e.is_corruption(), "bit {bit}: {e}");
        // Keys outside the file's bounds do not need it.
        assert_eq!(within(&engine, b"y", b"zz").unwrap(), 1, "bit {bit}");
        let spans = engine.corrupt_spans().unwrap();
        assert_eq!(spans.len(), 1, "bit {bit}: {spans:?}");
        assert!(spans[0].start >= key(0) && spans[0].end <= [key(11), vec![0]].concat());

        delete_all(&engine);
        fill(&engine, 0..3, "new");
        assert_eq!(engine.corrupt_spans().unwrap(), [], "bit {bit}");
        assert_eq!(scan(&engine).unwrap().len(), 4, "bit {bit}");
        assert_eq!(scan_back(&engine).unwrap(), 4, "bit {bit}");
        assert_eq!(engine.get(&key(7), None).unwrap(), None, "bit {bit}");
        engine.flush().unwrap();
        assert!(engine.compact().unwrap() > 0, "bit {bit}");
        assert!(ssts(&fs).iter().all(|(p, _)| p != victim), "bit {bit}");
        assert_eq!(scan(&engine).unwrap().len(), 4, "bit {bit}");
    }
}

/// The range tombstones of a damaged file are lost with it: what they deleted in older files is
/// an error, never back, and an old snapshot goes on needing the file.
#[test]
fn nfr_rel_003_a_damaged_file_does_not_bring_back_what_it_deleted() {
    let fs = Arc::new(SimFileSystem::new());
    let engine = LsmEngine::open(
        Arc::clone(&fs) as _,
        Path::new(DIR),
        EngineOptions {
            compaction: CompactionOptions {
                l0_trigger: 100,
                ..options().compaction
            },
            ..options()
        },
    )
    .unwrap();
    fill(&engine, 0..10, "old");
    engine.flush().unwrap();
    let mut batch = WriteBatch::new();
    batch.delete_range(&key(2), &key(5));
    engine.write(&batch).unwrap();
    engine.flush().unwrap();
    drop(engine);
    let (path, mut bytes) = ssts(&fs).pop().unwrap();
    // The magic: the file does not open at all.
    *bytes.last_mut().unwrap() ^= 1;
    rewrite(&fs, &path, &bytes);

    let engine = open_sim(&fs);
    let e = engine.get(&key(3), None).unwrap_err();
    assert!(e.is_corruption());
    let name = path.file_name().unwrap().to_str().unwrap();
    assert!(e.to_string().contains(name), "names the file: {e}");
    assert!(scan(&engine).is_err());
    assert!(scan_back(&engine).is_err());
    assert!(
        within(&engine, &key(3), &key(4))
            .unwrap_err()
            .is_corruption()
    );
    assert_eq!(within(&engine, &key(6), b"l").unwrap(), 4);
    assert_eq!(within(&engine, b"a", &key(2)).unwrap(), 2);
    // Not a compaction input while a reader needs it.
    assert!(!engine.compact_once().unwrap());

    let old = engine.snapshot();
    delete_all(&engine);
    fill(&engine, 0..1, "new");
    assert_eq!(scan(&engine).unwrap(), [key(0)]);
    assert!(engine.get(&key(3), Some(&old)).unwrap_err().is_corruption());
    assert!(engine.iterator(Some(&old)).is_err());
}
