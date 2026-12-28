// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Cache of open SST readers keyed by file number (storage-engine.md §5).
//!
//! Opening an SST reads and validates its footer, metaindex, properties, top-level index and
//! filter, so the read path must not do it per lookup. Readers are cheap to clone (`Arc`) and stay
//! usable after eviction, so an iterator holding one is unaffected when the engine evicts the file
//! after deleting it.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, PoisonError, RwLock},
};

use rustegon_sim_api::{FileSystem, OpenMode};

use crate::{
    corrupt::Hidden,
    error::{Result, StorageError},
    sst::{SstReader, SstReaderOptions},
    version::{FileMeta, sst_file_name},
};

/// Open readers of one store's SSTs.
// shortcut: unbounded (one entry per live SST); `max_open_files`-style LRU bounding and charging
// pinned index/filter memory to the block cache arrive with the cache follow-up PD.
pub struct TableCache {
    fs: Arc<dyn FileSystem>,
    dir: PathBuf,
    options: SstReaderOptions,
    /// Protects only the map; readers are opened outside the lock. A read-write lock: every
    /// read of the engine looks its files up here, and lookups must not queue behind each
    /// other (PD-233: one mutex made 16 concurrent queries 6x slower).
    readers: RwLock<HashMap<u64, SstReader>>,
}

impl TableCache {
    /// A cache for SSTs in `dir`, opened with `options` (prefix extractor, block cache,
    /// encryption context for the files' DEKs).
    #[must_use]
    pub fn new(fs: Arc<dyn FileSystem>, dir: PathBuf, options: SstReaderOptions) -> Self {
        Self {
            fs,
            dir,
            options,
            readers: RwLock::new(HashMap::new()),
        }
    }

    /// The reader of file `number`, opening it on first use.
    ///
    /// # Errors
    /// I/O errors and corruption from opening the file.
    pub fn get(&self, number: u64) -> Result<SstReader> {
        // Every critical section is a single map operation, so a panic cannot leave the map
        // half-updated; the poison flag carries no information here.
        let found = self
            .readers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&number)
            .cloned();
        if let Some(reader) = found {
            return Ok(reader);
        }
        // Opened without the lock (it does I/O). Two racing opens are harmless: the first
        // inserted reader wins and the other is dropped.
        let reader = open_sst(self.fs.as_ref(), &self.dir, number, &self.options)?;
        Ok(self.lock().entry(number).or_insert(reader).clone())
    }

    /// The reader of live file `file`; records it when its metadata is damaged (ADR-053).
    ///
    /// Once recorded, a file is never opened again: the range tombstones of its version were
    /// collected without it ([`crate::ReadView::hidden`]), so reading it after all, should it
    /// open, could bring back what they deleted.
    pub(crate) fn reader(&self, file: &FileMeta) -> Result<SstReader> {
        if self.is_damaged(file) {
            return Err(StorageError::corruption(format!(
                "{}: damaged metadata",
                sst_file_name(file.number)
            )));
        }
        self.get(file.number).inspect_err(|e| {
            if let Some(corrupt) = self.options.corrupt.as_ref().filter(|_| e.is_corruption()) {
                corrupt.add_file(file);
            }
        })
    }

    /// Whether the metadata of `file` is known to be damaged.
    pub(crate) fn is_damaged(&self, file: &FileMeta) -> bool {
        let corrupt = self.options.corrupt.as_ref();
        corrupt.is_some_and(|c| c.has_file(file.number))
    }

    /// Whether a reader with `hidden` leaves out `file`: damaged, and not needed.
    pub(crate) fn skips(&self, file: &FileMeta, hidden: &Hidden) -> bool {
        let corrupt = self.options.corrupt.as_ref();
        corrupt.is_some_and(|c| c.hides_file(hidden, file))
    }

    /// Forgets file `number` (after it was deleted); open clones keep working.
    pub fn evict(&self, number: u64) {
        self.lock().remove(&number);
    }

    fn lock(&self) -> std::sync::RwLockWriteGuard<'_, HashMap<u64, SstReader>> {
        self.readers.write().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Opens SST `number` of `dir`. Damaged metadata is read a second time before it is an error, as
/// a block is (ADR-052), and the error names the file.
pub(crate) fn open_sst(
    fs: &dyn FileSystem,
    dir: &Path,
    number: u64,
    options: &SstReaderOptions,
) -> Result<SstReader> {
    let name = sst_file_name(number);
    let open = || {
        let file = fs.open(&dir.join(&name), OpenMode::Read)?;
        SstReader::open_numbered(file, number, options.clone())
    };
    match open() {
        Err(e) if e.is_corruption() => open().map_err(|e| match e {
            StorageError::Corruption(what) => StorageError::corruption(format!("{name}: {what}")),
            other => other,
        }),
        opened => opened,
    }
}
