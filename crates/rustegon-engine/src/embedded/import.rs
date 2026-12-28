// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Bulk import fast path, "SST ingestion, all at once" (FR-BLK-002; bulk-import.md, DEC-030;
//! ADR-023; transactions.md §6).
//!
//! # Visibility: an invisible collection id, published by one catalog commit
//! [`EmbeddedDb::start_fast_import`] reserves a fresh collection id in a short serializable
//! transaction that also writes the **import job record** (below). No name resolves to that id,
//! so no reader and no writer can reach its key span `0x03 tenant db_id coll_id …` until the
//! **publish transaction** of [`FastImport::finish`] binds the name to it (creating the
//! collection and its index descriptors `Public`, or replacing an empty collection) and deletes
//! the job record. Readers below its commit timestamp `T_pub` do not resolve the name; readers
//! at or above it see every document.
//!
//! # Staging, sort, ingest
//! Every document is encoded as the write path stores it, at one **ingest timestamp `T_ing`**
//! taken from the HLC after the reservation committed (so `T_ing < T_pub`): `_rev`,
//! `_createdAt`, `_updatedAt` from `T_ing`, validators as on insert (unless `skip_validation`),
//! index entries from the write path's own key generation
//! ([`EmbeddedDb::index_entry_pairs`]), the TTL expiry entry ([`ttl::expiry_entry`]). A
//! logical restore also stages the counters and revisions of its dump
//! ([`FastImport::add_counter`], [`FastImport::add_revision`]; PD-340), which live in the same
//! collection span and are published with it. Each
//! entry is a committed MVCC version (`K ‖ 0x00 ‖ inverted(T_ing) ‖ 0x0D`, no intent). Entries
//! are buffered up to `sort_buffer` bytes, sorted and spilled as run SSTs into `import/`; at
//! the end the runs are merged into non-overlapping SSTs of at most `target_file_size` written
//! into `sideload/`. An equal key met while sorting or merging is a duplicate `_id` or unique
//! key (`RGN-1005`). Every staging and sideloaded file is written with `SstWriter` under the
//! store's encryption at rest (its own DEK in the `keys/import/` registry), so no plaintext
//! user data reaches the disk on an encrypted store.
//!
//! The work is CPU bound (every pass encodes, compresses and checksums each block), so it is
//! spread over threads (BM-BLK-02, NFR-PERF-009; PD-331, PD-332): a full buffer is sorted and
//! written by a spill thread while `add` fills the next one, and the merge is cut into
//! `merge_threads` key ranges merged side by side. Neither changes what is written or when it
//! becomes durable or visible.
//!
//! The files are then ingested through the replica as command format v2 `IngestSst` ops
//! (`rustegon_mvcc::replica`, bulk-import.md §4.1), in groups of at most `ingest_group_bytes`,
//! so that a replay of the log after a crash ingests them again. A sideloaded file is needed
//! by that replay until the engine has persisted an applied state past its command, so files
//! are deleted only after a flush ([`EmbeddedDb::flush`]).
//!
//! # Failure, cancel, crash
//! Any error (validation, duplicate, quota, deadline), [`FastImport::abort`] or dropping the
//! handle **undoes** the import: staging files deleted; if anything was ingested, one
//! `DeleteRange` over the reserved span; the job record deleted; a flush; the sideloaded files
//! deleted. The reserved id is never reused. At open ([`EmbeddedDb::open`]), every job record
//! left is an import that died with its process: it is undone before the store serves, and
//! every file left in `import/` and `sideload/` is removed after a flush. So after any crash
//! the import is all or nothing: before the publish commit the collection is absent (or still
//! empty and unchanged for `REPLACE_EMPTY`) and its span empty; after it every document is
//! there.
//!
//! # Import job record, format 1 (system keyspace, fixture `tests/fixtures/formats/import_job/1/`)
//! ```text
//! key    0x02 'j' collection_id(u32 BE)       (the reserved collection id)
//! value  { import_job_format: 1, type: "import_job", job_id: string (16 hex digits),
//!          database_id, collection_id, database, name, mode: "create"|"replace_empty",
//!          started_at: datetime, node: string }
//! ```
//! Decoding is strict (an unknown field is corruption: a new field means format 2).
//!
//! # Refusals
//! In cluster mode (`RGN-2009 reason=cluster_mode`: sideloaded files are not shipped to
//! followers yet, PD-307) and while PITR archiving is on (`RGN-1031 reason=pitr_archiving`,
//! DEC-030 §10: archived segments would reference sideloaded files); the client falls back to
//! `NON_ATOMIC` bulk writes.

use std::{
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use rustegon_catalog::{
    CatalogError, CollectionDescriptor, CollectionSpec, DescriptorState, IndexDescriptor,
    IndexKind, IndexScope, IndexSpec, IndexState, allocate_id, create_collection,
    create_collection_with_id,
    descriptor::FIRST_VERSION,
    drop_collection, get_collection,
    index::{
        MAX_INDEXES_PER_COLLECTION,
        codec::encode_index_descriptor,
        ops::{index_descriptor_key, list_indexes},
        validate_spec,
    },
};
use rustegon_common::{Error, ErrorCode};
use rustegon_doc::{
    Document, Value,
    keyspace::{DEFAULT_TENANT, Family, NS_SYSTEM, NS_USER, family_prefix},
    limits::validate_user_document,
    rdoc,
};
use rustegon_index::entry::{EntryValue, decode_id_element};
use rustegon_mvcc::{
    IngestSst, ReplicaCommand, Sideload, Timestamp, VersionValue, key::VERSION_SUFFIX_LEN,
    replica::hex, version_key,
};
use rustegon_sim_api::{File, FileSystem, OpenMode};
use rustegon_storage::{
    InternalKey, MAX_SEQNO, ParsedKey, StorageError, ValueKind, WriteBatch,
    compaction::default_max_subcompactions,
    encryption::KeyManager,
    iter::{InternalIterator, MergingIterator},
    key::seek_key,
    sst::{FilterPolicy, SstReader, SstReaderOptions, SstWriter, SstWriterOptions},
};
use rustegon_txn::{Txn, TxnOptions};

use super::{
    Body, EmbeddedDb, ID, MAX_ATTEMPTS, NANOS_PER_MILLI, apply, catalog, cluster, doc_key,
    encode_stored,
    logical::{
        DumpedCounter, Imported, collection_is_empty, counter_entry, future_revision,
        revision_entry,
    },
    prefix_end, require_database, ttl,
};

/// Staging directory of run SSTs under the store root.
pub const IMPORT_DIR: &str = "import";
/// Sideloaded SSTs (named by `IngestSst` ops) under the store root.
pub const SIDELOAD_DIR: &str = "sideload";
/// Sub-namespace byte of import job records (database-engine.md §2.5).
pub const SUB_IMPORT_JOB: u8 = b'j';
/// Import job record format written by this crate.
pub const IMPORT_JOB_FORMAT: i64 = 1;
/// Per-entry overhead counted against the sort buffer (two `Vec` headers).
const ENTRY_OVERHEAD: usize = 48;
/// Keys sampled from each run, at even steps, to cut the merge into ranges of similar size.
const RUN_SAMPLES: usize = 64;
/// Bytes read per step when hashing a sideloaded file.
const HASH_CHUNK: usize = 1 << 20;

/// What the fast path does with the target name (bulk-import.md §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportTarget {
    /// The collection must not exist: it is created from `spec` with `indexes`.
    Create {
        /// The collection (options: validator, TTL, revisions).
        spec: CollectionSpec,
        /// Its indexes, built in the same pass and published `Public`.
        indexes: Vec<IndexSpec>,
    },
    /// The collection exists and is empty: it is replaced by a new one with the same options
    /// and indexes, at publish, if it is still empty then (`RGN-1031 reason=not_empty`).
    ReplaceEmpty,
}

/// Mode of an import job (job record field `mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportMode {
    /// [`ImportTarget::Create`].
    Create,
    /// [`ImportTarget::ReplaceEmpty`].
    ReplaceEmpty,
}

/// Settings of one fast import (`import.*`, bulk-import.md §4, §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastImportOptions {
    /// Documents without `_id` get a generated `objectId`; otherwise they are refused.
    pub generate_ids: bool,
    /// Skip the collection's validator (needs the privilege of the logical restore).
    pub skip_validation: bool,
    /// The logical-restore use (bulk-import.md §4, §8; PD-325): `_createdAt` / `_updatedAt` of
    /// the input are kept (`datetime`; set from `T_ing` when absent) and an input `_rev` is
    /// dropped (regenerated), exactly as [`EmbeddedDb::import_documents`] loads a dump. Off:
    /// those fields are refused like in any write (`RGN-1004`). Not offered on the public
    /// `ImportService`: a client could forge the server-maintained times.
    pub keep_timestamps: bool,
    /// `import.sort_buffer`: bytes of entries sorted in memory before a run is spilled. A full
    /// buffer is sorted and written while the next one fills, so an import holds up to twice
    /// this.
    pub sort_buffer: usize,
    /// `import.max_staging_bytes`: bytes of run and sideloaded files (`RGN-5004` beyond).
    pub max_staging_bytes: u64,
    /// `import.max_duration`: the whole import, from start to publish (`RGN-5006` beyond).
    pub max_duration: Duration,
    /// Size at which a sideloaded SST is closed and the next one started.
    pub target_file_size: u64,
    /// Sideloaded bytes per ingest command.
    pub ingest_group_bytes: u64,
    /// Threads merging the runs into sideloaded SSTs, each over its own key range
    /// (`Running::write_sideloaded`). Not a setting: the default is the store's bound for
    /// one compaction (`storage.max_compactions`' rule, `max(2, cpus / 4)`); 1 merges on the
    /// calling thread, which crash sweeps need for a reproducible order of file-system
    /// operations.
    pub merge_threads: usize,
}

impl Default for FastImportOptions {
    fn default() -> Self {
        Self {
            generate_ids: true,
            skip_validation: false,
            keep_timestamps: false,
            sort_buffer: 256 << 20,
            max_staging_bytes: 256 << 30,
            max_duration: Duration::from_hours(6),
            target_file_size: 64 << 20,
            ingest_group_bytes: 256 << 20,
            merge_threads: default_max_subcompactions(),
        }
    }
}

/// What a fast import published.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastImportOutcome {
    /// Documents imported.
    pub documents: u64,
    /// Bytes of the stored documents (`RDoc`).
    pub bytes: u64,
    /// `T_pub`: the commit timestamp of the publish transaction; every document is visible at
    /// it and above, none below.
    pub visible_at: Timestamp,
    /// Sideloaded SSTs ingested.
    pub files: u64,
    /// Where the time went (BM-BLK-02 reports it).
    pub timings: FastImportTimings,
}

/// Wall time of the phases of one fast import, from the store's monotonic clock. What is left
/// of the whole import is the per-document work of [`FastImport::add`] (validation, encoding).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FastImportTimings {
    /// Sorting full buffers and writing them as runs, on the spill thread: all of it but the
    /// last run overlaps the per-document work of `add`.
    pub spill: Duration,
    /// Producing the sideloaded SSTs from the runs (or from the buffer of a small import).
    pub sideload: Duration,
    /// The ingest commands: check (length, BLAKE3) and copy into the store, install, log.
    pub ingest: Duration,
    /// The publish transaction.
    pub publish: Duration,
    /// The flush and the removal of the import files after the publish.
    pub cleanup: Duration,
}

/// One import job record (module docs, format 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportJobRecord {
    /// Random job id (names the job's staging and sideloaded files).
    pub job_id: u64,
    /// Target database.
    pub database_id: u32,
    /// The reserved collection id.
    pub collection_id: u32,
    /// Target database name.
    pub database: String,
    /// Target collection name.
    pub name: String,
    /// Target mode.
    pub mode: ImportMode,
    /// Start time, milliseconds since the Unix epoch (from `T_ing`'s HLC).
    pub started_at_ms: i64,
    /// The importing node.
    pub node: String,
}

/// Key of the job record of the import into reserved collection id `collection_id`.
#[must_use]
pub fn import_job_key(collection_id: u32) -> Vec<u8> {
    let mut k = vec![NS_SYSTEM, SUB_IMPORT_JOB];
    k.extend_from_slice(&collection_id.to_be_bytes());
    k
}

const F_FORMAT: &str = "import_job_format";
const F_TYPE: &str = "type";
const F_JOB_ID: &str = "job_id";
const F_DATABASE_ID: &str = "database_id";
const F_COLLECTION_ID: &str = "collection_id";
const F_DATABASE: &str = "database";
const F_NAME: &str = "name";
const F_MODE: &str = "mode";
const F_STARTED_AT: &str = "started_at";
const F_NODE: &str = "node";
const TYPE_JOB: &str = "import_job";
const FIELDS: &[&str] = &[
    F_FORMAT,
    F_TYPE,
    F_JOB_ID,
    F_DATABASE_ID,
    F_COLLECTION_ID,
    F_DATABASE,
    F_NAME,
    F_MODE,
    F_STARTED_AT,
    F_NODE,
];

fn corrupt(msg: impl Into<String>) -> Error {
    Error::new(
        ErrorCode::StorageCorruption,
        format!("import job record: {}", msg.into()),
    )
}

/// Encodes a job record into its canonical `RDoc` bytes (format 1).
///
/// # Errors
/// Document codec errors (none for valid records).
pub fn encode_import_job(r: &ImportJobRecord) -> Result<Vec<u8>, Error> {
    let mut doc = Document::new();
    doc.insert(F_FORMAT, Value::Int64(IMPORT_JOB_FORMAT));
    doc.insert(F_TYPE, Value::String(TYPE_JOB.into()));
    doc.insert(F_JOB_ID, Value::String(format!("{:016x}", r.job_id)));
    doc.insert(F_DATABASE_ID, Value::Int64(i64::from(r.database_id)));
    doc.insert(F_COLLECTION_ID, Value::Int64(i64::from(r.collection_id)));
    doc.insert(F_DATABASE, Value::String(r.database.clone()));
    doc.insert(F_NAME, Value::String(r.name.clone()));
    let mode = match r.mode {
        ImportMode::Create => "create",
        ImportMode::ReplaceEmpty => "replace_empty",
    };
    doc.insert(F_MODE, Value::String(mode.into()));
    doc.insert(F_STARTED_AT, Value::DateTime(r.started_at_ms));
    doc.insert(F_NODE, Value::String(r.node.clone()));
    Ok(rdoc::encode(&doc)?)
}

/// Decodes a record written by [`encode_import_job`].
///
/// # Errors
/// `RGN-5002 StorageCorruption` for anything else (unknown fields, wrong types, unsupported
/// `import_job_format`).
pub fn decode_import_job(bytes: &[u8]) -> Result<ImportJobRecord, Error> {
    let doc = rdoc::decode(bytes).map_err(|e| corrupt(e.to_string()))?;
    match doc.get(F_FORMAT) {
        Some(Value::Int64(IMPORT_JOB_FORMAT)) => {}
        Some(Value::Int64(v)) => return Err(corrupt(format!("unsupported format {v}"))),
        _ => return Err(corrupt("missing import_job_format")),
    }
    if let Some((name, _)) = doc.iter().find(|(n, _)| !FIELDS.contains(n)) {
        return Err(corrupt(format!("unknown field {name:?}")));
    }
    if doc.get(F_TYPE) != Some(&Value::String(TYPE_JOB.into())) {
        return Err(corrupt("type is not \"import_job\""));
    }
    let text = |name: &str| match doc.get(name) {
        Some(Value::String(s)) => Ok(s.clone()),
        _ => Err(corrupt(format!("{name} missing or not a string"))),
    };
    let id = |name: &str| match doc.get(name) {
        Some(Value::Int64(v)) => u32::try_from(*v).map_err(|_| corrupt(format!("{name} not u32"))),
        _ => Err(corrupt(format!("{name} missing or not an int64"))),
    };
    let job_text = text(F_JOB_ID)?;
    if job_text.len() != 16 {
        return Err(corrupt("job_id is not 16 hex digits"));
    }
    let job_id = u64::from_str_radix(&job_text, 16).map_err(|_| corrupt("job_id is not hex"))?;
    let mode = match text(F_MODE)?.as_str() {
        "create" => ImportMode::Create,
        "replace_empty" => ImportMode::ReplaceEmpty,
        other => return Err(corrupt(format!("unknown mode {other:?}"))),
    };
    let Some(Value::DateTime(started_at_ms)) = doc.get(F_STARTED_AT) else {
        return Err(corrupt("started_at missing or not a datetime"));
    };
    Ok(ImportJobRecord {
        job_id,
        database_id: id(F_DATABASE_ID)?,
        collection_id: id(F_COLLECTION_ID)?,
        database: text(F_DATABASE)?,
        name: text(F_NAME)?,
        mode,
        started_at_ms: *started_at_ms,
        node: text(F_NODE)?,
    })
}

/// The whole key span `[start, end)` of collection `coll_id` of database `db_id`: documents,
/// counters, every index family, revisions (data-model.md §3.2).
fn collection_span(db_id: u32, coll_id: u32) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let mut start = vec![NS_USER, DEFAULT_TENANT];
    start.extend_from_slice(&db_id.to_be_bytes());
    start.extend_from_slice(&coll_id.to_be_bytes());
    let end = prefix_end(&start)
        .ok_or_else(|| Error::new(ErrorCode::Internal, "collection span without end"))?;
    Ok((start, end))
}

// ---------------------------------------------------------------------------------------------
// Files: staging runs and sideloaded SSTs.
// ---------------------------------------------------------------------------------------------

/// The store's import and sideload directories and the key registry of their files (module
/// docs). File names carry `job id (16 hex) ‖ file number (16 hex)`; the file number is the
/// file's DEK number in the `keys/import/` registry.
pub(super) struct ImportFiles {
    fs: Arc<dyn FileSystem>,
    import_dir: PathBuf,
    sideload_dir: PathBuf,
    keys: Option<Arc<KeyManager>>,
}

impl std::fmt::Debug for ImportFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportFiles")
            .field("import_dir", &self.import_dir)
            .field("sideload_dir", &self.sideload_dir)
            .field("encrypted", &self.keys.is_some())
            .finish_non_exhaustive()
    }
}

/// A file of the import: its path and DEK number.
#[derive(Debug, Clone)]
struct StagedFile {
    path: PathBuf,
    number: u64,
}

/// `(job id, file number)` of a staging (`.run`) or sideloaded (`.sst`) file name.
fn parse_file_name(path: &Path) -> Option<(u64, u64)> {
    let stem = path.file_stem()?.to_str()?;
    let ext = path.extension()?.to_str()?;
    if stem.len() != 32 || !matches!(ext, "run" | "sst") {
        return None;
    }
    let job = u64::from_str_radix(stem.get(..16)?, 16).ok()?;
    let number = u64::from_str_radix(stem.get(16..)?, 16).ok()?;
    Some((job, number))
}

fn file_id(job: u64, number: u64) -> [u8; 16] {
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&job.to_be_bytes());
    id[8..].copy_from_slice(&number.to_be_bytes());
    id
}

impl ImportFiles {
    pub(super) fn new(fs: Arc<dyn FileSystem>, root: &Path, keys: Option<Arc<KeyManager>>) -> Self {
        Self {
            fs,
            import_dir: root.join(IMPORT_DIR),
            sideload_dir: root.join(SIDELOAD_DIR),
            keys,
        }
    }

    fn run_path(&self, job: u64, number: u64) -> PathBuf {
        self.import_dir.join(format!("{job:016x}{number:016x}.run"))
    }

    fn sideload_path(&self, id: &[u8; 16]) -> PathBuf {
        self.sideload_dir.join(format!("{}.sst", hex(id)))
    }

    fn writer_options(&self) -> SstWriterOptions {
        SstWriterOptions {
            encryption: self.keys.clone(),
            // Staging files are only ever scanned from end to end (merge, ingest copy): a
            // filter would cost a hash per key and a build per file for nothing. The copy
            // into the store builds the store's own.
            filter: FilterPolicy::Disabled,
            ..SstWriterOptions::default()
        }
    }

    /// Creates `path` (DEK `number` registered first when encrypted) and its SST writer;
    /// `hash` receives every byte written.
    fn create(
        &self,
        path: &Path,
        number: u64,
        hash: Option<Arc<Mutex<blake3::Hasher>>>,
    ) -> Result<SstWriter, Error> {
        // The directory's own name must be durable before a file in it is named by a command.
        if let Some(dir) = path.parent() {
            rustegon_storage::version::create_dir_durable(self.fs.as_ref(), dir)?;
        }
        let file = self
            .fs
            .open(path, OpenMode::CreateNew)
            .map_err(StorageError::from)?;
        let file: Box<dyn File> = match hash {
            Some(hasher) => Box::new(HashingFile {
                inner: file,
                hasher,
            }),
            None => file,
        };
        Ok(SstWriter::create(file, number, self.writer_options())?)
    }

    fn open_reader(&self, path: &Path, number: u64) -> Result<SstReader, StorageError> {
        let file = self.fs.open(path, OpenMode::Read)?;
        let options = SstReaderOptions {
            encryption: self.keys.clone(),
            ..SstReaderOptions::default()
        };
        SstReader::open_numbered(file, number, options)
    }

    /// Deletes `files` and forgets their DEKs (crypto-shredding of any leftover copy). A file
    /// already gone is fine (a crash may have removed it before its DEK).
    fn remove(&self, files: &[StagedFile]) -> Result<(), Error> {
        for f in files {
            match self.fs.remove_file(&f.path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => {
                    return Err(StorageError::from(e).into());
                }
                _ => {}
            }
        }
        if let Some(keys) = &self.keys {
            let numbers: Vec<u64> = files.iter().map(|f| f.number).collect();
            keys.forget(&numbers)?;
        }
        Ok(())
    }

    /// Every import file of job `job` (every job: `None`), staging runs and sideloaded SSTs.
    fn list(&self, job: Option<u64>) -> (Vec<StagedFile>, bool) {
        let mut out = Vec::new();
        let mut sideloaded = false;
        for dir in [&self.import_dir, &self.sideload_dir] {
            // A missing directory holds nothing.
            for path in self.fs.read_dir(dir).unwrap_or_default() {
                if let Some((j, number)) = parse_file_name(&path)
                    && job.is_none_or(|want| want == j)
                {
                    sideloaded |= dir == &self.sideload_dir;
                    out.push(StagedFile { path, number });
                }
            }
        }
        (out, sideloaded)
    }

    /// DEKs of the registry that no import file uses any more (a crash between a DEK's
    /// registration and its file's creation, or between a file's deletion and `forget`).
    fn forget_orphan_keys(&self) -> Result<(), Error> {
        let Some(keys) = &self.keys else {
            return Ok(());
        };
        let (live, _) = self.list(None);
        let orphans: Vec<u64> = keys
            .file_numbers()
            .into_iter()
            .filter(|n| !live.iter().any(|f| f.number == *n))
            .collect();
        if !orphans.is_empty() {
            keys.forget(&orphans)?;
        }
        Ok(())
    }
}

impl Sideload for ImportFiles {
    fn open(&self, op: &IngestSst) -> rustegon_mvcc::Result<SstReader> {
        let path = self.sideload_path(&op.file_id);
        let mismatch = |what: &str| {
            rustegon_mvcc::MvccError::Corruption(format!("{}: {what}", path.display()))
        };
        let file = match self.fs.open(&path, OpenMode::Read) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(mismatch("missing")),
            Err(e) => return Err(StorageError::from(e).into()),
        };
        let len = file.size().map_err(StorageError::from)?;
        if len != op.len {
            return Err(mismatch(&format!(
                "{len} bytes, the command says {}",
                op.len
            )));
        }
        let mut hasher = blake3::Hasher::new();
        let mut buf = vec![0u8; HASH_CHUNK];
        let mut offset = 0u64;
        while offset < len {
            // Bounded by HASH_CHUNK, which fits in usize.
            #[allow(clippy::cast_possible_truncation)]
            let n = (len - offset).min(HASH_CHUNK as u64) as usize;
            file.read_exact_at(&mut buf[..n], offset)
                .map_err(StorageError::from)?;
            hasher.update(&buf[..n]);
            offset += n as u64;
        }
        if *hasher.finalize().as_bytes() != op.blake3 {
            return Err(mismatch("BLAKE3 differs from the command's"));
        }
        let number = u64::from_be_bytes(op.file_id[8..].try_into().unwrap_or_default());
        let options = SstReaderOptions {
            encryption: self.keys.clone(),
            ..SstReaderOptions::default()
        };
        Ok(SstReader::open_numbered(file, number, options)?)
    }
}

/// A file that feeds every appended byte to a BLAKE3 hasher (the sideloaded file's hash in its
/// `IngestSst` op, computed while it is written instead of by reading it back).
struct HashingFile {
    inner: Box<dyn File>,
    hasher: Arc<Mutex<blake3::Hasher>>,
}

impl File for HashingFile {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        self.inner.read_exact_at(buf, offset)
    }

    fn append(&mut self, buf: &[u8]) -> io::Result<()> {
        self.inner.append(buf)?;
        self.hasher
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .update(buf);
        Ok(())
    }

    fn sync_data(&self) -> io::Result<()> {
        self.inner.sync_data()
    }

    fn size(&self) -> io::Result<u64> {
        self.inner.size()
    }
}

// ---------------------------------------------------------------------------------------------
// The import handle.
// ---------------------------------------------------------------------------------------------

/// A running fast import ([`EmbeddedDb::start_fast_import`]): feed it documents with
/// [`FastImport::add`], then [`FastImport::finish`] publishes them all at once. Any error
/// undoes the import (module docs); so do [`FastImport::abort`] and dropping the handle.
///
/// Synchronous and CPU/disk bound: async callers run it on a blocking pool.
pub struct FastImport {
    db: Arc<EmbeddedDb>,
    /// `None` once finished or undone.
    run: Option<Running>,
}

impl std::fmt::Debug for FastImport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FastImport")
            .field("job", &self.run.as_ref().map(|r| &r.job))
            .finish_non_exhaustive()
    }
}

struct Running {
    job: ImportJobRecord,
    /// The descriptor the publish creates (reserved id, `Public`).
    coll: CollectionDescriptor,
    /// Its index descriptors (`Public`; `multikey` set by staging).
    indexes: Vec<IndexDescriptor>,
    /// `REPLACE_EMPTY`: the collection being replaced.
    replaced: Option<CollectionDescriptor>,
    /// `CREATE`: the spec the publish creates the collection from.
    spec: CollectionSpec,
    ts: Timestamp,
    options: FastImportOptions,
    /// Monotonic instant past which the import fails with `RGN-5006`.
    deadline: Duration,
    buffer: Vec<(Vec<u8>, Vec<u8>)>,
    buffered: usize,
    runs: Vec<StagedFile>,
    /// The run being sorted and written by its own thread ([`Running::spill`]); it yields the
    /// run's file size and how long it took.
    spilling: Option<std::thread::JoinHandle<Result<Spilled, Error>>>,
    /// [`RUN_SAMPLES`] keys of every run written so far.
    samples: Vec<Vec<u8>>,
    /// Bytes of the run and sideloaded files written; the threads of a merge add to it.
    staged_bytes: AtomicU64,
    documents: u64,
    bytes: u64,
    /// Whether an ingest command may have been logged (undo then deletes the span).
    ingested: bool,
    timings: FastImportTimings,
}

impl EmbeddedDb {
    /// Starts a fast import of `database.collection` (module docs): checks the target and the
    /// refusals, reserves the collection id and writes the job record.
    ///
    /// # Errors
    /// `RGN-2009 reason=cluster_mode` in cluster mode; `RGN-1031 reason=pitr_archiving` while
    /// PITR archiving is on; `RGN-1030` (database missing; `REPLACE_EMPTY` without the
    /// collection); `RGN-1031` (`CREATE` on an existing collection, `REPLACE_EMPTY` on a
    /// non-empty one, with `hint`); `RGN-1001` (invalid spec or index spec); `RGN-1020` (two
    /// indexes with one name); `RGN-1023` (more than 64 indexes); `RGN-1033` (`REPLACE_EMPTY`
    /// while an index of the target is being built or dropped); `RGN-2002
    /// reason=import_running` (another import into the same name); transaction errors.
    pub fn start_fast_import(
        self: &Arc<Self>,
        database: &str,
        collection: &str,
        target: &ImportTarget,
        options: FastImportOptions,
    ) -> Result<FastImport, Error> {
        if self.local.is_none() {
            return Err(cluster::refused("the bulk import fast path"));
        }
        if self.pitr_archiving {
            return Err(Error::new(
                ErrorCode::AlreadyExists,
                "the bulk import fast path is refused while PITR log archiving is on; use \
                 NON_ATOMIC bulk writes",
            )
            .with_detail("reason", "pitr_archiving")
            .with_detail("hint", "use NON_ATOMIC bulk writes"));
        }
        if let ImportTarget::Create { spec, .. } = target
            && spec.name != collection
        {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "the collection spec names another collection",
            ));
        }
        for index in match target {
            ImportTarget::Create { indexes, .. } => indexes.as_slice(),
            ImportTarget::ReplaceEmpty => &[],
        } {
            if let Some(text) = &index.partial {
                rustegon_query::partial::bind_partial(text)?;
            }
        }
        self.check_disk_space()?;
        let started = self.clock.monotonic();
        let job_id = self.rng.next_u64();
        let reserved = self.run(|txn| reserve(txn, database, collection, target, job_id))?;
        // T_ing: after the reservation committed, so below every later commit (the publish).
        let ts = self.coord.hlc().now();
        let deadline = started.saturating_add(options.max_duration);
        Ok(FastImport {
            db: Arc::clone(self),
            run: Some(Running {
                job: reserved.job,
                coll: reserved.coll,
                indexes: reserved.indexes,
                replaced: reserved.replaced,
                spec: reserved.spec,
                ts,
                options,
                deadline,
                buffer: Vec::new(),
                buffered: 0,
                runs: Vec::new(),
                spilling: None,
                samples: Vec::new(),
                staged_bytes: AtomicU64::new(0),
                documents: 0,
                bytes: 0,
                ingested: false,
                timings: FastImportTimings::default(),
            }),
        })
    }

    /// The import job records of the store (crash recovery, tests).
    ///
    /// # Errors
    /// Transaction errors, corrupt records.
    pub fn import_jobs(&self) -> Result<Vec<ImportJobRecord>, Error> {
        self.run(|txn| {
            let prefix = vec![NS_SYSTEM, SUB_IMPORT_JOB];
            let Some(end) = prefix_end(&prefix) else {
                return Ok(Err(Error::new(ErrorCode::Internal, "unbounded job scan")));
            };
            let mut out = Vec::new();
            for (_, v) in txn.scan(&prefix, &end, usize::MAX)? {
                out.push(req!(decode_import_job(&v)));
            }
            Ok(Ok(out))
        })
    }

    /// Open-time recovery (module docs, "Failure, cancel, crash"): undoes every import whose
    /// job record is left, then removes every import file left. Single-node only.
    pub(super) fn recover_imports(&self) -> Result<(), Error> {
        // A store without any job record (the common case) is recognised without a
        // transaction: an open must not draw timestamps from the HLC when it has nothing to
        // do, or a deterministic clock would see every later write shifted. A conflicting
        // intent (a transaction a crash left unresolved) takes the transactional path, which
        // resolves it.
        let prefix = vec![NS_SYSTEM, SUB_IMPORT_JOB];
        let end = prefix_end(&prefix)
            .ok_or_else(|| Error::new(ErrorCode::Internal, "unbounded job scan"))?;
        let far = rustegon_mvcc::read::ReadOptions::at(Timestamp::new(u64::MAX >> 1, 0));
        match self.replica.reader().scan(&prefix, &end, &far, 1) {
            Ok(rows) if rows.is_empty() => {}
            Ok(_) | Err(rustegon_mvcc::MvccError::IntentConflict(_)) => {
                self.undo_imports()?;
            }
            Err(e) => return Err(e.into()),
        }
        self.remove_import_files(None)?;
        self.import_files.forget_orphan_keys()
    }

    /// The transactional part of [`EmbeddedDb::recover_imports`].
    fn undo_imports(&self) -> Result<(), Error> {
        for job in self.import_jobs()? {
            tracing::warn!(
                job = %format!("{:016x}", job.job_id),
                database = %job.database,
                collection = %job.name,
                "undoing an unfinished bulk import"
            );
            self.undo_import(&job, true)?;
        }
        Ok(())
    }

    /// Undo of one job: span deleted (if `ingested`), job record deleted, its files removed.
    /// Each step is idempotent, so a crash in between is finished by the next open.
    fn undo_import(&self, job: &ImportJobRecord, ingested: bool) -> Result<(), Error> {
        if ingested {
            let (start, end) = collection_span(job.database_id, job.collection_id)?;
            let mut batch = WriteBatch::new();
            batch.delete_range(&start, &end);
            // A raw command, like the revert of `embedded/backup.rs`: the span is unreachable
            // (no name resolves to the reserved id), so no transaction latch protects it.
            self.replica
                .propose(ReplicaCommand::new(self.coord.hlc().now(), batch), None)?;
        }
        let key = import_job_key(job.collection_id);
        self.run(|txn| {
            txn.delete(&key)?;
            Ok(Ok(()))
        })?;
        self.remove_import_files(Some(job.job_id))
    }

    /// Removes the import files of `job` (every job: `None`). Sideloaded files may be needed by
    /// the replay of their ingest commands until the engine has persisted an applied state past
    /// them, so the engine is flushed first (module docs).
    fn remove_import_files(&self, job: Option<u64>) -> Result<(), Error> {
        let (files, sideloaded) = self.import_files.list(job);
        if files.is_empty() {
            return Ok(());
        }
        if sideloaded {
            self.flush()?;
        }
        self.import_files.remove(&files)
    }
}

/// What the reservation transaction decided.
struct Reserved {
    job: ImportJobRecord,
    coll: CollectionDescriptor,
    indexes: Vec<IndexDescriptor>,
    replaced: Option<CollectionDescriptor>,
    spec: CollectionSpec,
}

fn not_empty(database: &str, collection: &str, hint: &str) -> Error {
    Error::new(
        ErrorCode::AlreadyExists,
        format!("collection {database}.{collection} exists and is not empty"),
    )
    .with_detail("kind", "collection")
    .with_detail("reason", "not_empty")
    .with_detail("hint", hint)
}

/// The reservation transaction (module docs): target checks, collection and index ids, job
/// record. Serializable: two concurrent reservations of one name conflict on the job records
/// they both scan, and the losing retry sees the other's record (`import_running`).
fn reserve(
    txn: &mut Txn,
    database: &str,
    collection: &str,
    target: &ImportTarget,
    job_id: u64,
) -> Body<Reserved> {
    let db = req!(catalog(txn, |r| require_database(r, database))?);
    let (spec, index_specs, replaced, mode) =
        req!(resolve_target(txn, &db, database, collection, target)?);
    // One import per target name (bulk-import.md §6).
    let prefix = vec![NS_SYSTEM, SUB_IMPORT_JOB];
    let Some(end) = prefix_end(&prefix) else {
        return Ok(Err(Error::new(ErrorCode::Internal, "unbounded job scan")));
    };
    for (_, v) in txn.scan(&prefix, &end, usize::MAX)? {
        let other = req!(decode_import_job(&v));
        if other.database_id == db.id && other.name == collection {
            return Ok(Err(Error::new(
                ErrorCode::TransactionAborted,
                format!("an import into {database}.{collection} is already running"),
            )
            .with_detail("reason", "import_running")));
        }
    }
    // The collection id. `CREATE`: the checks of a creation (name, options, shard key) run on
    // the spec now (the free name is checked again at publish); only the id sequence bump is
    // written. `REPLACE_EMPTY`: the spec is the existing collection's, already valid.
    let coll = if replaced.is_some() {
        let (id, seq) = req!(catalog(txn, |r| allocate_id(r))?);
        apply(txn, std::slice::from_ref(&seq))?;
        CollectionDescriptor {
            id,
            database_id: db.id,
            name: spec.name.clone(),
            kind: spec.kind,
            version: FIRST_VERSION,
            state: DescriptorState::Public,
            shard_key: spec.shard_key.clone(),
            options: spec.options.clone(),
        }
    } else {
        let created = req!(catalog(txn, |r| create_collection(r, &db, spec.clone()))?);
        let Some(seq) = created.mutations.first() else {
            return Ok(Err(Error::new(
                ErrorCode::Internal,
                "no id sequence mutation",
            )));
        };
        apply(txn, std::slice::from_ref(seq))?;
        created.descriptor
    };
    let mut indexes: Vec<IndexDescriptor> = Vec::new();
    for s in index_specs {
        req!(check_index(&coll, &indexes, &s));
        let (id, seq) = req!(catalog(txn, |r| allocate_id(r))?);
        apply(txn, std::slice::from_ref(&seq))?;
        indexes.push(IndexDescriptor {
            id,
            database_id: coll.database_id,
            collection_id: coll.id,
            name: s.name,
            kind: s.kind,
            fields: s.fields,
            unique: s.unique,
            sparse: s.sparse,
            partial: s.partial,
            hidden: s.hidden,
            scope: s.scope,
            state: IndexState::Public,
            origin: s.origin,
            version: FIRST_VERSION,
            include: s.include,
            multikey: false,
            created_at_ms: s.created_at_ms,
        });
    }
    let job = ImportJobRecord {
        job_id,
        database_id: db.id,
        collection_id: coll.id,
        database: database.to_owned(),
        name: collection.to_owned(),
        mode,
        started_at_ms: i64::try_from(txn.read_ts().wall / NANOS_PER_MILLI).unwrap_or(i64::MAX),
        node: "local".to_owned(),
    };
    txn.put(&import_job_key(coll.id), req!(encode_import_job(&job)))?;
    Ok(Ok(Reserved {
        job,
        coll,
        indexes,
        replaced,
        spec,
    }))
}

/// What the target of an import resolves to: the spec and indexes the publish creates, the
/// collection it replaces (`REPLACE_EMPTY`) and the mode.
type Resolved = (
    CollectionSpec,
    Vec<IndexSpec>,
    Option<CollectionDescriptor>,
    ImportMode,
);

/// The target checks of the reservation (bulk-import.md §3).
fn resolve_target(
    txn: &mut Txn,
    db: &rustegon_catalog::DatabaseDescriptor,
    database: &str,
    collection: &str,
    target: &ImportTarget,
) -> Body<Resolved> {
    let existing = req!(catalog(txn, |r| get_collection(r, db.id, collection))?);
    let empty = match &existing {
        Some(c) => req!(collection_is_empty(txn, c)?),
        None => true,
    };
    let resolved = match (target, existing) {
        (_, Some(_)) if !empty => {
            return Ok(Err(not_empty(
                database,
                collection,
                "use NON_ATOMIC bulk writes",
            )));
        }
        (ImportTarget::Create { .. }, Some(_)) => {
            return Ok(Err(Error::new(
                ErrorCode::AlreadyExists,
                format!("collection {database}.{collection} already exists"),
            )
            .with_detail("kind", "collection")
            .with_detail(
                "hint",
                "use REPLACE_EMPTY to import into an empty collection",
            )));
        }
        (ImportTarget::Create { spec, indexes }, None) => {
            (spec.clone(), indexes.clone(), None, ImportMode::Create)
        }
        (ImportTarget::ReplaceEmpty, None) => {
            return Ok(Err(Error::new(
                ErrorCode::NotFound,
                format!("collection {collection} not found"),
            )
            .with_detail("kind", "collection")));
        }
        (ImportTarget::ReplaceEmpty, Some(old)) => {
            let indexes = req!(catalog(txn, |r| list_indexes(r, old.id))?);
            let mut specs = Vec::new();
            for index in indexes {
                match index.state {
                    IndexState::Dropping => {}
                    IndexState::Public => specs.push(spec_of(&index)),
                    _ => {
                        return Ok(Err(Error::new(
                            ErrorCode::SchemaChangeInProgress,
                            format!("index {} of {collection} is being built", index.name),
                        )));
                    }
                }
            }
            let spec = CollectionSpec {
                name: old.name.clone(),
                kind: old.kind,
                shard_key: old.shard_key.clone(),
                options: old.options.clone(),
            };
            (spec, specs, Some(old), ImportMode::ReplaceEmpty)
        }
    };
    Ok(Ok(resolved))
}

/// The spec an existing index was created from (`REPLACE_EMPTY` copies the target's indexes).
fn spec_of(index: &IndexDescriptor) -> IndexSpec {
    IndexSpec {
        name: index.name.clone(),
        kind: index.kind,
        fields: index.fields.clone(),
        unique: index.unique,
        sparse: index.sparse,
        partial: index.partial.clone(),
        hidden: index.hidden,
        scope: index.scope,
        origin: index.origin,
        include: index.include.clone(),
        created_at_ms: index.created_at_ms,
    }
}

/// The checks `CREATE INDEX` applies to one index of the import (catalog `create_index`,
/// `embedded/indexes.rs`).
fn check_index(
    coll: &CollectionDescriptor,
    earlier: &[IndexDescriptor],
    spec: &IndexSpec,
) -> Result<(), Error> {
    validate_spec(spec)?;
    if spec.scope == IndexScope::Local {
        return Err(
            CatalogError::InvalidArgument("LOCAL indexes exist only on tables".into()).into(),
        );
    }
    if earlier.iter().any(|d| d.name == spec.name) {
        return Err(CatalogError::IndexAlreadyExists {
            name: spec.name.clone(),
        }
        .into());
    }
    if earlier.len() >= MAX_INDEXES_PER_COLLECTION {
        return Err(CatalogError::IndexLimitExceeded {
            collection: coll.name.clone(),
            limit: MAX_INDEXES_PER_COLLECTION,
        }
        .into());
    }
    if matches!(spec.kind, IndexKind::Ttl { .. }) && coll.options.ttl.is_none() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!(
                "a TTL index needs TTL on in collection {}; set the collection's TTL option",
                coll.name
            ),
        ));
    }
    Ok(())
}

impl FastImport {
    /// The ingest timestamp `T_ing` of every imported version.
    #[must_use]
    pub fn ingest_ts(&self) -> Option<Timestamp> {
        self.run.as_ref().map(|r| r.ts)
    }

    /// The import job record.
    #[must_use]
    pub fn job(&self) -> Option<&ImportJobRecord> {
        self.run.as_ref().map(|r| &r.job)
    }

    /// Stages one document (module docs). On error the import is undone and every later call
    /// fails.
    ///
    /// # Errors
    /// `RGN-1001` (no `_id` without `generate_ids`, an array `_id`), `RGN-1004` (a
    /// server-maintained field), `RGN-1006` (validator, with detail `document` = its index in
    /// the stream), `RGN-1005` (a duplicate found while spilling a run; like every error of a
    /// spill it is reported by a later call, when the next run is spilled), index key errors
    /// (`RGN-1025`, `RGN-1008`), `RGN-5004` (staging quota), `RGN-5006` (`max_duration`),
    /// storage errors; `RGN-5005` after an earlier failure.
    pub fn add(&mut self, doc: &Document) -> Result<(), Error> {
        let result = match self.run.as_mut() {
            Some(run) => run.add(&self.db, doc),
            None => return Err(finished()),
        };
        self.fail_on_error(result)
    }

    /// Stages every document of `docs` ([`FastImport::add`]).
    ///
    /// # Errors
    /// As [`FastImport::add`].
    pub fn add_all(&mut self, docs: impl IntoIterator<Item = Document>) -> Result<(), Error> {
        for doc in docs {
            self.add(&doc)?;
        }
        Ok(())
    }

    /// Stages a dumped counter of one of the import's documents (the logical-restore use,
    /// dump format v2, PD-340): the base value of its key, published with the collection, so
    /// the counter reads exactly `value` and later increments add to it. Not offered on the
    /// public `ImportService`.
    ///
    /// # Errors
    /// `RGN-1001` (a name that is empty or too long, an array `_id`), and as
    /// [`FastImport::add`] for the staging itself; the same counter staged twice is
    /// `RGN-1005` at [`FastImport::finish`]. On error the import is undone.
    pub fn add_counter(&mut self, counter: &DumpedCounter) -> Result<(), Error> {
        let result = match self.run.as_mut() {
            Some(run) => counter_entry(&run.coll, counter)
                .and_then(|(key, value)| run.add_entry(&self.db, &key, value)),
            None => return Err(finished()),
        };
        self.fail_on_error(result)
    }

    /// Stages a dumped revision (the logical-restore use, dump format v2, PD-340): the
    /// previous version `doc` as it was stored, under the timestamp of its `_rev`, published
    /// with the collection. No retention is applied. Not offered on the public
    /// `ImportService`.
    ///
    /// # Errors
    /// `RGN-1001` (no `_id` or `_rev`, a system field of the wrong type; a revision not older
    /// than `T_ing`, the version every document of the import gets: `reason`
    /// `revision_from_the_future`), document limits, and as [`FastImport::add`] for the
    /// staging itself. On error the import is undone.
    pub fn add_revision(&mut self, doc: &Document) -> Result<(), Error> {
        let result = match self.run.as_mut() {
            Some(run) => revision_entry(&run.coll, doc).and_then(|entry| {
                if entry.ts >= run.ts {
                    return Err(future_revision());
                }
                run.add_entry(&self.db, &entry.key, entry.bytes)
            }),
            None => return Err(finished()),
        };
        self.fail_on_error(result)
    }

    /// Sorts, ingests and publishes the import (module docs); returns what became visible.
    ///
    /// # Errors
    /// `RGN-1005` (duplicate `_id` or unique key, with detail `ids`), `RGN-1031` (`CREATE`: the
    /// name was taken meanwhile; `REPLACE_EMPTY`: a write landed in the target meanwhile,
    /// `reason=not_empty`), `RGN-5004`, `RGN-5006`, storage and transaction errors. Every
    /// error leaves nothing visible and nothing staged.
    pub fn finish(mut self) -> Result<FastImportOutcome, Error> {
        let Some(mut run) = self.run.take() else {
            return Err(finished());
        };
        match run.finish(&self.db) {
            Ok(outcome) => Ok(outcome),
            Err(e) => {
                let ingested = run.ingested;
                Err(undo(&self.db, &mut run, ingested, e))
            }
        }
    }

    /// Cancels the import and undoes it (module docs).
    ///
    /// # Errors
    /// Errors of the undo (whatever it left is undone at the next open).
    pub fn abort(mut self) -> Result<(), Error> {
        if let Some(mut run) = self.run.take() {
            let ingested = run.ingested;
            let e = undo(&self.db, &mut run, ingested, finished());
            if e.code() != ErrorCode::Cancelled {
                return Err(e);
            }
        }
        Ok(())
    }

    fn fail_on_error<T>(&mut self, result: Result<T, Error>) -> Result<T, Error> {
        match result {
            Ok(v) => Ok(v),
            Err(e) => {
                let Some(mut run) = self.run.take() else {
                    return Err(e);
                };
                let ingested = run.ingested;
                Err(undo(&self.db, &mut run, ingested, e))
            }
        }
    }
}

impl Drop for FastImport {
    fn drop(&mut self) {
        if let Some(mut run) = self.run.take() {
            let ingested = run.ingested;
            let e = undo(&self.db, &mut run, ingested, finished());
            if e.code() != ErrorCode::Cancelled {
                tracing::error!(error = %e, "undo of a dropped bulk import failed; finished at the next open");
            }
        }
    }
}

fn finished() -> Error {
    Error::new(
        ErrorCode::Cancelled,
        "the import was cancelled or has finished",
    )
}

/// Undoes `run` and returns `cause` (or the undo's own error, which wins: the import may then
/// be partly undone until the next open finishes it).
fn undo(db: &EmbeddedDb, run: &mut Running, ingested: bool, cause: Error) -> Error {
    run.buffer = Vec::new();
    // The spill thread must be done before its file is looked for; its outcome no longer counts.
    drop(run.spilling.take().map(std::thread::JoinHandle::join));
    run.runs.clear();
    // The job's files are found by name, including one a failed step left half written.
    match db.undo_import(&run.job, ingested) {
        Ok(()) => cause,
        Err(e) => e,
    }
}

impl Running {
    fn check_deadline(&self, db: &EmbeddedDb) -> Result<(), Error> {
        if db.clock.monotonic() > self.deadline {
            return Err(Error::new(
                ErrorCode::DeadlineExceeded,
                format!(
                    "the import exceeded import.max_duration ({} s)",
                    self.options.max_duration.as_secs()
                ),
            ));
        }
        Ok(())
    }

    fn push(&mut self, logical: &[u8], value: Vec<u8>) {
        let key = version_key(logical, self.ts);
        let value = VersionValue::Value(Bytes::from(value)).encode();
        self.buffered += key.len() + value.len() + ENTRY_OVERHEAD;
        self.buffer.push((key, value));
    }

    /// Stages one entry that is not a document's (a dumped counter or revision).
    fn add_entry(&mut self, db: &Arc<EmbeddedDb>, key: &[u8], value: Vec<u8>) -> Result<(), Error> {
        self.check_deadline(db)?;
        self.push(key, value);
        if self.buffered >= self.options.sort_buffer {
            self.spill(db)?;
        }
        Ok(())
    }

    fn add(&mut self, db: &Arc<EmbeddedDb>, doc: &Document) -> Result<(), Error> {
        self.check_deadline(db)?;
        let n = self.documents;
        let at = |e: Error| e.with_detail("document", n.to_string());
        if !self.options.keep_timestamps {
            validate_user_document(doc).map_err(|e| at(e.into()))?;
        }
        let id = match doc.get(ID) {
            Some(Value::Array(_)) => {
                return Err(at(Error::new(
                    ErrorCode::InvalidArgument,
                    "_id cannot be an array",
                )));
            }
            Some(id) => id.clone(),
            None if self.options.generate_ids => Value::ObjectId(db.oids.generate()),
            None => {
                return Err(at(Error::new(
                    ErrorCode::InvalidArgument,
                    "a document has no _id and generate_ids is off",
                )));
            }
        };
        let (stored, bytes) = if self.options.keep_timestamps {
            // The dump loader's own split (time fields kept, `_rev` dropped, the rest checked
            // by `validate_user_document`), so both restore paths store the same document.
            let mut input = doc.clone();
            input.insert(ID, id.clone());
            Imported::from_dump(input)
                .and_then(|d| d.encode(self.ts))
                .map_err(at)?
        } else {
            encode_stored(&id, doc, self.ts, None).map_err(at)?
        };
        if !self.options.skip_validation {
            let _check = db.validators.check(&self.coll, None, &stored).map_err(at)?;
        }
        let key = doc_key(&self.coll, &id).map_err(at)?;
        self.bytes += bytes.len() as u64;
        self.push(&key, bytes);
        let (pairs, newly) = db
            .index_entry_pairs(&self.indexes, &id, &stored)
            .map_err(at)?;
        for (k, v) in pairs {
            self.push(&k, v);
        }
        for index in &mut self.indexes {
            if newly.contains(&index.id) {
                index.multikey = true;
            }
        }
        if let Some(k) = ttl::expiry_entry(&self.coll, &id, &stored).map_err(at)? {
            self.push(&k, Vec::new());
        }
        self.documents += 1;
        if self.buffered >= self.options.sort_buffer {
            self.spill(db)?;
        }
        Ok(())
    }

    /// Hands the buffer to a thread that sorts it, checks it for duplicates and writes it as
    /// one run, while `add` fills the next buffer: both halves are CPU bound (BM-BLK-02,
    /// PD-331). One spill at a time, the previous one awaited first: at most two buffers are
    /// alive, and since nothing else of an import touches the file system while documents are
    /// added, its file-system operations keep one order (crash sweeps enumerate them). The
    /// errors of a spill (a duplicate, I/O, the staging quota) surface at the next one or in
    /// `finish`.
    fn spill(&mut self, db: &Arc<EmbeddedDb>) -> Result<(), Error> {
        db.check_disk_space()?;
        self.join_spill()?;
        let entries = std::mem::take(&mut self.buffer);
        self.buffered = 0;
        let number = db.rng.next_u64();
        let path = db.import_files.run_path(self.job.job_id, number);
        // Registered before the file is written, so an undo removes it whatever happens.
        self.runs.push(StagedFile {
            path: path.clone(),
            number,
        });
        // Runs are told apart by seqno, so equal keys of two runs stay distinct entries.
        let seqno = self.runs.len() as u64;
        let (db, coll) = (Arc::clone(db), self.coll.clone());
        let spilling = std::thread::Builder::new()
            .name("import-spill".into())
            .spawn(move || write_run(&db, &coll, entries, &path, number, seqno))
            .map_err(|e| Error::new(ErrorCode::Internal, format!("import spill thread: {e}")))?;
        self.spilling = Some(spilling);
        Ok(())
    }

    /// Waits for the run being written, if any, and accounts for it.
    fn join_spill(&mut self) -> Result<(), Error> {
        let Some(spilling) = self.spilling.take() else {
            return Ok(());
        };
        let spilled = spilling
            .join()
            .map_err(|_| Error::new(ErrorCode::Internal, "the import spill thread panicked"))??;
        self.timings.spill += spilled.took;
        self.samples.extend(spilled.samples);
        add_staged(&self.staged_bytes, &self.options, spilled.bytes)
    }

    fn finish(&mut self, db: &Arc<EmbeddedDb>) -> Result<FastImportOutcome, Error> {
        self.check_deadline(db)?;
        if !self.runs.is_empty() && !self.buffer.is_empty() {
            self.spill(db)?;
        }
        self.join_spill()?;
        let started = db.clock.monotonic();
        let ops = self.write_sideloaded(db)?;
        db.import_files.remove(&std::mem::take(&mut self.runs))?;
        let sideloaded = db.clock.monotonic();
        self.timings.sideload = sideloaded.saturating_sub(started);
        // Ingest in groups (bulk-import.md §4): each group one durable replicated command.
        let mut group: Vec<IngestSst> = Vec::new();
        let mut group_bytes = 0u64;
        let files = ops.len() as u64;
        for op in ops {
            if !group.is_empty() && group_bytes + op.len > self.options.ingest_group_bytes {
                self.ingest(db, std::mem::take(&mut group))?;
                group_bytes = 0;
            }
            group_bytes += op.len;
            group.push(op);
        }
        if !group.is_empty() {
            self.ingest(db, group)?;
        }
        self.check_deadline(db)?;
        let ingested = db.clock.monotonic();
        self.timings.ingest = ingested.saturating_sub(sideloaded);
        let visible_at = self.publish(db)?;
        let published = db.clock.monotonic();
        self.timings.publish = published.saturating_sub(ingested);
        // Published: from here on nothing is undone. The files go once the engine no longer
        // needs them for a replay; a failure leaves them to the next open.
        if let Err(e) = db.remove_import_files(Some(self.job.job_id)) {
            tracing::warn!(error = %e, "bulk import files left for the next open");
        }
        self.timings.cleanup = db.clock.monotonic().saturating_sub(published);
        Ok(FastImportOutcome {
            documents: self.documents,
            bytes: self.bytes,
            visible_at,
            files,
            timings: self.timings,
        })
    }

    fn ingest(&mut self, db: &EmbeddedDb, ops: Vec<IngestSst>) -> Result<(), Error> {
        db.check_disk_space()?;
        // Set before proposing: a failed proposal may still have been logged.
        self.ingested = true;
        db.replica
            .propose(ReplicaCommand::ingest(db.coord.hlc().now(), ops), None)?;
        Ok(())
    }

    /// Merges the runs, or sorts the buffer of an import without any, into the sideloaded SSTs
    /// (made durable, names included) and returns their ingest ops.
    ///
    /// The merge decodes, compares and re-encodes every entry, which is CPU bound, so it is
    /// cut into up to `merge_threads` consecutive key ranges at keys sampled from the runs
    /// ([`merge_bounds`]), each merged by its own scoped thread into its own files (BM-BLK-02,
    /// PD-332). Equal keys fall in one range, so duplicates are found as before, and the
    /// files of consecutive ranges do not overlap, which is all an ingest asks of them.
    fn write_sideloaded(&mut self, db: &EmbeddedDb) -> Result<Vec<IngestSst>, Error> {
        let span = collection_span(self.coll.database_id, self.coll.id)?;
        let mut entries = std::mem::take(&mut self.buffer);
        self.buffered = 0;
        let sink = || Sink {
            db,
            coll: &self.coll,
            job_id: self.job.job_id,
            options: &self.options,
            staged: &self.staged_bytes,
            span: &span,
            current: None,
            ops: Vec::new(),
            previous: (Vec::new(), Bytes::new()),
        };
        let ops = if self.runs.is_empty() {
            let mut sink = sink();
            sort_checked(&mut entries, &self.coll)?;
            for (k, v) in entries {
                sink.add(&k, Bytes::from(v))?;
            }
            sink.close()?;
            sink.ops
        } else {
            let mut readers = Vec::with_capacity(self.runs.len());
            for f in &self.runs {
                readers.push(db.import_files.open_reader(&f.path, f.number)?);
            }
            let bounds = merge_bounds(&mut self.samples, self.options.merge_threads);
            // Made durable here, once, before the threads create files in it: racing, each
            // would find it missing or not, and only those that found it missing sync its name.
            rustegon_storage::version::create_dir_durable(
                db.import_files.fs.as_ref(),
                &db.import_files.sideload_dir,
            )?;
            let failed = AtomicBool::new(false);
            // Range `i` is `[bounds[i - 1], bounds[i])`, open at both ends of the key space.
            let merge = |i: usize| -> Result<Vec<IngestSst>, Error> {
                let children = readers
                    .iter()
                    .map(|r| Box::new(r.new_iterator()) as Box<dyn InternalIterator>)
                    .collect();
                let mut it = MergingIterator::new(children);
                match i.checked_sub(1).and_then(|below| bounds.get(below)) {
                    // Before every version of the bound, whatever seqno its run gave it.
                    Some(start) => it.seek(&seek_key(start, MAX_SEQNO))?,
                    None => it.seek_to_first()?,
                }
                let end = bounds.get(i);
                let mut sink = sink();
                // After a failure elsewhere the import is undone: no point in going on.
                while it.valid() && !failed.load(Ordering::Relaxed) {
                    let parsed = ParsedKey::parse(it.key()).map_err(|e| {
                        Error::new(ErrorCode::StorageCorruption, format!("import run key: {e}"))
                    })?;
                    if end.is_some_and(|end| parsed.user_key >= end.as_slice()) {
                        break;
                    }
                    sink.add(parsed.user_key, it.value())?;
                    InternalIterator::next(&mut it)?;
                }
                sink.close()?;
                Ok(sink.ops)
            };
            let merge = |i: usize| {
                let result = merge(i);
                failed.fetch_or(result.is_err(), Ordering::Relaxed);
                result
            };
            let results = std::thread::scope(|scope| {
                let merge = &merge;
                let handles: Vec<_> = (1..=bounds.len())
                    .map(|i| scope.spawn(move || merge(i)))
                    .collect();
                // The calling thread merges the first range instead of idling.
                let mut results = vec![merge(0)];
                for handle in handles {
                    results.push(handle.join().unwrap_or_else(|_| {
                        Err(Error::new(
                            ErrorCode::Internal,
                            "an import merge thread panicked",
                        ))
                    }));
                }
                results
            });
            let mut ops = Vec::new();
            for result in results {
                ops.extend(result?);
            }
            ops
        };
        if !ops.is_empty() {
            db.import_files
                .fs
                .sync_dir(&db.import_files.sideload_dir)
                .map_err(StorageError::from)?;
        }
        Ok(ops)
    }

    /// The publish transaction (module docs): binds the name to the reserved id.
    fn publish(&self, db: &EmbeddedDb) -> Result<Timestamp, Error> {
        let (result, info) = db.coord.run(&TxnOptions::default(), MAX_ATTEMPTS, |txn| {
            publish_body(txn, self)
        })?;
        result?;
        Ok(info.commit_ts)
    }
}

fn publish_body(txn: &mut Txn, run: &Running) -> Body<()> {
    let db = req!(catalog(txn, |r| require_database(r, &run.job.database))?);
    if let Some(old) = &run.replaced {
        let current = req!(catalog(txn, |r| get_collection(r, db.id, &run.job.name))?);
        let Some(current) = current.filter(|c| c.id == old.id) else {
            return Ok(Err(not_empty(
                &run.job.database,
                &run.job.name,
                "the target collection was dropped or replaced during the import",
            )));
        };
        // Serializable: a write that lands in the old span after this read fails the commit.
        if !req!(collection_is_empty(txn, &current)?) {
            return Ok(Err(not_empty(
                &run.job.database,
                &run.job.name,
                "a write reached the target during the import; use NON_ATOMIC bulk writes",
            )));
        }
        let dropped = req!(catalog(txn, |r| drop_collection(r, &current))?);
        apply(txn, &dropped)?;
    }
    let created = req!(catalog(txn, |r| create_collection_with_id(
        r,
        &db,
        run.spec.clone(),
        run.coll.id
    ))?);
    if created.descriptor.state != DescriptorState::Public {
        return Ok(Err(Error::new(
            ErrorCode::Internal,
            "created a non-public collection",
        )));
    }
    apply(txn, &created.mutations)?;
    for index in &run.indexes {
        txn.put(
            &index_descriptor_key(run.coll.id, index.id),
            req!(encode_index_descriptor(index).map_err(Error::from)),
        )?;
    }
    txn.delete(&import_job_key(run.coll.id))?;
    Ok(Ok(()))
}

/// What the spill thread hands back: the run's file size, the time it took and
/// [`RUN_SAMPLES`] of its keys.
struct Spilled {
    bytes: u64,
    took: Duration,
    samples: Vec<Vec<u8>>,
}

/// The body of the spill thread ([`Running::spill`]): sorts `entries`, refuses duplicates and
/// writes them as the run `path`.
fn write_run(
    db: &EmbeddedDb,
    coll: &CollectionDescriptor,
    mut entries: Vec<(Vec<u8>, Vec<u8>)>,
    path: &Path,
    number: u64,
    seqno: u64,
) -> Result<Spilled, Error> {
    let started = db.clock.monotonic();
    sort_checked(&mut entries, coll)?;
    let mut writer = db.import_files.create(path, number, None)?;
    for (k, v) in &entries {
        writer.add(InternalKey::new(k, seqno, ValueKind::Put).as_bytes(), v)?;
    }
    let info = writer.finish()?;
    let step = entries.len().div_ceil(RUN_SAMPLES).max(1);
    Ok(Spilled {
        bytes: info.file_size,
        took: db.clock.monotonic().saturating_sub(started),
        samples: entries.iter().step_by(step).map(|e| e.0.clone()).collect(),
    })
}

/// The keys at which a merge of the runs is cut into at most `parts` ranges of similar size:
/// even quantiles of the keys sampled from every run (runs are of one size but the last, so
/// together their samples follow the distribution of all the keys, whatever the input order).
fn merge_bounds(samples: &mut [Vec<u8>], parts: usize) -> Vec<Vec<u8>> {
    samples.sort_unstable();
    let mut bounds: Vec<Vec<u8>> = (1..parts)
        .filter_map(|i| samples.get(i * samples.len() / parts).cloned())
        .collect();
    bounds.dedup();
    bounds
}

/// Counts `bytes` more of staged files and refuses to exceed the quota (`RGN-5004`).
fn add_staged(staged: &AtomicU64, options: &FastImportOptions, bytes: u64) -> Result<(), Error> {
    if staged.fetch_add(bytes, Ordering::Relaxed) + bytes > options.max_staging_bytes {
        return Err(Error::new(
            ErrorCode::ResourceExhausted,
            format!(
                "the import staged more than import.max_staging_bytes ({} bytes)",
                options.max_staging_bytes
            ),
        )
        .with_detail("reason", "import_staging_quota"));
    }
    Ok(())
}

/// Sorts `entries` by key and refuses equal keys (`RGN-1005`).
fn sort_checked(
    entries: &mut [(Vec<u8>, Vec<u8>)],
    coll: &CollectionDescriptor,
) -> Result<(), Error> {
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    for w in entries.windows(2) {
        if w[0].0 == w[1].0 {
            return Err(duplicate(coll, &w[0].0, &w[0].1, &w[1].1));
        }
    }
    Ok(())
}

/// `RGN-1005` for two entries with the same version key: two documents with one `_id`, or two
/// documents with one unique-index key (detail `ids`: their `_id`s when they can be decoded).
fn duplicate(coll: &CollectionDescriptor, key: &[u8], a: &[u8], b: &[u8]) -> Error {
    let logical = &key[..key.len().saturating_sub(VERSION_SUFFIX_LEN)];
    let unique = family_prefix(coll.database_id, coll.id, Family::Unique);
    let id_of = |value: &[u8]| -> Option<String> {
        let VersionValue::Value(bytes) = VersionValue::decode(value).ok()? else {
            return None;
        };
        if logical.starts_with(&unique) {
            let entry = EntryValue::decode(&bytes).ok()?;
            let element = entry.id_element?;
            Some(format!("{:?}", decode_id_element(&element).ok()?))
        } else {
            let doc = rdoc::decode(&bytes).ok()?;
            Some(format!("{:?}", doc.get(ID)?))
        }
    };
    let ids: Vec<String> = [a, b].iter().filter_map(|v| id_of(v)).collect();
    let what = if logical.starts_with(&unique) {
        "duplicate key in a unique index"
    } else {
        "duplicate _id"
    };
    Error::new(
        ErrorCode::DuplicateKey,
        format!(
            "{what} in the import into {}: {}",
            coll.name,
            ids.join(", ")
        ),
    )
    .with_detail("ids", ids.join(", "))
}

/// The sideloaded SST being written: writer, file, running hash, file id.
struct OpenSideload {
    writer: SstWriter,
    hasher: Arc<Mutex<blake3::Hasher>>,
    id: [u8; 16],
}

/// Writes the sorted entry stream into sideloaded SSTs of at most `target_file_size`.
struct Sink<'a> {
    db: &'a EmbeddedDb,
    coll: &'a CollectionDescriptor,
    job_id: u64,
    options: &'a FastImportOptions,
    staged: &'a AtomicU64,
    span: &'a (Vec<u8>, Vec<u8>),
    current: Option<OpenSideload>,
    ops: Vec<IngestSst>,
    /// The previous key and value, for the duplicate check across runs (no version key is
    /// empty, so the initial empty key equals none). The value shares its block or buffer.
    previous: (Vec<u8>, Bytes),
}

impl Sink<'_> {
    fn add(&mut self, key: &[u8], value: Bytes) -> Result<(), Error> {
        if self.previous.0 == key {
            return Err(duplicate(self.coll, key, &self.previous.1, &value));
        }
        self.previous.0.clear();
        self.previous.0.extend_from_slice(key);
        self.previous.1 = value;
        let value = &self.previous.1;
        if self.current.is_none() {
            let number = self.db.rng.next_u64();
            let id = file_id(self.job_id, number);
            let path = self.db.import_files.sideload_path(&id);
            let hasher = Arc::new(Mutex::new(blake3::Hasher::new()));
            let writer = self
                .db
                .import_files
                .create(&path, number, Some(Arc::clone(&hasher)))?;
            self.current = Some(OpenSideload { writer, hasher, id });
        }
        let Some(OpenSideload { writer, .. }) = self.current.as_mut() else {
            return Err(Error::new(ErrorCode::Internal, "no sideload writer"));
        };
        // One global seqno is assigned at ingest; the staged entries carry 0.
        writer.add(InternalKey::new(key, 0, ValueKind::Put).as_bytes(), value)?;
        if writer.estimated_file_size() >= self.options.target_file_size {
            self.close()?;
        }
        Ok(())
    }

    fn close(&mut self) -> Result<(), Error> {
        let Some(OpenSideload { writer, hasher, id }) = self.current.take() else {
            return Ok(());
        };
        let info = writer.finish()?;
        add_staged(self.staged, self.options, info.file_size)?;
        let blake3 = *hasher
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .finalize()
            .as_bytes();
        self.ops.push(IngestSst {
            file_id: id,
            len: info.file_size,
            blake3,
            span_start: self.span.0.clone(),
            span_end: self.span.1.clone(),
        });
        Ok(())
    }
}
