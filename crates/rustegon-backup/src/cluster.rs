// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The cluster backup job (PD-757, DEC-047; backup-restore.md "Cluster backup format v2 and
//! cluster restore" §5): a durable job of kind [`CLUSTER_BACKUP_KIND`] (`rustegon-jobs`,
//! PD-755) that exports every collection of a scope at one cluster snapshot T into
//! `backups/<id>/…` (format v2) and, by default, packs it into `<id>.cbck`.
//!
//! # Steps (each idempotent from the job's checkpoint)
//! 1. **Start**: a cluster snapshot (T, protected timestamp record owned by the job); for an
//!    encrypted backup a fresh DEK wrapped by the node's KEK; for an incremental the previous
//!    backup's manifest (complete, same scope and KEK, `from < T`). All of it goes into the
//!    checkpoint before any export, so an adopter continues with the same T, record and DEK.
//! 2. **Catalog at T**: databases, collections and public indexes of the scope.
//! 3. **Collections** in name order: the span `0x03 00 db coll` is exported page by page
//!    (`EmbeddedDb::export_rows` for a full export, `EmbeddedDb::export_changes` from the
//!    previous T for an incremental of a collection the previous backup holds) into `rexp`
//!    parts of at most `part_bytes` of entries. Each part is uploaded, then recorded in the
//!    checkpoint with where the span continues; a part redone after an adoption has the same
//!    path, file number and bytes (T is fixed), so the overwrite is harmless and a nonce is
//!    never reused for other plaintext.
//! 4. **Commit**: `keys/dek.wrapped`, `manifest.json`, `COMPLETE` (directory form); for the
//!    single-file form the objects are packed into `<id>.cbck` and the directory removed.
//!    Then the protection is released.
//!
//! A lost lease or a cancellation leaves the protection to whoever holds the job next
//! (`PinnedSnapshot::keep_protection`); any other failure releases it and the uploaded
//! objects stay without `COMPLETE` (ignored, removed by retention).

use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime},
};

use base64::Engine as _;
use rustegon_catalog::{
    CollectionDescriptor, Descriptor, encode_descriptor, index::codec::encode_index_descriptor,
};
use rustegon_common::{Error, ErrorCode};
use rustegon_engine::{EmbeddedDb, embedded::PinnedSnapshot};
use rustegon_jobs::{JobContext, JobHandler, JobStore, Jobs, hex};
use rustegon_mvcc::{Timestamp, key::next_logical_key};
use rustegon_sim_api::{Clock, FileSystem, Rng};
use rustegon_storage::encryption::{KekId, KekProvider, SecretKey, WrappedKey};
use serde::{Deserialize, Serialize};

use crate::{
    ArchiveBuilder, ArchiveKind, BakDestination, COMPLETE_FILE, MANIFEST_FILE,
    cluster_manifest::{
        CLUSTER_KIND, CLUSTER_MANIFEST_FORMAT_VERSION, Chain, ClusterConsistency,
        ClusterEncryption, ClusterManifest, CollectionEntry, DEK_FILE, DatabaseEntry, EXCLUDED,
        Scope, part_path,
    },
    dest::{Destination, hash_object, join_key},
    error::BackupError,
    id::{BackupId, UtcTime},
    manifest::{FileEntry, HlcTimestamp, MAX_MANIFEST_BYTES, SourceInfo},
    rexp::RexpWriter,
    writer::{backup_prefix, complete_marker},
};

/// The job kind.
pub const CLUSTER_BACKUP_KIND: &str = "cluster_backup";
/// Default `backup.export_part_bytes`: entries per part before it is closed.
pub const DEFAULT_PART_BYTES: u64 = 64 << 20;
/// Keys read per export request.
const PAGE_KEYS: usize = 1024;
/// The protection's lease, renewed while the job runs (`backup.protection_lease`).
pub const PROTECTION_LEASE: Duration = Duration::from_secs(3600);
/// How often the protection is extended while a collection is exported.
const PROTECTION_RENEW: Duration = Duration::from_secs(60);
/// `keys/dek.wrapped` format.
const DEK_FORMAT: u32 = 1;

/// The job's input (its payload, JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterBackupRequest {
    /// Where to write, as the handler's opener takes it (already allowed by the caller).
    pub destination: String,
    /// The new backup's id.
    pub backup_id: String,
    /// What to back up.
    pub scope: Scope,
    /// The backup an incremental continues (a full backup when `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_id: Option<String>,
    /// Whether to pack the result into `<id>.cbck` (the default of the API).
    pub single_file: bool,
}

/// The wrapped DEK file (`keys/dek.wrapped`, JSON, the shape of PITR's key sidecars).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedDekFile {
    /// Format version (1).
    pub format_version: u32,
    /// The KEK the DEK is wrapped under.
    pub kek_id: String,
    /// The wrapped DEK, hex.
    pub wrapped_dek: String,
}

/// The incremental's base, as the start found it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Previous {
    base_id: String,
    /// The backup this one continues.
    id: String,
    from: HlcTimestamp,
    /// `(database id, collection id)` held by the previous backup: exported as changes.
    collections: Vec<(u32, u32)>,
}

/// A finished collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Exported {
    db_id: u32,
    coll_id: u32,
    files: Vec<String>,
    entries: u64,
    deletes: u64,
}

/// A collection being exported: where its span continues (hex) and what it wrote so far.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct InProgress {
    next: String,
    done: Exported,
}

/// The job's checkpoint (JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Checkpoint {
    /// The protected timestamp record (hex).
    protection: String,
    ts: HlcTimestamp,
    /// The wrapped DEK file, for an encrypted backup.
    dek: Option<WrappedDekFile>,
    previous: Option<Previous>,
    done: Vec<Exported>,
    current: Option<InProgress>,
    /// Every uploaded part.
    files: Vec<FileEntry>,
}

impl Checkpoint {
    fn exported(&self, db_id: u32, coll_id: u32) -> Option<&Exported> {
        self.done
            .iter()
            .find(|d| d.db_id == db_id && d.coll_id == coll_id)
    }
}

/// Opens a destination named in a request.
pub type OpenDestination = dyn Fn(&str) -> Result<Box<dyn Destination>, Error> + Send + Sync;

/// Runs [`CLUSTER_BACKUP_KIND`] jobs on one node (module docs).
pub struct ClusterBackupHandler {
    db: Arc<EmbeddedDb>,
    open: Arc<OpenDestination>,
    kek: Option<Arc<dyn KekProvider>>,
    rng: Arc<dyn Rng>,
    clock: Arc<dyn Clock>,
    fs: Arc<dyn FileSystem>,
    spool_dir: PathBuf,
    source: SourceInfo,
    part_bytes: u64,
}

impl std::fmt::Debug for ClusterBackupHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClusterBackupHandler")
            .field("source", &self.source)
            .field("part_bytes", &self.part_bytes)
            .finish_non_exhaustive()
    }
}

fn internal(what: impl std::fmt::Display) -> Error {
    Error::new(ErrorCode::Internal, what.to_string())
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn hlc(ts: Timestamp) -> HlcTimestamp {
    HlcTimestamp {
        wall: ts.wall,
        logical: ts.logical,
    }
}

fn mvcc(ts: HlcTimestamp) -> Timestamp {
    Timestamp::new(ts.wall, ts.logical)
}

/// `[0x03 00 db coll, the next collection's prefix)`: every key of a collection.
fn collection_span(db_id: u32, coll_id: u32) -> (Vec<u8>, Vec<u8>) {
    let mut start = vec![0x03, 0x00];
    start.extend_from_slice(&db_id.to_be_bytes());
    start.extend_from_slice(&coll_id.to_be_bytes());
    let mut end = start.clone();
    // The prefix plus one as a big-endian number (the namespace byte never carries).
    for b in end.iter_mut().rev() {
        if *b == u8::MAX {
            *b = 0;
        } else {
            *b += 1;
            break;
        }
    }
    (start, end)
}

/// The nonce domain of a part: fixed by its path, so a part redone after an adoption (same
/// T, same keys, same bytes) never encrypts other plaintext under a used nonce.
fn file_number(path: &str) -> u64 {
    let hash = blake3::hash(path.as_bytes());
    let mut n = [0u8; 8];
    n.copy_from_slice(&hash.as_bytes()[..8]);
    u64::from_be_bytes(n)
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Whether the scope names `db` (with `coll`: `db.coll`). Databases starting with `_` and
/// `system.*` collections are never backed up (as in the dump).
fn in_scope(scope: &Scope, db: &str, coll: Option<&str>) -> bool {
    if db.starts_with('_') || coll.is_some_and(|c| c.starts_with("system.")) {
        return false;
    }
    if scope.cluster || scope.databases.iter().any(|d| d == db) {
        return true;
    }
    scope.collections.iter().any(|q| match q.split_once('.') {
        Some((d, c)) => d == db && coll.is_none_or(|coll| coll == c),
        None => false,
    })
}

fn encode_checkpoint(c: &Checkpoint) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(c).map_err(internal)
}

fn lost(e: &Error) -> bool {
    matches!(
        e.code(),
        ErrorCode::PreconditionFailed | ErrorCode::Cancelled
    )
}

/// What one export page returns: keys with their value (`None`: deleted) and where to go on.
type Page = (Vec<(Vec<u8>, Option<bytes::Bytes>)>, Option<Vec<u8>>);

impl ClusterBackupHandler {
    /// A handler over `db` (a cluster store) opening destinations with `open`, wrapping DEKs
    /// with `kek` (`None`: plaintext backups), timing with `clock`, spooling `.cbck` entries
    /// under `spool_dir` of `fs`; `source` is written into every manifest.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        db: Arc<EmbeddedDb>,
        open: Arc<OpenDestination>,
        kek: Option<Arc<dyn KekProvider>>,
        rng: Arc<dyn Rng>,
        clock: Arc<dyn Clock>,
        fs: Arc<dyn FileSystem>,
        spool_dir: PathBuf,
        source: SourceInfo,
    ) -> Self {
        Self {
            db,
            open,
            kek,
            rng,
            clock,
            fs,
            spool_dir,
            source,
            part_bytes: DEFAULT_PART_BYTES,
        }
    }

    /// Entries per part (`backup.export_part_bytes`; tests use small parts).
    #[must_use]
    pub fn with_part_bytes(mut self, bytes: u64) -> Self {
        self.part_bytes = bytes.max(1);
        self
    }

    fn start(
        &self,
        ctx: &JobContext<'_>,
        req: &ClusterBackupRequest,
        dest: &dyn Destination,
    ) -> Result<(PinnedSnapshot, Checkpoint), Error> {
        let id = BackupId::parse(&req.backup_id)?;
        if dest.exists(&ArchiveKind::Cluster.key(&id))?
            || !dest.list(&backup_prefix(&id))?.is_empty()
        {
            return Err(BackupError::BackupExists {
                id: id.to_string(),
                destination: dest.describe(),
            }
            .into());
        }
        let previous = match &req.previous_id {
            None => None,
            Some(prev) => Some(self.previous(dest, prev, req)?),
        };
        let snapshot =
            self.db
                .pin_cluster_snapshot("backup_job", &hex(&ctx.record().id), PROTECTION_LEASE)?;
        let protection = snapshot
            .protection_id()
            .ok_or_else(|| internal("a cluster snapshot without protection"))?;
        if let Some(p) = &previous
            && mvcc(p.from) >= snapshot.ts()
        {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "the previous backup is not older than the new snapshot",
            ));
        }
        let dek = match &self.kek {
            None => None,
            Some(kek) => {
                let dek = SecretKey::generate(self.rng.as_ref());
                let wrapped = kek.wrap(&dek, self.rng.as_ref()).map_err(Error::from)?;
                Some(WrappedDekFile {
                    format_version: DEK_FORMAT,
                    kek_id: wrapped.kek_id.as_str().to_owned(),
                    wrapped_dek: to_hex(&wrapped.bytes),
                })
            }
        };
        let checkpoint = Checkpoint {
            protection: to_hex(&protection),
            ts: hlc(snapshot.ts()),
            dek,
            previous,
            done: Vec::new(),
            current: None,
            files: Vec::new(),
        };
        Ok((snapshot, checkpoint))
    }

    /// The previous backup of an incremental, checked against the request (module docs).
    fn previous(
        &self,
        dest: &dyn Destination,
        prev: &str,
        req: &ClusterBackupRequest,
    ) -> Result<Previous, Error> {
        let prev_id = BackupId::parse(prev)?;
        let m = load_cluster_manifest(dest, &prev_id)?;
        if m.scope != req.scope {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("backup {prev} has another scope"),
            ));
        }
        let kek_id = match &m.encryption {
            ClusterEncryption::Plaintext => None,
            ClusterEncryption::Kek { kek_id, .. } => Some(kek_id.as_str()),
        };
        if kek_id != self.kek.as_ref().map(|k| k.key_id().as_str()) {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("backup {prev} is under another key"),
            ));
        }
        let base_id = match &m.chain {
            Chain::Full => m.backup_id.clone(),
            Chain::Incremental { base_id, .. } => base_id.clone(),
        };
        Ok(Previous {
            base_id,
            id: m.backup_id.clone(),
            from: m.consistency.timestamp,
            collections: m
                .databases
                .iter()
                .flat_map(|d| {
                    d.collections
                        .iter()
                        .map(move |c| (d.source_id, c.source_id))
                })
                .collect(),
        })
    }

    fn dek(&self, checkpoint: &Checkpoint) -> Result<Option<SecretKey>, Error> {
        let Some(file) = &checkpoint.dek else {
            return Ok(None);
        };
        let kek = self.kek.as_ref().ok_or_else(|| {
            Error::new(
                ErrorCode::KeyUnavailable,
                "the backup is encrypted and this node has no KEK",
            )
        })?;
        let wrapped = WrappedKey {
            kek_id: KekId::new(file.kek_id.clone()).map_err(Error::from)?,
            bytes: unhex(&file.wrapped_dek).ok_or_else(|| internal("malformed wrapped DEK"))?,
        };
        Ok(Some(kek.unwrap(&wrapped).map_err(Error::from)?))
    }

    /// The databases and collections of the scope at T, in name order.
    fn catalog(
        &self,
        snapshot: &PinnedSnapshot,
        scope: &Scope,
    ) -> Result<Vec<(DatabaseEntry, Vec<CollectionDescriptor>)>, Error> {
        let mut out = Vec::new();
        for db in self.db.databases_at(snapshot)? {
            if !in_scope(scope, &db.name, None) {
                continue;
            }
            let colls: Vec<_> = self
                .db
                .collections_at(snapshot, &db.name)?
                .into_iter()
                .filter(|c| in_scope(scope, &db.name, Some(&c.name)))
                .collect();
            let entry = DatabaseEntry {
                name: db.name.clone(),
                source_id: db.id,
                descriptor: b64(&encode_descriptor(&Descriptor::Database(db)).map_err(Error::from)?),
                collections: Vec::new(),
            };
            out.push((entry, colls));
        }
        // A name the scope gives must exist at T (RGN-1030), as for the dump.
        let named_dbs = scope.databases.iter().map(String::as_str);
        let named_colls = scope.collections.iter().filter_map(|q| q.split_once('.'));
        for db in named_dbs.chain(named_colls.clone().map(|(d, _)| d)) {
            if !out.iter().any(|(d, _)| d.name == db) {
                return Err(Error::new(
                    ErrorCode::NotFound,
                    format!("database {db} did not exist at the snapshot"),
                ));
            }
        }
        for (db, coll) in named_colls {
            if !out
                .iter()
                .any(|(d, cs)| d.name == db && cs.iter().any(|c| c.name == coll))
            {
                return Err(Error::new(
                    ErrorCode::NotFound,
                    format!("collection {db}.{coll} did not exist at the snapshot"),
                ));
            }
        }
        Ok(out)
    }

    fn page(
        &self,
        snapshot: &PinnedSnapshot,
        next: &[u8],
        end: &[u8],
        from: Option<Timestamp>,
    ) -> Result<Page, Error> {
        if let Some(from) = from {
            return self.db.export_changes(snapshot, next, end, from, PAGE_KEYS);
        }
        let rows = self.db.export_rows(snapshot, next, end, PAGE_KEYS)?;
        let resume = if rows.len() >= PAGE_KEYS {
            rows.last().map(|(k, _)| next_logical_key(k))
        } else {
            None
        };
        Ok((
            rows.into_iter().map(|(k, v)| (k, Some(v))).collect(),
            resume,
        ))
    }

    /// Exports one collection (step 3), resuming from `checkpoint.current`.
    fn export_collection(
        &self,
        ctx: &mut JobContext<'_>,
        dest: &dyn Destination,
        snapshot: &PinnedSnapshot,
        checkpoint: &mut Checkpoint,
        target: (u32, u32, u16),
    ) -> Result<(), Error> {
        let (db_id, coll_id, progress) = target;
        let id = BackupId::parse(
            &serde_json::from_slice::<ClusterBackupRequest>(&ctx.record().payload)
                .map_err(internal)?
                .backup_id,
        )?;
        let dek = self.dek(checkpoint)?;
        let (start, end) = collection_span(db_id, coll_id);
        let from = checkpoint
            .previous
            .as_ref()
            .filter(|p| p.collections.contains(&(db_id, coll_id)))
            .map(|p| mvcc(p.from));
        let mut cur = match checkpoint.current.take() {
            Some(c) if c.done.db_id == db_id && c.done.coll_id == coll_id => c,
            _ => InProgress {
                next: to_hex(&start),
                done: Exported {
                    db_id,
                    coll_id,
                    files: Vec::new(),
                    entries: 0,
                    deletes: 0,
                },
            },
        };
        let mut next = unhex(&cur.next).ok_or_else(|| internal("malformed checkpoint key"))?;
        let mut last_extend = self.clock.monotonic();
        loop {
            let part =
                u32::try_from(cur.done.files.len()).map_err(|_| internal("too many parts"))?;
            let path = part_path(db_id, coll_id, part);
            let mut writer = RexpWriter::new(file_number(&path), dek.as_ref(), from.is_some())?;
            let mut finished = false;
            loop {
                let (rows, resume) = self.page(snapshot, &next, &end, from)?;
                // The part ends at the first key that fills it; the next part starts after
                // that key (the rest of the page is read again).
                let mut cut = None;
                for (i, (key, value)) in rows.iter().enumerate() {
                    writer.push(key, value.as_deref())?;
                    if writer.entry_bytes() >= self.part_bytes
                        && (i + 1 < rows.len() || resume.is_some())
                    {
                        cut = Some(next_logical_key(key));
                        break;
                    }
                }
                if let Some(cut) = cut {
                    next = cut;
                    break;
                }
                match resume {
                    Some(r) if r.as_slice() < end.as_slice() => next = r,
                    _ => {
                        finished = true;
                        break;
                    }
                }
                ctx.heartbeat(progress, None)?;
                if self.clock.monotonic().saturating_sub(last_extend) >= PROTECTION_RENEW {
                    snapshot.extend_protection(PROTECTION_LEASE)?;
                    last_extend = self.clock.monotonic();
                }
            }
            let (bytes, summary) = writer.finish()?;
            // Every collection gets at least one part, an empty collection an empty one.
            if summary.entries > 0 || cur.done.files.is_empty() {
                dest.put_bytes(&join_key(&[&backup_prefix(&id), &path]), &bytes)?;
                checkpoint.files.retain(|f| f.path != path);
                checkpoint.files.push(FileEntry {
                    path: path.clone(),
                    size: bytes.len() as u64,
                    blake3: blake3::hash(&bytes).to_hex().to_string(),
                });
                cur.done.files.push(path);
                cur.done.entries += summary.entries;
                cur.done.deletes += summary.deletes;
            }
            if finished {
                checkpoint.done.push(cur.done);
                return Ok(());
            }
            cur.next = to_hex(&next);
            checkpoint.current = Some(cur.clone());
            ctx.heartbeat(progress, Some(&encode_checkpoint(checkpoint)?))?;
            checkpoint.current = None;
            snapshot.extend_protection(PROTECTION_LEASE)?;
            last_extend = self.clock.monotonic();
        }
    }

    fn run_inner(
        &self,
        ctx: &mut JobContext<'_>,
        slot: &mut Option<PinnedSnapshot>,
    ) -> Result<(), Error> {
        let req: ClusterBackupRequest = serde_json::from_slice(&ctx.record().payload)
            .map_err(|e| internal(format!("cluster backup payload: {e}")))?;
        let id = BackupId::parse(&req.backup_id)?;
        let dest = (self.open)(&req.destination)?;
        let mut checkpoint = if ctx.record().checkpoint.is_empty() {
            let (snapshot, checkpoint) = self.start(ctx, &req, dest.as_ref())?;
            *slot = Some(snapshot);
            ctx.heartbeat(0, Some(&encode_checkpoint(&checkpoint)?))?;
            checkpoint
        } else {
            let checkpoint: Checkpoint = serde_json::from_slice(&ctx.record().checkpoint)
                .map_err(|e| internal(format!("cluster backup checkpoint: {e}")))?;
            let pid: [u8; 16] = unhex(&checkpoint.protection)
                .and_then(|v| v.try_into().ok())
                .ok_or_else(|| internal("malformed protection id"))?;
            *slot = Some(self.db.adopt_cluster_snapshot(&pid, PROTECTION_LEASE)?);
            checkpoint
        };
        let snapshot = slot.as_ref().ok_or_else(|| internal("no snapshot"))?;
        let catalog = self.catalog(snapshot, &req.scope)?;
        let total: usize = catalog.iter().map(|(_, c)| c.len()).sum();
        let mut databases = Vec::new();
        let mut index = 0usize;
        for (mut db_entry, colls) in catalog {
            for coll in colls {
                index += 1;
                let progress = u16::try_from(index * 9000 / total.max(1)).unwrap_or(9000);
                if checkpoint.exported(coll.database_id, coll.id).is_none() {
                    self.export_collection(
                        ctx,
                        dest.as_ref(),
                        snapshot,
                        &mut checkpoint,
                        (coll.database_id, coll.id, progress),
                    )?;
                    ctx.heartbeat(progress, Some(&encode_checkpoint(&checkpoint)?))?;
                }
                let done = checkpoint
                    .exported(coll.database_id, coll.id)
                    .cloned()
                    .ok_or_else(|| internal("collection not recorded"))?;
                let indexes = self
                    .db
                    .indexes_at(snapshot, &db_entry.name, &coll.name)?
                    .iter()
                    .map(|i| encode_index_descriptor(i).map(|b| b64(&b)))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(Error::from)?;
                db_entry.collections.push(CollectionEntry {
                    name: coll.name.clone(),
                    source_id: coll.id,
                    descriptor: b64(
                        &encode_descriptor(&Descriptor::Collection(coll)).map_err(Error::from)?
                    ),
                    indexes,
                    files: done.files,
                    entries: done.entries,
                    deletes: done.deletes,
                });
            }
            databases.push(db_entry);
        }
        self.commit(ctx, &req, &id, dest.as_ref(), &checkpoint, databases)
    }

    /// Step 4: manifest, `COMPLETE`, then the optional `.cbck`.
    fn commit(
        &self,
        ctx: &mut JobContext<'_>,
        req: &ClusterBackupRequest,
        id: &BackupId,
        dest: &dyn Destination,
        checkpoint: &Checkpoint,
        databases: Vec<DatabaseEntry>,
    ) -> Result<(), Error> {
        let prefix = backup_prefix(id);
        let mut files = checkpoint.files.clone();
        let encryption = match &checkpoint.dek {
            None => {
                tracing::warn!(backup_id = %id, "cluster backup stored in plaintext");
                ClusterEncryption::Plaintext
            }
            Some(dek) => {
                let bytes = serde_json::to_vec(dek).map_err(internal)?;
                dest.put_bytes(&join_key(&[&prefix, DEK_FILE]), &bytes)?;
                files.push(FileEntry {
                    path: DEK_FILE.into(),
                    size: bytes.len() as u64,
                    blake3: blake3::hash(&bytes).to_hex().to_string(),
                });
                ClusterEncryption::Kek {
                    kek_id: dek.kek_id.clone(),
                    dek: DEK_FILE.into(),
                }
            }
        };
        files.sort_by(|a, b| a.path.cmp(&b.path));
        let chain = match &checkpoint.previous {
            None => Chain::Full,
            Some(p) => Chain::Incremental {
                base_id: p.base_id.clone(),
                previous_id: p.id.clone(),
                from: p.from,
            },
        };
        let manifest = ClusterManifest {
            format_version: CLUSTER_MANIFEST_FORMAT_VERSION,
            kind: CLUSTER_KIND.into(),
            backup_id: id.to_string(),
            created_at: UtcTime::from_system_time(self.clock.wall())?.rfc3339(),
            consistency: ClusterConsistency {
                timestamp: checkpoint.ts,
            },
            source: self.source.clone(),
            chain,
            scope: req.scope.clone(),
            encryption,
            databases,
            files,
            excluded: EXCLUDED.iter().map(|s| (*s).to_owned()).collect(),
        };
        let json = manifest.to_json()?;
        // Validated as a reader will, before it is published.
        ClusterManifest::from_json(id.as_str(), &json)?;
        ctx.heartbeat(9500, None)?;
        if req.single_file {
            self.pack(dest, id, &manifest, &json)?;
        } else {
            dest.put_bytes(&join_key(&[&prefix, MANIFEST_FILE]), &json)?;
            dest.put_bytes(
                &join_key(&[&prefix, COMPLETE_FILE]),
                complete_marker(&json).as_bytes(),
            )?;
        }
        tracing::info!(backup_id = %id, files = manifest.files.len(), "cluster backup complete");
        Ok(())
    }

    /// The single-file form: every object into `<id>.cbck`, then the directory removed.
    fn pack(
        &self,
        dest: &dyn Destination,
        id: &BackupId,
        manifest: &ClusterManifest,
        json: &[u8],
    ) -> Result<(), Error> {
        let prefix = backup_prefix(id);
        let spool = self.spool_dir.join(format!("{id}.cbck-spool"));
        let mut builder =
            ArchiveBuilder::new(self.fs.as_ref(), &spool, ArchiveKind::Cluster, id.clone())?;
        for file in &manifest.files {
            let reader = dest.open(&join_key(&[&prefix, &file.path]))?;
            builder.start(&file.path)?;
            let hash = hash_object(reader.as_ref(), |chunk| builder.write(chunk))?;
            builder.finish_entry()?;
            if hash != file.blake3 {
                return Err(BackupError::corrupt(
                    id.as_str(),
                    &file.path,
                    "changed before packing",
                )
                .into());
            }
        }
        builder.add_bytes(MANIFEST_FILE, json)?;
        builder.add_bytes(COMPLETE_FILE, complete_marker(json).as_bytes())?;
        let mtime = self
            .clock
            .wall()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        builder.store(dest, mtime)?;
        for key in dest.list(&prefix)? {
            if let Err(e) = dest.delete(&key) {
                tracing::warn!(error = %e, key, "removing a packed cluster backup part failed");
            }
        }
        Ok(())
    }
}

impl JobHandler for ClusterBackupHandler {
    fn kind(&self) -> &str {
        CLUSTER_BACKUP_KIND
    }

    fn run(&self, ctx: &mut JobContext<'_>) -> Result<(), Error> {
        let mut snapshot = None;
        let outcome = self.run_inner(ctx, &mut snapshot);
        if let (Err(e), Some(s)) = (&outcome, &snapshot)
            && lost(e)
        {
            // Another node holds the job now (or will): it needs the record (module docs).
            s.keep_protection();
        }
        // Otherwise dropping the snapshot releases the protection: success or failure.
        drop(snapshot);
        outcome
    }
}

/// Creates a cluster backup job (privileges and the destination allowlist are the caller's);
/// returns the job's id. The new backup's id is `request.backup_id`. One cluster backup runs
/// at a time (database-engine.md §7): the check reads the jobs before the creation, so two
/// starts racing on two nodes may both pass (they would only share the load).
///
/// # Errors
/// `AlreadyExists` while another cluster backup is pending or running; `InvalidArgument` for
/// an invalid backup id; store errors.
pub fn start_cluster_backup<S: JobStore>(
    jobs: &Jobs<S>,
    request: &ClusterBackupRequest,
    created_by: &str,
    now_ms: i64,
    rng: &dyn Rng,
) -> Result<[u8; 16], Error> {
    BackupId::parse(&request.backup_id)?;
    if jobs
        .list()?
        .iter()
        .any(|j| j.kind == CLUSTER_BACKUP_KIND && !j.state.is_terminal())
    {
        return Err(Error::new(
            ErrorCode::AlreadyExists,
            "a cluster backup is already running",
        ));
    }
    let payload = serde_json::to_vec(request).map_err(internal)?;
    let mut id = [0u8; 16];
    rng.fill_bytes(&mut id);
    Ok(jobs
        .create(id, CLUSTER_BACKUP_KIND, payload, created_by, now_ms)?
        .id)
}

/// The holder of cluster backup `id`: `<id>.cbck` when it exists, else `None` (the directory
/// form at the destination itself).
///
/// # Errors
/// A `.cbck` that is not well formed or holds another backup; destination errors.
pub fn open_cluster_backup(
    dest: &dyn Destination,
    id: &BackupId,
) -> Result<Option<BakDestination>, Error> {
    let key = ArchiveKind::Cluster.key(id);
    if !dest.exists(&key)? {
        return Ok(None);
    }
    let bak = BakDestination::open(dest, &key)?;
    if bak.backup_id() != id || bak.kind() != ArchiveKind::Cluster {
        return Err(
            BackupError::corrupt(&key, crate::bak::BAK_MARKER, "holds another backup").into(),
        );
    }
    Ok(Some(bak))
}

/// Reads and validates the manifest of the complete cluster backup `id` (either form):
/// `COMPLETE` present (else `RGN-1030`) and matching `manifest.json`.
///
/// # Errors
/// `RGN-1030`, `RGN-5007`, `RGN-5002`, destination errors.
pub fn load_cluster_manifest(
    dest: &dyn Destination,
    id: &BackupId,
) -> Result<ClusterManifest, Error> {
    let bak = open_cluster_backup(dest, id)?;
    let holder: &dyn Destination = match &bak {
        Some(b) => b,
        None => dest,
    };
    let prefix = backup_prefix(id);
    let marker = match holder.get_bytes(&join_key(&[&prefix, COMPLETE_FILE]), 1024) {
        Ok(m) => m,
        Err(BackupError::ObjectNotFound { .. }) => {
            return Err(BackupError::BackupNotFound {
                id: id.to_string(),
                destination: dest.describe(),
            }
            .into());
        }
        Err(e) => return Err(e.into()),
    };
    let json = holder.get_bytes(&join_key(&[&prefix, MANIFEST_FILE]), MAX_MANIFEST_BYTES)?;
    let manifest = ClusterManifest::from_json(id.as_str(), &json)?;
    if manifest.backup_id != id.as_str() || marker != complete_marker(&json).as_bytes() {
        return Err(BackupError::corrupt(
            id.as_str(),
            COMPLETE_FILE,
            "does not match manifest.json",
        )
        .into());
    }
    Ok(manifest)
}

/// Checks cluster backup `id`: its manifest, every file's presence and size, and with `deep`
/// its BLAKE3.
///
/// # Errors
/// As [`load_cluster_manifest`]; `RGN-5002` for a missing, truncated or changed file.
pub fn verify_cluster_backup(
    dest: &dyn Destination,
    id: &BackupId,
    deep: bool,
) -> Result<ClusterManifest, Error> {
    let manifest = load_cluster_manifest(dest, id)?;
    let bak = open_cluster_backup(dest, id)?;
    let holder: &dyn Destination = match &bak {
        Some(b) => b,
        None => dest,
    };
    let prefix = backup_prefix(id);
    for file in &manifest.files {
        let key = join_key(&[&prefix, &file.path]);
        let bad = |why: &str| -> Error {
            BackupError::corrupt(id.as_str(), &file.path, why.to_owned()).into()
        };
        match holder.size(&key)? {
            None => return Err(bad("missing")),
            Some(size) if size != file.size => return Err(bad("wrong size")),
            Some(_) => {}
        }
        if deep && hash_object(holder.open(&key)?.as_ref(), |_| Ok(()))? != file.blake3 {
            return Err(bad("BLAKE3 mismatch"));
        }
    }
    Ok(manifest)
}

/// The complete cluster backups at `dest` (either form), in id order; a backup whose
/// manifest cannot be read (incomplete, a node backup, damaged) is left out.
///
/// # Errors
/// Destination errors.
pub fn list_cluster_backups(dest: &dyn Destination) -> Result<Vec<ClusterManifest>, Error> {
    let mut ids = std::collections::BTreeSet::new();
    for name in dest.list_children("")? {
        if let Some(id) = ArchiveKind::Cluster.id_of(&name) {
            ids.insert(id);
        }
    }
    for name in dest.list_children(crate::BACKUPS_DIR)? {
        let last = name.trim_end_matches('/').rsplit('/').next().unwrap_or("");
        if let Ok(id) = BackupId::parse(last) {
            ids.insert(id);
        }
    }
    Ok(ids
        .iter()
        .filter_map(|id| load_cluster_manifest(dest, id).ok())
        .collect())
}
