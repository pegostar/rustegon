// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The cluster restore job (PD-758, DEC-045 (8), DEC-047; backup-restore.md "Cluster backup
//! format v2 and cluster restore" §7): a durable job of kind [`CLUSTER_RESTORE_KIND`] that
//! restores a cluster backup chain into this cluster (or a single node) under new ids.
//!
//! # Steps (each idempotent from the job's checkpoint)
//! 1. **Chain**: from the requested backup back to its full backup through `previous_id`, each
//!    complete, with the KEK of this node when encrypted (`RGN-4006` otherwise). The catalog
//!    restored is the newest backup's (what existed at its T), filtered by the request's scope.
//! 2. **Offline objects**: `EmbeddedDb::begin_cluster_restore` in one transaction; the id map
//!    goes into the checkpoint before any data is written.
//! 3. **Data**: every backup of the chain oldest first, every part of a restored collection in
//!    key order: read, checked against the manifest's size and BLAKE3, decoded, keys remapped,
//!    written in transactions of at most [`BATCH_KEYS`] keys / [`BATCH_BYTES`] bytes. Each part
//!    applied is checkpointed; a part replayed after a crash writes the same values.
//! 4. **Publish** every object in one transaction. Any failure but a lost lease abandons them
//!    (dropped, so nothing of a failed restore is ever visible).

use std::sync::Arc;

use rustegon_catalog::{Descriptor, decode_descriptor, index::codec::decode_index_descriptor};
use rustegon_common::{Error, ErrorCode};
use rustegon_engine::{
    EmbeddedDb,
    embedded::{RestoreCollection, RestoreDatabase, RestoreMap},
};
use rustegon_jobs::{JobContext, JobHandler, JobStore, Jobs};
use rustegon_sim_api::Rng;
use rustegon_storage::encryption::{KekId, KekProvider, SecretKey, WrappedKey};
use serde::{Deserialize, Serialize};

use crate::{
    cluster::{OpenDestination, WrappedDekFile, load_cluster_manifest, open_cluster_backup},
    cluster_manifest::{Chain, ClusterEncryption, ClusterManifest, DEK_FILE},
    dest::{Destination, join_key},
    error::BackupError,
    id::BackupId,
    rexp,
    writer::backup_prefix,
};

/// The job kind.
pub const CLUSTER_RESTORE_KIND: &str = "cluster_restore";
/// Keys per restore transaction (well below `txn.max_write_keys`).
pub const BATCH_KEYS: usize = 1000;
/// Bytes per restore transaction (well below `txn.max_write_bytes`).
pub const BATCH_BYTES: usize = 8 << 20;
/// Largest part read into memory (a part holds at most 64 MiB of entries, less compressed).
const MAX_PART_BYTES: u64 = 256 << 20;
/// Longest chain followed (a `previous_id` loop is corruption).
const MAX_CHAIN: usize = 10_000;

/// The job's input (its payload, JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterRestoreRequest {
    /// Where the backups are (already allowed by the caller).
    pub destination: String,
    /// The newest backup of the chain to restore.
    pub backup_id: String,
    /// Databases to restore (with `collections` empty too: every database of the backup).
    #[serde(default)]
    pub databases: Vec<String>,
    /// Single collections, `db.coll`.
    #[serde(default)]
    pub collections: Vec<String>,
    /// `(name in the backup, name here)` of databases restored under another name.
    #[serde(default)]
    pub rename: Vec<(String, String)>,
}

/// The job's checkpoint (JSON).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Checkpoint {
    /// The restore's ids once its objects exist (step 2).
    collections: Vec<((u32, u32), (u32, u32))>,
    indexes: Vec<((u32, u32), u32)>,
    offline: Vec<u32>,
    begun: bool,
    /// Parts applied: `(backup id, path)`.
    applied: Vec<(String, String)>,
}

impl Checkpoint {
    fn map(&self) -> RestoreMap {
        RestoreMap {
            collections: self.collections.clone(),
            indexes: self.indexes.clone(),
            offline: self.offline.clone(),
        }
    }
}

fn internal(what: impl std::fmt::Display) -> Error {
    Error::new(ErrorCode::Internal, what.to_string())
}

fn corrupt(id: &str, path: &str, why: impl Into<String>) -> Error {
    BackupError::corrupt(id, path, why).into()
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

fn lost(e: &Error) -> bool {
    matches!(
        e.code(),
        ErrorCode::PreconditionFailed | ErrorCode::Cancelled
    )
}

/// `[0x03 00 db coll, next collection)` of a source collection.
fn span(db_id: u32, coll_id: u32) -> (Vec<u8>, Vec<u8>) {
    let mut start = vec![0x03, 0x00];
    start.extend_from_slice(&db_id.to_be_bytes());
    start.extend_from_slice(&coll_id.to_be_bytes());
    let mut end = start.clone();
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

fn encode(c: &Checkpoint) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(c).map_err(internal)
}

/// The chain ending at `id`, oldest (the full backup) first.
///
/// # Errors
/// As [`load_cluster_manifest`]; `RGN-5002` for a chain that loops or whose links disagree
/// (`from` is not the previous backup's T).
pub fn load_chain(dest: &dyn Destination, id: &BackupId) -> Result<Vec<ClusterManifest>, Error> {
    let mut chain = vec![load_cluster_manifest(dest, id)?];
    loop {
        let last = chain.last().ok_or_else(|| internal("empty chain"))?;
        let Chain::Incremental {
            previous_id, from, ..
        } = &last.chain
        else {
            break;
        };
        if chain.len() >= MAX_CHAIN {
            return Err(corrupt(id.as_str(), "manifest.json", "chain too long"));
        }
        let from = *from;
        let previous = load_cluster_manifest(dest, &BackupId::parse(previous_id)?)?;
        if previous.consistency.timestamp != from {
            return Err(corrupt(
                &previous.backup_id,
                "manifest.json",
                "its T is not the `from` of the next backup",
            ));
        }
        chain.push(previous);
    }
    chain.reverse();
    Ok(chain)
}

/// File `rel` of backup `m` (either form), checked against its size and BLAKE3.
fn read_file(dest: &dyn Destination, m: &ClusterManifest, rel: &str) -> Result<Vec<u8>, Error> {
    let id = BackupId::parse(&m.backup_id)?;
    let entry = m
        .files
        .iter()
        .find(|f| f.path == rel)
        .ok_or_else(|| corrupt(&m.backup_id, rel, "not in the manifest"))?;
    if entry.size > MAX_PART_BYTES {
        return Err(corrupt(&m.backup_id, rel, "larger than a part can be"));
    }
    let bak = open_cluster_backup(dest, &id)?;
    let holder: &dyn Destination = match &bak {
        Some(b) => b,
        None => dest,
    };
    let bytes = holder.get_bytes(&join_key(&[&backup_prefix(&id), rel]), MAX_PART_BYTES)?;
    if bytes.len() as u64 != entry.size || blake3::hash(&bytes).to_hex().as_str() != entry.blake3 {
        return Err(corrupt(&m.backup_id, rel, "does not match the manifest"));
    }
    Ok(bytes)
}

/// Runs [`CLUSTER_RESTORE_KIND`] jobs on one node (module docs).
pub struct ClusterRestoreHandler {
    db: Arc<EmbeddedDb>,
    open: Arc<OpenDestination>,
    kek: Option<Arc<dyn KekProvider>>,
}

impl std::fmt::Debug for ClusterRestoreHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClusterRestoreHandler")
            .finish_non_exhaustive()
    }
}

impl ClusterRestoreHandler {
    /// A handler restoring into `db`, opening destinations with `open`, unwrapping backup DEKs
    /// with `kek`.
    #[must_use]
    pub fn new(
        db: Arc<EmbeddedDb>,
        open: Arc<OpenDestination>,
        kek: Option<Arc<dyn KekProvider>>,
    ) -> Self {
        Self { db, open, kek }
    }

    fn dek(&self, dest: &dyn Destination, m: &ClusterManifest) -> Result<Option<SecretKey>, Error> {
        let ClusterEncryption::Kek { kek_id, .. } = &m.encryption else {
            return Ok(None);
        };
        let kek = self
            .kek
            .as_ref()
            .filter(|k| k.key_id().as_str() == kek_id)
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::KeyUnavailable,
                    format!("backup {} is encrypted under KEK {kek_id}", m.backup_id),
                )
            })?;
        let bytes = read_file(dest, m, DEK_FILE)?;
        let file: WrappedDekFile = serde_json::from_slice(&bytes)
            .map_err(|e| corrupt(&m.backup_id, DEK_FILE, e.to_string()))?;
        let wrapped = WrappedKey {
            kek_id: KekId::new(file.kek_id).map_err(Error::from)?,
            bytes: unhex(&file.wrapped_dek)
                .ok_or_else(|| corrupt(&m.backup_id, DEK_FILE, "malformed"))?,
        };
        Ok(Some(kek.unwrap(&wrapped).map_err(Error::from)?))
    }

    /// The plan of step 2: the newest manifest's catalog, filtered and renamed by `req`.
    fn plan(
        req: &ClusterRestoreRequest,
        newest: &ClusterManifest,
    ) -> Result<Vec<RestoreDatabase>, Error> {
        let bad = |e: rustegon_catalog::CatalogError| {
            corrupt(&newest.backup_id, "manifest.json", e.to_string())
        };
        let all = req.databases.is_empty() && req.collections.is_empty();
        let wanted = |db: &str, coll: Option<&str>| {
            all || req.databases.iter().any(|d| d == db)
                || req
                    .collections
                    .iter()
                    .any(|q| match (q.split_once('.'), coll) {
                        (Some((d, c)), Some(coll)) => d == db && c == coll,
                        (Some((d, _)), None) => d == db,
                        _ => false,
                    })
        };
        let mut plan = Vec::new();
        for db in &newest.databases {
            if !wanted(&db.name, None) {
                continue;
            }
            let Descriptor::Database(source) =
                decode_descriptor(&newest.descriptor_bytes(&db.descriptor)?).map_err(bad)?
            else {
                return Err(corrupt(
                    &newest.backup_id,
                    "manifest.json",
                    "not a database",
                ));
            };
            let mut collections = Vec::new();
            for c in &db.collections {
                if !wanted(&db.name, Some(&c.name)) {
                    continue;
                }
                let Descriptor::Collection(coll) =
                    decode_descriptor(&newest.descriptor_bytes(&c.descriptor)?).map_err(bad)?
                else {
                    return Err(corrupt(
                        &newest.backup_id,
                        "manifest.json",
                        "not a collection",
                    ));
                };
                let mut indexes = Vec::new();
                for i in &c.indexes {
                    indexes
                        .push(decode_index_descriptor(&newest.descriptor_bytes(i)?).map_err(bad)?);
                }
                collections.push(RestoreCollection {
                    target_name: c.name.clone(),
                    source: coll,
                    indexes,
                });
            }
            let target_name = req
                .rename
                .iter()
                .find(|(from, _)| *from == db.name)
                .map_or_else(|| db.name.clone(), |(_, to)| to.clone());
            plan.push(RestoreDatabase {
                target_name,
                source,
                collections,
            });
        }
        let named = req.databases.iter().map(String::as_str).chain(
            req.collections
                .iter()
                .filter_map(|q| q.split_once('.').map(|(d, _)| d)),
        );
        for name in named {
            if !plan.iter().any(|d| d.source.name == name) {
                return Err(Error::new(
                    ErrorCode::NotFound,
                    format!("database {name} is not in backup {}", newest.backup_id),
                ));
            }
        }
        Ok(plan)
    }

    /// Step 3 for one part of source collection `(db_id, coll_id)`.
    fn apply_part(
        &self,
        map: &RestoreMap,
        m: &ClusterManifest,
        dek: Option<&SecretKey>,
        dest: &dyn Destination,
        (db_id, coll_id, path): (u32, u32, &str),
    ) -> Result<(), Error> {
        let bytes = read_file(dest, m, path)?;
        let (start, end) = span(db_id, coll_id);
        let file = rexp::decode(&bytes, dek, &start, &end, &m.backup_id, path)?;
        let mut batch: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::new();
        let mut batch_bytes = 0usize;
        for entry in file.entries {
            let Some(key) = map.remap(&entry.key) else {
                continue;
            };
            batch_bytes += key.len() + entry.value.as_ref().map_or(0, Vec::len);
            batch.push((key, entry.value));
            if batch.len() >= BATCH_KEYS || batch_bytes >= BATCH_BYTES {
                self.db.restore_writes(map, &batch)?;
                batch.clear();
                batch_bytes = 0;
            }
        }
        if !batch.is_empty() {
            self.db.restore_writes(map, &batch)?;
        }
        Ok(())
    }

    fn run_inner(
        &self,
        ctx: &mut JobContext<'_>,
        checkpoint: &mut Checkpoint,
    ) -> Result<(), Error> {
        let req: ClusterRestoreRequest = serde_json::from_slice(&ctx.record().payload)
            .map_err(|e| internal(format!("cluster restore payload: {e}")))?;
        let dest = (self.open)(&req.destination)?;
        let chain = load_chain(dest.as_ref(), &BackupId::parse(&req.backup_id)?)?;
        let newest = chain.last().ok_or_else(|| internal("empty chain"))?;
        let deks = chain
            .iter()
            .map(|m| self.dek(dest.as_ref(), m))
            .collect::<Result<Vec<_>, _>>()?;
        if !checkpoint.begun {
            let map = self.db.begin_cluster_restore(&Self::plan(&req, newest)?)?;
            checkpoint.collections = map.collections;
            checkpoint.indexes = map.indexes;
            checkpoint.offline = map.offline;
            checkpoint.begun = true;
            ctx.heartbeat(500, Some(&encode(checkpoint)?))?;
        }
        let map = checkpoint.map();
        let total: usize = chain
            .iter()
            .flat_map(|m| m.databases.iter())
            .flat_map(|d| d.collections.iter())
            .map(|c| c.files.len())
            .sum();
        let mut seen = 0usize;
        for (m, dek) in chain.iter().zip(&deks) {
            for db in &m.databases {
                for c in &db.collections {
                    let restored = map
                        .collections
                        .iter()
                        .any(|(s, _)| *s == (db.source_id, c.source_id));
                    for path in &c.files {
                        seen += 1;
                        let key = (m.backup_id.clone(), path.clone());
                        if !restored || checkpoint.applied.contains(&key) {
                            continue;
                        }
                        self.apply_part(
                            &map,
                            m,
                            dek.as_ref(),
                            dest.as_ref(),
                            (db.source_id, c.source_id, path),
                        )?;
                        checkpoint.applied.push(key);
                        let progress =
                            u16::try_from(500 + seen * 9000 / total.max(1)).unwrap_or(9500);
                        ctx.heartbeat(progress, Some(&encode(checkpoint)?))?;
                    }
                }
            }
        }
        self.db.publish_cluster_restore(&map)?;
        tracing::info!(
            backup_id = %req.backup_id,
            collections = map.collections.len(),
            "cluster restore published"
        );
        Ok(())
    }
}

impl JobHandler for ClusterRestoreHandler {
    fn kind(&self) -> &str {
        CLUSTER_RESTORE_KIND
    }

    fn run(&self, ctx: &mut JobContext<'_>) -> Result<(), Error> {
        let mut checkpoint: Checkpoint = if ctx.record().checkpoint.is_empty() {
            Checkpoint::default()
        } else {
            serde_json::from_slice(&ctx.record().checkpoint)
                .map_err(|e| internal(format!("cluster restore checkpoint: {e}")))?
        };
        let outcome = self.run_inner(ctx, &mut checkpoint);
        if let Err(e) = &outcome
            && !lost(e)
            && checkpoint.begun
            && let Err(abandon) = self.db.abandon_cluster_restore(&checkpoint.map())
        {
            // Nothing of a failed restore becomes visible; a failed abandon leaves offline
            // objects, invisible, for an operator to drop.
            tracing::warn!(error = %abandon, "abandoning a failed cluster restore failed");
        }
        outcome
    }
}

/// Creates a cluster restore job (privileges and the destination allowlist are the caller's);
/// returns its id.
///
/// # Errors
/// `InvalidArgument` for an invalid backup id; store errors.
pub fn start_cluster_restore<S: JobStore>(
    jobs: &Jobs<S>,
    request: &ClusterRestoreRequest,
    created_by: &str,
    now_ms: i64,
    rng: &dyn Rng,
) -> Result<[u8; 16], Error> {
    BackupId::parse(&request.backup_id)?;
    let payload = serde_json::to_vec(request).map_err(internal)?;
    let mut id = [0u8; 16];
    rng.fill_bytes(&mut id);
    Ok(jobs
        .create(id, CLUSTER_RESTORE_KIND, payload, created_by, now_ms)?
        .id)
}
