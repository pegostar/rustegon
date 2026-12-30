// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Node-local engine API (M2, development-phases.md; moved out of `rustegon-sim` by PD-044):
//! document `insert` / `get` / `replace` / `delete` over the single-range [`TxnCoordinator`],
//! the catalog and the document codec, on the Raft-less [`LocalReplica`]. No network, no
//! sessions, no privileges: the server (M4) adds those around it, while the M2/M3 exit tests
//! (TC-DOC-007/008, TC-SCH-001, TC-QL-*) and the simulation workloads drive it directly.
//!
//! Every call is one SERIALIZABLE transaction run through [`TxnCoordinator::run`] (retried on
//! retryable errors), so implicit collection creation and the document write commit atomically
//! (catalog mutations are applied in the writing transaction, `rustegon_catalog::ops`).
//!
//! Server-maintained fields (FR-DOC-005, data-model.md §2.2, §9):
//! - `_id` (FR-DOC-002): generated as an `objectId` when absent on insert; a replace may repeat
//!   it but not change it (`RGN-1001`). Stored first.
//! - `_rev`: base32hex (RFC 4648 §7, lowercase, unpadded) of `ts ‖ site_id` (data-model.md §9),
//!   so revisions of one document sort like their timestamps.
//! - `_createdAt` / `_updatedAt`: `datetime` (ms) of the same timestamp; `_createdAt` is kept
//!   by a replace.
//! - User input naming `_rev`, `_createdAt`, `_updatedAt`, `_conflict` or `_origin` at top level
//!   is rejected with `RGN-1004`; `_expiresAt` is ordinary writable data.
//!
//! Secondary indexes (M3, FR-IDX-001/002; `embedded/indexes.rs`): every write maintains the
//! collection's non-dropping indexes in the same transaction, before the document write, so a
//! rejected index write (`RGN-1005` duplicate unique key, `RGN-1008`, `RGN-1025`) leaves nothing
//! behind. Indexes are created by the online build job (FR-IDX-003), driven step by step.
//!
//! RGQL (M3 lane F; `embedded/query.rs`): [`EmbeddedDb::query`] executes statements with the
//! `rustegon-query` engine in an implicit transaction, [`EmbeddedDb::transaction`] several in an
//! explicit one; the engine's writes use the same write path as the document methods
//! (`embedded/write.rs`: validators, then indexes, then the document). Partial-index
//! predicates are evaluated by the engine's evaluator, installed by [`EmbeddedDb::open`].
//!
//! Server handles (M4 wave 2a, PD-049; `embedded/interactive.rs`, `embedded/cursor.rs`):
//! [`EmbeddedDb::begin`] starts a client-driven [`Transaction`] (statements and document
//! operations over several calls, never retried by the engine) and
//! [`EmbeddedDb::open_owned_cursor`] an [`OwnedCursor`]; both are `Send + 'static` and can be
//! cancelled from another thread ([`CancelHandle`]).
//!
//! The timestamp used is `max(write_ts, read_ts.next())` taken when the document is written,
//! not the final commit timestamp, which is unknown until commit (the value is encoded before
//! the intent is written). It is strictly increasing per document: the previous version was
//! visible at `read_ts`, so its own timestamp is `<= read_ts`. See the proposed PD in the M2 T9
//! report; exact `commit_ts` revisions need the value to be finalised at commit.

use std::{cell::RefCell, path::Path, sync::Arc};

use rustegon_catalog::{
    CatalogError, CatalogRead, CollectionDescriptor, CollectionOptions, CollectionSpec,
    DatabaseDescriptor, DatabaseOptions, Mutation, ValidatorCache, create_collection,
    create_database, get_collection, get_database, ops::KvPairs, set_collection_options,
};
use rustegon_cluster::{LocalReplica, LocalReplicaConfig, raft_replica::RaftStore};
use rustegon_common::{Error, ErrorCode};
use rustegon_doc::{
    Document, ObjectIdGenerator, Value,
    keyspace::{Family, document_key, family_prefix},
    limits::validate_user_document,
    rdoc,
};
use rustegon_mvcc::{GcThreshold, Hlc, MvccGcFilter, Replica, Timestamp, mvcc_filter_options};
use rustegon_sim_api::{Clock, FileSystem, Rng, VolumeSpace};
use rustegon_storage::{DiskSpace, EngineOptions, LsmEngine, min_free_space};

// `rustegon-txn` refuses client writes by this byte (ADR-054) without knowing the keyspace.
const _: () = assert!(rustegon_txn::eval::USER_NAMESPACE == rustegon_doc::keyspace::NS_USER);
use rustegon_txn::{
    SCHEMA_LEASE, SchemaLeaseCache, Txn, TxnConfig, TxnCoordinator, TxnError, TxnOptions,
};

/// `_id` field name.
pub const ID: &str = "_id";
/// `_rev` field name.
pub const REV: &str = "_rev";
/// `_createdAt` field name.
pub const CREATED_AT: &str = "_createdAt";
/// `_updatedAt` field name.
pub const UPDATED_AT: &str = "_updatedAt";
/// Site id encoded in `_rev` (data-model.md §9). XDC (M10) assigns real ids; a single site is
/// site 0. Width (u16 BE) is not specified yet — see the proposed PD in the M2 T9 report.
pub const LOCAL_SITE_ID: u16 = 0;
/// Range id of the embedded store's single range.
pub const RANGE_ID: u64 = 1;
/// Attempts of one API call on retryable transaction errors (conflicts, deadlock victims).
pub const MAX_ATTEMPTS: u32 = 16;
/// Engine directory under the store root.
const LSM_DIR: &str = "lsm";
/// Log store directory under the store root (storage-engine.md §2).
const LOG_DIR: &str = "raft-log";
/// Temporary files of spilling queries under the store root (FR-AGG-002; query-engine.md §5):
/// emptied at open, never backed up.
const SPILL_DIR: &str = "query-spill";
/// Nanoseconds per millisecond (HLC wall is ns, `datetime` is ms).
const NANOS_PER_MILLI: u64 = 1_000_000;

/// Result of a transaction body: the outer error is the transaction's (retried by
/// [`TxnCoordinator::run`]), the inner one a request error (returned as is). A body returns an
/// inner error only before it wrote anything, so committing that transaction is a no-op.
type Body<T> = Result<Result<T, Error>, TxnError>;

/// Unwraps a request result inside a transaction body, returning a request error as such.
macro_rules! req {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return Ok(Err(e.into())),
        }
    };
}

// DDL statements of RGQL through the embedded API (M3).
mod ddl;
// Secondary indexes (M3): maintenance in every write path, synchronous build, range reads.
mod indexes;
// RGQL statements (M3 lane F): `query`, explicit transactions, the `QueryStore` adapter.
mod query;
// The single document write path shared by the document API and the query engine.
mod write;

pub use indexes::SharedPartialFilter;
// Statistics job (M3 wave 2 lane G): analyze, stored statistics.
mod analyze;
pub use analyze::{AnalyzeOutcome, AnalyzeRun, CollectionIndexStats, IndexStats};
// Server-side cursors and continuation tokens (M3 wave 3, FR-QL-006/007).
mod cursor;
pub use cursor::{Cursor, CursorOptions, OwnedCursor};
// Interactive transactions for the server (M4 wave 2a, PD-049).
mod interactive;
pub use interactive::{CancelHandle, Transaction, TransactionStatus, format_txn_id, parse_txn_id};
// Raw system-keyspace transactions for security records and settings (M4 lane H, PD-051).
mod open_txns;
pub use open_txns::TxnListing;
mod running;
pub use running::{QueryListing, RunningQuery};

mod system;
// Catalog listing and drops for the server's SchemaService (M4 wave 2b lane G, PD-053).
mod schema;
// Encryption at rest: the store's DEK registries under a KEK (M4 wave 3 lane M, PD-057).
mod keys;
pub use ddl::is_ddl;
pub use query::{QueryInput, QuerySession};
pub use system::SystemTxnHandle;
// The store directory lock (M13a lane BD, PD-068).
mod lock;
pub use lock::{LOCK_FILE, StoreLock};
// Backup primitives (M13a lane BD): the write fence, consistent checkpoints, GC pins, revert
// to a timestamp, and opening a restored store (PD-063, PD-067).
mod backup;
// Protected timestamps in range 1 (ADR-048 points 3–7).
mod protect;
// Restore of a cluster backup with remapped ids (PD-758).
mod restore_cluster;
pub use backup::{
    CancelCheck, ConsistentCheckpoint, DEFAULT_FENCE_TIMEOUT, FenceOptions, GcOutcome,
    PinnedSnapshot, RESTORE_MARKER, RestorePoint, RevertOutcome,
};
pub use protect::{
    DEFAULT_PROTECTION_LEASE, ExportedChanges, GC_MIN_TTL, ProtectionRecord, decode_protection,
    encode_protection, protection_key,
};
pub use restore_cluster::{RestoreCollection, RestoreDatabase, RestoreMap};
// The log-archive primitives a point-in-time archiver and restore need (FR-BKP-002/004,
// PD-066), so `rustegon-backup` reaches them through the engine (PD-062 edge backup -> engine).
pub use rustegon_raft::{
    LogStoreOptions, SealedSegment, SegmentEntry, SegmentKey, SegmentReader, read_segment,
};
// Logical dump and import (M13a lane BD, PD-067): scans at a pinned timestamp, bulk load.
mod logical;
pub use logical::{
    COUNTER_NAME, COUNTER_VALUE, DumpedCounter, ImportOptions, ImportOutcome, ScanOptions,
    SnapshotScan,
};
// Change data capture (M8a, FR-CDC-001…004): resolved timestamps and change windows.
mod cdc;
pub use cdc::{
    DEFAULT_CDC_LAG, EngineChangeSource, EngineSubscriptionStore, SUB_CDC_SUBSCRIPTION,
    subscription_key,
};
// Document revisions (M8a, FR-REV-001/002, PD-283).
mod revisions;
// Document counters (M8a, FR-CNT-001, PD-282).
mod counters;
// Document expiry on collections (M8a, FR-TTL-001/002, PD-280).
mod ttl;
pub use ttl::{EXPIRES_AT, SWEEP_BATCH, TtlSweepOutcome, expiry_ms};
// Deferred intent resolution and transaction record GC (M6, PD-640, PD-641).
mod records;
// Cluster mode: the store's range on a Raft replica (M5 lane WR, FR-REP-001).
mod cluster;
// Per-operation read consistency and causality tokens (M10a lane RC, FR-CON-001/005).
mod consistency;
/// Range splits at runtime (M6 wave 3 lane ST).
pub mod splits;
pub use cluster::{ClusterReplication, RangeSender};
// The allocator pass (M6 wave 4 lane AL, FR-SHD-003, PD-672).
mod allocator;
pub use allocator::{AllocatorDone, AllocatorRun};
mod drain;
pub use drain::DrainRound;
// Node liveness records in range 1 (M6 wave 4 lane LV, FR-REP-002, PD-630).
mod liveness;
// Cluster version records and finalization (M14 lane UG, FR-OPS-004, PD-777).
mod version;
pub use rustegon_txn::SendError;
pub use version::ClusterVersions;
// Bulk import fast path: SST ingestion, all at once (M7a, FR-BLK-002, DEC-030).
mod import;
// Cross-cluster replication, active-passive (ADR-049).
mod xdc;
pub use import::{
    FastImport, FastImportOptions, FastImportOutcome, FastImportTimings, IMPORT_DIR,
    IMPORT_JOB_FORMAT, ImportJobRecord, ImportMode, ImportTarget, SIDELOAD_DIR, decode_import_job,
    encode_import_job, import_job_key,
};
pub use xdc::{
    PulledPage, SourceCollection, StreamRecord, StreamState, XDC_FORMAT, XDC_MAX_RETENTION,
    XDC_OWNER_KIND, XDC_PREFIX, stream_key,
};

/// An embedded single-node, single-range document store (module docs).
pub struct EmbeddedDb {
    coord: TxnCoordinator,
    /// The interactive transactions begun here and the use of the indexes, which the other
    /// members ask for (`embedded/open_txns.rs`).
    open_txns: Arc<open_txns::OpenTxns>,
    oids: ObjectIdGenerator,
    /// The range's replica: the single-node [`LocalReplica`] or, in cluster mode, a Raft
    /// replica (`embedded/cluster.rs`).
    replica: Arc<dyn Replica>,
    /// The single-node replica; `None` in cluster mode, where backup, PITR and restore are
    /// refused (they need the single voter's log, `embedded/cluster.rs`).
    local: Option<Arc<LocalReplica>>,
    /// The node's Raft store in cluster mode.
    raft: Option<Arc<RaftStore>>,
    /// How the coordinator reaches the ranges this node does not lead, on a pre-split store
    /// (`embedded/cluster.rs`, PD-556); `None` with one range.
    range_transport: Option<Arc<cluster::RaftRangeTransport>>,
    /// Splits and merges this node performed (`embedded/splits.rs`).
    splits: splits::SplitStats,
    /// Compiled collection validators (FR-SCH-002).
    validators: ValidatorCache,
    filter: indexes::FilterSlot,
    /// Monotonic time for query deadlines (`max_time_ms`).
    clock: Arc<dyn Clock>,
    /// Documents deleted by the TTL sweeps (`embedded/ttl.rs`).
    ttl_deleted: std::sync::atomic::AtomicU64,
    /// How far each index build driven here has got, 0 to 1 (`embedded/indexes.rs`).
    builds: std::sync::Mutex<std::collections::BTreeMap<u32, f64>>,
    /// Planner statistics read from the stored records (`embedded/analyze.rs`).
    stats_cache: analyze::StatsCache,
    /// The store's key managers when it is encrypted at rest (`embedded/keys.rs`).
    keys: Option<keys::StoreKeys>,
    /// The MVCC GC threshold and its pins (`embedded/backup.rs`; PD-067).
    gc: Arc<GcThreshold>,
    /// Where queries allowed to use the disk spill (`embedded/query.rs`); sealed for a store
    /// encrypted at rest (PD-247).
    spill: rustegon_query::SpillConfig,
    /// The random source handed to the query executor (`SAMPLE`; `embedded/query.rs`).
    rng: Arc<dyn Rng>,
    /// The bulk import's staging and sideloaded files (`embedded/import.rs`).
    import_files: Arc<import::ImportFiles>,
    /// Whether PITR log archiving is on (an archive floor at open): the bulk import fast path
    /// is refused then (DEC-030).
    pitr_archiving: bool,
    /// Lag of the resolved timestamps of change data capture, in nanoseconds
    /// (`closed_ts.target_duration_ms`; `embedded/cdc.rs`). `Relaxed`: an independent tunable,
    /// each resolved timestamp reads it once.
    cdc_lag_ns: std::sync::atomic::AtomicU64,
    /// Wall nanoseconds of the last resolved timestamp handed out (0 = none; statistics).
    cdc_last_resolved_ns: std::sync::atomic::AtomicU64,
    /// How long this node, as an XDC source, keeps a stream's history without a pull, in
    /// nanoseconds (`xdc.max_retention_secs`; `embedded/xdc.rs`). `Relaxed`: read once per pull.
    xdc_retention_ns: std::sync::atomic::AtomicU64,
    /// Serializes the MVCC GC threshold's advance past subscription frontiers with the creation
    /// of a subscription (`embedded/cdc.rs`, "Protected timestamps").
    cdc_gc: std::sync::Mutex<()>,
    /// The store directory lock, held for the lifetime of the handle (`embedded/lock.rs`,
    /// PD-068). Declared last: dropped after the engine, so no second open can start while
    /// this one still writes.
    _store_lock: StoreLock,
}

impl std::fmt::Debug for EmbeddedDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmbeddedDb")
            .field("coord", &self.coord)
            .field("local", &self.local)
            .field("raft", &self.raft)
            .field("filter", &self.filter)
            .finish_non_exhaustive()
    }
}

impl EmbeddedDb {
    /// Opens (or recovers) a store under `root` on `fs`; `clock` and `rng` drive the HLC,
    /// transaction ids and `objectId` generation, so a simulated clock and a seeded `rng` make
    /// runs reproducible (ADR-029).
    ///
    /// The HLC starts from `clock` without a persisted bound (the server's `HLC_BOUND` file is
    /// not used here): on a reopen, `clock` must be past every timestamp of the previous run,
    /// or reads would be served below committed versions.
    ///
    /// # Errors
    /// `RGN-3002` while the store lock is held or the store holds an unfinished restore
    /// (`RESTORING`, finish it with the restore command); storage and log store errors while
    /// opening or replaying the store.
    pub fn open(
        fs: Arc<dyn FileSystem>,
        root: &Path,
        clock: Arc<dyn Clock>,
        rng: Arc<dyn Rng>,
    ) -> Result<Self, Error> {
        Self::open_with_options(fs, root, clock, rng, EngineOptions::default())
    }

    /// [`EmbeddedDb::open`] with explicit storage options, e.g.
    /// `EngineOptions::from_settings(&storage_settings)` (block cache and memtable sizes from
    /// `[storage]`). No encryption at rest unless `options.encryption` carries a key manager;
    /// an encrypted store is refused with `RGN-4006` (see [`EmbeddedDb::open_with_kek`]).
    ///
    /// # Errors
    /// As [`EmbeddedDb::open`].
    pub fn open_with_options(
        fs: Arc<dyn FileSystem>,
        root: &Path,
        clock: Arc<dyn Clock>,
        rng: Arc<dyn Rng>,
        options: EngineOptions,
    ) -> Result<Self, Error> {
        Self::open_with_kek(fs, root, clock, rng, options, None)
    }

    /// [`EmbeddedDb::open_with_options`] with encryption at rest under `kek` (FR-EAR-001/002,
    /// PD-057), the provider `StorageSettings::kek_provider` builds from `[storage]`: every
    /// SST, MANIFEST and Raft log segment written from now on is encrypted with its own DEK
    /// (layout and rules in `embedded/keys.rs`). A plaintext store switches to encryption at
    /// this reopen; its existing files stay plaintext until rewritten
    /// ([`EmbeddedDb::plaintext_sst_count`]). With `kek = None` an encrypted store is refused.
    ///
    /// # Errors
    /// `RGN-4006 KeyUnavailable` when the KEK does not match the store's registries, a DEK
    /// does not unwrap, or the store is encrypted and `kek` is `None`; otherwise as
    /// [`EmbeddedDb::open`].
    pub fn open_with_kek(
        fs: Arc<dyn FileSystem>,
        root: &Path,
        clock: Arc<dyn Clock>,
        rng: Arc<dyn Rng>,
        options: EngineOptions,
        kek: Option<Arc<dyn rustegon_storage::encryption::KekProvider>>,
    ) -> Result<Self, Error> {
        Self::open_with_log_options(
            fs,
            root,
            clock,
            rng,
            options,
            kek,
            LogStoreOptions::default(),
        )
    }

    /// [`EmbeddedDb::open_with_kek`] with explicit Raft log store options, e.g. an
    /// [`LogStoreOptions::archive_floor`] that keeps log segments until the PITR archiver has
    /// copied them (FR-BKP-004, PD-066). It must be given here, at open: the open itself runs
    /// a deletion pass. `log_options.encryption` is ignored; the log's key manager comes from
    /// `kek` as in [`EmbeddedDb::open_with_kek`].
    ///
    /// # Errors
    /// As [`EmbeddedDb::open_with_kek`].
    pub fn open_with_log_options(
        fs: Arc<dyn FileSystem>,
        root: &Path,
        clock: Arc<dyn Clock>,
        rng: Arc<dyn Rng>,
        options: EngineOptions,
        kek: Option<Arc<dyn rustegon_storage::encryption::KekProvider>>,
        log_options: LogStoreOptions,
    ) -> Result<Self, Error> {
        // First, before any file of the store is read or written (PD-068).
        let store_lock = StoreLock::acquire(fs.as_ref(), root)?;
        backup::refuse_unfinished_restore(fs.as_ref(), root)?;
        Self::open_locked(
            store_lock,
            fs,
            root,
            clock,
            rng,
            options,
            kek,
            log_options,
            None,
        )
    }

    /// [`EmbeddedDb::open_with_log_options`] with the store lock already held; with `cluster`
    /// the range is opened on a Raft replica instead (`embedded/cluster.rs`).
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn open_locked(
        store_lock: StoreLock,
        fs: Arc<dyn FileSystem>,
        root: &Path,
        clock: Arc<dyn Clock>,
        rng: Arc<dyn Rng>,
        mut options: EngineOptions,
        kek: Option<Arc<dyn rustegon_storage::encryption::KekProvider>>,
        mut log_options: LogStoreOptions,
        cluster: Option<ClusterReplication>,
    ) -> Result<Self, Error> {
        log_options.encryption = None;
        let pitr_archiving = log_options.archive_floor.is_some();
        // MVCC GC (PD-067): the threshold starts at the beginning of time, so nothing is
        // collected until `collect_garbage` advances it; the compaction filter then drops what
        // that threshold makes garbage, never anything a pinned snapshot can still see.
        let gc = Arc::new(GcThreshold::default());
        if options.compaction_filter.is_none() {
            options.compaction_filter = Some(Arc::new(MvccGcFilter::new(Arc::clone(&gc))));
        }
        // SST filters on logical keys (storage-engine.md §4): a read of any version of a key
        // tests the filter of that key, so a point read skips the files without it (PD-233:
        // with the default full-key extractor no version read could use a filter). Files
        // written with another extractor stay readable, their filter is ignored (`SstReader`).
        let mut options = mvcc_filter_options(options);
        // A caller-built key manager (tests) is used as is for the LSM.
        let store_keys = if options.encryption.is_some() && kek.is_none() {
            None
        } else {
            keys::open_store_keys(&fs, root, kek, &rng)?
        };
        if let Some(k) = &store_keys {
            options.encryption = Some(Arc::clone(&k.lsm));
            log_options.encryption = Some(Arc::clone(&k.log));
        }
        let mut spill = rustegon_query::SpillConfig::new(Arc::clone(&fs), root.join(SPILL_DIR));
        if options.encryption.is_some() {
            // The runs hold user data (PD-247).
            spill = spill.encrypted(Arc::clone(&rng));
        }
        // Runs a crash left behind (best effort: a leftover only wastes space, and a query
        // that meets its name fails with an error naming the file).
        for leftover in fs.read_dir(&root.join(SPILL_DIR)).unwrap_or_default() {
            let _ = fs.remove_file(&leftover);
        }
        let import_files = Arc::new(import::ImportFiles::new(
            Arc::clone(&fs),
            root,
            store_keys.as_ref().map(|k| Arc::clone(&k.import)),
        ));
        let engine = Arc::new(LsmEngine::open(
            Arc::clone(&fs),
            &root.join(LSM_DIR),
            options,
        )?);
        // Before the replica: a Raft replica merges what it applies into this HLC, the one the
        // coordinator draws every timestamp from (`embedded/cluster.rs`, PD-c).
        let hlc = Arc::new(Hlc::new(Arc::clone(&clock)));
        let txn_config = txn_config(cluster.as_ref());
        let (replica, local, raft, opened): (Arc<dyn Replica>, _, _, _) = match cluster {
            None => {
                let local = Arc::new(LocalReplica::open(LocalReplicaConfig {
                    fs,
                    log_dir: root.join(LOG_DIR),
                    log_options,
                    engine,
                    gc: Some(Arc::clone(&gc)),
                    range_id: RANGE_ID,
                    sideload: Some(Arc::clone(&import_files) as Arc<dyn rustegon_mvcc::Sideload>),
                })?);
                backup::load_gc_floor(&local, &gc)?;
                let replica: Arc<dyn Replica> = Arc::clone(&local) as _;
                (replica, Some(local), None, None)
            }
            Some(cluster) => {
                let opened = cluster::open_raft(
                    cluster,
                    fs,
                    &root.join(LOG_DIR),
                    log_options,
                    engine,
                    &gc,
                    &clock,
                    &hlc,
                )?;
                let (first, store) = (Arc::clone(&opened.first), Arc::clone(&opened.store));
                (first, None, Some(store), Some(opened))
            }
        };
        let oids = ObjectIdGenerator::new(Arc::clone(&clock), rng.as_ref());
        let (coord, range_transport) =
            cluster::coordinator(opened, &replica, hlc, &clock, &rng, txn_config)?;
        install_schema_leases(&coord, range_transport.as_ref(), &clock);
        let open_txns = Arc::new(open_txns::OpenTxns::default());
        coord.set_txn_admin(Arc::clone(&open_txns) as _);
        let db = Self {
            coord,
            open_txns,
            oids,
            replica,
            local,
            raft,
            range_transport,
            splits: splits::SplitStats::default(),
            validators: ValidatorCache::new(),
            filter: indexes::FilterSlot::default(),
            clock,
            ttl_deleted: std::sync::atomic::AtomicU64::new(0),
            builds: std::sync::Mutex::default(),
            stats_cache: analyze::StatsCache::default(),
            keys: store_keys,
            gc,
            spill,
            rng,
            import_files,
            pitr_archiving,
            cdc_lag_ns: std::sync::atomic::AtomicU64::new(
                u64::try_from(DEFAULT_CDC_LAG.as_nanos()).unwrap_or(u64::MAX),
            ),
            cdc_last_resolved_ns: std::sync::atomic::AtomicU64::new(0),
            xdc_retention_ns: std::sync::atomic::AtomicU64::new(
                u64::try_from(XDC_MAX_RETENTION.as_nanos()).unwrap_or(u64::MAX),
            ),
            cdc_gc: std::sync::Mutex::new(()),
            _store_lock: store_lock,
        };
        // Partial-index predicates are evaluated by the query engine's evaluator.
        db.set_partial_filter(Arc::new(rustegon_query::partial::ExprPartialFilter::new()));
        // Bulk imports a crash interrupted are undone before the store serves (FR-BLK-002).
        if db.local.is_some() {
            db.recover_imports()?;
        }
        Ok(db)
    }

    /// Whether the store is encrypted at rest (opened with a KEK).
    #[must_use]
    pub fn is_encrypted(&self) -> bool {
        self.keys.is_some()
    }

    /// For an encrypted store, the number of live SSTs without a DEK: files written before the
    /// store switched to encryption, still plaintext until compaction rewrites them
    /// (storage-engine.md §7; `rustegond` warns while it is non-zero, PD-057). `None` for a
    /// plaintext store.
    #[must_use]
    pub fn plaintext_sst_count(&self) -> Option<usize> {
        let keys = self.keys.as_ref()?;
        let registered = keys.lsm.file_numbers();
        let version = self.replica.engine().current_version();
        Some(
            version
                .all_files()
                .filter(|(_, f)| registered.binary_search(&f.number).is_err())
                .count(),
        )
    }

    /// Flushes every memtable to SSTs and purges the log entries they cover (a checkpoint of
    /// the in-memory state; `rustegond` runs it at graceful shutdown, PD-057). Not needed for
    /// durability (the log is the WAL); it bounds the replay at the next open and moves the
    /// data from the log into SSTs.
    ///
    /// # Errors
    /// Storage and log store errors; the data stays durable in the log either way.
    pub fn flush(&self) -> Result<(), Error> {
        self.replica.engine().flush()?;
        // A Raft store purges what the flush covers after its next round of passes.
        if let Some(local) = &self.local {
            local.purge_flushed()?;
        }
        Ok(())
    }

    /// Background flush step (`rustegond` maintenance scheduler, PD-061): flushes the immutable
    /// memtables waiting for it — never the active one — and purges the log entries they now
    /// cover, which bounds both the memory and the log of a long-running node. Returns how many
    /// memtables were flushed (0: nothing to do, nothing written).
    ///
    /// # Errors
    /// As [`Self::flush`].
    pub fn flush_immutable(&self) -> Result<usize, Error> {
        let flushed = self.replica.engine().flush_immutable()?;
        if flushed > 0
            && let Some(local) = &self.local
        {
            local.purge_flushed()?;
        }
        Ok(flushed)
    }

    /// Background compaction step (PD-061): picks and runs one compaction; `false` when there
    /// is nothing to do. Several callers may run concurrently (the picker skips files that a
    /// running compaction holds). Rewritten files take the store's current encryption, so data
    /// written before a switch to encryption is encrypted as compaction reaches it.
    ///
    /// # Errors
    /// Storage errors of the failing compaction (its outputs are removed, its inputs stay live).
    pub fn compact_once(&self) -> Result<bool, Error> {
        Ok(self.replica.engine().compact_once()?)
    }

    /// The underlying single-node replica (maintenance in long tests: flush, compact, purge;
    /// the PITR archiver's log segments).
    ///
    /// # Errors
    /// `RGN-2009` in cluster mode (`reason = cluster_mode`): the range is on a Raft replica.
    pub fn replica(&self) -> Result<&Arc<LocalReplica>, Error> {
        self.local
            .as_ref()
            .ok_or_else(|| cluster::refused("access to the single-node replica"))
    }

    /// Point-in-time statistics of the storage engine (exported at `/metrics`, PD-059).
    #[must_use]
    pub fn storage_metrics(&self) -> rustegon_storage::metrics::EngineMetrics {
        self.replica.engine().metrics()
    }

    /// Transaction outcome counters of the node's coordinator (`/metrics`, PD-059).
    #[must_use]
    pub fn txn_stats(&self) -> rustegon_txn::TxnStatsSnapshot {
        self.coord.stats()
    }

    /// Whether the store still accepts writes (readiness probe, FR-OPS-003): `false` after a
    /// failed apply poisoned the replica, until the store is reopened; in cluster mode while
    /// any range of this node is out of service (rebuilding itself, or its worker failed).
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        match (&self.local, &self.raft) {
            (Some(local), _) => local.is_healthy(),
            (None, Some(store)) => store.is_healthy(RANGE_ID) && store.all_healthy(),
            (None, None) => false,
        }
    }

    /// Why the store can no longer be trusted, once a critical write failed (Raft log, MANIFEST,
    /// Raft pass): only opening it again helps, so `rustegond` exits (ADR-053); an embedder
    /// decides itself. Never blocks.
    #[must_use]
    pub fn failure(&self) -> Option<&str> {
        match (&self.local, &self.raft) {
            (Some(local), _) => local.failure(),
            (None, Some(store)) => store.failure(),
            (None, None) => None,
        }
    }

    /// Where the volume of the data directory stands (NFR-REL-004, ADR-054).
    #[must_use]
    pub fn disk_space(&self) -> DiskSpace {
        self.replica.engine().disk_space()
    }

    /// Takes note of the volume's space against `configured` (`storage.min_free_space`; 0: the
    /// default) and logs each crossing. `rustegond` calls it every second; an embedder that
    /// never does has no limit.
    pub fn note_disk_space(&self, space: VolumeSpace, configured: u64) {
        let limit = min_free_space(configured, space.total);
        let (before, now) = self.replica.engine().note_disk_space(space.free, limit);
        let free = space.free;
        if now > before {
            tracing::error!(free, limit, state = ?now, "disk space below storage.min_free_space: client writes are refused");
        } else if now < before {
            tracing::info!(free, limit, state = ?now, "disk space recovered");
        }
    }

    /// Refuses what adds data other than by document writes, which their range refuses.
    fn check_disk_space(&self) -> Result<(), Error> {
        self.replica.engine().check_disk_space()
    }

    /// Creates a database. Databases are never created implicitly (PD-027).
    ///
    /// # Errors
    /// `RGN-1031` if it exists, `RGN-1001` for an invalid name, transaction errors.
    pub fn create_database(
        &self,
        name: &str,
        options: &DatabaseOptions,
    ) -> Result<DatabaseDescriptor, Error> {
        self.check_disk_space()?;
        self.run(|txn| {
            let created = req!(catalog(txn, |r| create_database(r, name, options.clone()))?);
            apply(txn, &created.mutations)?;
            Ok(Ok(created.descriptor))
        })
    }

    /// Creates a collection explicitly, e.g. with a validator (FR-SCH-002).
    ///
    /// # Errors
    /// `RGN-1030` (missing database), `RGN-1031` (exists), `RGN-1001` (invalid name, shard key
    /// or validator), transaction errors.
    pub fn create_collection(
        &self,
        database: &str,
        spec: &CollectionSpec,
    ) -> Result<CollectionDescriptor, Error> {
        self.check_disk_space()?;
        self.run(|txn| {
            let db = req!(catalog(txn, |r| require_database(r, database))?);
            let created = req!(catalog(txn, |r| create_collection(r, &db, spec.clone()))?);
            apply(txn, &created.mutations)?;
            Ok(Ok(created.descriptor))
        })
    }

    /// Replaces the options of an existing collection: validator (FR-SCH-002; existing
    /// documents are not checked, with `moderate` those that fail can still be updated), TTL
    /// (FR-TTL-001; a new or changed TTL then re-indexes the expiry of the existing documents
    /// in batches after the change commits) and revisions (FR-REV-001).
    ///
    /// # Errors
    /// `RGN-1030` (database or collection missing), `RGN-1001` (invalid validator, revision
    /// limit 0), transaction errors.
    pub fn set_collection_options(
        &self,
        database: &str,
        collection: &str,
        options: &CollectionOptions,
    ) -> Result<CollectionDescriptor, Error> {
        let (reindex, after) = self.run(|txn| {
            let Some(coll) = req!(existing_collection(txn, database, collection)?) else {
                return Ok(Err(CatalogError::NotFound {
                    kind: rustegon_catalog::ObjectKind::Collection,
                    name: collection.to_owned(),
                    hint: None,
                }
                .into()));
            };
            let altered = req!(catalog(txn, |r| set_collection_options(
                r,
                &coll,
                options.clone()
            ))?);
            apply(txn, &altered.mutations)?;
            // A new or changed TTL: index the expiry of the existing documents after the
            // commit, from a checkpoint a crash cannot lose (`embedded/ttl.rs`).
            let reindex = altered.descriptor.options.ttl.is_some()
                && altered.descriptor.options.ttl != coll.options.ttl;
            if reindex {
                req!(ttl::start_reindex(txn, &altered.descriptor)?);
            }
            Ok(Ok((reindex, altered.descriptor)))
        })?;
        if reindex {
            self.reindex_expiry(after.id)?;
        }
        Ok(after)
    }

    /// Writes accepted with validator warnings (`validationAction: warn`) so far. Counted per
    /// transaction attempt: a retried write that warns counts once per attempt.
    #[must_use]
    pub fn validation_warnings(&self) -> u64 {
        self.validators.warnings()
    }

    /// Inserts `doc` into `database.collection` and returns the stored document (with `_id`
    /// and the system fields). The collection is created if missing and the database allows it
    /// (FR-SCH-001).
    ///
    /// # Errors
    /// `RGN-1030` (missing database, or missing collection with implicit creation off),
    /// `RGN-1004` (server-maintained field in `doc`), `RGN-1005` (`_id` exists), `RGN-1006`
    /// (validator, FR-SCH-002), document limits (`RGN-1002/1003`), transaction errors.
    pub fn insert(
        &self,
        database: &str,
        collection: &str,
        doc: &Document,
    ) -> Result<Document, Error> {
        validate_user_document(doc)?;
        // Generated once per call, not per attempt: a retried insert keeps its id.
        let id = self.id_for(doc);
        self.run(|txn| self.insert_in(txn, database, collection, doc, &id))
    }

    /// The document `id` of `database.collection`, `None` if it or the collection is missing.
    ///
    /// # Errors
    /// `RGN-1030` for a missing database, corrupt documents, transaction errors.
    pub fn get(
        &self,
        database: &str,
        collection: &str,
        id: &Value,
    ) -> Result<Option<Document>, Error> {
        self.run(|txn| get_in(txn, database, collection, id))
    }

    /// Replaces the document `id` by `doc` and returns the stored document. `doc` may carry
    /// `_id` only if it equals `id` (FR-DOC-002); `_rev` and `_updatedAt` advance,
    /// `_createdAt` is kept (FR-DOC-005).
    ///
    /// # Errors
    /// `RGN-1001` (`_id` changed), `RGN-1004` (server-maintained field in `doc`), `RGN-1006`
    /// (validator; `moderate` exempts replacing an already-invalid document), `RGN-1030`
    /// (database, collection or document missing), document limits, transaction errors.
    pub fn replace(
        &self,
        database: &str,
        collection: &str,
        id: &Value,
        doc: &Document,
    ) -> Result<Document, Error> {
        validate_user_document(doc)?;
        self.run(|txn| self.replace_doc_in(txn, database, collection, id, doc))
    }

    /// Deletes the document `id` and returns it, `None` if it (or the collection) is missing.
    ///
    /// # Errors
    /// `RGN-1030` for a missing database, transaction errors.
    pub fn delete(
        &self,
        database: &str,
        collection: &str,
        id: &Value,
    ) -> Result<Option<Document>, Error> {
        self.run(|txn| self.delete_doc_in(txn, database, collection, id))
    }

    fn run<T>(&self, mut body: impl FnMut(&mut Txn) -> Body<T>) -> Result<T, Error> {
        let (result, _) = self
            .coord
            .run(&TxnOptions::default(), MAX_ATTEMPTS, |txn| {
                // The transaction is one statement: its writes leave with its commit (ADR-056).
                txn.buffer_writes();
                body(txn)
            })?;
        result
    }
}

/// [`CatalogRead`] over a transaction. Transaction errors are kept aside so that the caller
/// returns them as such (retryable conflicts must reach [`TxnCoordinator::run`]), instead of
/// as the catalog's opaque read error.
struct TxnReader<'a> {
    txn: RefCell<&'a mut Txn>,
    failed: RefCell<Option<TxnError>>,
    /// Reads go through the schema lease cache ([`catalog_leased`]).
    leased: bool,
}

impl TxnReader<'_> {
    fn fail(&self, e: TxnError) -> Error {
        let err = Error::new(e.code(), e.to_string());
        *self.failed.borrow_mut() = Some(e);
        err
    }
}

impl CatalogRead for TxnReader<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        let result = if self.leased {
            self.txn.borrow_mut().leased_get(key)
        } else {
            self.txn.borrow_mut().get(key)
        };
        result
            .map(|v| v.map(|b| b.to_vec()))
            .map_err(|e| self.fail(e))
    }

    fn scan_prefix(&self, prefix: &[u8]) -> Result<KvPairs, Error> {
        let Some(end) = prefix_end(prefix) else {
            return Err(Error::new(ErrorCode::Internal, "unbounded catalog scan"));
        };
        let result = if self.leased {
            self.txn.borrow_mut().leased_scan(prefix, &end)
        } else {
            self.txn.borrow_mut().scan(prefix, &end, usize::MAX)
        };
        result
            .map(|rows| rows.into_iter().map(|(k, v)| (k, v.to_vec())).collect())
            .map_err(|e| self.fail(e))
    }
}

/// Runs a catalog operation over `txn`: outer error = transaction error, inner = request error.
/// Every read is in the transaction: the serializable read DDL needs (it writes what it read).
fn catalog<T>(
    txn: &mut Txn,
    op: impl FnOnce(&TxnReader<'_>) -> Result<T, CatalogError>,
) -> Body<T> {
    catalog_with(txn, false, op)
}

/// As [`catalog`], for the data path (ADR-046): reads go through the schema lease cache, so a
/// transaction acting under a cached descriptor version needs no read of range 1. Only for
/// operations that write no catalog key from what they read.
fn catalog_leased<T>(
    txn: &mut Txn,
    op: impl FnOnce(&TxnReader<'_>) -> Result<T, CatalogError>,
) -> Body<T> {
    catalog_with(txn, true, op)
}

fn catalog_with<T>(
    txn: &mut Txn,
    leased: bool,
    op: impl FnOnce(&TxnReader<'_>) -> Result<T, CatalogError>,
) -> Body<T> {
    let reader = TxnReader {
        txn: RefCell::new(txn),
        failed: RefCell::new(None),
        leased,
    };
    let result = op(&reader);
    if let Some(e) = reader.failed.into_inner() {
        return Err(e);
    }
    Ok(result.map_err(Error::from))
}

/// The smallest key greater than every key starting with `prefix` (`None`: all `0xFF`).
fn prefix_end(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut end = prefix.to_vec();
    while let Some(last) = end.pop() {
        if last < u8::MAX {
            end.push(last + 1);
            return Some(end);
        }
    }
    None
}

fn require_database(r: &TxnReader<'_>, name: &str) -> Result<DatabaseDescriptor, CatalogError> {
    get_database(r, name)?.ok_or_else(|| CatalogError::NotFound {
        kind: rustegon_catalog::ObjectKind::Database,
        name: name.to_owned(),
        hint: None,
    })
}

/// The fragment filter of range fragments (PD-750): the query layer's stages, compiled once
/// per distinct filter, applied to each stored row (`rustegon_query::fragment::keeps`).
#[derive(Debug, Default)]
struct QueryFragments(rustegon_query::fragment::StagesCache);

impl rustegon_txn::fragment::FragmentFilter for QueryFragments {
    fn prepare(
        &self,
        stages: &[u8],
        read_ts: Timestamp,
    ) -> Option<rustegon_txn::fragment::RowFilter> {
        use rustegon_query::fragment::RowVerdict;
        use rustegon_txn::fragment::Keep;

        if let Ok(pred) = self.0.get(stages) {
            return Some(Box::new(move |value| {
                if rustegon_query::fragment::keeps(&pred, value) {
                    Keep::Row
                } else {
                    Keep::Drop
                }
            }));
        }
        // Rows stages (increment 4): visibility first, then the filter and the projection.
        let (spec, visible) = self.0.rows(stages).ok()?;
        let visible = ttl::Visibility::from_value(&visible)?;
        Some(Box::new(move |value| {
            // Not a document (a counter): the gateway skips it by its key.
            let Ok(doc) = rdoc::decode(value) else {
                return Keep::Row;
            };
            if visible.expired(&doc, read_ts) {
                return Keep::Drop;
            }
            match rustegon_query::fragment::row_verdict(&spec, doc) {
                RowVerdict::Drop => Keep::Drop,
                RowVerdict::Keep => Keep::Row,
                RowVerdict::Trimmed(v) => Keep::Trimmed(v),
            }
        }))
    }

    fn reducer(
        &self,
        stages: &[u8],
        read_ts: Timestamp,
    ) -> Option<Box<dyn rustegon_txn::fragment::RowReducer>> {
        let group =
            self.0.group(stages).ok().and_then(|(reducer, visible)| {
                Some((reducer, ttl::Visibility::from_value(&visible)?))
            });
        if let Some((reducer, visible)) = group {
            return Some(Box::new(GroupRows {
                reducer,
                visible,
                read_ts,
                declined: false,
            }));
        }
        let top =
            self.0.top(stages).ok().and_then(|(reducer, visible)| {
                Some((reducer, ttl::Visibility::from_value(&visible)?))
            });
        match top {
            Some((reducer, visible)) => Some(Box::new(TopDocs {
                reducer,
                visible,
                read_ts,
                declined: false,
            })),
            // Reducing stages this node cannot use: decline at once (one small answer) rather
            // than answer every row of the part as a plain scan would.
            None if rustegon_query::fragment::is_reducing_stages(stages) => {
                Some(Box::new(Declined))
            }
            None => None,
        }
    }
}

/// The top rows of a fragment's part (PD-750 increment 3): the documents its readers see at
/// `read_ts` ([`ttl::Visibility`]), selected by the query layer's reducer.
struct TopDocs {
    reducer: rustegon_query::fragment::TopReducer,
    visible: ttl::Visibility,
    read_ts: Timestamp,
    /// A stored document could not be decoded: the gateway reads it and fails as it would.
    declined: bool,
}

impl rustegon_txn::fragment::RowReducer for TopDocs {
    fn add(&mut self, key: &[u8], value: &[u8]) -> bool {
        if !self.visible.is_document(key) {
            return true;
        }
        let Ok(doc) = rdoc::decode(value) else {
            self.declined = true;
            return false;
        };
        if self.visible.expired(&doc, self.read_ts) {
            return true;
        }
        self.reducer.add(key, value, &Value::Object(doc))
    }

    fn finish(self: Box<Self>) -> Vec<u8> {
        if self.declined {
            rustegon_query::fragment::GroupReducer::declined()
        } else {
            self.reducer.finish()
        }
    }
}

/// The answer of a fragment that cannot compute the reduction it was sent.
struct Declined;

impl rustegon_txn::fragment::RowReducer for Declined {
    fn add(&mut self, _key: &[u8], _value: &[u8]) -> bool {
        false
    }

    fn finish(self: Box<Self>) -> Vec<u8> {
        rustegon_query::fragment::GroupReducer::declined()
    }
}

/// The partial aggregates of a fragment's part (PD-750 increment 2): the documents its readers
/// see at `read_ts` ([`ttl::Visibility`]), folded by the query layer's reducer.
struct GroupRows {
    reducer: rustegon_query::fragment::GroupReducer,
    visible: ttl::Visibility,
    read_ts: Timestamp,
    /// A stored document could not be decoded: the gateway reads it and fails as it would.
    declined: bool,
}

impl rustegon_txn::fragment::RowReducer for GroupRows {
    fn add(&mut self, key: &[u8], value: &[u8]) -> bool {
        if !self.visible.is_document(key) {
            return true;
        }
        let Ok(doc) = rdoc::decode(value) else {
            self.declined = true;
            return false;
        };
        if self.visible.expired(&doc, self.read_ts) {
            return true;
        }
        self.reducer.add(&Value::Object(doc))
    }

    fn finish(self: Box<Self>) -> Vec<u8> {
        if self.declined {
            rustegon_query::fragment::GroupReducer::declined()
        } else {
            self.reducer.finish()
        }
    }
}

/// Installs the schema lease cache on `coord` (ADR-046), draining through `transport`'s
/// members in cluster mode.
fn install_schema_leases(
    coord: &TxnCoordinator,
    transport: Option<&Arc<cluster::RaftRangeTransport>>,
    clock: &Arc<dyn Clock>,
) {
    let schema = Arc::new(SchemaLeaseCache::new(
        schema_lease_prefixes(),
        SCHEMA_LEASE,
        Arc::clone(coord.hlc()),
        Arc::clone(clock),
    ));
    if let Some(transport) = transport {
        // ADR-047 point 2: a node that runs liveness uses the cache once it committed a
        // heartbeat, so a restarted decommissioned node (no heartbeat ever) never does.
        if transport.runs_liveness() {
            schema.hold();
        }
        transport.set_hlc(Arc::clone(coord.hlc()));
        schema.set_peers(Arc::new(cluster::SchemaDrainBroadcast(Arc::clone(
            transport,
        ))));
    }
    coord.set_schema_leases(schema);
    // XDC targets exist in cluster mode only (ADR-049 point 1): a single node pays no fence
    // (its reads through the lease cache would also move the timestamps of clock-driven tests).
    if transport.is_some() {
        coord.set_write_fence(Arc::new(xdc::XdcTargetFence));
    }
    // Once per process: the filter is stateless (PD-750).
    rustegon_txn::fragment::install_fragment_filter(Arc::new(QueryFragments::default()));
}

/// The keys of the schema lease cache (ADR-046): descriptors, the name index and index
/// descriptors. The id sequence is not cached: only DDL reads it.
fn schema_lease_prefixes() -> Vec<Vec<u8>> {
    [
        rustegon_catalog::keys::SUB_DESCRIPTOR,
        rustegon_catalog::keys::SUB_NAME,
        rustegon_catalog::index::ops::SUB_INDEX,
    ]
    .iter()
    .map(|sub| vec![rustegon_doc::keyspace::NS_SYSTEM, *sub])
    .collect()
}

/// Whether `txn` wrote catalog keys: it then reads the catalog in the transaction (ADR-046
/// point 2 (a)) and may keep schema changes of its own inside it.
fn wrote_schema(txn: &Txn) -> bool {
    schema_lease_prefixes().iter().any(|p| txn.wrote_under(p))
}

/// As [`existing_collection`], through the schema lease cache (data path, ADR-046).
fn existing_collection_leased(
    txn: &mut Txn,
    database: &str,
    collection: &str,
) -> Body<Option<CollectionDescriptor>> {
    catalog_leased(txn, |r| {
        let db = require_database(r, database)?;
        get_collection(r, db.id, collection)
    })
}

/// The collection, `None` if missing; a missing database is a request error (`RGN-1030`).
fn existing_collection(
    txn: &mut Txn,
    database: &str,
    collection: &str,
) -> Body<Option<CollectionDescriptor>> {
    catalog(txn, |r| {
        let db = require_database(r, database)?;
        get_collection(r, db.id, collection)
    })
}

fn not_found_doc(collection: &str) -> Error {
    Error::new(
        ErrorCode::NotFound,
        format!("document not found in {collection}"),
    )
    .with_detail("kind", "document")
}

fn doc_key(coll: &CollectionDescriptor, id: &Value) -> Result<Vec<u8>, Error> {
    Ok(document_key(
        coll.database_id,
        coll.id,
        coll.shard_key.shard_hash(),
        id,
    )?)
}

/// The body of [`EmbeddedDb::get`]: the document `id`, `None` if it or the collection is missing.
fn get_in(txn: &mut Txn, database: &str, collection: &str, id: &Value) -> Body<Option<Document>> {
    let Some(coll) = req!(existing_collection_leased(txn, database, collection)?) else {
        return Ok(Ok(None));
    };
    read_doc(txn, &coll, id)
}

/// The document `id` as readers see it: an expired one is absent (FR-TTL-002).
fn read_doc(txn: &mut Txn, coll: &CollectionDescriptor, id: &Value) -> Body<Option<Document>> {
    let key = req!(doc_key(coll, id));
    let doc = match txn.get(&key)? {
        None => return Ok(Ok(None)),
        Some(bytes) => req!(rdoc::decode(&bytes).map_err(Error::from)),
    };
    let hidden = req!(ttl::hidden(txn, coll, &doc)?);
    Ok(Ok((!hidden).then_some(doc)))
}

/// The key span `[start, end)` of the documents of `coll` (with their counters).
fn document_span(coll: &CollectionDescriptor) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let start = family_prefix(coll.database_id, coll.id, Family::Document);
    let end = prefix_end(&start)
        .ok_or_else(|| Error::new(ErrorCode::Internal, "unbounded document span"))?;
    Ok((start, end))
}

/// Whether `key`, a key of the document span of `coll`, is a document's own key rather than a
/// counter key nested under one (data-model.md §3.2).
fn is_document_key(coll: &CollectionDescriptor, key: &[u8]) -> bool {
    rustegon_doc::keyspace::is_document_key(key, coll.shard_key.shard_hash())
}

/// At most `max` documents of `coll` with keys in `[start, end)`, in key order, skipping the
/// keys that are not documents and, with `hide_expired`, the documents expired at the read
/// timestamp. Also returns where to resume, `None` once the span is exhausted: fewer than
/// `max` rows come with a resume point only when a range fragment paused at its key budget
/// (PD-750 increment 4b), so a caller pages by the resume point, never by the row count.
type DocRows = (Vec<(Vec<u8>, Document)>, Option<Vec<u8>>);
fn doc_rows(
    txn: &mut Txn,
    coll: &CollectionDescriptor,
    start: &[u8],
    end: &[u8],
    max: usize,
    hide_expired: bool,
    stages: Option<&[u8]>,
) -> Body<DocRows> {
    let mut out = Vec::new();
    let mut from = start.to_vec();
    let max = max.max(1);
    let policy = if hide_expired {
        req!(ttl::policy(txn, coll)?)
    } else {
        None
    };
    loop {
        let want = max - out.len();
        // With pushed stages the leaseholders keep only rows the filter may accept (PD-750);
        // fewer than asked means the span was read to its end unless a fragment paused at its
        // key budget (`Txn::scan_filtered`).
        let (raw, paused) = match stages {
            Some(stages) => txn.scan_filtered(&from, end, want, stages)?,
            None => (txn.scan(&from, end, want)?, None),
        };
        let exhausted = paused.is_none() && raw.len() < want;
        for (key, value) in raw {
            // Past every version of `key` (`key ‖ 0x01`, see exec/read.rs on resume keys).
            from.clone_from(&key);
            from.push(1);
            if !is_document_key(coll, &key) {
                continue;
            }
            let doc = req!(rdoc::decode(&value).map_err(Error::from));
            if policy
                .as_ref()
                .is_some_and(|p| p.expired(&doc, txn.read_ts()))
            {
                continue;
            }
            out.push((key, doc));
        }
        if exhausted {
            return Ok(Ok((out, None)));
        }
        // A paused fragment hands control back, rows or not: the caller checks its interrupt
        // between calls (TC-QL-008, PD-750 increment 4b).
        if let Some(at) = paused {
            return Ok(Ok((out, Some(at))));
        }
        if out.len() >= max {
            return Ok(Ok((out, Some(from))));
        }
    }
}

fn apply(txn: &mut Txn, mutations: &[Mutation]) -> Result<(), TxnError> {
    for m in mutations {
        match m {
            Mutation::Put { key, value } => txn.put(key, value.clone())?,
            Mutation::Delete { key } => txn.delete(key)?,
        }
    }
    Ok(())
}

/// Timestamp of the version being written (module docs): above the read timestamp, so above
/// the previous version of the document, whose revision it therefore follows strictly.
fn version_ts(txn: &Txn) -> Timestamp {
    txn.write_ts().max(txn.read_ts().next())
}

/// Builds the stored document — `_id` first, the user fields, then `_rev`, `_createdAt`
/// (`created`, or `ts` for a new document) and `_updatedAt` — and its `RDoc` encoding.
fn encode_stored(
    id: &Value,
    doc: &Document,
    ts: Timestamp,
    created: Option<&Value>,
) -> Result<(Document, Vec<u8>), Error> {
    let millis = i64::try_from(ts.wall / NANOS_PER_MILLI).unwrap_or(i64::MAX);
    let now = Value::DateTime(millis);
    let mut fields = Vec::with_capacity(doc.len() + 4);
    fields.push((ID.to_owned(), id.clone()));
    fields.extend(
        doc.iter()
            .filter(|(n, _)| *n != ID)
            .map(|(n, v)| (n.to_owned(), v.clone())),
    );
    fields.push((REV.to_owned(), Value::String(encode_rev(ts, LOCAL_SITE_ID))));
    fields.push((
        CREATED_AT.to_owned(),
        created.cloned().unwrap_or(now.clone()),
    ));
    fields.push((UPDATED_AT.to_owned(), now));
    let stored = Document::try_from_fields(fields)?;
    let bytes = rdoc::encode(&stored)?;
    Ok((stored, bytes))
}

/// `_rev` = base32hex (lowercase, unpadded) of `ts (12 B) ‖ site_id (u16 BE)`. The alphabet
/// is in ascending ASCII order and the length is fixed, so string order equals byte order,
/// i.e. timestamp order.
#[must_use]
pub fn encode_rev(ts: Timestamp, site_id: u16) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
    let mut bytes = ts.to_be_bytes().to_vec();
    bytes.extend_from_slice(&site_id.to_be_bytes());
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((acc >> bits) & 0x1F) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((acc << (5 - bits)) & 0x1F) as usize]));
    }
    out
}

/// Inverse of [`encode_rev`]: the timestamp and site of a `_rev`, `None` for text that is not
/// one (wrong length, alphabet or non-zero padding bits).
#[must_use]
pub fn decode_rev(text: &str) -> Option<(Timestamp, u16)> {
    // 14 bytes = 112 bits in 23 characters of 5 bits: 3 padding bits.
    if text.len() != 23 {
        return None;
    }
    let mut bytes = Vec::with_capacity(14);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes() {
        let v = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'v' => c - b'a' + 10,
            _ => return None,
        };
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push(u8::try_from((acc >> bits) & 0xFF).ok()?);
            acc &= (1 << bits) - 1;
        }
    }
    if acc != 0 || bytes.len() != 14 {
        return None;
    }
    let ts = Timestamp::from_be_bytes(bytes[..12].try_into().ok()?);
    Some((ts, u16::from_be_bytes([bytes[12], bytes[13]])))
}

/// The coordinator's configuration: the width of every read's uncertainty interval is the clock
/// bound in cluster mode, none on a single node (one clock; transaction-management.md §1.1,
/// PD-452).
///
/// In cluster mode a parallel commit is acknowledged before its intents are resolved (PD-640):
/// `rustegond` drains the resolutions (`EmbeddedDb::resolve_deferred_intents`); on a single
/// node, where a parallel commit's ranges are all local (PD-447), they are resolved before.
fn txn_config(cluster: Option<&ClusterReplication>) -> TxnConfig {
    TxnConfig {
        max_clock_offset: cluster.map_or(std::time::Duration::ZERO, |c| c.max_clock_offset),
        deferred_resolution: cluster.is_some(),
        ..TxnConfig::default()
    }
}

impl EmbeddedDb {
    /// Rotates the store's key-encryption key online (security.md §6.2, PD-763, AC-EAR-003):
    /// `next` becomes the active KEK of the node's key ring and every DEK registry is rewrapped
    /// under it; no data file is rewritten and reads and writes continue. The engine must have
    /// been opened with a `KeyRing` (as `rustegond` does). Returns whether the active KEK
    /// changed (a rotation to the active KEK only completes leftover registries).
    ///
    /// # Errors
    /// `RGN-1001` for a plaintext store or one opened without a key ring; `RGN-4006` and I/O
    /// errors from the chain or a registry (the store stays readable).
    pub fn rotate_kek(
        &self,
        next: Arc<rustegon_storage::encryption::FileKekProvider>,
    ) -> Result<bool, Error> {
        let Some(keys) = &self.keys else {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "the store is not encrypted at rest: there is no key-encryption key to rotate",
            ));
        };
        keys.rotate(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rev_decodes_back() {
        for (ts, site) in [
            (Timestamp::new(1_767_225_600_000_000_000, 7), 0),
            (Timestamp::MIN, 3),
            (Timestamp::new(u64::MAX, u32::MAX), u16::MAX),
        ] {
            assert_eq!(decode_rev(&encode_rev(ts, site)), Some((ts, site)));
        }
        assert_eq!(decode_rev("w".repeat(23).as_str()), None);
        assert_eq!(decode_rev("0".repeat(22).as_str()), None);
        // Padding bits set.
        assert_eq!(decode_rev(&format!("{}1", "0".repeat(22))), None);
    }

    #[test]
    fn rev_order_follows_timestamp_order() {
        let a = encode_rev(Timestamp::new(5, 0), 0);
        let b = encode_rev(Timestamp::new(5, 1), 0);
        let c = encode_rev(Timestamp::new(6, 0), 0);
        assert_eq!(a.len(), 23);
        assert!(a < b && b < c);
        assert_eq!(encode_rev(Timestamp::MIN, 0), "0".repeat(23));
    }

    #[test]
    fn prefix_end_increments_last_non_max_byte() {
        assert_eq!(prefix_end(&[1, 2]), Some(vec![1, 3]));
        assert_eq!(prefix_end(&[1, 0xFF]), Some(vec![2]));
        assert_eq!(prefix_end(&[0xFF]), None);
    }
}
