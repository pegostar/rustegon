// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The cluster backup job (PD-757, DEC-047; backup-restore.md "Cluster backup format v2 and
//! cluster restore" §5; FR-BKP-001/002, TC-BKP-018) on a cluster store of one voter:
//! - a full backup holds exactly the collection spans at T (compared with an export of the
//!   untouched store at a later snapshot), deep-verifies, lists, records its index
//!   descriptors and releases its protected timestamp;
//! - an incremental on top of it, packed into `<id>.cbck`, holds only the changed keys (a
//!   delete as a delete), a collection created since in full, and chains to the full backup;
//! - a job whose lease is lost after its first part keeps its protection, and the node that
//!   adopts it finishes at the same T.

// Tests read the OS clock and sleep: the store under test runs on the system clock.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::disallowed_methods,
    clippy::too_many_lines,
    clippy::unused_self
)]

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicI64, Ordering},
    },
    time::Duration,
};

use rustegon_backup::{
    AnyManifest, ArchiveKind, BackupId, Chain, ClusterEncryption, ClusterManifest, Destination,
    ListedBackup, LocalDestination, SourceInfo, VerifyMode,
    cluster::{
        ClusterBackupHandler, ClusterBackupRequest, WrappedDekFile, list_cluster_backups,
        open_cluster_backup, start_cluster_backup, verify_cluster_backup,
    },
    cluster_manifest::Scope,
    cluster_restore::{ClusterRestoreHandler, ClusterRestoreRequest, start_cluster_restore},
    job_store::EngineJobStore,
    rexp,
};
use rustegon_catalog::{IndexField, IndexSpec};
use rustegon_cluster::{
    lease::{DEFAULT_LEASE_DURATION, DEFAULT_MAX_CLOCK_OFFSET},
    raft_replica::Transport,
};
use rustegon_common::ErrorCode;
use rustegon_doc::{Document, Value};
use rustegon_engine::{EmbeddedDb, embedded::ClusterReplication};
use rustegon_jobs::{JobState, Jobs, LEASE_DURATION, run_once};
use rustegon_raft::{LogStoreOptions, group::PeerMessage};
use rustegon_sim_api::{OsRng, StdFileSystem, SystemClock};
use rustegon_storage::{
    EngineOptions,
    encryption::{FileKekProvider, KekId, KekProvider, SecretKey, WrappedKey},
};

type Entries = Vec<(Vec<u8>, Option<Vec<u8>>)>;

struct NoPeers;

impl Transport for NoPeers {
    fn send(&self, _: u64, _: PeerMessage) {}
}

fn open(dir: &Path) -> Arc<EmbeddedDb> {
    let db = EmbeddedDb::open_cluster(
        Arc::new(StdFileSystem),
        dir,
        Arc::new(SystemClock::new()),
        Arc::new(OsRng),
        EngineOptions::default(),
        None,
        LogStoreOptions::default(),
        ClusterReplication {
            node_id: 1,
            voters: vec![1],
            init: false,
            transport: Arc::new(NoPeers),
            log_retention_entries: 10,
            max_inflight_bytes: rustegon_raft::settings::DEFAULT_MAX_INFLIGHT_BYTES,
            workers: 2,
            wait_limit: Some(Duration::from_secs(10)),
            lease_duration: DEFAULT_LEASE_DURATION,
            max_clock_offset: DEFAULT_MAX_CLOCK_OFFSET,
            liveness: None,
        },
    )
    .unwrap();
    // One tick lets the lone voter take its lease; then a ticker keeps it (the lease lasts
    // 3 s, a test under load runs longer), as `rustegond`'s does, until the store is closed.
    db.raft_store().unwrap().tick();
    let store = Arc::downgrade(db.raft_store().unwrap());
    std::thread::spawn(move || {
        while let Some(store) = store.upgrade() {
            store.tick();
            drop(store);
            std::thread::sleep(Duration::from_millis(50));
        }
    });
    db.set_cdc_lag(Duration::ZERO);
    Arc::new(db)
}

/// Closes a timestamp after every write so far (a snapshot's T is then past them).
fn close(db: &EmbeddedDb) {
    std::thread::sleep(Duration::from_millis(5));
    db.publish_closed_timestamp().unwrap();
}

fn doc(id: i64, n: i64) -> Document {
    let mut d = Document::new();
    d.insert("_id", Value::Int64(id));
    d.insert("n", Value::Int64(n));
    d.insert("pad", Value::String("x".repeat(200)));
    d
}

fn now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

fn span(db: u32, coll: u32) -> (Vec<u8>, Vec<u8>) {
    let mut start = vec![0x03, 0x00];
    start.extend_from_slice(&db.to_be_bytes());
    start.extend_from_slice(&coll.to_be_bytes());
    let mut end = vec![0x03, 0x00];
    end.extend_from_slice(&db.to_be_bytes());
    end.extend_from_slice(&(coll + 1).to_be_bytes());
    (start, end)
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

struct Env {
    dir: tempfile::TempDir,
    db: Arc<EmbeddedDb>,
    dest_path: PathBuf,
    kek: Arc<dyn KekProvider>,
    jobs: Jobs<EngineJobStore>,
}

fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let db = open(&dir.path().join("node"));
    let dest_path = dir.path().join("dest");
    std::fs::create_dir_all(&dest_path).unwrap();
    let kek: Arc<dyn KekProvider> =
        Arc::new(FileKekProvider::from_key(SecretKey::from_bytes([7; 32])));
    let jobs = Jobs::new(EngineJobStore(Arc::clone(&db)));
    Env {
        dir,
        db,
        dest_path,
        kek,
        jobs,
    }
}

impl Env {
    fn dest(&self) -> LocalDestination {
        LocalDestination::open(Arc::new(StdFileSystem), &self.dest_path).unwrap()
    }

    fn handler(&self, part_bytes: u64) -> ClusterBackupHandler {
        let path = self.dest_path.clone();
        ClusterBackupHandler::new(
            Arc::clone(&self.db),
            Arc::new(move |_: &str| {
                Ok(
                    Box::new(LocalDestination::open(Arc::new(StdFileSystem), &path)?)
                        as Box<dyn Destination>,
                )
            }),
            Some(Arc::clone(&self.kek)),
            Arc::new(OsRng),
            Arc::new(SystemClock::new()),
            Arc::new(StdFileSystem),
            self.dir.path().join("spool"),
            SourceInfo {
                cluster_id: "c".into(),
                node_id: "1".into(),
                server_version: "test".into(),
            },
        )
        .with_part_bytes(part_bytes)
    }

    fn request(&self, id: &str, previous: Option<&str>, single_file: bool) -> ClusterBackupRequest {
        ClusterBackupRequest {
            destination: "local".into(),
            backup_id: id.into(),
            scope: Scope {
                databases: vec!["shop".into()],
                ..Scope::default()
            },
            previous_id: previous.map(str::to_owned),
            single_file,
        }
    }

    fn start(&self, request: &ClusterBackupRequest) -> [u8; 16] {
        start_cluster_backup(&self.jobs, request, "admin", now(), &OsRng).unwrap()
    }

    /// Reads file `rel` of backup `m` in either form.
    fn read(&self, m: &ClusterManifest, rel: &str) -> Vec<u8> {
        let dest = self.dest();
        let id = BackupId::parse(&m.backup_id).unwrap();
        let key = format!("backups/{}/{rel}", m.backup_id);
        let holder = open_cluster_backup(&dest, &id).unwrap();
        let reader = match &holder {
            Some(b) => b.open(&key).unwrap(),
            None => dest.open(&key).unwrap(),
        };
        let mut buf = vec![0u8; usize::try_from(reader.size()).unwrap()];
        reader.read_exact_at(&mut buf, 0).unwrap();
        buf
    }

    fn dek(&self, m: &ClusterManifest) -> SecretKey {
        let file: WrappedDekFile =
            serde_json::from_slice(&self.read(m, "keys/dek.wrapped")).unwrap();
        self.kek
            .unwrap(&WrappedKey {
                kek_id: KekId::new(file.kek_id).unwrap(),
                bytes: unhex(&file.wrapped_dek),
            })
            .unwrap()
    }

    /// Every entry of collection `coll` in backup `m`, and whether its parts are incremental.
    fn entries(&self, m: &ClusterManifest, coll: &str) -> (bool, Entries) {
        let dek = self.dek(m);
        let db = &m.databases[0];
        let c = db.collections.iter().find(|c| c.name == coll).unwrap();
        let (start, end) = span(db.source_id, c.source_id);
        let mut incremental = false;
        let mut out = Vec::new();
        for path in &c.files {
            let file =
                rexp::decode(&self.read(m, path), Some(&dek), &start, &end, "b", path).unwrap();
            incremental = file.incremental;
            out.extend(file.entries.into_iter().map(|e| (e.key, e.value)));
        }
        assert_eq!(out.len() as u64, c.entries, "{coll}");
        (incremental, out)
    }

    /// The live state of collection `coll` of `m`, read at a fresh cluster snapshot.
    fn live(&self, m: &ClusterManifest, coll: &str) -> Entries {
        let d = &m.databases[0];
        let c = d.collections.iter().find(|c| c.name == coll).unwrap();
        let (start, end) = span(d.source_id, c.source_id);
        close(&self.db);
        let snapshot = self
            .db
            .pin_cluster_snapshot("test", "live", Duration::from_secs(600))
            .unwrap();
        self.db
            .export_rows(&snapshot, &start, &end, usize::MAX)
            .unwrap()
            .into_iter()
            .map(|(k, v)| (k, Some(v.to_vec())))
            .collect()
    }
}

/// Runs a setup step again after a refusal that happened before anything was written
/// (`RGN-3001`, retryable): under a loaded host a leader that missed its quorum steps down
/// (check-quorum) and is elected again, and setup must not fail on that window.
#[allow(clippy::disallowed_methods)] // Paced on the OS clock, like the test's pump.
fn retry<T>(mut op: impl FnMut() -> Result<T, rustegon_common::Error>) -> T {
    let start = std::time::Instant::now();
    loop {
        match op() {
            Ok(v) => return v,
            Err(e)
                if e.code() == ErrorCode::NotLeaseholder
                    && e.retryable()
                    && start.elapsed() < Duration::from_secs(60) =>
            {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => panic!("setup step failed: {e}"),
        }
    }
}

fn fill(db: &EmbeddedDb) {
    retry(|| db.create_database("shop", &rustegon_catalog::DatabaseOptions::default()));
    for i in 0..60 {
        retry(|| db.insert("shop", "items", &doc(i, i)));
    }
    for i in 0..5 {
        retry(|| db.insert("shop", "logs", &doc(i, 0)));
    }
    retry(|| {
        db.create_index(
            "shop",
            "items",
            &IndexSpec::new("by_n", vec![IndexField::asc("n")]),
        )
    });
    // Out of scope: never backed up.
    retry(|| db.create_database("other", &rustegon_catalog::DatabaseOptions::default()));
    retry(|| db.insert("other", "x", &doc(1, 1)));
    close(db);
}

const FULL: &str = "20261214T100000Z-00000001";
const INCR: &str = "20261214T110000Z-00000002";

fn id(s: &str) -> BackupId {
    BackupId::parse(s).unwrap()
}

/// TC-BKP-018: a full backup, then an incremental packed into `.cbck`.
#[test]
fn tc_bkp_018_full_then_incremental_cluster_backup() {
    let env = env();
    fill(&env.db);
    // Parts of ~4 kB: `items` spans several of them.
    let handler = env.handler(4096);
    let job = env.start(&env.request(FULL, None, false));
    let (ran, state) = run_once(&env.jobs, 1, &[&handler], &now).unwrap().unwrap();
    assert_eq!(
        (ran, state),
        (job, JobState::Succeeded),
        "{:?}",
        env.jobs.get(&job).unwrap().error
    );
    assert_eq!(
        env.db.protection_records().unwrap(),
        vec![],
        "protection released"
    );

    let dest = env.dest();
    let full = verify_cluster_backup(&dest, &id(FULL), true).unwrap();
    assert_eq!(full.chain, Chain::Full);
    assert!(matches!(full.encryption, ClusterEncryption::Kek { .. }));
    assert_eq!(full.databases.len(), 1, "only the scope");
    let names: Vec<_> = full.databases[0]
        .collections
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(names, ["items", "logs"]);
    let items = &full.databases[0].collections[0];
    assert!(items.files.len() > 1, "several parts: {:?}", items.files);
    assert_eq!(items.indexes.len(), 1, "the by_n index");
    // Nothing was written since: the backup equals the spans at a later snapshot.
    for coll in ["items", "logs"] {
        let (incremental, got) = env.entries(&full, coll);
        assert!(!incremental);
        assert_eq!(got, env.live(&full, coll), "{coll}");
    }

    // Changes: one replaced, one deleted, one new document, and a new collection.
    let mut changed = Document::new();
    changed.insert("n", Value::Int64(1000));
    env.db
        .replace("shop", "items", &Value::Int64(3), &changed)
        .unwrap();
    env.db.delete("shop", "items", &Value::Int64(4)).unwrap();
    env.db.insert("shop", "items", &doc(500, 500)).unwrap();
    env.db.insert("shop", "fresh", &doc(1, 1)).unwrap();
    close(&env.db);
    env.start(&env.request(INCR, Some(FULL), true));
    let (_, state) = run_once(&env.jobs, 1, &[&handler], &now).unwrap().unwrap();
    assert_eq!(state, JobState::Succeeded);
    assert!(dest.exists(&ArchiveKind::Cluster.key(&id(INCR))).unwrap());
    assert_eq!(
        dest.list(&format!("backups/{INCR}")).unwrap(),
        Vec::<String>::new(),
        "packed into the .cbck"
    );
    let incr = verify_cluster_backup(&dest, &id(INCR), true).unwrap();
    assert_eq!(
        incr.chain,
        Chain::Incremental {
            base_id: FULL.into(),
            previous_id: FULL.into(),
            from: full.consistency.timestamp,
        }
    );
    let (incremental, got) = env.entries(&incr, "items");
    assert!(incremental);
    let live_items = env.live(&incr, "items");
    let deletes = got.iter().filter(|(_, v)| v.is_none()).count();
    assert!(deletes >= 1, "document 4 deleted");
    for (k, v) in &got {
        let live_value = live_items
            .iter()
            .find(|(lk, _)| lk == k)
            .map(|(_, v)| v.clone());
        match v {
            Some(_) => assert_eq!(live_value.as_ref(), Some(v)),
            None => assert_eq!(live_value, None),
        }
    }
    assert!(
        got.len() < live_items.len() / 4,
        "only the changes: {}",
        got.len()
    );
    let (fresh_incremental, fresh) = env.entries(&incr, "fresh");
    assert!(
        !fresh_incremental,
        "a collection created since is exported in full"
    );
    assert_eq!(fresh.len(), 1);

    let listed: Vec<_> = list_cluster_backups(&dest)
        .unwrap()
        .into_iter()
        .map(|m| m.backup_id)
        .collect();
    assert_eq!(listed, [FULL, INCR]);
    // The node listing never takes them for complete node backups.
    assert!(
        rustegon_backup::list(&dest)
            .unwrap()
            .iter()
            .all(|b| !matches!(b, ListedBackup::Complete(_)))
    );

    // PD-761: the kind-blind readers see both forms as cluster backups.
    let any = rustegon_backup::list_any(&dest).unwrap();
    let kinds: Vec<_> = any
        .backups
        .iter()
        .map(|b| (b.backup_id(), matches!(b, AnyManifest::Cluster(_))))
        .collect();
    assert_eq!(kinds, [(FULL, true), (INCR, true)]);
    assert!(any.unreadable.is_empty(), "{:?}", any.unreadable);
    assert_eq!(
        rustegon_backup::load_any_manifest(&dest, &id(INCR)).unwrap(),
        AnyManifest::Cluster(incr.clone())
    );
    let report = rustegon_backup::verify_any(&dest, &id(FULL), VerifyMode::Deep).unwrap();
    assert_eq!(report.files_checked, full.files.len());
    assert_eq!(
        report.bytes_hashed,
        full.files.iter().map(|f| f.size).sum::<u64>()
    );
    let shallow = rustegon_backup::verify_any(&dest, &id(INCR), VerifyMode::Shallow).unwrap();
    assert_eq!(shallow.bytes_hashed, 0);
    let absent = id("20261214T130000Z-00000009");
    assert_eq!(
        rustegon_backup::load_any_manifest(&dest, &absent)
            .unwrap_err()
            .code(),
        ErrorCode::NotFound
    );

    // Damage is caught by the deep verification.
    let part = &full.databases[0].collections[0].files[0];
    let path = env.dest_path.join(format!("backups/{FULL}/{part}"));
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[20] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    let err = verify_cluster_backup(&dest, &id(FULL), true).unwrap_err();
    assert_eq!(err.code(), ErrorCode::StorageCorruption);
    // The kind-blind reader reports the damage too, not the node reader's RGN-5007.
    let err = rustegon_backup::verify_any(&dest, &id(FULL), VerifyMode::Deep).unwrap_err();
    assert_eq!(err.code(), ErrorCode::StorageCorruption);

    // An incremental with another scope fails before anything is exported.
    let mut other = env.request("20261214T120000Z-00000003", Some(INCR), false);
    other.scope = Scope {
        cluster: true,
        ..Scope::default()
    };
    let job = env.start(&other);
    let (_, state) = run_once(&env.jobs, 1, &[&handler], &now).unwrap().unwrap();
    assert_eq!(state, JobState::Failed);
    let error = env.jobs.get(&job).unwrap().error.unwrap();
    assert!(error.contains("another scope"), "{error}");
    assert_eq!(env.db.protection_records().unwrap(), vec![]);
}

/// TC-BKP-018 / PD-755: node 1 loses the job's lease after its first part; it keeps the
/// protected timestamp, and node 2 adopts the job and finishes it at the same T.
#[test]
fn tc_bkp_018_adopted_job_keeps_t_and_protection() {
    let env = env();
    fill(&env.db);
    let handler = env.handler(4096);
    let job = env.start(&env.request(FULL, None, false));
    // One cluster backup at a time.
    let err = start_cluster_backup(
        &env.jobs,
        &env.request(INCR, None, false),
        "admin",
        now(),
        &OsRng,
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::AlreadyExists);
    // Node 1's clock jumps past its lease once a part is recorded in the checkpoint.
    let lease_ms = i64::try_from(LEASE_DURATION.as_millis()).unwrap();
    let skew = AtomicI64::new(0);
    let jobs = &env.jobs;
    let clock1 = || {
        if skew.load(Ordering::Relaxed) == 0
            && String::from_utf8_lossy(&jobs.get(&job).unwrap().checkpoint).contains("\"files\":[{")
        {
            skew.store(2 * lease_ms, Ordering::Relaxed);
        }
        now() + skew.load(Ordering::Relaxed)
    };
    let (_, state) = run_once(&env.jobs, 1, &[&handler], &clock1)
        .unwrap()
        .unwrap();
    assert_eq!(state, JobState::Running, "left to an adopter");
    let records = env.db.protection_records().unwrap();
    assert_eq!(records.len(), 1, "node 1 kept the protection");
    let t = records[0].ts;

    // Node 2 adopts: its clock is past node 1's lease.
    let later = || now() + 3 * lease_ms;
    let (adopted, state) = run_once(&env.jobs, 2, &[&handler], &later)
        .unwrap()
        .unwrap();
    assert_eq!(
        (adopted, state),
        (job, JobState::Succeeded),
        "{:?}",
        env.jobs.get(&job).unwrap().error
    );
    assert_eq!(
        env.db.protection_records().unwrap(),
        vec![],
        "released at the end"
    );
    let m = verify_cluster_backup(&env.dest(), &id(FULL), true).unwrap();
    assert_eq!(
        (
            m.consistency.timestamp.wall,
            m.consistency.timestamp.logical
        ),
        (t.wall, t.logical)
    );
    for coll in ["items", "logs"] {
        assert_eq!(env.entries(&m, coll).1, env.live(&m, coll), "{coll}");
    }
}

impl Env {
    fn restorer(&self) -> ClusterRestoreHandler {
        let path = self.dest_path.clone();
        ClusterRestoreHandler::new(
            Arc::clone(&self.db),
            Arc::new(move |_: &str| {
                Ok(
                    Box::new(LocalDestination::open(Arc::new(StdFileSystem), &path)?)
                        as Box<dyn Destination>,
                )
            }),
            Some(Arc::clone(&self.kek)),
        )
    }

    fn restore(&self, request: &ClusterRestoreRequest) -> ([u8; 16], JobState) {
        let job = start_cluster_restore(&self.jobs, request, "admin", now(), &OsRng).unwrap();
        let restorer = self.restorer();
        let (ran, state) = run_once(&self.jobs, 1, &[&restorer], &now)
            .unwrap()
            .unwrap();
        assert_eq!(ran, job);
        (job, state)
    }

    /// The live span of `db.coll` with every id replaced by `ids` (database, collection, and
    /// the index ids of `indexes`): what a remapped restore of it must hold.
    fn live_span(&self, db: &str, coll: &str) -> (u32, u32, Entries) {
        let c = self.db.collection(db, coll).unwrap().unwrap();
        close(&self.db);
        let snapshot = self
            .db
            .pin_cluster_snapshot("test", "span", Duration::from_secs(600))
            .unwrap();
        let (start, end) = span(c.database_id, c.id);
        let rows = self
            .db
            .export_rows(&snapshot, &start, &end, usize::MAX)
            .unwrap()
            .into_iter()
            .map(|(k, v)| (k, Some(v.to_vec())))
            .collect();
        (c.database_id, c.id, rows)
    }
}

fn index_ids(db: &EmbeddedDb, database: &str, coll: &str) -> Vec<(String, u32)> {
    let mut ids: Vec<_> = db
        .list_indexes(database, coll)
        .unwrap()
        .into_iter()
        .map(|i| (i.name, i.id))
        .collect();
    ids.sort();
    ids
}

/// AC-BKP-001 / TC-BKP-019 (PD-758): the chain full + incremental restored under another
/// database name holds exactly the source spans at the incremental's T with every database,
/// collection and index id remapped to new ones; documents, counters and index entries
/// included.
#[test]
fn ac_bkp_001_cluster_restore_remaps_ids_and_equals_the_source() {
    let env = env();
    fill(&env.db);
    let handler = env.handler(4096);
    env.start(&env.request(FULL, None, false));
    assert_eq!(
        run_once(&env.jobs, 1, &[&handler], &now)
            .unwrap()
            .unwrap()
            .1,
        JobState::Succeeded
    );
    let mut changed = Document::new();
    changed.insert("n", Value::Int64(1000));
    env.db
        .replace("shop", "items", &Value::Int64(3), &changed)
        .unwrap();
    env.db.delete("shop", "items", &Value::Int64(4)).unwrap();
    env.db.insert("shop", "items", &doc(500, 500)).unwrap();
    env.db.insert("shop", "fresh", &doc(1, 1)).unwrap();
    close(&env.db);
    env.start(&env.request(INCR, Some(FULL), true));
    assert_eq!(
        run_once(&env.jobs, 1, &[&handler], &now)
            .unwrap()
            .unwrap()
            .1,
        JobState::Succeeded
    );
    // The source as the incremental saw it (nothing written since).
    let sources: Vec<_> = ["items", "logs", "fresh"]
        .iter()
        .map(|c| env.live_span("shop", c))
        .collect();
    let source_indexes = index_ids(&env.db, "shop", "items");

    let (job, state) = env.restore(&ClusterRestoreRequest {
        destination: "local".into(),
        backup_id: INCR.into(),
        databases: vec!["shop".into()],
        collections: Vec::new(),
        rename: vec![("shop".into(), "shop2".into())],
    });
    assert_eq!(
        state,
        JobState::Succeeded,
        "{:?}",
        env.jobs.get(&job).unwrap().error
    );
    let target_indexes = index_ids(&env.db, "shop2", "items");
    assert_eq!(target_indexes.len(), source_indexes.len());
    for (coll, (sdb, scoll, rows)) in ["items", "logs", "fresh"].iter().zip(&sources) {
        let (tdb, tcoll, got) = env.live_span("shop2", coll);
        assert_ne!((tdb, tcoll), (*sdb, *scoll), "new ids");
        let expected: Entries = rows
            .iter()
            .map(|(k, v)| {
                let mut k = k.clone();
                k[2..6].copy_from_slice(&tdb.to_be_bytes());
                k[6..10].copy_from_slice(&tcoll.to_be_bytes());
                if b"IUFGM".contains(&k[10]) {
                    let id = u32::from_be_bytes(k[11..15].try_into().unwrap());
                    if id != 0 {
                        let name = &source_indexes.iter().find(|(_, i)| *i == id).unwrap().0;
                        let target = target_indexes.iter().find(|(n, _)| n == name).unwrap().1;
                        assert_ne!(target, id, "a new index id");
                        k[11..15].copy_from_slice(&target.to_be_bytes());
                    }
                }
                (k, v.clone())
            })
            .collect();
        let mut expected = expected;
        expected.sort();
        assert_eq!(got, expected, "{coll}");
    }
    // The documents read through the engine as they were.
    let doc3 = env
        .db
        .get("shop2", "items", &Value::Int64(3))
        .unwrap()
        .unwrap();
    assert_eq!(doc3.get("n"), Some(&Value::Int64(1000)));
    assert!(
        env.db
            .get("shop2", "items", &Value::Int64(4))
            .unwrap()
            .is_none()
    );
    assert!(
        env.db
            .get("shop2", "items", &Value::Int64(500))
            .unwrap()
            .is_some()
    );
}

/// PD-758: a restore whose target collection name is taken fails before writing anything and
/// leaves nothing visible; offline objects stay invisible until published.
#[test]
fn tc_bkp_019_failed_restore_leaves_nothing_and_offline_objects_are_invisible() {
    let env = env();
    fill(&env.db);
    let handler = env.handler(1 << 20);
    env.start(&env.request(FULL, None, false));
    assert_eq!(
        run_once(&env.jobs, 1, &[&handler], &now)
            .unwrap()
            .unwrap()
            .1,
        JobState::Succeeded
    );
    let before = env.db.list_collections("shop").unwrap().len();
    // Into the same names: `shop` exists, so its collections are created in it, and `items`
    // is taken.
    let (job, state) = env.restore(&ClusterRestoreRequest {
        destination: "local".into(),
        backup_id: FULL.into(),
        databases: vec!["shop".into()],
        collections: Vec::new(),
        rename: Vec::new(),
    });
    assert_eq!(state, JobState::Failed);
    assert!(
        env.jobs
            .get(&job)
            .unwrap()
            .error
            .unwrap()
            .contains("exists")
    );
    assert_eq!(env.db.list_collections("shop").unwrap().len(), before);

    // A damaged part fails the restore after its objects exist: they are abandoned (the name
    // is free again, nothing is visible).
    let manifest = verify_cluster_backup(&env.dest(), &id(FULL), true).unwrap();
    let part = &manifest.databases[0].collections[0].files[0];
    let path = env.dest_path.join(format!("backups/{FULL}/{part}"));
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[20] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    let (job, state) = env.restore(&ClusterRestoreRequest {
        destination: "local".into(),
        backup_id: FULL.into(),
        databases: vec!["shop".into()],
        collections: Vec::new(),
        rename: vec![("shop".into(), "shop3".into())],
    });
    assert_eq!(state, JobState::Failed);
    let error = env.jobs.get(&job).unwrap().error.unwrap();
    assert!(error.contains("does not match"), "{error}");
    assert!(env.db.database("shop3").unwrap().is_none());
    env.db
        .create_database("shop3", &rustegon_catalog::DatabaseOptions::default())
        .unwrap();

    // Offline objects: reserved and invisible, then published.
    let source = env.db.collection("shop", "logs").unwrap().unwrap();
    let plan = [rustegon_engine::embedded::RestoreDatabase {
        target_name: "restored".into(),
        source: env.db.database("shop").unwrap().unwrap(),
        collections: vec![rustegon_engine::embedded::RestoreCollection {
            target_name: "logs".into(),
            source,
            indexes: Vec::new(),
        }],
    }];
    let map = env.db.begin_cluster_restore(&plan).unwrap();
    assert!(env.db.database("restored").unwrap().is_none(), "invisible");
    assert!(
        env.db
            .list_databases()
            .unwrap()
            .iter()
            .all(|d| d.name != "restored")
    );
    let err = env
        .db
        .create_database("restored", &rustegon_catalog::DatabaseOptions::default())
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::AlreadyExists, "the name is reserved");
    // A write outside the restored spans is refused.
    let err = env
        .db
        .restore_writes(&map, &[(vec![0x03, 0, 0, 0, 0, 1, 0, 0, 0, 1, b'D'], None)])
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    env.db.publish_cluster_restore(&map).unwrap();
    assert!(
        env.db.collection("restored", "logs").unwrap().is_some(),
        "published"
    );
}
