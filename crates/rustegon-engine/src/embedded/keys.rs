// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Encryption at rest of the embedded store (storage-engine.md §2, §7, §9; security.md §6;
//! FR-EAR-001/002, PD-057).
//!
//! Two DEK registries under `<root>/keys/`, both wrapped by the same KEK:
//! - `keys/registry.enc` for the LSM (`lsm/`: SSTs and MANIFESTs, numbered by LSM file
//!   numbers);
//! - `keys/raft-log/registry.enc` for the Raft log store (`raft-log/`: segments, numbered by
//!   segment ids);
//! - `keys/import/registry.enc` for the bulk import's staging and sideloaded SSTs (`import/`,
//!   `sideload/`: numbered by random ids carried in their file names, FR-BLK-002,
//!   `embedded/import.rs`); their DEKs are forgotten when the files are deleted.
//!
//! They are separate because the two number spaces overlap and each owner drops the DEKs of
//! numbers it does not know (the LSM forgets every registered number without a live file), so a
//! shared registry would let one side shred the other's keys.
//!
//! Open rules (recovery step "unwrap KEK / load DEK registry", §9):
//! - with a KEK: each registry is opened, or created when absent: a new store, or a plaintext
//!   store switching to encryption at this reopen (its plaintext files stay readable and are
//!   admitted once, storage-engine.md §7); a registry under another KEK, or a KEK that cannot
//!   unwrap it, is `RGN-4006`;
//! - without a KEK: a store that has either registry is encrypted, and opening it is
//!   `RGN-4006` (refused before any file is read, so the error names the cause).

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use rustegon_common::{Error, ErrorCode};
use rustegon_sim_api::{FileSystem, Rng};
use rustegon_storage::encryption::{FileKekProvider, KekProvider, KeyManager, ring};

/// Key directory under the store root (storage-engine.md §2).
pub(super) const KEYS_DIR: &str = "keys";
/// The log store's registry directory, under [`KEYS_DIR`].
pub(super) const LOG_KEYS_DIR: &str = "raft-log";
/// The bulk import files' registry directory, under [`KEYS_DIR`].
pub(super) const IMPORT_KEYS_DIR: &str = "import";

/// The store's key managers.
#[derive(Clone)]
pub(super) struct StoreKeys {
    pub(super) lsm: Arc<KeyManager>,
    pub(super) log: Arc<KeyManager>,
    pub(super) import: Arc<KeyManager>,
    /// The provider the three share (a `KeyRing` in `rustegond`).
    pub(super) kek: Arc<dyn KekProvider>,
    /// `keys/`, where the KEK chain lives.
    pub(super) dir: PathBuf,
    fs: Arc<dyn FileSystem>,
    rng: Arc<dyn Rng>,
}

/// Opens (or creates) the store's key managers under `kek`, or checks that a store opened
/// without a KEK is not encrypted (module docs).
pub(super) fn open_store_keys(
    fs: &Arc<dyn FileSystem>,
    root: &Path,
    kek: Option<Arc<dyn KekProvider>>,
    rng: &Arc<dyn Rng>,
) -> Result<Option<StoreKeys>, Error> {
    let lsm_dir = root.join(KEYS_DIR);
    let log_dir = lsm_dir.join(LOG_KEYS_DIR);
    let Some(kek) = kek else {
        if KeyManager::exists(fs.as_ref(), &lsm_dir)? || KeyManager::exists(fs.as_ref(), &log_dir)?
        {
            return Err(Error::new(
                ErrorCode::KeyUnavailable,
                format!(
                    "the store in {} is encrypted at rest (DEK registry in {}) but no \
                     key-encryption key is configured; set storage.encryption = aes-256-gcm with \
                     its key provider",
                    root.display(),
                    lsm_dir.display()
                ),
            ));
        }
        return Ok(None);
    };
    // PD-763: the older KEKs a rotation sealed under the configured one, so registries still
    // under them open (and a rotation cut by a crash completes below).
    if let Some(ring) = kek.key_ring() {
        ring::read_chain(fs.as_ref(), &lsm_dir, ring)?;
    }
    let lsm =
        KeyManager::open_or_create(Arc::clone(fs), &lsm_dir, Arc::clone(&kek), Arc::clone(rng))?;
    let log =
        KeyManager::open_or_create(Arc::clone(fs), &log_dir, Arc::clone(&kek), Arc::clone(rng))?;
    let import = KeyManager::open_or_create(
        Arc::clone(fs),
        &lsm_dir.join(IMPORT_KEYS_DIR),
        Arc::clone(&kek),
        Arc::clone(rng),
    )?;
    let keys = StoreKeys {
        lsm: Arc::new(lsm),
        log: Arc::new(log),
        import: Arc::new(import),
        kek,
        dir: lsm_dir,
        fs: Arc::clone(fs),
        rng: Arc::clone(rng),
    };
    for km in keys.managers() {
        if km.is_stale() {
            tracing::warn!(kek_id = %keys.kek.key_id(), "completing an interrupted KEK rotation");
            km.rotate()?;
        }
    }
    Ok(Some(keys))
}

impl std::fmt::Debug for StoreKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreKeys")
            .field("lsm", &self.lsm)
            .field("log", &self.log)
            .field("import", &self.import)
            .field("kek", &self.kek.key_id())
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

impl StoreKeys {
    fn managers(&self) -> [&Arc<KeyManager>; 3] {
        [&self.lsm, &self.log, &self.import]
    }

    /// Makes `next` the active KEK of the store's [`ring::KeyRing`] and rewraps every DEK
    /// registry under it (security.md §6.2, PD-763): chain first, then the switch, then the
    /// registries, so a crash at any point leaves a store that opens with `next` alone.
    /// Returns whether the active KEK changed.
    ///
    /// # Errors
    /// `RGN-1001` when the store's KEK is not a key ring; `RGN-4006` / I/O errors from the
    /// chain or a registry rewrite (the store stays readable under the old or the new KEK).
    pub(super) fn rotate(&self, next: Arc<FileKekProvider>) -> Result<bool, Error> {
        let Some(ring) = self.kek.key_ring() else {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "this store's key-encryption key cannot be rotated online (not a key ring)",
            ));
        };
        let changed = ring.key_id() != next.key_id();
        if changed {
            // The chain the ring will have once `next` is active, written before the switch.
            let staged = ring::KeyRing::new(Arc::clone(&next));
            for member in ring.members() {
                staged.add(member)?;
            }
            ring::write_chain(self.fs.as_ref(), &self.dir, &staged, self.rng.as_ref())?;
            ring.activate(next)?;
        }
        for km in self.managers() {
            km.rotate()?;
        }
        Ok(changed)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::path::PathBuf;

    use rustegon_catalog::DatabaseOptions;
    use rustegon_doc::{Document, Value};
    use rustegon_sim_api::{OsRng, StdFileSystem, SystemClock};
    use rustegon_storage::{
        EngineOptions,
        encryption::{FileKekProvider, SecretKey},
    };

    use super::*;
    use crate::embedded::{EmbeddedDb, ID};

    fn kek(byte: u8) -> Arc<dyn KekProvider> {
        Arc::new(FileKekProvider::from_key(SecretKey::from_bytes([byte; 32])))
    }

    fn open(root: &Path, kek: Option<Arc<dyn KekProvider>>) -> Result<EmbeddedDb, Error> {
        // Small memtables: the canaries reach SSTs through rotations, not only the log.
        let options = EngineOptions {
            memtable_size: 16 << 10,
            ..EngineOptions::default()
        };
        EmbeddedDb::open_with_kek(
            Arc::new(StdFileSystem),
            root,
            Arc::new(SystemClock::new()),
            Arc::new(OsRng),
            options,
            kek,
        )
    }

    fn canary(i: usize) -> String {
        format!("EAR-ENGINE-CANARY-{i:05}")
    }

    fn insert(db: &EmbeddedDb, range: std::ops::Range<usize>) {
        for i in range {
            let doc = Document::try_from_fields(vec![
                (ID.to_owned(), Value::Int64(i64::try_from(i).unwrap())),
                ("secret".to_owned(), Value::String(canary(i))),
            ])
            .unwrap();
            db.insert("shop", "orders", &doc).unwrap();
        }
    }

    fn files(dir: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                out.extend(files(&p));
            } else {
                out.push(p);
            }
        }
        out
    }

    /// Canaries of `range` found in any file under `dir` (one pass per file: every occurrence of
    /// the common prefix is decoded to its number).
    fn on_disk(dir: &Path, range: std::ops::Range<usize>) -> Vec<usize> {
        const PREFIX: &[u8] = b"EAR-ENGINE-CANARY-";
        let mut found = std::collections::BTreeSet::new();
        for path in files(dir) {
            // The store lock holds no data, and Windows locks are mandatory: unreadable while
            // the store is open (embedded/lock.rs).
            if path
                .file_name()
                .is_some_and(|n| n == crate::embedded::LOCK_FILE)
            {
                continue;
            }
            let bytes = std::fs::read(path).unwrap();
            for (at, _) in bytes
                .windows(PREFIX.len())
                .enumerate()
                .filter(|(_, w)| *w == PREFIX)
            {
                let digits = bytes.get(at + PREFIX.len()..at + PREFIX.len() + 5);
                if let Some(n) = digits
                    .and_then(|d| std::str::from_utf8(d).ok())
                    .and_then(|d| d.parse::<usize>().ok())
                {
                    found.insert(n);
                }
            }
        }
        range.filter(|i| found.contains(i)).collect()
    }

    fn secret_of(db: &EmbeddedDb, i: usize) -> Option<Value> {
        db.get("shop", "orders", &Value::Int64(i64::try_from(i).unwrap()))
            .unwrap()
            .and_then(|d| d.get("secret").cloned())
    }

    /// TC-EAR-001 (engine part, PD-057): documents written to an encrypted store are in no file
    /// (LSM SSTs and MANIFEST, Raft log segments, registries), before and after a flush, and
    /// read back after a reopen; the plaintext control run finds them.
    #[test]
    fn tc_ear_001_encrypted_embedded_store_holds_no_plaintext_document() {
        const N: usize = 300;
        let control = tempfile::tempdir().unwrap();
        let db = open(control.path(), None).unwrap();
        db.create_database("shop", &DatabaseOptions::default())
            .unwrap();
        insert(&db, 0..N);
        drop(db);
        assert_eq!(
            on_disk(control.path(), 0..N).len(),
            N,
            "control sees the canaries"
        );

        let dir = tempfile::tempdir().unwrap();
        let db = open(dir.path(), Some(kek(1))).unwrap();
        assert!(db.is_encrypted());
        db.create_database("shop", &DatabaseOptions::default())
            .unwrap();
        insert(&db, 0..N);
        assert_eq!(
            on_disk(dir.path(), 0..N),
            Vec::<usize>::new(),
            "log + rotated SSTs"
        );
        db.flush().unwrap();
        assert_eq!(db.plaintext_sst_count(), Some(0));
        drop(db);
        assert_eq!(
            on_disk(dir.path(), 0..N),
            Vec::<usize>::new(),
            "after flush"
        );
        assert!(dir.path().join("keys/registry.enc").exists());
        assert!(dir.path().join("keys/raft-log/registry.enc").exists());

        let db = open(dir.path(), Some(kek(1))).unwrap();
        assert_eq!(secret_of(&db, 7), Some(Value::String(canary(7))));
        assert_eq!(secret_of(&db, N - 1), Some(Value::String(canary(N - 1))));
    }

    /// TC-EAR-003 (engine part): an encrypted store opened without a KEK or under another KEK
    /// is refused with `RGN-4006`, and the message carries no key material.
    #[test]
    fn tc_ear_003_encrypted_embedded_store_refuses_a_missing_or_wrong_kek() {
        let dir = tempfile::tempdir().unwrap();
        let db = open(dir.path(), Some(kek(1))).unwrap();
        db.create_database("shop", &DatabaseOptions::default())
            .unwrap();
        insert(&db, 0..10);
        drop(db);
        let err = open(dir.path(), None).err().unwrap();
        assert_eq!(err.code(), ErrorCode::KeyUnavailable, "{err}");
        assert!(err.message().contains("encrypted at rest"), "{err}");
        let err = open(dir.path(), Some(kek(2))).err().unwrap();
        assert_eq!(err.code(), ErrorCode::KeyUnavailable, "{err}");
        // Still readable with the right key: the refused opens changed nothing.
        let db = open(dir.path(), Some(kek(1))).unwrap();
        assert_eq!(secret_of(&db, 3), Some(Value::String(canary(3))));
    }

    /// TC-EAR-004 (engine part, storage-engine.md §7): a plaintext store switches to
    /// encryption at a reopen. Old data stays readable (and, until compaction rewrites it, in
    /// plaintext SSTs, which `plaintext_sst_count` reports); new data is encrypted; the store
    /// can no longer be opened without the key.
    #[test]
    fn tc_ear_004_plaintext_embedded_store_switches_to_encryption_at_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let db = open(dir.path(), None).unwrap();
        assert!(!db.is_encrypted());
        assert_eq!(db.plaintext_sst_count(), None);
        db.create_database("shop", &DatabaseOptions::default())
            .unwrap();
        insert(&db, 0..150);
        db.flush().unwrap();
        drop(db);

        let db = open(dir.path(), Some(kek(1))).unwrap();
        assert_eq!(secret_of(&db, 42), Some(Value::String(canary(42))));
        assert!(
            db.plaintext_sst_count().unwrap() > 0,
            "pre-switch SSTs are reported"
        );
        insert(&db, 150..300);
        db.flush().unwrap();
        drop(db);
        assert_eq!(on_disk(dir.path(), 150..300), Vec::<usize>::new());
        assert!(
            !on_disk(dir.path(), 0..150).is_empty(),
            "documented residual"
        );

        let err = open(dir.path(), None).err().unwrap();
        assert_eq!(err.code(), ErrorCode::KeyUnavailable);
        let db = open(dir.path(), Some(kek(1))).unwrap();
        assert_eq!(secret_of(&db, 7), Some(Value::String(canary(7))));
        assert_eq!(secret_of(&db, 277), Some(Value::String(canary(277))));
    }

    /// TC-EAR-006 / AC-EAR-003 (engine part, PD-763): the KEK rotates while a writer runs;
    /// every document reads back, no data file present before the rotation changed a byte, and
    /// the store then opens with the new KEK alone (no ring, no chain needed) but not with the
    /// old one.
    #[test]
    fn tc_ear_006_kek_rotates_online_without_rewriting_data() {
        use rustegon_storage::encryption::{FileKekProvider, ring::KeyRing};

        let local = |b: u8| Arc::new(FileKekProvider::from_key(SecretKey::from_bytes([b; 32])));
        let dir = tempfile::tempdir().unwrap();
        let ring = Arc::new(KeyRing::new(local(1)));
        let db = Arc::new(open(dir.path(), Some(ring.clone())).unwrap());
        db.create_database("shop", &DatabaseOptions::default())
            .unwrap();
        insert(&db, 0..300);
        db.flush().unwrap();
        // Data files that exist before the rotation (SSTs, log segments), with their bytes.
        let data_files = |root: &Path| -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
            files(root)
                .into_iter()
                .filter(|p| p.extension().is_some_and(|e| e == "sst" || e == "rlog"))
                .map(|p| {
                    let bytes = std::fs::read(&p).unwrap();
                    (p, bytes)
                })
                .collect()
        };
        let before = data_files(dir.path());
        let is_sst = |p: &Path| p.extension().is_some_and(|e| e == "sst");
        assert!(before.keys().any(|p| is_sst(p)), "SSTs to keep unchanged");

        let writer = {
            let db = Arc::clone(&db);
            std::thread::spawn(move || insert(&db, 300..600))
        };
        assert!(db.rotate_kek(local(2)).unwrap());
        assert!(!db.rotate_kek(local(2)).unwrap(), "already active");
        writer.join().unwrap();
        assert_eq!(ring.key_id(), local(2).key_id());
        for i in [0, 150, 299, 300, 599] {
            assert_eq!(secret_of(&db, i), Some(Value::String(canary(i))), "{i}");
        }
        let after = data_files(dir.path());
        // Without this a compaction that replaced every SST would leave nothing to compare.
        assert!(
            before.keys().any(|p| is_sst(p) && after.contains_key(p)),
            "an SST from before the rotation is still there"
        );
        for (path, bytes) in &before {
            if let Some(now) = after.get(path) {
                // SSTs are immutable; the active log segment only grows at its end.
                assert!(
                    now.starts_with(bytes),
                    "{} was rewritten, not appended to",
                    path.display()
                );
                if is_sst(path) {
                    assert_eq!(now.len(), bytes.len(), "{}", path.display());
                }
            }
        }
        drop(db);

        let reopened = open(dir.path(), Some(local(2))).unwrap();
        for i in [0, 299, 599] {
            assert_eq!(
                secret_of(&reopened, i),
                Some(Value::String(canary(i))),
                "{i}"
            );
        }
        drop(reopened);
        let err = open(dir.path(), Some(local(1))).unwrap_err();
        assert_eq!(err.code(), ErrorCode::KeyUnavailable, "{err}");
        // The plain provider cannot rotate online.
        let plain = open(dir.path(), Some(local(2))).unwrap();
        assert_eq!(
            plain.rotate_kek(local(3)).unwrap_err().code(),
            ErrorCode::InvalidArgument
        );
    }
}
