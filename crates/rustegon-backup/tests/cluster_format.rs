// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Cluster backup format v2 (PD-757, DEC-047; backup-restore.md "Cluster backup format v2 and
//! cluster restore" §2–§4; FR-BKP-001, AC-BKP-001):
//! - the format fixtures `fixtures/formats/{rexp/1, backup-manifest/2, cbck/1}/` stay readable and
//!   are reproduced byte for byte (implementation-rules.md §6); `RGN_FIXTURES_BLESS=1` rewrites
//!   them;
//! - a `.cbck` holds `backups/<id>/…` (`COMPLETE` last) and reads back like a directory backup,
//!   its parts decoding to the exported entries;
//! - a `.cbck` is never taken for a node backup, under its own name or renamed `.nbck`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use rustegon_backup::{
    ArchiveBuilder, ArchiveKind, BackupId, BakDestination, Chain, ClusterEncryption,
    ClusterManifest, CollectionEntry, DatabaseEntry, Destination, FileEntry, HlcTimestamp,
    ListedBackup, LocalDestination, ObjectReader, RexpWriter, Scope, SourceInfo,
    cluster_manifest::{
        CLUSTER_KIND, CLUSTER_MANIFEST_FORMAT_VERSION, ClusterConsistency, DEK_FILE, EXCLUDED,
        part_path,
    },
    list, rexp,
};
use rustegon_sim::SimFileSystem;
use rustegon_sim_api::{FileSystem, OpenMode};
use rustegon_storage::encryption::SecretKey;

const DEST: &str = "/dest";
const ID: &str = "20261214T090000Z-0c0c0c0c";
/// `0x03 tenant db_id=1 coll_id=2` and the next collection's prefix.
const SPAN_START: &[u8] = b"\x03\x00\x00\x00\x00\x01\x00\x00\x00\x02";
const SPAN_END: &[u8] = b"\x03\x00\x00\x00\x00\x01\x00\x00\x00\x03";

type Entries = Vec<(Vec<u8>, Option<Vec<u8>>)>;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/formats")
}

/// Byte-for-byte comparison with a fixture (bless with `RGN_FIXTURES_BLESS=1`).
fn assert_fixture(rel: &str, written: &[u8]) -> Vec<u8> {
    let path = fixtures().join(rel);
    if std::env::var("RGN_FIXTURES_BLESS").as_deref() == Ok("1") {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, written).unwrap();
    }
    let fixture = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert!(written == fixture, "the writer of {rel} changed its output");
    fixture
}

fn dek() -> SecretKey {
    SecretKey::from_bytes([0x42; 32])
}

fn key(suffix: &[u8]) -> Vec<u8> {
    let mut k = SPAN_START.to_vec();
    k.extend_from_slice(suffix);
    k
}

/// A document, its counter and an index entry of collection 1.2 (synthetic bytes).
fn full_entries() -> Entries {
    vec![
        (key(b"D\x20a\x00\x01"), Some(b"doc a".to_vec())),
        (
            key(b"D\x20a\x00\x01C\x20hits\x00\x01"),
            Some(7i64.to_be_bytes().to_vec()),
        ),
        (
            key(b"I\x00\x00\x00\x01\x20x\x00\x01\x20a\x00\x01"),
            Some(Vec::new()),
        ),
    ]
}

fn write_rexp(
    file_number: u64,
    dek: Option<&SecretKey>,
    incremental: bool,
    entries: &Entries,
) -> Vec<u8> {
    let mut w = RexpWriter::new(file_number, dek, incremental).unwrap();
    for (k, v) in entries {
        w.push(k, v.as_deref()).unwrap();
    }
    w.finish().unwrap().0
}

fn decoded(bytes: &[u8], dek: Option<&SecretKey>) -> (bool, u64, Entries) {
    let file = rexp::decode(bytes, dek, SPAN_START, SPAN_END, ID, "part").unwrap();
    let entries = file.entries.into_iter().map(|e| (e.key, e.value)).collect();
    (file.incremental, file.file_number, entries)
}

fn manifest(part: &[u8]) -> ClusterManifest {
    ClusterManifest {
        format_version: CLUSTER_MANIFEST_FORMAT_VERSION,
        kind: CLUSTER_KIND.into(),
        backup_id: ID.into(),
        created_at: "2026-12-14T09:00:00Z".into(),
        consistency: ClusterConsistency {
            timestamp: HlcTimestamp {
                wall: 1_797_238_800_000_000_000,
                logical: 2,
            },
        },
        source: SourceInfo {
            cluster_id: "c-fixture".into(),
            node_id: "2".into(),
            server_version: "0.1.0".into(),
        },
        chain: Chain::Full,
        scope: Scope {
            databases: vec!["shop".into()],
            ..Scope::default()
        },
        encryption: ClusterEncryption::Kek {
            kek_id: "file:/kek".into(),
            dek: DEK_FILE.into(),
        },
        databases: vec![DatabaseEntry {
            name: "shop".into(),
            source_id: 1,
            descriptor: "AQID".into(),
            collections: vec![CollectionEntry {
                name: "orders".into(),
                source_id: 2,
                descriptor: "BAUG".into(),
                indexes: Vec::new(),
                files: vec![part_path(1, 2, 0)],
                entries: 3,
                deletes: 0,
            }],
        }],
        files: vec![
            FileEntry {
                path: part_path(1, 2, 0),
                size: part.len() as u64,
                blake3: blake3::hash(part).to_hex().to_string(),
            },
            FileEntry {
                path: DEK_FILE.into(),
                size: 4,
                blake3: blake3::hash(b"wrap").to_hex().to_string(),
            },
        ],
        excluded: EXCLUDED.iter().map(|s| (*s).to_owned()).collect(),
    }
}

/// PD-757: `rexp` v1 (plaintext full, encrypted incremental) and manifest format 2 fixtures.
#[test]
fn pd_757_rexp_and_manifest_v2_fixtures_are_readable_and_reproduced() {
    let full = assert_fixture(
        "rexp/1/full-plain.rexp",
        &write_rexp(1, None, false, &full_entries()),
    );
    let mut changes = full_entries();
    changes[1].1 = None;
    let incremental = assert_fixture(
        "rexp/1/incremental-encrypted.rexp",
        &write_rexp(2, Some(&dek()), true, &changes),
    );
    assert_eq!(decoded(&full, None), (false, 1, full_entries()));
    assert_eq!(decoded(&incremental, Some(&dek())), (true, 2, changes));

    let json = manifest(&full).to_json().unwrap();
    let fixture = assert_fixture("backup-manifest/2/manifest.json", &json);
    assert_eq!(
        ClusterManifest::from_json(ID, &fixture).unwrap(),
        manifest(&full)
    );
}

fn read_all(reader: &dyn ObjectReader) -> Vec<u8> {
    let mut buf = vec![0u8; usize::try_from(reader.size()).unwrap()];
    reader.read_exact_at(&mut buf, 0).unwrap();
    buf
}

fn read_entry(archive: &BakDestination, rel: &str) -> Vec<u8> {
    read_all(
        archive
            .open(&format!("backups/{ID}/{rel}"))
            .unwrap()
            .as_ref(),
    )
}

/// PD-757 / DEC-047 (5): `.cbck` written, read back, fixture reproduced, never a node backup.
#[test]
fn pd_757_cbck_reads_back_reproduces_its_fixture_and_is_not_a_node_backup() {
    let fs = SimFileSystem::new();
    let dest = LocalDestination::open(Arc::new(fs.clone()), DEST).unwrap();
    let id = BackupId::parse(ID).unwrap();
    let part = write_rexp(1, Some(&dek()), false, &full_entries());
    let manifest_json = manifest(&part).to_json().unwrap();
    let complete = format!("blake3:{}\n", blake3::hash(&manifest_json).to_hex());
    let mut builder =
        ArchiveBuilder::new(&fs, Path::new("/spool/c"), ArchiveKind::Cluster, id.clone()).unwrap();
    // Archive order as for every backup: the files, then `manifest.json`, `COMPLETE` last.
    builder.add_bytes(&part_path(1, 2, 0), &part).unwrap();
    builder.add_bytes(DEK_FILE, b"wrap").unwrap();
    builder.add_bytes("manifest.json", &manifest_json).unwrap();
    builder.add_bytes("COMPLETE", complete.as_bytes()).unwrap();
    builder.store(&dest, 1_797_238_800).unwrap();
    assert!(fs.read_dir(Path::new("/spool/c")).is_err(), "spool removed");

    let key = ArchiveKind::Cluster.key(&id);
    assert_eq!(key, format!("{ID}.cbck"));
    let stored = {
        let f = fs
            .open(&Path::new(DEST).join(&key), OpenMode::Read)
            .unwrap();
        let mut b = vec![0u8; usize::try_from(f.size().unwrap()).unwrap()];
        f.read_exact_at(&mut b, 0).unwrap();
        b
    };
    assert_fixture(&format!("cbck/1/{ID}.cbck"), &stored);

    let archive = BakDestination::open(&dest, &key).unwrap();
    assert_eq!(archive.kind(), ArchiveKind::Cluster);
    let m = ClusterManifest::from_json(ID, &read_entry(&archive, "manifest.json")).unwrap();
    for f in &m.files {
        let bytes = read_entry(&archive, &f.path);
        assert_eq!(
            blake3::hash(&bytes).to_hex().to_string(),
            f.blake3,
            "{}",
            f.path
        );
    }
    let back = read_entry(&archive, &part_path(1, 2, 0));
    assert_eq!(decoded(&back, Some(&dek())), (false, 1, full_entries()));

    // Not a node backup: the node listing skips `.cbck`, and a `.cbck` renamed `.nbck` is
    // reported unreadable instead of being taken for a node image.
    assert!(list(&dest).unwrap().is_empty());
    let mut renamed = fs
        .open(
            &Path::new(DEST).join(ArchiveKind::Node.key(&id)),
            OpenMode::Truncate,
        )
        .unwrap();
    renamed.append(&stored).unwrap();
    renamed.sync_data().unwrap();
    assert!(matches!(
        list(&dest).unwrap().as_slice(),
        [ListedBackup::Unreadable { .. }]
    ));
}
