// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The manifest of a cluster backup, format 2 (PD-757, DEC-047; backup-restore.md "Cluster backup
//! format v2 and cluster restore" §4).
//!
//! It lives where a node backup's manifest lives (`backups/<id>/manifest.json`). A reader of
//! format 1 only ([`crate::Manifest::from_json`]) meets `format_version: 2` and refuses it with
//! RGN-5007 before parsing anything else, so a cluster backup is never restored as a node image;
//! this reader refuses a format 1 manifest as "not a cluster backup".

use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::{
    error::{BackupError, Result},
    id::BackupId,
    manifest::{FileEntry, HlcTimestamp, SourceInfo, validate_files},
};

/// Format version of cluster manifests.
pub const CLUSTER_MANIFEST_FORMAT_VERSION: u32 = 2;
/// The `kind` of a cluster manifest.
pub const CLUSTER_KIND: &str = "cluster";
/// Relative path of the wrapped backup DEK of an encrypted cluster backup.
pub const DEK_FILE: &str = "keys/dek.wrapped";
/// What a v1 cluster backup never holds (§1), recorded in every manifest.
pub const EXCLUDED: [&str; 7] = [
    "users",
    "roles",
    "settings",
    "jobs",
    "statistics",
    "cdc",
    "pitr",
];

/// The consistency point: the backup holds the scope as read at `timestamp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterConsistency {
    /// T.
    pub timestamp: HlcTimestamp,
}

/// Where the backup sits in its chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Chain {
    /// A full backup.
    Full,
    /// The keys changed in `(from, T]` on top of `previous_id`.
    Incremental {
        /// The full backup the chain starts from.
        base_id: String,
        /// The backup this one continues (the base or an incremental).
        previous_id: String,
        /// T of `previous_id`.
        from: HlcTimestamp,
    },
}

/// The scope as requested.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    /// Every user database.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cluster: bool,
    /// Whole databases.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub databases: Vec<String>,
    /// Single collections, `db.coll`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub collections: Vec<String>,
}

/// How the export files are protected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ClusterEncryption {
    /// Plaintext files.
    Plaintext,
    /// Files encrypted under a backup DEK wrapped by the KEK `kek_id` and stored at `dek`.
    Kek {
        /// The KEK needed to restore.
        kek_id: String,
        /// Path of the wrapped DEK ([`DEK_FILE`]).
        dek: String,
    },
}

/// One collection of the backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionEntry {
    /// Name at T.
    pub name: String,
    /// Collection id in the source cluster.
    pub source_id: u32,
    /// Catalog descriptor at T (its catalog `RDoc`, standard base64).
    pub descriptor: String,
    /// Descriptors of its public indexes at T (index `RDoc`s, standard base64); entries of
    /// any other index id in its span are not restored (a build in progress at T restarts).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub indexes: Vec<String>,
    /// Export files of the span, in key order.
    pub files: Vec<String>,
    /// Entries over all files.
    pub entries: u64,
    /// Deletes among them (incrementals only).
    pub deletes: u64,
}

/// One database of the backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseEntry {
    /// Name at T.
    pub name: String,
    /// Database id in the source cluster.
    pub source_id: u32,
    /// Catalog descriptor at T (catalog `RDoc`, standard base64).
    pub descriptor: String,
    /// Its collections in the scope.
    pub collections: Vec<CollectionEntry>,
}

/// The manifest of a cluster backup (format 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterManifest {
    /// [`CLUSTER_MANIFEST_FORMAT_VERSION`].
    pub format_version: u32,
    /// [`CLUSTER_KIND`].
    pub kind: String,
    /// Backup id.
    pub backup_id: String,
    /// Creation time, RFC 3339 UTC.
    pub created_at: String,
    /// T.
    pub consistency: ClusterConsistency,
    /// Source cluster and the node that ran the job.
    pub source: SourceInfo,
    /// Full or incremental.
    pub chain: Chain,
    /// The requested scope.
    pub scope: Scope,
    /// Encryption.
    pub encryption: ClusterEncryption,
    /// Databases and collections at T, with their files.
    pub databases: Vec<DatabaseEntry>,
    /// Every file, sorted by path.
    pub files: Vec<FileEntry>,
    /// What the backup does not hold ([`EXCLUDED`]).
    pub excluded: Vec<String>,
}

/// `data/<db_id>/<coll_id>-<part 6 digits>.rexp`, the path of a part.
#[must_use]
pub fn part_path(db_id: u32, coll_id: u32, part: u32) -> String {
    format!("data/{db_id}/{coll_id}-{part:06}.rexp")
}

#[derive(Deserialize)]
struct VersionProbe {
    format_version: u64,
}

impl ClusterManifest {
    /// Serialises the manifest (pretty JSON, newline-terminated).
    ///
    /// # Errors
    /// [`BackupError::Internal`] if serialisation fails (it cannot for these types).
    pub fn to_json(&self) -> Result<Vec<u8>> {
        let mut out = serde_json::to_vec_pretty(self)
            .map_err(|e| BackupError::Internal(format!("cluster manifest serialisation: {e}")))?;
        out.push(b'\n');
        Ok(out)
    }

    /// The backup id, validated.
    ///
    /// # Errors
    /// [`BackupError::InvalidArgument`] for an invalid id.
    pub fn id(&self) -> Result<BackupId> {
        BackupId::parse(&self.backup_id)
    }

    /// The decoded bytes of a database or collection `descriptor`.
    ///
    /// # Errors
    /// [`BackupError::Corrupt`] when it is not base64 (never after [`Self::from_json`]).
    pub fn descriptor_bytes(&self, descriptor: &str) -> Result<Vec<u8>> {
        decode_descriptor(descriptor)
            .map_err(|e| BackupError::corrupt(&self.backup_id, crate::MANIFEST_FILE, e))
    }

    /// Parses and validates the cluster manifest of backup `id` (for error messages).
    ///
    /// # Errors
    /// [`BackupError::UnsupportedFormat`] for a newer format; [`BackupError::Corrupt`] for a node
    /// manifest or anything malformed: wrong kind, bad id or paths, a chain whose `from` is not
    /// below T, a collection file that is not a listed `data/<db>/<coll>-<n>.rexp` of that
    /// collection, an unlisted or a missing file, the DEK file missing or present in plaintext,
    /// duplicate source ids, a descriptor that is not base64.
    pub fn from_json(id: &str, bytes: &[u8]) -> Result<Self> {
        let corrupt = |reason: String| BackupError::corrupt(id, crate::MANIFEST_FILE, reason);
        let probe: VersionProbe =
            serde_json::from_slice(bytes).map_err(|e| corrupt(format!("unreadable: {e}")))?;
        if probe.format_version > u64::from(CLUSTER_MANIFEST_FORMAT_VERSION) {
            return Err(BackupError::UnsupportedFormat {
                found: probe.format_version,
                supported: CLUSTER_MANIFEST_FORMAT_VERSION,
            });
        }
        if probe.format_version != u64::from(CLUSTER_MANIFEST_FORMAT_VERSION) {
            return Err(corrupt(format!(
                "format_version {} is not a cluster backup",
                probe.format_version
            )));
        }
        let manifest: Self =
            serde_json::from_slice(bytes).map_err(|e| corrupt(format!("invalid: {e}")))?;
        manifest.validate().map_err(corrupt)?;
        Ok(manifest)
    }

    fn validate(&self) -> std::result::Result<(), String> {
        use std::collections::BTreeSet;
        if self.kind != CLUSTER_KIND {
            return Err(format!("kind {:?}", self.kind));
        }
        BackupId::parse(&self.backup_id).map_err(|e| e.to_string())?;
        validate_files(&self.files)?;
        if let Chain::Incremental {
            base_id,
            previous_id,
            from,
        } = &self.chain
        {
            BackupId::parse(base_id).map_err(|e| e.to_string())?;
            BackupId::parse(previous_id).map_err(|e| e.to_string())?;
            if *from >= self.consistency.timestamp {
                return Err("chain.from is not below the backup's timestamp".into());
            }
        }
        // Every listed file is a collection part or the DEK, each exactly once.
        let mut unclaimed: BTreeSet<&str> = self.files.iter().map(|f| f.path.as_str()).collect();
        if let ClusterEncryption::Kek { dek, .. } = &self.encryption
            && (dek != DEK_FILE || !unclaimed.remove(dek.as_str()))
        {
            return Err(format!("wrapped DEK {dek:?} not listed"));
        }
        let mut db_ids = BTreeSet::new();
        for db in &self.databases {
            if !db_ids.insert(db.source_id) {
                return Err(format!("database id {} listed twice", db.source_id));
            }
            decode_descriptor(&db.descriptor)?;
            let mut coll_ids = BTreeSet::new();
            for coll in &db.collections {
                if !coll_ids.insert(coll.source_id) {
                    return Err(format!("collection id {} listed twice", coll.source_id));
                }
                decode_descriptor(&coll.descriptor)?;
                for index in &coll.indexes {
                    decode_descriptor(index)?;
                }
                for (part, path) in coll.files.iter().enumerate() {
                    let part = u32::try_from(part).map_err(|_| "too many parts".to_owned())?;
                    if *path != part_path(db.source_id, coll.source_id, part) {
                        return Err(format!("collection {:?}: file {path:?}", coll.name));
                    }
                    if !unclaimed.remove(path.as_str()) {
                        return Err(format!("file {path:?} not listed in files"));
                    }
                }
                if coll.deletes > coll.entries {
                    return Err(format!(
                        "collection {:?}: more deletes than entries",
                        coll.name
                    ));
                }
                if coll.deletes > 0 && self.chain == Chain::Full {
                    return Err(format!(
                        "collection {:?}: deletes in a full backup",
                        coll.name
                    ));
                }
            }
        }
        if let Some(stray) = unclaimed.first() {
            return Err(format!("file {stray:?} belongs to no collection"));
        }
        Ok(())
    }
}

fn decode_descriptor(descriptor: &str) -> std::result::Result<Vec<u8>, String> {
    base64::engine::general_purpose::STANDARD
        .decode(descriptor)
        .map_err(|e| format!("descriptor is not base64: {e}"))
}

#[cfg(test)]
mod tests {
    use rustegon_common::ErrorCode;

    use super::*;

    fn file(path: &str) -> FileEntry {
        FileEntry {
            path: path.into(),
            size: 1,
            blake3: "0".repeat(64),
        }
    }

    fn sample() -> ClusterManifest {
        ClusterManifest {
            format_version: CLUSTER_MANIFEST_FORMAT_VERSION,
            kind: CLUSTER_KIND.into(),
            backup_id: "20261214T090000Z-0a1b2c3d".into(),
            created_at: "2026-12-14T09:00:00Z".into(),
            consistency: ClusterConsistency {
                timestamp: HlcTimestamp {
                    wall: 1_797_238_800_000_000_000,
                    logical: 0,
                },
            },
            source: SourceInfo {
                cluster_id: "c".into(),
                node_id: "1".into(),
                server_version: "0.1.0".into(),
            },
            chain: Chain::Incremental {
                base_id: "20261214T080000Z-00000001".into(),
                previous_id: "20261214T080000Z-00000001".into(),
                from: HlcTimestamp {
                    wall: 1_797_235_200_000_000_000,
                    logical: 0,
                },
            },
            scope: Scope {
                databases: vec!["shop".into()],
                ..Scope::default()
            },
            encryption: ClusterEncryption::Kek {
                kek_id: "file:/etc/kek".into(),
                dek: DEK_FILE.into(),
            },
            databases: vec![DatabaseEntry {
                name: "shop".into(),
                source_id: 1,
                descriptor: "AAE=".into(),
                collections: vec![CollectionEntry {
                    name: "orders".into(),
                    source_id: 2,
                    descriptor: "AAI=".into(),
                    indexes: vec!["AAM=".into()],
                    files: vec![part_path(1, 2, 0), part_path(1, 2, 1)],
                    entries: 10,
                    deletes: 3,
                }],
            }],
            files: vec![
                file("data/1/2-000000.rexp"),
                file("data/1/2-000001.rexp"),
                file(DEK_FILE),
            ],
            excluded: EXCLUDED.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    #[test]
    fn pd_757_cluster_manifest_round_trips() {
        let m = sample();
        let back = ClusterManifest::from_json("x", &m.to_json().unwrap()).unwrap();
        assert_eq!(back, m);
        assert_eq!(back.descriptor_bytes("AAE=").unwrap(), vec![0, 1]);
    }

    #[test]
    fn pd_757_versions_and_kinds_are_told_apart() {
        let json = sample().to_json().unwrap();
        // A format 1 reader refuses a cluster manifest as a newer format.
        assert_eq!(
            crate::Manifest::from_json("x", &json).unwrap_err().code(),
            ErrorCode::VersionIncompatible
        );
        let mut value: serde_json::Value = serde_json::from_slice(&json).unwrap();
        value["format_version"] = 3.into();
        let err = ClusterManifest::from_json("x", value.to_string().as_bytes()).unwrap_err();
        assert_eq!(err.code(), ErrorCode::VersionIncompatible);
        value["format_version"] = 1.into();
        let err = ClusterManifest::from_json("x", value.to_string().as_bytes()).unwrap_err();
        assert_eq!(err.code(), ErrorCode::StorageCorruption);
    }

    type Mutation = Box<dyn Fn(&mut ClusterManifest)>;

    #[test]
    fn pd_757_malformed_cluster_manifests_are_corrupt() {
        let cases: Vec<(&str, Mutation)> = vec![
            ("kind", Box::new(|m| m.kind = "node".into())),
            (
                "unlisted part",
                Box::new(|m| {
                    m.files.remove(0);
                }),
            ),
            (
                "stray file",
                Box::new(|m| m.files.insert(0, file("data/9/9-000000.rexp"))),
            ),
            (
                "wrong part path",
                Box::new(|m| m.databases[0].collections[0].files[1] = part_path(1, 2, 5)),
            ),
            (
                "dek not listed",
                Box::new(|m| {
                    m.files.pop();
                }),
            ),
            (
                "plaintext with a dek file",
                Box::new(|m| m.encryption = ClusterEncryption::Plaintext),
            ),
            (
                "from not below T",
                Box::new(|m| {
                    let t = m.consistency.timestamp;
                    if let Chain::Incremental { from, .. } = &mut m.chain {
                        *from = t;
                    }
                }),
            ),
            ("deletes in a full", Box::new(|m| m.chain = Chain::Full)),
            (
                "duplicate collection id",
                Box::new(|m| {
                    let c = m.databases[0].collections[0].clone();
                    m.databases[0]
                        .collections
                        .push(CollectionEntry { files: vec![], ..c });
                }),
            ),
            (
                "bad descriptor",
                Box::new(|m| m.databases[0].descriptor = "!!".into()),
            ),
            ("unsafe path", Box::new(|m| m.files[0].path = "../x".into())),
        ];
        for (what, mutate) in cases {
            let mut m = sample();
            mutate(&mut m);
            let err = ClusterManifest::from_json("x", &m.to_json().unwrap()).unwrap_err();
            assert_eq!(err.code(), ErrorCode::StorageCorruption, "{what}");
        }
    }
}
