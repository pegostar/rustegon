// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Node and cluster backups side by side at one destination (PD-761): list, read and verify a
//! backup without knowing its kind.
//!
//! Both kinds share `backups/<id>/…`, so a reader of format 1 meets a cluster manifest as
//! `UnsupportedFormat { found: 2 }`, and a `.cbck` is invisible to it. Each function here tries
//! the node reader first and falls back to the cluster reader only on those two outcomes
//! (format 2, not found), whose answer is then final: format 2 is always a cluster backup, so
//! the cluster reader's error (corrupt, missing file) says more than the node reader's
//! RGN-5007. Any other node error is the answer; a format 3 manifest keeps RGN-5007.

use rustegon_common::{Error, ErrorCode};

use crate::{
    ArchiveKind, FileEntry,
    cluster::{load_cluster_manifest, verify_cluster_backup},
    cluster_manifest::{Chain, ClusterEncryption, ClusterManifest},
    dest::Destination,
    error::BackupError,
    id::BackupId,
    manifest::{Consistency, Encryption, Manifest, SourceInfo},
    verify::{ListedBackup, VerifyMode, list, load_manifest, verify},
};

/// The manifest of a backup of either kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnyManifest {
    /// A node backup (format 1).
    Node(Manifest),
    /// A cluster backup (format 2).
    Cluster(ClusterManifest),
}

impl AnyManifest {
    /// The backup id.
    #[must_use]
    pub fn backup_id(&self) -> &str {
        match self {
            Self::Node(m) => &m.backup_id,
            Self::Cluster(m) => &m.backup_id,
        }
    }

    /// Every file of the backup, sorted by path.
    #[must_use]
    pub fn files(&self) -> &[FileEntry] {
        match self {
            Self::Node(m) => &m.files,
            Self::Cluster(m) => &m.files,
        }
    }

    /// Total size of the backup's files (bytes).
    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.files().iter().map(|f| f.size).sum()
    }

    /// `"node"` or `"cluster"`.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Node(_) => "node",
            Self::Cluster(_) => crate::cluster_manifest::CLUSTER_KIND,
        }
    }

    /// Manifest format version.
    #[must_use]
    pub fn format_version(&self) -> u32 {
        match self {
            Self::Node(m) => m.format_version,
            Self::Cluster(m) => m.format_version,
        }
    }

    /// Creation time, RFC 3339 UTC.
    #[must_use]
    pub fn created_at(&self) -> &str {
        match self {
            Self::Node(m) => &m.created_at,
            Self::Cluster(m) => &m.created_at,
        }
    }

    /// The consistency point; a cluster backup has only T (the other fields are 0).
    #[must_use]
    pub fn consistency(&self) -> Consistency {
        match self {
            Self::Node(m) => m.consistency,
            Self::Cluster(m) => Consistency {
                timestamp: m.consistency.timestamp,
                applied_index: 0,
                applied_term: 0,
                storage_seqno: 0,
            },
        }
    }

    /// Source cluster and node (for a cluster backup, the node that ran the job).
    #[must_use]
    pub fn source(&self) -> &SourceInfo {
        match self {
            Self::Node(m) => &m.source,
            Self::Cluster(m) => &m.source,
        }
    }

    /// The KEK needed to restore; `None` for a plaintext backup.
    #[must_use]
    pub fn kek_id(&self) -> Option<&str> {
        match self {
            Self::Node(Manifest {
                encryption: Encryption::Kek { kek_id },
                ..
            })
            | Self::Cluster(ClusterManifest {
                encryption: ClusterEncryption::Kek { kek_id, .. },
                ..
            }) => Some(kek_id),
            _ => None,
        }
    }

    /// Cluster backups: `"full"` or `"incremental"` and the backup an incremental continues.
    #[must_use]
    pub fn chain(&self) -> Option<(&'static str, Option<&str>)> {
        match self {
            Self::Node(_) => None,
            Self::Cluster(m) => Some(match &m.chain {
                Chain::Full => ("full", None),
                Chain::Incremental { previous_id, .. } => ("incremental", Some(previous_id)),
            }),
        }
    }

    /// Cluster backups: the databases held, by name; empty for a node backup.
    #[must_use]
    pub fn database_names(&self) -> Vec<String> {
        match self {
            Self::Node(_) => Vec::new(),
            Self::Cluster(m) => m.databases.iter().map(|d| d.name.clone()).collect(),
        }
    }
}

/// The outcome of [`verify_any`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnyVerifyReport {
    /// The verified manifest.
    pub manifest: AnyManifest,
    /// Files checked.
    pub files_checked: usize,
    /// Bytes read and hashed (0 for [`VerifyMode::Shallow`]).
    pub bytes_hashed: u64,
}

/// The complete backups at a destination, both kinds.
#[derive(Debug, Default)]
pub struct AnyListing {
    /// Readable backups, in id order (oldest first).
    pub backups: Vec<AnyManifest>,
    /// Complete backups whose manifest cannot be used: `(id, why)`, in id order.
    pub unreadable: Vec<(BackupId, Error)>,
}

/// Whether a node reader's error may hide a cluster backup.
fn maybe_cluster(e: &BackupError) -> bool {
    matches!(
        e,
        BackupError::UnsupportedFormat { found: 2, .. } | BackupError::BackupNotFound { .. }
    )
}

/// Lists the complete backups of both kinds at `dest`, oldest first.
///
/// # Errors
/// Destination errors (a backup that cannot be read is listed as unreadable instead).
pub fn list_any(dest: &dyn Destination) -> Result<AnyListing, Error> {
    let mut out = AnyListing::default();
    for entry in list(dest)? {
        match entry {
            ListedBackup::Complete(m) => out.backups.push(AnyManifest::Node(m)),
            ListedBackup::Unreadable { id, error } if maybe_cluster(&error) => {
                match load_cluster_manifest(dest, &id) {
                    Ok(m) => out.backups.push(AnyManifest::Cluster(m)),
                    Err(e) if e.code() == ErrorCode::Unavailable => return Err(e),
                    Err(e) => out.unreadable.push((id, e)),
                }
            }
            ListedBackup::Unreadable { id, error } => out.unreadable.push((id, error.into())),
        }
    }
    // `<id>.cbck` at the root; [`load_cluster_manifest`] prefers it over a directory of the
    // same id, which the loop above already reported.
    for name in dest.list_children("")? {
        let Some(id) = ArchiveKind::Cluster.id_of(&name) else {
            continue;
        };
        if out.backups.iter().any(|b| b.backup_id() == id.as_str())
            || out.unreadable.iter().any(|(u, _)| *u == id)
        {
            continue;
        }
        match load_cluster_manifest(dest, &id) {
            Ok(m) => out.backups.push(AnyManifest::Cluster(m)),
            Err(e) if e.code() == ErrorCode::Unavailable => return Err(e),
            Err(e) => out.unreadable.push((id, e)),
        }
    }
    out.backups.sort_by(|a, b| a.backup_id().cmp(b.backup_id()));
    out.unreadable.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Reads the manifest of the complete backup `id` of either kind.
///
/// # Errors
/// RGN-1030 (absent or incomplete), RGN-5002 (corrupt), RGN-5007 (newer format), destination
/// errors.
pub fn load_any_manifest(dest: &dyn Destination, id: &BackupId) -> Result<AnyManifest, Error> {
    match load_manifest(dest, id) {
        Ok(m) => Ok(AnyManifest::Node(m)),
        Err(e) if maybe_cluster(&e) => load_cluster_manifest(dest, id).map(AnyManifest::Cluster),
        Err(e) => Err(e.into()),
    }
}

/// Verifies backup `id` of either kind (presence and sizes; with [`VerifyMode::Deep`] also
/// BLAKE3).
///
/// # Errors
/// As [`load_any_manifest`]; RGN-5002 for a missing, truncated or changed file.
pub fn verify_any(
    dest: &dyn Destination,
    id: &BackupId,
    mode: VerifyMode,
) -> Result<AnyVerifyReport, Error> {
    match verify(dest, id, mode) {
        Ok(r) => Ok(AnyVerifyReport {
            manifest: AnyManifest::Node(r.manifest),
            files_checked: r.files_checked,
            bytes_hashed: r.bytes_hashed,
        }),
        Err(e) if maybe_cluster(&e) => {
            let deep = mode == VerifyMode::Deep;
            let m = verify_cluster_backup(dest, id, deep)?;
            let manifest = AnyManifest::Cluster(m);
            Ok(AnyVerifyReport {
                files_checked: manifest.files().len(),
                bytes_hashed: if deep { manifest.total_bytes() } else { 0 },
                manifest,
            })
        }
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pd_761_only_format_2_and_absence_fall_back_to_the_cluster_reader() {
        assert!(maybe_cluster(&BackupError::UnsupportedFormat {
            found: 2,
            supported: 1
        }));
        assert!(!maybe_cluster(&BackupError::UnsupportedFormat {
            found: 3,
            supported: 1
        }));
        assert!(maybe_cluster(&BackupError::BackupNotFound {
            id: "x".into(),
            destination: "d".into()
        }));
        assert!(!maybe_cluster(&BackupError::corrupt(
            "x",
            "manifest.json",
            "bad"
        )));
    }
}
