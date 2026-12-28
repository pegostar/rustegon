// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The node's side of the cluster version (FR-OPS-004, PD-777; database-engine.md §8.1): the
//! local marker `<data_dir>/cluster-version`, and the task that publishes the version this
//! binary runs, follows the cluster version and finalizes an upgrade automatically.
//!
//! The marker is the last cluster version this node saw, read before the store opens so that a
//! binary the cluster has left behind (or one too far ahead) starts nothing and writes
//! nothing. It is only a fast, offline check: the authority is the node version transaction
//! ([`rustegon_engine::EmbeddedDb::publish_node_version`]), which a node with a stale marker
//! fails, and then stops.

use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use rustegon_cluster::version::Version;
use rustegon_common::{Error, ErrorCode, Result};
use rustegon_engine::EmbeddedDb;
use rustegon_sim_api::{Clock, FileSystem, OpenMode};

/// The marker's file name under the data directory.
pub const MARKER_FILE: &str = "cluster-version";
/// Longest marker accepted: two `u16` fields, a dot and a line ending.
const MAX_MARKER_LEN: u64 = 16;
/// Pause after a version transaction that range 1 could not serve yet.
const RETRY: Duration = Duration::from_secs(1);
/// The same while the cluster version is below this binary's (an upgrade not finalized).
const PENDING: Duration = Duration::from_secs(5);
/// How often a node reads the cluster version again and considers the automatic finalization.
const RECHECK: Duration = Duration::from_secs(60);

fn io_error(path: &Path, e: &io::Error) -> Error {
    Error::new(ErrorCode::Internal, format!("{}: {e}", path.display()))
}

/// The marker's version, `None` when the node has none yet. Blocking.
///
/// # Errors
/// I/O errors (`RGN-5001`); `RGN-1001` for a marker that is not `major.minor` (never guessed:
/// the operator checks the data directory).
pub fn read_marker(fs: &dyn FileSystem, data_dir: &Path) -> Result<Option<Version>> {
    let path = data_dir.join(MARKER_FILE);
    let file = match fs.open(&path, OpenMode::Read) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_error(&path, &e)),
    };
    let size = file.size().map_err(|e| io_error(&path, &e))?;
    let malformed = || {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("{}: expected one line `major.minor`", path.display()),
        )
    };
    if size > MAX_MARKER_LEN {
        return Err(malformed());
    }
    let mut raw = vec![0u8; usize::try_from(size).map_err(|_| malformed())?];
    file.read_exact_at(&mut raw, 0)
        .map_err(|e| io_error(&path, &e))?;
    let text = std::str::from_utf8(&raw).map_err(|_| malformed())?;
    // Exactly two fields: `Version::parse` alone would also take `0.3.9`.
    if text.trim().split('.').count() != 2 {
        return Err(malformed());
    }
    Version::parse(text).map(Some).map_err(|_| malformed())
}

/// Replaces the marker with `version` (temporary file, then rename). Blocking.
///
/// # Errors
/// I/O errors (`RGN-5001`).
pub fn write_marker(fs: &dyn FileSystem, data_dir: &Path, version: Version) -> Result<()> {
    let path = data_dir.join(MARKER_FILE);
    let temp = data_dir.join(format!("{MARKER_FILE}.tmp"));
    let mut file = fs
        .open(&temp, OpenMode::Truncate)
        .map_err(|e| io_error(&temp, &e))?;
    file.append(format!("{version}\n").as_bytes())
        .and_then(|()| file.sync_data())
        .map_err(|e| io_error(&temp, &e))?;
    drop(file);
    fs.rename(&temp, &path).map_err(|e| io_error(&path, &e))?;
    fs.sync_dir(data_dir).map_err(|e| io_error(data_dir, &e))
}

/// Refuses a `binary` that may not serve the cluster version of the marker; a data directory
/// without a marker passes (a new node, or one from before the marker). Blocking; writes
/// nothing.
///
/// # Errors
/// `RGN-5007` naming both versions; the errors of [`read_marker`].
pub fn check_marker(fs: &dyn FileSystem, data_dir: &Path, binary: Version) -> Result<()> {
    match read_marker(fs, data_dir)? {
        Some(cluster) => binary.check_serves(cluster),
        None => Ok(()),
    }
}

/// What the version task of one serving period needs ([`Watch::run`]).
pub struct Watch {
    /// The node's file system.
    pub fs: Arc<dyn FileSystem>,
    /// The data directory (the marker's).
    pub data_dir: PathBuf,
    /// This node.
    pub node_id: u64,
    /// The version this binary runs (`upgrade.dev_binary_version` in tests).
    pub binary: Version,
    /// `upgrade.auto_finalize_after_secs`; `None`: finalize by hand only.
    pub auto_finalize_after: Option<Duration>,
}

impl Watch {
    /// Records `cluster` in the marker unless it already says so. Blocking.
    ///
    /// # Errors
    /// As [`read_marker`] and [`write_marker`].
    pub fn note(&self, cluster: Version) -> Result<()> {
        if read_marker(self.fs.as_ref(), &self.data_dir)? == Some(cluster) {
            return Ok(());
        }
        write_marker(self.fs.as_ref(), &self.data_dir, cluster)
    }

    /// One round: publishes this node's version (a no-op once written), records the cluster
    /// version in the marker and finalizes the upgrade when every member has run this binary
    /// for `auto_finalize_after`. Blocking.
    ///
    /// # Errors
    /// `RGN-5007` when this binary may not serve the cluster (fatal: the node stops); anything
    /// else is tried again at the next round.
    pub fn round(&self, engine: &EmbeddedDb) -> Result<Version> {
        let mut cluster = engine.publish_node_version(self.node_id, self.binary)?;
        if let Some(after) = self.auto_finalize_after
            && cluster < self.binary
        {
            let read = engine.cluster_versions()?;
            let now = engine.hlc_now().wall;
            let after = u64::try_from(after.as_nanos()).unwrap_or(u64::MAX);
            // Every member on this binary, the last one for at least `after`.
            let ripe = read.members.iter().all(|&id| {
                read.nodes.iter().any(|n| {
                    n.node_id == id
                        && n.version == self.binary
                        && now.saturating_sub(n.since_wall_ns) >= after
                })
            });
            if ripe {
                cluster = engine.finalize_cluster_version(self.binary)?;
                tracing::info!(version = %cluster, "cluster version finalized automatically");
            }
        }
        self.note(cluster)?;
        Ok(cluster)
    }

    /// Runs the rounds until this binary is refused, and returns the refusal: the reason of
    /// the fatal shutdown that follows (`node::serve`). Never completes otherwise.
    pub async fn run(self, engine: Arc<EmbeddedDb>, clock: Arc<dyn Clock>) -> String {
        let watch = Arc::new(self);
        loop {
            let (w, e) = (Arc::clone(&watch), Arc::clone(&engine));
            let pause = match tokio::task::spawn_blocking(move || w.round(&e)).await {
                // An upgrade waiting for its finalization is looked at more often.
                Ok(Ok(cluster)) if cluster < watch.binary => PENDING,
                Ok(Ok(_)) => RECHECK,
                Ok(Err(e)) if e.code() == ErrorCode::VersionIncompatible => return e.to_string(),
                // Range 1 not served yet, or a conflict with another node's round.
                Ok(Err(e)) => {
                    tracing::debug!(code = %e.code(), error = %e, "version round not done");
                    RETRY
                }
                Err(e) => {
                    tracing::error!(error = %e, "version task failed");
                    RETRY
                }
            };
            clock.sleep(pause).await;
        }
    }
}

/// The cluster version API of this node (`GET /api/v1/cluster/version`, PD-777).
pub struct Control {
    /// The engine.
    pub engine: Arc<EmbeddedDb>,
    /// The version this binary runs.
    pub binary: Version,
}

impl rustegon_server::services::admin::ClusterVersionControl for Control {
    fn status(&self) -> Result<rustegon_server::services::admin::ClusterVersionStatus> {
        use rustegon_server::services::admin::{ClusterVersionStatus, NodeVersionStatus};
        let read = self.engine.cluster_versions()?;
        let cluster = read.cluster.map_or(self.binary, |record| record.version);
        let nodes: Vec<NodeVersionStatus> = read
            .members
            .iter()
            .map(|&node_id| {
                let published = read.nodes.iter().find(|n| n.node_id == node_id);
                NodeVersionStatus {
                    node_id,
                    version: published.map(|n| n.version.to_string()),
                    since_unix_ms: published
                        .and_then(|n| i64::try_from(n.since_wall_ns / 1_000_000).ok()),
                }
            })
            .collect();
        let blocked_by: Vec<u64> = read
            .member_versions()
            .into_iter()
            .filter(|(_, version)| *version != Some(self.binary))
            .map(|(node_id, _)| node_id)
            .collect();
        Ok(ClusterVersionStatus {
            cluster_version: cluster.to_string(),
            binary_version: self.binary.to_string(),
            finalizable: cluster < self.binary && blocked_by.is_empty(),
            nodes,
            blocked_by,
        })
    }

    fn finalize(&self) -> Result<rustegon_server::services::admin::ClusterVersionStatus> {
        self.engine.finalize_cluster_version(self.binary)?;
        self.status()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use rustegon_sim_api::StdFileSystem;

    use super::*;

    const fn v(major: u16, minor: u16) -> Version {
        Version { major, minor }
    }

    /// TC-ENG-006 (PD-777): the marker round trips, a binary outside its range is refused
    /// before anything else and a damaged marker is never guessed.
    #[test]
    fn tc_eng_006_marker_round_trips_and_refuses_binaries_out_of_range() {
        let dir = tempfile::tempdir().unwrap();
        let fs = StdFileSystem;
        assert_eq!(read_marker(&fs, dir.path()).unwrap(), None);
        assert!(check_marker(&fs, dir.path(), v(0, 3)).is_ok(), "no marker");
        write_marker(&fs, dir.path(), v(0, 3)).unwrap();
        write_marker(&fs, dir.path(), v(0, 4)).unwrap();
        assert_eq!(read_marker(&fs, dir.path()).unwrap(), Some(v(0, 4)));
        assert_eq!(
            std::fs::read(dir.path().join(MARKER_FILE)).unwrap(),
            b"0.4\n"
        );
        assert!(!dir.path().join(format!("{MARKER_FILE}.tmp")).exists());
        assert!(check_marker(&fs, dir.path(), v(0, 4)).is_ok());
        assert!(check_marker(&fs, dir.path(), v(0, 5)).is_ok(), "N+1");
        for binary in [v(0, 3), v(0, 6), v(1, 0)] {
            let err = check_marker(&fs, dir.path(), binary).unwrap_err();
            assert_eq!(err.code(), ErrorCode::VersionIncompatible, "{binary}");
        }
        for damaged in ["", "0.4.1\n", "four\n", "0.4 and a very long tail\n"] {
            std::fs::write(dir.path().join(MARKER_FILE), damaged).unwrap();
            let err = check_marker(&fs, dir.path(), v(0, 4)).unwrap_err();
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{damaged:?}");
        }
    }
}
