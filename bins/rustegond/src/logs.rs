// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The node's own log files for the diagnostics bundle (FR-OPS-006, PD-781;
//! system-overview.md §7 "Diagnostics bundle"): the newest bytes of the JSON log files of
//! `log.dir`, whole lines, oldest first. Nothing is redacted here: secrets never reach a log
//! line (`Redacted`, TC-OPS-003).

use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

use rustegon_common::{Error, ErrorCode, Result};
use rustegon_server::services::admin::LogsControl;
use rustegon_sim_api::{FileSystem, OpenMode};

/// Reads the log files of one node.
pub struct NodeLogs {
    /// The node's file system.
    pub fs: Arc<dyn FileSystem>,
    /// `log.dir` (default `<data_dir>/logs`).
    pub dir: PathBuf,
}

fn io_error(path: &Path, e: &io::Error) -> Error {
    Error::new(ErrorCode::Internal, format!("{}: {e}", path.display()))
}

/// Whether `path` is one of the node's JSON log files (`rustegon-<UTC stamp>-<seq>.log`;
/// their names sort by age).
fn is_log(path: &Path) -> bool {
    let named = path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with("rustegon-"));
    named && path.extension().is_some_and(|ext| ext == "log")
}

impl LogsControl for NodeLogs {
    fn recent(&self, max_bytes: u64) -> Result<Vec<u8>> {
        let mut files: Vec<PathBuf> = self
            .fs
            .read_dir(&self.dir)
            .map_err(|e| io_error(&self.dir, &e))?
            .into_iter()
            .filter(|p| is_log(p))
            .collect();
        files.sort();
        // Newest first until the budget is spent; the pieces are put back in age order.
        let mut pieces: Vec<Vec<u8>> = Vec::new();
        let mut left = max_bytes;
        for path in files.iter().rev() {
            if left == 0 {
                break;
            }
            let file = match self.fs.open(path, OpenMode::Read) {
                Ok(file) => file,
                // Rotation removed it between the listing and the read.
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(io_error(path, &e)),
            };
            let size = file.size().map_err(|e| io_error(path, &e))?;
            let take = size.min(left);
            let too_big = || Error::new(ErrorCode::InvalidArgument, "maxBytes too large");
            let mut piece = vec![0u8; usize::try_from(take).map_err(|_| too_big())?];
            file.read_exact_at(&mut piece, size - take)
                .map_err(|e| io_error(path, &e))?;
            if take < size {
                // Cut inside a line: drop the partial first line.
                let line_start = piece
                    .iter()
                    .position(|b| *b == b'\n')
                    .map_or(piece.len(), |i| i + 1);
                piece.drain(..line_start);
            }
            left -= take;
            pieces.push(piece);
        }
        pieces.reverse();
        Ok(pieces.concat())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use rustegon_sim_api::StdFileSystem;

    use super::*;

    /// TC-OPS-009 (PD-781): the newest whole lines within the budget, oldest first; other
    /// files of the directory are left out.
    #[test]
    fn tc_ops_009_recent_logs_are_the_newest_whole_lines_oldest_first() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| std::fs::write(dir.path().join(name), text).unwrap();
        write("rustegon-20261220T100000Z-0.log", "{\"n\":1}\n{\"n\":2}\n");
        write("rustegon-20261220T110000Z-0.log", "{\"n\":3}\n{\"n\":4}\n");
        write("audit-20261220T110000Z-0.log", "{\"audit\":true}\n");
        write("notes.txt", "not a log\n");
        let logs = NodeLogs {
            fs: Arc::new(StdFileSystem),
            dir: dir.path().to_path_buf(),
        };
        let text = |max| String::from_utf8(logs.recent(max).unwrap()).unwrap();
        assert_eq!(
            text(1 << 20),
            "{\"n\":1}\n{\"n\":2}\n{\"n\":3}\n{\"n\":4}\n"
        );
        // The newer file whole, the older one cut inside line 1: line 2 only.
        assert_eq!(text(16 + 10), "{\"n\":2}\n{\"n\":3}\n{\"n\":4}\n");
        assert_eq!(text(16), "{\"n\":3}\n{\"n\":4}\n");
        // A budget inside the newest file's first line.
        assert_eq!(text(10), "{\"n\":4}\n");
        assert_eq!(text(3), "");
        let missing = NodeLogs {
            fs: Arc::new(StdFileSystem),
            dir: dir.path().join("none"),
        };
        assert_eq!(missing.recent(10).unwrap_err().code(), ErrorCode::Internal);
    }
}
