// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! `rustegon debug zip` (FR-OPS-006, AC-OPS-006; PD-781; system-overview.md §7 "Diagnostics
//! bundle"): one zip about the node the command talks to, built from REST calls with the
//! caller's session (`cluster_manage`). A call that fails is recorded in `manifest.json` and
//! does not fail the bundle (a single node refuses the cluster listings); only a refused log
//! read does, since it means the caller may not make a bundle at all.
//!
//! Nothing is redacted here: the sources keep secrets out (settings are redacted by the
//! server, logs never hold a secret). The bundle holds no document, user, role, key or
//! configuration file.

use std::{
    fs::OpenOptions,
    io::Write as _,
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};

use clap::{Args, Subcommand};
use rustegon_sim_api::{Clock as _, SystemClock};
use serde_json::json;

use crate::{
    client::{Client, ConnArgs},
    node::rest_answer,
    output::{CliError, CliResult, fail, io_err, out},
};

/// Format of `manifest.json`.
const BUNDLE_FORMAT: u32 = 1;
/// Largest answer of a listing or of `/metrics`.
const MAX_ENTRY: u64 = 64 << 20;
/// Largest `--log-bytes` (the server's limit).
const MAX_LOG_BYTES: u64 = 1 << 30;
const LOGS: &str = "logs.ndjson";

/// Entry name and REST path of every artifact but the logs (system-overview.md §7).
const ENTRIES: &[(&str, &str)] = &[
    ("server-info.json", "/api/v1/server-info"),
    ("health-ready.json", "/api/v1/health/ready"),
    ("settings.json", "/api/v1/settings"),
    ("cluster-members.json", "/api/v1/cluster/members"),
    ("cluster-ranges.json", "/api/v1/cluster/ranges"),
    ("cluster-version.json", "/api/v1/cluster/version"),
    ("databases.json", "/api/v1/databases"),
    ("restore-status.json", "/api/v1/restore-status"),
    ("metrics.txt", "/metrics"),
];

/// `rustegon debug`.
#[derive(Debug, Args)]
pub struct DebugArgs {
    #[command(subcommand)]
    pub command: DebugCommand,
}

/// `rustegon debug` subcommands.
#[derive(Debug, Subcommand)]
pub enum DebugCommand {
    /// Write a diagnostics bundle about the node: server info, readiness, settings (secrets
    /// redacted by the server), cluster members, ranges and versions, database names, the
    /// restore status, metrics and the newest log lines. Run it once per node. Needs `cluster_manage`.
    Zip {
        #[command(flatten)]
        conn: ConnArgs,
        /// REST port of the node.
        #[arg(long, env = "RUSTEGON_HTTP_PORT", default_value_t = 7780)]
        http_port: u16,
        /// The zip file to write (never overwritten).
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        /// Most bytes of log lines to take (the newest).
        #[arg(long, default_value_t = 64 << 20, value_name = "BYTES")]
        log_bytes: u64,
    },
}

/// `YYYYMMDDTHHMMSSZ` of a Unix time, for the bundle's directory name.
fn stamp(unix: i64) -> String {
    crate::cert::utc_text(unix)
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect()
}

/// The value of header `name` in an answer's head.
fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

/// Runs `rustegon debug`.
///
/// # Errors
/// Login, connection or TLS failures; a refused log read; an output file that exists or
/// cannot be written.
pub fn run(args: &DebugArgs) -> CliResult<()> {
    let DebugCommand::Zip {
        conn,
        http_port,
        out: file,
        log_bytes,
    } = &args.command;
    if *log_bytes == 0 || *log_bytes > MAX_LOG_BYTES {
        return fail(format!("--log-bytes must be 1..={MAX_LOG_BYTES}"));
    }
    let client = Client::connect(conn)?;
    let collected = collect(&client, conn, *http_port, *log_bytes);
    client.close();
    let (node, entries) = collected?;
    let unix = SystemClock::new()
        .wall()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let top = format!("rustegon-debug-{node}-{}", stamp(unix));
    let manifest = json!({
        "bundleFormat": BUNDLE_FORMAT,
        "cliVersion": env!("CARGO_PKG_VERSION"),
        "nodeId": node,
        "createdAt": crate::cert::utc_text(unix),
        "entries": entries.iter().map(|e| json!({
            "file": e.file, "path": e.path, "status": e.status, "bytes": e.body.len(),
        })).collect::<Vec<_>>(),
    });
    write_zip(file, &top, &manifest.to_string(), &entries)?;
    out(&format!("{}", file.display()))
}

struct Entry {
    file: &'static str,
    path: String,
    status: u16,
    body: String,
}

/// The node id (from the answers' `rgn-node-id`) and every entry, the logs last.
fn collect(
    client: &Client,
    conn: &ConnArgs,
    http_port: u16,
    log_bytes: u64,
) -> CliResult<(String, Vec<Entry>)> {
    let mut node = None;
    let mut entries = Vec::new();
    let logs = format!("/api/v1/diagnostics/logs?maxBytes={log_bytes}");
    let calls = ENTRIES
        .iter()
        .map(|&(file, path)| (file, path.to_owned(), MAX_ENTRY))
        // Room for the headers on top of the log lines.
        .chain([(LOGS, logs, log_bytes + (64 << 10))]);
    for (file, path, max) in calls {
        let answer = rest_answer(client, conn, http_port, "GET", &path, max)?;
        if file == LOGS && answer.status != 200 {
            return fail(format!(
                "{path}: {} {}",
                answer.head.lines().next().unwrap_or_default(),
                answer.body
            ));
        }
        if node.is_none() {
            node = header(&answer.head, "rgn-node-id").map(str::to_owned);
        }
        entries.push(Entry {
            file,
            path,
            status: answer.status,
            body: answer.body,
        });
    }
    Ok((node.unwrap_or_else(|| "unknown".to_owned()), entries))
}

fn write_zip(file: &Path, top: &str, manifest: &str, entries: &[Entry]) -> CliResult<()> {
    let zip_err = |e: zip::result::ZipError| CliError(format!("{}: {e}", file.display()));
    // `create_new`: a bundle never replaces a file.
    let out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(file)
        .map_err(|e| io_err(file.display(), &e))?;
    let mut zip = zip::ZipWriter::new(out);
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    let all = std::iter::once(("manifest.json", manifest))
        .chain(entries.iter().map(|e| (e.file, e.body.as_str())));
    for (name, body) in all {
        zip.start_file(format!("{top}/{name}"), options)
            .map_err(zip_err)?;
        zip.write_all(body.as_bytes())
            .map_err(|e| io_err(file.display(), &e))?;
    }
    zip.finish()
        .map_err(zip_err)?
        .sync_all()
        .map_err(|e| io_err(file.display(), &e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tc_ops_009_bundle_names_and_headers() {
        assert_eq!(stamp(1_797_768_000), "20261220T120000Z");
        let head = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nRGN-Node-Id: 7";
        assert_eq!(header(head, "rgn-node-id"), Some("7"));
        assert_eq!(header(head, "rgn-server-time"), None);
        // Every artifact of system-overview.md §7 but the manifest and the logs.
        assert_eq!(ENTRIES.len(), 9);
    }
}
