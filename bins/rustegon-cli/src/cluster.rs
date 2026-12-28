// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! `rustegon cluster status|wait-healthy|finalize-upgrade` and `rustegon upgrade check`
//! (FR-OPS-004, AC-OPS-004; PD-777, PD-778; database-engine.md §8.1): the commands of a
//! rolling upgrade — per node: `node drain`, stop, replace the binaries, start,
//! `cluster wait-healthy`; after the last node, `cluster finalize-upgrade` (or the automatic
//! finalization).
//!
//! They use the REST cluster endpoints of any node, logged in as the other commands do
//! ([`crate::node::rest`]). *Healthy* is what the API can tell today (PD-787): every member
//! that is not decommissioned is live and not draining, and every range the answering node
//! holds has a leaseholder and only live voters.

use std::{path::PathBuf, time::Duration};

use clap::{Args, Subcommand};
use rustegon_sim_api::{Clock as _, SystemClock};
use serde_json::Value;

use crate::{
    client::{Client, ConnArgs},
    node::rest,
    output::{CliError, CliResult, err, fail, out},
};

const MEMBERS: &str = "/api/v1/cluster/members";
const RANGES: &str = "/api/v1/cluster/ranges";
const VERSION: &str = "/api/v1/cluster/version";
const FINALIZE: &str = "/api/v1/cluster/version/finalize";
/// Pause between two looks of `wait-healthy`.
const POLL: Duration = Duration::from_secs(2);

/// `rustegon cluster`.
#[derive(Debug, Args)]
pub struct ClusterArgs {
    #[command(flatten)]
    pub conn: ConnArgs,
    /// REST port of the node (the cluster calls are REST only).
    #[arg(long, env = "RUSTEGON_HTTP_PORT", default_value_t = 7780)]
    pub http_port: u16,
    #[command(subcommand)]
    pub command: ClusterCommand,
}

/// `rustegon cluster` subcommands.
#[derive(Debug, Subcommand)]
pub enum ClusterCommand {
    /// Print the versions, what is not healthy and, in a cluster, the members (JSON lines).
    Status,
    /// Wait until the cluster is healthy: every member live and not draining, every range of
    /// the node with a leaseholder and live voters. Exit 1 at the timeout.
    WaitHealthy {
        /// Seconds to wait.
        #[arg(long, default_value_t = 600)]
        timeout_secs: u64,
    },
    /// Finalize a rolling upgrade at this node's version. Not reversible: the previous version
    /// no longer starts afterwards. Refused while a member runs another version.
    FinalizeUpgrade,
}

/// `rustegon upgrade`.
#[derive(Debug, Args)]
pub struct UpgradeArgs {
    #[command(subcommand)]
    pub command: UpgradeCommand,
}

/// `rustegon upgrade` subcommands.
#[derive(Debug, Subcommand)]
pub enum UpgradeCommand {
    /// Check that this version may take over a node: offline against the data directory's
    /// `cluster-version` marker (`--data-dir`), online against a running node (`--online`:
    /// cluster version and health). The configuration file is checked by
    /// `rustegond --print-config`. Exit 1 with one line per failed check.
    #[command(alias = "preflight")]
    Check {
        /// Data directory of the node to upgrade (reads `<dir>/cluster-version` only).
        #[arg(long, value_name = "DIR")]
        data_dir: Option<PathBuf>,
        /// Also ask the running node of the connection options.
        #[arg(long)]
        online: bool,
        #[command(flatten)]
        conn: ConnArgs,
        /// REST port of the node.
        #[arg(long, env = "RUSTEGON_HTTP_PORT", default_value_t = 7780)]
        http_port: u16,
    },
}

/// `major.minor` of a version text (`0.3`, `0.3.0-dev.1`).
fn major_minor(text: &str) -> Option<(u16, u16)> {
    let mut fields = text.trim().splitn(3, '.');
    Some((fields.next()?.parse().ok()?, fields.next()?.parse().ok()?))
}

/// Why a binary of version `binary` may not serve a cluster at `cluster`, if so. The rule of
/// `rustegon_cluster::version::Version::check_serves` (its own minor and the previous one),
/// repeated here so that the CLI does not link the cluster crate: the node enforces it, this
/// is the advance notice.
fn refusal(binary: &str, cluster: &str) -> Option<String> {
    let (Some(b), Some(c)) = (major_minor(binary), major_minor(cluster)) else {
        return Some(format!("unreadable version: {binary:?} or {cluster:?}"));
    };
    let serves = b.0 == c.0 && (c.1 == b.1 || c.1.checked_add(1) == Some(b.1));
    (!serves).then(|| {
        format!(
            "version {}.{} cannot serve a cluster at {}.{}: upgrade one minor version at a time",
            b.0, b.1, c.0, c.1
        )
    })
}

/// What keeps the cluster from being healthy (module docs), from the bodies of
/// `GET /cluster/members` and `GET /cluster/ranges`; empty: healthy.
fn problems(members: &Value, ranges: &Value) -> Vec<String> {
    let mut found = Vec::new();
    let mut live = Vec::new();
    for m in members["members"].as_array().into_iter().flatten() {
        let (id, liveness) = (m["nodeId"].as_u64().unwrap_or(0), &m["liveness"]);
        if liveness["membership"] == "decommissioned" {
            continue;
        }
        if liveness["status"] != "live" {
            let status = liveness["status"].as_str().unwrap_or("unknown");
            found.push(format!("node {id} is {status}"));
        } else if liveness["draining"] == true {
            found.push(format!("node {id} is draining"));
        } else {
            live.push(id);
        }
    }
    for r in ranges["ranges"].as_array().into_iter().flatten() {
        let id = r["rangeId"].as_u64().unwrap_or(0);
        if r["leaseholderId"].as_u64().is_none() {
            found.push(format!("range {id} has no leaseholder"));
        }
        for voter in r["voters"].as_array().into_iter().flatten() {
            if !voter.as_u64().is_some_and(|v| live.contains(&v)) {
                found.push(format!("range {id} has voter {voter}, which is not live"));
            }
        }
    }
    found
}

struct Node<'a> {
    client: Client,
    conn: &'a ConnArgs,
    http_port: u16,
}

impl Node<'_> {
    fn call(&self, method: &str, path: &str) -> CliResult<String> {
        rest(&self.client, self.conn, self.http_port, method, path)
    }

    fn json(&self, path: &str) -> CliResult<Value> {
        let body = self.call("GET", path)?;
        serde_json::from_str(&body).map_err(|e| CliError(format!("{path}: {e}")))
    }

    fn problems(&self) -> CliResult<Vec<String>> {
        match self.json(MEMBERS) {
            Ok(members) => Ok(problems(&members, &self.json(RANGES)?)),
            // A single node has no members to wait for: it answered, so it is healthy.
            Err(e) if e.0.contains("single_node") => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }
}

/// `rustegon cluster wait-healthy`: the login itself is part of the wait (a node that just
/// restarted, or a cluster between two leaseholders, refuses a session for a moment); only a
/// refusal of the credentials ends it at once.
// The CLI waits on the wall clock before it has a connection whose runtime could sleep.
#[allow(clippy::disallowed_methods)]
fn wait_healthy(args: &ClusterArgs, timeout: Duration) -> CliResult<()> {
    let clock = SystemClock::new();
    let deadline = clock.monotonic() + timeout;
    let mut node: Option<Node<'_>> = None;
    let result = loop {
        let found = match &node {
            Some(node) => node.problems().unwrap_or_else(|e| vec![e.0]),
            None => match Client::connect(&args.conn) {
                Ok(client) => {
                    node = Some(Node {
                        client,
                        conn: &args.conn,
                        http_port: args.http_port,
                    });
                    continue;
                }
                Err(e) if e.0.contains("RGN-4001") || e.0.contains("RGN-4002") => break Err(e),
                Err(e) => vec![e.0],
            },
        };
        if found.is_empty() {
            break out("healthy");
        }
        if clock.monotonic() >= deadline {
            break fail(format!("not healthy: {}", found.join("; ")));
        }
        std::thread::sleep(POLL);
    };
    if let Some(node) = node {
        node.client.close();
    }
    result
}

/// Runs `rustegon cluster`.
///
/// # Errors
/// Login, connection, TLS or HTTP failures; `wait-healthy` at its timeout.
pub fn run(args: &ClusterArgs) -> CliResult<()> {
    if let ClusterCommand::WaitHealthy { timeout_secs } = args.command {
        return wait_healthy(args, Duration::from_secs(timeout_secs));
    }
    let node = Node {
        client: Client::connect(&args.conn)?,
        conn: &args.conn,
        http_port: args.http_port,
    };
    let result = match args.command {
        ClusterCommand::Status => node
            .call("GET", VERSION)
            .and_then(|version| out(&version))
            .and_then(|()| node.problems())
            .and_then(|found| out(&serde_json::json!({ "problems": found }).to_string()))
            // The members last, and only of a cluster (a single node refuses the call).
            .and_then(|()| {
                node.call("GET", MEMBERS)
                    .map_or(Ok(()), |members| out(&members))
            }),
        // Returned above: its login is part of the wait.
        ClusterCommand::WaitHealthy { .. } => Ok(()),
        ClusterCommand::FinalizeUpgrade => node.call("POST", FINALIZE).and_then(|body| out(&body)),
    };
    node.client.close();
    result
}

/// Runs `rustegon upgrade`.
///
/// # Errors
/// A failed check (one line each on stderr); login, connection, TLS or HTTP failures.
pub fn run_upgrade(args: &UpgradeArgs) -> CliResult<()> {
    let UpgradeCommand::Check {
        data_dir,
        online,
        conn,
        http_port,
    } = &args.command;
    let binary = env!("CARGO_PKG_VERSION");
    if data_dir.is_none() && !online {
        return fail("nothing to check: give --data-dir, --online or both");
    }
    let mut failed = Vec::new();
    if let Some(dir) = data_dir {
        let marker = dir.join("cluster-version");
        match std::fs::read_to_string(&marker) {
            Ok(cluster) => failed.extend(refusal(binary, &cluster)),
            // A node from before the marker, or a new one: nothing recorded to compare with.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => failed.push(format!("{}: {e}", marker.display())),
        }
    }
    if *online {
        let node = Node {
            client: Client::connect(conn)?,
            conn,
            http_port: *http_port,
        };
        let checked = node.json(VERSION).and_then(|version| {
            let cluster = version["clusterVersion"].as_str().unwrap_or_default();
            Ok((refusal(binary, cluster), node.problems()?))
        });
        node.client.close();
        let (refused, found) = checked?;
        failed.extend(refused);
        failed.extend(found);
    }
    if failed.is_empty() {
        return out("ok");
    }
    for line in &failed {
        err(line);
    }
    fail(format!("{} check(s) failed", failed.len()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_json::json;

    use super::*;

    /// PD-778: a binary may take over a cluster at its own minor or the previous one.
    #[test]
    fn tc_eng_005_upgrade_check_allows_one_minor_at_a_time() {
        assert_eq!(refusal("0.4.0", "0.4\n"), None);
        assert_eq!(refusal("0.4.0-dev.7+gabc", "0.3"), None);
        for cluster in ["0.2", "0.5", "1.4", "1.0"] {
            assert!(refusal("0.4.0", cluster).is_some(), "{cluster}");
        }
        assert!(refusal("1.0.0", "0.9").is_some());
        assert!(refusal("0.4.0", "").unwrap().contains("unreadable"));
    }

    /// PD-778, PD-787: what `wait-healthy` waits for.
    #[test]
    fn tc_eng_005_health_problems_from_members_and_ranges() {
        let member = |id: u64, status: &str, draining: bool, membership: &str| {
            json!({"nodeId": id, "liveness": {"status": status, "draining": draining,
                   "membership": membership}})
        };
        let ranges = json!({"ranges": [
            {"rangeId": 1, "leaseholderId": 1, "voters": [1, 2, 3]},
            {"rangeId": 7, "voters": [1, 2, 3]},
        ]});
        let healthy = json!({"members": [
            member(1, "live", false, "active"),
            member(2, "live", false, "active"),
            member(3, "live", false, "active"),
            member(4, "dead", false, "decommissioned"),
        ]});
        assert_eq!(problems(&healthy, &ranges), ["range 7 has no leaseholder"]);
        let upgrading = json!({"members": [
            member(1, "live", false, "active"),
            member(2, "suspect", false, "active"),
            member(3, "live", true, "active"),
        ]});
        let one = json!({"ranges": [{"rangeId": 1, "leaseholderId": 1, "voters": [1, 2]}]});
        assert_eq!(
            problems(&upgrading, &one),
            [
                "node 2 is suspect",
                "node 3 is draining",
                "range 1 has voter 2, which is not live"
            ]
        );
        assert_eq!(
            problems(&healthy, &json!({"ranges": []})),
            Vec::<String>::new()
        );
    }
}
