// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! `rustegon node drain|undrain|decommission <id>` (FR-OPS-005, AC-OPS-005; PD-701;
//! distributed-architecture.md §2 "Drain", "Decommission").
//!
//! The cluster administration endpoints are REST only (`POST /api/v1/cluster/nodes/{id}/…`,
//! protocol.md §4), so the command logs in over gRPC as the other commands do ([`Client`]),
//! then sends the call with the session's `authorization` to the REST port of the same host,
//! on TLS verified against the same `--ca` when it is given. Any node of the cluster accepts
//! it. The answer is the members as that node sees them (JSON, printed as received).

use std::net::ToSocketAddrs as _;

use clap::{Args, Subcommand};

use crate::{
    client::{Client, ConnArgs},
    health::{bracketed, exchange},
    output::{CliError, CliResult, fail, io_err, out},
};

/// `rustegon node`.
#[derive(Debug, Args)]
pub struct NodeArgs {
    #[command(flatten)]
    pub conn: ConnArgs,
    /// REST port of the node (the drain and decommission calls are REST only).
    #[arg(long, env = "RUSTEGON_HTTP_PORT", default_value_t = 7780)]
    pub http_port: u16,
    #[command(subcommand)]
    pub command: NodeCommand,
}

/// `rustegon node` subcommands.
#[derive(Debug, Subcommand)]
pub enum NodeCommand {
    /// Drain a node: it hands its leases over and receives none; its replicas stay.
    Drain {
        /// Node id.
        node_id: u64,
    },
    /// End a node's drain (refused for a decommissioning or decommissioned node).
    Undrain {
        /// Node id.
        node_id: u64,
    },
    /// Decommission a node: drained, its replicas moved away, then marked decommissioned
    /// (final: the node never rejoins).
    Decommission {
        /// Node id.
        node_id: u64,
    },
}

impl NodeCommand {
    /// The REST path of the call.
    fn path(&self) -> String {
        let (id, op) = match self {
            Self::Drain { node_id } => (node_id, "drain"),
            Self::Undrain { node_id } => (node_id, "undrain"),
            Self::Decommission { node_id } => (node_id, "decommission"),
        };
        format!("/api/v1/cluster/nodes/{id}/{op}")
    }
}

/// Largest answer of the cluster listings (members, ranges, versions).
const MAX_ANSWER: u64 = 4 << 20;

/// An HTTP answer of the node's REST port.
pub struct RestAnswer {
    /// The status code (0: no status line).
    pub status: u16,
    /// The status line and the headers.
    pub head: String,
    /// The body.
    pub body: String,
}

/// Sends `method path` (no body) to the REST port of the node `client` is logged in to, with
/// the session's `authorization`, and returns the answer whatever its status (at most `max`
/// bytes of it).
///
/// # Errors
/// Connection, TLS or HTTP failures.
pub fn rest_answer(
    client: &Client,
    conn: &ConnArgs,
    http_port: u16,
    method: &str,
    path: &str,
    max: u64,
) -> CliResult<RestAnswer> {
    let host = &conn.host;
    let name = conn.tls_server_name.clone().unwrap_or_else(|| {
        host.trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned()
    });
    let target = format!("{}:{}", bracketed(host), http_port);
    let addr = target
        .to_socket_addrs()
        .map_err(|e| io_err(&target, &e))?
        .next()
        .ok_or_else(|| CliError(format!("{target}: no address")))?;
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {name}\r\nAuthorization: {}\r\nContent-Length: 0\r\n\
         Connection: close\r\n\r\n",
        client.authorization()
    );
    let response = client.call(exchange(&name, addr, conn.ca.as_deref(), &request, max))?;
    let (head, body) = response.split_once("\r\n\r\n").unwrap_or((&response, ""));
    let status = head.lines().next().unwrap_or_default();
    Ok(RestAnswer {
        status: status
            .split(' ')
            .nth(1)
            .and_then(|code| code.parse().ok())
            .unwrap_or(0),
        head: head.to_owned(),
        body: body.to_owned(),
    })
}

/// As [`rest_answer`], for the body of a 200 answer.
///
/// # Errors
/// Connection, TLS or HTTP failures; a status other than 200 (with the server's error body).
pub fn rest(
    client: &Client,
    conn: &ConnArgs,
    http_port: u16,
    method: &str,
    path: &str,
) -> CliResult<String> {
    let answer = rest_answer(client, conn, http_port, method, path, MAX_ANSWER)?;
    if answer.status == 200 {
        Ok(answer.body)
    } else {
        let status = answer.head.lines().next().unwrap_or_default();
        fail(format!("{path}: {status} {}", answer.body))
    }
}

/// Runs `rustegon node`.
///
/// # Errors
/// Login, connection, TLS or HTTP failures; a status other than 200 (with the server's error
/// body).
pub fn run(args: &NodeArgs) -> CliResult<()> {
    let client = Client::connect(&args.conn)?;
    let body = rest(
        &client,
        &args.conn,
        args.http_port,
        "POST",
        &args.command.path(),
    );
    client.close();
    out(&body?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pd_701_node_command_paths() {
        assert_eq!(
            NodeCommand::Drain { node_id: 4 }.path(),
            "/api/v1/cluster/nodes/4/drain"
        );
        assert_eq!(
            NodeCommand::Undrain { node_id: 4 }.path(),
            "/api/v1/cluster/nodes/4/undrain"
        );
        assert_eq!(
            NodeCommand::Decommission { node_id: 12 }.path(),
            "/api/v1/cluster/nodes/12/decommission"
        );
    }
}
