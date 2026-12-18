// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! `rustegon xdc status [--stream NAME] | failover --stream NAME` (FR-MDC-004, ADR-049 point
//! 9), run against the **target** cluster of a stream: `status` prints each stream (state,
//! frontier, lag in seconds), `failover` stops the stream, makes the target database writable
//! and prints the consistent cut (as a causality token: a session that sends it reads at or
//! after the cut).

use clap::{Args, Subcommand};
use rustegon_proto::v1::{
    FailoverRequest, GetStreamRequest, ListStreamsRequest, StreamState, StreamStatus,
    xdc_service_client::XdcServiceClient,
};

use crate::{
    client::{Client, ConnArgs},
    output::{CliResult, out},
};

/// `rustegon xdc`.
#[derive(Debug, Args)]
pub struct XdcArgs {
    #[command(flatten)]
    pub conn: ConnArgs,
    #[command(subcommand)]
    pub command: XdcCommand,
}

/// `rustegon xdc` subcommands.
#[derive(Debug, Subcommand)]
pub enum XdcCommand {
    /// Show the streams of this (target) cluster, or one.
    Status {
        /// Only this stream.
        #[arg(long)]
        stream: Option<String>,
    },
    /// Fail a stream over: stop it, make its target database writable, print the cut.
    Failover {
        /// The stream.
        #[arg(long)]
        stream: String,
    },
}

fn state_name(state: i32) -> &'static str {
    match StreamState::try_from(state) {
        Ok(StreamState::Bootstrapping) => "bootstrapping",
        Ok(StreamState::Running) => "running",
        Ok(StreamState::Failed) => "failed",
        Ok(StreamState::FailedOver) => "failed_over",
        _ => "unknown",
    }
}

/// One line describing a stream.
fn stream_line(s: &StreamStatus) -> String {
    let frontier = s.frontier.as_ref().map_or_else(
        || "-".to_owned(),
        |f| format!("1.{}.{}", f.wall_ns, f.logical),
    );
    let mut line = format!(
        "stream={}\tstate={}\tsource={}\ttarget={}\tfrontier={frontier}\tlag_seconds={:.3}",
        s.name,
        state_name(s.state),
        s.source_database,
        s.target_database,
        s.lag_seconds
    );
    if !s.error.is_empty() {
        line.push_str("\terror=");
        line.push_str(&s.error);
    }
    line
}

/// Runs `rustegon xdc`.
///
/// # Errors
/// Login and connection failures; the server's refusal (`RGN-1030` unknown stream, `RGN-2009`
/// still bootstrapping or a single node).
pub fn run(args: &XdcArgs) -> CliResult<()> {
    let client = Client::connect(&args.conn)?;
    let mut svc = XdcServiceClient::new(client.channel());
    let result = match &args.command {
        XdcCommand::Status { stream: Some(name) } => client
            .call(svc.get_stream(client.request(GetStreamRequest { name: name.clone() })))
            .map_err(Into::into)
            .and_then(|r| {
                r.into_inner()
                    .stream
                    .as_ref()
                    .map_or(Ok(()), |s| out(&stream_line(s)))
            }),
        XdcCommand::Status { stream: None } => client
            .call(svc.list_streams(client.request(ListStreamsRequest {})))
            .map_err(Into::into)
            .and_then(|r| {
                r.into_inner()
                    .streams
                    .iter()
                    .try_for_each(|s| out(&stream_line(s)))
            }),
        XdcCommand::Failover { stream } => client
            .call(svc.failover(client.request(FailoverRequest {
                name: stream.clone(),
            })))
            .map_err(Into::into)
            .and_then(|r| {
                out(&format!(
                    "stream={stream}\tcut={}",
                    r.into_inner().causality_token
                ))
            }),
    };
    client.close();
    result
}

#[cfg(test)]
mod tests {
    use rustegon_proto::v1::HlcTimestamp;

    use super::*;

    /// ADR-049 point 9: the status line names the state and shows the frontier as a causality
    /// token, or `-` while bootstrapping.
    #[test]
    fn adr_049_stream_line() {
        let mut s = StreamStatus {
            name: "orders-dr".into(),
            source_database: "orders".into(),
            target_database: "dr".into(),
            state: StreamState::Running as i32,
            frontier: Some(HlcTimestamp {
                wall_ns: 7,
                logical: 2,
            }),
            lag_seconds: 1.5,
            ..StreamStatus::default()
        };
        assert_eq!(
            stream_line(&s),
            "stream=orders-dr\tstate=running\tsource=orders\ttarget=dr\tfrontier=1.7.2\tlag_seconds=1.500"
        );
        s.frontier = None;
        s.state = StreamState::Failed as i32;
        s.error = "gone".into();
        assert!(stream_line(&s).ends_with("frontier=-\tlag_seconds=1.500\terror=gone"));
    }
}
