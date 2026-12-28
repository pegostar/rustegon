// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Listing and killing the open transactions of a node (FR-TXN-010, transactions.md §7;
//! DEC-063, PD-800): what a node answers to `ListTxns` and `KillTxn` (protocol.md §11), the
//! node-level requests a member sends to every other one, as it does for a schema drain; and
//! to `IndexUse`, the index usage counters it keeps in memory (FR-IDX-004, PD-803).

use std::time::Duration;

use rustegon_common::{Error, ErrorCode};
use rustegon_mvcc::{Timestamp, TxnId};

use crate::{
    Isolation,
    eval::{RangeRequest, RangeResponse},
    wire,
};

/// An open transaction as listed (transactions.md §7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxnInfo {
    /// Transaction id.
    pub id: TxnId,
    /// The principal that began it; `None` without a security layer.
    pub user: Option<String>,
    /// The client's label.
    pub label: Option<String>,
    /// Isolation level.
    pub isolation: Isolation,
    /// Its commit started: it can no longer be killed.
    pub committing: bool,
    /// Start timestamp.
    pub start_ts: Timestamp,
    /// Read timestamp.
    pub read_ts: Timestamp,
    /// Provisional commit timestamp.
    pub write_ts: Timestamp,
    /// Distinct keys written.
    pub keys_written: u64,
    /// Distinct ranges it wrote to.
    pub ranges: u32,
    /// The transaction whose lock it waits for.
    pub waiting_on: Option<TxnId>,
}

/// What became of a kill.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillOutcome {
    /// Aborted by this kill.
    Killed,
    /// Its commit had started or it had ended: nothing done.
    TooLate,
    /// This node holds no such transaction of that principal.
    Unknown,
}

/// The use a node made of an index since it started (FR-IDX-004).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexUse {
    /// Index id.
    pub index_id: u32,
    /// Point lookups.
    pub lookups: u64,
    /// Range scans.
    pub scans: u64,
    /// Entries read by both.
    pub rows: u64,
    /// Last use, milliseconds since the epoch.
    pub last_used_ms: Option<u64>,
}

/// A running query as listed (query-language.md §11, PD-805).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryInfo {
    /// Its number on the node that runs it.
    pub number: u64,
    /// The principal that runs it; `None` without a security layer.
    pub user: Option<String>,
    /// The session database it was started on.
    pub database: String,
    /// Its text, cut at a few KiB.
    pub statement: String,
    /// Start, milliseconds since the epoch.
    pub start_ms: u64,
    /// The interactive transaction it runs in.
    pub txn: Option<TxnId>,
}

/// What this node tells the other members, answered by the layer that knows it.
pub trait TxnAdmin: Send + Sync {
    /// Every open transaction of this node.
    fn list(&self) -> Vec<TxnInfo>;

    /// Aborts transaction `id` (reason `killed`) and removes its locks; with `only`, just if
    /// that principal began it. Blocking.
    fn kill(&self, id: &TxnId, only: Option<&str>) -> KillOutcome;

    /// The use made here of the indexes `ids`; those never used may be left out.
    fn index_use(&self, ids: &[u32]) -> Vec<IndexUse>;

    /// The queries running here.
    fn queries(&self) -> Vec<QueryInfo>;

    /// Tells query `number` to stop; `false` if it does not run here.
    fn kill_query(&self, number: u64) -> bool;
}

fn unexpected() -> Error {
    Error::new(
        ErrorCode::StorageCorruption,
        "a node request answered with another response",
    )
}

/// The request frame of a listing: no range (`range_id` 0), the sender's HLC, `deadline`.
#[must_use]
pub fn encode_list_txns(clock: Timestamp, deadline: Duration) -> Vec<u8> {
    wire::encode_request(0, clock, Some(deadline), &RangeRequest::ListTxns)
}

/// The member's answer to [`encode_list_txns`], with its clock.
///
/// # Errors
/// The member's error (an older one does not know the request); `RGN-5002` for another frame.
pub fn decode_txns(bytes: &[u8]) -> Result<(Timestamp, Vec<TxnInfo>), Error> {
    let (clock, outcome) = wire::decode_response(bytes)?;
    match outcome? {
        RangeResponse::Txns(txns) => Ok((clock, txns)),
        _ => Err(unexpected()),
    }
}

/// The request frame of a kill ([`TxnAdmin::kill`]).
#[must_use]
pub fn encode_kill_txn(
    clock: Timestamp,
    deadline: Duration,
    id: &TxnId,
    only: Option<&str>,
) -> Vec<u8> {
    let request = RangeRequest::KillTxn {
        txn_id: *id,
        only: only.map(str::to_owned),
    };
    wire::encode_request(0, clock, Some(deadline), &request)
}

/// The member's answer to [`encode_kill_txn`], with its clock.
///
/// # Errors
/// As [`decode_txns`].
pub fn decode_killed(bytes: &[u8]) -> Result<(Timestamp, KillOutcome), Error> {
    let (clock, outcome) = wire::decode_response(bytes)?;
    match outcome? {
        RangeResponse::Kill(outcome) => Ok((clock, outcome)),
        _ => Err(unexpected()),
    }
}

/// The request frame for the use of the indexes `ids` ([`TxnAdmin::index_use`]).
#[must_use]
pub fn encode_index_use(clock: Timestamp, deadline: Duration, ids: Vec<u32>) -> Vec<u8> {
    wire::encode_request(0, clock, Some(deadline), &RangeRequest::IndexUse(ids))
}

/// The member's answer to [`encode_index_use`], with its clock.
///
/// # Errors
/// As [`decode_txns`].
pub fn decode_index_use(bytes: &[u8]) -> Result<(Timestamp, Vec<IndexUse>), Error> {
    let (clock, outcome) = wire::decode_response(bytes)?;
    match outcome? {
        RangeResponse::IndexUse(uses) => Ok((clock, uses)),
        _ => Err(unexpected()),
    }
}

/// The request frame for the running queries ([`TxnAdmin::queries`]).
#[must_use]
pub fn encode_list_queries(clock: Timestamp, deadline: Duration) -> Vec<u8> {
    wire::encode_request(0, clock, Some(deadline), &RangeRequest::ListQueries)
}

/// The member's answer to [`encode_list_queries`], with its clock.
///
/// # Errors
/// As [`decode_txns`].
pub fn decode_queries(bytes: &[u8]) -> Result<(Timestamp, Vec<QueryInfo>), Error> {
    let (clock, outcome) = wire::decode_response(bytes)?;
    match outcome? {
        RangeResponse::Queries(queries) => Ok((clock, queries)),
        _ => Err(unexpected()),
    }
}

/// The request frame of a stop ([`TxnAdmin::kill_query`]).
#[must_use]
pub fn encode_kill_query(clock: Timestamp, deadline: Duration, number: u64) -> Vec<u8> {
    wire::encode_request(0, clock, Some(deadline), &RangeRequest::KillQuery(number))
}

/// The member's answer to [`encode_kill_query`], with its clock.
///
/// # Errors
/// As [`decode_txns`].
pub fn decode_query_stopped(bytes: &[u8]) -> Result<(Timestamp, bool), Error> {
    let (clock, outcome) = wire::decode_response(bytes)?;
    match outcome? {
        RangeResponse::QueryStopped(stopped) => Ok((clock, stopped)),
        _ => Err(unexpected()),
    }
}
