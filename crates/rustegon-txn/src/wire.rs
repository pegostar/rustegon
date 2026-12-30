// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Range request frames v1: the bytes a gateway's coordinator sends to a range's leaseholder
//! (`crate::eval`, protocol.md §11 "Internal range protocol", PD-551). Versioned like every
//! persisted and wire format (implementation-rules.md §6); golden fixtures in
//! `tests/fixtures/formats/range_rpc/1/`.
//!
//! Big endian throughout; `bytes` = `len u32 ‖ bytes`; `ts` = `wall u64 ‖ logical u32`;
//! `opt<T>` = `0` or `1 ‖ T`; `list<T>` = `count u32 ‖ T*`.
//! - **Request frame**: `version u8 (= 1) ‖ range_id u64 ‖ clock ts ‖ opt<deadline_ns u64> ‖
//!   request`, `clock` being the sender's HLC reading and the deadline what is left of the
//!   request's (the receiver measures it on its own clock).
//! - **Response frame**: `version u8 (= 1) ‖ clock ts ‖ 0 ‖ response` or `… ‖ 1 ‖ error`.
//! - **error**: `code u16 ‖ retryable u8 ‖ message bytes ‖ list<detail key bytes ‖ value
//!   bytes>`.
//! - A request is `tag u8 ‖ fields` in the order of the [`RangeRequest`] variant; a response
//!   likewise. Embedded MVCC values reuse their persisted encodings (`TxnMeta`, `TxnRecord`,
//!   `VersionValue`) as `bytes`.
//!
//! Decoding never panics: truncation, trailing bytes, an unknown version, tag or status, and
//! counts beyond the frame are refused (`RGN-5002`). No byte of a frame reaches a protobuf
//! decoder (DEC-023).

use std::time::Duration;

use bytes::Bytes;
use rustegon_common::{Error, ErrorCode};
use rustegon_mvcc::{
    Intent, IntentResolution, ReplicaError, SeqRange, Timestamp, TxnContext, TxnId, TxnMeta,
    TxnRecord, TxnStatus, VersionValue, value::InFlightWrite,
};

use crate::{
    IndexUse, Isolation, KillOutcome, QueryInfo, TxnInfo,
    deadlock::WaitEdge,
    error::TxnError,
    eval::{
        CommitRequest, CommitWritesRequest, RangeRequest, RangeResponse, ReadRequest, WriteRequest,
    },
    read_set::ReadSet,
    uncertainty::Uncertainty,
};

/// The frame version this build writes and reads.
pub const RANGE_RPC_VERSION: u8 = 1;

/// Decoding result (`RGN-5002` on malformed input).
type DecodeResult<T> = std::result::Result<T, Error>;

/// A decoded request frame.
#[derive(Debug)]
pub struct RequestFrame {
    /// Target range.
    pub range_id: u64,
    /// The sender's HLC reading.
    pub clock: Timestamp,
    /// What is left of the request's deadline.
    pub deadline: Option<Duration>,
    /// The request.
    pub request: RangeRequest,
}

/// Encodes a request frame.
#[must_use]
pub fn encode_request(
    range_id: u64,
    clock: Timestamp,
    deadline: Option<Duration>,
    request: &RangeRequest,
) -> Vec<u8> {
    let mut w = Vec::with_capacity(64);
    w.push(RANGE_RPC_VERSION);
    put_u64(&mut w, range_id);
    put_ts(&mut w, clock);
    put_opt(&mut w, deadline, |w, d| {
        put_u64(w, u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
    });
    put_request(&mut w, request);
    w
}

/// Decodes a request frame.
///
/// # Errors
/// `RGN-5002` for a malformed frame (module docs).
pub fn decode_request(bytes: &[u8]) -> DecodeResult<RequestFrame> {
    let mut r = Reader(bytes);
    r.version()?;
    let range_id = r.u64()?;
    let clock = r.ts()?;
    let deadline = r.opt(|r| r.u64().map(Duration::from_nanos))?;
    let request = r.request()?;
    r.end()?;
    Ok(RequestFrame {
        range_id,
        clock,
        deadline,
        request,
    })
}

/// Encodes a response frame: the responder's HLC reading and the outcome.
#[must_use]
pub fn encode_response(
    clock: Timestamp,
    outcome: &std::result::Result<RangeResponse, Error>,
) -> Vec<u8> {
    let mut w = Vec::with_capacity(64);
    w.push(RANGE_RPC_VERSION);
    put_ts(&mut w, clock);
    match outcome {
        Ok(response) => {
            w.push(0);
            put_response(&mut w, response);
        }
        Err(e) => {
            w.push(1);
            put_error(&mut w, e);
        }
    }
    w
}

/// Decodes a response frame.
///
/// # Errors
/// `RGN-5002` for a malformed frame (module docs).
pub fn decode_response(
    bytes: &[u8],
) -> DecodeResult<(Timestamp, std::result::Result<RangeResponse, Error>)> {
    let mut r = Reader(bytes);
    r.version()?;
    let clock = r.ts()?;
    let outcome = match r.u8()? {
        0 => Ok(r.response()?),
        1 => Err(r.error()?),
        t => return Err(malformed(format!("unknown outcome tag {t}"))),
    };
    r.end()?;
    Ok((clock, outcome))
}

/// The error a leaseholder answers for `err`: the catalog error, with the `range_id` and
/// `leader` details of a `NotLeader` refusal (the gateway routes the retry by them).
#[must_use]
pub fn wire_error(err: TxnError) -> Error {
    // `RGN-3003` of a split or merge carries the range's `range_id` and `generation` for the
    // sender's routing (PD-545): the replica's error goes as it is.
    if let TxnError::Replica(ReplicaError::Log(e)) = err {
        if e.code() == ErrorCode::RangeKeyMismatch {
            return e;
        }
        return Error::from(TxnError::Replica(ReplicaError::Log(e)));
    }
    if let TxnError::Replica(ReplicaError::NotLeader { range_id, leader }) = &err {
        let (range_id, leader) = (*range_id, *leader);
        let out = Error::from(err).with_detail("range_id", range_id.to_string());
        return match leader {
            Some(node) => out.with_detail("leader", node.to_string()),
            None => out,
        };
    }
    Error::from(err)
}

/// The transaction error of an error received from a leaseholder: a `NotLeader` refusal
/// becomes [`ReplicaError::NotLeader`] again (retryable, `RGN-3001`); every other error keeps
/// its code, message, details and retry flag.
#[must_use]
pub fn txn_error(err: Error) -> TxnError {
    TxnError::Replica(replica_error(err))
}

fn replica_error(err: Error) -> ReplicaError {
    if err.code() == ErrorCode::NotLeaseholder {
        let range_id = err
            .details()
            .get("range_id")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let leader = err.details().get("leader").and_then(|v| v.parse().ok());
        return ReplicaError::NotLeader { range_id, leader };
    }
    ReplicaError::Log(err)
}

fn malformed(msg: impl Into<String>) -> Error {
    Error::new(
        ErrorCode::StorageCorruption,
        format!("range request frame: {}", msg.into()),
    )
}

// ---- writing ----

fn put_u32(w: &mut Vec<u8>, v: u32) {
    w.extend_from_slice(&v.to_be_bytes());
}

fn put_u64(w: &mut Vec<u8>, v: u64) {
    w.extend_from_slice(&v.to_be_bytes());
}

fn put_bool(w: &mut Vec<u8>, v: bool) {
    w.push(u8::from(v));
}

fn put_bytes(w: &mut Vec<u8>, v: &[u8]) {
    // Frames are bounded far below 4 GiB (tunnel frames of 1 MiB, requests bounded by the
    // write-set limits); a longer value is truncated in its length and refused on decode.
    put_u32(w, u32::try_from(v.len()).unwrap_or(u32::MAX));
    w.extend_from_slice(v);
}

fn put_ts(w: &mut Vec<u8>, ts: Timestamp) {
    put_u64(w, ts.wall);
    put_u32(w, ts.logical);
}

fn put_opt<T>(w: &mut Vec<u8>, v: Option<T>, put: impl FnOnce(&mut Vec<u8>, T)) {
    match v {
        None => w.push(0),
        Some(v) => {
            w.push(1);
            put(w, v);
        }
    }
}

fn put_list<T>(w: &mut Vec<u8>, items: &[T], mut put: impl FnMut(&mut Vec<u8>, &T)) {
    put_u32(w, u32::try_from(items.len()).unwrap_or(u32::MAX));
    for item in items {
        put(w, item);
    }
}

fn put_keys(w: &mut Vec<u8>, keys: &[Vec<u8>]) {
    put_list(w, keys, |w, k| put_bytes(w, k));
}

fn put_seq_ranges(w: &mut Vec<u8>, ranges: &[SeqRange]) {
    put_list(w, ranges, |w, r| {
        put_u32(w, r.start);
        put_u32(w, r.end);
    });
}

fn put_ctx(w: &mut Vec<u8>, ctx: &TxnContext) {
    w.extend_from_slice(&ctx.txn_id);
    put_u32(w, ctx.epoch);
    put_u32(w, ctx.seq);
    put_seq_ranges(w, &ctx.ignored_seq_ranges);
}

fn put_read(w: &mut Vec<u8>, r: &ReadRequest) {
    put_bytes(w, &r.start);
    put_bytes(w, &r.end);
    put_ts(w, r.read_ts);
    put_ts(w, r.uncertainty.global_limit);
    put_ts(w, r.uncertainty.observed);
    put_ctx(w, &r.ctx);
    w.extend_from_slice(&r.reader);
    put_bool(w, r.local);
    put_u64(w, r.max_keys);
}

fn put_read_set(w: &mut Vec<u8>, reads: &ReadSet) {
    let points: Vec<&[u8]> = reads.points().collect();
    put_list(w, &points, |w, k| put_bytes(w, k));
    put_list(w, reads.spans(), |w, s| {
        put_bytes(w, &s.start);
        put_bytes(w, &s.end);
    });
}

fn put_resolution(w: &mut Vec<u8>, r: &IntentResolution) {
    match r {
        IntentResolution::Commit {
            txn_id,
            epoch,
            commit_ts,
            ignored_seq_ranges,
        } => {
            w.push(0);
            w.extend_from_slice(txn_id);
            put_u32(w, *epoch);
            put_ts(w, *commit_ts);
            put_seq_ranges(w, ignored_seq_ranges);
        }
        IntentResolution::Abort { txn_id } => {
            w.push(1);
            w.extend_from_slice(txn_id);
        }
    }
}

/// `priority u32 ‖ start ts ‖ holder id 16 ‖ holder anchor bytes`.
fn put_edge(w: &mut Vec<u8>, e: &WaitEdge) {
    put_u32(w, e.priority);
    put_ts(w, e.start_ts);
    w.extend_from_slice(&e.holder);
    put_bytes(w, &e.holder_anchor);
}

fn status_code(s: TxnStatus) -> u8 {
    match s {
        TxnStatus::Pending => 1,
        TxnStatus::Staging => 2,
        TxnStatus::Committed => 3,
        TxnStatus::Aborted => 4,
    }
}

fn put_error(w: &mut Vec<u8>, e: &Error) {
    w.extend_from_slice(&e.code().code().to_be_bytes());
    put_bool(w, e.retryable());
    put_bytes(w, e.message().as_bytes());
    let details: Vec<(&String, &String)> = e.details().iter().collect();
    put_list(w, &details, |w, (k, v)| {
        put_bytes(w, k.as_bytes());
        put_bytes(w, v.as_bytes());
    });
}

/// The fields of an intent write (tag 3; each item of 34).
fn put_write(w: &mut Vec<u8>, x: &WriteRequest) {
    put_bytes(w, &x.key);
    put_bytes(w, &x.value.encode());
    put_bytes(w, &x.meta.encode());
    put_opt(w, x.snapshot_read_ts, put_ts);
    put_opt(w, x.record.as_ref(), |w, r| put_bytes(w, &r.encode()));
    put_opt(w, x.strict, put_ts);
}

/// The fields of a commit (tag 5; the first ones of 35).
fn put_commit(w: &mut Vec<u8>, c: &CommitRequest) {
    put_bytes(w, &c.anchor);
    w.extend_from_slice(&c.txn_id);
    put_u32(w, c.epoch);
    put_ts(w, c.read_ts);
    put_ts(w, c.commit_ts);
    put_seq_ranges(w, &c.ignored);
    put_keys(w, &c.keys);
    put_opt(w, c.refresh.as_ref(), put_read_set);
}

/// Writes a request. `34 ‖ list<write>` and `35 ‖ commit ‖ list<key ‖ value> ‖ opt<ts>` (ADR-056)
/// were added to frame v1: an older node refuses them as unknown tags, before it evaluates
/// anything, and the coordinator sends the writes one by one instead.
fn put_request(w: &mut Vec<u8>, req: &RangeRequest) {
    match req {
        RangeRequest::Get(r) => {
            w.push(1);
            put_read(w, r);
        }
        RangeRequest::Scan(r) => {
            w.push(2);
            put_read(w, r);
        }
        RangeRequest::Write(x) => {
            w.push(3);
            put_write(w, x);
        }
        RangeRequest::FastWrite { key, value } => {
            w.push(4);
            put_bytes(w, key);
            put_bytes(w, &value.encode());
        }
        RangeRequest::Commit(c) => {
            w.push(5);
            put_commit(w, c);
        }
        RangeRequest::WriteBatch(writes) => {
            w.push(34);
            put_list(w, writes, put_write);
        }
        RangeRequest::CommitWrites(c) => {
            w.push(35);
            put_commit(w, &c.commit);
            put_list(w, &c.writes, |w, (key, value)| {
                put_bytes(w, key);
                put_bytes(w, &value.encode());
            });
            put_opt(w, c.snapshot_read_ts, put_ts);
        }
        RangeRequest::Refresh {
            txn_id,
            epoch,
            read_ts,
            target,
            reads,
        } => {
            w.push(6);
            w.extend_from_slice(txn_id);
            put_u32(w, *epoch);
            put_ts(w, *read_ts);
            put_ts(w, *target);
            put_read_set(w, reads);
        }
        RangeRequest::Verify {
            txn_id,
            epoch,
            commit_ts,
            keys,
        } => {
            w.push(7);
            w.extend_from_slice(txn_id);
            put_u32(w, *epoch);
            put_ts(w, *commit_ts);
            put_keys(w, keys);
        }
        RangeRequest::AwaitVoters { limit_ms } => put_await_voters(w, *limit_ms),
        other => put_record_request(w, other),
    }
}

/// The record, resolution and recovery requests (tags 8–16) of [`put_request`].
#[allow(clippy::too_many_lines)] // One arm per tag of the format, the exhaustive match kept.
fn put_record_request(w: &mut Vec<u8>, req: &RangeRequest) {
    match req {
        // Tags 1–7 and 28: written by `put_request`, which never passes them here.
        RangeRequest::AwaitVoters { .. }
        | RangeRequest::Get(_)
        | RangeRequest::Scan(_)
        | RangeRequest::Write(_)
        | RangeRequest::FastWrite { .. }
        | RangeRequest::Commit(_)
        | RangeRequest::WriteBatch(_)
        | RangeRequest::CommitWrites(_)
        | RangeRequest::Refresh { .. }
        | RangeRequest::Verify { .. } => put_request(w, req),
        RangeRequest::PutRecord {
            anchor,
            txn_id,
            record,
            durable,
        } => {
            w.push(8);
            put_bytes(w, anchor);
            w.extend_from_slice(txn_id);
            put_bytes(w, &record.encode());
            put_bool(w, *durable);
        }
        RangeRequest::CommitRecord { anchor, txn_id } => {
            w.push(9);
            put_bytes(w, anchor);
            w.extend_from_slice(txn_id);
        }
        RangeRequest::Resolve {
            keys,
            resolution,
            delete_record,
        } => {
            w.push(10);
            put_keys(w, keys);
            put_resolution(w, resolution);
            put_opt(w, delete_record.as_deref(), put_bytes);
        }
        RangeRequest::GetRecord { anchor, txn_id } => {
            w.push(11);
            put_bytes(w, anchor);
            w.extend_from_slice(txn_id);
        }
        RangeRequest::FindRecord { txn_id } => {
            w.push(12);
            w.extend_from_slice(txn_id);
        }
        RangeRequest::AbortExpired {
            anchor,
            txn_id,
            resolve,
        } => {
            w.push(13);
            put_bytes(w, anchor);
            w.extend_from_slice(txn_id);
            put_keys(w, resolve);
        }
        RangeRequest::QueryIntent {
            key,
            txn_id,
            epoch,
            seq,
            staged_at,
        } => {
            w.push(14);
            put_bytes(w, key);
            w.extend_from_slice(txn_id);
            put_u32(w, *epoch);
            put_u32(w, *seq);
            put_ts(w, *staged_at);
        }
        RangeRequest::DecideRecord {
            anchor,
            txn_id,
            staged_at,
            commit,
        } => {
            w.push(15);
            put_bytes(w, anchor);
            w.extend_from_slice(txn_id);
            put_ts(w, *staged_at);
            put_bool(w, *commit);
        }
        RangeRequest::Sync => w.push(16),
        RangeRequest::PublishWait { waiter, anchor, .. }
        | RangeRequest::GetWaitEdge { waiter, anchor, .. }
        | RangeRequest::DoomWaiter { waiter, anchor }
        | RangeRequest::TakeDoomed { waiter, anchor }
        | RangeRequest::ClearWait { waiter, anchor } => put_wait_request(w, req, waiter, anchor),
        RangeRequest::MetaScan { key, limit } => {
            w.push(22);
            put_bytes(w, key);
            put_u32(w, *limit);
        }
        RangeRequest::MetaPut { update } => {
            w.push(23);
            put_bytes(w, update);
        }
        RangeRequest::SchemaDrain { commit_ts, keys } => put_schema_drain(w, *commit_ts, keys),
        RangeRequest::ListTxns => w.push(29),
        RangeRequest::KillTxn { txn_id, only } => put_kill_txn(w, txn_id, only.as_deref()),
        RangeRequest::IndexUse(ids) => {
            w.push(31);
            put_list(w, ids, |w, id| put_u32(w, *id));
        }
        RangeRequest::ListQueries => w.push(32),
        RangeRequest::KillQuery(number) => {
            w.push(33);
            put_u64(w, *number);
        }
        RangeRequest::Fragment { read, stages } => put_fragment(w, read, stages),
        RangeRequest::ExportAt { .. } => put_export_at(w, req),
        RangeRequest::ExportChanges { .. } => put_export_changes(w, req),
    }
}

/// A kill (PD-800): `30 ‖ txn id 16 ‖ opt<user bytes>`; the listing is the bare tag 29. Both
/// were added to frame v1 (an older node refuses them as unknown tags).
fn put_kill_txn(w: &mut Vec<u8>, txn_id: &TxnId, only: Option<&str>) {
    w.push(30);
    w.extend_from_slice(txn_id);
    put_opt(w, only, |w, user| put_bytes(w, user.as_bytes()));
}

/// What became of a kill (PD-800): `23 ‖ u8`.
fn put_kill_outcome(w: &mut Vec<u8>, outcome: KillOutcome) {
    w.push(23);
    w.push(match outcome {
        KillOutcome::Killed => 1,
        KillOutcome::TooLate => 2,
        KillOutcome::Unknown => 3,
    });
}

/// Running queries (PD-805; request 32 is the bare tag, 33 `number u64`): `25 ‖ list<number u64 ‖
/// opt<user> ‖ database ‖ statement ‖ start ms u64 ‖ opt<txn id 16>>`.
fn put_queries(w: &mut Vec<u8>, queries: &[QueryInfo]) {
    w.push(25);
    put_list(w, queries, |w, q| {
        put_u64(w, q.number);
        put_opt(w, q.user.as_deref(), |w, s| put_bytes(w, s.as_bytes()));
        put_bytes(w, q.database.as_bytes());
        put_bytes(w, q.statement.as_bytes());
        put_u64(w, q.start_ms);
        put_opt(w, q.txn, |w, id| w.extend_from_slice(&id));
    });
}

/// The clock of a member that retired the keys of a schema drain (ADR-046): `19 ‖ ts`.
fn put_drained(w: &mut Vec<u8>, ts: Timestamp) {
    w.push(19);
    put_ts(w, ts);
}

/// Whether a query was told to stop (PD-805): `26 ‖ u8`.
fn put_query_stopped(w: &mut Vec<u8>, stopped: bool) {
    w.push(26);
    put_bool(w, stopped);
}

/// Index usage counters (PD-803; request 31 is `list<index id u32>`): `24 ‖ list<index id u32 ‖
/// lookups u64 ‖ scans u64 ‖ rows u64 ‖ opt<last used ms u64>>`.
fn put_index_use(w: &mut Vec<u8>, uses: &[IndexUse]) {
    w.push(24);
    put_list(w, uses, |w, u| {
        put_u32(w, u.index_id);
        put_u64(w, u.lookups);
        put_u64(w, u.scans);
        put_u64(w, u.rows);
        put_opt(w, u.last_used_ms, put_u64);
    });
}

/// Open transactions (PD-800): `22 ‖ list<id 16 ‖ opt<user> ‖ opt<label> ‖ isolation u8 ‖
/// committing u8 ‖ start ts ‖ read ts ‖ write ts ‖ keys u64 ‖ ranges u32 ‖ opt<waiting on 16>>`.
fn put_txns(w: &mut Vec<u8>, txns: &[TxnInfo]) {
    w.push(22);
    put_list(w, txns, |w, t| {
        w.extend_from_slice(&t.id);
        put_opt(w, t.user.as_deref(), |w, s| put_bytes(w, s.as_bytes()));
        put_opt(w, t.label.as_deref(), |w, s| put_bytes(w, s.as_bytes()));
        w.push(match t.isolation {
            Isolation::Serializable => 1,
            Isolation::Snapshot => 2,
            Isolation::ReadCommitted => 3,
        });
        put_bool(w, t.committing);
        put_ts(w, t.start_ts);
        put_ts(w, t.read_ts);
        put_ts(w, t.write_ts);
        put_u64(w, t.keys_written);
        put_u32(w, t.ranges);
        put_opt(w, t.waiting_on, |w, id| w.extend_from_slice(&id));
    });
}

/// Write concern `all` (PD-769): `28 ‖ limit_ms u32`, added to frame v1 (an older node refuses
/// it as an unknown tag); answered by `Present`.
fn put_await_voters(w: &mut Vec<u8>, limit_ms: u32) {
    w.push(28);
    put_u32(w, limit_ms);
}

/// A cluster snapshot read (PD-303, ADR-048 point 7): `26 ‖ start bytes ‖ end bytes ‖ ts ‖
/// max_keys u32`; answered by `Rows`.
fn put_export_at(w: &mut Vec<u8>, req: &RangeRequest) {
    if let RangeRequest::ExportAt {
        start,
        end,
        ts,
        max_keys,
    } = req
    {
        w.push(26);
        put_bytes(w, start);
        put_bytes(w, end);
        put_ts(w, *ts);
        put_u32(w, *max_keys);
    }
}

/// An incremental export (PD-757): `27 ‖ start bytes ‖ end bytes ‖ from ts ‖ to ts ‖ max_keys
/// u32`; answered by `ExportRows`.
fn put_export_changes(w: &mut Vec<u8>, req: &RangeRequest) {
    if let RangeRequest::ExportChanges {
        start,
        end,
        from,
        to,
        max_keys,
    } = req
    {
        w.push(27);
        put_bytes(w, start);
        put_bytes(w, end);
        put_ts(w, *from);
        put_ts(w, *to);
        put_u32(w, *max_keys);
    }
}

/// A range fragment (PD-750): `25 ‖ read (as a Scan) ‖ stages bytes`.
fn put_fragment(w: &mut Vec<u8>, read: &ReadRequest, stages: &[u8]) {
    w.push(25);
    put_read(w, read);
    put_bytes(w, stages);
}

/// A schema drain (ADR-046): `24 ‖ commit ts ‖ list<key>`.
fn put_schema_drain(w: &mut Vec<u8>, commit_ts: Timestamp, keys: &[Vec<u8>]) {
    w.push(24);
    put_ts(w, commit_ts);
    put_keys(w, keys);
}

/// The deadlock-probe requests (PD-562): `tag ‖ waiter id 16 ‖ anchor bytes ‖ …` (an edge for
/// `PublishWait`, `ttl_ns u64` for `GetWaitEdge`).
fn put_wait_request(w: &mut Vec<u8>, req: &RangeRequest, waiter: &TxnId, anchor: &[u8]) {
    let tag = match req {
        RangeRequest::PublishWait { .. } => 17,
        RangeRequest::GetWaitEdge { .. } => 18,
        RangeRequest::DoomWaiter { .. } => 19,
        RangeRequest::TakeDoomed { .. } => 20,
        RangeRequest::ClearWait { .. } => 21,
        // Not a probe request: written by `put_request`, never passed here.
        _ => return put_request(w, req),
    };
    w.push(tag);
    w.extend_from_slice(waiter);
    put_bytes(w, anchor);
    match req {
        RangeRequest::PublishWait { edge, .. } => put_edge(w, edge),
        RangeRequest::GetWaitEdge { ttl, .. } => {
            put_u64(w, u64::try_from(ttl.as_nanos()).unwrap_or(u64::MAX));
        }
        _ => {}
    }
}

/// `list<key bytes ‖ value bytes>`.
fn put_rows(w: &mut Vec<u8>, rows: &[(Vec<u8>, Bytes)]) {
    put_list(w, rows, |w, (k, v)| {
        put_bytes(w, k);
        put_bytes(w, v);
    });
}

fn put_response(w: &mut Vec<u8>, resp: &RangeResponse) {
    match resp {
        RangeResponse::Value { value, fenced } => {
            w.push(1);
            put_opt(w, value.as_deref(), put_bytes);
            put_bool(w, *fenced);
        }
        RangeResponse::Rows { rows, fenced } => {
            w.push(2);
            put_rows(w, rows);
            put_bool(w, *fenced);
        }
        RangeResponse::Intents(intents) => {
            w.push(3);
            put_list(w, intents, |w, i| {
                put_bytes(w, &i.key);
                put_bytes(w, &i.meta.encode());
            });
        }
        RangeResponse::Uncertain { existing } => {
            w.push(4);
            put_ts(w, *existing);
        }
        RangeResponse::SnapshotConflict { existing } => {
            w.push(5);
            put_ts(w, *existing);
        }
        RangeResponse::Changed => w.push(6),
        RangeResponse::Written { ts, sync } => {
            w.push(7);
            put_ts(w, *ts);
            put_opt(w, *sync, put_u64);
        }
        RangeResponse::ProposeFailed(e) => {
            w.push(8);
            // The replica error as the catalog error it maps to (its code and message).
            let err = wire_error(TxnError::Replica(clone_replica_error(e)));
            put_error(w, &err);
        }
        RangeResponse::Refused(reason) => {
            w.push(9);
            put_bytes(w, reason.as_bytes());
        }
        RangeResponse::RecordGone(status) => {
            w.push(10);
            put_opt(w, *status, |w, s| w.push(status_code(s)));
        }
        RangeResponse::Verified(writes) => {
            w.push(11);
            put_list(w, writes, |w, i| {
                put_bytes(w, &i.key);
                put_u32(w, i.seq);
            });
        }
        RangeResponse::Record(record) => {
            w.push(12);
            put_opt(w, record.as_ref(), |w, r| put_bytes(w, &r.encode()));
        }
        RangeResponse::Found(found) => {
            w.push(13);
            put_opt(w, found.as_ref(), |w, (anchor, r)| {
                put_bytes(w, anchor);
                put_bytes(w, &r.encode());
            });
        }
        RangeResponse::Status(status) => {
            w.push(14);
            put_opt(w, *status, |w, s| w.push(status_code(s)));
        }
        RangeResponse::Present(present) => {
            w.push(15);
            put_bool(w, *present);
        }
        RangeResponse::Done => w.push(16),
        RangeResponse::Edge(edge) => {
            w.push(17);
            put_opt(w, edge.as_ref(), put_edge);
        }
        RangeResponse::Meta(entries) => {
            w.push(18);
            put_keys(w, entries);
        }
        RangeResponse::Drained(ts) => put_drained(w, *ts),
        RangeResponse::Txns(txns) => put_txns(w, txns),
        RangeResponse::Kill(outcome) => put_kill_outcome(w, *outcome),
        RangeResponse::IndexUse(uses) => put_index_use(w, uses),
        RangeResponse::Queries(queries) => put_queries(w, queries),
        RangeResponse::QueryStopped(stopped) => put_query_stopped(w, *stopped),
        // PD-750 increment 4b: `20 ‖ rows ‖ fenced ‖ opt<resume key>`.
        RangeResponse::FragmentRows {
            rows,
            fenced,
            resume,
        } => {
            w.push(20);
            put_rows(w, rows);
            put_bool(w, *fenced);
            put_opt(w, resume.as_deref(), put_bytes);
        }
        RangeResponse::ExportRows { rows, resume } => put_export_rows(w, rows, resume.as_deref()),
    }
}

/// PD-757: `21 ‖ list<key bytes ‖ opt<value bytes>> ‖ opt<resume key>`.
fn put_export_rows(w: &mut Vec<u8>, rows: &[(Vec<u8>, Option<Bytes>)], resume: Option<&[u8]>) {
    w.push(21);
    put_list(w, rows, |w, (k, v)| {
        put_bytes(w, k);
        put_opt(w, v.as_deref(), put_bytes);
    });
    put_opt(w, resume, put_bytes);
}

/// A copy of a replica error for encoding (`ReplicaError` is not `Clone`: its log errors carry
/// sources); code, message and leader survive.
fn clone_replica_error(e: &ReplicaError) -> ReplicaError {
    match e {
        ReplicaError::NotLeader { range_id, leader } => ReplicaError::NotLeader {
            range_id: *range_id,
            leader: *leader,
        },
        other => ReplicaError::Log(Error::new(other.code(), other.to_string())),
    }
}

// ---- reading ----

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take(&mut self, n: usize) -> DecodeResult<&[u8]> {
        if self.0.len() < n {
            return Err(malformed("truncated"));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn u8(&mut self) -> DecodeResult<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> DecodeResult<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> DecodeResult<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> DecodeResult<u64> {
        let b = self.take(8)?;
        let mut a = [0; 8];
        a.copy_from_slice(b);
        Ok(u64::from_be_bytes(a))
    }

    fn bool(&mut self) -> DecodeResult<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            b => Err(malformed(format!("invalid boolean {b}"))),
        }
    }

    fn bytes(&mut self) -> DecodeResult<Vec<u8>> {
        let len = self.u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }

    fn string(&mut self) -> DecodeResult<String> {
        String::from_utf8(self.bytes()?).map_err(|_| malformed("invalid UTF-8"))
    }

    fn txn_id(&mut self) -> DecodeResult<TxnId> {
        let mut id = [0; 16];
        id.copy_from_slice(self.take(16)?);
        Ok(id)
    }

    fn ts(&mut self) -> DecodeResult<Timestamp> {
        let wall = self.u64()?;
        let logical = self.u32()?;
        Ok(Timestamp::new(wall, logical))
    }

    fn version(&mut self) -> DecodeResult<()> {
        match self.u8()? {
            RANGE_RPC_VERSION => Ok(()),
            v => Err(malformed(format!("unsupported version {v}"))),
        }
    }

    fn end(&self) -> DecodeResult<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(malformed(format!("{} trailing bytes", self.0.len())))
        }
    }

    fn opt<T>(
        &mut self,
        get: impl FnOnce(&mut Self) -> DecodeResult<T>,
    ) -> DecodeResult<Option<T>> {
        match self.u8()? {
            0 => Ok(None),
            1 => get(self).map(Some),
            t => Err(malformed(format!("invalid option tag {t}"))),
        }
    }

    fn list<T>(
        &mut self,
        mut get: impl FnMut(&mut Self) -> DecodeResult<T>,
    ) -> DecodeResult<Vec<T>> {
        let count = self.u32()? as usize;
        // Every item takes at least one byte: a count above the bytes left is a lie, refused
        // before allocating for it.
        if count > self.0.len() {
            return Err(malformed("list count beyond the frame"));
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(get(self)?);
        }
        Ok(out)
    }

    fn keys(&mut self) -> DecodeResult<Vec<Vec<u8>>> {
        self.list(Self::bytes)
    }

    fn seq_ranges(&mut self) -> DecodeResult<Vec<SeqRange>> {
        self.list(|r| {
            Ok(SeqRange {
                start: r.u32()?,
                end: r.u32()?,
            })
        })
    }

    fn ctx(&mut self) -> DecodeResult<TxnContext> {
        Ok(TxnContext {
            txn_id: self.txn_id()?,
            epoch: self.u32()?,
            seq: self.u32()?,
            ignored_seq_ranges: self.seq_ranges()?,
        })
    }

    fn read(&mut self) -> DecodeResult<ReadRequest> {
        Ok(ReadRequest {
            start: self.bytes()?,
            end: self.bytes()?,
            read_ts: self.ts()?,
            uncertainty: Uncertainty {
                global_limit: self.ts()?,
                observed: self.ts()?,
            },
            ctx: self.ctx()?,
            reader: self.txn_id()?,
            local: self.bool()?,
            max_keys: self.u64()?,
        })
    }

    fn read_set(&mut self) -> DecodeResult<ReadSet> {
        let points = self.keys()?;
        let spans = self.list(|r| Ok((r.bytes()?, r.bytes()?)))?;
        let mut set = ReadSet::default();
        for key in &points {
            set.add_point(key, usize::MAX);
        }
        for (start, end) in &spans {
            set.add_span(start, end, usize::MAX);
        }
        Ok(set)
    }

    fn value(&mut self) -> DecodeResult<VersionValue> {
        VersionValue::decode(&self.bytes()?).map_err(|e| malformed(e.to_string()))
    }

    fn meta(&mut self) -> DecodeResult<TxnMeta> {
        TxnMeta::decode(&self.bytes()?).map_err(|e| malformed(e.to_string()))
    }

    fn record(&mut self) -> DecodeResult<TxnRecord> {
        TxnRecord::decode(&self.bytes()?).map_err(|e| malformed(e.to_string()))
    }

    fn status(&mut self) -> DecodeResult<TxnStatus> {
        match self.u8()? {
            1 => Ok(TxnStatus::Pending),
            2 => Ok(TxnStatus::Staging),
            3 => Ok(TxnStatus::Committed),
            4 => Ok(TxnStatus::Aborted),
            s => Err(malformed(format!("unknown transaction status {s}"))),
        }
    }

    fn resolution(&mut self) -> DecodeResult<IntentResolution> {
        match self.u8()? {
            0 => Ok(IntentResolution::Commit {
                txn_id: self.txn_id()?,
                epoch: self.u32()?,
                commit_ts: self.ts()?,
                ignored_seq_ranges: self.seq_ranges()?,
            }),
            1 => Ok(IntentResolution::Abort {
                txn_id: self.txn_id()?,
            }),
            t => Err(malformed(format!("unknown resolution tag {t}"))),
        }
    }

    fn edge(&mut self) -> DecodeResult<WaitEdge> {
        Ok(WaitEdge {
            priority: self.u32()?,
            start_ts: self.ts()?,
            holder: self.txn_id()?,
            holder_anchor: self.bytes()?,
        })
    }

    fn error(&mut self) -> DecodeResult<Error> {
        let code = self.u16()?;
        let code = ErrorCode::from_code(code)
            .ok_or_else(|| malformed(format!("unknown error code {code}")))?;
        let retryable = self.bool()?;
        let message = self.string()?;
        let details = self.list(|r| Ok((r.string()?, r.string()?)))?;
        let mut err = Error::new(code, message).with_retryable(retryable);
        for (k, v) in details {
            err = err.with_detail(k, v);
        }
        Ok(err)
    }

    fn write(&mut self) -> DecodeResult<WriteRequest> {
        Ok(WriteRequest {
            key: self.bytes()?,
            value: self.value()?,
            meta: self.meta()?,
            snapshot_read_ts: self.opt(Self::ts)?,
            record: self.opt(Self::record)?,
            strict: self.opt(Self::ts)?,
        })
    }

    fn commit(&mut self) -> DecodeResult<CommitRequest> {
        Ok(CommitRequest {
            anchor: self.bytes()?,
            txn_id: self.txn_id()?,
            epoch: self.u32()?,
            read_ts: self.ts()?,
            commit_ts: self.ts()?,
            ignored: self.seq_ranges()?,
            keys: self.keys()?,
            refresh: self.opt(Self::read_set)?,
        })
    }

    fn request(&mut self) -> DecodeResult<RangeRequest> {
        Ok(match self.u8()? {
            1 => RangeRequest::Get(self.read()?),
            2 => RangeRequest::Scan(self.read()?),
            3 => RangeRequest::Write(self.write()?),
            4 => RangeRequest::FastWrite {
                key: self.bytes()?,
                value: self.value()?,
            },
            5 => RangeRequest::Commit(self.commit()?),
            34 => RangeRequest::WriteBatch(self.list(Self::write)?),
            35 => RangeRequest::CommitWrites(CommitWritesRequest {
                commit: self.commit()?,
                writes: self.list(|r| Ok((r.bytes()?, r.value()?)))?,
                snapshot_read_ts: self.opt(Self::ts)?,
            }),
            6 => RangeRequest::Refresh {
                txn_id: self.txn_id()?,
                epoch: self.u32()?,
                read_ts: self.ts()?,
                target: self.ts()?,
                reads: self.read_set()?,
            },
            7 => RangeRequest::Verify {
                txn_id: self.txn_id()?,
                epoch: self.u32()?,
                commit_ts: self.ts()?,
                keys: self.keys()?,
            },
            8 => RangeRequest::PutRecord {
                anchor: self.bytes()?,
                txn_id: self.txn_id()?,
                record: self.record()?,
                durable: self.bool()?,
            },
            9 => RangeRequest::CommitRecord {
                anchor: self.bytes()?,
                txn_id: self.txn_id()?,
            },
            10 => RangeRequest::Resolve {
                keys: self.keys()?,
                resolution: self.resolution()?,
                delete_record: self.opt(Self::bytes)?,
            },
            11 => RangeRequest::GetRecord {
                anchor: self.bytes()?,
                txn_id: self.txn_id()?,
            },
            12 => RangeRequest::FindRecord {
                txn_id: self.txn_id()?,
            },
            13 => RangeRequest::AbortExpired {
                anchor: self.bytes()?,
                txn_id: self.txn_id()?,
                resolve: self.keys()?,
            },
            14 => RangeRequest::QueryIntent {
                key: self.bytes()?,
                txn_id: self.txn_id()?,
                epoch: self.u32()?,
                seq: self.u32()?,
                staged_at: self.ts()?,
            },
            15 => RangeRequest::DecideRecord {
                anchor: self.bytes()?,
                txn_id: self.txn_id()?,
                staged_at: self.ts()?,
                commit: self.bool()?,
            },
            16 => RangeRequest::Sync,
            t @ 17..=21 => self.wait_request(t)?,
            22 => RangeRequest::MetaScan {
                key: self.bytes()?,
                limit: self.u32()?,
            },
            23 => RangeRequest::MetaPut {
                update: self.bytes()?,
            },
            24 => self.schema_drain()?,
            25 => RangeRequest::Fragment {
                read: self.read()?,
                stages: self.bytes()?,
            },
            26 => self.export_at()?,
            27 => self.export_changes()?,
            28 => self.await_voters()?,
            t => return self.admin_request(t),
        })
    }

    /// The node-level requests about what runs on a node (`crate::admin`).
    fn admin_request(&mut self, tag: u8) -> DecodeResult<RangeRequest> {
        Ok(match tag {
            29 => RangeRequest::ListTxns,
            30 => self.kill_txn()?,
            31 => RangeRequest::IndexUse(self.list(Self::u32)?),
            32 => RangeRequest::ListQueries,
            33 => RangeRequest::KillQuery(self.u64()?),
            t => return Err(malformed(format!("unknown request tag {t}"))),
        })
    }

    fn text(&mut self) -> DecodeResult<String> {
        String::from_utf8(self.bytes()?).map_err(|_| malformed("text is not UTF-8"))
    }

    /// A schema drain, tag 24 (`put_schema_drain`).
    fn schema_drain(&mut self) -> DecodeResult<RangeRequest> {
        Ok(RangeRequest::SchemaDrain {
            commit_ts: self.ts()?,
            keys: self.keys()?,
        })
    }

    /// A kill, tag 30 (`put_kill_txn`).
    fn kill_txn(&mut self) -> DecodeResult<RangeRequest> {
        Ok(RangeRequest::KillTxn {
            txn_id: self.txn_id()?,
            only: self.opt(Self::text)?,
        })
    }

    /// The outcome of response tag 23 (`put_kill_outcome`).
    fn kill_outcome(&mut self) -> DecodeResult<KillOutcome> {
        match self.u8()? {
            1 => Ok(KillOutcome::Killed),
            2 => Ok(KillOutcome::TooLate),
            3 => Ok(KillOutcome::Unknown),
            t => Err(malformed(format!("unknown kill outcome {t}"))),
        }
    }

    /// A query of response tag 25 (`put_queries`).
    fn query_info(&mut self) -> DecodeResult<QueryInfo> {
        Ok(QueryInfo {
            number: self.u64()?,
            user: self.opt(Self::text)?,
            database: self.text()?,
            statement: self.text()?,
            start_ms: self.u64()?,
            txn: self.opt(Self::txn_id)?,
        })
    }

    /// An index of response tag 24 (`put_index_use`).
    fn index_use(&mut self) -> DecodeResult<IndexUse> {
        Ok(IndexUse {
            index_id: self.u32()?,
            lookups: self.u64()?,
            scans: self.u64()?,
            rows: self.u64()?,
            last_used_ms: self.opt(Self::u64)?,
        })
    }

    /// An open transaction of response tag 22 (`put_txns`).
    fn txn_info(&mut self) -> DecodeResult<TxnInfo> {
        Ok(TxnInfo {
            id: self.txn_id()?,
            user: self.opt(Self::text)?,
            label: self.opt(Self::text)?,
            isolation: match self.u8()? {
                1 => Isolation::Serializable,
                2 => Isolation::Snapshot,
                3 => Isolation::ReadCommitted,
                t => return Err(malformed(format!("unknown isolation {t}"))),
            },
            committing: self.bool()?,
            start_ts: self.ts()?,
            read_ts: self.ts()?,
            write_ts: self.ts()?,
            keys_written: self.u64()?,
            ranges: self.u32()?,
            waiting_on: self.opt(Self::txn_id)?,
        })
    }

    /// A wait for every voter, tag 28 (`put_await_voters`).
    fn await_voters(&mut self) -> DecodeResult<RangeRequest> {
        Ok(RangeRequest::AwaitVoters {
            limit_ms: self.u32()?,
        })
    }

    /// A cluster snapshot read, tag 26 (`put_export_at`).
    fn export_at(&mut self) -> DecodeResult<RangeRequest> {
        Ok(RangeRequest::ExportAt {
            start: self.bytes()?,
            end: self.bytes()?,
            ts: self.ts()?,
            max_keys: self.u32()?,
        })
    }

    /// An incremental export, tag 27 (`put_export_changes`).
    fn export_changes(&mut self) -> DecodeResult<RangeRequest> {
        Ok(RangeRequest::ExportChanges {
            start: self.bytes()?,
            end: self.bytes()?,
            from: self.ts()?,
            to: self.ts()?,
            max_keys: self.u32()?,
        })
    }

    /// The deadlock-probe requests, tags 17–21 (`put_wait_request`).
    fn wait_request(&mut self, tag: u8) -> DecodeResult<RangeRequest> {
        let waiter = self.txn_id()?;
        let anchor = self.bytes()?;
        Ok(match tag {
            17 => RangeRequest::PublishWait {
                waiter,
                anchor,
                edge: self.edge()?,
            },
            18 => RangeRequest::GetWaitEdge {
                waiter,
                anchor,
                ttl: Duration::from_nanos(self.u64()?),
            },
            19 => RangeRequest::DoomWaiter { waiter, anchor },
            20 => RangeRequest::TakeDoomed { waiter, anchor },
            21 => RangeRequest::ClearWait { waiter, anchor },
            t => return Err(malformed(format!("unknown request tag {t}"))),
        })
    }

    fn response(&mut self) -> DecodeResult<RangeResponse> {
        Ok(match self.u8()? {
            1 => RangeResponse::Value {
                value: self.opt(Self::bytes)?.map(Bytes::from),
                fenced: self.bool()?,
            },
            2 => RangeResponse::Rows {
                rows: self.list(|r| Ok((r.bytes()?, Bytes::from(r.bytes()?))))?,
                fenced: self.bool()?,
            },
            3 => RangeResponse::Intents(self.list(|r| {
                Ok(Intent {
                    key: r.bytes()?,
                    meta: r.meta()?,
                })
            })?),
            4 => RangeResponse::Uncertain {
                existing: self.ts()?,
            },
            5 => RangeResponse::SnapshotConflict {
                existing: self.ts()?,
            },
            6 => RangeResponse::Changed,
            7 => RangeResponse::Written {
                ts: self.ts()?,
                sync: self.opt(Self::u64)?,
            },
            8 => RangeResponse::ProposeFailed(replica_error(self.error()?)),
            9 => RangeResponse::Refused(self.string()?),
            10 => RangeResponse::RecordGone(self.opt(Self::status)?),
            11 => RangeResponse::Verified(self.list(|r| {
                Ok(InFlightWrite {
                    key: r.bytes()?,
                    seq: r.u32()?,
                })
            })?),
            12 => RangeResponse::Record(self.opt(Self::record)?),
            13 => RangeResponse::Found(self.opt(|r| Ok((r.bytes()?, r.record()?)))?),
            14 => RangeResponse::Status(self.opt(Self::status)?),
            15 => RangeResponse::Present(self.bool()?),
            16 => RangeResponse::Done,
            17 => RangeResponse::Edge(self.opt(Self::edge)?),
            18 => RangeResponse::Meta(self.keys()?),
            19 => RangeResponse::Drained(self.ts()?),
            20 => RangeResponse::FragmentRows {
                rows: self.list(|r| Ok((r.bytes()?, Bytes::from(r.bytes()?))))?,
                fenced: self.bool()?,
                resume: self.opt(Self::bytes)?,
            },
            21 => RangeResponse::ExportRows {
                rows: self.list(|r| Ok((r.bytes()?, r.opt(Self::bytes)?.map(Bytes::from))))?,
                resume: self.opt(Self::bytes)?,
            },
            22 => RangeResponse::Txns(self.list(Self::txn_info)?),
            23 => RangeResponse::Kill(self.kill_outcome()?),
            24 => RangeResponse::IndexUse(self.list(Self::index_use)?),
            25 => RangeResponse::Queries(self.list(Self::query_info)?),
            26 => RangeResponse::QueryStopped(self.bool()?),
            t => return Err(malformed(format!("unknown response tag {t}"))),
        })
    }
}

#[cfg(test)]
#[path = "wire_tests.rs"]
mod tests;
