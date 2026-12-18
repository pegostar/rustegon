// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Job record v1 (database-engine.md §7; PD-755): persisted and replicated, changes only per
//! implementation-rules.md §6; fixture `tests/fixtures/formats/job/1/record.bin`.
//!
//! Key `0x02 'o' ‖ id (16 bytes)`; value an `RDoc` with exactly the fields below. Decoders
//! refuse every other shape and never panic.

use rustegon_common::{Error, ErrorCode};
use rustegon_doc::{Document, Value, rdoc, value::BINARY_GENERIC};

/// Format version of a job record.
pub const JOB_FORMAT: i64 = 1;
/// The largest `progress` (100 %, in basis points).
pub const PROGRESS_DONE: u16 = 10_000;

const TYPE_JOB: &str = "job";
const PREFIX: [u8; 2] = [0x02, b'o'];
const F_FORMAT: &str = "job_format";
const F_TYPE: &str = "type";
const F_KIND: &str = "kind";
const F_STATE: &str = "state";
const F_LEASE_NODE: &str = "lease_node";
const F_LEASE_EXPIRY: &str = "lease_expiry_ms";
const F_PROGRESS: &str = "progress";
const F_CHECKPOINT: &str = "checkpoint";
const F_PAYLOAD: &str = "payload";
const F_CREATED_BY: &str = "created_by";
const F_CREATED_AT: &str = "created_at_ms";
const F_ERROR: &str = "error";
const FIELDS: [&str; 12] = [
    F_FORMAT,
    F_TYPE,
    F_KIND,
    F_STATE,
    F_LEASE_NODE,
    F_LEASE_EXPIRY,
    F_PROGRESS,
    F_CHECKPOINT,
    F_PAYLOAD,
    F_CREATED_BY,
    F_CREATED_AT,
    F_ERROR,
];

/// Where a job is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobState {
    /// Created, never claimed.
    Pending,
    /// Claimed by `lease_node` until `lease_expiry_ms`; after that any node may adopt it.
    Running,
    /// Finished (terminal).
    Succeeded,
    /// Finished with `error` (terminal).
    Failed,
    /// Cancelled by a user; its runner stops at its next heartbeat (terminal).
    Cancelled,
}

impl JobState {
    /// Whether nothing changes the job any more.
    #[must_use]
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Cancelled)
    }

    fn name(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "pending" => Self::Pending,
            "running" => Self::Running,
            "succeeded" => Self::Succeeded,
            "failed" => Self::Failed,
            "cancelled" => Self::Cancelled,
            _ => return None,
        })
    }
}

/// One durable job (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobRecord {
    /// The job's id (its key suffix).
    pub id: [u8; 16],
    /// Which handler runs it, e.g. `backup`.
    pub kind: String,
    /// Its state.
    pub state: JobState,
    /// The node holding its lease (`0`: none).
    pub lease_node: u64,
    /// The lease's end, in ms since the Unix epoch.
    pub lease_expiry_ms: i64,
    /// Progress in basis points (0..=10000).
    pub progress: u16,
    /// Where an adopting node resumes (handler-defined bytes).
    pub checkpoint: Vec<u8>,
    /// The job's input (handler-defined bytes).
    pub payload: Vec<u8>,
    /// The principal that created it.
    pub created_by: String,
    /// Creation time, in ms since the Unix epoch.
    pub created_at_ms: i64,
    /// Why it failed (`Failed` only).
    pub error: Option<String>,
}

/// The key of job `id`: `0x02 'o' ‖ id`.
#[must_use]
pub fn job_key(id: &[u8; 16]) -> Vec<u8> {
    let mut key = PREFIX.to_vec();
    key.extend_from_slice(id);
    key
}

/// The prefix of every job key.
#[must_use]
pub fn job_prefix() -> Vec<u8> {
    PREFIX.to_vec()
}

fn corrupt(what: impl std::fmt::Display) -> Error {
    Error::new(ErrorCode::StorageCorruption, format!("job record: {what}"))
}

fn binary(data: &[u8]) -> Value {
    Value::Binary {
        subtype: BINARY_GENERIC,
        data: data.to_vec(),
    }
}

/// Encodes record v1 (module docs). The id is the key, not part of the value.
///
/// # Errors
/// A `lease_node` above `i64::MAX`; `RDoc` encoding errors.
pub fn encode_job(r: &JobRecord) -> Result<Vec<u8>, Error> {
    let node = i64::try_from(r.lease_node).map_err(|_| corrupt("lease_node too large"))?;
    let mut d = Document::new();
    d.insert(F_FORMAT, Value::Int64(JOB_FORMAT));
    d.insert(F_TYPE, Value::String(TYPE_JOB.into()));
    d.insert(F_KIND, Value::String(r.kind.clone()));
    d.insert(F_STATE, Value::String(r.state.name().into()));
    d.insert(F_LEASE_NODE, Value::Int64(node));
    d.insert(F_LEASE_EXPIRY, Value::Int64(r.lease_expiry_ms));
    d.insert(F_PROGRESS, Value::Int64(i64::from(r.progress)));
    d.insert(F_CHECKPOINT, binary(&r.checkpoint));
    d.insert(F_PAYLOAD, binary(&r.payload));
    d.insert(F_CREATED_BY, Value::String(r.created_by.clone()));
    d.insert(F_CREATED_AT, Value::Int64(r.created_at_ms));
    d.insert(F_ERROR, r.error.clone().map_or(Value::Null, Value::String));
    rdoc::encode(&d).map_err(|e| corrupt(e.to_string()))
}

/// Decodes record v1 stored under `key`.
///
/// # Errors
/// `StorageCorruption` for anything but a well-formed v1 record (never panics).
pub fn decode_job(key: &[u8], bytes: &[u8]) -> Result<JobRecord, Error> {
    let id: [u8; 16] = key
        .strip_prefix(&PREFIX[..])
        .and_then(|rest| rest.try_into().ok())
        .ok_or_else(|| corrupt("bad key"))?;
    let d = rdoc::decode(bytes).map_err(|e| corrupt(e.to_string()))?;
    if let Some((name, _)) = d.iter().find(|(n, _)| !FIELDS.contains(n)) {
        return Err(corrupt(format!("unknown field {name:?}")));
    }
    let int = |n: &str| match d.get(n) {
        Some(Value::Int64(v)) => Ok(*v),
        _ => Err(corrupt(format!("{n} missing or not an integer"))),
    };
    let text = |n: &str| match d.get(n) {
        Some(Value::String(s)) => Ok(s.clone()),
        _ => Err(corrupt(format!("{n} missing or not a string"))),
    };
    let bytes_of = |n: &str| match d.get(n) {
        Some(Value::Binary {
            subtype: BINARY_GENERIC,
            data,
        }) => Ok(data.clone()),
        _ => Err(corrupt(format!("{n} missing or not binary"))),
    };
    if int(F_FORMAT)? != JOB_FORMAT {
        return Err(corrupt("unsupported job_format"));
    }
    if text(F_TYPE)? != TYPE_JOB {
        return Err(corrupt("type is not \"job\""));
    }
    let state = JobState::parse(&text(F_STATE)?).ok_or_else(|| corrupt("unknown state"))?;
    let progress = u16::try_from(int(F_PROGRESS)?)
        .ok()
        .filter(|p| *p <= PROGRESS_DONE)
        .ok_or_else(|| corrupt("progress out of range"))?;
    let error = match d.get(F_ERROR) {
        Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        _ => return Err(corrupt("error missing or not a string")),
    };
    Ok(JobRecord {
        id,
        kind: text(F_KIND)?,
        state,
        lease_node: u64::try_from(int(F_LEASE_NODE)?).map_err(|_| corrupt("negative node"))?,
        lease_expiry_ms: int(F_LEASE_EXPIRY)?,
        progress,
        checkpoint: bytes_of(F_CHECKPOINT)?,
        payload: bytes_of(F_PAYLOAD)?,
        created_by: text(F_CREATED_BY)?,
        created_at_ms: int(F_CREATED_AT)?,
        error,
    })
}
