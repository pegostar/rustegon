// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Leased durable jobs over a transactional store (database-engine.md §7; PD-755; TC-ENG-003).
//!
//! **Leases.** A node runs a job only while it holds the job's lease: [`Jobs::claim`] takes a
//! pending job, or a running one whose lease expired, for [`LEASE_DURATION`]; the runner
//! renews it at least every [`LEASE_RENEW_INTERVAL`] ([`Jobs::renew`]), storing its progress
//! and checkpoint. A node that dies stops renewing; once the lease expired another node claims
//! the job and resumes from the last stored checkpoint. Every change is one serializable
//! transaction of the store that reads the record first, so two nodes never both hold an
//! unexpired lease: the second claim reads the first one's record (or conflicts with it) and
//! sees the lease held. A renewal by a node whose lease was taken over fails with
//! `PreconditionFailed` and the runner stops; work it did after its last renewal may be redone
//! by the adopter, so a handler's steps must be idempotent from a checkpoint.
//!
//! **Time.** Leases are wall-clock milliseconds read by the caller (`now_ms`), so the
//! simulator drives them; a skew between nodes shortens or lengthens a lease by the skew,
//! which the cluster's clock-offset bound (ADR-044, 500 ms) keeps far below the 30 s lease.

use std::{fmt::Write as _, time::Duration};

use rustegon_catalog::{CatalogRead, Mutation};
use rustegon_common::{Error, ErrorCode};

use crate::record::{
    JobRecord, JobState, PROGRESS_DONE, decode_job, encode_job, job_key, job_prefix,
};

/// How long a claim or renewal holds a job (database-engine.md §7).
pub const LEASE_DURATION: Duration = Duration::from_secs(30);
/// How often a runner renews its lease (database-engine.md §7).
pub const LEASE_RENEW_INTERVAL: Duration = Duration::from_secs(10);

fn ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// A transaction of a [`JobStore`]: reads see its own writes.
pub trait JobTxn: CatalogRead {
    /// Buffers `mutations` (system keys only), applied at commit.
    ///
    /// # Errors
    /// A key outside the system keyspace.
    fn apply(&mut self, mutations: Vec<Mutation>) -> Result<(), Error>;
}

/// Where job records live: a serializable transaction per call, retried by the store on
/// conflicts (the body must be repeatable).
pub trait JobStore {
    /// Runs `body` in one transaction and commits it when `body` succeeds.
    ///
    /// # Errors
    /// The body's error (nothing is written), transaction errors.
    fn transact<T>(
        &self,
        body: &mut dyn FnMut(&mut dyn JobTxn) -> Result<T, Error>,
    ) -> Result<T, Error>;
}

fn not_found() -> Error {
    Error::new(ErrorCode::NotFound, "job not found")
}

fn lease_lost(id: &[u8; 16]) -> Error {
    Error::new(
        ErrorCode::PreconditionFailed,
        format!("lease of job {} lost; another node adopted it", hex(id)),
    )
}

/// The id as 32 lowercase hex digits (logs, messages, protection owners).
#[must_use]
pub fn hex(id: &[u8; 16]) -> String {
    id.iter().fold(String::with_capacity(32), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn load(t: &dyn JobTxn, id: &[u8; 16]) -> Result<JobRecord, Error> {
    let key = job_key(id);
    let bytes = t.get(&key)?.ok_or_else(not_found)?;
    decode_job(&key, &bytes)
}

fn store(t: &mut dyn JobTxn, r: &JobRecord) -> Result<(), Error> {
    t.apply(vec![Mutation::Put {
        key: job_key(&r.id),
        value: encode_job(r)?,
    }])
}

/// The job API over a store (module docs).
#[derive(Debug)]
pub struct Jobs<S> {
    store: S,
}

impl<S: JobStore> Jobs<S> {
    /// Jobs kept in `store`.
    pub fn new(store: S) -> Self {
        Self { store }
    }

    /// The store.
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Creates a pending job `id` of `kind` with `payload`.
    ///
    /// # Errors
    /// `AlreadyExists` for a taken id; store errors.
    pub fn create(
        &self,
        id: [u8; 16],
        kind: &str,
        payload: Vec<u8>,
        created_by: &str,
        now_ms: i64,
    ) -> Result<JobRecord, Error> {
        let record = JobRecord {
            id,
            kind: kind.to_owned(),
            state: JobState::Pending,
            lease_node: 0,
            lease_expiry_ms: 0,
            progress: 0,
            checkpoint: Vec::new(),
            payload,
            created_by: created_by.to_owned(),
            created_at_ms: now_ms,
            error: None,
        };
        self.store.transact(&mut |t| {
            if t.get(&job_key(&id))?.is_some() {
                return Err(Error::new(ErrorCode::AlreadyExists, "job id taken"));
            }
            store(t, &record)
        })?;
        Ok(record)
    }

    /// Job `id`.
    ///
    /// # Errors
    /// `NotFound`; store errors; a corrupt record.
    pub fn get(&self, id: &[u8; 16]) -> Result<JobRecord, Error> {
        self.store.transact(&mut |t| load(t, id))
    }

    /// Every job, in id order.
    ///
    /// # Errors
    /// Store errors; a corrupt record.
    pub fn list(&self) -> Result<Vec<JobRecord>, Error> {
        self.store.transact(&mut |t| {
            t.scan_prefix(&job_prefix())?
                .iter()
                .map(|(k, v)| decode_job(k, v))
                .collect()
        })
    }

    /// Claims for `node` the first job of one of `kinds` that is pending, or running with an
    /// expired lease (adoption), until `now_ms + LEASE_DURATION`; `None` when there is none.
    ///
    /// # Errors
    /// Store errors; a corrupt record.
    pub fn claim(
        &self,
        node: u64,
        kinds: &[&str],
        now_ms: i64,
    ) -> Result<Option<JobRecord>, Error> {
        self.store.transact(&mut |t| {
            for (k, v) in t.scan_prefix(&job_prefix())? {
                let mut r = decode_job(&k, &v)?;
                let free = match r.state {
                    JobState::Pending => true,
                    JobState::Running => r.lease_expiry_ms <= now_ms,
                    _ => false,
                };
                if free && kinds.contains(&r.kind.as_str()) {
                    r.state = JobState::Running;
                    r.lease_node = node;
                    r.lease_expiry_ms = now_ms.saturating_add(ms(LEASE_DURATION));
                    store(t, &r)?;
                    return Ok(Some(r));
                }
            }
            Ok(None)
        })
    }

    /// Renews `node`'s lease of job `id` and stores `progress` and, if given, `checkpoint`.
    ///
    /// # Errors
    /// `PreconditionFailed` when `node` no longer holds an unexpired lease (adopted);
    /// `Cancelled` when the job was cancelled; `NotFound`; store errors.
    pub fn renew(
        &self,
        id: &[u8; 16],
        node: u64,
        now_ms: i64,
        progress: u16,
        checkpoint: Option<&[u8]>,
    ) -> Result<JobRecord, Error> {
        self.store.transact(&mut |t| {
            let mut r = held(t, id, node, now_ms)?;
            r.lease_expiry_ms = now_ms.saturating_add(ms(LEASE_DURATION));
            r.progress = progress.min(PROGRESS_DONE);
            if let Some(c) = checkpoint {
                r.checkpoint = c.to_vec();
            }
            store(t, &r)?;
            Ok(r)
        })
    }

    /// Ends job `id`, held by `node`: `Succeeded` for `Ok`, `Failed` with the message for
    /// `Err`.
    ///
    /// # Errors
    /// As [`Self::renew`].
    pub fn finish(
        &self,
        id: &[u8; 16],
        node: u64,
        now_ms: i64,
        outcome: &Result<(), String>,
    ) -> Result<JobRecord, Error> {
        self.store.transact(&mut |t| {
            let mut r = held(t, id, node, now_ms)?;
            r.lease_node = 0;
            r.lease_expiry_ms = 0;
            match outcome {
                Ok(()) => {
                    r.state = JobState::Succeeded;
                    r.progress = PROGRESS_DONE;
                }
                Err(message) => {
                    r.state = JobState::Failed;
                    r.error = Some(message.clone());
                }
            }
            store(t, &r)?;
            Ok(r)
        })
    }

    /// Cancels job `id` unless it already ended; its runner stops at its next renewal.
    /// Returns the job's state afterwards.
    ///
    /// # Errors
    /// `NotFound`; store errors.
    pub fn cancel(&self, id: &[u8; 16]) -> Result<JobState, Error> {
        self.store.transact(&mut |t| {
            let mut r = load(t, id)?;
            if !r.state.is_terminal() {
                r.state = JobState::Cancelled;
                r.lease_node = 0;
                r.lease_expiry_ms = 0;
                store(t, &r)?;
            }
            Ok(r.state)
        })
    }
}

/// Job `id` if `node` holds its unexpired lease (module docs).
fn held(t: &dyn JobTxn, id: &[u8; 16], node: u64, now_ms: i64) -> Result<JobRecord, Error> {
    let r = load(t, id)?;
    match r.state {
        JobState::Cancelled => Err(Error::new(ErrorCode::Cancelled, "job cancelled")),
        JobState::Running if r.lease_node == node && r.lease_expiry_ms > now_ms => Ok(r),
        _ => Err(lease_lost(id)),
    }
}
