// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Running claimed jobs (database-engine.md §7; PD-755): handlers per kind, a context that
//! renews the lease while the handler works, and one step of a node's job loop
//! ([`run_once`]).

use rustegon_common::{Error, ErrorCode};

use crate::{
    jobs::{JobStore, Jobs, LEASE_RENEW_INTERVAL},
    record::{JobRecord, JobState},
};

/// The code that runs one kind of job. `run` resumes from `ctx.record().checkpoint` and calls
/// [`JobContext::heartbeat`] between steps; its steps must be idempotent from a checkpoint
/// (an adopter may redo the work done after the last stored one).
pub trait JobHandler: Send + Sync {
    /// The kind this handler runs.
    fn kind(&self) -> &str;

    /// Runs the job to its end.
    ///
    /// # Errors
    /// The job fails with the error's message; a lost lease or a cancellation from
    /// [`JobContext::heartbeat`] must be returned as is (the job is then not finished here).
    fn run(&self, ctx: &mut JobContext<'_>) -> Result<(), Error>;
}

/// Renews a job's lease: `(record, now_ms, progress, checkpoint)` → the stored record.
type Renew<'a> = dyn Fn(&JobRecord, i64, u16, Option<&[u8]>) -> Result<JobRecord, Error> + 'a;

/// What a running handler sees: its record and a heartbeat.
pub struct JobContext<'a> {
    record: JobRecord,
    node: u64,
    now_ms: &'a dyn Fn() -> i64,
    renew: &'a Renew<'a>,
    last_renew_ms: i64,
}

impl std::fmt::Debug for JobContext<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobContext")
            .field("job", &crate::jobs::hex(&self.record.id))
            .field("node", &self.node)
            .finish_non_exhaustive()
    }
}

impl JobContext<'_> {
    /// The job as of the last claim or renewal.
    #[must_use]
    pub fn record(&self) -> &JobRecord {
        &self.record
    }

    /// Reports `progress` and stores `checkpoint` if given; renews the lease when a
    /// checkpoint is given or [`LEASE_RENEW_INTERVAL`] passed since the last renewal.
    ///
    /// # Errors
    /// `PreconditionFailed` (lease lost) or `Cancelled`: the handler must stop and return it.
    pub fn heartbeat(&mut self, progress: u16, checkpoint: Option<&[u8]>) -> Result<(), Error> {
        let now = (self.now_ms)();
        let due = now.saturating_sub(self.last_renew_ms)
            >= i64::try_from(LEASE_RENEW_INTERVAL.as_millis()).unwrap_or(i64::MAX);
        if checkpoint.is_some() || due {
            self.record = (self.renew)(&self.record, now, progress, checkpoint)?;
            self.last_renew_ms = now;
        }
        Ok(())
    }
}

fn lost(e: &Error) -> bool {
    matches!(
        e.code(),
        ErrorCode::PreconditionFailed | ErrorCode::Cancelled
    )
}

/// One step of node `node`'s job loop: claims a job of a kind `handlers` run, runs it and
/// records its end. Returns the job's id and final state, or `None` when nothing was claimed.
/// A job whose lease was lost or that was cancelled while running is left as the store has it.
///
/// # Errors
/// Store errors of the claim or the finish.
pub fn run_once<S: JobStore>(
    jobs: &Jobs<S>,
    node: u64,
    handlers: &[&dyn JobHandler],
    now_ms: &dyn Fn() -> i64,
) -> Result<Option<([u8; 16], JobState)>, Error> {
    let kinds: Vec<&str> = handlers.iter().map(|h| h.kind()).collect();
    let start = now_ms();
    let Some(record) = jobs.claim(node, &kinds, start)? else {
        return Ok(None);
    };
    let id = record.id;
    let Some(handler) = handlers.iter().find(|h| h.kind() == record.kind) else {
        return Err(Error::new(
            ErrorCode::Internal,
            "claimed a job of no handler",
        ));
    };
    let renew = |r: &JobRecord, now: i64, progress: u16, checkpoint: Option<&[u8]>| {
        jobs.renew(&r.id, node, now, progress, checkpoint)
    };
    let mut ctx = JobContext {
        record,
        node,
        now_ms,
        renew: &renew,
        last_renew_ms: start,
    };
    match handler.run(&mut ctx) {
        Err(e) if lost(&e) => Ok(Some((id, jobs.get(&id)?.state))),
        outcome => {
            let outcome = outcome.map_err(|e| e.to_string());
            match jobs.finish(&id, node, now_ms(), &outcome) {
                Ok(r) => Ok(Some((id, r.state))),
                // Lost or cancelled between the last heartbeat and the end.
                Err(e) if lost(&e) => Ok(Some((id, jobs.get(&id)?.state))),
                Err(e) => Err(e),
            }
        }
    }
}
