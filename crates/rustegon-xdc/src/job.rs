// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The stream job on the target (ADR-049 points 2, 3, 5, 11; crate docs).

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use rustegon_common::{Error, ErrorCode};
use rustegon_engine::{
    EmbeddedDb,
    embedded::{SourceCollection, StreamRecord, StreamState},
};
use rustegon_jobs::{JobContext, JobHandler, LEASE_RENEW_INTERVAL};
use rustegon_mvcc::Timestamp;
use rustegon_proto::v1 as pb;
use rustegon_sim_api::{Clock, Network};

use crate::client::SourceClient;

/// The job kind of a stream.
pub const XDC_JOB_KIND: &str = "xdc_stream";
/// Default pause between two steps (`xdc.poll_interval_ms`, point 11).
pub const XDC_POLL_INTERVAL: Duration = Duration::from_secs(1);
/// Keys of one step before it is pulled again with a lower end (point 3).
pub const XDC_STEP_MAX_KEYS: usize = 10_000;
/// Bytes of one step before it is pulled again with a lower end (point 3).
pub const XDC_STEP_MAX_BYTES: usize = 16 << 20;
/// Keys asked per page, at most ([`next_page`]).
const PAGE_KEYS: u32 = 1_000;
/// The first page of a run (PD-801): small, because the run may have just adopted the job from
/// a node whose steps were too slow, and what that node had learned is lost with it.
const FIRST_PAGE_KEYS: u32 = 32;

/// The RPO of every stream this node runs (`rustegon_xdc_lag_seconds{stream}`, point 11):
/// target wall clock minus the frontier's wall time.
#[derive(Debug, Default)]
pub struct XdcLag(Mutex<BTreeMap<String, f64>>);

impl XdcLag {
    /// The current values, by stream.
    #[must_use]
    pub fn snapshot(&self) -> Vec<(String, f64)> {
        self.0
            .lock()
            .map(|m| m.iter().map(|(k, v)| (k.clone(), *v)).collect())
            .unwrap_or_default()
    }

    fn set(&self, stream: &str, seconds: f64) {
        if let Ok(mut m) = self.0.lock() {
            m.insert(stream.to_owned(), seconds);
        }
    }

    fn remove(&self, stream: &str) {
        if let Ok(mut m) = self.0.lock() {
            m.remove(stream);
        }
    }
}

/// Runs stream jobs (crate docs).
pub struct XdcStreamHandler {
    engine: Arc<EmbeddedDb>,
    runtime: tokio::runtime::Handle,
    network: Arc<dyn Network>,
    clock: Arc<dyn Clock>,
    lag: Arc<XdcLag>,
    poll_interval: Duration,
}

impl std::fmt::Debug for XdcStreamHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XdcStreamHandler").finish_non_exhaustive()
    }
}

fn ts_of(t: Option<pb::HlcTimestamp>) -> Result<Timestamp, Error> {
    let t = t.ok_or_else(|| Error::new(ErrorCode::Internal, "XDC source sent no step end"))?;
    Ok(Timestamp::new(t.wall_ns, t.logical))
}

fn pb_ts(t: Timestamp) -> pb::HlcTimestamp {
    pb::HlcTimestamp {
        wall_ns: t.wall,
        logical: t.logical,
    }
}

/// A step end between `from` and `r`, about halfway in wall time (point 3); `r` when none fits.
fn halve(from: Timestamp, r: Timestamp) -> Timestamp {
    let mid = Timestamp::new(from.wall + r.wall.saturating_sub(from.wall) / 2, 0);
    if mid > from {
        mid
    } else {
        Timestamp::new(from.wall, from.logical.saturating_add(1)).min(r)
    }
}

/// The page after a step that took `took` (PD-788, PD-801). The job's lease is renewed between
/// steps only, so a step must stay well within it: past the lease another node starts the same
/// step, and the two hold each other up. The page is halved, down to one key, after a step
/// longer than [`LEASE_RENEW_INTERVAL`] or whose transaction ran out of time (`RGN-2003`), and
/// doubled, up to [`PAGE_KEYS`], after a step under half of it that the page had `limited`: a
/// quick step with little to do says nothing about a full one. A step's key budget follows the
/// page ([`XDC_STEP_MAX_KEYS`] at a full page).
fn next_page(page: u32, took: Duration, limited: bool, timed_out: bool) -> u32 {
    if timed_out || took > LEASE_RENEW_INTERVAL {
        (page / 2).max(1)
    } else if limited && took < LEASE_RENEW_INTERVAL / 2 {
        page.saturating_mul(2).min(PAGE_KEYS)
    } else {
        page
    }
}

/// Errors after which the stream cannot go on by itself: it stops in `FAILED`.
fn fatal(e: &Error) -> bool {
    matches!(
        e.code(),
        ErrorCode::ReadTimestampTooOld
            | ErrorCode::TransactionTooLarge
            | ErrorCode::StorageCorruption
            | ErrorCode::PreconditionFailed
            | ErrorCode::InvalidArgument
    )
}

/// One pulled step: its end, the source's collections and every changed key; `true` when it
/// went past the step bounds (then not every page was read).
struct Pulled {
    to: Timestamp,
    collections: Vec<SourceCollection>,
    changes: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    too_big: bool,
}

fn collections_of(page: &pb::PullChangesResponse) -> Vec<SourceCollection> {
    page.collections
        .iter()
        .map(|c| SourceCollection {
            id: c.id,
            name: c.name.clone(),
            hashed: c.hashed,
        })
        .collect()
}

impl XdcStreamHandler {
    /// A handler applying through `engine`, its calls to sources made on `runtime` through
    /// `network`, reporting each stream's lag into `lag`, pausing `poll_interval` between two
    /// steps (`xdc.poll_interval_ms`).
    #[must_use]
    pub fn new(
        engine: Arc<EmbeddedDb>,
        runtime: tokio::runtime::Handle,
        network: Arc<dyn Network>,
        clock: Arc<dyn Clock>,
        lag: Arc<XdcLag>,
        poll_interval: Duration,
    ) -> Self {
        Self {
            engine,
            runtime,
            network,
            clock,
            lag,
            poll_interval,
        }
    }

    fn sleep(&self) {
        self.runtime.block_on(self.clock.sleep(self.poll_interval));
    }

    fn now(&self) -> Timestamp {
        let wall = self
            .clock
            .wall()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
        Timestamp::new(wall, 0)
    }

    /// Marks the stream failed with `e`, the error of a step that started from `before` (it
    /// stays so until dropped), unless the stream moved on meanwhile: another runner then
    /// overtook this one, and its error says nothing about the stream (PD-774).
    fn fail(&self, before: &StreamRecord, e: &Error) -> Result<(), Error> {
        let failed = self
            .engine
            .xdc_fail_stream(before, &format!("{}: {e}", e.code()))?;
        if failed {
            tracing::error!(stream = %before.name, code = %e.code(), error = %e, "XDC stream stopped");
        } else {
            tracing::warn!(stream = %before.name, code = %e.code(), error = %e,
                "XDC step of an overtaken runner failed; the stream goes on");
        }
        Ok(())
    }

    /// Pulls a whole step of `record` above `from` ending at `to` (or where the source
    /// chooses), stopping past the bounds when `bounded`.
    async fn pull_step(
        client: &SourceClient,
        record: &StreamRecord,
        from: Timestamp,
        to: Option<Timestamp>,
        bounded: Option<usize>,
    ) -> Result<Pulled, Error> {
        let request = |to: Option<Timestamp>, resume: Vec<u8>| pb::PullChangesRequest {
            stream_id: record.id.clone(),
            database: record.source_database.clone(),
            from: Some(pb_ts(from)),
            to: to.map(pb_ts),
            resume_key: resume,
            max_keys: PAGE_KEYS,
        };
        let first = client.pull(request(to, Vec::new())).await?;
        let to = ts_of(first.to)?;
        let collections = collections_of(&first);
        let mut changes = Vec::new();
        let mut bytes = 0usize;
        let mut page = first;
        loop {
            for c in page.changes {
                bytes += c.key.len() + c.value.as_ref().map_or(0, Vec::len);
                changes.push((c.key, c.value));
            }
            if bounded
                .is_some_and(|max_keys| changes.len() > max_keys || bytes > XDC_STEP_MAX_BYTES)
            {
                return Ok(Pulled {
                    to,
                    collections,
                    changes,
                    too_big: true,
                });
            }
            if page.resume_key.is_empty() {
                return Ok(Pulled {
                    to,
                    collections,
                    changes,
                    too_big: false,
                });
            }
            page = client
                .pull(request(Some(to), std::mem::take(&mut page.resume_key)))
                .await?;
        }
    }

    /// One step of `record` (points 2, 3, 5); `true` when the page limited it, so that more is
    /// waiting and another one follows at once (a bootstrap page, a step pulled again shorter).
    async fn step(
        &self,
        client: &SourceClient,
        record: &StreamRecord,
        page_keys: u32,
    ) -> Result<bool, Error> {
        let Some(from) = record.frontier else {
            // Bootstrap: one page per transaction; the frontier comes with the last one.
            let (to, resume) = record
                .bootstrap
                .clone()
                .map_or((None, Vec::new()), |(t, r)| (Some(t), r));
            let page = client
                .pull(pb::PullChangesRequest {
                    stream_id: record.id.clone(),
                    database: record.source_database.clone(),
                    from: None,
                    to: to.map(pb_ts),
                    resume_key: resume,
                    max_keys: page_keys,
                })
                .await?;
            let to = ts_of(page.to)?;
            let collections = collections_of(&page);
            let mut after = record.clone();
            if page.resume_key.is_empty() {
                after.frontier = Some(to);
                after.bootstrap = None;
                after.state = StreamState::Running;
            } else {
                after.bootstrap = Some((to, page.resume_key.clone()));
            }
            let changes: Vec<_> = page.changes.into_iter().map(|c| (c.key, c.value)).collect();
            self.engine
                .xdc_apply_step(&collections, &changes, record, &after)?;
            return Ok(true);
        };
        let mut to = None;
        let pulled = loop {
            // [`XDC_STEP_MAX_KEYS`] at a full page, less after timeouts ([`next_page`]).
            let budget = usize::try_from(page_keys).unwrap_or(usize::MAX)
                * (XDC_STEP_MAX_KEYS / PAGE_KEYS as usize);
            let pulled = Self::pull_step(client, record, from, to, Some(budget)).await?;
            if !pulled.too_big {
                break pulled;
            }
            let lower = halve(from, pulled.to);
            if lower < pulled.to {
                to = Some(lower);
                continue;
            }
            // One source timestamp: applied whole (point 3).
            break Self::pull_step(client, record, from, Some(pulled.to), None).await?;
        };
        if pulled.to <= from {
            return Ok(false);
        }
        let mut after = record.clone();
        after.frontier = Some(pulled.to);
        after.state = StreamState::Running;
        self.engine
            .xdc_apply_step(&pulled.collections, &pulled.changes, record, &after)?;
        Ok(to.is_some())
    }
}

impl JobHandler for XdcStreamHandler {
    fn kind(&self) -> &str {
        XDC_JOB_KIND
    }

    fn run(&self, ctx: &mut JobContext<'_>) -> Result<(), Error> {
        let name = String::from_utf8(ctx.record().payload.clone())
            .map_err(|_| Error::new(ErrorCode::Internal, "XDC job payload is not a name"))?;
        let mut client: Option<SourceClient> = None;
        let mut page_keys = FIRST_PAGE_KEYS;
        loop {
            // A lost lease or a cancellation (failover, drop) ends the run here.
            ctx.heartbeat(0, None)?;
            let Some(record) = self.engine.xdc_stream(&name)? else {
                self.lag.remove(&name);
                return Ok(());
            };
            if matches!(record.state, StreamState::Failed | StreamState::FailedOver) {
                self.lag.remove(&name);
                return Ok(());
            }
            if let Some(f) = record.frontier {
                #[allow(clippy::cast_precision_loss)]
                let lag = self.now().wall.saturating_sub(f.wall) as f64 / 1e9;
                self.lag.set(&name, lag);
            }
            let connected = match &client {
                Some(c) => Ok(c.clone()),
                None => self.runtime.block_on(SourceClient::connect(
                    &record,
                    Arc::clone(&self.network),
                    Arc::clone(&self.clock),
                )),
            };
            let started = self.clock.monotonic();
            let outcome = match connected {
                Ok(c) => {
                    client = Some(c.clone());
                    self.runtime.block_on(self.step(&c, &record, page_keys))
                }
                Err(e) => Err(e),
            };
            let timed_out = matches!(&outcome, Err(e) if e.code() == ErrorCode::TransactionTimeout);
            let took = self.clock.monotonic().saturating_sub(started);
            let limited = matches!(outcome, Ok(true));
            page_keys = next_page(page_keys, took, limited, timed_out);
            match outcome {
                Ok(true) => {}
                Ok(false) => self.sleep(),
                // The record changed under the step (failover, drop): the next round sees it.
                Err(e) if e.code() == ErrorCode::Cancelled => {}
                Err(e) if fatal(&e) => self.fail(&record, &e)?,
                Err(e) => {
                    tracing::warn!(stream = %name, code = %e.code(), error = %e, "XDC step failed; retrying");
                    client = None;
                    self.sleep();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PD-788: a step that ran out of its transaction's time halves the page, down to one key;
    /// quick steps the page limited double it back, up to the full page.
    #[test]
    fn pd_788_the_page_halves_after_a_timeout_and_grows_back() {
        let quick = Duration::from_millis(100);
        let mut page = PAGE_KEYS;
        for want in [500, 250, 125, 62, 31, 15, 7, 3, 1, 1] {
            page = next_page(page, Duration::from_secs(60), false, true);
            assert_eq!(page, want);
        }
        for want in [2, 4, 8, 16, 32, 64, 128, 256, 512, 1000, 1000] {
            page = next_page(page, quick, true, false);
            assert_eq!(page, want);
        }
    }

    /// PD-801: a committed step that used too much of the job's lease halves the page too, one
    /// in between keeps it, and a quick step with nothing more waiting does not grow it.
    #[test]
    fn pd_801_the_page_keeps_a_step_within_the_job_lease() {
        let page = |secs, limited| next_page(200, Duration::from_secs(secs), limited, false);
        assert_eq!(page(11, true), 100);
        assert_eq!(page(7, true), 200);
        assert_eq!(page(1, true), 400);
        assert_eq!(page(1, false), 200);
    }

    /// ADR-049 point 3: a halved end lies strictly between `from` and `r` while one fits, and
    /// is `r` once `from` and `r` are adjacent.
    #[test]
    fn adr_049_halving_stays_between_from_and_the_end() {
        let from = Timestamp::new(1_000, 5);
        let r = Timestamp::new(3_000, 0);
        let h = halve(from, r);
        assert!(from < h && h < r, "{h:?}");
        assert_eq!(h, Timestamp::new(2_000, 0));
        let near = Timestamp::new(1_000, 6);
        assert_eq!(halve(from, near), near);
        let next_wall = Timestamp::new(1_001, 0);
        let h = halve(from, next_wall);
        assert!(from < h && h <= next_wall, "{h:?}");
    }
}
