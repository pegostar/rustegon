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
use rustegon_jobs::{JobContext, JobHandler};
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
/// Keys asked per page.
const PAGE_KEYS: u32 = 1_000;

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
        bounded: bool,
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
            if bounded && (changes.len() > XDC_STEP_MAX_KEYS || bytes > XDC_STEP_MAX_BYTES) {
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

    /// One step of `record` (points 2, 3, 5); `true` when another one may follow at once (a
    /// bootstrap page).
    async fn step(&self, client: &SourceClient, record: &StreamRecord) -> Result<bool, Error> {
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
                    max_keys: PAGE_KEYS,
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
            let pulled = Self::pull_step(client, record, from, to, true).await?;
            if !pulled.too_big {
                break pulled;
            }
            let lower = halve(from, pulled.to);
            if lower < pulled.to {
                to = Some(lower);
                continue;
            }
            // One source timestamp: applied whole (point 3).
            break Self::pull_step(client, record, from, Some(pulled.to), false).await?;
        };
        if pulled.to <= from {
            return Ok(false);
        }
        let mut after = record.clone();
        after.frontier = Some(pulled.to);
        after.state = StreamState::Running;
        self.engine
            .xdc_apply_step(&pulled.collections, &pulled.changes, record, &after)?;
        Ok(false)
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
            let outcome = match connected {
                Ok(c) => {
                    client = Some(c.clone());
                    self.runtime.block_on(self.step(&c, &record))
                }
                Err(e) => Err(e),
            };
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
