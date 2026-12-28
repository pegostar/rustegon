// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! `rustegon.v1.XdcService` (ADR-049; FR-MDC-004): the target side (`CreateStream`,
//! `GetStream`, `ListStreams`, `DropStream`, `Failover`) over the engine's stream records and
//! the `xdc_stream` job, and the source side (`PullChanges`, `ReleaseSource`) over the
//! engine's exports. Access: `xdc_manage` on the cluster, checked by the gate. The source API
//! key of a stream is never returned.

use std::sync::Arc;

use rustegon_common::{Error, ErrorCode, Redacted};
use rustegon_engine::{
    EmbeddedDb,
    embedded::{StreamRecord, StreamState},
};
use rustegon_mvcc::Timestamp;
use rustegon_proto::v1::{self as pb, xdc_service_server};
use rustegon_security::audit::AuditEventKind;
use rustegon_xdc::{SourceClient, XDC_JOB_KIND};
use tonic::{Request, Response, Status};

use super::{
    data::DataGrpc,
    metadata::{context_from_request, respond, status_of},
};
use crate::{Completion, services::RequestContext};

/// `rustegon.v1.XdcService` over the data services.
#[derive(Debug, Clone)]
pub struct XdcGrpc(pub(crate) DataGrpc);

/// Keys of one `PullChanges` page when the caller asks for none, and the most it may ask.
const DEFAULT_PAGE_KEYS: u32 = 1_000;
const MAX_PAGE_KEYS: u32 = 10_000;

fn invalid(field: &str, why: &str) -> Error {
    Error::new(ErrorCode::InvalidArgument, format!("{field}: {why}")).with_detail("field", field)
}

fn hlc(t: Timestamp) -> pb::HlcTimestamp {
    pb::HlcTimestamp {
        wall_ns: t.wall,
        logical: t.logical,
    }
}

fn ts(t: Option<pb::HlcTimestamp>) -> Option<Timestamp> {
    t.map(|t| Timestamp::new(t.wall_ns, t.logical))
}

/// A stream id as its 16 bytes (32 hex digits, the job's id too).
fn id_bytes(id: &str) -> Result<[u8; 16], Error> {
    if id.len() != 32 {
        return Err(invalid("stream_id", "32 hex digits"));
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = id
            .get(2 * i..2 * i + 2)
            .and_then(|h| u8::from_str_radix(h, 16).ok())
            .ok_or_else(|| invalid("stream_id", "32 hex digits"))?;
    }
    Ok(out)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn state(s: StreamState) -> pb::StreamState {
    match s {
        StreamState::Bootstrapping => pb::StreamState::Bootstrapping,
        StreamState::Running => pb::StreamState::Running,
        StreamState::Failed => pb::StreamState::Failed,
        StreamState::FailedOver => pb::StreamState::FailedOver,
    }
}

/// The stream as reported: every field but the API key; the lag from `now`.
fn status(r: &StreamRecord, now: Timestamp) -> pb::StreamStatus {
    #[allow(clippy::cast_precision_loss)]
    let lag = r
        .frontier
        .map_or(0.0, |f| now.wall.saturating_sub(f.wall) as f64 / 1e9);
    pb::StreamStatus {
        name: r.name.clone(),
        id: r.id.clone(),
        source_addresses: r.source_addresses.clone(),
        source_database: r.source_database.clone(),
        target_database: r.target_database.clone(),
        state: state(r.state) as i32,
        frontier: r.frontier.map(hlc),
        lag_seconds: lag,
        error: r.error.clone().unwrap_or_default(),
    }
}

fn check_spec(spec: &pb::StreamSpec) -> Result<(), Error> {
    let name_ok = !spec.name.is_empty()
        && spec.name.len() <= 64
        && spec
            .name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !name_ok {
        return Err(invalid("spec.name", "1 to 64 of [A-Za-z0-9_-]"));
    }
    if spec.source_addresses.is_empty() {
        return Err(invalid("spec.source_addresses", "at least one host:port"));
    }
    for (field, value) in [
        ("spec.source_server_name", &spec.source_server_name),
        ("spec.source_ca_pem", &spec.source_ca_pem),
        ("spec.source_api_key", &spec.source_api_key),
        ("spec.source_database", &spec.source_database),
        ("spec.target_database", &spec.target_database),
    ] {
        if value.is_empty() {
            return Err(invalid(field, "required"));
        }
    }
    Ok(())
}

fn jobs(
    engine: &Arc<EmbeddedDb>,
) -> rustegon_jobs::Jobs<rustegon_backup::job_store::EngineJobStore> {
    rustegon_jobs::Jobs::new(rustegon_backup::job_store::EngineJobStore(Arc::clone(
        engine,
    )))
}

impl XdcGrpc {
    /// The engine, in cluster mode only: XDC needs closed timestamps, protected timestamps and
    /// durable jobs, which a single node has not (ADR-049 point 1).
    fn engine(&self, ctx: &RequestContext) -> Result<Arc<EmbeddedDb>, Status> {
        let engine = self.0.data()?.engine();
        if !engine.is_cluster() {
            let e = Error::new(
                ErrorCode::PreconditionFailed,
                "XDC streams need cluster mode (ADR-049)",
            )
            .with_detail("reason", "single_node");
            return Err(status_of(&e, &ctx.trace_id_hex()));
        }
        Ok(Arc::clone(engine))
    }

    fn now(&self) -> Timestamp {
        let wall = self
            .0
            .services
            .deps()
            .clock
            .wall()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
        Timestamp::new(wall, 0)
    }

    /// Runs `work` on the blocking pool for `ctx`; mutations are awaited past the deadline.
    async fn run<T: Send + 'static>(
        &self,
        ctx: &RequestContext,
        completion: Completion,
        work: impl FnOnce(Arc<EmbeddedDb>) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Status> {
        let engine = self.engine(ctx)?;
        self.0
            .services
            .deps()
            .executor
            .run(ctx, completion, move |_| work(engine))
            .await
            .map_err(|e| status_of(&e, &ctx.trace_id_hex()))
    }

    /// [`Self::run`] for a change of a stream, audited as `xdc_change` with its outcome.
    async fn change<T: Send + 'static>(
        &self,
        ctx: &RequestContext,
        op: &str,
        stream: &str,
        work: impl FnOnce(Arc<EmbeddedDb>) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Status> {
        let result = self.run(ctx, Completion::Await, work).await;
        if let Some(security) = self.0.services.security() {
            security
                .audit_outcome(ctx, AuditEventKind::XdcChange, op, stream, result.is_ok())
                .await;
        }
        result
    }
}

#[tonic::async_trait]
impl xdc_service_server::XdcService for XdcGrpc {
    async fn create_stream(
        &self,
        request: Request<pb::CreateStreamRequest>,
    ) -> Result<Response<pb::CreateStreamResponse>, Status> {
        let ctx = context_from_request(&request, self.0.services.deps())?;
        let trace_id = ctx.trace_id_hex();
        let spec = request.into_inner().spec.unwrap_or_default();
        check_spec(&spec).map_err(|e| status_of(&e, &trace_id))?;
        let mut id = [0u8; 16];
        self.0.services.deps().rng.fill_bytes(&mut id);
        let record = StreamRecord {
            name: spec.name,
            id: hex(&id),
            source_addresses: spec.source_addresses,
            source_server_name: spec.source_server_name,
            source_ca_pem: spec.source_ca_pem,
            source_api_key: Redacted::new(spec.source_api_key),
            source_database: spec.source_database,
            target_database: spec.target_database,
            state: StreamState::Bootstrapping,
            frontier: None,
            bootstrap: None,
            error: None,
        };
        let created_by = ctx.principal().map_or_else(String::new, |p| p.user.clone());
        let now_ms = i64::try_from(self.now().wall / 1_000_000).unwrap_or(i64::MAX);
        let (stored, now) = (record.clone(), self.now());
        self.change(&ctx, "create_stream", &record.name, move |engine| {
            engine.xdc_create_stream(&stored)?;
            jobs(&engine).create(
                id,
                XDC_JOB_KIND,
                stored.name.as_bytes().to_vec(),
                &created_by,
                now_ms,
            )?;
            Ok(())
        })
        .await?;
        Ok(respond(
            pb::CreateStreamResponse {
                stream: Some(status(&record, now)),
            },
            self.0.trailers(&ctx),
        ))
    }

    async fn get_stream(
        &self,
        request: Request<pb::GetStreamRequest>,
    ) -> Result<Response<pb::GetStreamResponse>, Status> {
        let ctx = context_from_request(&request, self.0.services.deps())?;
        let name = request.into_inner().name;
        let found = self
            .run(&ctx, Completion::Abandon, move |engine| {
                engine.xdc_stream(&name)
            })
            .await?;
        let Some(record) = found else {
            let e = Error::new(ErrorCode::NotFound, "XDC stream not found");
            return Err(status_of(&e, &ctx.trace_id_hex()));
        };
        Ok(respond(
            pb::GetStreamResponse {
                stream: Some(status(&record, self.now())),
            },
            self.0.trailers(&ctx),
        ))
    }

    async fn list_streams(
        &self,
        request: Request<pb::ListStreamsRequest>,
    ) -> Result<Response<pb::ListStreamsResponse>, Status> {
        let ctx = context_from_request(&request, self.0.services.deps())?;
        let records = self
            .run(&ctx, Completion::Abandon, |engine| engine.xdc_streams())
            .await?;
        let now = self.now();
        Ok(respond(
            pb::ListStreamsResponse {
                streams: records.iter().map(|r| status(r, now)).collect(),
            },
            self.0.trailers(&ctx),
        ))
    }

    async fn drop_stream(
        &self,
        request: Request<pb::DropStreamRequest>,
    ) -> Result<Response<pb::DropStreamResponse>, Status> {
        let ctx = context_from_request(&request, self.0.services.deps())?;
        let name = request.into_inner().name;
        let stream = name.clone();
        let dropped = self
            .change(&ctx, "drop_stream", &stream, move |engine| {
                let Some(record) = engine.xdc_stream(&name)? else {
                    return Ok(None);
                };
                jobs(&engine).cancel(&id_bytes(&record.id)?)?;
                engine.xdc_drop_stream(&name)?;
                // The target takes writes again (ADR-049 point 10).
                if record.state != StreamState::FailedOver {
                    engine.set_database_xdc(&record.target_database, None)?;
                }
                Ok(Some(record))
            })
            .await?;
        // The source's hold, best effort: it expires after the retention anyway.
        if let (Some(record), Some(network)) = (&dropped, self.0.services.network()) {
            let clock = Arc::clone(&self.0.services.deps().clock);
            match SourceClient::connect(record, Arc::clone(network), clock).await {
                Ok(client) => {
                    if let Err(e) = client.release(&record.id, &record.source_database).await {
                        tracing::warn!(stream = %record.name, error = %e, "XDC source hold not released");
                    }
                }
                Err(e) => {
                    tracing::warn!(stream = %record.name, error = %e, "XDC source unreachable");
                }
            }
        }
        Ok(respond(
            pb::DropStreamResponse {
                dropped: dropped.is_some(),
            },
            self.0.trailers(&ctx),
        ))
    }

    async fn failover(
        &self,
        request: Request<pb::FailoverRequest>,
    ) -> Result<Response<pb::FailoverResponse>, Status> {
        let ctx = context_from_request(&request, self.0.services.deps())?;
        let name = request.into_inner().name;
        let stream = name.clone();
        let cut = self
            .change(&ctx, "failover", &stream, move |engine| {
                let record = engine.xdc_stream(&name)?.ok_or_else(|| {
                    Error::new(ErrorCode::NotFound, format!("XDC stream {name} not found"))
                })?;
                // The job stops at its next heartbeat; a step it commits first is in the cut,
                // one it commits later is refused (`xdc_apply_step` reads the record).
                let cut = engine.xdc_failover(&name)?;
                jobs(&engine).cancel(&id_bytes(&record.id)?)?;
                Ok(cut)
            })
            .await?;
        Ok(respond(
            pb::FailoverResponse {
                cut: Some(hlc(cut)),
                causality_token: format!("1.{}.{}", cut.wall, cut.logical),
            },
            self.0.trailers(&ctx),
        ))
    }

    async fn pull_changes(
        &self,
        request: Request<pb::PullChangesRequest>,
    ) -> Result<Response<pb::PullChangesResponse>, Status> {
        let ctx = context_from_request(&request, self.0.services.deps())?;
        let r = request.into_inner();
        let trace_id = ctx.trace_id_hex();
        id_bytes(&r.stream_id).map_err(|e| status_of(&e, &trace_id))?;
        if r.database.is_empty() {
            return Err(status_of(&invalid("database", "required"), &trace_id));
        }
        let max = match r.max_keys {
            0 => DEFAULT_PAGE_KEYS,
            n => n.min(MAX_PAGE_KEYS),
        } as usize;
        let page = self
            .run(&ctx, Completion::Await, move |engine| {
                let resume = (!r.resume_key.is_empty()).then_some(r.resume_key.as_slice());
                engine.xdc_pull(&r.stream_id, &r.database, ts(r.from), ts(r.to), resume, max)
            })
            .await?;
        Ok(respond(
            pb::PullChangesResponse {
                to: Some(hlc(page.to)),
                collections: page
                    .collections
                    .into_iter()
                    .map(|c| pb::SourceCollection {
                        id: c.id,
                        name: c.name,
                        hashed: c.hashed,
                    })
                    .collect(),
                changes: page
                    .changes
                    .into_iter()
                    .map(|(key, value)| pb::ChangedKey { key, value })
                    .collect(),
                resume_key: page.resume.unwrap_or_default(),
            },
            self.0.trailers(&ctx),
        ))
    }

    async fn release_source(
        &self,
        request: Request<pb::ReleaseSourceRequest>,
    ) -> Result<Response<pb::ReleaseSourceResponse>, Status> {
        let ctx = context_from_request(&request, self.0.services.deps())?;
        let r = request.into_inner();
        id_bytes(&r.stream_id).map_err(|e| status_of(&e, &ctx.trace_id_hex()))?;
        let released = self
            .run(&ctx, Completion::Await, move |engine| {
                engine.xdc_release_source(&r.stream_id, &r.database)
            })
            .await?;
        Ok(respond(
            pb::ReleaseSourceResponse { released },
            self.0.trailers(&ctx),
        ))
    }
}
