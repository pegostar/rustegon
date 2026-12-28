// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The internal range protocol between nodes (M6 wave 3 lane GW; protocol.md §11; PD-551,
//! PD-557): a gateway's coordinator sends one range request frame
//! (`rustegon_txn` range request frame v1) to the leaseholder of the range and gets its response
//! frame back.
//!
//! *Transport:* an HTTP/2 POST of the frame to [`RANGE_RPC_PATH`] on the peer tunnel to the
//! leaseholder (`rustegon-cluster::peer::tunnel`, the same tunnels and request server as
//! call-level forwarding, PD-480), answered `200` with the response frame; errors of the
//! evaluation travel inside the frame. *Security:* the path is served only by the tunnel's
//! request server ([`super::ForwardedServer`]), whose peer authenticated with the node role
//! (ADR-035); the client listener never serves it (it answers as for any unknown path). It
//! carries the trace id of the client's request (`traceparent`, NFR-OBS-001) but no client identity: the gateway authenticated and authorized the client before its
//! coordinator ran (the request is the coordinator's, not the client's). *Bounds:* a frame of
//! at most [`MAX_FRAME`] each way; the wait for an answer is the request's deadline, at most
//! [`RANGE_WAIT`]. *Failures:* no connection to the target node is [`SendError::NotSent`]
//! (nothing ran); a lost or late answer is [`SendError::Lost`] (it may have run).

use std::{
    collections::BTreeMap,
    io,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use bytes::Bytes;
use http_body::Body;
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustegon_common::{
    Error, ErrorCode,
    trace::{self, TraceBytes},
};
use rustegon_engine::embedded::{RangeSender, SendError};

use super::{ForwardRoute, metadata::TRACEPARENT, server::log_slow};
use crate::services::{
    Services,
    context::{TraceContext, traceparent_of},
};

/// The path of the internal range RPC on a peer tunnel (versioned with the frame, PD-551).
pub const RANGE_RPC_PATH: &str = "/rustegon.internal.v1.Range/Eval";

/// Largest request or response frame (a scan part's rows, a commit's keys).
pub const MAX_FRAME: usize = 64 << 20;

/// Longest wait for an answer, also for a request without a deadline.
pub const RANGE_WAIT: Duration = Duration::from_secs(60);

/// Serves one range request that arrived through a peer tunnel (module docs): the frame is
/// evaluated on the blocking pool by this node's coordinator.
pub(crate) async fn serve<B>(
    services: &Services,
    request: http::Request<B>,
) -> http::Response<tonic::body::Body>
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<tonic::codegen::StdError>,
{
    let trace = request
        .headers()
        .get(TRACEPARENT)
        .and_then(|v| TraceContext::parse(v.to_str().ok()?))
        .map(|t| *t.trace_id.as_bytes());
    let started = services.deps().clock.monotonic();
    let frame = match Limited::new(request.into_body(), MAX_FRAME).collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(e) => {
            tracing::debug!(error = %e, "range request body refused");
            return status(http::StatusCode::PAYLOAD_TOO_LARGE);
        }
    };
    let Some(data) = services.data() else {
        return status(http::StatusCode::NOT_FOUND);
    };
    let engine = Arc::clone(data.engine());
    let evaluated = tokio::task::spawn_blocking(move || {
        trace::scope(trace, || {
            tracing::debug!("range request of another node");
            engine.serve_range_request(&frame)
        })
    })
    .await;
    if let Some(trace) = trace {
        // The gateway's slow request says which call was slow, this one on which node.
        let took = services.deps().clock.monotonic().saturating_sub(started);
        log_slow(
            RANGE_RPC_PATH,
            &trace::hex(&trace),
            "",
            Duration::ZERO,
            took,
        );
    }
    match evaluated {
        Ok(answer) => http::Response::builder()
            .status(http::StatusCode::OK)
            .header(http::header::CONTENT_TYPE, "application/octet-stream")
            .body(tonic::body::Body::new(Full::new(Bytes::from(answer))))
            .unwrap_or_else(|_| status(http::StatusCode::INTERNAL_SERVER_ERROR)),
        Err(e) => {
            tracing::warn!(error = %e, "range request evaluation panicked");
            status(http::StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

fn status(code: http::StatusCode) -> http::Response<tonic::body::Body> {
    let mut response = http::Response::new(tonic::body::Body::empty());
    *response.status_mut() = code;
    response
}

/// The gateway side (module docs): sends frames over the peer tunnels opened by `route`, one
/// HTTP/2 connection per node, reopened after a failure.
pub struct RangeRpcClient {
    inner: Arc<Inner>,
}

struct Inner {
    route: Arc<dyn ForwardRoute>,
    runtime: tokio::runtime::Handle,
    senders: Mutex<BTreeMap<u64, SendRequest<tonic::body::Body>>>,
}

impl std::fmt::Debug for RangeRpcClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RangeRpcClient").finish_non_exhaustive()
    }
}

impl RangeRpcClient {
    /// A client opening tunnels through `route` (its `connect`) and running its I/O on
    /// `runtime`.
    #[must_use]
    pub fn new(route: Arc<dyn ForwardRoute>, runtime: tokio::runtime::Handle) -> Self {
        Self {
            inner: Arc::new(Inner {
                route,
                runtime,
                senders: Mutex::new(BTreeMap::new()),
            }),
        }
    }
}

impl Inner {
    fn senders(&self) -> std::sync::MutexGuard<'_, BTreeMap<u64, SendRequest<tonic::body::Body>>> {
        self.senders.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn sender(&self, node: u64) -> io::Result<SendRequest<tonic::body::Body>> {
        if let Some(sender) = self.senders().get(&node).filter(|s| !s.is_closed()) {
            return Ok(sender.clone());
        }
        let io = self.route.connect(node)?;
        let (sender, connection) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .handshake(TokioIo::new(io))
            .await
            .map_err(io::Error::other)?;
        tokio::spawn(async move {
            if let Err(e) = connection.await {
                tracing::debug!(node, error = %e, "range RPC connection ended");
            }
        });
        self.senders().insert(node, sender.clone());
        Ok(sender)
    }

    async fn call(
        &self,
        node: u64,
        frame: Vec<u8>,
        trace: Option<TraceBytes>,
    ) -> Result<Vec<u8>, SendError> {
        let mut sender = self.sender(node).await.map_err(|e| {
            SendError::NotSent(
                Error::new(
                    ErrorCode::NotLeaseholder,
                    format!("no connection to node {node}: {e}"),
                )
                .with_retryable(true),
            )
        })?;
        let lost = |why: String| {
            SendError::Lost(
                Error::new(ErrorCode::Unavailable, why)
                    .with_retryable(true)
                    .with_detail("reason", "forward_lost"),
            )
        };
        let mut request = http::Request::post(format!("http://node{node}{RANGE_RPC_PATH}"))
            .header(http::header::CONTENT_TYPE, "application/octet-stream");
        if let Some(trace) = trace {
            request = request.header(TRACEPARENT, traceparent_of(&trace));
        }
        let request = request
            .body(tonic::body::Body::new(Full::new(Bytes::from(frame))))
            .map_err(|e| lost(format!("range request to node {node}: {e}")))?;
        let response = match sender.send_request(request).await {
            Ok(response) => response,
            Err(e) => {
                self.senders().remove(&node);
                return Err(lost(format!("range request to node {node} lost: {e}")));
            }
        };
        if response.status() != http::StatusCode::OK {
            return Err(lost(format!(
                "range request to node {node} answered {}",
                response.status()
            )));
        }
        match Limited::new(response.into_body(), MAX_FRAME)
            .collect()
            .await
        {
            Ok(body) => Ok(body.to_bytes().to_vec()),
            Err(e) => Err(lost(format!("range response of node {node} lost: {e}"))),
        }
    }
}

impl RangeSender for RangeRpcClient {
    fn send(
        &self,
        node: u64,
        frame: Vec<u8>,
        deadline: Option<Duration>,
    ) -> Result<Vec<u8>, SendError> {
        // Called from the coordinator's blocking thread: the I/O runs on the runtime and this
        // thread waits for it, never longer than the request's deadline.
        let wait = deadline.map_or(RANGE_WAIT, |d| d.min(RANGE_WAIT));
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let inner = Arc::clone(&self.inner);
        let trace = trace::current();
        self.inner.runtime.spawn(async move {
            let _ = tx.send(inner.call(node, frame, trace).await);
        });
        rx.recv_timeout(wait).unwrap_or_else(|_| {
            Err(SendError::Lost(
                Error::new(
                    ErrorCode::Unavailable,
                    format!("no answer from node {node} within {wait:?}"),
                )
                .with_retryable(true)
                .with_detail("reason", "forward_lost"),
            ))
        })
    }
}
