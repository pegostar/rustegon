// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The client gRPC listener (port 7700, protocol.md §1, §5.3; PD-050).
//!
//! tonic generates the service routing, but the listener itself is ours rather than
//! `tonic::transport::Server`:
//! - sockets come from the sim-api `Network` (ADR-029) and TLS from `rustegon-net`'s rustls
//!   configuration, so tonic's TLS features (and their aws-lc build) stay off; the accept loop,
//!   TLS handshake and drain logic are shared with the REST listener (`crate::listener`);
//! - tonic's server applies its own `grpc-timeout` layer outside every service and answers an
//!   expired deadline with a bare `CANCELLED`, without our `ErrorDetail`; here deadlines are
//!   enforced by the handlers ([`crate::Executor`]) and fail with RGN-5006;
//! - the `rgn-node-id`, `rgn-server-time` and `rgn-causality-token` trailers are added by
//!   [`TrailerBody`] on every response, including errors and unknown methods;
//! - every request is counted and timed for `/metrics` from its arrival to its final status
//!   (the trailers; for a streaming RPC the end of the stream), with the RGN code read back
//!   from the status detail (PD-059).
//!
//! Each accepted connection runs in its own task: TLS handshake (ALPN `h2` only, bounded by
//! [`GrpcServerOptions::tls_handshake_timeout`]), then an HTTP/2-only hyper connection with
//! the keepalive and stream limits of protocol.md §5.3. Shutdown stops accepting, lets
//! in-flight requests finish (HTTP/2 GOAWAY) for up to [`GrpcServerOptions::shutdown_grace`],
//! then aborts what is left.
//!
//! In cluster mode a node that does not hold the lease forwards the data-plane calls to the
//! leaseholder ([`super::forward`], PD-480); the leaseholder serves them on a
//! [`ForwardedServer`] per peer tunnel, with the same routes and gate.

use std::{
    convert::Infallible,
    fmt,
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue};
use http_body::{Body, Frame, SizeHint};
use hyper::server::conn::http2;
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use rustegon_common::{Error, ErrorCode};
use rustegon_proto::v1::{
    admin_service_server::AdminServiceServer, auth_service_server::AuthServiceServer,
    backup_service_server::BackupServiceServer,
    change_stream_service_server::ChangeStreamServiceServer,
    document_service_server::DocumentServiceServer, import_service_server::ImportServiceServer,
    query_service_server::QueryServiceServer, schema_service_server::SchemaServiceServer,
    session_service_server::SessionServiceServer,
    transaction_service_server::TransactionServiceServer,
};
use rustegon_sim_api::{BoxFuture, Clock, Network};
use tonic::service::Routes;

use super::{
    AdminGrpc, AuthGrpc, BackupGrpc, ChangeStreamGrpc, DocumentGrpc, ImportGrpc, QueryGrpc,
    SchemaGrpc, SessionGrpc, TransactionGrpc,
    data::DataGrpc,
    forward::{FORWARDED_CONNECTION, Forwarder, MAX_FORWARDED_STREAMS, Place, decode_connection},
    gate, local_read,
    metadata::{CAUSALITY_TOKEN, NODE_ID, ResponseTrailers, SERVER_TIME},
};
pub use crate::listener::{ConnectionInfo, ListenerSecurity, ServerError};
use crate::{
    listener::{AcceptConfig, Bound, ServeConnection, accept_loop, server_time_ms},
    metrics::{InFlight, Outcome, Route},
    services::Services,
};

/// Listener settings. Defaults follow protocol.md §5.3–§5.4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcServerOptions {
    /// Largest encoded request or response message. Default 64 MiB: a `BulkWrite` may carry
    /// 48 MiB of operations (§5.4) plus envelope overhead.
    pub max_message_bytes: usize,
    /// HTTP/2 keepalive ping interval (§5.3: 30 s).
    pub keepalive_interval: Duration,
    /// Keepalive ping acknowledgement timeout (§5.3: 10 s).
    pub keepalive_timeout: Duration,
    /// Concurrent streams per connection (§5.3: 256).
    pub max_concurrent_streams: u32,
    /// Bound on the TLS handshake, so idle sockets cannot pin connection tasks. Default 10 s.
    pub tls_handshake_timeout: Duration,
    /// How long shutdown waits for in-flight requests. Default 30 s.
    pub shutdown_grace: Duration,
}

impl Default for GrpcServerOptions {
    fn default() -> Self {
        Self {
            max_message_bytes: 64 * 1024 * 1024,
            keepalive_interval: Duration::from_secs(30),
            keepalive_timeout: Duration::from_secs(10),
            max_concurrent_streams: 256,
            tls_handshake_timeout: Duration::from_secs(10),
            shutdown_grace: Duration::from_secs(30),
        }
    }
}

/// A bound, not yet serving, client gRPC listener.
pub struct GrpcServer {
    bound: Bound,
    security: ListenerSecurity,
    service: RgnService,
    options: GrpcServerOptions,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for GrpcServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrpcServer")
            .field("local_addr", &self.bound.local_addr())
            .field("security", &self.security)
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

/// The gRPC routes of every service implemented so far: `SessionService`, plus `AuthService`
/// and `AdminService` when the security layer is installed (PD-051). Services that are not
/// registered answer `UNIMPLEMENTED` through tonic's fallback route. A service added here must
/// also be listed in `gate` so its access rules are enforced.
fn routes(services: &Services, options: &GrpcServerOptions) -> Routes {
    let max = options.max_message_bytes;
    let session = SessionServiceServer::new(SessionGrpc::new(services.clone()))
        .max_decoding_message_size(max)
        .max_encoding_message_size(max);
    let mut routes = Routes::new(session);
    if services.security().is_some() {
        routes = routes
            .add_service(
                AuthServiceServer::new(AuthGrpc::new(services.clone()))
                    .max_decoding_message_size(max)
                    .max_encoding_message_size(max),
            )
            .add_service(
                AdminServiceServer::new(AdminGrpc::new(services.clone()))
                    .max_decoding_message_size(max)
                    .max_encoding_message_size(max),
            )
            // BackupService (PD-062, PD-077): with the security layer, engine or not; its
            // engine operations need a backend (`Services::with_backup_backend`).
            .add_service(
                BackupServiceServer::new(BackupGrpc::new(services.clone()))
                    .max_decoding_message_size(max)
                    .max_encoding_message_size(max),
            );
        // Data-plane services (wave 2b lane G, PD-053): only with an engine, and like every
        // authenticated service only behind the gate (`gate::DATA_PLANE`).
        if services.data().is_some() {
            let data = DataGrpc {
                services: services.clone(),
            };
            routes = routes
                .add_service(
                    QueryServiceServer::new(QueryGrpc(data.clone()))
                        .max_decoding_message_size(max)
                        .max_encoding_message_size(max),
                )
                .add_service(
                    DocumentServiceServer::new(DocumentGrpc(data.clone()))
                        .max_decoding_message_size(max)
                        .max_encoding_message_size(max),
                )
                .add_service(
                    TransactionServiceServer::new(TransactionGrpc(data.clone()))
                        .max_decoding_message_size(max)
                        .max_encoding_message_size(max),
                )
                .add_service(
                    SchemaServiceServer::new(SchemaGrpc(data.clone()))
                        .max_decoding_message_size(max)
                        .max_encoding_message_size(max),
                )
                // Bulk import fast path (FR-BLK-002).
                .add_service(
                    ImportServiceServer::new(ImportGrpc(data.clone()))
                        .max_decoding_message_size(max)
                        .max_encoding_message_size(max),
                )
                // Change streams and subscriptions (FR-CDC-001…005).
                .add_service(
                    ChangeStreamServiceServer::new(ChangeStreamGrpc(data.clone()))
                        .max_decoding_message_size(max)
                        .max_encoding_message_size(max),
                )
                // Cross-cluster replication, active-passive (FR-MDC-004, ADR-049).
                .add_service(
                    rustegon_proto::v1::xdc_service_server::XdcServiceServer::new(super::XdcGrpc(
                        data,
                    ))
                    .max_decoding_message_size(max)
                    .max_encoding_message_size(max),
                );
        }
    }
    routes.prepare()
}

impl GrpcServer {
    /// Binds `addr` through `network` and prepares the routes.
    ///
    /// # Errors
    /// [`ServerError::Bind`].
    pub async fn bind(
        network: &dyn Network,
        addr: SocketAddr,
        security: ListenerSecurity,
        services: &Services,
        options: GrpcServerOptions,
    ) -> Result<Self, ServerError> {
        let bound = Bound::bind(network, addr).await?;
        let clock = Arc::clone(&services.deps().clock);
        let service = RgnService::new(services, &options, false);
        Ok(Self {
            bound,
            security,
            service,
            options,
            clock,
        })
    }

    /// The bound address (resolves port 0).
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.bound.local_addr()
    }

    /// Serves until `shutdown` completes, then drains (see the module docs).
    pub async fn serve<F>(self, shutdown: F)
    where
        F: Future<Output = ()> + Send,
    {
        let Self {
            bound,
            security,
            service,
            options,
            clock,
        } = self;
        let mut h2 = http2::Builder::new(TokioExecutor::new());
        h2.timer(TokioTimer::new())
            .keep_alive_interval(options.keepalive_interval)
            .keep_alive_timeout(options.keepalive_timeout)
            .max_concurrent_streams(options.max_concurrent_streams);
        let serve: ServeConnection = Arc::new(move |io, info, watcher| {
            let mut service = service.clone();
            service.conn = Some(info);
            let connection =
                h2.serve_connection(TokioIo::new(io), TowerToHyperService::new(service));
            Box::pin(async move {
                if let Err(e) = watcher.watch(connection).await {
                    tracing::debug!(error = %e, "gRPC connection closed with error");
                }
            })
        });
        let config = AcceptConfig {
            name: "gRPC",
            // gRPC needs HTTP/2: a client offering only `http/1.1` fails the handshake.
            acceptor: security.acceptor(&[b"h2"]),
            tls_handshake_timeout: options.tls_handshake_timeout,
            shutdown_grace: options.shutdown_grace,
            clock,
        };
        accept_loop(bound, config, serve, shutdown).await;
    }
}

/// The forwarded calls of one peer tunnel, served by the leaseholder (module docs): the same
/// routes and gate as the client listener, the client's connection taken from the call's
/// `rgn-forwarded-connection` header, and never forwarded again.
#[derive(Clone)]
pub struct ForwardedServer {
    service: RgnService,
}

impl fmt::Debug for ForwardedServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ForwardedServer").finish_non_exhaustive()
    }
}

impl ForwardedServer {
    /// A server of forwarded calls over `services`, with the client listener's `options`.
    #[must_use]
    pub fn new(services: &Services, options: &GrpcServerOptions) -> Self {
        Self {
            service: RgnService::new(services, options, true),
        }
    }

    /// Serves one tunnel until it ends. At most [`MAX_FORWARDED_STREAMS`] calls run at once
    /// on it: the bound of forwarded calls in flight from one peer.
    pub async fn serve(&self, conn: Box<dyn rustegon_sim_api::Connection>) {
        let mut h2 = http2::Builder::new(TokioExecutor::new());
        h2.timer(TokioTimer::new())
            .max_concurrent_streams(MAX_FORWARDED_STREAMS)
            // The forwarded connection header carries the client's certificate chain.
            .max_header_list_size(64 << 10);
        let connection = h2.serve_connection(
            TokioIo::new(conn),
            TowerToHyperService::new(self.service.clone()),
        );
        if let Err(e) = connection.await {
            tracing::debug!(error = %e, "forwarding tunnel closed with error");
        }
    }
}

/// The tower service of one connection: tags requests with [`ConnectionInfo`], forwards the
/// data-plane calls of a node without the lease ([`super::forward`]), admits the others through
/// the security gate (`gate`, PD-051), routes them, and wraps responses in [`TrailerBody`].
#[derive(Clone)]
struct RgnService {
    routes: Routes,
    services: Services,
    node_id: HeaderValue,
    clock: Arc<dyn Clock>,
    conn: Option<ConnectionInfo>,
    /// Serves a peer tunnel: the connection comes with each call, which is never forwarded.
    forwarded: bool,
}

impl RgnService {
    fn new(services: &Services, options: &GrpcServerOptions, forwarded: bool) -> Self {
        Self {
            routes: routes(services, options),
            services: services.clone(),
            node_id: HeaderValue::from(services.node().node_id),
            clock: Arc::clone(&services.deps().clock),
            conn: None,
            forwarded,
        }
    }
}

impl<B> tower_service::Service<http::Request<B>> for RgnService
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<tonic::codegen::StdError>,
{
    type Response = http::Response<TrailerBody>;
    type Error = Infallible;
    type Future = BoxFuture<'static, Result<Self::Response, Infallible>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        tower_service::Service::<http::Request<B>>::poll_ready(&mut self.routes, cx)
    }

    fn call(&mut self, mut request: http::Request<B>) -> Self::Future {
        let conn = if self.forwarded {
            // Trusted only here: a tunnel is opened by an authenticated node.
            let conn = request
                .headers()
                .get(FORWARDED_CONNECTION)
                .and_then(|v| v.to_str().ok())
                .and_then(|t| decode_connection(t).ok());
            request.headers_mut().remove(FORWARDED_CONNECTION);
            conn
        } else {
            self.conn.clone()
        };
        if let Some(conn) = &conn {
            request.extensions_mut().insert(conn.clone());
        }
        let mut routes = self.routes.clone();
        let services = self.services.clone();
        let node_id = self.node_id.clone();
        let clock = Arc::clone(&self.clock);
        let forwarded = self.forwarded;
        // One body type for both ways a call goes (the forwarder reads some first, PD-767).
        let request = request.map(local_read::boxed);
        Box::pin(async move {
            let path = request.uri().path().to_owned();
            let timer = services.metrics().start(Route::grpc(&path), &clock);
            // The internal range protocol (PD-551): only on a peer tunnel, whose peer proved the
            // node role (ADR-035); the client listener never serves it, so no client can send
            // internal range requests.
            if forwarded && path == super::range_rpc::RANGE_RPC_PATH {
                let response = super::range_rpc::serve(&services, request).await;
                return Ok(with_trailers(
                    response,
                    node_id,
                    clock.as_ref(),
                    timer,
                    forwarded,
                ));
            }
            let mut request =
                match elsewhere(&services, request, &path, conn.as_ref(), forwarded).await {
                    Ok(request) => request,
                    Err(response) => {
                        return Ok(with_trailers(
                            response,
                            node_id,
                            clock.as_ref(),
                            timer,
                            forwarded,
                        ));
                    }
                };
            let started = clock.monotonic();
            let admitted = gate::admit(&services, &path, request.headers(), conn.as_ref()).await;
            let admit_took = clock.monotonic().saturating_sub(started);
            let mut slow_log = None;
            let response = match admitted {
                Ok(ctx) => {
                    slow_log = Some((
                        ctx.trace_id_hex(),
                        ctx.principal().map(|p| p.user.clone()).unwrap_or_default(),
                    ));
                    request.extensions_mut().insert(ctx);
                    // The clone was not polled for readiness; tonic's router is always ready,
                    // but the tower contract is honoured anyway.
                    std::future::poll_fn(|cx| {
                        tower_service::Service::<http::Request<local_read::BoxedBody>>::poll_ready(
                            &mut routes,
                            cx,
                        )
                    })
                    .await?;
                    routes.call(request).await?
                }
                Err(status) => status.into_http(),
            };
            if let Some((trace_id, user)) = slow_log {
                let total = clock.monotonic().saturating_sub(started);
                log_slow(&path, &trace_id, &user, admit_took, total);
            }
            Ok(with_trailers(
                response,
                node_id,
                clock.as_ref(),
                timer,
                forwarded,
            ))
        })
    }
}

/// Runs a data-plane call on the node that serves it ([`super::forward`]): `Err` is the answer
/// of that node, `Ok` the request to serve here, after the wait for a serving node (PD-828).
#[allow(clippy::result_large_err)] // the response the caller returns as it is
async fn elsewhere(
    services: &Services,
    request: http::Request<local_read::BoxedBody>,
    path: &str,
    conn: Option<&ConnectionInfo>,
    forwarded: bool,
) -> Result<http::Request<local_read::BoxedBody>, http::Response<tonic::body::Body>> {
    let Some(gateway) = services.forwarder().filter(|_| Forwarder::applies(path)) else {
        return Ok(request);
    };
    let place = gateway.place().await;
    if place == Place::Here {
        return Ok(request);
    }
    let (request, here) = local_read::stays_here(request, path, services.data())
        .await
        .map_err(tonic::Status::into_http)?;
    if here {
        return Ok(request);
    }
    let deps = services.deps();
    match gateway
        .settle(place, forwarded, request.headers(), deps)
        .await
    {
        // At most one hop (module docs of `forward`).
        Place::Node(node) if !forwarded => Err(gateway.forward(node, request, conn, deps).await),
        _ => Ok(request),
    }
}

/// `query.slow_threshold_ms` default (query-engine.md §10, NFR-OBS-001).
// shortcut: fixed at the spec default and gRPC only; the setting, the REST front end, the
// in-memory ring, plan hash and examined/returned counts come with the full slow-query log
// (PD-234).
pub const SLOW_QUERY: Duration = Duration::from_millis(100);

/// Logs an admitted request that took [`SLOW_QUERY`] or longer to the `slow_query` channel,
/// split into the security gate (`admit_ms`: authentication, rate limit, privileges) and the
/// whole call up to the response headers (`duration_ms`; a unary handler has finished by then,
/// a streaming one has produced its first message). PD-233: tells server time from the time a
/// client measures. Method names and user names only, never document contents.
pub(super) fn log_slow(method: &str, trace_id: &str, user: &str, admit: Duration, total: Duration) {
    if total >= SLOW_QUERY {
        tracing::warn!(
            target: "slow_query",
            method,
            trace_id,
            user,
            admit_ms = u64::try_from(admit.as_millis()).unwrap_or(u64::MAX),
            duration_ms = u64::try_from(total.as_millis()).unwrap_or(u64::MAX),
            "slow request"
        );
    }
}

/// Attaches the Rustegon response trailers. A trailers-only response (an error status, which
/// gRPC sends entirely in the header block) gets them in its headers, like `grpc-status`.
fn with_trailers(
    response: http::Response<tonic::body::Body>,
    node_id: HeaderValue,
    clock: &dyn Clock,
    timer: InFlight,
    forwarded: bool,
) -> http::Response<TrailerBody> {
    let (mut parts, inner) = response.into_parts();
    let mut extra = HeaderMap::new();
    extra.insert(NODE_ID, node_id);
    extra.insert(SERVER_TIME, HeaderValue::from(server_time_ms(clock)));
    if let Some(token) = parts
        .extensions
        .get::<ResponseTrailers>()
        .and_then(|t| t.causality_token.as_deref())
        .and_then(|t| HeaderValue::from_str(t).ok())
    {
        extra.insert(CAUSALITY_TOKEN, token);
    }
    let (extra, timer) = if parts.headers.contains_key("grpc-status") {
        if !forwarded {
            hide_internal_code(&mut parts.headers);
        }
        timer.finish(grpc_outcome(&parts.headers));
        parts.headers.extend(extra);
        (None, None)
    } else {
        (Some(extra), Some(timer))
    };
    http::Response::from_parts(
        parts,
        TrailerBody {
            inner,
            extra,
            timer,
            forwarded,
        },
    )
}

/// The client edge of protocol.md §7 (DEC-076): a node-internal code in the gRPC status of
/// `headers` becomes `RGN-3002 not_run`. Here and not where the status is made, because the
/// same handlers answer a gateway over a tunnel, which needs the original code
/// (`ForwardRoute::refused`), and because this also covers the answers a gateway relays.
fn hide_internal_code(headers: &mut HeaderMap) {
    if headers.get("grpc-status").is_none_or(|v| v == "0") {
        return;
    }
    let Some(status) = tonic::Status::from_header_map(headers) else {
        return;
    };
    let Some(mut detail) = rustegon_proto::status::error_detail_of(&status) else {
        return;
    };
    let Some(code) = rustegon_proto::status::hide_internal(&mut detail) else {
        return;
    };
    tracing::warn!(
        %code,
        trace = detail.trace_id,
        error = status.message(),
        "internal error code answered to a client as RGN-3002"
    );
    let shown = Error::new(ErrorCode::Unavailable, status.message());
    let status = rustegon_proto::status::to_status_with_detail(&shown, &detail);
    if let Err(e) = status.add_header(headers) {
        tracing::error!(error = %e, "the replaced status does not fit the response headers");
    }
}

/// The outcome label of a gRPC status in `headers` (trailers, or the headers of a
/// trailers-only response): the RGN code of the `ErrorDetail` when present.
fn grpc_outcome(headers: &HeaderMap) -> Outcome {
    let status = headers
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<i32>().ok())
        // A response that ends without a status is `UNKNOWN` for the client.
        .unwrap_or(2);
    if status == 0 {
        return Outcome::Ok;
    }
    let rgn = tonic::Status::from_header_map(headers)
        .and_then(|s| rustegon_proto::status::error_detail_of(&s))
        .map(|d| d.code);
    Outcome::from_grpc(status, rgn)
}

/// Response body that appends extra fields to the gRPC trailers (or sends them as the trailer
/// frame if the inner body ends without one).
pub struct TrailerBody {
    inner: tonic::body::Body,
    extra: Option<HeaderMap>,
    /// Finished with the status in the trailers; dropped unfinished (client reset) it counts
    /// the request as cancelled.
    timer: Option<InFlight>,
    /// Answers a gateway over a tunnel, which reads node-internal codes; a client must not.
    forwarded: bool,
}

impl Body for TrailerBody {
    type Data = Bytes;
    type Error = tonic::Status;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, tonic::Status>>> {
        let this = self.get_mut();
        match ready!(Pin::new(&mut this.inner).poll_frame(cx)) {
            Some(Ok(mut frame)) => {
                if let Some(trailers) = frame.trailers_mut() {
                    if !this.forwarded {
                        hide_internal_code(trailers);
                    }
                    if let Some(timer) = this.timer.take() {
                        timer.finish(grpc_outcome(trailers));
                    }
                    if let Some(extra) = this.extra.take() {
                        trailers.extend(extra);
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            None => {
                if let Some(timer) = this.timer.take() {
                    timer.finish(grpc_outcome(&HeaderMap::new()));
                }
                Poll::Ready(this.extra.take().map(|t| Ok(Frame::trailers(t))))
            }
            Some(Err(e)) => {
                if let Some(timer) = this.timer.take() {
                    let rgn = rustegon_proto::status::error_detail_of(&e).map(|d| d.code);
                    timer.finish(Outcome::from_grpc(e.code() as i32, rgn));
                }
                Poll::Ready(Some(Err(e)))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.extra.is_none() && self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grpc::metadata::status_of;

    /// A refusal between nodes, in the headers or trailers of a gRPC answer.
    fn refusal() -> HeaderMap {
        let e = Error::new(ErrorCode::NotLeaseholder, "moved").with_detail("leader", "3");
        let mut headers = HeaderMap::new();
        status_of(&e, "t").add_header(&mut headers).unwrap();
        headers
    }

    fn detail(headers: &HeaderMap) -> rustegon_proto::v1::ErrorDetail {
        let status = tonic::Status::from_header_map(headers).unwrap();
        assert_eq!(status.code(), tonic::Code::Unavailable);
        assert_eq!(status.message(), "moved");
        rustegon_proto::status::error_detail_of(&status).unwrap()
    }

    /// PD-823 (DEC-076): a client gets `RGN-3002 not_run` for a node-internal code, with the
    /// leader hint, the retry flag and the trace id kept; other codes and `OK` do not change.
    #[test]
    fn pd_823_client_edge_hides_internal_codes() {
        let mut headers = refusal();
        assert_eq!(detail(&headers).code, 3001);
        hide_internal_code(&mut headers);
        let d = detail(&headers);
        assert_eq!((d.code, d.name.as_str()), (3002, "Unavailable"));
        assert!(d.retryable);
        assert_eq!(d.trace_id, "t");
        assert_eq!(d.details["reason"], "not_run");
        assert_eq!(d.details["leader"], "3");

        let mut lost = HeaderMap::new();
        let e = Error::new(ErrorCode::Unavailable, "lost").with_detail("reason", "forward_lost");
        status_of(&e, "t").add_header(&mut lost).unwrap();
        let mut ok = HeaderMap::new();
        tonic::Status::ok("").add_header(&mut ok).unwrap();
        for unchanged in [lost, ok] {
            let mut headers = unchanged.clone();
            hide_internal_code(&mut headers);
            assert_eq!(headers, unchanged);
        }
    }

    /// PD-823: the trailers of a stream are hidden from a client and kept for a gateway, which
    /// corrects its route with them (PD-522).
    #[tokio::test]
    async fn pd_823_stream_trailers_keep_internal_codes_only_on_a_tunnel() {
        use http_body_util::BodyExt as _;

        for (forwarded, code) in [(false, 3002), (true, 3001)] {
            let frames = [Ok::<_, tonic::Status>(Frame::<Bytes>::trailers(refusal()))];
            let body = TrailerBody {
                inner: tonic::body::Body::new(http_body_util::StreamBody::new(
                    futures_util::stream::iter(frames),
                )),
                extra: None,
                timer: None,
                forwarded,
            };
            let trailers = body.collect().await.unwrap().trailers().cloned().unwrap();
            assert_eq!(detail(&trailers).code, code);
        }
    }
}
