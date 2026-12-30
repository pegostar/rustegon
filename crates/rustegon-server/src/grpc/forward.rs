// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Forwarding of client RPCs to the leaseholder (FR-MM-001, AC-MM-002; PD-445, PD-480;
//! replication.md §2 "Request forwarding").
//!
//! In cluster mode a node that does not hold the range's lease would answer the data-plane RPCs
//! with `RGN-3001`. Instead, the gRPC listener ([`super::server`]) hands such a call, before the
//! security gate, to the [`Forwarder`]: it sends the whole HTTP/2 request — headers, body
//! stream, deadline — to the leaseholder over a peer tunnel, where the same gRPC services serve
//! it as if the client had called there (authentication, privileges, idempotency, transaction
//! ownership all happen on the leaseholder), and relays the response stream back. The level is
//! the client RPC, not a KV batch: with one range the leaseholder of the range is the node that
//! runs the whole RPC, its transaction coordinator included (PD-480). The node to forward to
//! comes from a [`ForwardRoute`] (in `rustegond`, the leaseholder of the range the call is
//! routed by, found through the range cache, PD-522); a refusal the leaseholder answers with
//! (`RGN-3001`, `RGN-3003`) is reported back to it ([`ForwardRoute::refused`]) so that the next
//! call is routed on fresh information.
//!
//! **One hop.** Calls that arrive through a tunnel are never forwarded again: a leaseholder that
//! lost its lease meanwhile answers `RGN-3001` itself, which the gateway relays (retryable).
//! The client never sees that code: the gateway's listener replaces it by `RGN-3002 not_run` in
//! every answer (`super::server`, protocol.md §7, DEC-076).
//!
//! **What the leaseholder learns of the client.** The connection the client made to the gateway
//! (its address, its verified certificate chain, the TLS exporter of the channel binding)
//! travels in the [`FORWARDED_CONNECTION`] header, which only the tunnel server reads: a peer
//! tunnel is open only between authenticated nodes (node role, ADR-035), so the leaseholder
//! trusts it as it trusts its own listener. A client that sets the header itself on the client
//! port is ignored there and overwritten by the gateway.
//!
//! **While nobody serves the range** (a failover, a lease on its way; PD-828) a call waits
//! instead of being refused, until its deadline and at most [`SETTLE_WAIT`]
//! ([`Forwarder::settle`]): on the gateway while the leaseholder it knows cannot be reached or
//! none is known, and on the node a call was forwarded to while that node leads the range and
//! its lease is not in force yet. Nothing of the call has run or left the node meanwhile.
//!
//! **Failures.** A request that never left the gateway (no connection to the leaseholder, after
//! the wait above) answers `RGN-3001` with the leaseholder as `leader`: nothing ran, retrying is
//! safe. One sent
//! and lost with the tunnel answers `RGN-3002` (`reason = forward_lost`): the outcome is
//! unknown, a retry with the same `rgn-request-id` is deduplicated by the leaseholder. A
//! response head that does not arrive within the request deadline (60 s without one) answers
//! `RGN-5006`. A response whose head was relayed and whose body is then cut (the leaseholder
//! crashed in the middle of a stream: an HTTP/2 reset, or an end without a gRPC status) ends
//! with `RGN-3002` (`reason = forward_lost`, retryable) as its trailers, after the last
//! complete message ([`Relay`], PD-691): a change stream resumes from its last checkpoint,
//! as after any retryable error, instead of seeing a transport `INTERNAL`.

use std::{
    collections::{BTreeMap, HashMap},
    io,
    net::SocketAddr,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use bytes::Bytes;
use http::HeaderValue;
use http_body::Body;
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustegon_common::{Error, ErrorCode, Redacted};
use rustegon_net::rustls::pki_types::CertificateDer;
use rustegon_security::authn::scram::TLS_EXPORTER_LEN;
use rustegon_sim_api::Connection;
use tonic::metadata::MetadataMap;

use super::metadata::{GRPC_TIMEOUT, TRACEPARENT, context_from_metadata, status_of};
use crate::{
    ConnectionInfo,
    security::service_of,
    services::{
        ServiceDeps,
        context::{TraceContext, traceparent_of},
        deadline_exceeded,
    },
};

/// Where a data-plane call runs now ([`ForwardRoute::place`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// On this node.
    Here,
    /// On this other node, as far as this one knows.
    Node(u64),
    /// Nowhere yet: no leaseholder is known, or this node leads and its lease is not in force.
    Unsettled,
}

/// Where a forwarded call goes (module docs).
pub trait ForwardRoute: Send + Sync {
    /// Where a data-plane call runs now. May take the store's locks: called on the blocking
    /// pool.
    fn place(&self) -> Place;

    /// A byte stream to `node`'s tunnel server.
    ///
    /// # Errors
    /// The node is unknown or not reachable now (nothing was sent).
    fn connect(&self, node: u64) -> io::Result<Box<dyn Connection>>;

    /// `node` answered a forwarded call with the error `code` (catalog number, e.g. 3001) and
    /// `details` in a trailers-only response, the shape of every refusal before a call runs
    /// (`RGN-3001 NotLeaseholder` with its `leader` hint, `RGN-3003 RangeKeyMismatch`): the
    /// route drops or corrects what made it choose `node` (range cache invalidation,
    /// distributed-architecture.md §3). The answer itself is relayed to the client.
    /// Called on the executor: must not block.
    fn refused(&self, node: u64, code: u32, details: &HashMap<String, String>) {
        let _ = (node, code, details);
    }
}

/// The services whose calls are forwarded: those that read or write the range. Session,
/// admin and backup calls are about the node they reach and stay there.
const FORWARDED: &[&str] = &[
    "rustegon.v1.AuthService",
    "rustegon.v1.QueryService",
    "rustegon.v1.DocumentService",
    "rustegon.v1.TransactionService",
    "rustegon.v1.SchemaService",
    "rustegon.v1.ImportService",
    "rustegon.v1.ChangeStreamService",
];

/// Header carrying the client's connection to the gateway (module docs).
pub const FORWARDED_CONNECTION: &str = "rgn-forwarded-connection";

/// Longest wait for a response head without a request deadline: the proposal wait limit of
/// cluster mode (`txn.max_duration`), past which the leaseholder has answered anyway.
pub const FORWARD_WAIT: Duration = Duration::from_secs(60);

/// Longest wait of a call for a node that serves the range (module docs): twice the failover
/// target of NFR-PERF-016 (4.5 s) and some; without a quorum the refusal must still come.
pub const SETTLE_WAIT: Duration = Duration::from_secs(10);

/// How often a waiting call looks for that node again.
const SETTLE_POLL: Duration = Duration::from_millis(20);

/// Concurrent forwarded calls one gateway may have on one tunnel (the tunnel server's HTTP/2
/// stream limit): the in-flight bound per peer.
pub const MAX_FORWARDED_STREAMS: u32 = 256;

/// Format version of the [`FORWARDED_CONNECTION`] header.
const CONNECTION_VERSION: &str = "1";

/// Encodes `conn` for [`FORWARDED_CONNECTION`]. **Forwarded connection v1**, space-separated
/// ASCII: `1 ‖ remote address ‖ tls (0 | 1) ‖ TLS exporter (standard base64, or "-") ‖ zero or
/// more certificates of the client chain, leaf first (standard base64 of the DER)`.
#[must_use]
pub fn encode_connection(conn: &ConnectionInfo) -> String {
    let mut out = format!(
        "{CONNECTION_VERSION} {} {}",
        conn.remote_addr,
        u8::from(conn.tls)
    );
    out.push(' ');
    match &conn.tls_exporter {
        Some(exporter) => out.push_str(&B64.encode(exporter.expose())),
        None => out.push('-'),
    }
    for cert in conn.peer_certificates.iter().flat_map(|c| c.iter()) {
        out.push(' ');
        out.push_str(&B64.encode(cert.as_ref()));
    }
    out
}

/// Decodes a [`FORWARDED_CONNECTION`] header ([`encode_connection`]).
///
/// # Errors
/// Another version, a malformed field.
pub fn decode_connection(text: &str) -> Result<ConnectionInfo, String> {
    let mut fields = text.split(' ');
    if fields.next() != Some(CONNECTION_VERSION) {
        return Err("forwarded connection: unknown version".into());
    }
    let bad = |what: &str| format!("forwarded connection: {what}");
    let remote_addr: SocketAddr = fields
        .next()
        .and_then(|a| a.parse().ok())
        .ok_or_else(|| bad("address"))?;
    let tls = match fields.next() {
        Some("0") => false,
        Some("1") => true,
        _ => return Err(bad("tls flag")),
    };
    let tls_exporter = match fields.next().ok_or_else(|| bad("exporter"))? {
        "-" => None,
        b64 => {
            let bytes = B64.decode(b64).map_err(|_| bad("exporter"))?;
            let exporter: [u8; TLS_EXPORTER_LEN] =
                bytes.try_into().map_err(|_| bad("exporter length"))?;
            Some(Redacted::new(exporter))
        }
    };
    let certs = fields
        .map(|c| B64.decode(c).map(CertificateDer::from))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| bad("certificate"))?;
    Ok(ConnectionInfo {
        remote_addr,
        tls,
        peer_certificates: (!certs.is_empty()).then(|| Arc::new(certs)),
        tls_exporter,
    })
}

/// The gateway side of forwarding (module docs): one HTTP/2 connection per leaseholder, over a
/// tunnel, opened on first use and again after it failed.
pub(crate) struct Forwarder {
    route: Arc<dyn ForwardRoute>,
    senders: Mutex<BTreeMap<u64, SendRequest<tonic::body::Body>>>,
}

impl std::fmt::Debug for Forwarder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Forwarder").finish_non_exhaustive()
    }
}

/// `RGN-3001` for a call that never reached the leaseholder `node` (module docs).
fn not_sent(node: u64, why: &dyn std::fmt::Display) -> Error {
    Error::new(
        ErrorCode::NotLeaseholder,
        format!("the leaseholder (node {node}) cannot be reached from this node: {why}"),
    )
    .with_detail("leader", node.to_string())
}

/// `RGN-3002` for a call lost with the tunnel to `node` (module docs).
fn lost(node: u64, why: &dyn std::fmt::Display) -> Error {
    Error::new(
        ErrorCode::Unavailable,
        format!(
            "the connection to the leaseholder (node {node}) was lost: the outcome is unknown, \
             retry with the same rgn-request-id ({why})"
        ),
    )
    .with_detail("reason", "forward_lost")
}

/// Header of a gRPC status (in a trailers-only head or in trailers).
const GRPC_STATUS: &str = "grpc-status";

/// Length of the gRPC message prefix: a compression flag and a big-endian `u32` length.
const MESSAGE_PREFIX: usize = 5;

/// Bytes of `buf` made of complete gRPC length-prefixed messages, from its start.
fn complete_messages(buf: &[u8]) -> usize {
    let mut at = 0;
    while let Some(prefix) = buf.get(at..at + MESSAGE_PREFIX) {
        let len = u32::from_be_bytes([prefix[1], prefix[2], prefix[3], prefix[4]]);
        let end = usize::try_from(len)
            .ok()
            .and_then(|len| (at + MESSAGE_PREFIX).checked_add(len));
        match end {
            Some(end) if end <= buf.len() => at = end,
            _ => break,
        }
    }
    at
}

/// The body of a forwarded response whose head carried no gRPC status (module docs,
/// "Failures"; PD-691). It relays the leaseholder's messages and its trailers unchanged, but
/// only whole messages: the bytes of a message are held back until its last one came, so a
/// cut never leaves the client half a message (which it would report as a decoding error,
/// not as the retryable status that follows). When the body fails or ends without trailers,
/// the half message is dropped and the relay ends with the trailers of `RGN-3002
/// forward_lost`. Never fails itself.
struct Relay<B> {
    inner: B,
    node: u64,
    trace: String,
    /// Received bytes not relayed yet: the start of an incomplete message.
    held: bytes::BytesMut,
    /// The leaseholder's trailers, relayed after the held bytes.
    trailers: Option<http::HeaderMap>,
    done: bool,
}

impl<B> Relay<B> {
    fn new(inner: B, node: u64, trace: String) -> Self {
        Self {
            inner,
            node,
            trace,
            held: bytes::BytesMut::new(),
            trailers: None,
            done: false,
        }
    }

    /// The trailers ending a relay cut by `why`.
    fn lost_trailers(&self, why: &dyn std::fmt::Display) -> http::HeaderMap {
        let status = status_of(&lost(self.node, why), &self.trace);
        let mut trailers = http::HeaderMap::new();
        if let Err(plain) = status.add_header(&mut trailers) {
            // Only a detail that does not fit a header fails; the code and message still do.
            let _ =
                tonic::Status::unavailable(plain.message().to_owned()).add_header(&mut trailers);
        }
        trailers
    }
}

impl<B> Body for Relay<B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: std::fmt::Display,
{
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        use std::task::Poll;

        let this = &mut *self;
        loop {
            if let Some(trailers) = this.trailers.take() {
                return Poll::Ready(Some(Ok(http_body::Frame::trailers(trailers))));
            }
            if this.done {
                return Poll::Ready(None);
            }
            let frame = match std::pin::Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(frame) => frame,
            };
            match frame {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => {
                        this.held.extend_from_slice(&data);
                        let whole = complete_messages(&this.held);
                        if whole > 0 {
                            let out = this.held.split_to(whole).freeze();
                            return Poll::Ready(Some(Ok(http_body::Frame::data(out))));
                        }
                    }
                    Err(frame) => {
                        this.done = true;
                        let Ok(trailers) = frame.into_trailers() else {
                            // No other frame kind exists; never end without a status.
                            this.held.clear();
                            this.trailers = Some(this.lost_trailers(&"an unknown frame"));
                            continue;
                        };
                        // The leaseholder's own end: held bytes (a malformed last message) go
                        // on as they came, then its status.
                        this.trailers = Some(trailers);
                        if !this.held.is_empty() {
                            let out = this.held.split().freeze();
                            return Poll::Ready(Some(Ok(http_body::Frame::data(out))));
                        }
                    }
                },
                Some(Err(e)) => {
                    tracing::debug!(node = this.node, error = %e, "forwarded response cut");
                    this.done = true;
                    this.held.clear();
                    this.trailers = Some(this.lost_trailers(&e));
                }
                None => {
                    this.done = true;
                    this.held.clear();
                    this.trailers =
                        Some(this.lost_trailers(&"the response ended without a status"));
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done && self.trailers.is_none() && self.held.is_empty()
    }
}

impl Forwarder {
    pub(crate) fn new(route: Arc<dyn ForwardRoute>) -> Self {
        Self {
            route,
            senders: Mutex::default(),
        }
    }

    /// Whether calls of `path` are forwarded at all.
    pub(crate) fn applies(path: &str) -> bool {
        service_of(path).is_some_and(|s| FORWARDED.contains(&s))
    }

    /// Where a call runs now (the route may lock the store: blocking pool).
    pub(crate) async fn place(&self) -> Place {
        let route = Arc::clone(&self.route);
        tokio::task::spawn_blocking(move || route.place())
            .await
            .unwrap_or(Place::Here)
    }

    /// Waits from `place` on until a node serves the range (module docs), at most
    /// [`SETTLE_WAIT`] and the deadline in `headers`; returns the last place seen. A call that
    /// was `forwarded` here goes nowhere else, so for it only this node's own lease matters.
    pub(crate) async fn settle(
        &self,
        mut place: Place,
        forwarded: bool,
        headers: &http::HeaderMap,
        deps: &ServiceDeps,
    ) -> Place {
        let clock = deps.clock.as_ref();
        let metadata = MetadataMap::from_headers(headers.clone());
        // Unreadable metadata is refused where the call goes: no wait for it.
        let wait = context_from_metadata(&metadata, deps).map_or(Duration::ZERO, |ctx| {
            ctx.deadline()
                .map_or(SETTLE_WAIT, |d| d.remaining(clock).min(SETTLE_WAIT))
        });
        let until = clock.monotonic().saturating_add(wait);
        loop {
            let settled = match place {
                Place::Here => true,
                Place::Node(node) => forwarded || self.sender(node).await.is_ok(),
                Place::Unsettled => false,
            };
            if settled || clock.monotonic() >= until {
                return place;
            }
            clock.sleep(SETTLE_POLL).await;
            place = self.place().await;
        }
    }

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
                tracing::debug!(node, error = %e, "forwarding connection ended");
            }
        });
        self.senders().insert(node, sender.clone());
        Ok(sender)
    }

    /// Hands a refusal of `node` (a trailers-only error head carrying our `ErrorDetail`) to the
    /// route ([`ForwardRoute::refused`]).
    fn report_refusal(&self, node: u64, headers: &http::HeaderMap) {
        let Some(status) = tonic::Status::from_header_map(headers) else {
            return;
        };
        if status.code() == tonic::Code::Ok {
            return;
        }
        if let Some(detail) = rustegon_proto::status::error_detail_of(&status) {
            self.route.refused(node, detail.code, &detail.details);
        }
    }

    /// Sends `request` to `node` and returns its response, or the error the client gets
    /// (module docs, "Failures").
    pub(crate) async fn forward<B>(
        &self,
        node: u64,
        request: http::Request<B>,
        conn: Option<&ConnectionInfo>,
        deps: &ServiceDeps,
    ) -> http::Response<tonic::body::Body>
    where
        B: Body<Data = Bytes> + Send + 'static,
        B::Error: Into<tonic::codegen::StdError>,
    {
        let metadata = MetadataMap::from_headers(request.headers().clone());
        let ctx = match context_from_metadata(&metadata, deps) {
            Ok(ctx) => ctx,
            Err(status) => return status.into_http(),
        };
        let trace = ctx.trace_id_hex();
        let fail = |e: &Error| status_of(e, &trace).into_http();
        let clock = deps.clock.as_ref();
        let (mut parts, body) = request.into_parts();
        // The leaseholder enforces what is left of the deadline, not the client's full
        // timeout again.
        let wait = match ctx.deadline() {
            Some(d) if d.expired(clock) => return fail(&deadline_exceeded()),
            Some(d) => {
                let left = d.remaining(clock);
                let ms = u64::try_from(left.as_millis()).unwrap_or(u64::MAX).max(1);
                if let Ok(v) = HeaderValue::from_str(&format!("{ms}m")) {
                    parts.headers.insert(GRPC_TIMEOUT, v);
                }
                left
            }
            None => FORWARD_WAIT,
        };
        // The client's, or the one generated here: both nodes log the same (NFR-OBS-001).
        let sent = parts.headers.get(TRACEPARENT).and_then(|v| v.to_str().ok());
        if sent.and_then(TraceContext::parse).is_none()
            && let Ok(v) = HeaderValue::from_str(&traceparent_of(ctx.trace().trace_id.as_bytes()))
        {
            parts.headers.insert(TRACEPARENT, v);
        }
        parts.headers.remove(FORWARDED_CONNECTION);
        if let Some(v) = conn.and_then(|c| HeaderValue::from_str(&encode_connection(c)).ok()) {
            parts.headers.insert(FORWARDED_CONNECTION, v);
        }
        let request = http::Request::from_parts(parts, tonic::body::Body::new(body));
        let mut sender = match self.sender(node).await {
            Ok(sender) => sender,
            Err(e) => return fail(&not_sent(node, &e)),
        };
        let outcome = tokio::select! {
            sent = sender.try_send_request(request) => Some(sent),
            () = clock.sleep(wait) => None,
        };
        match outcome {
            Some(Ok(response)) => {
                self.report_refusal(node, response.headers());
                if response.headers().contains_key(GRPC_STATUS) {
                    // Trailers-only (a refusal, an error before the call ran): nothing more
                    // can be cut.
                    response.map(tonic::body::Body::new)
                } else {
                    response
                        .map(|body| tonic::body::Body::new(Relay::new(body, node, trace.clone())))
                }
            }
            None => fail(&deadline_exceeded()),
            Some(Err(mut e)) => {
                self.senders().remove(&node);
                if e.take_message().is_some() {
                    fail(&not_sent(node, e.error()))
                } else {
                    fail(&lost(node, e.error()))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use rustegon_sim_api::{Clock as _, OsRng, SystemClock};

    use super::*;
    use crate::Executor;

    /// A route to node 2 whose connection the test chooses.
    struct Route {
        reachable: bool,
        /// Keep the far end open (a leaseholder that never answers) or drop it (lost).
        silent: bool,
        far: Mutex<Vec<tokio::io::DuplexStream>>,
        connected: AtomicBool,
        /// What [`ForwardRoute::refused`] was told.
        refusals: Mutex<Vec<(u64, u32, Option<String>)>>,
    }

    impl ForwardRoute for Route {
        fn place(&self) -> Place {
            Place::Node(2)
        }
        fn connect(&self, _: u64) -> io::Result<Box<dyn Connection>> {
            if !self.reachable {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "node 2 is down",
                ));
            }
            self.connected.store(true, Ordering::Relaxed);
            let (near, far) = tokio::io::duplex(1 << 16);
            if self.silent {
                self.far.lock().unwrap().push(far);
            }
            Ok(Box::new(near))
        }
        fn refused(&self, node: u64, code: u32, details: &HashMap<String, String>) {
            self.refusals
                .lock()
                .unwrap()
                .push((node, code, details.get("leader").cloned()));
        }
    }

    fn deps() -> ServiceDeps {
        let clock: Arc<dyn rustegon_sim_api::Clock> = Arc::new(SystemClock::new());
        ServiceDeps {
            executor: Executor::new(Arc::clone(&clock), 4),
            clock,
            rng: Arc::new(OsRng),
        }
    }

    fn request(timeout_ms: u64) -> http::Request<tonic::body::Body> {
        http::Request::builder()
            .uri("http://gateway/rustegon.v1.DocumentService/Insert")
            .header("content-type", "application/grpc")
            .header(GRPC_TIMEOUT, format!("{timeout_ms}m"))
            .body(tonic::body::Body::empty())
            .unwrap()
    }

    /// The RGN code of a forwarded call's answer.
    fn code(response: &http::Response<tonic::body::Body>) -> Option<u32> {
        tonic::Status::from_header_map(response.headers())
            .and_then(|s| rustegon_proto::status::error_detail_of(&s))
            .map(|d| d.code)
    }

    async fn forward(route: Route, timeout_ms: u64) -> (Option<u32>, Arc<Route>) {
        let route = Arc::new(route);
        let forwarder = Forwarder::new(Arc::clone(&route) as Arc<dyn ForwardRoute>);
        let response = forwarder
            .forward(2, request(timeout_ms), None, &deps())
            .await;
        (code(&response), route)
    }

    fn route(reachable: bool, silent: bool) -> Route {
        Route {
            reachable,
            silent,
            far: Mutex::default(),
            connected: AtomicBool::new(false),
            refusals: Mutex::default(),
        }
    }

    /// PD-522: a leaseholder's refusal (a trailers-only error head) reaches the route with its
    /// code and details; a success or a head without our detail does not.
    #[test]
    fn tc_mm_008_refusal_of_the_leaseholder_reaches_the_route() {
        let route = Arc::new(route(true, true));
        let forwarder = Forwarder::new(Arc::clone(&route) as Arc<dyn ForwardRoute>);
        let refusal = Error::new(ErrorCode::NotLeaseholder, "moved").with_detail("leader", "3");
        let headers = status_of(&refusal, "t")
            .into_http::<tonic::body::Body>()
            .headers()
            .clone();
        forwarder.report_refusal(2, &headers);
        let ok = http::HeaderMap::new();
        forwarder.report_refusal(2, &ok);
        let foreign = tonic::Status::unavailable("no detail")
            .into_http::<tonic::body::Body>()
            .headers()
            .clone();
        forwarder.report_refusal(2, &foreign);
        assert_eq!(
            *route.refusals.lock().unwrap(),
            vec![(2, 3001, Some("3".to_owned()))]
        );
    }

    /// Peer down: nothing was sent, so the retryable RGN-3001 names the leaseholder.
    #[tokio::test]
    async fn tc_mm_007_unreachable_leaseholder_answers_retryable_not_leaseholder() {
        let (code, _) = forward(route(false, true), 5_000).await;
        assert_eq!(code, Some(3001));
    }

    /// PD-828: a call waits for a node that serves the range, on either side of a tunnel, and
    /// no longer than its deadline.
    #[tokio::test]
    async fn pd_828_call_waits_for_a_serving_node_within_its_deadline() {
        /// Answers `places` in order, then the last one; only node 3 can be reached.
        struct Failover(Mutex<Vec<Place>>, Mutex<Vec<tokio::io::DuplexStream>>);
        impl ForwardRoute for Failover {
            fn place(&self) -> Place {
                let mut places = self.0.lock().unwrap();
                if places.len() > 1 {
                    places.remove(0)
                } else {
                    places[0]
                }
            }
            fn connect(&self, node: u64) -> io::Result<Box<dyn Connection>> {
                if node != 3 {
                    return Err(io::ErrorKind::NotConnected.into());
                }
                let (near, far) = tokio::io::duplex(1 << 16);
                self.1.lock().unwrap().push(far);
                Ok(Box::new(near))
            }
        }
        let settle = |places: &[Place], forwarded, timeout_ms| {
            let forwarder = Forwarder::new(Arc::new(Failover(
                Mutex::new(places.to_vec()),
                Mutex::default(),
            )));
            async move {
                let first = forwarder.place().await;
                let headers = request(timeout_ms).headers().clone();
                forwarder.settle(first, forwarded, &headers, &deps()).await
            }
        };
        let (dead, new) = (Place::Node(2), Place::Node(3));
        let clock = SystemClock::new();
        let started = clock.monotonic();
        // The gateway: the dead leaseholder, an election, the new leaseholder.
        assert_eq!(
            settle(&[dead, dead, Place::Unsettled, new], false, 5_000).await,
            new
        );
        // The gateway takes the range over itself.
        assert_eq!(
            settle(&[dead, Place::Unsettled, Place::Here], false, 5_000).await,
            Place::Here
        );
        // The new leader, called by a gateway before its lease is in force.
        assert_eq!(
            settle(&[Place::Unsettled, Place::Here], true, 5_000).await,
            Place::Here
        );
        // One hop: a forwarded call does not wait for another node.
        assert_eq!(settle(&[dead], true, 60_000).await, dead);
        // Each of these ended by what it waited for, not by its deadline.
        assert!(clock.monotonic().saturating_sub(started) < Duration::from_secs(4));
        // Nobody comes: the deadline ends the wait, and the call is refused as before.
        let started = clock.monotonic();
        assert_eq!(settle(&[dead], false, 200).await, dead);
        let waited = clock.monotonic().saturating_sub(started);
        assert!(
            waited >= Duration::from_millis(150) && waited < Duration::from_secs(5),
            "waited {waited:?}"
        );
    }

    /// A leaseholder that never answers: the gateway stops at the request deadline (RGN-5006).
    #[tokio::test]
    async fn tc_mm_007_forwarded_call_ends_at_the_deadline() {
        let clock = SystemClock::new();
        let started = clock.monotonic();
        let (code, route) = forward(route(true, true), 300).await;
        assert_eq!(code, Some(5006));
        assert!(route.connected.load(Ordering::Relaxed));
        assert!(clock.monotonic().saturating_sub(started) < Duration::from_secs(5));
    }

    /// The tunnel dies under the call: a retryable error (RGN-3002 outcome unknown, or
    /// RGN-3001 if the request had not left), never a hang.
    #[tokio::test]
    async fn tc_mm_007_lost_tunnel_answers_a_retryable_error() {
        let (code, _) = forward(route(true, false), 10_000).await;
        assert!(matches!(code, Some(3001 | 3002)), "{code:?}");
    }

    /// A gRPC length-prefixed message of `payload`.
    fn message(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0];
        out.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// The RGN code and `reason` of the status in `trailers`.
    fn trailer_error(trailers: &http::HeaderMap) -> (Option<u32>, Option<String>) {
        let detail = tonic::Status::from_header_map(trailers)
            .and_then(|s| rustegon_proto::status::error_detail_of(&s));
        (
            detail.as_ref().map(|d| d.code),
            detail.and_then(|d| d.details.get("reason").cloned()),
        )
    }

    type Frames = Vec<Result<http_body::Frame<Bytes>, io::Error>>;

    /// Everything a [`Relay`] over `frames` yields: the data and the trailers.
    async fn relay(frames: Frames) -> (Vec<u8>, Option<http::HeaderMap>) {
        use http_body_util::BodyExt as _;

        let inner = http_body_util::StreamBody::new(futures_util::stream::iter(frames));
        let collected = Relay::new(inner, 2, "t".to_owned())
            .collect()
            .await
            .unwrap();
        let trailers = collected.trailers().cloned();
        (collected.to_bytes().to_vec(), trailers)
    }

    /// PD-691: a relayed body cut by a transport error ends after its last complete message
    /// with the trailers of the retryable `RGN-3002 forward_lost`; the half message is
    /// dropped, so the client decodes every message it gets and then sees the status.
    #[tokio::test]
    async fn pd_691_cut_relay_ends_with_forward_lost_after_whole_messages() {
        let (first, second) = (message(b"one"), message(b"two-and-more"));
        let frames: Frames = vec![
            Ok(http_body::Frame::data(Bytes::from(first[..2].to_vec()))),
            Ok(http_body::Frame::data(Bytes::from(
                [&first[2..], &second[..6]].concat(),
            ))),
            Err(io::Error::other("h2 protocol error: stream reset")),
        ];
        let (data, trailers) = relay(frames).await;
        assert_eq!(data, first);
        let trailers = trailers.expect("trailers");
        assert_eq!(
            trailer_error(&trailers),
            (Some(3002), Some("forward_lost".to_owned()))
        );
        let status = tonic::Status::from_header_map(&trailers).unwrap();
        assert_eq!(status.code(), tonic::Code::Unavailable);
        assert!(
            rustegon_proto::status::error_detail_of(&status).is_some_and(|d| d.retryable),
            "{status:?}"
        );
        // An end without the leaseholder's status is a cut too.
        let (data, trailers) =
            relay(vec![Ok(http_body::Frame::data(Bytes::from(first.clone())))]).await;
        assert_eq!(data, first);
        assert_eq!(
            trailer_error(&trailers.unwrap()),
            (Some(3002), Some("forward_lost".to_owned()))
        );
    }

    /// PD-691: an intact relayed body passes unchanged, the leaseholder's trailers included;
    /// whole messages are never held back.
    #[tokio::test]
    async fn pd_691_intact_relay_passes_messages_and_trailers_unchanged() {
        let mut ok = http::HeaderMap::new();
        tonic::Status::ok("").add_header(&mut ok).unwrap();
        let body = [message(b"a"), message(b""), message(&[7; 300])].concat();
        let frames: Frames = vec![
            Ok(http_body::Frame::data(Bytes::from(body[..4].to_vec()))),
            Ok(http_body::Frame::data(Bytes::from(body[4..].to_vec()))),
            Ok(http_body::Frame::trailers(ok.clone())),
        ];
        let (data, trailers) = relay(frames).await;
        assert_eq!(data, body);
        assert_eq!(trailers, Some(ok));
        assert_eq!(complete_messages(&body), body.len());
        assert_eq!(
            complete_messages(&body[..body.len() - 1]),
            message(b"a").len() + 5
        );
    }

    /// PD-691 through [`Forwarder::forward`]: the leaseholder (an HTTP/2 server on the far end
    /// of the tunnel) answers a head and one message, then its connection dies in the middle
    /// of the next message; the client gets the first message, then `RGN-3002 forward_lost`,
    /// not a transport error.
    #[tokio::test]
    async fn pd_691_leaseholder_crash_mid_stream_ends_with_forward_lost() {
        use http_body_util::BodyExt as _;

        let first = message(b"event");
        let half = message(b"next event")[..7].to_vec();
        let route = Arc::new(route(true, true));
        let forwarder = Forwarder::new(Arc::clone(&route) as Arc<dyn ForwardRoute>);
        let mut req = request(10_000);
        *req.uri_mut() = "http://gateway/rustegon.v1.ChangeStreamService/Watch"
            .parse()
            .unwrap();
        // The far end is connected inside `forward`: serve it once the duplex exists.
        let deps = deps();
        let pending = forwarder.forward(2, req, None, &deps);
        let serve = async {
            let far = loop {
                if let Some(far) = route.far.lock().unwrap().pop() {
                    break far;
                }
                tokio::task::yield_now().await;
            };
            let (first, half) = (first.clone(), half.clone());
            let service = hyper::service::service_fn(move |_req| {
                let frames: Frames = vec![
                    Ok(http_body::Frame::data(Bytes::from(first.clone()))),
                    Ok(http_body::Frame::data(Bytes::from(half.clone()))),
                ];
                let body = http_body_util::StreamBody::new(futures_util::StreamExt::chain(
                    futures_util::stream::iter(frames),
                    futures_util::stream::pending(),
                ));
                async move {
                    Ok::<_, std::convert::Infallible>(
                        http::Response::builder()
                            .header("content-type", "application/grpc")
                            .body(body)
                            .unwrap(),
                    )
                }
            });
            tokio::spawn(
                hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(far), service),
            )
            .abort_handle()
        };
        let (response, server) = tokio::join!(pending, serve);
        assert!(!response.headers().contains_key(GRPC_STATUS));
        let mut body = response.into_body();
        let frame = body.frame().await.unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap().to_vec(), first);
        // The leaseholder crashes: its connection is gone in the middle of a message.
        server.abort();
        let rest = body.collect().await.unwrap();
        let trailers = rest.trailers().cloned().expect("trailers");
        assert!(rest.to_bytes().is_empty());
        assert_eq!(
            trailer_error(&trailers),
            (Some(3002), Some("forward_lost".to_owned()))
        );
    }

    /// An expired deadline is not forwarded at all.
    #[tokio::test]
    async fn tc_mm_007_expired_deadline_is_not_forwarded() {
        let route = Arc::new(route(true, true));
        let forwarder = Forwarder::new(Arc::clone(&route) as Arc<dyn ForwardRoute>);
        let mut req = request(1);
        req.headers_mut()
            .insert(GRPC_TIMEOUT, HeaderValue::from_static("1n"));
        SystemClock::new().sleep(Duration::from_millis(5)).await;
        let response = forwarder.forward(2, req, None, &deps()).await;
        assert_eq!(code(&response), Some(5006));
        assert!(!route.connected.load(Ordering::Relaxed));
    }

    /// The forwarded connection header round-trips with and without TLS details; damage and
    /// other versions are refused.
    #[test]
    fn tc_mm_007_forwarded_connection_round_trips_and_refuses_damage() {
        let full = ConnectionInfo {
            remote_addr: "[::1]:4711".parse().unwrap(),
            tls: true,
            peer_certificates: Some(Arc::new(vec![
                CertificateDer::from(vec![1, 2, 3]),
                CertificateDer::from(vec![4, 5]),
            ])),
            tls_exporter: Some(Redacted::new([7; TLS_EXPORTER_LEN])),
        };
        let text = encode_connection(&full);
        assert_eq!(
            text,
            "1 [::1]:4711 1 BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc= AQID BAU="
        );
        let back = decode_connection(&text).unwrap();
        assert_eq!(back.remote_addr, full.remote_addr);
        assert!(back.tls);
        assert_eq!(back.peer_certificates, full.peer_certificates);
        assert_eq!(
            back.tls_exporter.as_ref().map(Redacted::expose),
            full.tls_exporter.as_ref().map(Redacted::expose)
        );
        let plain = ConnectionInfo {
            remote_addr: "127.0.0.1:1".parse().unwrap(),
            tls: false,
            peer_certificates: None,
            tls_exporter: None,
        };
        assert_eq!(encode_connection(&plain), "1 127.0.0.1:1 0 -");
        let back = decode_connection("1 127.0.0.1:1 0 -").unwrap();
        assert!(back.peer_certificates.is_none() && back.tls_exporter.is_none());
        for bad in [
            "",
            "2 127.0.0.1:1 0 -",
            "1 nowhere 0 -",
            "1 127.0.0.1:1 2 -",
            "1 127.0.0.1:1 0",
            "1 127.0.0.1:1 1 AQID",
            "1 127.0.0.1:1 1 - !!",
        ] {
            assert!(decode_connection(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn tc_mm_007_only_range_services_are_forwarded() {
        for path in [
            "/rustegon.v1.DocumentService/Insert",
            "/rustegon.v1.TransactionService/Begin",
            "/rustegon.v1.AuthService/Authenticate",
            "/rustegon.v1.QueryService/Execute",
        ] {
            assert!(Forwarder::applies(path), "{path}");
        }
        for path in [
            "/rustegon.v1.SessionService/GetServerInfo",
            "/rustegon.v1.AdminService/ListMembers",
            "/rustegon.v1.BackupService/Backup",
            "/grpc.health.v1.Health/Check",
            "nonsense",
        ] {
            assert!(!Forwarder::applies(path), "{path}");
        }
    }
}
