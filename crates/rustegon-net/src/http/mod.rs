// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! A small HTTPS client for outbound REST calls (PD-065 option b, PD-762): the S3 destination
//! and the KMS providers. No cloud SDK: `object_store`'s `aws` feature and the AWS SDK pull
//! `aws-lc-rs` (banned in `deny.toml`).
//!
//! - HTTP/1.1 from `hyper`, TCP connections from the sim-api [`Network`], TLS from `rustls` with
//!   the Rustegon `ring` provider ([`client_tls_config`]).
//! - **Driving async I/O from synchronous callers**: callers (backup destinations, the KEK
//!   provider at start) are blocking and run on blocking pools. A [`HttpRuntime`] is a small
//!   private Tokio runtime; [`HttpClient::run`] spawns a future on it and waits on a
//!   `std::sync::mpsc` channel. Unlike `Handle::block_on` this never panics when the calling
//!   thread belongs to another runtime's blocking pool, and sockets are always driven by the
//!   runtime that created them. Calling from an async worker would block it: use
//!   `spawn_blocking`.
//! - **Retries** ([`HttpClient::execute`]): connection errors, timeouts and responses the caller
//!   calls transient are retried up to `max_attempts` with exponential backoff (200 ms doubling,
//!   capped at 10 s, equal jitter). The request is rebuilt per attempt (signatures carry the
//!   time); its body must be held in memory so a retry resends the same bytes.
//! - Requests, headers and credentials are never logged.

pub mod google;
pub mod sigv4;

use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use bytes::Bytes;
use http::{HeaderMap, StatusCode};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::client::conn::http1::{self, SendRequest};
use hyper_util::rt::TokioIo;
use rustegon_sim_api::{Clock, Connection, FileSystem, Network, Rng};
use rustls::{ClientConfig, RootCertStore, client::WebPkiServerVerifier, pki_types::ServerName};
use tokio_rustls::TlsConnector;

use crate::{ClockTimeProvider, TlsMinVersion, TrustAnchors};

/// Idle connections kept for reuse.
const MAX_IDLE: usize = 4;
/// First retry delay; doubled per attempt.
const BACKOFF_BASE: Duration = Duration::from_millis(200);
/// Longest retry delay.
const BACKOFF_CAP: Duration = Duration::from_secs(10);

/// Injected I/O (ADR-029): network, clock (timeouts, backoff, signing time) and randomness
/// (backoff jitter).
#[derive(Clone)]
pub struct HttpIo {
    /// Opens TCP connections.
    pub network: Arc<dyn Network>,
    /// Timeouts, backoff sleeps and request time.
    pub clock: Arc<dyn Clock>,
    /// Backoff jitter.
    pub rng: Arc<dyn Rng>,
}

impl HttpIo {
    /// Production I/O: OS network, clock and CSPRNG.
    #[must_use]
    pub fn production() -> Self {
        Self {
            network: Arc::new(rustegon_sim_api::TokioNetwork),
            clock: Arc::new(rustegon_sim_api::SystemClock::new()),
            rng: Arc::new(rustegon_sim_api::OsRng),
        }
    }
}

/// Where requests go: `http(s)://host[:port]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// TLS or plain HTTP.
    pub https: bool,
    /// Host to connect to (DNS name or IP literal without brackets).
    pub host: String,
    /// TCP port.
    pub port: u16,
}

impl Origin {
    /// Parses `http(s)://host[:port][/]` (no path, query or credentials).
    ///
    /// # Errors
    /// Why the text is not such an origin.
    pub fn parse(url: &str) -> Result<Self, String> {
        let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = url.strip_prefix("http://") {
            (false, r)
        } else {
            return Err("must start with http:// or https://".into());
        };
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if authority.is_empty() || authority.contains(['/', '?', '#', '@']) {
            return Err("must be scheme://host[:port] without path, query or credentials".into());
        }
        let default_port = if https { 443 } else { 80 };
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let Some((h, after)) = v6.split_once(']') else {
                return Err("unterminated IPv6 address".into());
            };
            match after.strip_prefix(':') {
                Some(p) => (h, p.parse::<u16>().ok()),
                None if after.is_empty() => (h, Some(default_port)),
                None => return Err("bad port".into()),
            }
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h, p.parse::<u16>().ok()),
                None => (authority, Some(default_port)),
            }
        };
        let Some(port) = port.filter(|p| *p != 0) else {
            return Err("bad port".into());
        };
        if host.is_empty() {
            return Err("missing host".into());
        }
        Ok(Self {
            https,
            host: host.to_owned(),
            port,
        })
    }

    /// The `Host` header: `host[:port]`, IPv6 in brackets, the default port omitted.
    #[must_use]
    pub fn host_header(&self) -> String {
        let bracketed = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default_port = if self.https { 443 } else { 80 };
        if self.port == default_port {
            bracketed
        } else {
            format!("{bracketed}:{}", self.port)
        }
    }
}

/// Retry and timeout policy.
#[derive(Debug, Clone, Copy)]
pub struct HttpOptions {
    /// Attempts per request, the first included.
    pub max_attempts: u32,
    /// Limit of one TCP + TLS + HTTP handshake.
    pub connect_timeout: Duration,
    /// Limit of one attempt.
    pub request_timeout: Duration,
}

/// A complete response.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    /// Status.
    pub status: StatusCode,
    /// Headers.
    pub headers: HeaderMap,
    /// Whole body (bounded by the request's limit).
    pub body: Bytes,
}

impl HttpResponse {
    /// A header as text, if present and visible ASCII.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
}

/// The private runtime of one or more clients (module docs). Shut down without blocking when
/// dropped, which is legal on any thread.
pub struct HttpRuntime {
    runtime: Option<tokio::runtime::Runtime>,
    handle: tokio::runtime::Handle,
}

impl HttpRuntime {
    /// Starts a runtime of two workers named `name`.
    ///
    /// # Errors
    /// The runtime cannot start.
    pub fn new(name: &str) -> io::Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name(name)
            .enable_io()
            .enable_time()
            .build()?;
        Ok(Self {
            handle: runtime.handle().clone(),
            runtime: Some(runtime),
        })
    }

    /// Its handle.
    #[must_use]
    pub fn handle(&self) -> tokio::runtime::Handle {
        self.handle.clone()
    }
}

impl Drop for HttpRuntime {
    fn drop(&mut self) {
        if let Some(rt) = self.runtime.take() {
            // Never blocks, so it is legal from any context (a plain drop would panic inside an
            // async context).
            rt.shutdown_background();
        }
    }
}

/// An HTTP/1.1 client of one origin with a small connection pool (module docs).
pub struct HttpClient {
    handle: tokio::runtime::Handle,
    origin: Origin,
    tls: Option<(TlsConnector, ServerName<'static>)>,
    io: HttpIo,
    idle: Mutex<Vec<SendRequest<Full<Bytes>>>>,
    options: HttpOptions,
    /// What the logs call this client (no secrets).
    label: String,
}

impl HttpClient {
    /// A client of `origin` driven by `runtime`; `tls` is required for an https origin and
    /// ignored otherwise.
    ///
    /// # Errors
    /// An https origin without `tls`, or a host that is not a valid TLS server name.
    pub fn new(
        runtime: &HttpRuntime,
        origin: Origin,
        tls: Option<ClientConfig>,
        io: HttpIo,
        options: HttpOptions,
        label: String,
    ) -> Result<Self, String> {
        let tls = if origin.https {
            let config = tls.ok_or("an https origin needs a TLS configuration")?;
            let name = ServerName::try_from(origin.host.clone())
                .map_err(|_| format!("host {:?} is not a valid TLS server name", origin.host))?;
            Some((TlsConnector::from(Arc::new(config)), name))
        } else {
            None
        };
        Ok(Self {
            handle: runtime.handle(),
            origin,
            tls,
            io,
            idle: Mutex::new(Vec::new()),
            options,
            label,
        })
    }

    /// The origin.
    #[must_use]
    pub fn origin(&self) -> &Origin {
        &self.origin
    }

    /// The injected I/O.
    #[must_use]
    pub fn io(&self) -> &HttpIo {
        &self.io
    }

    /// Runs `fut` on the private runtime and waits for it (module docs).
    ///
    /// # Errors
    /// The runtime stopped before the future finished.
    pub fn run<T: Send + 'static>(
        &self,
        fut: impl Future<Output = T> + Send + 'static,
    ) -> io::Result<T> {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.handle.spawn(async move {
            // The receiver only disappears if the caller is gone; nothing to report then.
            let _ = tx.send(fut.await);
        });
        rx.recv()
            .map_err(|_| io::Error::other("the HTTP client runtime stopped"))
    }

    /// Drops the idle connections (their tasks hold the runtime).
    pub fn clear_idle(&self) {
        self.idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// A ready connection: an idle one if still usable (`true`), else a new one (`false`).
    async fn checkout(&self) -> io::Result<(SendRequest<Full<Bytes>>, bool)> {
        loop {
            let idle = self
                .idle
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop();
            let Some(mut sender) = idle else {
                break;
            };
            if !sender.is_closed() && sender.ready().await.is_ok() {
                return Ok((sender, true));
            }
        }
        Ok((self.connect().await?, false))
    }

    fn checkin(&self, sender: SendRequest<Full<Bytes>>) {
        if sender.is_closed() {
            return;
        }
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        if idle.len() < MAX_IDLE {
            idle.push(sender);
        }
    }

    /// Resolves the host (IP literals directly, names through the system resolver).
    async fn resolve(&self) -> io::Result<Vec<SocketAddr>> {
        if let Ok(ip) = self.origin.host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, self.origin.port)]);
        }
        let addrs: Vec<SocketAddr> =
            tokio::net::lookup_host((self.origin.host.as_str(), self.origin.port))
                .await?
                .collect();
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{}: no address", self.origin.host),
            ));
        }
        Ok(addrs)
    }

    /// New connection: TCP through the sim-api network, TLS when https, HTTP/1.1 handshake.
    async fn connect(&self) -> io::Result<SendRequest<Full<Bytes>>> {
        let connect = async {
            let mut last = None;
            let mut stream = None;
            for addr in self.resolve().await? {
                match self.io.network.connect(addr).await {
                    Ok(s) => {
                        stream = Some(s);
                        break;
                    }
                    Err(e) => last = Some(e),
                }
            }
            let stream = match (stream, last) {
                (Some(s), _) => s,
                (None, Some(e)) => return Err(e),
                (None, None) => return Err(io::Error::other("no address to connect to")),
            };
            let io: Box<dyn Connection> = match &self.tls {
                Some((tls, name)) => Box::new(tls.connect(name.clone(), stream).await?),
                None => stream,
            };
            http1::handshake::<_, Full<Bytes>>(TokioIo::new(io))
                .await
                .map_err(io::Error::other)
        };
        let (sender, connection) = tokio::select! {
            r = connect => r?,
            () = self.io.clock.sleep(self.options.connect_timeout) => {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "connect timed out"));
            }
        };
        // The connection task ends when the server closes the connection or every sender is
        // dropped; its error, if any, is reported to the request that was in flight.
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(sender)
    }

    /// One attempt: connection, request, whole response body (at most `max_body` bytes).
    async fn attempt(
        &self,
        build: &(dyn Fn() -> io::Result<http::Request<Full<Bytes>>> + Sync),
        max_body: usize,
    ) -> io::Result<HttpResponse> {
        let (mut sender, reused) = self.checkout().await?;
        let response = match sender.send_request(build()?).await {
            Ok(r) => r,
            // A pooled connection the server closed while idle fails before the request was
            // processed: retry once on a fresh connection without spending a retry attempt.
            Err(e) if reused && (e.is_canceled() || e.is_incomplete_message()) => {
                sender = self.connect().await?;
                sender
                    .send_request(build()?)
                    .await
                    .map_err(io::Error::other)?
            }
            Err(e) => return Err(io::Error::other(e)),
        };
        let (parts, body) = response.into_parts();
        let body = Limited::new(body, max_body)
            .collect()
            .await
            .map_err(io::Error::other)?
            .to_bytes();
        self.checkin(sender);
        Ok(HttpResponse {
            status: parts.status,
            headers: parts.headers,
            body,
        })
    }

    /// Backoff before attempt `attempt + 1`: exponential with "equal jitter" (half fixed, half
    /// random) so that concurrent clients spread out without ever retrying immediately.
    fn backoff(&self, attempt: u32) -> Duration {
        let exp = BACKOFF_BASE.saturating_mul(1 << attempt.min(16).saturating_sub(1));
        let ceiling = exp.min(BACKOFF_CAP);
        let half = ceiling / 2;
        let half_ms = u64::try_from(half.as_millis()).unwrap_or(u64::MAX).max(1);
        half + Duration::from_millis(self.io.rng.next_u64() % half_ms)
    }

    /// Sends the request `build` makes (called once per attempt) with retries (module docs).
    /// Returns the last response for a final status (including a transient one after the last
    /// attempt), or the last transport error.
    ///
    /// # Errors
    /// The last transport error or timeout.
    pub async fn execute(
        &self,
        build: &(dyn Fn() -> io::Result<http::Request<Full<Bytes>>> + Sync),
        max_body: usize,
        transient: &(dyn Fn(&HttpResponse) -> bool + Sync),
    ) -> io::Result<HttpResponse> {
        let mut attempt = 1;
        loop {
            let result = tokio::select! {
                r = self.attempt(build, max_body) => r,
                () = self.io.clock.sleep(self.options.request_timeout) => {
                    Err(io::Error::new(io::ErrorKind::TimedOut, "request timed out"))
                }
            };
            let retry = match &result {
                Ok(resp) => transient(resp),
                Err(_) => true,
            };
            if !retry || attempt >= self.options.max_attempts {
                return result;
            }
            let delay = self.backoff(attempt);
            match &result {
                Ok(resp) => tracing::debug!(
                    client = %self.label,
                    status = resp.status.as_u16(),
                    attempt,
                    ?delay,
                    "HTTP request failed transiently, retrying"
                ),
                Err(e) => tracing::debug!(
                    client = %self.label,
                    error = %e,
                    attempt,
                    ?delay,
                    "HTTP request failed, retrying"
                ),
            }
            self.io.clock.sleep(delay).await;
            attempt += 1;
        }
    }
}

/// HTTP 429 and 500/502/503/504: worth retrying for every REST service used here.
#[must_use]
pub fn transient_status(resp: &HttpResponse) -> bool {
    matches!(resp.status.as_u16(), 429 | 500 | 502 | 503 | 504)
}

/// TLS client configuration: the Rustegon `ring` provider, `min` protocol version, and either
/// the PEM bundle `ca_file` or the operating-system roots; ALPN `http/1.1`.
///
/// # Errors
/// Why the configuration cannot be built (unreadable CA file, no OS roots, ...).
pub fn client_tls_config(
    ca_file: Option<&Path>,
    fs: &dyn FileSystem,
    clock: &Arc<dyn Clock>,
    min: TlsMinVersion,
) -> Result<ClientConfig, String> {
    let roots: Arc<RootCertStore> = if let Some(ca) = ca_file {
        TrustAnchors::load(fs, ca)
            .map_err(|e| format!("{}: {e}", ca.display()))?
            .roots()
    } else {
        // The platform store is read directly (not through the sim-api FileSystem): it is the
        // operating system's configuration, not Rustegon data, and has no simulated equivalent.
        let native = rustls_native_certs::load_native_certs();
        let mut roots = RootCertStore::empty();
        let (added, _) = roots.add_parsable_certificates(native.certs);
        if added == 0 {
            return Err("no trusted root certificates found in the operating-system store".into());
        }
        Arc::new(roots)
    };
    let provider = crate::crypto_provider();
    let verifier = WebPkiServerVerifier::builder_with_provider(roots, Arc::clone(&provider))
        .build()
        .map_err(|e| format!("TLS trust anchors: {e}"))?;
    let mut config = ClientConfig::builder_with_details(
        provider,
        Arc::new(ClockTimeProvider::new(Arc::clone(clock))),
    )
    .with_protocol_versions(min.protocol_versions())
    .map_err(|e| format!("TLS configuration: {e}"))?
    .with_webpki_verifier(verifier)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pd_762_origin_parses_hosts_ports_and_ipv6() {
        let o = Origin::parse("https://kms.example:8200/").unwrap();
        assert_eq!(
            (o.https, o.host.as_str(), o.port),
            (true, "kms.example", 8200)
        );
        assert_eq!(o.host_header(), "kms.example:8200");
        let o = Origin::parse("http://[::1]").unwrap();
        assert_eq!((o.host.as_str(), o.port), ("::1", 80));
        assert_eq!(o.host_header(), "[::1]");
        assert_eq!(Origin::parse("https://h").unwrap().host_header(), "h");
        for bad in [
            "ftp://h",
            "https://",
            "https://h/p",
            "https://u@h",
            "https://h:0",
            "http://[::1",
        ] {
            assert!(Origin::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn backoff_is_bounded_and_grows() {
        let runtime = HttpRuntime::new("test-http").unwrap();
        let client = HttpClient::new(
            &runtime,
            Origin::parse("http://127.0.0.1:9").unwrap(),
            None,
            HttpIo::production(),
            HttpOptions {
                max_attempts: 3,
                connect_timeout: Duration::from_secs(1),
                request_timeout: Duration::from_secs(1),
            },
            "test".into(),
        )
        .unwrap();
        for attempt in 1..30 {
            let delay = client.backoff(attempt);
            assert!(delay <= BACKOFF_CAP, "{attempt}: {delay:?}");
            let ceiling = BACKOFF_BASE
                .saturating_mul(1 << (attempt.min(16) - 1))
                .min(BACKOFF_CAP);
            assert!(delay >= ceiling / 2, "{attempt}: {delay:?}");
        }
        // Dropping the runtime never blocks or panics, also inside an async context.
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async move { drop(runtime) });
    }
}
