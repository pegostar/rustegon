// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Connection pool and the call executor: deadlines, headers, authentication and the retry
//! policy of `drivers/conformance/retry.yaml` R1–R8 (rust-driver.md §3 and §8, PD-097).
//!
//! Every operation runs through [`Executor::run`]: one deadline for the whole operation (every
//! attempt and backoff included, R8; each attempt sends the remaining time as `grpc-timeout`),
//! one `rgn-request-id` (`UUIDv7`) for every attempt so the server deduplicates retried writes
//! (R2), and a retry only when the failure's `ErrorDetail.retryable` (or the transport fallback)
//! says so and the operation class allows it (R1, R2, R7). A stream that already delivered a
//! batch is never retried (R3); RGN-4005 on a session login re-authenticates once (R5). Which
//! node serves a call, and which one a retry, is R9 (DEC-066).

use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock,
        atomic::{AtomicBool, AtomicI64, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use hyper_util::client::legacy::connect::HttpConnector;
use tonic::{
    codegen::{Service, http::Uri},
    metadata::{AsciiMetadataValue, MetadataMap},
    transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity},
};

use crate::{
    auth::Authenticator,
    codes,
    error::{Error, ErrorClass, Result, RustegonError},
    pb::{GetServerInfoRequest, session_service_client::SessionServiceClient},
    session::Session,
    settings::{Settings, normalize_endpoint, split_endpoint},
};

pub(crate) const REQUEST_ID_HEADER: &str = "rgn-request-id";
pub(crate) const CAUSALITY_TOKEN_HEADER: &str = "rgn-causality-token";
/// Largest message in either direction (protocol.md §2).
pub(crate) const MAX_MESSAGE_SIZE: usize = 64 << 20;
const BACKOFF_BASE: Duration = Duration::from_millis(10);
const BACKOFF_CAP: Duration = Duration::from_secs(1);
/// How long a node that cannot be reached is left aside: doubled at each failure in a row (R9).
const EJECT_BASE: Duration = Duration::from_secs(5);
const EJECT_CAP: Duration = Duration::from_secs(60);
/// Topology discovery (R10): how often, and how long a call may wait for it.
const DISCOVERY_PERIOD: Duration = Duration::from_secs(60);
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(5);

/// Operation class (retry.yaml R7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpKind {
    /// Retried when `retry_reads`.
    Read,
    /// Retried when `retry_writes`.
    Write,
    /// Never retried alone (DDL, transaction control, cursors, admin, inside transactions).
    NoRetry,
}

/// The node an operation goes to (R9).
#[derive(Clone, Copy, Default)]
pub(crate) enum On<'a> {
    /// Any node, chosen by load.
    #[default]
    Any,
    /// The node that holds the operation's transaction or cursor: no other can serve it.
    Only(&'a Arc<Node>),
    /// The node that knows most about it, any other when that one cannot be reached.
    First(&'a Arc<Node>),
}

/// What the executor needs to know about one operation.
#[derive(Clone, Copy)]
pub(crate) struct CallSpec<'a> {
    pub kind: OpKind,
    pub on: On<'a>,
    pub timeout: Option<Duration>,
    pub session: Option<&'a Session>,
}

impl<'a> CallSpec<'a> {
    pub(crate) fn of(kind: OpKind) -> Self {
        Self::on(kind, On::Any)
    }

    pub(crate) fn on(kind: OpKind, on: On<'a>) -> Self {
        Self {
            kind,
            on,
            timeout: None,
            session: None,
        }
    }
}

/// Per-attempt request data handed to the call closure.
pub(crate) struct Attempt {
    pub channel: Channel,
    headers: MetadataMap,
    timeout: Duration,
}

impl Attempt {
    /// A request carrying the attempt's headers and deadline.
    pub(crate) fn request<M>(&self, message: M) -> tonic::Request<M> {
        let mut r = tonic::Request::new(message);
        *r.metadata_mut() = self.headers.clone();
        r.set_timeout(self.timeout);
        r
    }

    /// A request carrying the attempt's headers and no deadline: a change stream or a
    /// subscription consumer runs until it is closed.
    pub(crate) fn stream_request<M>(&self, message: M) -> tonic::Request<M> {
        let mut r = tonic::Request::new(message);
        *r.metadata_mut() = self.headers.clone();
        r
    }
}

/// A failed attempt: the status and whether a stream already delivered data (R3).
pub(crate) struct Failure {
    pub error: Error,
    pub delivered: bool,
    /// The request itself left the client: `false` when the login before it failed.
    pub sent: bool,
}

impl From<tonic::Status> for Failure {
    fn from(s: tonic::Status) -> Self {
        Self {
            error: Error::from_status(&s),
            delivered: false,
            sent: true,
        }
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self {
            error,
            delivered: false,
            sent: true,
        }
    }
}

/// How long a failed attempt to connect answers the attempts after it: enough for the calls
/// that waited for it, all of which come at once.
const SHARED_FAILURE: Duration = Duration::from_millis(100);

/// tonic's TCP connector, except that the calls waiting for a connection that fails learn it
/// together (R9). tonic hands a failure to one call and dials again for the next: with a node
/// that is off, each waited for the attempts of all those before it, up to the connect timeout
/// every time, instead of going to another node. A refusal that comes at once is not kept: there
/// is no queue behind it, and a node that just came back is found by the next attempt.
#[derive(Clone)]
struct Dialer {
    http: HttpConnector,
    failed: Arc<Mutex<Option<Instant>>>,
}

impl Dialer {
    fn new(connect_timeout: Duration) -> Self {
        // As tonic's own (`Endpoint::connect_lazy`).
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_nodelay(true);
        http.set_connect_timeout(Some(connect_timeout));
        Self {
            http,
            failed: Arc::default(),
        }
    }
}

type Dialed = std::result::Result<
    <HttpConnector as Service<Uri>>::Response,
    Box<dyn std::error::Error + Send + Sync>,
>;

impl Service<Uri> for Dialer {
    type Response = <HttpConnector as Service<Uri>>::Response;
    type Error = Box<dyn std::error::Error + Send + Sync>;
    type Future = Pin<Box<dyn Future<Output = Dialed> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        self.http.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let failed = Arc::clone(&self.failed);
        let recent = *failed.lock().unwrap_or_else(PoisonError::into_inner);
        if recent.is_some_and(|at| at.elapsed() < SHARED_FAILURE) {
            return Box::pin(async { Err("the connection attempt before this one failed".into()) });
        }
        let dial = self.http.call(uri);
        Box::pin(async move {
            let started = Instant::now();
            let dialed = dial.await;
            if dialed.is_err() && started.elapsed() >= SHARED_FAILURE {
                *failed.lock().unwrap_or_else(PoisonError::into_inner) = Some(Instant::now());
            }
            dialed.map_err(Into::into)
        })
    }
}

struct Slot {
    // Created on first use: tonic spawns the channel's worker on the current Tokio runtime, and
    // `Client::new` may run outside one.
    channel: OnceLock<Channel>,
    in_flight: AtomicI64,
}

#[derive(Default)]
struct Health {
    /// Connection failures in a row.
    failures: u32,
    ejected_until: Option<Instant>,
}

/// One endpoint: its `connections_per_endpoint` HTTP/2 channels and whether it answers.
pub(crate) struct Node {
    /// `host:port`, normalized.
    address: String,
    endpoint: Endpoint,
    dialer: Dialer,
    slots: Vec<Slot>,
    health: Mutex<Health>,
}

impl Node {
    fn health(&self) -> MutexGuard<'_, Health> {
        self.health.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn ejected(&self) -> bool {
        let until = self.health().ejected_until;
        until.is_some_and(|t| Instant::now() < t)
    }

    /// Leaves the node aside for 5 s, doubled at each failure in a row up to 60 s.
    fn eject(&self) {
        let mut h = self.health();
        // The calls in flight when a node dies fail together: they count as one failure.
        if h.ejected_until.is_some_and(|t| Instant::now() < t) {
            return;
        }
        let wait = EJECT_BASE
            .saturating_mul(1u32.checked_shl(h.failures).unwrap_or(u32::MAX))
            .min(EJECT_CAP);
        h.failures = h.failures.saturating_add(1);
        h.ejected_until = Some(Instant::now() + wait);
    }

    fn reached(&self) {
        *self.health() = Health::default();
    }
}

/// A channel in use by one attempt.
struct Lease {
    node: Arc<Node>,
    slot: usize,
}

impl Lease {
    fn channel(&self) -> Channel {
        let slot = &self.node.slots[self.slot];
        slot.channel
            .get_or_init(|| {
                let dialer = self.node.dialer.clone();
                self.node.endpoint.connect_with_connector_lazy(dialer)
            })
            .clone()
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.node.slots[self.slot]
            .in_flight
            .fetch_sub(1, Ordering::Relaxed);
    }
}

/// The nodes the client knows; channels chosen by power of two choices on in-flight calls.
pub(crate) struct Pool {
    /// The endpoints of the settings first (`seeds`), then the discovered ones (R10).
    nodes: RwLock<Vec<Arc<Node>>>,
    seeds: usize,
    tls: Option<ClientTlsConfig>,
}

impl Pool {
    pub(crate) fn new(s: &Settings) -> Result<Self> {
        let tls = tls_config(s)?;
        let nodes: Vec<_> = s
            .endpoints
            .iter()
            .map(|e| node(s, tls.as_ref(), e).map(Arc::new))
            .collect::<Result<_>>()?;
        Ok(Self {
            seeds: nodes.len(),
            nodes: RwLock::new(nodes),
            tls,
        })
    }

    fn nodes(&self) -> Vec<Arc<Node>> {
        let nodes = self.nodes.read().unwrap_or_else(PoisonError::into_inner);
        nodes.clone()
    }

    /// Makes the discovered nodes those of `announced` that are no seeds, keeping the ones
    /// already known with their channels. What is no address is skipped.
    fn announced(&self, s: &Settings, announced: &[String]) {
        let mut nodes = self.nodes.write().unwrap_or_else(PoisonError::into_inner);
        let discovered = nodes.split_off(self.seeds);
        for a in announced {
            let Ok(a) = normalize_endpoint(a) else {
                continue;
            };
            if nodes.iter().any(|n| n.address == a) {
                continue;
            }
            let known = discovered.iter().find(|n| n.address == a).cloned();
            if let Some(n) = known.or_else(|| node(s, self.tls.as_ref(), &a).ok().map(Arc::new)) {
                nodes.push(n);
            }
        }
    }

    /// A channel of `only`, else of a node not in `unreached` and preferably not ejected;
    /// `avoid`, the channel (or the node) that just failed, is taken only when nothing else is
    /// left.
    fn acquire(
        &self,
        only: Option<&Arc<Node>>,
        unreached: &[Arc<Node>],
        avoid: Avoid<'_>,
    ) -> Lease {
        let known = |n: &&Arc<Node>| !unreached.iter().any(|u| Arc::ptr_eq(u, n));
        let all = self.nodes();
        let mut nodes: Vec<&Arc<Node>> = match only {
            Some(n) => vec![n],
            None => all.iter().filter(known).collect(),
        };
        if nodes.is_empty() {
            // A discovery dropped the last node not tried yet (R10).
            nodes = all.iter().collect();
        }
        // With every node ejected the choice is between all of them: one may be back.
        keep_if_any(&mut nodes, |n| !n.ejected());
        if let Avoid::Node(a) = avoid {
            keep_if_any(&mut nodes, |n| !Arc::ptr_eq(n, a.0));
        }
        let mut slots: Vec<(&Arc<Node>, usize)> = nodes
            .iter()
            .flat_map(|n| (0..n.slots.len()).map(move |i| (*n, i)))
            .collect();
        if let Avoid::Node(a) | Avoid::Slot(a) = avoid {
            keep_if_any(&mut slots, |(n, i)| !(Arc::ptr_eq(n, a.0) && *i == a.1));
        }
        let pick = || {
            let last = slots.len() as u64 - 1;
            slots[usize::try_from(crate::random::below_or_equal(last)).unwrap_or(0)]
        };
        let load = |(n, i): (&Arc<Node>, usize)| n.slots[i].in_flight.load(Ordering::Relaxed);
        let (a, b) = (pick(), pick());
        let (node, slot) = if load(b) < load(a) { b } else { a };
        node.slots[slot].in_flight.fetch_add(1, Ordering::Relaxed);
        Lease {
            node: Arc::clone(node),
            slot,
        }
    }

    /// Whether a node is left that is not in `unreached`.
    fn others(&self, unreached: &[Arc<Node>]) -> bool {
        self.nodes()
            .iter()
            .any(|n| !unreached.iter().any(|u| Arc::ptr_eq(u, n)))
    }

    /// A channel for a best-effort call outside [`Executor::run`] (logout).
    pub(crate) fn any(&self) -> Channel {
        self.acquire(None, &[], Avoid::Nothing).channel()
    }
}

/// What the next attempt keeps away from: the node and channel of the failed one.
#[derive(Clone, Copy)]
enum Avoid<'a> {
    Nothing,
    /// The other channels of the same node will do.
    Slot((&'a Arc<Node>, usize)),
    /// Another node, if there is one.
    Node((&'a Arc<Node>, usize)),
}

fn keep_if_any<T>(items: &mut Vec<T>, keep: impl Fn(&T) -> bool) {
    if items.iter().any(&keep) {
        items.retain(keep);
    }
}

fn node(s: &Settings, tls: Option<&ClientTlsConfig>, e: &str) -> Result<Node> {
    let scheme = if tls.is_some() { "https" } else { "http" };
    let mut endpoint = Endpoint::from_shared(format!("{scheme}://{e}"))
        .map_err(|_| Error::argument(format!("invalid endpoint {e}")))?
        .connect_timeout(s.connect_timeout)
        .http2_keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(Duration::from_secs(10))
        .keep_alive_while_idle(true)
        .tcp_nodelay(true)
        .user_agent(format!(
            "{}/{}",
            crate::settings::DRIVER_NAME,
            crate::settings::VERSION
        ))
        .map_err(|_| Error::argument("invalid user agent"))?;
    if let Some(t) = tls {
        let mut t = t.clone();
        if s.tls.server_name.is_none() {
            t = t.domain_name(split_endpoint(e).0);
        }
        endpoint = endpoint
            .tls_config(t)
            .map_err(|e| Error::argument(format!("TLS configuration: {e}")))?;
    }
    let slots = (0..s.connections_per_endpoint)
        .map(|_| Slot {
            channel: OnceLock::new(),
            in_flight: AtomicI64::new(0),
        })
        .collect();
    Ok(Node {
        address: e.to_owned(),
        endpoint,
        dialer: Dialer::new(s.connect_timeout),
        slots,
        health: Mutex::default(),
    })
}

fn tls_config(s: &Settings) -> Result<Option<ClientTlsConfig>> {
    if !s.tls_enabled() {
        return Ok(None);
    }
    let read = |p: &std::path::Path, what: &str| {
        std::fs::read(p).map_err(|e| Error::argument(format!("cannot read the TLS {what}: {e}")))
    };
    let mut c = ClientTlsConfig::new();
    match &s.tls.ca_file {
        Some(ca) => c = c.ca_certificate(Certificate::from_pem(read(ca, "CA file")?)),
        None => c = c.with_native_roots(),
    }
    if let (Some(cert), Some(key)) = (&s.tls.certificate_file, &s.tls.key_file) {
        c = c.identity(Identity::from_pem(
            read(cert, "certificate file")?,
            read(key, "key file")?,
        ));
    }
    if let Some(name) = &s.tls.server_name {
        c = c.domain_name(name.clone());
    }
    Ok(Some(c))
}

/// A new `UUIDv7` request id (RFC 9562): 48-bit Unix milliseconds, then random bits.
pub(crate) fn new_request_id() -> String {
    let mut b = [0u8; 16];
    crate::random::fill(&mut b);
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(0));
    b[..6].copy_from_slice(&ms.to_be_bytes()[2..]);
    b[6] = (b[6] & 0x0F) | 0x70;
    b[8] = (b[8] & 0x3F) | 0x80;
    let h = crate::codec::to_hex(&b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

/// Full-jitter backoff of the n-th retry (n ≥ 1): uniform in [0, min(cap, base·2^(n−1))].
pub(crate) fn backoff_delay(attempt: u32) -> Duration {
    let ceiling = BACKOFF_BASE
        .checked_mul(
            1u32.checked_shl(attempt.saturating_sub(1))
                .unwrap_or(u32::MAX),
        )
        .map_or(BACKOFF_CAP, |d| d.min(BACKOFF_CAP));
    let ms = u64::try_from(ceiling.as_millis()).unwrap_or(1000);
    Duration::from_millis(crate::random::below_or_equal(ms))
}

/// Shared by the client and every handle derived from it.
pub(crate) struct Executor {
    pub(crate) pool: Pool,
    pub(crate) auth: Authenticator,
    pub(crate) settings: Settings,
    closed: AtomicBool,
    /// When the next discovery is due (R10); locked while one runs.
    discovery: tokio::sync::Mutex<Option<Instant>>,
}

impl Executor {
    pub(crate) fn new(settings: Settings) -> Result<Arc<Self>> {
        let pool = Pool::new(&settings)?;
        let auth = Authenticator::new(&settings);
        Ok(Arc::new(Self {
            pool,
            auth,
            settings,
            closed: AtomicBool::new(false),
            discovery: tokio::sync::Mutex::new(None),
        }))
    }

    pub(crate) fn check_open(&self) -> Result<()> {
        if self.closed.load(Ordering::Acquire) {
            Err(Error::closed("the client"))
        } else {
            Ok(())
        }
    }

    /// Marks the executor closed; `true` the first time.
    pub(crate) fn mark_closed(&self) -> bool {
        !self.closed.swap(true, Ordering::AcqRel)
    }

    /// Logs in now, on the first node that can be reached.
    pub(crate) async fn login(&self) -> Result<()> {
        // An attempt authenticates before its call; here there is nothing to call.
        self.run(CallSpec::of(OpKind::NoRetry), |_| async {
            Ok(tonic::Response::new(()))
        })
        .await
    }

    /// Runs one operation with the retry policy. `call` performs one attempt and returns the
    /// response (whose metadata may carry the causality token) or a [`Failure`].
    pub(crate) async fn run<T, F, Fut>(&self, spec: CallSpec<'_>, call: F) -> Result<T>
    where
        F: FnMut(Attempt) -> Fut,
        Fut: Future<Output = std::result::Result<tonic::Response<T>, Failure>>,
    {
        self.run_located(spec, call).await.map(|(v, _)| v)
    }

    /// [`run`](Self::run), also returning the node that answered: what it opened (transaction,
    /// cursor) lives there (R9).
    pub(crate) async fn run_located<T, F, Fut>(
        &self,
        spec: CallSpec<'_>,
        call: F,
    ) -> Result<(T, Arc<Node>)>
    where
        F: FnMut(Attempt) -> Fut,
        Fut: Future<Output = std::result::Result<tonic::Response<T>, Failure>>,
    {
        let r = self.run_retrying(spec, call).await;
        if r.is_ok() && self.settings.discover_topology {
            self.discover().await;
        }
        r
    }

    /// Asks a node for the addresses the cluster announces, when it is time to (R10). Not a
    /// background task: the client would need one that outlives its calls, for one short call a
    /// minute.
    async fn discover(&self) {
        let Ok(mut due) = self.discovery.try_lock() else {
            return;
        };
        if due.is_some_and(|t| Instant::now() < t) {
            return;
        }
        *due = Some(Instant::now() + DISCOVERY_PERIOD);
        let spec = CallSpec {
            timeout: Some(DISCOVERY_TIMEOUT),
            ..CallSpec::of(OpKind::NoRetry)
        };
        let info = self.run_retrying(spec, |a: Attempt| async move {
            SessionServiceClient::new(a.channel.clone())
                .get_server_info(a.request(GetServerInfoRequest {}))
                .await
                .map_err(Failure::from)
        });
        if let Ok((info, _)) = info.await
            && !info.node_addresses.is_empty()
        {
            self.pool.announced(&self.settings, &info.node_addresses);
        }
    }

    /// [`run_located`](Self::run_located) without the discovery that may follow it.
    pub(crate) async fn run_retrying<T, F, Fut>(
        &self,
        spec: CallSpec<'_>,
        mut call: F,
    ) -> Result<(T, Arc<Node>)>
    where
        F: FnMut(Attempt) -> Fut,
        Fut: Future<Output = std::result::Result<tonic::Response<T>, Failure>>,
    {
        self.check_open()?;
        let timeout = spec.timeout.unwrap_or(self.settings.operation_timeout);
        let deadline = Instant::now() + timeout;
        let request_id = AsciiMetadataValue::try_from(new_request_id())
            .map_err(|_| Error::argument("request id"))?;
        let mut retries = 0u32;
        let mut reauthenticated = false;
        let mut only = match spec.on {
            On::Any => None,
            On::Only(n) | On::First(n) => Some(Arc::clone(n)),
        };
        // Nodes that could not be reached since the last attempt that got through.
        let mut unreached: Vec<Arc<Node>> = Vec::new();
        // The failure of a write that may have been applied: only its node can tell (R9).
        let mut unknown: Option<Error> = None;
        let mut last: Option<(Arc<Node>, usize)> = None;
        let mut same_node = true;
        loop {
            let avoid = match &last {
                None => Avoid::Nothing,
                Some((n, i)) if same_node => Avoid::Slot((n, *i)),
                Some((n, i)) => Avoid::Node((n, *i)),
            };
            let lease = self.pool.acquire(only.as_ref(), &unreached, avoid);
            let outcome = self
                .attempt(spec, &request_id, deadline, lease.channel(), &mut call)
                .await;
            let node = Arc::clone(&lease.node);
            last = Some((Arc::clone(&node), lease.slot));
            drop(lease);
            let (failure, authorization) = match outcome {
                Ok(v) => {
                    node.reached();
                    return Ok((v, node));
                }
                Err(f) => f,
            };
            if failure.delivered {
                return Err(failure.error);
            }
            let Some(e) = failure.error.rustegon() else {
                return Err(failure.error);
            };
            if never_connected(&failure.error) {
                node.eject();
                if unknown.is_some() && self.pool.nodes().len() > 1 {
                    // The only node that knew whether the write was applied is gone. A client
                    // of one node goes on trying it, as it always did.
                    return Err(unknown.unwrap_or(failure.error));
                }
                unreached.push(node);
                let elsewhere = !matches!(spec.on, On::Only(_)) && self.pool.others(&unreached);
                if elsewhere && Instant::now() < deadline {
                    // Nothing was sent: not a retry, whatever the operation.
                    only = None;
                    continue;
                }
                unreached.clear();
            } else {
                unreached.clear();
                if e.code == codes::NODE_DRAINING {
                    node.eject();
                } else {
                    node.reached();
                }
            }
            if e.code == codes::SESSION_EXPIRED {
                // R5: re-authenticate once and resend once, outside the retry budget.
                if reauthenticated || !self.auth.uses_sessions() {
                    return Err(failure.error);
                }
                reauthenticated = true;
                self.auth.invalidate(authorization.as_deref()).await;
                continue;
            }
            let allowed = match spec.kind {
                OpKind::Read => self.settings.retry_reads,
                OpKind::Write => self.settings.retry_writes,
                OpKind::NoRetry => false,
            };
            if !e.retryable || !allowed || retries >= self.settings.max_retries {
                return Err(failure.error);
            }
            retries += 1;
            let mut delay = backoff_delay(retries);
            if e.class == ErrorClass::RateLimited
                && let Some(after) = e.retry_after
            {
                delay = delay.max(after);
            }
            if Instant::now() + delay > deadline {
                return Err(failure.error);
            }
            let applied =
                failure.sent && !never_connected(&failure.error) && may_have_been_applied(e);
            if spec.kind == OpKind::Write && applied {
                only = last.as_ref().map(|(n, _)| Arc::clone(n));
                unknown.get_or_insert(failure.error);
            }
            same_node = only.is_some();
            tokio::time::sleep(delay).await;
        }
    }

    /// One attempt; on failure also returns the authorization it used (to invalidate it).
    async fn attempt<T, F, Fut>(
        &self,
        spec: CallSpec<'_>,
        request_id: &AsciiMetadataValue,
        deadline: Instant,
        channel: Channel,
        call: &mut F,
    ) -> std::result::Result<T, (Failure, Option<String>)>
    where
        F: FnMut(Attempt) -> Fut,
        Fut: Future<Output = std::result::Result<tonic::Response<T>, Failure>>,
    {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let timed_out = || {
            Failure::from(Error::from_transport(
                tonic::Code::DeadlineExceeded,
                "the operation timeout expired",
            ))
        };
        if remaining.is_zero() {
            return Err((timed_out(), None));
        }
        let fut = async {
            let authorization = self.auth.authorization(&channel).await.map_err(|e| {
                let mut failure = Failure::from(e);
                failure.sent = false;
                (failure, None)
            })?;
            let mut headers = MetadataMap::new();
            headers.insert(REQUEST_ID_HEADER, request_id.clone());
            if let Some(a) = &authorization {
                let v = AsciiMetadataValue::try_from(a.as_str())
                    .map_err(|_| (Failure::from(Error::argument("invalid credential")), None))?;
                headers.insert("authorization", v);
            }
            if let Some(s) = spec.session
                && let Some(t) = s.token_to_send().map_err(|e| (Failure::from(e), None))?
                && let Ok(v) = AsciiMetadataValue::try_from(t)
            {
                headers.insert(CAUSALITY_TOKEN_HEADER, v);
            }
            let attempt = Attempt {
                channel: channel.clone(),
                headers,
                timeout: deadline.saturating_duration_since(Instant::now()),
            };
            match call(attempt).await {
                Ok(r) => {
                    if let Some(s) = spec.session {
                        s.observe(r.metadata());
                    }
                    Ok(r.into_inner())
                }
                Err(mut f) => {
                    // tonic enforces `grpc-timeout` client-side too and reports its own expiry
                    // as CANCELLED; past the deadline any failure without detail is the
                    // operation timeout (R4, never retried).
                    if Instant::now() >= deadline
                        && f.error.rustegon().is_some_and(|r| !r.has_detail)
                    {
                        f.error = timed_out().error;
                    }
                    Err((f, authorization))
                }
            }
        };
        match tokio::time::timeout(remaining, fut).await {
            Ok(r) => r,
            Err(_) => Err((timed_out(), None)),
        }
    }
}

/// `true` when a failure without `ErrorDetail` may have reached the server (a lost commit
/// reply, PD-122): every transport failure except a connection that never opened.
pub(crate) fn may_have_reached_server(e: &Error) -> bool {
    e.rustegon().is_some_and(|r| !r.has_detail) && !never_connected(e)
}

/// `true` when a write that failed with `e` may still have been applied (R9): the answer was
/// lost, or the server itself does not know. `RGN-3002` with the reason `not_run` surely did
/// not run (DEC-076).
fn may_have_been_applied(e: &RustegonError) -> bool {
    let not_run = e.details.get("reason").is_some_and(|r| r == "not_run");
    !e.has_detail
        || (e.code == codes::UNAVAILABLE && !not_run)
        || e.code == codes::COMMIT_OUTCOME_UNKNOWN
}

/// `true` when no connection could be opened, so nothing was sent.
fn never_connected(e: &Error) -> bool {
    e.rustegon().is_some_and(|r| r.never_connected)
}

/// Runs one unary RPC through [`Executor::run`]:
/// `unary!(exec, spec, document_service_client::DocumentServiceClient, get, request)`.
macro_rules! unary {
    ($exec:expr, $spec:expr, $client:ident :: $ty:ident, $method:ident, $req:expr) => {
        $crate::transport::unary_located!($exec, $spec, $client::$ty, $method, $req).map(|(v, _)| v)
    };
}
pub(crate) use unary;

/// [`unary!`], also returning the node that answered.
macro_rules! unary_located {
    ($exec:expr, $spec:expr, $client:ident :: $ty:ident, $method:ident, $req:expr) => {{
        let req = $req;
        $exec
            .run_located($spec, |a: $crate::transport::Attempt| {
                let req = req.clone();
                async move {
                    $crate::pb::$client::$ty::new(a.channel.clone())
                        .max_decoding_message_size($crate::transport::MAX_MESSAGE_SIZE)
                        .max_encoding_message_size($crate::transport::MAX_MESSAGE_SIZE)
                        .$method(a.request(req))
                        .await
                        .map_err($crate::transport::Failure::from)
                }
            })
            .await
    }};
}
pub(crate) use unary_located;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn executor(endpoints: &[&str]) -> Arc<Executor> {
        let s = Settings::builder().endpoints(endpoints.iter().copied());
        Executor::new(s.build().unwrap()).unwrap()
    }

    fn lost(message: &str) -> Failure {
        Error::from_transport(tonic::Code::Unavailable, message).into()
    }

    fn refused() -> Failure {
        let mut failure = lost("tcp connect error");
        failure.error.rustegon_mut().unwrap().never_connected = true;
        failure
    }

    /// PD-122: only tonic's own mark of a connection never opened counts. The same words about
    /// a connection lost after the request left must not make a commit look unsent.
    #[tokio::test]
    async fn fr_drv_005_a_refused_connection_is_known_by_type_not_by_text() {
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap().to_string();
        drop(socket);
        let mut settings = Settings::builder().endpoints([address]).build().unwrap();
        settings.max_retries = 0;
        let exec = Executor::new(settings).unwrap();
        let ping = |a: Attempt| async move {
            let mut c = SessionServiceClient::new(a.channel.clone());
            let r = c.get_server_info(a.request(GetServerInfoRequest {})).await;
            r.map_err(Failure::from)
        };
        let e = exec
            .run(CallSpec::of(OpKind::Read), ping)
            .await
            .unwrap_err();
        assert!(never_connected(&e), "{e:?}");
        let status = tonic::Status::unavailable("tcp connect error: connection refused");
        let e = Error::from_status(&status);
        assert!(!never_connected(&e) && may_have_reached_server(&e));
    }

    /// R9: calls waiting for one connection that cannot be opened learn it together. One attempt
    /// each, in turn, kept the last of them for the attempts of all the others (on Windows a
    /// closed port takes two seconds to refuse; elsewhere a node that is off takes the whole
    /// connect timeout, and this test passes without telling).
    #[tokio::test]
    async fn fr_drv_005_calls_waiting_for_one_connection_fail_together() {
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap().to_string();
        drop(socket);
        let mut settings = Settings::builder().endpoints([address]).build().unwrap();
        settings.max_retries = 0;
        settings.connections_per_endpoint = 1;
        let exec = Executor::new(settings).unwrap();
        let started = Instant::now();
        let mut calls = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let exec = Arc::clone(&exec);
            calls.spawn(async move {
                exec.run(CallSpec::of(OpKind::Read), |a: Attempt| async move {
                    let mut c = SessionServiceClient::new(a.channel.clone());
                    let r = c.get_server_info(a.request(GetServerInfoRequest {})).await;
                    r.map_err(Failure::from)
                })
                .await
            });
        }
        while let Some(r) = calls.join_next().await {
            assert!(never_connected(&r.unwrap().unwrap_err()));
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    /// R9: when the node of a write whose answer was lost is gone, no other node is asked and
    /// the caller sees the first error, whose outcome is unknown.
    #[tokio::test]
    async fn fr_drv_005_a_write_is_not_sent_elsewhere_when_its_node_is_gone() {
        let exec = executor(&["a:1", "b:1", "c:1"]);
        let mut settings = exec.settings.clone();
        settings.max_retries = 3;
        let exec = Executor::new(settings).unwrap();
        let mut calls = 0;
        let r = exec
            .run(CallSpec::of(OpKind::Write), |_| {
                calls += 1;
                let failure = match calls {
                    1 => lost("connection reset"),
                    2 => lost("broken pipe"),
                    _ => refused(),
                };
                async move { Err::<tonic::Response<()>, _>(failure) }
            })
            .await;
        assert_eq!(calls, 3);
        assert!(r.unwrap_err().to_string().contains("connection reset"));
    }

    /// R9: a write that no node took was not applied, so its retry is free to go anywhere.
    #[tokio::test]
    async fn fr_drv_005_a_write_nobody_took_is_retried_anywhere() {
        let exec = executor(&["a:1", "b:1", "c:1"]);
        let mut calls = 0;
        let r = exec
            .run(CallSpec::of(OpKind::Write), |_| {
                calls += 1;
                // Every node refuses once, then the retry meets one refusal more.
                let done = calls == 5;
                async move {
                    if done {
                        return Ok(tonic::Response::new(()));
                    }
                    Err(refused())
                }
            })
            .await;
        assert!(r.is_ok(), "{r:?} after {calls} calls");
    }

    /// R10: a discovery may drop the last node not tried yet while a call waits to go on.
    #[tokio::test]
    async fn fr_drv_005_a_call_goes_on_when_the_nodes_left_were_all_tried() {
        let exec = executor(&["a:1"]);
        let all = exec.pool.nodes();
        let lease = exec.pool.acquire(None, &all, Avoid::Nothing);
        assert!(Arc::ptr_eq(&lease.node, &all[0]));
    }

    /// R9: the wait of a node that cannot be reached doubles from 5 s to 60 s, once per outage
    /// however many calls fail with it, and an answer ends it.
    #[tokio::test]
    async fn fr_drv_005_an_unreachable_node_is_left_aside_longer_each_time() {
        let exec = executor(&["a:1"]);
        let node = &exec.pool.nodes()[0];
        for want in [5, 10, 20, 40, 60, 60] {
            node.eject();
            node.eject();
            let left = node.health().ejected_until.unwrap() - Instant::now();
            assert!(left <= Duration::from_secs(want), "{left:?}, {want}");
            assert!(left > Duration::from_secs(want - 1), "{left:?}, {want}");
            node.health().ejected_until = Some(Instant::now());
        }
        node.reached();
        assert!(!node.ejected());
        assert_eq!(node.health().failures, 0);
    }

    /// R10: seeds stay, discovered nodes keep their channels while announced and leave when not.
    #[tokio::test]
    async fn fr_drv_005_announced_nodes_come_and_go_and_the_seeds_stay() {
        let exec = executor(&["a:1"]);
        let announce = |nodes: &[&str]| {
            let nodes: Vec<String> = nodes.iter().map(ToString::to_string).collect();
            exec.pool.announced(&exec.settings, &nodes);
            exec.pool.nodes()
        };
        let addresses =
            |nodes: &[Arc<Node>]| nodes.iter().map(|n| n.address.clone()).collect::<Vec<_>>();
        let first = announce(&["A:1", "b:1", "no address:", "c:1"]);
        assert_eq!(addresses(&first), ["a:1", "b:1", "c:1"]);
        let second = announce(&["c:1", "d:1"]);
        assert_eq!(addresses(&second), ["a:1", "c:1", "d:1"]);
        assert!(Arc::ptr_eq(&first[2], &second[1]));
    }
}
