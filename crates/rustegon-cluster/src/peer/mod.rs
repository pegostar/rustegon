// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The peer transport: Raft messages between the nodes of a cluster over mutual TLS
//! (replication.md §2 "Peer transport"; FR-REP-001, FR-TLS-001, ADR-034).
//!
//! **Streams.** Each node dials every peer once and only *sends* on that connection; it
//! receives on the connections its peers dialled (one-way streams: no request/response, no
//! head-of-line blocking between the two directions). A stream is a sequence of frames
//! (`rustegon_raft::wire`): envelope v1 around a Raft message in wire format v1, or around the
//! head and the 1 MiB chunks of a snapshot. Raw frames over TLS, not gRPC: the bytes are our own
//! format end to end (no `protobuf` decoder on peer bytes, DEC-023) and the socket comes from
//! the sim-api [`Network`] (ADR-029).
//!
//! **Identity.** TLS is mandatory: there is no plain-text mode (ADR-034). The listener requires
//! a client certificate chained to the cluster CA, and the peer's node id is the one the
//! configuration gives to the CN of that certificate ([`rustegon_net::node_name`]; the
//! certificate must carry the node role). Every frame's envelope must name that node as sender
//! and this node as receiver, and the body must name the same replicas
//! ([`rustegon_raft::wire::check_ids`]); otherwise the connection is closed and the frame never
//! reaches the store. A dialler checks the same way that the server it reached is the node it
//! dialled. The cluster CA is the only trust anchor of the peer port (PD-158 (b) for the peer
//! port: a separate client CA plays no role here).
//!
//! **Back-pressure.** [`Transport::send`] runs under the store lock: it only queues, in a bounded
//! queue per peer ([`PeerConfig::queue_capacity`]). A full queue, an unknown peer or a peer that
//! cannot be reached drops the message; Raft resends what matters (appends are probed again,
//! heartbeats repeat, elections time out). TCP flow control slows the sender down; every write
//! has a timeout, after which the connection is dropped and dialled again with exponential
//! backoff. The receiver hands each message to the store on the blocking pool and reads the
//! next frame only afterwards, so a slow store slows its peers' streams, not its memory.
//!
//! **Snapshots.** A snapshot message travels as a head and chunks, each chunk after the
//! store's rate limiter ([`PeerConfig::snapshot_rate`], `raft.snapshot_rate`, shared by all
//! peers of the store). Once written and flushed the leader is told
//! [`SnapshotStatus::Delivered`]; a dropped one or a failed write is reported
//! [`SnapshotStatus::Failed`] (raft-rs sends nothing more to that follower until it hears either,
//! `RaftStore::report_snapshot`). A receiver keeps a snapshot's data in memory up to
//! [`PeerConfig::staging_threshold`], then in an encrypted staging file (see `receive`), and
//! steps the reassembled message into the store once the last chunk arrived; a staged snapshot
//! is installed from its file, not from memory (PD-296). The sending side is bounded the same
//! way: at start the transport has the store generate snapshots past the same threshold into
//! encrypted staging files of the same directory (`RaftStore::set_snapshot_staging`); such a
//! message carries a token instead of its payload, which the sender exchanges for the file
//! (`RaftStore::take_staged_snapshot`) and streams one 1 MiB chunk at a time, read on the
//! blocking pool. The file is deleted once sent or failed (a token whose file is gone is
//! reported [`SnapshotStatus::Failed`]: raft-rs builds a new snapshot).
//!
//! **Clock probes.** The offset monitor ([`crate::clock_offset`]) sends a clock ping to every
//! peer through the same queues ([`PeerTransport::send_clock_pings`]); a receiver answers a ping
//! with a pong through its own queue to that peer and hands a pong to the monitor
//! ([`PeerTransport::clock_monitor`]). Probes name range 0 and the proven identities like every
//! frame; a queued probe waits behind the Raft traffic before it, which shows as a longer round
//! trip (a sample past the monitor's limit is discarded, never wrong).
//!
//! **Version.** Both ends of a connection name the peer wire version in the TLS handshake: a
//! dialler offers `rgn-peer/3` and `rgn-peer/2` ([`PEER_ALPN_OFFERED`]), the listener selects the
//! first of the same list the dialler offers, so this build speaks version 3 with its peers and
//! version 2 with a 0.3 node (PD-445, PD-769). A node of neither version fails the handshake or,
//! offering none, is refused before its first frame, with an error naming the versions.
//!
//! **Applied reports** (PD-769, write concern `all`): every [`APPLIED_REPORT_INTERVAL`] the
//! transport takes the store's due reports ([`RaftStore::take_applied_reports`]) and queues one
//! frame (kind 8) per peer whose current connection selected version 3; a report for a peer
//! without one is dropped (a write with concern `all` then waits its bound and answers
//! `RGN-3006`). A receiver hands them to the store.
//!
//! **Forwarding tunnels.** A node forwards client requests to the leaseholder through byte
//! streams carried by tunnel frames on the same connections ([`tunnel`]; PD-480): their chunks
//! wait in a second, unbounded queue per peer that the send loop drains only when the Raft
//! queue is empty, and any lost connection ends the tunnels with that peer.

mod receive;
pub mod tunnel;

use std::{
    collections::BTreeMap,
    future::Future,
    io,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
    time::Duration,
};

use rustegon_net::{
    ReloadableCert, TlsContext, TrustAnchors, node_name,
    rustls::pki_types::ServerName,
    tokio_rustls::{TlsAcceptor, TlsConnector, client::TlsStream},
};
use rustegon_raft::{
    SnapshotStatus,
    group::PeerMessage,
    wire::{
        APPLIED_REPORT_MAX_ENTRIES, AppliedReport, ClockProbe, Envelope, FrameKind,
        PEER_ALPN_OFFERED, SNAPSHOT_CHUNK_LEN, SnapshotHead, wire_version,
    },
};
use rustegon_sim_api::{Clock, Connection, FileSystem, Listener, Network, Rng};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt, BufWriter},
    sync::mpsc,
    task::JoinHandle,
};
use tracing::{debug, warn};

use self::tunnel::{Forwarding, Tunnel, TunnelAcceptor};
use crate::{
    clock_offset::OffsetMonitor,
    raft_replica::{RaftStore, SnapshotStaging, Transport},
};

/// How often the store's due applied reports are sent (replication.md §2, kind 8; PD-769).
pub const APPLIED_REPORT_INTERVAL: Duration = Duration::from_millis(20);
/// Default length of a peer's send queue, in messages: a few heartbeat rounds of a busy node.
pub const DEFAULT_QUEUE_CAPACITY: usize = 4096;
/// Default size above which a snapshot being received goes to an encrypted staging file
/// instead of memory: 64 MiB.
pub const DEFAULT_STAGING_THRESHOLD: u64 = 64 << 20;
/// Dialling and the TLS handshake must finish within this time.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// One frame write (at most 65 MiB, or one 1 MiB snapshot chunk) must finish within this time;
/// a peer that stops reading for longer is dialled again.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// First and largest wait between two dials of an unreachable peer.
const MIN_BACKOFF: Duration = Duration::from_millis(50);
const MAX_BACKOFF: Duration = Duration::from_secs(5);

/// Another node of the cluster.
#[derive(Debug, Clone)]
pub struct Peer {
    /// Its node id (= its replica id in every group until placement assigns replica ids, M6).
    pub node_id: u64,
    /// The CN of its node certificate: the identity it proves on the peer port.
    pub name: String,
    /// Its peer address.
    pub address: SocketAddr,
    /// The name its certificate's SAN must match when this node dials it (DNS name or IP).
    pub server_name: String,
}

/// Configuration of a node's peer transport.
#[derive(Debug, Clone)]
pub struct PeerConfig {
    /// This node's id.
    pub node_id: u64,
    /// The other nodes.
    pub peers: Vec<Peer>,
    /// Bytes per second the store sends snapshots at, over all peers (`raft.snapshot_rate`).
    pub snapshot_rate: u64,
    /// Directory of the encrypted staging files of snapshots being received (emptied at start).
    pub staging_dir: PathBuf,
    /// Snapshot size above which a receiver stages it on disk instead of memory.
    pub staging_threshold: u64,
    /// Messages queued per peer before new ones are dropped.
    pub queue_capacity: usize,
    /// The clock bound the offset monitor enforces (`cluster.max_clock_offset_ms`).
    pub max_clock_offset: Duration,
}

/// What the transport needs once the store exists.
pub struct PeerEnv {
    /// The store messages are delivered to.
    pub store: Arc<RaftStore>,
    /// TLS building blocks of the process.
    pub tls: TlsContext,
    /// This node's certificate (presented to peers in both directions).
    pub cert: Arc<ReloadableCert>,
    /// The cluster CA: the only trust anchor of the peer port.
    pub cluster_ca: TrustAnchors,
    /// The peer listener, already bound by the caller.
    pub listener: Box<dyn Listener>,
    /// Sockets.
    pub network: Arc<dyn Network>,
    /// Time (timeouts, backoff, rate limit).
    pub clock: Arc<dyn Clock>,
    /// Files (snapshot staging).
    pub fs: Arc<dyn FileSystem>,
    /// Randomness (staging keys).
    pub rng: Arc<dyn Rng>,
}

/// Counters of a transport.
#[derive(Debug, Default)]
pub struct PeerStats {
    refused: AtomicU64,
    dropped: AtomicU64,
    snapshots_sent: AtomicU64,
    snapshots_received: AtomicU64,
}

impl PeerStats {
    /// Connections closed because a peer's identity or frames were refused.
    #[must_use]
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    /// Messages dropped before they were written (full queue, unknown or unreachable peer).
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Snapshots written and flushed to a peer.
    #[must_use]
    pub fn snapshots_sent(&self) -> u64 {
        self.snapshots_sent.load(Ordering::Relaxed)
    }

    /// Snapshots received whole and handed to the store.
    #[must_use]
    pub fn snapshots_received(&self) -> u64 {
        self.snapshots_received.load(Ordering::Relaxed)
    }
}

/// What waits in a peer's queue.
enum Outgoing {
    /// A Raft message of a range.
    Raft { range_id: u64, message: PeerMessage },
    /// A clock ping or pong ([`FrameKind::ClockPing`], [`FrameKind::ClockPong`]).
    Clock {
        kind: FrameKind,
        to: u64,
        probe: ClockProbe,
    },
    /// An encoded tunnel chunk ([`FrameKind::TunnelRequest`], [`FrameKind::TunnelReply`]).
    Tunnel {
        kind: FrameKind,
        to: u64,
        body: Vec<u8>,
    },
    /// An encoded applied report ([`FrameKind::AppliedReport`]).
    Applied { to: u64, body: Vec<u8> },
}

/// What became of a snapshot: `(range_id, to, status)`.
type Report = (u64, u64, SnapshotStatus);

/// The queues' receiving ends, taken by [`PeerTransport::start`].
struct Pending {
    queues: Vec<(Peer, mpsc::Receiver<Outgoing>)>,
    tunnel_queues: Vec<(u64, mpsc::UnboundedReceiver<Outgoing>)>,
    reports: mpsc::UnboundedReceiver<Report>,
}

/// A node's peer transport (module docs). Create it, give it to the [`RaftStore`] as its
/// [`Transport`], then [`PeerTransport::start`] it with that store.
pub struct PeerTransport {
    config: PeerConfig,
    queues: BTreeMap<u64, mpsc::Sender<Outgoing>>,
    reports: mpsc::UnboundedSender<Report>,
    pending: Mutex<Option<Pending>>,
    stats: Arc<PeerStats>,
    monitor: Arc<OffsetMonitor>,
    forwarding: Arc<Forwarding>,
    /// The peer wire version each peer's current connection selected; 0 while unconnected.
    versions: Arc<BTreeMap<u64, AtomicU8>>,
}

impl std::fmt::Debug for PeerTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerTransport")
            .field("node_id", &self.config.node_id)
            .finish_non_exhaustive()
    }
}

impl PeerTransport {
    /// A transport that queues messages until it is started.
    #[must_use]
    pub fn new(config: PeerConfig) -> Arc<Self> {
        let mut queues = BTreeMap::new();
        let mut receivers = Vec::new();
        for peer in &config.peers {
            let (tx, rx) = mpsc::channel(config.queue_capacity.max(1));
            queues.insert(peer.node_id, tx);
            receivers.push((peer.clone(), rx));
        }
        let (reports, report_rx) = mpsc::unbounded_channel();
        let monitor = Arc::new(OffsetMonitor::new(
            config.max_clock_offset,
            config.peers.iter().map(|p| p.node_id).collect(),
        ));
        let ids: Vec<u64> = config.peers.iter().map(|p| p.node_id).collect();
        let (forwarding, tunnel_queues) = Forwarding::new(config.node_id, &ids);
        Arc::new(Self {
            monitor,
            config,
            queues,
            reports,
            pending: Mutex::new(Some(Pending {
                queues: receivers,
                tunnel_queues,
                reports: report_rx,
            })),
            stats: Arc::new(PeerStats::default()),
            forwarding,
            versions: Arc::new(ids.iter().map(|&id| (id, AtomicU8::new(0))).collect()),
        })
    }

    /// The peer wire version of this node's current connection to `peer`; 0 while it holds
    /// none.
    #[must_use]
    pub fn wire_version_to(&self, peer: u64) -> u8 {
        self.versions
            .get(&peer)
            .map_or(0, |v| v.load(Ordering::Relaxed))
    }

    /// Opens a forwarding tunnel to node `to` (module docs, "Forwarding tunnels").
    ///
    /// # Errors
    /// [`io::ErrorKind::NotFound`] for a node that is not a peer,
    /// [`io::ErrorKind::NotConnected`] while this node holds no connection to it (nothing was
    /// sent: the caller may answer with a retryable error at once).
    pub fn open_tunnel(&self, to: u64) -> io::Result<Tunnel> {
        self.forwarding.open(to)
    }

    /// Installs what serves the tunnels peers open to this node; until then they are closed
    /// at once.
    pub fn set_tunnel_acceptor(&self, acceptor: TunnelAcceptor) {
        self.forwarding.set_acceptor(acceptor);
    }

    /// The transport's counters.
    #[must_use]
    pub fn stats(&self) -> &Arc<PeerStats> {
        &self.stats
    }

    /// The offset monitor fed by the pongs this transport receives.
    #[must_use]
    pub fn clock_monitor(&self) -> &Arc<OffsetMonitor> {
        &self.monitor
    }

    /// Queues a clock ping to every peer, stamped with `clock` now (module docs, "Clock
    /// probes"); a full queue drops it like any message.
    pub fn send_clock_pings(&self, clock: &dyn Clock) {
        let probe = OffsetMonitor::ping(clock);
        for (&to, queue) in &self.queues {
            let out = Outgoing::Clock {
                kind: FrameKind::ClockPing,
                to,
                probe,
            };
            if queue.try_send(out).is_err() {
                self.stats.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Starts serving the listener, dialling the peers and reporting snapshots. Must run inside
    /// a Tokio runtime; the tasks stop when the returned [`PeerTasks`] is dropped.
    ///
    /// # Errors
    /// A transport already started, an unusable TLS configuration, or the staging directory
    /// that cannot be emptied.
    pub async fn start(&self, env: PeerEnv) -> io::Result<PeerTasks> {
        let pending = self
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or_else(|| io::Error::other("peer transport already started"))?;
        // Both directions name the peer wire version (module docs, "Version").
        let mut server = env
            .tls
            .peer_listener_config(Arc::clone(&env.cert), &env.cluster_ca)
            .map_err(io::Error::other)?;
        server.alpn_protocols = PEER_ALPN_OFFERED.iter().map(|p| p.to_vec()).collect();
        let acceptor = TlsAcceptor::from(Arc::new(server));
        let mut client = env
            .tls
            .peer_client_config(&env.cluster_ca, Arc::clone(&env.cert))
            .map_err(io::Error::other)?;
        client.alpn_protocols = PEER_ALPN_OFFERED.iter().map(|p| p.to_vec()).collect();
        let connector = TlsConnector::from(Arc::new(client));
        receive::clear_staging(&env.fs, &self.config.staging_dir).await?;
        // The leader side stages what it generates in the same directory, past the same
        // threshold (PD-296): neither side holds more than the threshold of a snapshot.
        env.store.set_snapshot_staging(SnapshotStaging {
            fs: Arc::clone(&env.fs),
            rng: Arc::clone(&env.rng),
            dir: self.config.staging_dir.clone(),
            threshold: self.config.staging_threshold,
        });
        let receiver = Arc::new(receive::Receiver::new(
            &self.config,
            &env,
            &self.stats,
            self.queues.clone(),
            Arc::clone(&self.monitor),
            Arc::clone(&self.forwarding),
        ));
        let mut tasks = vec![tokio::spawn(receive::accept_loop(
            env.listener,
            acceptor,
            receiver,
        ))];
        let sender = Arc::new(Sender {
            node_id: self.config.node_id,
            connector,
            network: env.network,
            clock: Arc::clone(&env.clock),
            limiter: RateLimit::new(self.config.snapshot_rate, Arc::clone(&env.clock)),
            rng: env.rng,
            reports: self.reports.clone(),
            stats: Arc::clone(&self.stats),
            store: Arc::clone(&env.store),
            forwarding: Arc::clone(&self.forwarding),
            versions: Arc::clone(&self.versions),
        });
        let mut tunnel_queues: BTreeMap<u64, _> = pending.tunnel_queues.into_iter().collect();
        for (peer, rx) in pending.queues {
            let Some(tunnel_rx) = tunnel_queues.remove(&peer.node_id) else {
                continue;
            };
            tasks.push(tokio::spawn(send_loop(
                peer,
                rx,
                tunnel_rx,
                Arc::clone(&sender),
            )));
        }
        tasks.push(tokio::spawn(report_loop(
            pending.reports,
            Arc::clone(&env.store),
        )));
        tasks.push(tokio::spawn(applied_loop(
            Reporting {
                rounds: AtomicU64::new(1),
                queues: self.queues.clone(),
                versions: Arc::clone(&self.versions),
                stats: Arc::clone(&self.stats),
            },
            env.store,
            Arc::clone(&env.clock),
        )));
        Ok(PeerTasks {
            tasks,
            forwarding: Arc::clone(&self.forwarding),
        })
    }

    fn drop_message(stats: &PeerStats, reports: &mpsc::UnboundedSender<Report>, out: &Outgoing) {
        stats.dropped.fetch_add(1, Ordering::Relaxed);
        if let Outgoing::Raft { range_id, message } = out
            && message.is_snapshot()
        {
            // The reporter may be gone at shutdown; nothing is waiting for it then.
            let _ = reports.send((*range_id, message.to(), SnapshotStatus::Failed));
        }
    }
}

impl Transport for PeerTransport {
    fn send(&self, range_id: u64, message: PeerMessage) {
        let to = message.to();
        let out = Outgoing::Raft { range_id, message };
        let Some(queue) = self.queues.get(&to) else {
            debug!(range_id, to, "message for an unknown node dropped");
            Self::drop_message(&self.stats, &self.reports, &out);
            return;
        };
        if let Err(e) = queue.try_send(out) {
            let (mpsc::error::TrySendError::Full(out) | mpsc::error::TrySendError::Closed(out)) = e;
            Self::drop_message(&self.stats, &self.reports, &out);
        }
    }
}

/// The running tasks of a started transport; dropping it stops them (and closes every
/// connection and every forwarding tunnel).
pub struct PeerTasks {
    tasks: Vec<JoinHandle<()>>,
    forwarding: Arc<Forwarding>,
}

impl std::fmt::Debug for PeerTasks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerTasks")
            .field("tasks", &self.tasks.len())
            .finish_non_exhaustive()
    }
}

impl Drop for PeerTasks {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        self.forwarding.fail_all();
    }
}

/// Paces the snapshot bytes of a store (`raft.snapshot_rate`): every chunk reserves its share
/// of time on one virtual timeline, and waits until its start.
struct RateLimit {
    rate: u64,
    clock: Arc<dyn Clock>,
    /// Monotonic time at which the next chunk may start.
    next: Mutex<Duration>,
}

impl RateLimit {
    fn new(rate: u64, clock: Arc<dyn Clock>) -> Self {
        Self {
            rate: rate.max(1),
            clock,
            next: Mutex::new(Duration::ZERO),
        }
    }

    /// Reserves `bytes` and returns how long to wait before sending them.
    fn reserve(&self, bytes: usize) -> Duration {
        let now = self.clock.monotonic();
        let mut next = self.next.lock().unwrap_or_else(PoisonError::into_inner);
        let start = (*next).max(now);
        #[allow(clippy::cast_precision_loss)] // A chunk is 1 MiB: exact in an f64.
        let cost = Duration::from_secs_f64(bytes as f64 / self.rate as f64);
        *next = start + cost;
        start.saturating_sub(now)
    }

    async fn take(&self, bytes: usize) {
        let wait = self.reserve(bytes);
        if !wait.is_zero() {
            self.clock.sleep(wait).await;
        }
    }
}

/// `fut`, failed with [`io::ErrorKind::TimedOut`] after `limit`.
async fn timed<T>(
    clock: &dyn Clock,
    limit: Duration,
    fut: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    tokio::select! {
        result = fut => result,
        () = clock.sleep(limit) => Err(io::Error::new(io::ErrorKind::TimedOut, "peer I/O timed out")),
    }
}

/// What the send loops share.
struct Sender {
    node_id: u64,
    connector: TlsConnector,
    network: Arc<dyn Network>,
    clock: Arc<dyn Clock>,
    limiter: RateLimit,
    /// Jitters the redial backoff.
    rng: Arc<dyn Rng>,
    reports: mpsc::UnboundedSender<Report>,
    stats: Arc<PeerStats>,
    /// Hands over the snapshots the store generated into staging files.
    store: Arc<RaftStore>,
    /// The tunnels, failed with a connection.
    forwarding: Arc<Forwarding>,
    /// See [`PeerTransport::versions`].
    versions: Arc<BTreeMap<u64, AtomicU8>>,
}

type PeerStream = BufWriter<TlsStream<Box<dyn Connection>>>;

impl Sender {
    /// Dials `peer` and checks that the server proved to be that node; returns the stream and
    /// the peer wire version selected.
    async fn connect(&self, peer: &Peer) -> io::Result<(PeerStream, u8)> {
        let name = ServerName::try_from(peer.server_name.clone()).map_err(io::Error::other)?;
        let clock = &*self.clock;
        let tcp = timed(clock, CONNECT_TIMEOUT, self.network.connect(peer.address)).await?;
        let tls = timed(clock, CONNECT_TIMEOUT, self.connector.connect(name, tcp)).await?;
        let leaf = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(<[_]>::first)
            .ok_or_else(|| io::Error::other("peer presented no certificate"))?;
        let proven = node_name(leaf).map_err(io::Error::other)?;
        if proven != peer.name {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("node {} answered as {proven:?}", peer.node_id),
            ));
        }
        let Some(version) = wire_version(tls.get_ref().1.alpn_protocol()) else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "node {} does not speak peer wire version 3 or 2 (rgn-peer/3, rgn-peer/2): a \
                     node of another version",
                    peer.node_id
                ),
            ));
        };
        Ok((BufWriter::new(tls), version))
    }

    async fn write_frame(
        &self,
        stream: &mut (impl AsyncWrite + Unpin),
        kind: FrameKind,
        range_id: u64,
        to: u64,
        body: &[u8],
    ) -> io::Result<()> {
        let frame =
            Envelope::frame(kind, range_id, self.node_id, to, body).map_err(io::Error::other)?;
        timed(&*self.clock, WRITE_TIMEOUT, stream.write_all(&frame)).await
    }

    /// Writes one message; a snapshot is written whole, flushed and reported.
    async fn write(&self, stream: &mut PeerStream, out: Outgoing) -> io::Result<()> {
        let (range_id, message) = match out {
            Outgoing::Raft { range_id, message } => (range_id, message),
            Outgoing::Clock { kind, to, probe } => {
                return self.write_frame(stream, kind, 0, to, &probe.encode()).await;
            }
            Outgoing::Tunnel { kind, to, body } => {
                return self.write_frame(stream, kind, 0, to, &body).await;
            }
            Outgoing::Applied { to, body } => {
                return self
                    .write_frame(stream, FrameKind::AppliedReport, 0, to, &body)
                    .await;
            }
        };
        let to = message.to();
        let Some((head, data)) = message.snapshot_parts() else {
            let body = match message.encode() {
                Ok(body) => body,
                Err(e) => {
                    // A message type that does not travel: a bug of this node, not of the link.
                    warn!(range_id, to, error = %e, "raft message not sendable; dropped");
                    self.stats.dropped.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
            };
            return self
                .write_frame(stream, FrameKind::Message, range_id, to, &body)
                .await;
        };
        // A payload the store generated into a staging file travels from that file (PD-296).
        let staged = match self.store.take_staged_snapshot(range_id, &message) {
            Ok(staged) => staged,
            Err(e) => {
                warn!(range_id, to, error = %e, "snapshot not sendable; reported failed");
                let _ = self.reports.send((range_id, to, SnapshotStatus::Failed));
                return Ok(());
            }
        };
        let result = async {
            let Some(file) = &staged else {
                self.write_frame(
                    stream,
                    FrameKind::SnapshotHead,
                    range_id,
                    to,
                    &head.encode(),
                )
                .await?;
                for chunk in data.chunks(SNAPSHOT_CHUNK_LEN) {
                    self.limiter.take(chunk.len()).await;
                    self.write_frame(stream, FrameKind::SnapshotChunk, range_id, to, chunk)
                        .await?;
                }
                return timed(&*self.clock, WRITE_TIMEOUT, stream.flush()).await;
            };
            let size = file.size()?;
            let head = SnapshotHead {
                data_len: size,
                ..head
            };
            self.write_frame(
                stream,
                FrameKind::SnapshotHead,
                range_id,
                to,
                &head.encode(),
            )
            .await?;
            let mut at = 0;
            while at < size {
                let len = usize::try_from(size - at)
                    .unwrap_or(usize::MAX)
                    .min(SNAPSHOT_CHUNK_LEN);
                self.limiter.take(len).await;
                // One chunk in memory at a time, read (and decrypted) on the blocking pool.
                let source = Arc::clone(file);
                let chunk = tokio::task::spawn_blocking(move || {
                    let mut chunk = vec![0u8; len];
                    source.read_exact_at(&mut chunk, at).map(|()| chunk)
                })
                .await
                .map_err(io::Error::other)??;
                self.write_frame(stream, FrameKind::SnapshotChunk, range_id, to, &chunk)
                    .await?;
                at += len as u64;
            }
            timed(&*self.clock, WRITE_TIMEOUT, stream.flush()).await
        }
        .await;
        if let Some(file) = staged {
            // Deleting the staging file is file I/O.
            let _ = tokio::task::spawn_blocking(move || drop(file)).await;
        }
        let status = if result.is_ok() {
            self.stats.snapshots_sent.fetch_add(1, Ordering::Relaxed);
            SnapshotStatus::Delivered
        } else {
            SnapshotStatus::Failed
        };
        let _ = self.reports.send((range_id, to, status));
        result
    }
}

/// A redial wait drawn in `[backoff / 2, backoff]` ("equal jitter"): the nodes that lost a peer
/// at the same moment do not all dial it again at the same moments. The draw comes from the
/// environment's RNG, so a simulation replays it from its seed.
fn jittered(backoff: Duration, rng: &dyn Rng) -> Duration {
    let half = backoff / 2;
    let span = u64::try_from(backoff.saturating_sub(half).as_micros()).unwrap_or(u64::MAX);
    half + Duration::from_micros(rng.next_u64() % span.saturating_add(1))
}

/// Sends a peer's queues over a connection, dialling again with backoff whenever it breaks.
/// Raft messages go first; tunnel chunks only when no Raft message waits (module docs).
async fn send_loop(
    peer: Peer,
    mut queue: mpsc::Receiver<Outgoing>,
    mut tunnels: mpsc::UnboundedReceiver<Outgoing>,
    sender: Arc<Sender>,
) {
    let mut backoff = MIN_BACKOFF;
    loop {
        let version = sender.versions.get(&peer.node_id);
        let mut stream = match sender.connect(&peer).await {
            Ok((stream, v)) => {
                backoff = MIN_BACKOFF;
                sender.forwarding.set_connected(peer.node_id, true);
                version.inspect(|slot| slot.store(v, Ordering::Relaxed));
                stream
            }
            Err(e) => {
                debug!(peer = peer.node_id, error = %e, "peer unreachable");
                sender.forwarding.set_connected(peer.node_id, false);
                version.inspect(|slot| slot.store(0, Ordering::Relaxed));
                // Stale by the time the peer is back: Raft sends what is still needed. Tunnel
                // bytes are not resent: the tunnels with this peer end.
                while let Ok(out) = queue.try_recv() {
                    PeerTransport::drop_message(&sender.stats, &sender.reports, &out);
                }
                while let Ok(out) = tunnels.try_recv() {
                    PeerTransport::drop_message(&sender.stats, &sender.reports, &out);
                }
                sender.forwarding.fail_peer(peer.node_id);
                sender.clock.sleep(jittered(backoff, &*sender.rng)).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
                continue;
            }
        };
        loop {
            let next = tokio::select! {
                biased;
                out = queue.recv() => out,
                Some(out) = tunnels.recv() => Some(out),
            };
            let Some(mut out) = next else {
                return;
            };
            // Batch what is queued into one flush, Raft first.
            let written = loop {
                if let Err(e) = sender.write(&mut stream, out).await {
                    break Err(e);
                }
                match queue.try_recv().or_else(|_| tunnels.try_recv()) {
                    Ok(next) => out = next,
                    Err(_) => break timed(&*sender.clock, WRITE_TIMEOUT, stream.flush()).await,
                }
            };
            if let Err(e) = written {
                warn!(peer = peer.node_id, error = %e, "peer connection lost");
                sender.forwarding.set_connected(peer.node_id, false);
                version.inspect(|slot| slot.store(0, Ordering::Relaxed));
                sender.forwarding.fail_peer(peer.node_id);
                break;
            }
        }
    }
}

/// Rounds of the applied reports (one every 20 ms) between two full resends: about a second,
/// the longest a report lost to a full queue stays lost (consistency.md §3).
const APPLIED_REFRESH_ROUNDS: u64 = 50;

/// What the applied reports go through.
struct Reporting {
    /// Rounds so far: every [`APPLIED_REFRESH_ROUNDS`]th resends every report.
    rounds: AtomicU64,
    queues: BTreeMap<u64, mpsc::Sender<Outgoing>>,
    versions: Arc<BTreeMap<u64, AtomicU8>>,
    stats: Arc<PeerStats>,
}

impl Reporting {
    /// Queues the store's due applied reports (module docs, "Applied reports"); blocking (the
    /// store lock).
    fn send(&self, store: &RaftStore) {
        let round = self.rounds.fetch_add(1, Ordering::Relaxed);
        let all = round.is_multiple_of(APPLIED_REFRESH_ROUNDS);
        for (to, entries) in store.take_applied_reports(all) {
            let version = self
                .versions
                .get(&to)
                .map_or(0, |v| v.load(Ordering::Relaxed));
            if version < FrameKind::AppliedReport.needs_version() {
                continue;
            }
            let Some(queue) = self.queues.get(&to) else {
                continue;
            };
            for part in entries.chunks(APPLIED_REPORT_MAX_ENTRIES) {
                let body = AppliedReport {
                    entries: part.to_vec(),
                }
                .encode();
                if queue.try_send(Outgoing::Applied { to, body }).is_err() {
                    self.stats.dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
}

/// Sends the store's due applied reports every [`APPLIED_REPORT_INTERVAL`] (module docs).
async fn applied_loop(reporting: Reporting, store: Arc<RaftStore>, clock: Arc<dyn Clock>) {
    let reporting = Arc::new(reporting);
    loop {
        clock.sleep(APPLIED_REPORT_INTERVAL).await;
        let (reporting, store) = (Arc::clone(&reporting), Arc::clone(&store));
        let sent = tokio::task::spawn_blocking(move || reporting.send(&store));
        if let Err(e) = sent.await {
            warn!(error = %e, "sending applied reports failed");
        }
    }
}

/// Tells the store what became of each snapshot, on the blocking pool (the store lock is
/// taken).
async fn report_loop(mut reports: mpsc::UnboundedReceiver<Report>, store: Arc<RaftStore>) {
    while let Some((range_id, to, status)) = reports.recv().await {
        let store = Arc::clone(&store);
        let done =
            tokio::task::spawn_blocking(move || store.report_snapshot(range_id, to, status)).await;
        if let Err(e) = done {
            warn!(range_id, to, error = %e, "snapshot report failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU64;

    use rustegon_sim_api::BoxFuture;

    use super::*;

    /// A clock whose monotonic time the test sets.
    struct Manual(AtomicU64);

    impl Clock for Manual {
        fn monotonic(&self) -> Duration {
            Duration::from_millis(self.0.load(Ordering::Relaxed))
        }
        fn wall(&self) -> std::time::SystemTime {
            std::time::SystemTime::UNIX_EPOCH
        }
        fn sleep(&self, _: Duration) -> BoxFuture<'static, ()> {
            Box::pin(async {})
        }
    }

    /// Every redial wait lies in `[backoff / 2, backoff]`, and the draws differ.
    #[test]
    fn fr_rep_001_redial_backoff_is_jittered_within_bounds() {
        let rng = rustegon_sim::workload::rng::SimRng::new(11);
        for backoff in [MIN_BACKOFF, Duration::from_millis(800), MAX_BACKOFF] {
            let waits: Vec<Duration> = (0..200).map(|_| jittered(backoff, &rng)).collect();
            assert!(
                waits.iter().all(|w| *w >= backoff / 2 && *w <= backoff),
                "{backoff:?}: {waits:?}"
            );
            assert!(waits.iter().any(|w| *w != waits[0]), "no jitter");
        }
        assert_eq!(jittered(Duration::ZERO, &rng), Duration::ZERO);
    }

    #[test]
    fn fr_rep_001_snapshot_rate_paces_chunks_on_one_timeline() {
        let clock = Arc::new(Manual(AtomicU64::new(1_000)));
        let limit = RateLimit::new(1 << 20, clock.clone());
        // 1 MiB/s: the first MiB goes at once, each further one a second after the previous.
        assert_eq!(limit.reserve(1 << 20), Duration::ZERO);
        assert_eq!(limit.reserve(1 << 20), Duration::from_secs(1));
        assert_eq!(limit.reserve(1 << 19), Duration::from_secs(2));
        // Time that passed is not owed: after an idle period the timeline restarts at now.
        clock.0.store(10_000, Ordering::Relaxed);
        assert_eq!(limit.reserve(1 << 20), Duration::ZERO);
    }
}
