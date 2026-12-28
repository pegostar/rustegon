// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The peer transport over real loopback sockets and mutual TLS (replication.md §2 "Peer
//! transport"; FR-REP-001, FR-TLS-001, ADR-034): three nodes elect, replicate, lose their leader,
//! elect again and bring the restarted old leader back by a snapshot; a peer that speaks for
//! another node is refused. Certificates are generated per test; stores live on in-memory file
//! systems (the transport is what is under test).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::{
    net::SocketAddr,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use common::{LOG_DIR, LSM_DIR, Op, RANGE, command, engine_options};
use rustegon_cluster::{
    clock_offset::run_offset_monitor,
    peer::{DEFAULT_QUEUE_CAPACITY, Peer, PeerConfig, PeerEnv, PeerTasks, PeerTransport},
    raft_replica::{RaftReplica, RaftStore, RangeOptions, run_ticker},
};
use rustegon_mvcc::{Replica, ReplicaError};
use rustegon_net::{
    CertAuthority, CertSource, KeyAlgorithm, ReloadableCert, TlsContext, TlsMinVersion,
    TrustAnchors,
    rustls::pki_types::ServerName,
    tokio_rustls::{TlsConnector, client::TlsStream},
};
use rustegon_raft::{
    LogStore, LogStoreOptions,
    group::Membership,
    wire::{AppliedReport, Envelope, FrameKind, PEER_ALPN},
};
use rustegon_sim::SimFileSystem;
use rustegon_sim_api::{
    Clock, Connection, FileSystem, Network, OsRng, StdFileSystem, SystemClock, TokioNetwork,
};
use rustegon_storage::LsmEngine;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// Node ids (= replica ids).
const NODES: [u64; 3] = [1, 2, 3];
/// Leader entries kept for a lagging follower: small, so a restarted node needs a snapshot.
const RETENTION: u64 = 3;
/// Real-time tick of the test nodes (the ticker under test, `run_ticker`).
const TICK: Duration = Duration::from_millis(20);
/// Upper bound for anything the test waits for.
const PATIENCE: Duration = Duration::from_secs(60);

fn clock() -> Arc<dyn Clock> {
    Arc::new(SystemClock::new())
}

/// The test cluster's PKI: a CA and one node certificate per node (CN `n<id>`).
struct Pki {
    dir: tempfile::TempDir,
    ca: CertAuthority,
    anchors: TrustAnchors,
    issued: Mutex<std::collections::BTreeMap<String, Arc<ReloadableCert>>>,
}

impl Pki {
    fn new() -> Self {
        let (ca, generated) = CertAuthority::generate(
            "rustegon peer test CA",
            KeyAlgorithm::EcdsaP256,
            &SystemClock::new(),
            &OsRng,
        )
        .unwrap();
        let anchors = TrustAnchors::from_pem(generated.cert_pem.as_bytes(), "ca.pem").unwrap();
        Self {
            dir: tempfile::tempdir().unwrap(),
            ca,
            anchors,
            issued: Mutex::default(),
        }
    }

    fn write(&self, name: &str, cert: &rustegon_net::GeneratedCert) -> Arc<ReloadableCert> {
        let fs: Arc<dyn FileSystem> = Arc::new(StdFileSystem);
        let (c, k) = (
            self.dir.path().join(format!("{name}.crt")),
            self.dir.path().join(format!("{name}.key")),
        );
        cert.write_files(fs.as_ref(), &c, &k).unwrap();
        ReloadableCert::load(
            CertSource::new(fs, c, k),
            rustegon_net::crypto_provider(),
            clock(),
        )
        .unwrap()
    }

    /// The node certificate of `name`, issued once.
    fn node(&self, name: &str) -> Arc<ReloadableCert> {
        let mut issued = self.issued.lock().unwrap();
        let cert = issued.entry(name.to_owned()).or_insert_with(|| {
            let cert = self
                .ca
                .issue_node(name, &["127.0.0.1".into()], &SystemClock::new(), &OsRng)
                .unwrap();
            self.write(name, &cert)
        });
        Arc::clone(cert)
    }
}

/// One running node: its store, its transport's tasks and its tick loop.
struct Node {
    id: u64,
    fs: Arc<SimFileSystem>,
    store: Arc<RaftStore>,
    log: Arc<Mutex<LogStore>>,
    /// The transport's clock.
    clock: Arc<dyn Clock>,
    transport: Arc<PeerTransport>,
    tasks: Option<PeerTasks>,
    ticker: Option<tokio::task::JoinHandle<()>>,
}

impl Node {
    /// Stops the node's transport and ticker and drops its store, as a crash of its process
    /// would (the in-memory file system keeps what was written).
    async fn kill(&mut self) {
        self.tasks.take();
        if let Some(t) = self.ticker.take() {
            t.abort();
        }
        // Aborted tasks release the store when they are dropped.
        until("the killed node's tasks to stop", || {
            Arc::strong_count(&self.store) == 1
        })
        .await;
    }
}

fn peers(addresses: &[SocketAddr], me: u64) -> Vec<Peer> {
    NODES
        .iter()
        .zip(addresses)
        .filter(|(id, _)| **id != me)
        .map(|(id, address)| Peer {
            node_id: *id,
            name: format!("n{id}"),
            address: *address,
            server_name: "127.0.0.1".into(),
        })
        .collect()
}

/// The system clock with a physical time `ahead` of it (a node whose clock is off).
struct Skewed {
    inner: SystemClock,
    ahead: Duration,
}

impl Clock for Skewed {
    fn monotonic(&self) -> Duration {
        self.inner.monotonic()
    }
    fn wall(&self) -> std::time::SystemTime {
        self.inner.wall() + self.ahead
    }
    fn sleep(&self, d: Duration) -> rustegon_sim_api::BoxFuture<'static, ()> {
        self.inner.sleep(d)
    }
}

/// Opens (or reopens) node `id` on `fs` and starts its transport on `listener`.
async fn start(
    pki: &Pki,
    id: u64,
    fs: Arc<SimFileSystem>,
    listener: Box<dyn rustegon_sim_api::Listener>,
    addresses: &[SocketAddr],
) -> Node {
    start_with(pki, id, fs, listener, addresses, clock()).await
}

/// [`start`] with `env_clock` as the transport's clock.
async fn start_with(
    pki: &Pki,
    id: u64,
    fs: Arc<SimFileSystem>,
    listener: Box<dyn rustegon_sim_api::Listener>,
    addresses: &[SocketAddr],
    env_clock: Arc<dyn Clock>,
) -> Node {
    let transport = PeerTransport::new(PeerConfig {
        node_id: id,
        peers: peers(addresses, id),
        snapshot_rate: 32 << 20,
        staging_dir: "/staging".into(),
        // Every snapshot of this test goes through the encrypted staging file.
        staging_threshold: 1,
        queue_capacity: DEFAULT_QUEUE_CAPACITY,
        max_clock_offset: Duration::from_millis(500),
    });
    let opened = fs.clone();
    let (store, log) = tokio::task::spawn_blocking({
        let transport = Arc::clone(&transport);
        move || {
            let engine = Arc::new(
                LsmEngine::open(opened.clone(), Path::new(LSM_DIR), engine_options()).unwrap(),
            );
            let options = LogStoreOptions {
                segment_size: 1 << 20,
                encryption: None,
                archive_floor: None,
            };
            let log = LogStore::open(opened, Path::new(LOG_DIR), options).unwrap();
            let log = Arc::new(Mutex::new(log));
            let store = Arc::new(RaftStore::new(engine, Arc::clone(&log), transport));
            store
                .open_range(&RangeOptions {
                    range_id: RANGE,
                    replica_id: id,
                    bootstrap: Membership::voters(NODES),
                    election_ticks: 10,
                    heartbeat_ticks: 2,
                    election_jitter_ticks: 10,
                    log_retention_entries: RETENTION,
                })
                .unwrap();
            (store, log)
        }
    })
    .await
    .unwrap();
    let tasks = transport
        .start(PeerEnv {
            store: Arc::clone(&store),
            tls: TlsContext::new(clock(), TlsMinVersion::Tls13),
            cert: pki.node(&format!("n{id}")),
            cluster_ca: pki.anchors.clone(),
            listener,
            network: Arc::new(TokioNetwork),
            clock: Arc::clone(&env_clock),
            fs: fs.clone(),
            rng: Arc::new(OsRng),
        })
        .await
        .unwrap();
    let ticker = tokio::spawn(run_ticker(Arc::clone(&store), clock(), TICK));
    Node {
        id,
        fs,
        store,
        log,
        clock: env_clock,
        transport,
        tasks: Some(tasks),
        ticker: Some(ticker),
    }
}

async fn bind(address: &str) -> Box<dyn rustegon_sim_api::Listener> {
    let address: SocketAddr = address.parse().unwrap();
    // A port just released may take a moment to bind again.
    for _ in 0..100 {
        if let Ok(listener) = TokioNetwork.bind(address).await {
            return listener;
        }
        SystemClock::new().sleep(Duration::from_millis(50)).await;
    }
    panic!("cannot bind {address}");
}

/// Waits until `done` holds (polling), failing the test after [`PATIENCE`].
async fn until(what: &str, done: impl Fn() -> bool) {
    let clock = SystemClock::new();
    let start = clock.monotonic();
    while !done() {
        assert!(
            clock.monotonic().saturating_sub(start) < PATIENCE,
            "gave up waiting for {what}"
        );
        clock.sleep(Duration::from_millis(20)).await;
    }
}

async fn cluster(pki: &Pki) -> (Vec<Node>, Vec<SocketAddr>) {
    let mut listeners = Vec::new();
    for _ in NODES {
        listeners.push(bind("127.0.0.1:0").await);
    }
    let addresses: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let mut nodes = Vec::new();
    for (id, listener) in NODES.into_iter().zip(listeners) {
        nodes.push(
            start(
                pki,
                id,
                Arc::new(SimFileSystem::new()),
                listener,
                &addresses,
            )
            .await,
        );
    }
    (nodes, addresses)
}

fn leader(nodes: &[Node]) -> Option<usize> {
    nodes
        .iter()
        .position(|n| n.tasks.is_some() && n.store.leads_applied(RANGE))
}

/// Proposes `n` puts on the leader, retrying while leadership settles.
async fn write(nodes: &[Node], from: u8, n: u8) {
    let mut k = from;
    while k < from + n {
        until("a leader", || leader(nodes).is_some()).await;
        let Some(at) = leader(nodes) else { continue };
        let replica = RaftReplica::new(Arc::clone(&nodes[at].store), RANGE, None);
        let done = tokio::task::spawn_blocking(move || {
            replica.propose(command(&[Op::Put(k, vec![k; 8])], u64::from(k) + 1), None)
        })
        .await
        .unwrap();
        match done {
            Ok(_) => k += 1,
            Err(ReplicaError::NotLeader { .. }) => {}
            Err(e) => panic!("proposal failed: {e}"),
        }
    }
}

fn applied(node: &Node) -> u64 {
    node.store.applied_state(RANGE).applied_index
}

/// FR-REP-001, TC-REP-004 over the network: elect, replicate, kill the leader, elect again,
/// purge the log past the dead node and bring it back by a snapshot streamed over mTLS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tc_rep_004_three_nodes_over_mtls_elect_replicate_fail_over_and_snapshot() {
    let pki = Pki::new();
    let (mut nodes, addresses) = cluster(&pki).await;

    write(&nodes, 0, 5).await;
    let target = applied(&nodes[leader(&nodes).unwrap()]);
    until("every node to apply the writes", || {
        nodes.iter().all(|n| applied(n) >= target)
    })
    .await;

    let old = leader(&nodes).unwrap();
    nodes[old].kill().await;
    until("a new leader", || leader(&nodes).is_some()).await;
    assert_ne!(leader(&nodes), Some(old));

    // Far past the retention budget; flushed, so the survivors may purge their logs.
    write(&nodes, 10, 20).await;
    for node in nodes.iter().filter(|n| n.tasks.is_some()) {
        node.store.engine().flush().unwrap();
    }
    let now = leader(&nodes).unwrap();
    until("the leader to purge past the dead node", || {
        nodes[now].store.log_bounds(RANGE).0 > target + 1
    })
    .await;

    // Restart the old leader on its own disk; it can only catch up by a snapshot.
    let fs = Arc::clone(&nodes[old].fs);
    let listener = bind(&addresses[old].to_string()).await;
    let id = nodes[old].id;
    nodes[old] = start(&pki, id, fs, listener, &addresses).await;
    let goal = applied(&nodes[now]);
    until("the restarted node to catch up", || {
        applied(&nodes[old]) >= goal
    })
    .await;
    assert!(nodes[old].store.snapshots_installed() >= 1);
    assert!(nodes[old].transport.stats().snapshots_received() >= 1);
    assert!(nodes[now].transport.stats().snapshots_sent() >= 1);
    // The leader generated it into its own staging file and streamed it from there (PD-296).
    assert!(nodes[now].store.snapshots_staged() >= 1);
    // Every staging file is gone once the snapshot is installed, on both sides.
    assert_eq!(
        nodes[old].fs.read_dir(Path::new("/staging")).unwrap(),
        Vec::<std::path::PathBuf>::new()
    );
    until("the leader's staging files to go", || {
        nodes[now]
            .fs
            .read_dir(Path::new("/staging"))
            .is_ok_and(|files| files.is_empty())
    })
    .await;
    for node in &nodes {
        assert_eq!(node.transport.stats().refused(), 0);
    }
}

/// A heartbeat in wire format v1 (replication.md §2), built by hand.
fn heartbeat(from: u64, to: u64) -> Vec<u8> {
    let mut out = vec![1, 8, 0];
    for field in [to, from, 0, 0, 0, 0, 0, 0, 0, 0] {
        out.extend(u64::to_be_bytes(field));
    }
    out.extend([0u8; 8]);
    out
}

/// Dials `address` presenting `identity` and writes one frame.
async fn send_raw(
    pki: &Pki,
    address: SocketAddr,
    identity: Arc<ReloadableCert>,
    frame: &[u8],
) -> TlsStream<Box<dyn Connection>> {
    send_raw_alpn(pki, address, identity, frame, &[PEER_ALPN]).await
}

/// [`send_raw`] offering the ALPN protocols `alpn` (the peer wire versions).
async fn send_raw_alpn(
    pki: &Pki,
    address: SocketAddr,
    identity: Arc<ReloadableCert>,
    frame: &[u8],
    alpn: &[&[u8]],
) -> TlsStream<Box<dyn Connection>> {
    let mut config = TlsContext::new(clock(), TlsMinVersion::Tls13)
        .peer_client_config(&pki.anchors, identity)
        .unwrap();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let tcp = TokioNetwork.connect(address).await.unwrap();
    let mut tls = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .unwrap();
    tls.write_all(frame).await.unwrap();
    tls.flush().await.unwrap();
    tls
}

/// PD-812: a node whose log is stuck in a sync still answers what shares the connection with
/// the Raft messages waiting for it (clock probes here; range requests and forwarded calls in
/// the tunnels), and takes the messages once the log goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pd_812_a_stuck_log_does_not_hold_up_the_rest_of_the_connection() {
    let pki = Pki::new();
    let (nodes, _) = cluster(&pki).await;
    write(&nodes, 0, 1).await;
    let l = leader(&nodes).unwrap();
    let stuck = (l + 1) % nodes.len();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let log = Arc::clone(&nodes[stuck].log);
    let holder = std::thread::spawn(move || {
        let _held = log.lock().unwrap();
        let _ = released.recv();
    });
    // Entries for the node that its log cannot take, and heartbeats behind them. Only the leader
    // is asked: a look at the stuck store would wait for its log too.
    write(&nodes[l..=l], 1, 5).await;
    SystemClock::new().sleep(Duration::from_millis(300)).await;
    let monitor = tokio::spawn(run_offset_monitor(
        Arc::clone(&nodes[l].transport),
        Arc::clone(&nodes[l].store),
        Arc::clone(&nodes[l].clock),
        Duration::from_millis(100),
    ));
    let probed = async {
        let measured = |node: &Node| {
            let now = node.clock.monotonic();
            let samples = node.transport.clock_monitor().samples(now);
            samples.iter().any(|(peer, _)| *peer == nodes[stuck].id)
        };
        while !measured(&nodes[l]) {
            SystemClock::new().sleep(Duration::from_millis(20)).await;
        }
    };
    let answered = tokio::time::timeout(Duration::from_secs(5), probed).await;
    release.send(()).unwrap();
    holder.join().unwrap();
    monitor.abort();
    assert!(answered.is_ok(), "no clock probe answered");
    until("the node to catch up", || {
        applied(&nodes[stuck]) >= applied(&nodes[l])
    })
    .await;
}

/// TC-TLS-002 (FR-TLS-001, FR-SEC-001): the peer identity is the certificate's, never the
/// message's. A node that names another node as sender — in the envelope or in the Raft message
/// — or that sends to a third node is cut off before anything reaches the store, as is a
/// certificate without the node role; a frame that tells the truth is accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tc_tls_002_peer_speaking_for_another_node_is_refused() {
    let pki = Pki::new();
    let (nodes, addresses) = cluster(&pki).await;
    let target = &nodes[0];
    let n2 = pki.node("n2");
    let frame = |from_node: u64, to_node: u64, body: &[u8]| {
        Envelope::frame(FrameKind::Message, RANGE, from_node, to_node, body).unwrap()
    };

    // Honest: node 2 speaks for itself to node 1.
    let mut honest = send_raw(
        &pki,
        addresses[0],
        Arc::clone(&n2),
        &frame(2, 1, &heartbeat(2, 1)),
    )
    .await;
    SystemClock::new().sleep(Duration::from_millis(300)).await;
    assert_eq!(target.transport.stats().refused(), 0);

    let lies = [
        ("envelope names node 3", frame(3, 1, &heartbeat(3, 1))),
        ("message names node 3", frame(2, 1, &heartbeat(3, 1))),
        ("frame for node 3", frame(2, 3, &heartbeat(2, 3))),
    ];
    for (expected, (what, bytes)) in (1..).zip(lies) {
        let mut tls = send_raw(&pki, addresses[0], Arc::clone(&n2), &bytes).await;
        let mut buf = [0u8; 1];
        // The server closes the connection: end of stream or a reset, never data.
        assert!(
            !matches!(tls.read(&mut buf).await, Ok(n) if n > 0),
            "{what}"
        );
        until(what, || target.transport.stats().refused() == expected).await;
    }

    // A client certificate of the same CA is no node identity.
    let client = pki
        .ca
        .issue_client("alice", &SystemClock::new(), &OsRng)
        .unwrap();
    let client = pki.write("alice", &client);
    let mut tls = send_raw(&pki, addresses[0], client, &frame(2, 1, &heartbeat(2, 1))).await;
    let mut buf = [0u8; 1];
    assert!(!matches!(tls.read(&mut buf).await, Ok(n) if n > 0));
    until("the client certificate refused", || {
        target.transport.stats().refused() == 4
    })
    .await;
    // The honest connection is still open.
    honest
        .write_all(&frame(2, 1, &heartbeat(2, 1)))
        .await
        .unwrap();
    honest.flush().await.unwrap();
    SystemClock::new().sleep(Duration::from_millis(100)).await;
    assert_eq!(target.transport.stats().refused(), 4);
}

/// PD-445 (FR-MM-001): a node of another peer wire version is refused at the handshake, before
/// any frame reaches the store: one offering only `rgn-peer/1` fails the TLS handshake, one
/// offering no version (a build before version 2) is cut off after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tc_mm_007_peer_of_another_wire_version_is_refused() {
    let pki = Pki::new();
    let (nodes, addresses) = cluster(&pki).await;
    let target = &nodes[0];
    let n2 = pki.node("n2");
    let frame = Envelope::frame(FrameKind::Message, RANGE, 2, 1, &heartbeat(2, 1)).unwrap();
    let mut config = TlsContext::new(clock(), TlsMinVersion::Tls13)
        .peer_client_config(&pki.anchors, Arc::clone(&n2))
        .unwrap();
    config.alpn_protocols = vec![b"rgn-peer/1".to_vec()];
    let tcp = TokioNetwork.connect(addresses[0]).await.unwrap();
    let handshake = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await;
    if let Ok(mut tls) = handshake {
        // TLS 1.3: the client may finish before it reads the server's alert.
        let mut buf = [0u8; 1];
        let _ = tls.write_all(&frame).await;
        assert!(!matches!(tls.read(&mut buf).await, Ok(n) if n > 0));
    }
    until("the other version refused", || {
        target.transport.stats().refused() == 1
    })
    .await;
    let mut tls = send_raw_alpn(&pki, addresses[0], n2, &frame, &[]).await;
    let mut buf = [0u8; 1];
    assert!(!matches!(tls.read(&mut buf).await, Ok(n) if n > 0));
    until("no version refused", || {
        target.transport.stats().refused() == 2
    })
    .await;
}

/// TC-CON-005 at the transport (FR-CON-002, PD-769): over peer wire version 3 every replica
/// reports its applied index to the other voters, so the leader learns when all of them applied
/// its index; with a voter down the wait ends at its limit, `false`. A dialler offering only
/// `rgn-peer/2` (a 0.3 node) is still served, and an applied report on its connection is
/// refused like an unknown kind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tc_con_005_voters_report_their_applied_index_over_peer_wire_version_3() {
    let pki = Pki::new();
    let (mut nodes, addresses) = cluster(&pki).await;
    write(&nodes, 0, 3).await;
    let at = leader(&nodes).unwrap();
    for peer in NODES.into_iter().filter(|&id| id != nodes[at].id) {
        until("a version-3 connection", || {
            nodes[at].transport.wire_version_to(peer) == 3
        })
        .await;
    }
    let wait = |store: Arc<RaftStore>, limit: Duration| {
        tokio::task::spawn_blocking(move || {
            store.await_voters_applied(RANGE, &SystemClock::new(), limit)
        })
    };
    let all = wait(Arc::clone(&nodes[at].store), Duration::from_secs(10)).await;
    assert!(all.unwrap(), "every voter applied the leader's index");
    // Quiet: nothing moved since the transport took the reports, yet a full round resends
    // them (what a full queue lost is sent again within a second, consistency.md §3).
    SystemClock::new().sleep(Duration::from_millis(200)).await;
    let store = &nodes[at].store;
    assert!(
        store.take_applied_reports(false).is_empty(),
        "nothing moved"
    );
    let resent = store.take_applied_reports(true);
    for peer in NODES.into_iter().filter(|&id| id != nodes[at].id) {
        assert!(
            resent
                .get(&peer)
                .is_some_and(|e| e.iter().any(|(range, _)| *range == RANGE)),
            "no full report to {peer}: {resent:?}"
        );
    }

    // One follower down: a write still commits on two of three, but not every voter applies it.
    let down = (0..nodes.len()).find(|&i| i != at).unwrap();
    nodes[down].kill().await;
    write(&nodes, 10, 1).await;
    let at = leader(&nodes).unwrap();
    let timer = SystemClock::new();
    let started = timer.monotonic();
    let all = wait(Arc::clone(&nodes[at].store), Duration::from_millis(500)).await;
    assert!(!all.unwrap(), "a voter that is down applied nothing");
    assert!(timer.monotonic().saturating_sub(started) >= Duration::from_millis(500));

    // A version-2 dialler (it speaks as the node that is down) is served ...
    let (from, to) = (nodes[down].id, nodes[at].id);
    let target = &nodes[at];
    let refused = target.transport.stats().refused();
    let me = pki.node(&format!("n{from}"));
    let beat = Envelope::frame(FrameKind::Message, RANGE, from, to, &heartbeat(from, to)).unwrap();
    let mut v2 = send_raw(&pki, addresses[at], Arc::clone(&me), &beat).await;
    SystemClock::new().sleep(Duration::from_millis(200)).await;
    assert_eq!(target.transport.stats().refused(), refused);
    // ... but an applied report on its connection closes it.
    let report = AppliedReport {
        entries: vec![(RANGE, 1)],
    }
    .encode();
    let frame = Envelope::frame(FrameKind::AppliedReport, 0, from, to, &report).unwrap();
    v2.write_all(&frame).await.unwrap();
    v2.flush().await.unwrap();
    let mut buf = [0u8; 1];
    // Bounded: a receiver that accepted the report would keep the connection open.
    let read = tokio::time::timeout(Duration::from_secs(10), v2.read(&mut buf)).await;
    assert!(
        matches!(read, Ok(Ok(0) | Err(_))),
        "connection not closed: {read:?}"
    );
    until("the report on a version-2 connection refused", || {
        target.transport.stats().refused() == refused + 1
    })
    .await;
}

/// TC-TXN-009 over the network (PD-410): clock pings and pongs travel as frames of envelope v1
/// over mTLS. Node 1's physical clock runs 2.5 s ahead (five times the 500 ms bound): its
/// monitor finds both peers beyond the bound, fences its store and ends with the report; the two
/// others each see one bad peer of two and keep running, with fresh samples of both peers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tc_txn_009_skewed_node_shuts_itself_out_over_the_peer_transport() {
    let pki = Pki::new();
    let mut listeners = Vec::new();
    for _ in NODES {
        listeners.push(bind("127.0.0.1:0").await);
    }
    let addresses: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let mut nodes = Vec::new();
    let mut clocks: Vec<Arc<dyn Clock>> = Vec::new();
    for (id, listener) in NODES.into_iter().zip(listeners) {
        let ahead = if id == 1 {
            Duration::from_millis(2500)
        } else {
            Duration::ZERO
        };
        let node_clock: Arc<dyn Clock> = Arc::new(Skewed {
            inner: SystemClock::new(),
            ahead,
        });
        let fs = Arc::new(SimFileSystem::new());
        nodes.push(start_with(&pki, id, fs, listener, &addresses, Arc::clone(&node_clock)).await);
        clocks.push(node_clock);
    }
    // A short interval keeps the test quick; the rounds are the same as every second.
    let interval = Duration::from_millis(100);
    let monitors: Vec<_> = nodes
        .iter()
        .zip(&clocks)
        .map(|(n, c)| {
            tokio::spawn(run_offset_monitor(
                Arc::clone(&n.transport),
                Arc::clone(&n.store),
                Arc::clone(c),
                interval,
            ))
        })
        .collect();
    let mut monitors = monitors.into_iter();
    let skewed = monitors.next().unwrap();
    let report = tokio::time::timeout(PATIENCE, skewed)
        .await
        .unwrap()
        .unwrap();
    assert!(report.starts_with("clock offset exceeded"), "{report}");
    assert!(report.contains("2 of 2 peers"), "{report}");
    assert!(nodes[0].store.clock_fenced());
    // The healthy nodes measured both peers and stay up.
    until("the healthy nodes to measure both peers", || {
        nodes[1..]
            .iter()
            .zip(&clocks[1..])
            .all(|(n, c)| n.transport.clock_monitor().samples(c.monotonic()).len() == 2)
    })
    .await;
    for (node, healthy) in nodes[1..].iter().zip(monitors) {
        assert!(!healthy.is_finished(), "node {} shut down", node.id);
        assert!(!node.store.clock_fenced());
        healthy.abort();
    }
    for node in &nodes {
        assert_eq!(node.transport.stats().refused(), 0);
    }
}
