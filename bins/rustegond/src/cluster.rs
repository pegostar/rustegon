// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Cluster mode of `rustegond` (M5 lane WR; replication.md §2 "Raft replica" and "Peer
//! transport", cluster-deployment.md §3; FR-REP-001, FR-CON-004, ADR-034).
//!
//! With `cluster.enabled` the node opens its store on a Raft replica
//! (`EmbeddedDb::open_cluster`) whose group is this node and `cluster.peers`, and runs:
//! - the **peer transport** (`rustegon_cluster::peer`): raw frames over mutual TLS on
//!   `cluster.listen`, bound through the sim-api `Network`; the node certificate of the client
//!   listeners is presented to peers, the cluster CA (`tls.ca_file`) is the only trust anchor,
//!   and a peer's node id is bound to its certificate CN by `cluster.peers` (PD-299);
//! - the **ticker** (`run_ticker`, every `raft.tick_interval_ms`);
//! - the **closed-timestamp publisher** (every `closed_ts.publish_interval_ms`, replication.md
//!   §5): the leaseholder publishes the range's closed timestamp;
//! - the **first-admin bootstrap** in the background: the leader creates the administrator once
//!   it has applied an entry of its own term, the other nodes see it through the log. The node
//!   serves before that (it is ready to answer, clients cannot log in yet), so a node whose
//!   peers are not up yet still answers its probes and a stop request.
//!
//! What cluster mode does not offer yet is refused at startup (RGN-2009, `reason =
//! cluster_mode`): `[backup.pitr]` archiving and the turnkey `admin`/`admin` account (ADR-036 is
//! a single-node convenience). Physical backups and online restores are refused per request by
//! the engine and the restore scheduler (cluster backup is M13b).
//!
//! **Forwarding** (FR-MM-001, PD-480): reads and writes are served by the leaseholder only. A
//! node without the lease forwards the data-plane gRPC calls it receives to the leaseholder over
//! a peer tunnel ([`RangeRoute`]: the range cache and the applied lease, PD-522) and relays the
//! answer; the leaseholder serves the tunnels its peers open with
//! [`ClusterRuntime::serve_forwarded`].
//!
//! **Liveness** (FR-REP-002, PD-630…PD-633; distributed-architecture.md §2): every node
//! heartbeats its liveness record in range 1 every 1.5 s (DEC-038; [`ClusterRuntime::spawn_liveness`],
//! `rustegon_cluster::liveness`), routed to range 1's leaseholder like any transaction, and
//! reads every node's record after each heartbeat into its [`NodeLiveness`] view, which
//! `GET /api/v1/cluster/members` shows, the epoch leases of every range but range 1 rest on
//! (ADR-045), and the wave-4 allocator, replica GC and drain/decommission use. The same task
//! runs the epoch increments the Raft store asks for to take over the epoch lease of a node
//! whose record expired, every [`EPOCH_INCREMENT_POLL`].
//!
//! **Leases** (FR-MM-002, PD-520, PD-521): every node runs a lease balancing round each
//! [`LEASE_BALANCE_INTERVAL`] ([`ClusterRuntime::spawn_lease_balancer`]), and the operator
//! moves a lease with `POST /api/v1/cluster/ranges/{range_id}/lease` on its holder
//! ([`MembershipControl`]'s `transfer_lease`). REST calls are not forwarded
//! yet: on a node without the lease they answer RGN-3001.
//!
//! Every proposal waits at most for the request's deadline (PD-301) and never longer than
//! [`PROPOSAL_WAIT_LIMIT`], so a leader cut off from its peers cannot hold a request or a
//! background job forever.
//!
//! Shutdown ([`ClusterRuntime::stop`]): after the listeners drained and the maintenance loops
//! stopped, the bootstrap task, the publisher, the ticker and the transport stop (every peer connection
//! closes); the shutdown checkpoint follows.

use std::{collections::HashMap, path::Path, sync::Arc, time::Duration};

use rustegon_backup::BackupSettings;
use rustegon_cluster::{
    clock_offset::{MONITOR_INTERVAL, run_offset_monitor},
    lease_balance::lease_counts,
    liveness::NodeLiveness,
    peer::{
        DEFAULT_QUEUE_CAPACITY, DEFAULT_STAGING_THRESHOLD, Peer, PeerConfig, PeerEnv, PeerTasks,
        PeerTransport,
    },
    range_cache::RangeCache,
    range_desc::MetaReader,
    space::DiskState,
};
use rustegon_common::{Error, ErrorCode, Result};
use rustegon_engine::{
    EmbeddedDb,
    embedded::{ClusterReplication, RANGE_ID},
};
use rustegon_net::{ReloadableCert, TlsContext, TlsSettings, TrustAnchors};
use rustegon_raft::{
    RaftSettings,
    group::{Change, Membership},
};
use rustegon_security::authn::bootstrap::is_bootstrapped;
use rustegon_server::grpc::{ForwardRoute, ForwardedServer, Place};
use rustegon_server::metrics::{ClockOffsets, PeerClock, ServerMetrics};
use rustegon_server::security::{EngineTxn, Security};
use rustegon_server::services::admin::{
    ClusterControl, ClusterMember, ClusterMembers, ClusterRange, ClusterRanges, MemberRole,
};
use rustegon_sim_api::{Clock, Connection, FileSystem, Network, Rng, TokioNetwork};
use rustegon_storage::DiskSpace;
use tokio::task::JoinHandle;

use crate::{
    config::{ClusterBootstrap, ClusterSettings, SecuritySettings},
    slow_io::SlowDisk,
};

/// What the records say of the nodes, for the lease balancer: every node's lease count
/// (PD-749), and the nodes with an unfit disk (ADR-054, ADR-055).
type Seen = (Arc<std::collections::BTreeMap<u64, usize>>, Arc<Vec<u64>>);

/// What the allocator's pass needs (`ClusterRuntime::spawn_split_queue`).
#[derive(Debug)]
pub struct AllocatorSetup {
    /// This node's liveness view.
    pub liveness: Arc<NodeLiveness>,
    /// This node.
    pub node_id: u64,
    /// Every member (this node and `cluster.peers`).
    pub nodes: Vec<u64>,
    /// `cluster.localities`.
    pub localities: std::collections::BTreeMap<u64, Vec<(String, String)>>,
    /// `range.num_replicas`, `range.constraints`.
    pub options: rustegon_cluster::allocator::AllocatorOptions,
}

impl AllocatorSetup {
    fn run(&self) -> rustegon_engine::embedded::AllocatorRun<'_> {
        rustegon_engine::embedded::AllocatorRun {
            node_id: self.node_id,
            liveness: &self.liveness,
            nodes: &self.nodes,
            localities: &self.localities,
            options: &self.options,
        }
    }
}

/// Longest wait of any proposal for its outcome, also without a request deadline: the 60 s of
/// `txn.max_duration` (transaction-management.md §1), past which no transaction can commit
/// anyway.
pub const PROPOSAL_WAIT_LIMIT: Duration = Duration::from_secs(60);
/// Staging directory of the snapshots being received, under the data directory (emptied at
/// every start, its files encrypted under keys held in memory only, PD-298).
/// How often the job loop looks for a job to claim.
const JOB_POLL_INTERVAL: Duration = Duration::from_secs(1);
const STAGING_DIR: &str = "peer-staging";
/// Period of the background bootstrap's look at the store and the leadership.
const BOOTSTRAP_POLL: Duration = Duration::from_millis(200);
/// Wait before a failed liveness heartbeat is tried again: a failover of range 1's lease takes
/// up to about 3.6 s (replication.md §4), longer than the 3 s expiry; a holder whose record
/// runs low meanwhile falls back to expiration leases (ADR-045 point 7), and the first retry
/// after range 1 serves again comes within this wait.
const HEARTBEAT_RETRY: Duration = Duration::from_millis(500);
/// Period of the look for epoch increments the Raft store asks for (ADR-045 point 4): one
/// Raft tick, so the take-over of a crashed node's epoch leases waits at most this long for
/// its increment (the failover budget of ADR-045 counts it).
const EPOCH_INCREMENT_POLL: Duration = Duration::from_millis(100);

fn refused(what: &str) -> Error {
    Error::new(
        ErrorCode::PreconditionFailed,
        format!("{what} is not available in cluster mode"),
    )
    .with_detail("reason", "cluster_mode")
}

/// Startup check (module docs): what cluster mode refuses at startup.
///
/// # Errors
/// RGN-2009 with `reason = cluster_mode`.
pub fn refuse_unsupported(backup: &BackupSettings, security: &SecuritySettings) -> Result<()> {
    if backup.pitr.enabled {
        return Err(refused(
            "[backup.pitr] log archiving (point-in-time recovery; cluster backup arrives with M13b)",
        ));
    }
    if security.turnkey_admin {
        return Err(refused(
            "security.turnkey_admin (the admin/admin bootstrap account, ADR-036)",
        ));
    }
    Ok(())
}

/// The peer transport (not started) and how the store opens on it.
///
/// # Errors
/// RGN-1001 for an invalid peer list (checked on load already).
pub fn replication(
    cluster: &ClusterSettings,
    raft: &RaftSettings,
    data_dir: &Path,
    liveness: Arc<NodeLiveness>,
) -> Result<(Arc<PeerTransport>, ClusterReplication)> {
    let peers: Vec<Peer> = cluster
        .peer_specs()?
        .into_iter()
        .map(|p| Peer {
            node_id: p.node_id,
            name: p.name,
            address: p.address,
            server_name: p.server_name,
        })
        .collect();
    // A cluster created by init (and a node joining one) starts without a configuration: it
    // comes from the log, whose first entry is the init entry (PD-380).
    let voters = match cluster.bootstrap {
        ClusterBootstrap::Static => std::iter::once(cluster.node_id)
            .chain(peers.iter().map(|p| p.node_id))
            .collect(),
        ClusterBootstrap::Init | ClusterBootstrap::Join => Vec::new(),
    };
    let transport = PeerTransport::new(PeerConfig {
        node_id: cluster.node_id,
        peers,
        snapshot_rate: raft.snapshot_rate,
        staging_dir: data_dir.join(STAGING_DIR),
        staging_threshold: DEFAULT_STAGING_THRESHOLD,
        queue_capacity: DEFAULT_QUEUE_CAPACITY,
        max_clock_offset: Duration::from_millis(cluster.max_clock_offset_ms),
    });
    let replication = ClusterReplication {
        node_id: cluster.node_id,
        voters,
        init: cluster.bootstrap == ClusterBootstrap::Init,
        transport: Arc::clone(&transport) as _,
        log_retention_entries: raft.log_retention_entries,
        max_inflight_bytes: raft.max_inflight_bytes,
        workers: raft.worker_count(),
        wait_limit: Some(PROPOSAL_WAIT_LIMIT),
        lease_duration: Duration::from_millis(raft.lease_duration_ms),
        max_clock_offset: Duration::from_millis(cluster.max_clock_offset_ms),
        // Epoch leases on every range but range 1 (ADR-045).
        liveness: Some(liveness),
    };
    // Refused before the store opens: the holder extends at half the duration and stops one
    // clock offset before the expiration (replication.md §4 "Clocks").
    if raft.lease_duration_ms < 4 * cluster.max_clock_offset_ms {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!(
                "raft.lease_duration_ms = {} is below four times cluster.max_clock_offset_ms                  = {}",
                raft.lease_duration_ms, cluster.max_clock_offset_ms
            ),
        )
        .with_detail("field", "raft.lease_duration_ms"));
    }
    // A zero bound leaves the offset monitor no round trip to accept: it would never measure
    // anything, i.e. it would be off (PD-410).
    if cluster.max_clock_offset_ms == 0 {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "cluster.max_clock_offset_ms = 0 is refused in cluster mode: no clock offset can be \
             measured within a zero bound",
        )
        .with_detail("field", "cluster.max_clock_offset_ms"));
    }
    Ok((transport, replication))
}

/// The addresses worth giving to a client (DEC-067): those of the nodes that are live, are not
/// draining and stay in the cluster.
fn announced_to_clients(
    liveness: &NodeLiveness,
    all: std::collections::BTreeMap<u64, String>,
) -> Vec<String> {
    let serves = |id: &u64| {
        liveness.is_live(*id)
            && liveness.record(*id).is_some_and(|r| {
                !r.draining && r.membership == rustegon_cluster::liveness::NodeMembership::Active
            })
    };
    all.into_iter()
        .filter(|(id, _)| serves(id))
        .map(|(_, address)| address)
        .collect()
}

/// `node.locality` as tiers (FR-MDC-001, PD-770), checked against what the locality record
/// can hold: a value the record cannot say is refused at start, not left unpublished.
///
/// # Errors
/// RGN-1001 with `field = node.locality`.
pub fn declared_locality(text: &str) -> Result<Vec<(String, String)>> {
    // The field is named in the message too: the start-up error prints the message only.
    let refused = |e: String| {
        Error::new(ErrorCode::InvalidArgument, format!("node.locality: {e}"))
            .with_detail("field", "node.locality")
    };
    let tiers = rustegon_cluster::allocator::parse_locality(text).map_err(refused)?;
    rustegon_cluster::locality::LocalityRecord {
        node_id: 0,
        tiers: tiers.clone(),
    }
    .encode()
    .map_err(|e| refused(e.message().to_owned()))?;
    Ok(tiers)
}

/// What the peer transport needs besides the store.
pub struct PeerSecurity<'a> {
    /// The resolved `[tls]` files (the CA file is the cluster CA).
    pub tls: &'a TlsSettings,
    /// The node certificate the client listeners serve (reloaded with them).
    pub cert: Arc<ReloadableCert>,
}

/// How often the deferred intent resolutions of parallel commits are drained (PD-640): an
/// intent left costs its first reader one record lookup, so the drain runs often; an empty
/// queue costs one check.
pub const INTENT_RESOLUTION_INTERVAL: Duration = Duration::from_millis(10);

/// How often the schema lease cache is checked for entries due a re-read (ADR-046 point 3):
/// entries are re-read once 2.5 s old, so they stay valid through a range-1 outage of 7.5 s.
pub const SCHEMA_REFRESH_INTERVAL: Duration = Duration::from_millis(500);

/// The running cluster tasks of a serving period.
pub struct ClusterRuntime {
    tasks: Option<PeerTasks>,
    ticker: JoinHandle<()>,
    bootstrap: Option<JoinHandle<()>>,
    /// The periodic publication of closed timestamps.
    closer: Option<JoinHandle<()>>,
    /// The drain of deferred intent resolutions (PD-640).
    resolver: Option<JoinHandle<()>>,
    /// The re-reads of the schema lease cache (ADR-046).
    schema: Option<JoinHandle<()>>,
    /// The lease balancing rounds.
    balancer: Option<JoinHandle<()>>,
    /// The split queue's passes.
    splitter: Option<JoinHandle<()>>,
    /// The liveness heartbeats.
    heartbeats: Option<JoinHandle<()>>,
    /// The durable job loop (cluster backups, PD-755, PD-757).
    /// The job loops: durable jobs (backups, restores), and XDC streams, whose jobs never end
    /// and must not keep the others waiting (ADR-049 point 2).
    jobs: Vec<JoinHandle<()>>,
    /// The clock offset monitor: completes, with its report, only when this node's clock is out
    /// of bound ([`ClusterRuntime::clock_fault`]).
    monitor: JoinHandle<String>,
    transport: Arc<PeerTransport>,
    clock: Arc<dyn Clock>,
}

impl ClusterRuntime {
    /// Binds the peer listener on `cluster.listen` and starts the transport and the ticker
    /// (module docs). Blocking: called by the startup sequence inside the runtime's context.
    ///
    /// # Errors
    /// The listener that cannot be bound, the cluster CA that cannot be read, a TLS setup the
    /// transport refuses.
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        engine: &EmbeddedDb,
        transport: &Arc<PeerTransport>,
        cluster: &ClusterSettings,
        raft: &RaftSettings,
        security: PeerSecurity<'_>,
        fs: &Arc<dyn FileSystem>,
        clock: &Arc<dyn Clock>,
        rng: &Arc<dyn Rng>,
    ) -> Result<Self> {
        let store = engine
            .raft_store()
            .ok_or_else(|| Error::new(ErrorCode::Internal, "cluster mode without a Raft store"))?;
        let tls_error = |e: &dyn std::fmt::Display| {
            Error::new(ErrorCode::InvalidArgument, format!("peer TLS: {e}"))
        };
        let cluster_ca =
            TrustAnchors::load(fs.as_ref(), &security.tls.ca_file).map_err(|e| tls_error(&e))?;
        let address = cluster.listen_addr()?;
        let env_fs = Arc::clone(fs);
        let (env_clock, env_rng) = (Arc::clone(clock), Arc::clone(rng));
        let context = TlsContext::new(Arc::clone(clock), security.tls.min_version);
        let tasks = tokio::runtime::Handle::current().block_on(async move {
            let listener = TokioNetwork.bind(address).await.map_err(|e| {
                Error::new(
                    ErrorCode::Internal,
                    format!("cannot bind the peer listener {address}: {e}"),
                )
            })?;
            transport
                .start(PeerEnv {
                    store: Arc::clone(store),
                    tls: context,
                    cert: security.cert,
                    cluster_ca,
                    listener,
                    network: Arc::new(TokioNetwork),
                    clock: env_clock,
                    fs: env_fs,
                    rng: env_rng,
                })
                .await
                .map_err(|e| Error::new(ErrorCode::Internal, format!("peer transport: {e}")))
        })?;
        let ticker = tokio::spawn(rustegon_cluster::raft_replica::run_ticker(
            Arc::clone(store),
            Arc::clone(clock),
            Duration::from_millis(raft.tick_interval_ms),
        ));
        // Always on in cluster mode: no setting turns it off (consistency.md §6, PD-410).
        let monitor = tokio::spawn(run_offset_monitor(
            Arc::clone(transport),
            Arc::clone(store),
            Arc::clone(clock),
            MONITOR_INTERVAL,
        ));
        tracing::info!(
            node_id = cluster.node_id,
            peer = %address,
            peers = cluster.peers.len(),
            "cluster mode: peer transport, Raft ticker and clock offset monitor started"
        );
        Ok(Self {
            tasks: Some(tasks),
            ticker,
            bootstrap: None,
            closer: None,
            resolver: None,
            schema: None,
            balancer: None,
            splitter: None,
            heartbeats: None,
            jobs: Vec::new(),
            monitor,
            transport: Arc::clone(transport),
            clock: Arc::clone(clock),
        })
    }

    /// Serves the forwarding tunnels peers open to this node with `server` (module docs,
    /// "Forwarding"): until this is called they are refused.
    pub fn serve_forwarded(&self, server: ForwardedServer) {
        self.transport
            .set_tunnel_acceptor(Arc::new(move |peer, tunnel| {
                let server = server.clone();
                tracing::debug!(peer, "forwarding tunnel opened");
                tokio::spawn(async move { server.serve(Box::new(tunnel)).await });
            }));
    }

    /// The route of forwarded calls on `engine`'s store (module docs, "Forwarding").
    ///
    /// # Errors
    /// RGN-5001 outside cluster mode.
    pub fn route(&self, engine: &EmbeddedDb, node_id: u64) -> Result<Arc<RangeRoute>> {
        let store = engine
            .raft_store()
            .ok_or_else(|| Error::new(ErrorCode::Internal, "cluster mode without a Raft store"))?;
        // Meta1 is cluster data of range 1 (PD-540 (d), PD-620): read from this node's replica
        // of range 1 when it has one, from range 1's leaseholder otherwise and for the
        // refresh after a mismatch (distributed-architecture.md §3).
        let meta: Arc<dyn MetaReader> = engine
            .meta1()
            .ok_or_else(|| Error::new(ErrorCode::Internal, "cluster mode without a Raft store"))?;
        Ok(Arc::new(RangeRoute {
            store: Arc::clone(store),
            transport: Arc::clone(&self.transport),
            node_id,
            cache: RangeCache::new(meta, ROUTE_CACHE_ENTRIES),
            hint: std::sync::Mutex::new(None),
        }))
    }

    /// Starts this node's lease balancing (FR-MM-002, AC-MM-003, PD-520;
    /// `rustegon_cluster::lease_balance`) and drain (FR-OPS-005, AC-OPS-005, PD-701;
    /// `rustegon_engine::embedded::drain`): every [`LEASE_BALANCE_INTERVAL`], when this node's
    /// liveness record says draining or decommissioning, every lease it holds starts moving to
    /// a ready voter that is not draining (and a decommissioning node with nothing left marks
    /// itself decommissioned) and `readiness` turns `draining` (503) until the drain ends;
    /// otherwise at most one lease moves to a ready voter holding at least two fewer, never to
    /// a draining or decommissioning node, nor to one whose disk is short of space or slow
    /// (ADR-054, ADR-055): such a node hands all of its leases over.
    // One round per loop turn, top to bottom; its steps share the published state.
    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    pub fn spawn_lease_balancer(
        &mut self,
        engine: Arc<EmbeddedDb>,
        liveness: Arc<NodeLiveness>,
        readiness: Arc<rustegon_server::health::Readiness>,
        locality: Vec<(String, String)>,
        advertised: Option<String>,
        addresses: rustegon_server::services::ClientAddresses,
        mut slow_disk: SlowDisk,
        metrics: Arc<ServerMetrics>,
    ) -> Result<()> {
        let store =
            Arc::clone(engine.raft_store().ok_or_else(|| {
                Error::new(ErrorCode::Internal, "cluster mode without a Raft store")
            })?);
        let node_id = liveness.node_id();
        let clock = Arc::clone(&self.clock);
        let seen: Arc<std::sync::Mutex<Seen>> = Arc::default();
        // Three loops, each at its own pace: what a node with a slow disk writes takes long, and
        // neither the verdict on the disk nor the handover of a node short of space may wait
        // for it (ADR-055). A slow node hands over only once its record says so (PD-817): the
        // nodes it hands its leases to, slow themselves perhaps, then know not to hand them
        // back, and no lease goes round.
        let told_slow = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let judge = {
            let (clock, metrics) = (Arc::clone(&clock), Arc::clone(&metrics));
            async move {
                loop {
                    clock.sleep(LEASE_BALANCE_INTERVAL).await;
                    metrics.set_slow_disk(slow_disk.look(clock.monotonic()));
                }
            }
        };
        let leases = {
            let (clock, engine, liveness, metrics, seen, told_slow) = (
                Arc::clone(&clock),
                Arc::clone(&engine),
                Arc::clone(&liveness),
                Arc::clone(&metrics),
                Arc::clone(&seen),
                Arc::clone(&told_slow),
            );
            async move {
                loop {
                    clock.sleep(LEASE_BALANCE_INTERVAL).await;
                    let is_short = engine.disk_space() != DiskSpace::Enough;
                    let is_slow =
                        metrics.slow_disk() && told_slow.load(std::sync::atomic::Ordering::Relaxed);
                    let (known, unfit) = seen
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone();
                    let round = {
                        let (store, engine, liveness, readiness, known, unfit) = (
                            Arc::clone(&store),
                            Arc::clone(&engine),
                            Arc::clone(&liveness),
                            Arc::clone(&readiness),
                            known,
                            unfit,
                        );
                        // It takes worker locks, proposes and may write the liveness record: off the
                        // executor.
                        tokio::task::spawn_blocking(move || {
                            let drain = engine.drain_step(&liveness);
                            // Readiness 503 `draining` while the drain lasts (AC-OPS-003): load
                            // balancers stop sending new clients here; an undrain or a restart ends it.
                            readiness.set_cluster_draining(drain.is_some());
                            if let Some(drain) = drain {
                                if let Err(e) = engine.decommission_step(&liveness, drain.held) {
                                    tracing::debug!(error = %e, "decommission step");
                                }
                                return (drain.started.first().copied(), Some(drain));
                            }
                            let mut excluded = EmbeddedDb::lease_excluded(&liveness);
                            if is_short || is_slow {
                                // Every lease goes to a voter with a fit disk (ADR-054 point 3, ADR-055
                                // point 3); without one it stays (short of space, its writes are
                                // refused). Readiness is untouched: the node serves reads.
                                excluded.extend(engine.nodes_with_unfit_disk());
                                let (started, _) = store.drain_leases(node_id, &excluded);
                                return (started.first().copied(), None);
                            }
                            excluded.extend(unfit.iter());
                            (store.balance_leases_with(node_id, &excluded, &known), None)
                        })
                    };
                    match round.await {
                        Ok((_, Some(drain))) => {
                            for (range_id, to) in &drain.started {
                                tracing::info!(range_id, to, "drain: lease transfer started");
                            }
                            if drain.held > 0 {
                                tracing::debug!(held = drain.held, "drain: leases still held");
                            }
                        }
                        Ok((Some((range_id, to)), None)) => {
                            tracing::info!(range_id, to, "lease balancing: transfer started");
                        }
                        Ok((None, None)) => {}
                        Err(e) => tracing::error!(error = %e, "lease balancing task failed"),
                    }
                }
            }
        };
        let records = async move {
            // This node's last published counts and when (PD-749).
            let mut published: Option<((u32, u32), Duration)> = None;
            // What this node said of its disk (ADR-054, ADR-055).
            let mut said: [Option<bool>; 2] = [None; 2];
            // This node's locality record (PD-770): written once, tried every round until then.
            let locality = Arc::new(locality);
            let mut declared = false;
            // The address it announces to clients (DEC-067), written likewise.
            let advertised: Arc<str> = advertised.unwrap_or_default().into();
            let mut announced = false;
            loop {
                clock.sleep(LEASE_BALANCE_INTERVAL).await;
                let is_short = engine.disk_space() != DiskSpace::Enough;
                let is_slow = metrics.slow_disk();
                if !declared {
                    let (engine, locality) = (Arc::clone(&engine), Arc::clone(&locality));
                    let done = tokio::task::spawn_blocking(move || {
                        engine.publish_locality(node_id, &locality)
                    })
                    .await;
                    match done {
                        Ok(Ok(())) => declared = true,
                        Ok(Err(e)) => tracing::debug!(error = %e, "locality record not written"),
                        Err(e) => tracing::error!(error = %e, "locality task failed"),
                    }
                }
                if !announced {
                    let (engine, address) = (Arc::clone(&engine), Arc::clone(&advertised));
                    let written = tokio::task::spawn_blocking(move || {
                        engine.publish_advertised(node_id, &address)
                    });
                    match written.await {
                        Ok(Ok(())) => announced = true,
                        Ok(Err(e)) => tracing::debug!(error = %e, "advertised address not written"),
                        Err(e) => tracing::error!(error = %e, "advertised address task failed"),
                    }
                }
                let states = [
                    (DiskState::ShortOfSpace, is_short),
                    (DiskState::Slow, is_slow),
                ];
                for ((state, set), said) in states.into_iter().zip(&mut said) {
                    if *said == Some(set) {
                        continue;
                    }
                    let engine = Arc::clone(&engine);
                    let written = tokio::task::spawn_blocking(move || {
                        engine.publish_disk_state(node_id, state, set)
                    });
                    match written.await {
                        Ok(Ok(())) => *said = Some(set),
                        Ok(Err(e)) => tracing::debug!(error = %e, "disk state record not written"),
                        Err(e) => tracing::error!(error = %e, "disk state task failed"),
                    }
                }
                told_slow.store(said[1] == Some(true), std::sync::atomic::Ordering::Relaxed);
                let now = clock.monotonic();
                let due =
                    published.is_none_or(|(_, at)| now.saturating_sub(at) >= CAPACITY_INTERVAL);
                if due {
                    let (engine, liveness, addresses) = (
                        Arc::clone(&engine),
                        Arc::clone(&liveness),
                        addresses.clone(),
                    );
                    let last = published.map(|(counts, at)| (counts, now.saturating_sub(at)));
                    let written = tokio::task::spawn_blocking(move || {
                        // Range 1 unavailable: the list stays as it was.
                        if let Ok(all) = engine.advertised() {
                            addresses.set(announced_to_clients(&liveness, all));
                        }
                        let read: std::collections::BTreeMap<u64, usize> = engine
                            .capacities()
                            .into_iter()
                            .map(|(n, c)| (n, usize::try_from(c.leases).unwrap_or(usize::MAX)))
                            .collect();
                        let read = (read, engine.nodes_with_unfit_disk());
                        let counts = engine.own_capacity();
                        // Unchanged counts are written again only every CAPACITY_REFRESH.
                        if last.is_some_and(|(c, age)| c == counts && age < CAPACITY_REFRESH) {
                            return (read, Ok(None));
                        }
                        (read, engine.publish_capacity(node_id).map(Some))
                    })
                    .await;
                    match written {
                        Ok((read, outcome)) => {
                            *seen
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                (Arc::new(read.0), Arc::new(read.1));
                            match outcome {
                                Ok(Some(counts)) => published = Some((counts, now)),
                                Ok(None) => {}
                                Err(e) => {
                                    tracing::debug!(error = %e, "capacity record not written");
                                }
                            }
                        }
                        Err(e) => tracing::error!(error = %e, "capacity task failed"),
                    }
                }
            }
        };
        // One task: aborting it stops the loops.
        self.balancer = Some(tokio::spawn(async move {
            tokio::join!(judge, leases, records);
        }));
        Ok(())
    }

    /// Starts this node's split queue (FR-SHD-001, AC-SHD-002, PD-570…PD-574;
    /// `rustegon_engine::embedded::splits`): every `interval`, at most one split of a range
    /// whose lease this node holds, requested (`ALTER COLLECTION … SPLIT AT`) or due by size
    /// or load; then, with `allocator`, the allocator's pass (FR-SHD-003, FR-REP-002,
    /// PD-672…PD-674; `rustegon_engine::embedded::allocator`): at most one replica change of a
    /// range this node leases, and replica GC (PD-700) of this node's stale replicas. All in
    /// one task, one after the other, so that a replica change never races a merge this node
    /// prepares (a merge needs both ranges on the same replicas).
    pub fn spawn_split_queue(
        &mut self,
        engine: Arc<EmbeddedDb>,
        interval: Duration,
        options: rustegon_cluster::split_queue::QueueOptions,
        allocator: Option<AllocatorSetup>,
    ) {
        let allocator = allocator.map(Arc::new);
        let clock = Arc::clone(&self.clock);
        let tracker = Arc::new(std::sync::Mutex::new(
            rustegon_cluster::split_queue::Tracker::default(),
        ));
        let options = Arc::new(options);
        self.splitter = Some(tokio::spawn(async move {
            loop {
                clock.sleep(interval).await;
                let (engine, tracker, options, allocator) = (
                    Arc::clone(&engine),
                    Arc::clone(&tracker),
                    Arc::clone(&options),
                    allocator.clone(),
                );
                // It reads the engine, runs transactions and waits for proposals: off the
                // executor.
                let pass = tokio::task::spawn_blocking(move || {
                    let mut tracker = tracker
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let split = engine.run_split_queue(&mut tracker, &options);
                    let moved = allocator.map(|a| engine.run_allocator(&a.run()));
                    // Replica GC (PD-700) where replicas move: the same task, after the
                    // allocator, so this node's own changes are applied before it judges.
                    if moved.is_some() {
                        let _ = engine.run_replica_gc();
                    }
                    (split, moved)
                })
                .await;
                match pass {
                    Ok((split, moved)) => {
                        // Lease moves, elections: the next pass tries again.
                        if let Err(e) = split {
                            tracing::debug!(error = %e, "split queue pass");
                        }
                        match moved {
                            Some(Ok(Some(done))) => tracing::info!(
                                range_id = done.range_id,
                                decision = ?done.decision,
                                "allocator: replicas changed"
                            ),
                            Some(Err(e)) => tracing::debug!(error = %e, "allocator pass"),
                            _ => {}
                        }
                    }
                    Err(e) => tracing::error!(error = %e, "split queue task failed"),
                }
            }
        }));
    }

    /// Starts this node's liveness heartbeats (module docs, "Liveness"; FR-REP-002, PD-631):
    /// one heartbeat every `heartbeat_interval` from the start of the previous one (PD-684 (b)),
    /// each bounded by that interval, followed by a
    /// read of every record into `liveness`; a heartbeat that failed (no leaseholder for range
    /// 1 during a failover, a lost epoch) is tried again after [`HEARTBEAT_RETRY`], well within
    /// the 3 s expiry (DEC-038).
    pub fn spawn_liveness(&mut self, engine: Arc<EmbeddedDb>, liveness: Arc<NodeLiveness>) {
        let clock = Arc::clone(&self.clock);
        let interval = liveness.options().heartbeat_interval;
        let increments = Self::epoch_increments(
            Arc::clone(&engine),
            Arc::clone(&liveness),
            Arc::clone(&clock),
        );
        let heartbeats = async move {
            loop {
                let started = clock.monotonic();
                let (engine, view, round_clock) = (
                    Arc::clone(&engine),
                    Arc::clone(&liveness),
                    Arc::clone(&clock),
                );
                // Transactions waiting for proposals: off the executor.
                let round = tokio::task::spawn_blocking(move || {
                    let deadline = Some(round_clock.monotonic() + interval);
                    rustegon_engine::with_deadline(deadline, || {
                        let held = view.held_epoch();
                        let record = engine.liveness_heartbeat(&view)?;
                        if held != Some(record.epoch) {
                            tracing::info!(epoch = record.epoch, "liveness: new incarnation");
                        }
                        if let Err(e) = engine.liveness_refresh(&view) {
                            tracing::debug!(error = %e, "liveness records not read");
                        }
                        Ok::<_, Error>(())
                    })
                })
                .await;
                let wait = match round {
                    // PD-684 (b): the next heartbeat is due one interval after this one was
                    // evaluated (its expiration counts from then), not after its commit: a slow
                    // commit must not eat into the margin under which epoch leases fall back.
                    Ok(Ok(())) => {
                        interval.saturating_sub(clock.monotonic().saturating_sub(started))
                    }
                    Ok(Err(e)) => {
                        let reason = e.details().get("reason").map(String::as_str);
                        if reason == Some("liveness_epoch_changed") {
                            tracing::warn!(error = %e, "liveness: this node's epoch was incremented");
                        } else if reason == Some("decommissioned") {
                            // PD-701: a decommissioned node does not rejoin; it gets no epoch
                            // and serves no epoch lease. Stop it and remove it from range 1's
                            // configuration (`DELETE /cluster/members/{id}`).
                            tracing::error!(error = %e, "liveness: this node is decommissioned and cannot rejoin the cluster");
                        } else {
                            tracing::debug!(code = %e.code(), error = %e, "liveness heartbeat failed");
                        }
                        HEARTBEAT_RETRY
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "liveness task failed");
                        HEARTBEAT_RETRY
                    }
                };
                clock.sleep(wait).await;
            }
        };
        // One task: aborting it stops both loops.
        self.heartbeats = Some(tokio::spawn(async move {
            tokio::join!(heartbeats, increments);
        }));
    }

    /// The loop that runs the epoch increments the Raft store asks for (ADR-045 point 4):
    /// each is one `increment_epoch` transaction in range 1, which commits only if the record
    /// still has the expected epoch and expired by this node's clock (PD-631); the new record
    /// goes into the view, and the store takes the lease over at its next tick. A refused
    /// increment (the node heartbeated meanwhile, or someone else incremented) refreshes the
    /// view instead.
    async fn epoch_increments(
        engine: Arc<EmbeddedDb>,
        liveness: Arc<NodeLiveness>,
        clock: Arc<dyn Clock>,
    ) {
        let Some(store) = engine.raft_store().cloned() else {
            return;
        };
        loop {
            clock.sleep(EPOCH_INCREMENT_POLL).await;
            let wanted = store.take_epoch_increments();
            if wanted.is_empty() {
                continue;
            }
            let (engine, view, round_clock) = (
                Arc::clone(&engine),
                Arc::clone(&liveness),
                Arc::clone(&clock),
            );
            // Transactions waiting for proposals: off the executor.
            let round = tokio::task::spawn_blocking(move || {
                let deadline = Some(round_clock.monotonic() + HEARTBEAT_RETRY);
                rustegon_engine::with_deadline(deadline, || {
                    for (node, epoch) in wanted {
                        match engine.liveness_increment_epoch(&view, node, epoch) {
                            Ok(record) => tracing::info!(
                                node,
                                epoch = record.epoch,
                                "liveness: epoch incremented to take its leases over"
                            ),
                            Err(e) => {
                                tracing::debug!(node, epoch, error = %e, "epoch not incremented");
                                if let Err(e) = engine.liveness_refresh(&view) {
                                    tracing::debug!(error = %e, "liveness records not read");
                                }
                            }
                        }
                    }
                });
            })
            .await;
            if let Err(e) = round {
                tracing::error!(error = %e, "epoch increment task failed");
            }
        }
    }

    /// Completes when the clock offset monitor found this node's clock out of bound, after it
    /// fenced the store (no lease read or proposal is served from then on), with the report: the
    /// reason of the fatal shutdown that follows (`node::serve`). A monitor that failed is just
    /// as fatal: the node would run unchecked.
    pub async fn clock_fault(&mut self) -> String {
        match (&mut self.monitor).await {
            Ok(report) => report,
            Err(e) => format!("the clock offset monitor failed: {e}"),
        }
    }

    /// The monitor's fresh measurements, for `/metrics`.
    #[must_use]
    pub fn clock_offsets(&self) -> ClockOffsets {
        let (transport, clock) = (Arc::clone(&self.transport), Arc::clone(&self.clock));
        Arc::new(move || {
            #[allow(clippy::cast_precision_loss)] // Nanoseconds to seconds for a gauge.
            let seconds = |ns: f64| ns / 1e9;
            transport
                .clock_monitor()
                .samples(clock.monotonic())
                .into_iter()
                .map(|(peer, s)| PeerClock {
                    peer,
                    #[allow(clippy::cast_precision_loss)]
                    offset_seconds: seconds(s.offset_ns as f64),
                    #[allow(clippy::cast_precision_loss)]
                    rtt_seconds: seconds(s.rtt_ns as f64),
                })
                .collect()
        })
    }

    /// Starts the periodic publication of the range's closed timestamp (replication.md §5,
    /// `closed_ts.publish_interval_ms`): every `interval`, the node that holds the lease
    /// publishes one; the others do nothing.
    pub fn spawn_closed_timestamps(
        &mut self,
        engine: Arc<EmbeddedDb>,
        clock: Arc<dyn Clock>,
        interval: Duration,
    ) {
        self.closer = Some(tokio::spawn(async move {
            loop {
                let engine = Arc::clone(&engine);
                // It takes the range latch and waits for a log entry: off the executor.
                match tokio::task::spawn_blocking(move || engine.publish_closed_timestamp()).await {
                    Ok(Ok(_)) => {}
                    // The lease or the leadership moved meanwhile, or no quorum: next round.
                    Ok(Err(e)) => {
                        tracing::debug!(code = %e.code(), error = %e, "closed timestamp not published");
                    }
                    Err(e) => tracing::error!(error = %e, "closed timestamp task failed"),
                }
                clock.sleep(interval).await;
            }
        }));
    }

    /// Starts the drain of the intent resolutions this node's parallel commits deferred past
    /// their acknowledgement (transaction-management.md §13.7, PD-640): every
    /// [`INTENT_RESOLUTION_INTERVAL`], the queued resolutions run on the blocking pool. Until
    /// they do, readers resolve those intents through the `COMMITTED` record.
    pub fn spawn_intent_resolver(&mut self, engine: Arc<EmbeddedDb>, clock: Arc<dyn Clock>) {
        self.resolver = Some(tokio::spawn(async move {
            loop {
                if engine.deferred_intent_resolutions() > 0 {
                    let engine = Arc::clone(&engine);
                    match tokio::task::spawn_blocking(move || engine.resolve_deferred_intents())
                        .await
                    {
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) => {
                            tracing::debug!(code = %e.code(), error = %e, "deferred intent resolution");
                        }
                        Err(e) => tracing::error!(error = %e, "intent resolution task failed"),
                    }
                }
                clock.sleep(INTENT_RESOLUTION_INTERVAL).await;
            }
        }));
    }

    /// Starts this node's durable job loop (PD-755): every [`JOB_POLL_INTERVAL`] it claims a
    /// job one of `handlers` runs (a pending one, or one whose lease expired: adoption) and
    /// runs it to its end on the blocking pool. Stopping the loop does not interrupt a job
    /// already running; one cut off by a stop is adopted after its lease (30 s).
    pub fn spawn_jobs(
        &mut self,
        engine: Arc<EmbeddedDb>,
        node_id: u64,
        handlers: Vec<Arc<dyn rustegon_jobs::JobHandler>>,
        clock: Arc<dyn Clock>,
    ) {
        let jobs = Arc::new(rustegon_jobs::Jobs::new(
            rustegon_backup::job_store::EngineJobStore(engine),
        ));
        let handlers: Vec<Arc<dyn rustegon_jobs::JobHandler>> = handlers
            .into_iter()
            .map(|h| Arc::new(LoggedJob(h)) as Arc<dyn rustegon_jobs::JobHandler>)
            .collect();
        self.jobs.push(tokio::spawn(async move {
            loop {
                clock.sleep(JOB_POLL_INTERVAL).await;
                let (jobs, handlers, now) =
                    (Arc::clone(&jobs), handlers.clone(), Arc::clone(&clock));
                let step = tokio::task::spawn_blocking(move || {
                    let refs: Vec<&dyn rustegon_jobs::JobHandler> =
                        handlers.iter().map(AsRef::as_ref).collect();
                    let now_ms = || {
                        now.wall()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
                    };
                    rustegon_jobs::run_once(&jobs, node_id, &refs, &now_ms)
                })
                .await;
                match step {
                    Ok(Ok(Some((id, state)))) => {
                        tracing::info!(job = %rustegon_jobs::hex(&id), ?state, "job run");
                    }
                    Ok(Ok(None)) => {}
                    Ok(Err(e)) => tracing::debug!(code = %e.code(), error = %e, "job loop"),
                    Err(e) => tracing::error!(error = %e, "job task failed"),
                }
            }
        }));
    }

    /// Starts the re-reads of the schema lease cache (ADR-046 point 3): every
    /// [`SCHEMA_REFRESH_INTERVAL`], the entries due are read again on the blocking pool. A
    /// failed round (range 1 without a leaseholder) leaves them valid until their deadlines.
    pub fn spawn_schema_refresh(&mut self, engine: Arc<EmbeddedDb>, clock: Arc<dyn Clock>) {
        self.schema = Some(tokio::spawn(async move {
            loop {
                let engine = Arc::clone(&engine);
                match tokio::task::spawn_blocking(move || engine.refresh_schema_leases()).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => {
                        tracing::debug!(code = %e.code(), error = %e, "schema leases not refreshed");
                    }
                    Err(e) => tracing::error!(error = %e, "schema lease refresh task failed"),
                }
                clock.sleep(SCHEMA_REFRESH_INTERVAL).await;
            }
        }));
    }

    /// Starts the background bootstrap of the first administrator (module docs): `bootstrap`
    /// is the single-node bootstrap step, run on the leader once the store has no user.
    pub fn spawn_bootstrap(
        &mut self,
        engine: Arc<EmbeddedDb>,
        security: Arc<Security>,
        clock: Arc<dyn Clock>,
        bootstrap: impl Fn(&Security, &EmbeddedDb) -> Result<()> + Send + Sync + 'static,
    ) {
        let bootstrap = Arc::new(bootstrap);
        self.bootstrap = Some(tokio::spawn(async move {
            loop {
                let (engine, security, bootstrap) = (
                    Arc::clone(&engine),
                    Arc::clone(&security),
                    Arc::clone(&bootstrap),
                );
                let step = tokio::task::spawn_blocking(move || -> Result<bool> {
                    if engine.system_transaction(|h| {
                        is_bootstrapped(&EngineTxn(h)).map_err(Error::from)
                    })? {
                        return Ok(true);
                    }
                    let leads = engine.raft_store().is_some_and(|s| s.serves(RANGE_ID));
                    if !leads {
                        return Ok(false);
                    }
                    bootstrap(&security, &engine)?;
                    Ok(true)
                })
                .await;
                match step {
                    Ok(Ok(true)) => {
                        tracing::info!("cluster mode: the first administrator exists");
                        return;
                    }
                    Ok(Ok(false)) => {}
                    // Lost the leadership meanwhile, or no quorum: try again.
                    Ok(Err(e)) => {
                        tracing::debug!(code = %e.code(), error = %e, "cluster bootstrap step failed; retrying");
                    }
                    Err(e) => tracing::error!(error = %e, "cluster bootstrap task failed"),
                }
                clock.sleep(BOOTSTRAP_POLL).await;
            }
        }));
    }

    /// Stops the bootstrap task, the ticker and the transport (module docs).
    pub fn stop(mut self) {
        if let Some(b) = self.bootstrap.take() {
            b.abort();
        }
        if let Some(c) = self.closer.take() {
            c.abort();
        }
        if let Some(r) = self.resolver.take() {
            r.abort();
        }
        if let Some(s) = self.schema.take() {
            s.abort();
        }
        if let Some(b) = self.balancer.take() {
            b.abort();
        }
        if let Some(s) = self.splitter.take() {
            s.abort();
        }
        if let Some(h) = self.heartbeats.take() {
            h.abort();
        }
        for j in self.jobs.drain(..) {
            j.abort();
        }
        self.ticker.abort();
        self.monitor.abort();
        // Dropping the tasks aborts them and closes every peer connection.
        self.tasks.take();
        tracing::info!("cluster mode: peer transport and Raft ticker stopped");
    }
}

impl Drop for ClusterRuntime {
    fn drop(&mut self) {
        // A start that failed after this point, or a stop that was skipped: no task outlives
        // the serving period.
        if let Some(b) = self.bootstrap.take() {
            b.abort();
        }
        if let Some(c) = self.closer.take() {
            c.abort();
        }
        if let Some(r) = self.resolver.take() {
            r.abort();
        }
        if let Some(s) = self.schema.take() {
            s.abort();
        }
        if let Some(b) = self.balancer.take() {
            b.abort();
        }
        if let Some(s) = self.splitter.take() {
            s.abort();
        }
        if let Some(h) = self.heartbeats.take() {
            h.abort();
        }
        for j in self.jobs.drain(..) {
            j.abort();
        }
        self.ticker.abort();
        self.monitor.abort();
    }
}

/// The key a forwarded call is routed by (PD-522): the start of the system keyspace (`0x02`).
/// A call is forwarded whole (PD-480), and every data-plane call reads the system keyspace
/// (session, catalog) besides its user keys, so the node that runs it must serve the range
/// holding that keyspace; with the store unsplit (PD-345) that range holds every user key too.
/// Routing each key to its own leaseholder needs the gateway-side coordinator sending KV
/// batches (M6, the router of `rustegon-txn`).
pub const ROUTING_KEY: &[u8] = &[0x02];

/// Forwarded calls go to the leaseholder of the range holding [`ROUTING_KEY`] (FR-MM-001,
/// PD-480, PD-522; distributed-architecture.md §3): the range from the range cache over this
/// node's meta1 entries, its leaseholder from the lease this node's replica applied
/// (`RaftStore::leaseholder`) and the Raft leader it knows (the leader when they differ, see
/// `place`), else the last `leader` hint a refusal gave. While this node leads the range without
/// a lease in force, or knows of no other node, the place is unsettled: the call waits (PD-828).
///
/// **Invalidation** ([`ForwardRoute::refused`]): `RGN-3003` (`RangeKeyMismatch`) from the target
/// drops the cached descriptor, so the next call reads meta1 again; `RGN-3001` replaces the hint
/// by the `leader` it names, or clears it. The lease is replicated state, so a gateway whose
/// replica is behind names a holder at most one transfer old; that holder refuses with the next
/// one (one hop, never a wrong answer: serving is checked where the call runs).
pub struct RangeRoute {
    store: Arc<rustegon_cluster::raft_replica::RaftStore>,
    transport: Arc<PeerTransport>,
    node_id: u64,
    cache: RangeCache,
    /// `(range id, node)` named by the last `RGN-3001` refusal of a forwarded call.
    hint: std::sync::Mutex<Option<(u64, u64)>>,
}

/// Entries of a gateway's range cache in `rustegond`: one range today, so a small bound.
const ROUTE_CACHE_ENTRIES: usize = 1024;

impl RangeRoute {
    fn hint(&self) -> std::sync::MutexGuard<'_, Option<(u64, u64)>> {
        self.hint
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The range forwarded calls are routed to now (cache, then meta1).
    fn range(&self) -> Option<u64> {
        match self.cache.range_for(ROUTING_KEY) {
            Ok(d) => Some(d.range_id),
            Err(e) => {
                tracing::debug!(error = %e, "no range for the routing key");
                None
            }
        }
    }
}

impl ForwardRoute for RangeRoute {
    fn place(&self) -> Place {
        // Several ranges (split at runtime, PD-570): every call runs where it arrives, its
        // coordinator routing each key to its range's leaseholder (PD-555).
        if self.store.descriptors().len() > 1 {
            return Place::Here;
        }
        let Some(range) = self.range() else {
            return Place::Here;
        };
        if self.store.serves(range) {
            return Place::Here;
        }
        let leader = self.store.leader(range);
        // Only the leader acquires the lease, so the holder this replica still knows (a dead
        // node, until its lease runs out) is not the one to ask.
        if leader == Some(self.node_id) {
            return Place::Unsettled;
        }
        let hint = (*self.hint()).filter(|(r, _)| *r == range).map(|(_, n)| n);
        let holder = self.store.leaseholder(range).filter(|n| *n != self.node_id);
        // The lease follows the leadership (a transfer moves both, and only a leader acquires
        // a lease), and this replica learns of a new leader by heartbeats before it applies the
        // lease entry that leader commits. So when the two differ the leader is the fresher
        // guess: it serves already or will once its lease entry applies. The lease decides
        // when no leader is known (an election in progress) and the refusal hint comes last.
        leader
            .or(holder)
            .or(hint.filter(|n| *n != self.node_id))
            .map_or(Place::Unsettled, Place::Node)
    }

    fn connect(&self, node: u64) -> std::io::Result<Box<dyn Connection>> {
        Ok(Box::new(self.transport.open_tunnel(node)?))
    }

    fn refused(&self, node: u64, code: u32, details: &HashMap<String, String>) {
        let is = |c: ErrorCode| code == u32::from(c.code());
        if is(ErrorCode::RangeKeyMismatch) {
            // `RangeKeyMismatch` may name the generation the target knows; without one the
            // entry is dropped whatever its generation.
            let generation = details.get("generation").and_then(|g| g.parse().ok());
            self.cache.invalidate(ROUTING_KEY, generation);
            tracing::debug!(node, "forwarding: stale range descriptor dropped");
        } else if is(ErrorCode::NotLeaseholder) {
            let next = details
                .get("leader")
                .and_then(|l| l.parse::<u64>().ok())
                .filter(|l| *l != node);
            let range = self.cache.cached(ROUTING_KEY).map(|d| d.range_id);
            *self.hint() = range.zip(next);
            tracing::debug!(
                node,
                ?next,
                "forwarding: the target no longer holds the lease"
            );
        }
    }
}

/// Period of a node's lease balancing round (FR-MM-002, PD-520): at most one lease leaves the
/// node per round, so a node holding every lease of `r` ranges spreads them in about
/// `2r/3` seconds on three nodes, and a transfer's short unavailability (the new holder
/// leads and applies its first entry) never piles up.
pub const LEASE_BALANCE_INTERVAL: Duration = Duration::from_secs(1);

/// How often a node checks whether its capacity record (PD-749) needs writing.
pub const CAPACITY_INTERVAL: Duration = Duration::from_secs(5);

/// An unchanged capacity record is written again this often (a node restarted elsewhere, a
/// write lost to a range-1 failover).
pub const CAPACITY_REFRESH: Duration = Duration::from_secs(30);

/// Longest wait of a membership change for its outcome (PD-380); past it the call answers
/// RGN-3002 and the operator calls again (the changes are idempotent).
const MEMBERSHIP_WAIT: Duration = Duration::from_secs(30);
/// Period of the membership change's look at the configuration.
const MEMBERSHIP_POLL: Duration = Duration::from_millis(50);
/// A proposal not in force after this long is proposed again: a leader that lost its quorum
/// accepts proposals the next leader discards, and raft-rs turns a change proposed while
/// another is pending into an empty entry (replication.md §2).
const PROPOSE_AGAIN: Duration = Duration::from_secs(1);
/// A learner is promoted once its log is within this many entries of the leader's applied
/// index: a promotion of a voter far behind would leave the group short of a quorum until it
/// caught up.
const CAUGHT_UP_ENTRIES: u64 = 16;

/// The cluster membership API of this node (PD-380; replication.md §2 "Cluster init and
/// join"): the configuration of the store's range as this node applied it, and the changes,
/// proposed on the leader one step at a time (adding or promoting a single voter keeps every
/// quorum of the old configuration intersecting every quorum of the new one, so no joint
/// consensus is needed).
pub struct MembershipControl {
    store: Arc<rustegon_cluster::raft_replica::RaftStore>,
    node_id: u64,
    listen: String,
    peers: Vec<Peer>,
    clock: Arc<dyn Clock>,
    liveness: Arc<NodeLiveness>,
    /// For the liveness record changes of drain and decommission (PD-701), and the nodes'
    /// declared localities.
    engine: Option<Arc<EmbeddedDb>>,
    /// `cluster.localities`: overrides a node's declared locality, as in the allocator.
    localities: std::collections::BTreeMap<u64, Vec<(String, String)>>,
}

impl MembershipControl {
    /// Drain and decommission write the liveness records through `engine` (PD-701).
    #[must_use]
    pub fn with_engine(mut self, engine: Arc<EmbeddedDb>) -> Self {
        self.engine = Some(engine);
        self
    }

    /// The API over `engine`'s Raft store, for this node and its peer list.
    ///
    /// # Errors
    /// RGN-5001 outside cluster mode; RGN-1001 for an invalid peer list.
    pub fn new(
        engine: &EmbeddedDb,
        cluster: &ClusterSettings,
        clock: Arc<dyn Clock>,
        liveness: Arc<NodeLiveness>,
    ) -> Result<Self> {
        let store = engine
            .raft_store()
            .ok_or_else(|| Error::new(ErrorCode::Internal, "cluster mode without a Raft store"))?;
        Ok(Self {
            store: Arc::clone(store),
            node_id: cluster.node_id,
            listen: cluster.listen.clone(),
            peers: cluster
                .peer_specs()?
                .into_iter()
                .map(|p| Peer {
                    node_id: p.node_id,
                    name: p.name,
                    address: p.address,
                    server_name: p.server_name,
                })
                .collect(),
            clock,
            liveness,
            engine: None,
            localities: cluster
                .locality_map()
                .map_err(|e| Error::new(ErrorCode::InvalidArgument, e))?,
        })
    }

    fn engine(&self) -> Result<Arc<EmbeddedDb>> {
        self.engine
            .clone()
            .ok_or_else(|| Error::new(ErrorCode::Internal, "no engine for liveness changes"))
    }

    fn membership(&self) -> Result<Membership> {
        self.store.membership(RANGE_ID).ok_or_else(|| {
            Error::new(ErrorCode::Unavailable, "this node's replica is not open")
                .with_detail("reason", "replica_closed")
        })
    }

    /// Changes are made by the leader once it applied an entry of its own term: it then sees
    /// every change an earlier leader committed (and raft-rs accepts a new one).
    fn require_leader(&self) -> Result<()> {
        if self.store.leads_applied(RANGE_ID) {
            return Ok(());
        }
        let leader = self.store.leader(RANGE_ID).filter(|l| *l != self.node_id);
        let mut e = Error::new(
            ErrorCode::NotLeaseholder,
            format!(
                "membership changes are made on the leader (known leader: {})",
                leader.map_or_else(|| "none".to_owned(), |l| l.to_string())
            ),
        );
        if let Some(l) = leader {
            e = e.with_detail("leader", l.to_string());
        }
        Err(e)
    }

    fn caught_up(&self, node_id: u64) -> bool {
        self.store.replication_lag().iter().any(|(range, lag)| {
            *range == RANGE_ID
                && lag.replica == node_id
                && lag.applied_lag_entries <= CAUGHT_UP_ENTRIES
        })
    }

    fn pause(&self) {
        // Runs on the blocking pool (the service hands the call there), inside the runtime.
        tokio::runtime::Handle::current().block_on(self.clock.sleep(MEMBERSHIP_POLL));
    }

    /// Proposes what `next` asks until it answers [`Step::Done`] or the wait ends.
    fn drive(&self, next: impl Fn(&Membership) -> Step) -> Result<ClusterMembers> {
        let deadline = self.clock.monotonic() + MEMBERSHIP_WAIT;
        let mut proposed: Option<(Change, Duration)> = None;
        loop {
            self.require_leader()?;
            let m = self.membership()?;
            // A joint configuration is left by raft-rs itself; nothing is proposed meanwhile.
            let step = if m.voters_outgoing.is_empty() {
                next(&m)
            } else {
                Step::Wait
            };
            match step {
                Step::Done => return self.members(),
                Step::Wait => {}
                Step::Propose(change) => {
                    let now = self.clock.monotonic();
                    let due = proposed.is_none_or(|(c, at)| {
                        c != change || now.saturating_sub(at) >= PROPOSE_AGAIN
                    });
                    if due {
                        // A refusal (another change pending, leadership lost) is looked at again
                        // in the next round.
                        if let Err(e) = self.store.propose_membership(RANGE_ID, &[change]) {
                            tracing::debug!(?change, error = %e, "membership proposal refused");
                        }
                        proposed = Some((change, now));
                    }
                }
            }
            if self.clock.monotonic() >= deadline {
                return Err(Error::new(
                    ErrorCode::Unavailable,
                    "the membership change is not in force yet (a learner still catching up, \
                     or no quorum); call again",
                )
                .with_detail("reason", "membership_change_pending"));
            }
            self.pause();
        }
    }

    fn known(&self, node_id: u64) -> Result<()> {
        if node_id == self.node_id || self.peers.iter().any(|p| p.node_id == node_id) {
            return Ok(());
        }
        Err(Error::new(
            ErrorCode::InvalidArgument,
            format!(
                "node {node_id} is not in cluster.peers: every member must know its certificate \
                 name and address before it joins"
            ),
        )
        .with_detail("field", "node_id"))
    }

    fn not_self(&self, node_id: u64, what: &str) -> Result<()> {
        if node_id != self.node_id {
            return Ok(());
        }
        Err(Error::new(
            ErrorCode::PreconditionFailed,
            format!(
                "the leader does not {what} itself: stop it (another node takes over) and ask \
                 the new leader"
            ),
        )
        .with_detail("reason", "leader"))
    }
}

impl ClusterControl for MembershipControl {
    fn members(&self) -> Result<ClusterMembers> {
        let m = self.membership()?;
        let leader_id = self.store.leader(RANGE_ID);
        let mut ids: std::collections::BTreeSet<u64> =
            [&m.voters, &m.learners, &m.voters_outgoing, &m.learners_next]
                .into_iter()
                .flatten()
                .copied()
                .collect();
        ids.insert(self.node_id);
        ids.extend(self.peers.iter().map(|p| p.node_id));
        let liveness = self.liveness.list();
        // The allocator's view (allocator.rs `NodeInfo::locality`): configuration first.
        let declared = self
            .engine
            .as_ref()
            .map(|e| e.localities())
            .unwrap_or_default();
        let members = ids
            .into_iter()
            .map(|node_id| {
                let peer = self.peers.iter().find(|p| p.node_id == node_id);
                let role = if m.voters.contains(&node_id) {
                    MemberRole::Voter
                } else if m.learners.contains(&node_id) || m.learners_next.contains(&node_id) {
                    MemberRole::Learner
                } else if m.voters_outgoing.contains(&node_id) {
                    MemberRole::Outgoing
                } else {
                    MemberRole::None
                };
                ClusterMember {
                    node_id,
                    name: peer.map(|p| p.name.clone()),
                    peer_address: if node_id == self.node_id {
                        Some(self.listen.clone())
                    } else {
                        peer.map(|p| p.address.to_string())
                    },
                    role,
                    leader: leader_id == Some(node_id),
                    local: node_id == self.node_id,
                    liveness: liveness
                        .iter()
                        .find(|n| n.record.node_id == node_id)
                        .copied(),
                    locality: self
                        .localities
                        .get(&node_id)
                        .or_else(|| declared.get(&node_id))
                        .cloned()
                        .unwrap_or_default(),
                }
            })
            .collect();
        Ok(ClusterMembers {
            node_id: self.node_id,
            leader_id,
            joint: !m.voters_outgoing.is_empty(),
            members,
        })
    }

    fn set_member(&self, node_id: u64, voter: bool) -> Result<ClusterMembers> {
        self.known(node_id)?;
        self.require_leader()?;
        if !voter {
            self.not_self(node_id, "demote")?;
        }
        self.drive(|m| {
            if voter {
                if m.voters.contains(&node_id) {
                    Step::Done
                } else if !m.learners.contains(&node_id) {
                    Step::Propose(Change::AddLearner(node_id))
                } else if self.caught_up(node_id) {
                    Step::Propose(Change::AddVoter(node_id))
                } else {
                    // Still catching up, by the log or by a snapshot.
                    Step::Wait
                }
            } else if m.learners.contains(&node_id) {
                Step::Done
            } else {
                Step::Propose(Change::AddLearner(node_id))
            }
        })
    }

    fn drain(&self, node_id: u64) -> Result<ClusterMembers> {
        self.known(node_id)?;
        let record = self.engine()?.liveness_drain(&self.liveness, node_id)?;
        tracing::info!(node_id, epoch = record.epoch, "node draining");
        self.members()
    }

    fn undrain(&self, node_id: u64) -> Result<ClusterMembers> {
        self.known(node_id)?;
        let record = self.engine()?.liveness_undrain(&self.liveness, node_id)?;
        tracing::info!(node_id, epoch = record.epoch, "node drain ended");
        self.members()
    }

    fn decommission(&self, node_id: u64) -> Result<ClusterMembers> {
        self.known(node_id)?;
        let record = self
            .engine()?
            .liveness_decommission(&self.liveness, node_id)?;
        tracing::info!(
            node_id,
            membership = record.membership.as_str(),
            "node decommissioning"
        );
        self.members()
    }

    fn remove_member(&self, node_id: u64) -> Result<ClusterMembers> {
        self.require_leader()?;
        self.not_self(node_id, "remove")?;
        self.drive(|m| {
            if m.contains(node_id) {
                Step::Propose(Change::Remove(node_id))
            } else {
                Step::Done
            }
        })
    }

    fn ranges(&self) -> Result<ClusterRanges> {
        let ranges = self
            .store
            .descriptors()
            .iter()
            // The descriptors are a snapshot: a range merged away (or a replica removed) after
            // it was taken is destroyed before `range` looks it up, which answers NotFound.
            // That range is no longer on this node, so it is left out; any other error is
            // still the caller's (tc_shd_004 saw the 404 when a merge raced the listing).
            .filter_map(|d| match self.range(d.range_id) {
                Err(e) if e.code() == ErrorCode::NotFound => None,
                other => Some(other),
            })
            .collect::<Result<Vec<_>>>()?;
        let lease_counts = lease_counts(&self.store.lease_view())
            .into_iter()
            .map(|(node, n)| (node, u64::try_from(n).unwrap_or(u64::MAX)))
            .collect();
        Ok(ClusterRanges {
            node_id: self.node_id,
            ranges,
            lease_counts,
        })
    }

    fn transfer_lease(&self, range_id: u64, target: u64) -> Result<ClusterRange> {
        // Unknown ranges first: the store answers the same, but with a less useful message.
        self.range(range_id)?;
        self.store.transfer_lease(range_id, target)?;
        // Applied here once this replica's lease names the target and the target leads: it
        // then serves as soon as it applied an entry of its own term (replication.md §4).
        let deadline = self.clock.monotonic() + LEASE_TRANSFER_WAIT;
        loop {
            let moved = self.store.leaseholder(range_id) == Some(target)
                && self.store.leader(range_id) == Some(target);
            if moved {
                return self.range(range_id);
            }
            if self.clock.monotonic() >= deadline {
                return Err(Error::new(
                    ErrorCode::Unavailable,
                    format!(
                        "the lease of range {range_id} is not on node {target} yet (the                          transfer may still complete, or the lease expire and be taken again);                          list the ranges to see where it is"
                    ),
                )
                .with_detail("reason", "lease_transfer_pending"));
            }
            self.pause();
        }
    }
}

/// Longest wait of a lease transfer asked through the API for the move to be applied
/// (PD-521): an election timeout and a replication round, with room for a loaded node.
const LEASE_TRANSFER_WAIT: Duration = Duration::from_secs(10);

impl MembershipControl {
    /// Range `range_id` as this node's replica applied it.
    fn range(&self, range_id: u64) -> Result<ClusterRange> {
        let descriptor = self
            .store
            .descriptors()
            .into_iter()
            .find(|d| d.range_id == range_id)
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::NotFound,
                    format!("this node holds no replica of range {range_id}"),
                )
                .with_detail("resource", format!("range:{range_id}"))
            })?;
        let leaseholder = self.store.leaseholder(range_id);
        Ok(ClusterRange {
            range_id,
            generation: descriptor.generation,
            start_key: descriptor.start,
            end_key: descriptor.end,
            voters: self
                .store
                .membership(range_id)
                .map(|m| m.voters)
                .unwrap_or_default(),
            leader_id: self.store.leader(range_id),
            leaseholder_id: leaseholder,
            lease_sequence: leaseholder
                .and(self.store.lease(range_id))
                .map(|l| l.sequence),
            lease_epoch: leaseholder
                .and(self.store.lease(range_id))
                .and_then(|l| l.epoch()),
            local_serves: self.store.serves(range_id),
        })
    }
}

/// What a membership change needs next ([`MembershipControl::drive`]).
enum Step {
    /// In force.
    Done,
    /// This change, proposed (again) on the leader.
    Propose(Change),
    /// Nothing to propose yet.
    Wait,
}

/// Logs where a job starts: which node runs a job, and whether it resumes another node's
/// checkpoint (an adoption after a lost lease), is the first thing an operator asks.
struct LoggedJob(Arc<dyn rustegon_jobs::JobHandler>);

impl rustegon_jobs::JobHandler for LoggedJob {
    fn kind(&self) -> &str {
        self.0.kind()
    }

    fn run(&self, ctx: &mut rustegon_jobs::JobContext<'_>) -> Result<()> {
        let r = ctx.record();
        tracing::info!(job = %rustegon_jobs::hex(&r.id), kind = %r.kind,
            resumed = !r.checkpoint.is_empty(), "job started");
        self.0.run(ctx)
    }
}
