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
//! the engine and the restore scheduler (cluster backup is M13b). Writes are served by the
//! leader only: another node answers RGN-3001 until routing arrives (M6).
//!
//! Every proposal waits at most for the request's deadline (PD-301) and never longer than
//! [`PROPOSAL_WAIT_LIMIT`], so a leader cut off from its peers cannot hold a request or a
//! background job forever.
//!
//! Shutdown ([`ClusterRuntime::stop`]): after the listeners drained and the maintenance loops
//! stopped, the bootstrap task, the publisher, the ticker and the transport stop (every peer connection
//! closes); the shutdown checkpoint follows.

use std::{path::Path, sync::Arc, time::Duration};

use rustegon_backup::BackupSettings;
use rustegon_cluster::{
    clock_offset::{MONITOR_INTERVAL, run_offset_monitor},
    peer::{
        DEFAULT_QUEUE_CAPACITY, DEFAULT_STAGING_THRESHOLD, Peer, PeerConfig, PeerEnv, PeerTasks,
        PeerTransport,
    },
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
use rustegon_server::metrics::{ClockOffsets, PeerClock};
use rustegon_server::security::{EngineTxn, Security};
use rustegon_server::services::admin::{ClusterControl, ClusterMember, ClusterMembers, MemberRole};
use rustegon_sim_api::{Clock, FileSystem, Network, Rng, TokioNetwork};
use tokio::task::JoinHandle;

use crate::config::{ClusterBootstrap, ClusterSettings, SecuritySettings};

/// Longest wait of any proposal for its outcome, also without a request deadline: the 60 s of
/// `txn.max_duration` (transaction-management.md §1), past which no transaction can commit
/// anyway.
pub const PROPOSAL_WAIT_LIMIT: Duration = Duration::from_secs(60);
/// Staging directory of the snapshots being received, under the data directory (emptied at
/// every start, its files encrypted under keys held in memory only, PD-298).
const STAGING_DIR: &str = "peer-staging";
/// Period of the background bootstrap's look at the store and the leadership.
const BOOTSTRAP_POLL: Duration = Duration::from_millis(200);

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

/// What the peer transport needs besides the store.
pub struct PeerSecurity<'a> {
    /// The resolved `[tls]` files (the CA file is the cluster CA).
    pub tls: &'a TlsSettings,
    /// The node certificate the client listeners serve (reloaded with them).
    pub cert: Arc<ReloadableCert>,
}

/// The running cluster tasks of a serving period.
pub struct ClusterRuntime {
    tasks: Option<PeerTasks>,
    ticker: JoinHandle<()>,
    bootstrap: Option<JoinHandle<()>>,
    /// The periodic publication of closed timestamps.
    closer: Option<JoinHandle<()>>,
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
            monitor,
            transport: Arc::clone(transport),
            clock: Arc::clone(clock),
        })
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
        self.ticker.abort();
        self.monitor.abort();
    }
}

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
}

impl MembershipControl {
    /// The API over `engine`'s Raft store, for this node and its peer list.
    ///
    /// # Errors
    /// RGN-5001 outside cluster mode; RGN-1001 for an invalid peer list.
    pub fn new(
        engine: &EmbeddedDb,
        cluster: &ClusterSettings,
        clock: Arc<dyn Clock>,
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
        })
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
