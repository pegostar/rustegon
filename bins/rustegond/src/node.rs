// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Startup, serving and graceful shutdown of a single node (M4 wave 2c, PD-054).
//!
//! Startup (blocking, before any listener exists; each step fails the start with its reason):
//! 1. transport security: TLS certificate, key and client CA loaded and validated, or plain
//!    text unless `security.tls = true` (single node, ADR-034; `crate::tls`);
//! 2. the KEK of encryption at rest when `storage.encryption` is on (`file` or `env` provider;
//!    missing, malformed or exposed key → RGN-4006, PD-057), before the data directory is
//!    touched;
//! 3. the continuation-token key file, if one is configured (`crate::token_key`);
//! 4. a data directory holding an unfinished offline restore (`restore-in-progress.json`) is
//!    refused with RGN-3002 (rerun the restore first); with `[backup.pitr] enabled`, the PITR
//!    log archiver is prepared first (`crate::pitr`:
//!    destination checked against the backup allowlist, timeline and archive floor loaded from
//!    `<store>/pitr-archive.json`), then the engine on the real sim-api implementations
//!    (`<data_dir>/store`), encrypted at rest under that KEK (a wrong key or an encrypted store
//!    without one → RGN-4006) and opened with the archive floor, so no unarchived log segment
//!    is deleted, not even by the open; the engine holds `<data_dir>/store/LOCK` until it is
//!    dropped at the end of the shutdown, so a second node or an offline restore on the same
//!    data directory is refused with RGN-3002 (PD-068);
//! 5. the security layer: runtime setting overrides, audit log (`<data_dir>/audit`), limiters;
//! 6. first-admin bootstrap when the store has no user (security.md §2.2): the provided
//!    password, the turnkey `admin`/`admin` account with `security.turnkey_admin` (ADR-036), or
//!    a generated one; then a store whose `admin` still has the turnkey password is refused
//!    when any client listener is not on loopback (RGN-1001 `reason = turnkey_password_exposed`,
//!    ADR-036, TC-SEC-022);
//! 7. the services with the engine backup backend (physical backups and snapshots under
//!    `<data_dir>`, the `[backup]` destination allowlist plus `<data_dir>/backups`, PD-082;
//!    manifests record the PITR timeline when archiving is on),
//!    then both listeners; `ready` is printed once both are bound, and the
//!    readiness probe (`/api/v1/health/ready`) turns 200 (PD-059); the node certificate's
//!    expiry is exported as `rustegon_cert_expiry_seconds`;
//! 8. interrupted index builds resume in the background (blocking pool), and the storage
//!    maintenance loops start: background flush + log purge and compaction
//!    (`crate::maintenance`, PD-061), and the PITR archiver task (`crate::pitr`), whose
//!    counters `/metrics` exports.
//!
//! Cluster mode (`cluster.enabled`, `crate::cluster`): TLS is mandatory (step 1 refuses plain
//! text, ADR-034), PITR archiving and the turnkey account are refused, the store opens on a
//! Raft replica in step 4, the peer transport and the Raft ticker start right after it, and
//! step 6 runs in the background on whichever node leads (the node serves meanwhile).
//!
//! Shutdown (SIGTERM/SIGINT, Windows console events, stdin EOF with `--stop-on-stdin-eof`,
//! or a stop/shutdown/preshutdown control of the Windows service, `crate::service`): the readiness probe turns 503 (draining) and the node keeps serving
//! for `listen.drain_delay_secs` (default 0) so load balancers stop routing to it, then it
//! stops accepting and drains both listeners for up to
//! `listen.shutdown_grace_secs`, stop the certificate reload loop, roll back open interactive
//! transactions and close open cursors, stop the storage maintenance loops (a running
//! compaction is waited for at most 5 s), run the PITR archiver's final pass (a roll, then
//! every sealed segment archived; at most 30 s), in cluster mode stop the Raft ticker and the
//! peer transport, flush the engine's memtables to SSTs (a shutdown
//! checkpoint, PD-057: not needed for durability, it shortens the next replay and moves the data
//! out of the log), then drop the services, the audit log and the engine. Audit records are
//! synced one by one when written, so there is nothing left to flush there; every acknowledged
//! commit is durable in the replicated log (the WAL), so a failed checkpoint loses nothing.

use std::{
    io::{self, Write as _},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use rustegon_backup::{
    BackupSettings, DestinationPolicy, PhysicalBackups, PhysicalConfig, SourceInfo,
};
use rustegon_common::{
    Error, ErrorCode, Result,
    settings::{Config, NodeSettings, Registry, Sources},
};
use rustegon_engine::{
    EmbeddedDb,
    embedded::{ClusterReplication, LogStoreOptions},
};
use rustegon_net::{Deployment, ReloadableCert};
use rustegon_raft::RaftSettings;
use rustegon_security::authn::{
    SecretString,
    bootstrap::{AdminPassword, DEFAULT_ADMIN_USER, has_turnkey_password, is_bootstrapped},
    secret,
    users::get_user,
};
use rustegon_server::{
    DEFAULT_MAX_IN_FLIGHT, Executor,
    grpc::{ForwardedServer, GrpcServer, GrpcServerOptions, MAX_FORWARDED_STREAMS},
    rest::{RestServer, RestServerOptions},
    security::{
        BootstrapOutcome, EngineTxn, INITIAL_ADMIN_PASSWORD_FILE, Security, SecurityConfig,
        write_initial_password,
    },
    services::{
        DataPlaneConfig, NodeIdentity, ServiceDeps, Services,
        admin::{KekControl, KekRotation, NodeControl},
        backup::ScheduledRestore,
        backup_engine::EngineBackupBackend,
    },
};
use rustegon_sim_api::{
    Clock, FileSystem, OpenMode, OsRng, Rng, StdFileSystem, SystemClock, TokioNetwork,
};
use rustegon_storage::{
    EngineOptions,
    compaction::default_max_subcompactions,
    encryption::{FileKekProvider, KekProvider, ring::KeyRing},
    settings::StorageSettings,
};
use tokio::sync::{Notify, oneshot, watch};
use zeroize::{Zeroize as _, Zeroizing};

use crate::{
    cluster::{ClusterRuntime, PeerSecurity},
    config::{ClusterSettings, GuiSettings, ListenSettings, SecuritySettings, TlsFileSettings},
    maintenance::{GcWindows, Maintenance, SpaceWatch, TtlPacing},
    pitr::{PitrTask, PreparedPitr},
    signals::Signals,
    tls::{self, Transport},
    token_key,
};

/// Node id of a single node until cluster membership assigns ids (M5).
const SINGLE_NODE_ID: u64 = 1;
/// Name of the store directory under the data directory.
const STORE_DIR: &str = "store";
/// Default backup directory under the data directory, always allowed as a destination
/// (PD-082).
const DEFAULT_BACKUP_DIR: &str = "backups";
/// Spool of the dumps the server writes to a destination (`POST /api/v1/dumps`, PD-226).
const DUMP_SPOOL_DIR: &str = "dump-spool";
/// Cluster id recorded in backup manifests until cluster membership assigns one (M5).
const SINGLE_NODE_CLUSTER_ID: &str = "single-node";
/// Largest accepted admin password file (a password is at most a few hundred bytes).
const MAX_PASSWORD_FILE: u64 = 4096;
/// How long the process waits for blocking tasks (e.g. a resumed index build step) after the
/// shutdown sequence; an interrupted build resumes from its checkpoint at the next start.
const RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Inputs of [`run`] besides the configuration.
pub struct Options {
    /// The registry the configuration was loaded with (the security layer reloads it with the
    /// persisted runtime overrides).
    pub registry: Arc<Registry>,
    /// The configuration layers (file, environment, flags).
    pub sources: Sources,
    /// The configuration file `sources.file` was read from, when the console may write static
    /// settings into it and a restart reads it again (PD-230).
    pub config_file: Option<PathBuf>,
    /// The first admin's password file (`--admin-password-file` or
    /// `RUSTEGON_INITIAL_ADMIN_PASSWORD_FILE`); without one a password is generated.
    pub admin_password_file: Option<PathBuf>,
    /// Shut down when standard input reaches its end.
    pub stop_on_stdin_eof: bool,
    /// A supervisor's stop request (the Windows SCM, `crate::service`), with its reason.
    pub stop: Option<oneshot::Receiver<&'static str>>,
    /// Called once when both listeners are bound (the SCM's `RUNNING`).
    pub on_ready: Option<Box<dyn FnOnce() + Send>>,
}

/// Everything opened by the startup sequence.
struct Node {
    services: Services,
    transport: Transport,
    listen: ListenSettings,
    gui: GuiSettings,
    reload_period: Duration,
    /// `gc.ttl_secs` for the MVCC GC loop (PD-232).
    gc_ttl: Duration,
    /// `cdc.subscription_retention_secs` for the MVCC GC loop (PD-338).
    subscription_retention: Duration,
    /// `[ttl]` for the TTL loop (PD-390).
    ttl_pacing: TtlPacing,
    /// `storage.min_free_space` (ADR-054).
    space: SpaceWatch,
    clock: Arc<dyn Clock>,
    engine: Arc<EmbeddedDb>,
    /// The PITR archiver, started with the maintenance loops (`None`: archiving off).
    pitr: Option<(PreparedPitr, Option<Arc<dyn KekProvider>>)>,
    /// The backup schedule ticker, started with the maintenance loops (PD-765).
    scheduler: crate::schedules::Scheduler,
    /// Wakes the serving loop when an online restore is accepted (ADR-037).
    restore: oneshot::Receiver<ScheduledRestore>,
    /// Wakes the serving loop when a restart is requested (PD-230).
    restart: oneshot::Receiver<()>,
    control: Arc<RestartControl>,
    /// Publishes this node's version and follows the cluster's (PD-777).
    version: crate::version::Watch,
    /// Cluster mode: the peer transport, the ticker and the bootstrap task.
    cluster: Option<ClusterRuntime>,
}

/// The node restart of `POST /node/restart` (PD-230): wakes the serving loop like an accepted
/// online restore; [`run`] then reads the configuration file again.
#[derive(Default)]
struct RestartControl {
    /// Armed by each serving period; taken by the first restart request.
    wake: Mutex<Option<oneshot::Sender<()>>>,
    /// The current serving period reached `rustegond ready`.
    serving: AtomicBool,
    /// Why the last restart fell back to the previous configuration.
    error: Mutex<Option<String>>,
}

impl RestartControl {
    fn arm(&self) -> oneshot::Receiver<()> {
        let (tx, rx) = oneshot::channel();
        *self.wake.lock().unwrap_or_else(PoisonError::into_inner) = Some(tx);
        self.serving.store(false, Ordering::SeqCst);
        rx
    }

    fn set_error(&self, error: Option<String>) {
        *self.error.lock().unwrap_or_else(PoisonError::into_inner) = error;
    }
}

impl NodeControl for RestartControl {
    fn restart(&self) -> Result<()> {
        match self
            .wake
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            Some(tx) => {
                // The serving loop may already be stopping for another reason: nothing to do.
                let _ = tx.send(());
                Ok(())
            }
            None => Err(Error::new(
                ErrorCode::AlreadyExists,
                "a restart is already under way",
            )),
        }
    }

    fn last_restart_error(&self) -> Option<String> {
        self.error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// `RotateKek` of this process (security.md §6.2, PD-763): the configuration file read again
/// as for a restart, the KEK of its `[storage]` loaded as at start, then the engine's rotation.
struct KekRotator {
    registry: Arc<Registry>,
    /// The startup layers, with the `env` provider's value already wiped.
    sources: Sources,
    config_file: Option<PathBuf>,
    fs: Arc<dyn FileSystem>,
    /// `None`: the store is not encrypted at rest.
    ring: Option<Arc<KeyRing>>,
    engine: Arc<EmbeddedDb>,
}

impl KekControl for KekRotator {
    fn rotate_kek(&self) -> Result<KekRotation> {
        let Some(ring) = &self.ring else {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "the store is not encrypted at rest: there is no key-encryption key to rotate",
            ));
        };
        let Some(path) = self.config_file.as_deref() else {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "this node was started without a configuration file to read the new key from",
            )
            .with_detail("reason", "no_config_file"));
        };
        let (config, mut sources) = reload(&self.registry, &self.sources, Some(path))?;
        let storage: StorageSettings = config.section()?;
        let next: Arc<FileKekProvider> = encryption_key(&storage, &self.fs, &mut sources)?
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "the [storage] of {} turns encryption at rest off; name the new key \
                         there and keep storage.encryption",
                        path.display()
                    ),
                )
            })?;
        let previous_kek_id = ring.key_id().to_string();
        let rotated = self.engine.rotate_kek(next)?;
        let kek_id = ring.key_id().to_string();
        tracing::info!(%previous_kek_id, %kek_id, rotated, "key-encryption key rotated");
        Ok(KekRotation {
            previous_kek_id,
            kek_id,
            rotated,
        })
    }
}

/// The configuration a restart starts with: `config_file` read again over the other layers.
fn reload(
    registry: &Registry,
    sources: &Sources,
    config_file: Option<&Path>,
) -> Result<(Config, Sources)> {
    let mut sources = sources.clone();
    if let Some(path) = config_file {
        // Like the startup read in main: before any engine exists, not simulated I/O.
        sources.file = Some(std::fs::read_to_string(path).map_err(|e| {
            Error::new(
                ErrorCode::InvalidArgument,
                format!("cannot read {}", path.display()),
            )
            .with_source(e)
        })?);
    }
    let config = registry.load(&sources)?;
    Ok((config, sources))
}

fn io_error(what: &Path, e: &io::Error) -> Error {
    Error::new(ErrorCode::Internal, format!("{}: {e}", what.display()))
}

/// The blocking threads of a node with `peers` peers: room for all the calls that may wait on them
/// at once, those of its clients (the executor's permits) and those each peer sends it (the
/// streams of a tunnel), and as many again as the clients' for the node's own work. The Raft ticks
/// and the liveness heartbeats run there too: with every thread taken by calls that wait for other
/// nodes, whose threads wait for this one, they stopped, and healthy nodes were taken for dead
/// (PD-829). A thread is started only when it is needed; a node without peers has tokio's 512.
fn blocking_threads(peers: usize) -> usize {
    2 * DEFAULT_MAX_IN_FLIGHT + peers * MAX_FORWARDED_STREAMS as usize
}

/// Runs the node until a shutdown is requested (module docs).
///
/// # Errors
/// Any startup failure, with its reason.
pub fn run(mut config: Config, mut options: Options) -> Result<()> {
    let mut stop = if options.stop_on_stdin_eof {
        Some(crate::signals::stdin_eof().map_err(|e| {
            Error::new(ErrorCode::Internal, "cannot watch standard input").with_source(e)
        })?)
    } else {
        options.stop.take()
    };
    let mut on_ready = options.on_ready.take();
    // Every serving period opens the node from these inputs again (online restore, ADR-037).
    // The startup wipes an `env` KEK from the copy it is given, so each period gets a fresh copy
    // of the captured environment; the process environment keeps the variable anyway (PD-057).
    let mut sources = options.sources;
    let control = Arc::new(RestartControl::default());
    // The configuration served before a restart, kept until the new one serves (PD-230).
    let mut previous: Option<(Config, Sources)> = None;
    loop {
        // Set again once this period serves; a failure before that falls back (below).
        control.serving.store(false, Ordering::SeqCst);
        // An online restore accepted before a stop or a crash finishes before the node serves.
        let restored = crate::restore::run_pending(&config, &sources)?;
        let peers = config.section::<ClusterSettings>()?.peers.len();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("rustegond")
            .max_blocking_threads(blocking_threads(peers))
            .build()
            .map_err(|e| {
                Error::new(ErrorCode::Internal, "cannot start the runtime").with_source(e)
            })?;
        let result = {
            // The startup steps are blocking and run on this thread, but inside the runtime
            // context: the data plane starts its sweeper task on construction.
            let _context = runtime.enter();
            let signals = Signals::install().map_err(|e| {
                Error::new(ErrorCode::Internal, "cannot install signal handlers").with_source(e)
            })?;
            let period = Options {
                registry: Arc::clone(&options.registry),
                sources: sources.clone(),
                config_file: options.config_file.clone(),
                admin_password_file: options.admin_password_file.clone(),
                stop_on_stdin_eof: false,
                stop: None,
                on_ready: None,
            };
            open(&config, period, restored, &control).and_then(|node| {
                runtime.block_on(serve(node, signals, stop.as_mut(), on_ready.take()))
            })
        };
        if result.as_ref().is_err_and(is_store_failure) {
            // Not even the running compactions are waited for (ADR-053).
            runtime.shutdown_background();
            return result.map(drop);
        }
        // Also lets go of the engine held by blocking tasks before a restore swaps the store.
        runtime.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
        let served = match result {
            Ok(served) => served,
            // A restart whose new configuration did not get the node serving: serve again with
            // the previous one and keep the reason for the console (PD-230).
            Err(e) if !control.serving.load(Ordering::SeqCst) && previous.is_some() => {
                tracing::error!(error = %e, "the node could not start with the changed configuration; serving with the previous one");
                control.set_error(Some(format!(
                    "the node could not start with the changed configuration: {e}"
                )));
                if let Some((c, s)) = previous.take() {
                    config = c;
                    sources = s;
                }
                continue;
            }
            Err(e) => return Err(e),
        };
        previous = None;
        match served {
            Served::Stopped => return Ok(()),
            Served::Restore => tracing::info!("serving again after the online restore"),
            Served::Restart => {
                match reload(&options.registry, &sources, options.config_file.as_deref()) {
                    Ok((c, s)) => {
                        control.set_error(None);
                        previous = Some((std::mem::replace(&mut config, c), sources));
                        sources = s;
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "the configuration file does not load; restarting with the current configuration");
                        control.set_error(Some(e.to_string()));
                    }
                }
                tracing::info!("restarting the node");
            }
        }
    }
}

/// How a serving period ended.
enum Served {
    /// A shutdown was requested: the process ends.
    Stopped,
    /// An online restore was accepted (ADR-037): restore, then serve again.
    Restore,
    /// A restart was requested (PD-230): read the configuration file again, then serve again.
    Restart,
}

/// Startup steps 1–6 and the services (module docs). Blocking.
// The startup order of the module docs, top to bottom; splitting it would scatter that order.
#[allow(clippy::too_many_lines)]
/// `restored`: an online restore just replaced the store (ADR-037); its sessions are revoked
/// before the node serves.
fn open(
    config: &Config,
    options: Options,
    restored: bool,
    control: &Arc<RestartControl>,
) -> Result<Node> {
    let node: NodeSettings = config.section()?;
    let storage: StorageSettings = config.section()?;
    let listen: ListenSettings = config.section()?;
    let gui: GuiSettings = config.section()?;
    let security_settings: SecuritySettings = config.section()?;
    let tls_settings: TlsFileSettings = config.section()?;
    let backup_settings: BackupSettings = config.section()?;
    let gc_settings: crate::config::GcSettings = config.section()?;
    let import_settings: crate::config::ImportSettings = config.section()?;
    let closed_ts: crate::config::ClosedTsSettings = config.section()?;
    let cdc_settings: crate::config::CdcSettings = config.section()?;
    let ttl_settings: crate::config::TtlSettings = config.section()?;
    let cluster_settings: ClusterSettings = config.section()?;
    let raft_settings: RaftSettings = config.section()?;
    // One clock for the engine and the request deadlines: a deadline is an instant of its
    // monotonic time, compared by the Raft replica (PD-301).
    let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
    // Slow calls are logged (PD-233 stall diagnosis, slow_io.rs).
    let log_syncs = Arc::new(crate::slow_io::LogSyncs::new(
        cluster_settings.slow_disk_limit(),
    ));
    let fs: Arc<dyn FileSystem> = Arc::new(crate::slow_io::SlowFs::new(
        Arc::new(StdFileSystem),
        Arc::clone(&clock),
        Arc::clone(&log_syncs),
    ));
    let rng: Arc<dyn Rng> = Arc::new(OsRng);
    let advertised = node
        .advertised(listen.grpc_addr()?.port())
        .map_err(|e| Error::new(ErrorCode::InvalidArgument, e))?;
    let data_dir = node.data_dir;

    // Transport security before the store: a configuration error must not leave a freshly
    // created, bootstrapped store behind.
    let resolved_tls = tls_settings.resolve(&security_settings.certs_dir(&data_dir))?;
    let deployment = if cluster_settings.enabled {
        crate::cluster::refuse_unsupported(&backup_settings, &security_settings)?;
        closed_ts.check_cluster()?;
        Deployment::Cluster
    } else {
        Deployment::SingleNode
    };
    let transport = tls::setup(
        security_settings.tls,
        deployment,
        &resolved_tls,
        &fs,
        &clock,
    )?;
    let node_id = if cluster_settings.enabled {
        cluster_settings.node_id
    } else {
        SINGLE_NODE_ID
    };

    // The KEK, for the same reason before the data directory is touched: a missing, malformed
    // or (Unix) group-readable key refuses the start with RGN-4006 and a reason naming the file
    // or variable, never the key (security.md §6, PD-057).
    let mut options = options;
    // PD-763: one key ring shared by the engine, backups and PITR, so an online rotation
    // (`RotateKek`) switches the KEK of all of them at once.
    let key_ring =
        encryption_key(&storage, &fs, &mut options.sources)?.map(|k| Arc::new(KeyRing::new(k)));
    let kek = key_ring.clone().map(|r| r as Arc<dyn KekProvider>);
    let backup_policy = backup_policy(&backup_settings, &data_dir)?;

    fs.create_dir_all(&data_dir)
        .map_err(|e| io_error(&data_dir, &e))?;
    // Without a configured file the key comes from the cluster secret (PD-804).
    let mut cursor_token_key = None;
    if let Some(path) = &security_settings.cursor_token_key_file {
        let (key, created) = token_key::load_or_create(fs.as_ref(), rng.as_ref(), path)?;
        if created {
            tracing::info!(path = %path.display(), "created the cursor token key");
        }
        cursor_token_key = Some(*key);
    }

    // The cluster version this node last saw (PD-777): a binary it left behind, or one too far
    // ahead, opens nothing and writes nothing.
    // The same directory `main` gave the logger (`log.dir`, default `<data_dir>/logs`).
    let log: rustegon_common::logging::LogSettings = config.section()?;
    let log_dir = log.dir.unwrap_or_else(|| data_dir.join("logs"));
    let upgrade: crate::config::UpgradeSettings = config.section()?;
    let binary = upgrade.binary()?;
    if !upgrade.dev_binary_version.is_empty() {
        tracing::warn!(version = %binary, "upgrade.dev_binary_version is set: test use only");
    }
    crate::version::check_marker(fs.as_ref(), &data_dir, binary)?;
    let store_dir = data_dir.join(STORE_DIR);
    refuse_unfinished_restore(fs.as_ref(), &data_dir)?;
    let pitr = prepare_pitr(
        &backup_settings,
        &backup_policy,
        &fs,
        rng.as_ref(),
        &store_dir,
    )?;
    // This node's view of the liveness records (FR-REP-002, PD-631): the epoch leases of the
    // store rest on it (ADR-045), the membership API shows it; heartbeats start below, once
    // range requests reach the other nodes.
    let liveness = Arc::new(rustegon_cluster::liveness::NodeLiveness::new(
        node_id,
        cluster_settings.liveness_options(),
        Arc::clone(&clock),
    ));
    // Refused before the store opens, like the other cluster settings (PD-770).
    let locality = crate::cluster::declared_locality(&node.locality)?;
    let peers = if cluster_settings.enabled {
        Some(crate::cluster::replication(
            &cluster_settings,
            &raft_settings,
            &data_dir,
            Arc::clone(&liveness),
        )?)
    } else {
        None
    };
    let (peer_transport, replication) = peers.unzip();
    let engine = open_engine(
        &fs,
        &store_dir,
        &clock,
        &rng,
        &storage,
        kek.clone(),
        LogStoreOptions {
            archive_floor: pitr.as_ref().map(PreparedPitr::floor),
            ..LogStoreOptions::from_settings(&raft_settings)
        },
        replication,
    )?;
    // Before any listener serves a change stream (`closed_ts.target_duration_ms`, PD-335).
    engine.set_cdc_lag(closed_ts.target_duration());
    let xdc_settings: crate::config::XdcSettings = config.section()?;
    engine.set_xdc_max_retention(xdc_settings.max_retention());
    let version = crate::version::Watch {
        fs: Arc::clone(&fs),
        data_dir: data_dir.clone(),
        node_id,
        binary,
        auto_finalize_after: upgrade.auto_finalize_after(),
    };
    if !cluster_settings.enabled {
        // A single node settles its version before it serves; a cluster node cannot wait for
        // range 1 here and does it from the serving loop (`version::Watch::run`).
        version.round(&engine)?;
    }
    let mut cluster = match (&peer_transport, &transport.cert) {
        (Some(peer_transport), Some(cert)) => Some(ClusterRuntime::start(
            &engine,
            peer_transport,
            &cluster_settings,
            &raft_settings,
            PeerSecurity {
                tls: &resolved_tls,
                cert: Arc::clone(cert),
            },
            &fs,
            &clock,
            &rng,
        )?),
        // Cluster mode refuses plain text in `tls::setup`: there is always a certificate.
        (Some(_), None) => {
            return Err(Error::new(
                ErrorCode::Internal,
                "cluster mode without a node certificate",
            ));
        }
        (None, _) => None,
    };

    let timeline = pitr.as_ref().map(|p| p.timeline().to_owned());
    let (restore_scheduler, restore) = crate::restore::scheduler(
        Arc::clone(&fs),
        data_dir.clone(),
        kek.clone(),
        cluster_settings.enabled,
    );
    let backup_backend = Arc::new(
        backup_backend(&engine, &fs, &clock, &rng, &data_dir, timeline)?
            .with_import_options(import_settings.options()),
    );
    // Backup schedules (PD-765): fired on this node when it takes the cron time.
    let scheduler = {
        let (open_fs, stores) = (Arc::clone(&fs), backup_settings.clone());
        crate::schedules::Scheduler {
            backend: Arc::clone(&backup_backend),
            open: Arc::new(move |text: &str| {
                let url = rustegon_backup::DestinationUrl::parse(text)?;
                Ok(rustegon_backup::open_destination(
                    &url,
                    Arc::clone(&open_fs),
                    &stores,
                )?)
            }),
            policy: backup_policy.clone(),
            clock: Arc::clone(&clock),
            rng: Arc::clone(&rng),
            tick: Duration::from_secs(backup_settings.schedule_tick_secs),
        }
    };

    // The cluster backup job (PD-757) opens the destinations its requests name, as the
    // backup service would (the policy was checked when the job was started).
    let cluster_backups = cluster.is_some().then(|| {
        let (open_fs, stores) = (Arc::clone(&fs), backup_settings.clone());
        let open: Arc<rustegon_backup::cluster::OpenDestination> = Arc::new(move |text: &str| {
            let url = rustegon_backup::DestinationUrl::parse(text)?;
            Ok(rustegon_backup::open_destination(
                &url,
                Arc::clone(&open_fs),
                &stores,
            )?)
        });
        let restore: Arc<dyn rustegon_jobs::JobHandler> = Arc::new(
            rustegon_backup::cluster_restore::ClusterRestoreHandler::new(
                Arc::clone(&engine),
                Arc::clone(&open),
                kek.clone(),
            ),
        );
        let backup: Arc<dyn rustegon_jobs::JobHandler> = Arc::new(
            rustegon_backup::cluster::ClusterBackupHandler::new(
                Arc::clone(&engine),
                open,
                kek.clone(),
                Arc::clone(&rng),
                Arc::clone(&clock),
                Arc::clone(&fs),
                data_dir.join("backup-staging"),
                SourceInfo {
                    cluster_id: "cluster".to_owned(),
                    node_id: format!("node{node_id}"),
                    server_version: env!("CARGO_PKG_VERSION").to_owned(),
                },
            )
            .with_part_bytes(backup_settings.export_part_bytes),
        );
        vec![backup, restore]
    });
    let deps = ServiceDeps {
        clock: Arc::clone(&clock),
        rng,
        executor: Executor::new(Arc::clone(&clock), DEFAULT_MAX_IN_FLIGHT),
    };
    let security = Security::open(
        SecurityConfig::new(
            Arc::clone(&engine),
            Arc::clone(&fs),
            data_dir.clone(),
            format!("node{node_id}"),
            Arc::clone(&options.registry),
            options.sources.clone(),
        )
        .with_config_file(options.config_file.clone()),
        &deps,
    )?;
    match &mut cluster {
        // The leader creates the first administrator once it is elected (crate::cluster).
        Some(cluster) => {
            if let Some(interval) = closed_ts.publish_interval() {
                cluster.spawn_closed_timestamps(Arc::clone(&engine), Arc::clone(&clock), interval);
            }
            cluster.spawn_intent_resolver(Arc::clone(&engine), Arc::clone(&clock));
            cluster.spawn_schema_refresh(Arc::clone(&engine), Arc::clone(&clock));
            let range: crate::config::RangeSettings = config.section()?;
            if range.split_cpu_percent > 0 {
                // Busy time is measured only when the CPU rule is on (PD-711): two clock
                // readings per request and per wait.
                rustegon_engine::install_cpu_meter(Arc::clone(&clock));
            }
            let (bootstrap_fs, bootstrap_dir) = (Arc::clone(&fs), data_dir.clone());
            let password_file = options.admin_password_file.clone();
            cluster.spawn_bootstrap(
                Arc::clone(&engine),
                Arc::clone(&security),
                Arc::clone(&clock),
                move |security, engine| {
                    bootstrap(
                        security,
                        engine,
                        bootstrap_fs.as_ref(),
                        &bootstrap_dir,
                        password_file.as_deref(),
                        false,
                    )
                },
            );
        }
        None => bootstrap(
            &security,
            &engine,
            fs.as_ref(),
            &data_dir,
            options.admin_password_file.as_deref(),
            security_settings.turnkey_admin,
        )?,
    }
    refuse_exposed_turnkey_password(&engine, &listen)?;
    if restored {
        let revoked = security.revoke_all_sessions()?;
        tracing::info!(revoked, "sessions restored with the backup revoked");
    }

    let data_plane = DataPlaneConfig {
        token_key: cursor_token_key,
        import: import_settings.options(),
        ..DataPlaneConfig::default()
    };
    // Alone, the node knows every address there is; in a cluster the records tell (DEC-067).
    let addresses = rustegon_server::services::ClientAddresses::default();
    if !cluster_settings.enabled {
        addresses.set(advertised.iter().cloned().collect());
    }
    let services = Services::new(
        deps,
        NodeIdentity {
            node_id,
            features: Vec::new(),
            client_addresses: addresses.clone(),
        },
    )
    .with_security(security)
    .with_engine(Arc::clone(&engine), data_plane)
    .with_backup_backend(backup_backend)
    .with_backup_destinations(backup_policy)
    .with_backup_stores(backup_settings.clone())
    .with_dump_spool(data_dir.join(DUMP_SPOOL_DIR))
    .with_restore_scheduler(restore_scheduler)
    .with_node_control(Arc::clone(control) as Arc<dyn NodeControl>)
    .with_kek_control(Arc::new(KekRotator {
        registry: options.registry,
        sources: options.sources,
        config_file: options.config_file,
        fs: Arc::clone(&fs),
        ring: key_ring,
        engine: Arc::clone(&engine),
    }))
    .with_logs(Arc::new(crate::logs::NodeLogs {
        fs: Arc::clone(&fs),
        dir: log_dir,
    }))
    .with_cluster_version(Arc::new(crate::version::Control {
        engine: Arc::clone(&engine),
        binary,
    }))
    // XDC's target side dials its sources (ADR-049).
    .with_network(Arc::new(TokioNetwork));
    let services = match &cluster {
        Some(runtime) => {
            let route = runtime.route(&engine, node_id)?;
            let services = services.with_cluster_control(Arc::new(
                crate::cluster::MembershipControl::new(
                    &engine,
                    &cluster_settings,
                    Arc::clone(&clock),
                    Arc::clone(&liveness),
                )?
                .with_engine(Arc::clone(&engine)),
            ));
            // Calls are forwarded whole while the store has one range; once it split, every
            // call runs on the node it reaches, whose coordinator sends each key's work to its
            // range's leaseholder over the peer tunnels (PD-555, PD-570; `RangeRoute::target`).
            let runtime = tokio::runtime::Handle::try_current()
                .map_err(|e| Error::new(ErrorCode::Internal, e.to_string()))?;
            let client = rustegon_server::grpc::range_rpc::RangeRpcClient::new(
                Arc::clone(&route) as Arc<dyn rustegon_server::grpc::ForwardRoute>,
                runtime,
            );
            engine.set_range_sender(Arc::new(client));
            // Schema drains reach every configured peer, replica or not (ADR-046 point 4).
            engine.set_cluster_members(
                cluster_settings
                    .peer_specs()?
                    .iter()
                    .map(|p| p.node_id)
                    .collect(),
            );
            services.with_forwarding(route)
        }
        None => services,
    };
    if let Some(cluster) = &mut cluster {
        services
            .metrics()
            .register_clock_offsets(cluster.clock_offsets());
        cluster.spawn_liveness(Arc::clone(&engine), Arc::clone(&liveness));
        if let Some(handlers) = cluster_backups {
            cluster.spawn_jobs(Arc::clone(&engine), node_id, handlers, Arc::clone(&clock));
        }
        // XDC streams in a loop of their own: a stream's job runs until its failover or drop
        // (ADR-049 point 2), one stream at a time per node.
        let lag = Arc::new(rustegon_xdc::XdcLag::default());
        let xdc: Arc<dyn rustegon_jobs::JobHandler> =
            Arc::new(rustegon_xdc::XdcStreamHandler::new(
                Arc::clone(&engine),
                tokio::runtime::Handle::current(),
                Arc::new(TokioNetwork),
                Arc::clone(&clock),
                Arc::clone(&lag),
                xdc_settings.poll_interval(),
            ));
        services
            .metrics()
            .register_xdc_lag(Arc::new(move || lag.snapshot()));
        cluster.spawn_jobs(Arc::clone(&engine), node_id, vec![xdc], Arc::clone(&clock));
        // Snapshots for followers are generated on the blocking pool, not inside a Raft pass
        // holding its worker's lock (PD-753: a 34 s generation stalled every range of that
        // worker, range 1 included).
        if let Some(store) = engine.raft_store() {
            let runtime = tokio::runtime::Handle::current();
            store.set_snapshot_spawner(Arc::new(move |job| {
                drop(runtime.spawn_blocking(job));
            }));
        }
        // Lease balancing and drains (PD-520, PD-701): leases never go to draining or
        // decommissioning nodes, which hand theirs over.
        cluster.spawn_lease_balancer(
            Arc::clone(&engine),
            Arc::clone(&liveness),
            Arc::clone(services.readiness()),
            locality,
            advertised,
            addresses,
            crate::slow_io::SlowDisk::new(log_syncs),
            Arc::clone(services.metrics()),
        )?;
        let range: crate::config::RangeSettings = config.section()?;
        if let Some(interval) = range.queue_interval() {
            let mut nodes = vec![node_id];
            nodes.extend(cluster_settings.peer_specs()?.iter().map(|p| p.node_id));
            let localities = cluster_settings
                .locality_map()
                .map_err(|e| Error::new(ErrorCode::InvalidArgument, e))?;
            let allocator = crate::cluster::AllocatorSetup {
                liveness,
                node_id,
                nodes,
                localities,
                options: range.allocator_options()?,
            };
            cluster.spawn_split_queue(
                Arc::clone(&engine),
                interval,
                range.queue_options(),
                Some(allocator),
            );
        }
    }
    let restart = control.arm();
    let space = SpaceWatch {
        fs,
        dir: data_dir,
        min_free_space: storage.min_free_space,
    };
    // Before the first request, not a second after it.
    space.look(&engine);
    Ok(Node {
        services,
        transport,
        listen,
        gui,
        reload_period: tls_settings.reload_period(),
        gc_ttl: gc_settings.ttl(),
        subscription_retention: cdc_settings.subscription_retention(),
        ttl_pacing: ttl_settings.pacing(),
        space,
        clock,
        engine,
        pitr: pitr.map(|p| (p, kek)),
        scheduler,
        restore,
        restart,
        control: Arc::clone(control),
        cluster,
        version,
    })
}

/// Startup step 4 (module docs): an offline restore that was interrupted (its journal is still
/// in the data directory) must be finished by rerunning it before the node starts. Between its
/// swap steps there may be no `store` at all, and the node would create an empty one that the
/// rerun then refuses to replace; with the swap done the engine refuses the store itself
/// (`RESTORING`). Both are RGN-3002.
fn refuse_unfinished_restore(fs: &dyn FileSystem, data_dir: &Path) -> Result<()> {
    let journal = data_dir.join(rustegon_backup::offline::JOURNAL_FILE);
    match fs.open(&journal, OpenMode::Read) {
        Ok(_) => Err(Error::new(
            ErrorCode::Unavailable,
            format!(
                "{} holds an unfinished offline restore ({}); rerun the same `rustegon backup restore` or `rustegon snapshot restore` command to finish it",
                data_dir.display(),
                journal.display()
            ),
        )
        .with_detail("reason", "restore_in_progress")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::new(
            ErrorCode::Unavailable,
            format!("{}: {e}", journal.display()),
        )),
    }
}

/// Startup step 4 (module docs): the engine, with the PITR archive floor when archiving is on
/// (in `log_options`), on a Raft replica in cluster mode (`cluster`).
#[allow(clippy::too_many_arguments)]
fn open_engine(
    fs: &Arc<dyn FileSystem>,
    store_dir: &Path,
    clock: &Arc<dyn Clock>,
    rng: &Arc<dyn Rng>,
    storage: &StorageSettings,
    kek: Option<Arc<dyn KekProvider>>,
    log_options: LogStoreOptions,
    cluster: Option<ClusterReplication>,
) -> Result<Arc<EmbeddedDb>> {
    let (fs, clock, rng) = (Arc::clone(fs), Arc::clone(clock), Arc::clone(rng));
    let options = EngineOptions::from_settings(storage);
    let engine = Arc::new(match cluster {
        None => {
            EmbeddedDb::open_with_log_options(fs, store_dir, clock, rng, options, kek, log_options)?
        }
        Some(cluster) => EmbeddedDb::open_cluster(
            fs,
            store_dir,
            clock,
            rng,
            options,
            kek,
            log_options,
            cluster,
        )?,
    });
    tracing::info!(
        store = %store_dir.display(),
        encrypted = engine.is_encrypted(),
        cluster = engine.is_cluster(),
        "store opened"
    );
    if let Some(n) = engine.plaintext_sst_count().filter(|&n| n > 0) {
        // Storage-engine.md §7: a store switched to encryption keeps the files written before
        // the switch until compaction rewrites them; say so at every start (PD-057).
        tracing::warn!(
            plaintext_files = n,
            "encryption at rest is on, but data files written before it was enabled are still \
             plaintext; they are encrypted as compaction rewrites them"
        );
    }
    Ok(engine)
}

/// Startup step 4, PITR part (module docs): refuses a second node on the same data directory
/// before the archiver state is touched. The engine's own lock check comes later (it needs the
/// archive floor at open); this earlier check keeps a node that is about to fail from creating
/// a timeline under a running one. Two nodes starting at the same instant on a fresh data
/// directory can still both get here; the loser fails at the engine lock, and the timeline file
/// it may have written only means a new timeline at the next start (backups taken meanwhile
/// keep pointing at the archive of the timeline they were taken under).
fn prepare_pitr(
    settings: &BackupSettings,
    policy: &DestinationPolicy,
    fs: &Arc<dyn FileSystem>,
    rng: &dyn Rng,
    store_dir: &Path,
) -> Result<Option<PreparedPitr>> {
    if !settings.pitr.enabled {
        return Ok(None);
    }
    if rustegon_engine::embedded::StoreLock::is_held(fs.as_ref(), store_dir)? {
        return Err(Error::new(
            ErrorCode::Unavailable,
            format!(
                "{}: the store is in use by another process",
                store_dir.display()
            ),
        ));
    }
    crate::pitr::prepare(&settings.pitr, policy, settings, fs, rng, store_dir)
}

/// The engine backup backend (M13a lane BE): physical backups staged and snapshots kept under
/// `data_dir`, manifests naming this node, for an encrypted store its KEK id (PD-064) and, with
/// archiving on, the PITR timeline (lane BF).
fn backup_backend(
    engine: &Arc<EmbeddedDb>,
    fs: &Arc<dyn FileSystem>,
    clock: &Arc<dyn Clock>,
    rng: &Arc<dyn Rng>,
    data_dir: &Path,
    pitr_timeline: Option<String>,
) -> Result<EngineBackupBackend> {
    let mut config = PhysicalConfig::new(
        data_dir.to_path_buf(),
        SourceInfo {
            cluster_id: SINGLE_NODE_CLUSTER_ID.to_owned(),
            node_id: format!("node{SINGLE_NODE_ID}"),
            server_version: env!("CARGO_PKG_VERSION").to_owned(),
        },
    );
    // A backup taken with archiving on names the archive that continues it (FR-BKP-002).
    config.pitr_timeline = pitr_timeline;
    // One `<id>.bak` file per backup (ADR-037).
    config.single_file = true;
    let physical = PhysicalBackups::open(
        Arc::clone(engine),
        Arc::clone(fs),
        Arc::clone(clock),
        Arc::clone(rng),
        config,
    )?;
    Ok(EngineBackupBackend::new(Arc::clone(engine), physical))
}

/// The backup destination allowlist (PD-082): `[backup] allowed_destinations` plus the
/// default `<data_dir>/backups`. A relative data directory (development default) is made
/// absolute first, since destinations of requests must be absolute.
fn backup_policy(settings: &BackupSettings, data_dir: &Path) -> Result<DestinationPolicy> {
    let data_dir = std::path::absolute(data_dir).map_err(|e| io_error(data_dir, &e))?;
    let policy = DestinationPolicy::from_settings(settings, &data_dir.join(DEFAULT_BACKUP_DIR))?;
    for entry in policy.entries() {
        tracing::info!(destination = %entry, "backup destination allowed");
    }
    Ok(policy)
}

/// The KEK provider of `[storage]` (security.md §6, PD-057), or `None` without encryption at
/// rest. The `env` provider reads the variable from the environment captured at startup and
/// then wipes the value from that copy (it is also re-read for runtime setting reloads, which
/// never need it). The process environment itself keeps the variable: removing it is unsound
/// once threads run, so deployments that must not expose it to same-user processes use the
/// `file` provider (docker.md, PD-057).
pub(crate) fn encryption_key(
    storage: &StorageSettings,
    fs: &Arc<dyn FileSystem>,
    sources: &mut Sources,
) -> Result<Option<Arc<FileKekProvider>>> {
    if storage.kek_from_kms() {
        // PD-762: one KMS call decrypts the wrapped local KEK; a KMS that cannot be reached or
        // refuses stops the start with RGN-4006 before the data directory is touched.
        let kek = rustegon_security::kms::load_kek(
            storage,
            &rustegon_security::kms::KmsIo {
                fs: Arc::clone(fs),
                http: rustegon_net::http::HttpIo::production(),
            },
        )?;
        tracing::info!(provider = %storage.encryption_key_provider, kms_key = %storage.kms.key, kek_id = %kek.key_id(), "encryption at rest enabled");
        return Ok(Some(kek));
    }
    let fs = fs.as_ref();
    let lookup = |name: &str| {
        sources
            .env
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| Zeroizing::new(v.clone()))
    };
    let provider = storage.kek_provider(fs, &lookup)?;
    if storage.kek_from_env() {
        for (key, value) in &mut sources.env {
            if *key == storage.encryption_key_env {
                value.zeroize();
            }
        }
        sources
            .env
            .retain(|(key, _)| *key != storage.encryption_key_env);
    }
    if let Some(kek) = &provider {
        // The id is a key check value, not the key; it lets an operator tell keys apart.
        tracing::info!(provider = %storage.encryption_key_provider, kek_id = %kek.key_id(), "encryption at rest enabled");
    }
    Ok(provider)
}

/// Reads the operator's admin password file: the whole content minus one trailing line ending.
fn read_password_file(fs: &dyn FileSystem, path: &Path) -> Result<SecretString> {
    let file = fs
        .open(path, OpenMode::Read)
        .map_err(|e| io_error(path, &e))?;
    let size = file.size().map_err(|e| io_error(path, &e))?;
    if size > MAX_PASSWORD_FILE {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("{}: admin password file too large", path.display()),
        ));
    }
    let len =
        usize::try_from(size).map_err(|_| io_error(path, &io::ErrorKind::InvalidData.into()))?;
    let mut raw = Zeroizing::new(vec![0u8; len]);
    file.read_exact_at(&mut raw, 0)
        .map_err(|e| io_error(path, &e))?;
    let text = std::str::from_utf8(&raw).map_err(|_| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("{}: admin password file is not UTF-8", path.display()),
        )
    })?;
    let text = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    Ok(secret(text))
}

fn exists(fs: &dyn FileSystem, path: &Path) -> Result<bool> {
    match fs.open(path, OpenMode::Read) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io_error(path, &e)),
    }
}

/// First-admin bootstrap (security.md §2.2, FR-SEC-003): runs only while the store has no
/// user. A provided password must pass the policy; otherwise a generated one is written to
/// `<data_dir>/initial-admin-password` (owner-only, never overwritten) and only its path is
/// printed and logged.
fn bootstrap(
    security: &Security,
    engine: &EmbeddedDb,
    fs: &dyn FileSystem,
    data_dir: &Path,
    password_file: Option<&Path>,
    turnkey: bool,
) -> Result<()> {
    if password_file.is_none() && turnkey {
        if let BootstrapOutcome::Created(_) =
            security.bootstrap_if_needed(DEFAULT_ADMIN_USER, AdminPassword::Turnkey)?
        {
            // The password is the documented one; it is still never logged (ADR-036).
            tracing::warn!(
                user = DEFAULT_ADMIN_USER,
                "first administrator created with the turnkey bootstrap password; it must be \
                 changed at first login and is accepted only while every listener is on loopback"
            );
        }
        return Ok(());
    }
    if let Some(path) = password_file {
        let password = read_password_file(fs, path)?;
        if let BootstrapOutcome::Created(_) =
            security.bootstrap_if_needed(DEFAULT_ADMIN_USER, AdminPassword::Provided(password))?
        {
            tracing::info!(
                user = DEFAULT_ADMIN_USER,
                "first administrator created with the provided password"
            );
        }
        return Ok(());
    }
    let file = data_dir.join(INITIAL_ADMIN_PASSWORD_FILE);
    if exists(fs, &file)? {
        // Normal on every restart. On a store without users it is a leftover: generating a new
        // password could not be written (the file is never overwritten) and the admin would be
        // unreachable, so refuse instead.
        let bootstrapped =
            engine.system_transaction(|h| is_bootstrapped(&EngineTxn(h)).map_err(Error::from))?;
        if !bootstrapped {
            return Err(Error::new(
                ErrorCode::PreconditionFailed,
                format!(
                    "{} exists but the store has no user; remove the stale file to bootstrap \
                     a new administrator",
                    file.display()
                ),
            ));
        }
        return Ok(());
    }
    let BootstrapOutcome::Created(created) =
        security.bootstrap_if_needed(DEFAULT_ADMIN_USER, AdminPassword::Generate)?
    else {
        return Ok(());
    };
    let password = created.generated_password.ok_or_else(|| {
        Error::new(
            ErrorCode::Internal,
            "bootstrap generated no password for the first administrator",
        )
    })?;
    // Committed before the file is written: a crash in between loses the password of a store
    // that holds nothing else yet (recover by removing the data directory, or provide
    // `--admin-password-file`). Generating it outside the bootstrap would need the policy and
    // `must_change_password` handling duplicated here (PD-054).
    let path = write_initial_password(fs, data_dir, &password)?;
    drop(password);
    tracing::info!(
        user = DEFAULT_ADMIN_USER,
        path = %path.display(),
        "first administrator created; its generated password is in the file (change it at \
         first login)"
    );
    // Printed once, path only: stdout may end up in a service journal.
    let mut out = io::stdout().lock();
    let _ = writeln!(
        out,
        "rustegond: initial password of user {DEFAULT_ADMIN_USER} written to {}",
        path.display()
    );
    let _ = out.flush();
    Ok(())
}

/// ADR-036 safeguard: while `admin` still has the turnkey bootstrap password, every client
/// listener must be on loopback, else the start is refused. Checked at every start (not only
/// the first), so editing the listen address before changing the password cannot expose it.
fn refuse_exposed_turnkey_password(engine: &EmbeddedDb, listen: &ListenSettings) -> Result<()> {
    let exposed: Vec<_> = [listen.grpc_addr()?, listen.http_addr()?]
        .into_iter()
        .filter(|a| !a.ip().is_loopback())
        .collect();
    if exposed.is_empty() {
        return Ok(());
    }
    let admin = engine
        .system_transaction(|h| get_user(&EngineTxn(h), DEFAULT_ADMIN_USER).map_err(Error::from))?;
    // PBKDF2 outside the transaction (users.rs `prepare_user`).
    if !admin.as_ref().is_some_and(has_turnkey_password) {
        return Ok(());
    }
    let list = exposed
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    Err(Error::new(
        ErrorCode::InvalidArgument,
        format!(
            "user {DEFAULT_ADMIN_USER} still has the turnkey bootstrap password and a listener \
             is not on loopback ({list}); sign in on http://localhost and change the password \
             first, or set [listen] to 127.0.0.1 (ADR-036)"
        ),
    )
    .with_detail("reason", "turnkey_password_exposed"))
}

async fn wait_stop(mut stop: watch::Receiver<bool>) {
    // A dropped sender also means stop.
    let _ = stop.wait_for(|stopped| *stopped).await;
}

/// Exports the node certificate's expiry as `rustegon_cert_expiry_seconds{cert="node"}`
/// (security.md §5; PD-059). The reloadable certificate is read at every scrape, so a renewal
/// shows at once.
fn export_cert_expiry(services: &Services, cert: &Arc<ReloadableCert>) {
    let cert = Arc::clone(cert);
    services
        .metrics()
        .register_cert("node", Arc::new(move || cert.expiry_seconds()));
}

/// First shutdown step (PD-059): the readiness probe answers 503 `draining`, and the node keeps
/// serving for `delay` so load balancers stop routing to it before the listeners close.
async fn report_draining(services: &Services, delay: Duration, clock: &dyn Clock, reason: &str) {
    services.readiness().mark_draining();
    if !delay.is_zero() {
        tracing::info!(
            reason,
            delay_secs = delay.as_secs(),
            "shutdown requested; reporting not ready before draining"
        );
        clock.sleep(delay).await;
    }
}

/// `reason` detail of [`store_failure`]'s error.
const STORE_FAILED: &str = "store_failed";
/// How often [`store_failure`] looks; it reads three flags.
const STORE_FAILURE_POLL: Duration = Duration::from_millis(100);

/// Completes when a critical write of the store failed, with the error the process ends with
/// (ADR-053): what is durable is unknown until the store is opened again, by the supervisor's
/// restart.
async fn store_failure(engine: &EmbeddedDb, clock: &dyn Clock) -> Error {
    loop {
        if let Some(cause) = engine.failure() {
            let message = format!("the store failed and must be opened again: {cause}");
            return Error::new(ErrorCode::Internal, message).with_detail("reason", STORE_FAILED);
        }
        clock.sleep(STORE_FAILURE_POLL).await;
    }
}

/// Whether [`run`] ended because the store failed.
pub fn is_store_failure(e: &Error) -> bool {
    e.details().get("reason").is_some_and(|r| r == STORE_FAILED)
}

/// Binds the listeners, serves until shutdown, then runs the shutdown sequence.
// A linear startup/shutdown script: it reads top to bottom, and splitting it further would
// scatter the order the module docs describe.
#[allow(clippy::too_many_lines)]
async fn serve(
    node: Node,
    signals: Signals,
    stop: Option<&mut oneshot::Receiver<&'static str>>,
    on_ready: Option<Box<dyn FnOnce() + Send>>,
) -> Result<Served> {
    let Node {
        services,
        transport,
        listen,
        gui,
        reload_period,
        gc_ttl,
        subscription_retention,
        ttl_pacing,
        space,
        clock,
        engine,
        pitr,
        scheduler,
        restore,
        restart,
        control,
        cluster,
        version,
    } = node;
    let grace = listen.shutdown_grace();
    let tls = transport.listener.is_tls();
    let bind_error =
        |e: rustegon_server::ServerError| Error::new(ErrorCode::Internal, e.to_string());
    let grpc_options = GrpcServerOptions {
        shutdown_grace: grace,
        ..GrpcServerOptions::default()
    };
    // The forwarded calls of peers (cluster mode, PD-480): the same services and limits.
    if let Some(cluster) = &cluster {
        cluster.serve_forwarded(ForwardedServer::new(&services, &grpc_options));
    }
    let grpc = GrpcServer::bind(
        &TokioNetwork,
        listen.grpc_addr()?,
        transport.listener.clone(),
        &services,
        grpc_options,
    )
    .await
    .map_err(bind_error)?;
    let rest = RestServer::bind(
        &TokioNetwork,
        listen.http_addr()?,
        transport.listener,
        &services,
        RestServerOptions {
            shutdown_grace: grace,
            ..RestServerOptions::default()
        },
    )
    .await
    .map_err(bind_error)?;
    let rest = if gui.enabled {
        if !crate::gui::is_built() {
            tracing::warn!("this build has no GUI (gui/dist was empty): /ui answers 503");
        }
        rest.with_gui(Arc::new(crate::gui::EmbeddedGui))
    } else {
        rest
    };
    let (grpc_addr, http_addr) = (grpc.local_addr(), rest.local_addr());

    if let Some(cert) = &transport.cert {
        export_cert_expiry(&services, cert);
    }
    let reload_now = Arc::new(Notify::new());
    let reload_task = match transport.cert {
        Some(cert) => tokio::spawn(tls::reload_loop(
            cert,
            Arc::clone(&clock),
            reload_period,
            Arc::clone(&reload_now),
        )),
        None => tokio::spawn(tls::plain_text_warning_loop(Arc::clone(&clock))),
    };
    let mut maintenance = Maintenance::start(
        &engine,
        &clock,
        default_max_subcompactions(),
        GcWindows {
            ttl: gc_ttl,
            subscription_retention,
        },
        ttl_pacing,
    );
    maintenance.watch_space(&engine, &clock, space);
    maintenance.resume_index_builds(&engine, &clock);
    let schedules = tokio::spawn(scheduler.run());
    let pitr = pitr.map(|(prepared, kek)| {
        let (task, metrics) = PitrTask::start(prepared, &engine, &clock, kek);
        services.metrics().register_pitr(metrics);
        task
    });
    // Kept only for the shutdown checkpoint below.
    let checkpoint_engine = engine;

    let (stop_tx, stop_rx) = watch::channel(false);
    let grpc_task = tokio::spawn(grpc.serve(wait_stop(stop_rx.clone())));
    let rest_task = tokio::spawn(rest.serve(wait_stop(stop_rx)));
    services.readiness().mark_serving();
    control.serving.store(true, Ordering::SeqCst);
    tracing::info!(grpc = %grpc_addr, http = %http_addr, tls, "rustegond ready");
    {
        // One machine-readable line for supervisors and tests (the ports may be ephemeral).
        let mut out = io::stdout().lock();
        let _ = writeln!(out, "rustegond ready grpc={grpc_addr} http={http_addr}");
        let _ = out.flush();
    }
    crate::sd_notify::ready();
    if let Some(on_ready) = on_ready {
        on_ready();
    }

    let mut cluster = cluster;
    // The clock offset monitor's verdict (crate::cluster, PD-410): the store is fenced already,
    // the node drains like any shutdown and the process then fails with the report.
    let clock_fault = async {
        match cluster.as_mut() {
            Some(c) => c.clock_fault().await,
            None => std::future::pending().await,
        }
    };
    let mut fault = None;
    let (reason, served) = tokio::select! {
        // Nothing below runs: no drain, no flush, nothing new on a disk that just failed.
        failed = store_failure(&checkpoint_engine, clock.as_ref()) => {
            services.readiness().mark_draining();
            crate::sd_notify::stopping();
            return Err(failed);
        }
        reason = signals.wait_for_shutdown(Arc::clone(&reload_now), stop) => {
            (reason, Served::Stopped)
        }
        // The same graceful shutdown, without leaving the process (ADR-037).
        Ok(_) = restore => ("online restore", Served::Restore),
        Ok(()) = restart => ("restart", Served::Restart),
        report = clock_fault => {
            fault = Some((ErrorCode::Unavailable, "clock_offset", report));
            ("clock offset exceeded", Served::Stopped)
        }
        // The cluster left this binary behind (PD-777): the same drain, then the failure.
        report = version.run(Arc::clone(&checkpoint_engine), Arc::clone(&clock)) => {
            fault = Some((ErrorCode::VersionIncompatible, "cluster_version", report));
            ("cluster version incompatible", Served::Stopped)
        }
    };
    crate::sd_notify::stopping();
    report_draining(&services, listen.drain_delay(), clock.as_ref(), reason).await;
    tracing::info!(reason, "shutdown requested; draining listeners");
    let _ = stop_tx.send(true);
    for (name, task) in [("gRPC", grpc_task), ("REST", rest_task)] {
        if let Err(e) = task.await {
            tracing::error!(listener = name, error = %e, "listener task failed");
        }
    }
    reload_task.abort();
    if let Some(data) = services.data().cloned() {
        match tokio::task::spawn_blocking(move || data.shutdown_blocking()).await {
            Ok(summary) => tracing::info!(
                transactions_rolled_back = summary.transactions_rolled_back,
                cursors_closed = summary.cursors_closed,
                "open transactions and cursors released"
            ),
            Err(e) => tracing::error!(error = %e, "releasing transactions and cursors failed"),
        }
    }
    // A backup already started on the blocking pool finishes; a job is adopted by its lease.
    schedules.abort();
    maintenance.stop(clock.as_ref()).await;
    if let Some(pitr) = pitr {
        pitr.stop(clock.as_ref()).await;
    }
    if let Some(cluster) = cluster {
        cluster.stop();
    }
    shutdown_checkpoint(checkpoint_engine).await;
    // Last references to the security layer (audit log) and, unless a resumed index build is
    // still running, the engine.
    drop(services);
    if let Some((code, reason, report)) = fault {
        // A supervisor restarts the node; it stops again until the cause is fixed.
        return Err(Error::new(code, report).with_detail("reason", reason));
    }
    match served {
        Served::Stopped => tracing::info!("rustegond stopped"),
        Served::Restore => tracing::info!("stopped serving for the online restore"),
        Served::Restart => tracing::info!("stopped serving for the restart"),
    }
    Ok(served)
}

/// Shutdown checkpoint (module docs): memtables to SSTs, covered log entries purged. A failure
/// loses nothing (every acknowledged commit is in the log) and is only logged.
async fn shutdown_checkpoint(engine: Arc<EmbeddedDb>) {
    match tokio::task::spawn_blocking(move || engine.flush()).await {
        Ok(Ok(())) => tracing::info!("memtables flushed"),
        Ok(Err(e)) => tracing::error!(error = %e, "shutdown flush failed; the log keeps the data"),
        Err(e) => tracing::error!(error = %e, "shutdown flush task failed"),
    }
}
