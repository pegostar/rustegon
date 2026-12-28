// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Settings sections owned by the server binary and the full registry of `rustegond`
//! (system-overview.md §8, security.md §5, PD-054).
//!
//! - `[listen]`: client listener addresses (gRPC 7700, REST 7780) and the shutdown drain time;
//! - `[security]`: the TLS switch (`tls`, ADR-034), the default certificate directory and the
//!   key file sealing cursor continuation tokens;
//! - `[gui]`: whether the REST listener serves the embedded GUI under `/ui` (ADR-027, PD-130);
//! - `[gc]`: how much MVCC history the background GC keeps (`ttl_secs`, PD-232);
//! - `[closed_ts]`: how far resolved (closed) timestamps trail the clock
//!   (`target_duration_ms`, replication.md §5, PD-335);
//! - `[cdc]`: how long a data subscription holds MVCC GC back
//!   (`subscription_retention_secs`, PD-338);
//! - `[ttl]`: pacing of the TTL sweeper (`interval_secs`, `rate`, `max_lag_secs`; PD-390);
//! - `[import]`: limits of the bulk import fast path and of the logical restore that uses it
//!   (FR-BLK-002, bulk-import.md §4, §6; PD-326);
//! - `[tls]`: certificate, key and CA paths (defaulting to files in `security.certs_dir`), the
//!   client-certificate policy, the minimum TLS version and the reload intervals;
//! - `[cluster]`: cluster mode over Raft replicas (M5 lane WR): this node's id, the peer
//!   listener and the static peer list (`[raft]` comes from `rustegon-raft`).
//!
//! Every value here is static: listeners, certificates paths and keys are read at startup.
//! Certificate *contents* are reloaded at runtime (FR-TLS-003), their paths are not.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use rustegon_common::{
    Error, ErrorCode, Result,
    logging::LogSettings,
    settings::{FieldSpec, Kind, Mutability, NodeSettings, Registry, Sensitivity, Settings},
};
use rustegon_net::{ClientCertPolicy, TlsMinVersion, TlsSettings};
use rustegon_server::security::register_security_settings;
use rustegon_storage::settings::StorageSettings;
use serde::{Deserialize, Serialize};

/// Every settings section known to the server. New crates register theirs here.
///
/// # Errors
/// A section registered twice (a programming error).
pub fn registry() -> Result<Registry> {
    let mut registry = Registry::new();
    registry
        .register::<NodeSettings>()?
        .register::<LogSettings>()?
        .register::<StorageSettings>()?
        .register::<ListenSettings>()?
        .register::<SecuritySettings>()?
        .register::<TlsFileSettings>()?
        .register::<GuiSettings>()?
        .register::<GcSettings>()?
        .register::<ClosedTsSettings>()?
        .register::<CdcSettings>()?
        .register::<TtlSettings>()?
        .register::<XdcSettings>()?
        .register::<UpgradeSettings>()?
        .register::<ImportSettings>()?
        .register::<ClusterSettings>()?
        .register::<RangeSettings>()?
        .register::<rustegon_raft::RaftSettings>()?
        .register::<rustegon_backup::BackupSettings>()?;
    register_security_settings(&mut registry)?;
    Ok(registry)
}

const fn spec(name: &'static str, kind: Kind, doc: &'static str) -> FieldSpec {
    FieldSpec {
        name,
        kind,
        mutability: Mutability::Static,
        sensitivity: Sensitivity::Public,
        doc,
    }
}

/// `[listen]`: client listener addresses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ListenSettings {
    /// Client gRPC listener, `ip:port` (protocol.md §1: 7700).
    pub grpc: String,
    /// REST listener, `ip:port` (protocol.md §1: 7780).
    pub http: String,
    /// How long shutdown waits for in-flight requests before closing connections.
    pub shutdown_grace_secs: u64,
    /// How long a shutdown keeps serving with `/api/v1/health/ready` answering 503 before the
    /// listeners stop accepting, so load balancers stop routing first (PD-059).
    pub drain_delay_secs: u64,
}

impl Default for ListenSettings {
    fn default() -> Self {
        // Loopback by default (security.md §1: minimal listener exposure on a single node until
        // the operator chooses an address).
        Self {
            grpc: "127.0.0.1:7700".into(),
            http: "127.0.0.1:7780".into(),
            shutdown_grace_secs: 30,
            drain_delay_secs: 0,
        }
    }
}

impl ListenSettings {
    /// The gRPC address.
    ///
    /// # Errors
    /// `RGN-1001` for a value that is not `ip:port` (checked on load already).
    pub fn grpc_addr(&self) -> Result<SocketAddr> {
        parse_addr("listen.grpc", &self.grpc)
    }

    /// The REST address.
    ///
    /// # Errors
    /// As [`Self::grpc_addr`].
    pub fn http_addr(&self) -> Result<SocketAddr> {
        parse_addr("listen.http", &self.http)
    }

    /// The drain period of a graceful shutdown.
    #[must_use]
    pub fn shutdown_grace(&self) -> Duration {
        Duration::from_secs(self.shutdown_grace_secs)
    }

    /// How long a shutdown reports not-ready before it stops accepting.
    #[must_use]
    pub fn drain_delay(&self) -> Duration {
        Duration::from_secs(self.drain_delay_secs)
    }
}

fn parse_addr(key: &str, value: &str) -> Result<SocketAddr> {
    value.parse().map_err(|_| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("{key} = {value:?} is not an ip:port address"),
        )
    })
}

impl Settings for ListenSettings {
    const SECTION: &'static str = "listen";
    const FIELDS: &'static [FieldSpec] = &[
        spec(
            "grpc",
            Kind::String,
            "Client gRPC listener address (ip:port); port 0 picks a free port.",
        ),
        spec(
            "http",
            Kind::String,
            "REST listener address (ip:port); port 0 picks a free port.",
        ),
        spec(
            "shutdown_grace_secs",
            Kind::Integer { min: 0, max: 600 },
            "Seconds a graceful shutdown waits for in-flight requests.",
        ),
        spec(
            "drain_delay_secs",
            Kind::Integer { min: 0, max: 600 },
            "Seconds a shutdown keeps serving with the readiness probe failing before it stops \
             accepting connections.",
        ),
    ];

    fn validate(&self) -> std::result::Result<(), String> {
        let grpc = parse_addr("grpc", &self.grpc).map_err(|e| e.message().to_owned())?;
        let http = parse_addr("http", &self.http).map_err(|e| e.message().to_owned())?;
        if grpc == http && grpc.port() != 0 {
            return Err(format!("grpc and http must differ (both {grpc})"));
        }
        Ok(())
    }
}

/// `[gui]`: the embedded GUI (ADR-027, PD-130).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GuiSettings {
    /// Serve the GUI under `/ui` of the REST listener (and redirect `/` there).
    pub enabled: bool,
}

impl Default for GuiSettings {
    fn default() -> Self {
        Self { enabled: true }
    }
}

impl Settings for GuiSettings {
    const SECTION: &'static str = "gui";
    const FIELDS: &'static [FieldSpec] = &[spec(
        "enabled",
        Kind::Bool,
        "Serve the embedded GUI under /ui of the REST listener; false = /ui is an unknown path.",
    )];
}

/// Default `gc.ttl_secs`: 4 h of MVCC history (ADR-005, storage-engine.md §11).
pub const DEFAULT_GC_TTL_SECS: u64 = 4 * 3600;
/// Smallest `gc.ttl_secs`: 10 min (storage-engine.md §11), far above `txn.max_duration` (60 s),
/// so GC never removes a version a read-write transaction can still read.
const MIN_GC_TTL_SECS: i64 = 600;
// The creation rule of protected timestamps (ADR-048 point 5) relies on this minimum.
#[allow(clippy::cast_sign_loss)]
const _: () = assert!(
    MIN_GC_TTL_SECS as u64 == rustegon_engine::embedded::GC_MIN_TTL.as_secs(),
    "gc.ttl_secs minimum and the engine's GC_MIN_TTL must agree"
);
/// Largest `gc.ttl_secs`: 30 days.
const MAX_GC_TTL_SECS: i64 = 30 * 86_400;

/// `[gc]`: MVCC garbage collection (storage-engine.md §11, PD-232).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GcSettings {
    /// MVCC history kept, in seconds: versions shadowed for longer are collected, and reads
    /// older than this fail with the retryable `RGN-2007`.
    pub ttl_secs: u64,
}

impl Default for GcSettings {
    fn default() -> Self {
        Self {
            ttl_secs: DEFAULT_GC_TTL_SECS,
        }
    }
}

impl GcSettings {
    /// The TTL as a duration.
    #[must_use]
    pub fn ttl(&self) -> Duration {
        Duration::from_secs(self.ttl_secs)
    }
}

impl Settings for GcSettings {
    const SECTION: &'static str = "gc";
    const FIELDS: &'static [FieldSpec] = &[spec(
        "ttl_secs",
        Kind::Integer {
            min: MIN_GC_TTL_SECS,
            max: MAX_GC_TTL_SECS,
        },
        "Seconds of MVCC history kept (600..2592000): older overwritten or deleted versions \
         are removed, and reads further in the past fail with RGN-2007.",
    )];
}

/// Largest `closed_ts.target_duration_ms`: 1 min, far below the smallest `gc.ttl_secs`, so a
/// resolved timestamp is never below the GC threshold.
const MAX_CLOSED_TS_TARGET_MS: i64 = 60_000;
/// Smallest `closed_ts.target_duration_ms` in cluster mode: twice `max_clock_offset` (500 ms,
/// consistency.md §6). A new leader's clock may be that far behind the old one's; its writes
/// must still land above every timestamp the old leader resolved (PD-311).
pub const MIN_CLUSTER_CLOSED_TS_TARGET_MS: u64 = 1000;
/// Default `closed_ts.publish_interval_ms` (replication.md §5).
pub const DEFAULT_CLOSED_TS_PUBLISH_INTERVAL_MS: u64 = 200;

/// `[closed_ts]`: closed timestamps (replication.md §5; PD-335). Today the one consumer is
/// change data capture: a resolved timestamp is `now − target_duration`, held below open
/// intents (data-model.md §9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClosedTsSettings {
    /// How far resolved timestamps trail the clock, in milliseconds: the delay of change
    /// events, and the age above which a serializable transaction is pushed by an open
    /// change stream or subscription.
    pub target_duration_ms: u64,
    /// How often the leaseholder of a range publishes its closed timestamp in cluster mode, in
    /// milliseconds (replication.md §5); 0: only change streams publish one, at each poll.
    pub publish_interval_ms: u64,
}

impl Default for ClosedTsSettings {
    fn default() -> Self {
        Self {
            target_duration_ms: u64::try_from(
                rustegon_engine::embedded::DEFAULT_CDC_LAG.as_millis(),
            )
            .unwrap_or(u64::MAX),
            publish_interval_ms: DEFAULT_CLOSED_TS_PUBLISH_INTERVAL_MS,
        }
    }
}

impl ClosedTsSettings {
    /// The publication interval; `None` when periodic publication is off.
    #[must_use]
    pub fn publish_interval(&self) -> Option<Duration> {
        (self.publish_interval_ms > 0).then(|| Duration::from_millis(self.publish_interval_ms))
    }

    /// The target as a duration.
    #[must_use]
    pub fn target_duration(&self) -> Duration {
        Duration::from_millis(self.target_duration_ms)
    }

    /// Cluster mode: the target must cover the clock offset between leaders.
    ///
    /// # Errors
    /// `RGN-1001` below [`MIN_CLUSTER_CLOSED_TS_TARGET_MS`].
    pub fn check_cluster(&self) -> Result<()> {
        if self.target_duration_ms < MIN_CLUSTER_CLOSED_TS_TARGET_MS {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "closed_ts.target_duration_ms = {} is below {MIN_CLUSTER_CLOSED_TS_TARGET_MS} \
                     (twice the maximum clock offset), the minimum in cluster mode",
                    self.target_duration_ms
                ),
            )
            .with_detail("field", "closed_ts.target_duration_ms"));
        }
        Ok(())
    }
}

impl Settings for ClosedTsSettings {
    const SECTION: &'static str = "closed_ts";
    const FIELDS: &'static [FieldSpec] = &[
        spec(
            "target_duration_ms",
            Kind::Integer {
                min: 0,
                max: MAX_CLOSED_TS_TARGET_MS,
            },
            "Milliseconds resolved timestamps trail the clock (0..60000, default 3000; at least \
             1000 in cluster mode): change events are delivered that much after their commit, \
             and an open change stream pushes serializable transactions older than this.",
        ),
        spec(
            "publish_interval_ms",
            Kind::Integer {
                min: 0,
                max: MAX_CLOSED_TS_TARGET_MS,
            },
            "Cluster mode: milliseconds between two closed timestamps the leaseholder of a \
             range publishes (0..60000, default 200; each one is a log entry; 0 = only change \
             streams publish one).",
        ),
    ];
}

/// Default `cdc.subscription_retention_secs`: 24 h.
pub const DEFAULT_SUBSCRIPTION_RETENTION_SECS: u64 = 86_400;

/// `[cdc]`: change data capture (data-model.md §9; PD-338).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CdcSettings {
    /// How long a data subscription that acknowledges nothing holds MVCC GC back at its
    /// oldest acknowledged frontier, in seconds; past it (and past `gc.ttl_secs`) the history
    /// is collected and the subscription fails with `RGN-1032`.
    pub subscription_retention_secs: u64,
}

impl Default for CdcSettings {
    fn default() -> Self {
        Self {
            subscription_retention_secs: DEFAULT_SUBSCRIPTION_RETENTION_SECS,
        }
    }
}

impl CdcSettings {
    /// The retention as a duration.
    #[must_use]
    pub fn subscription_retention(&self) -> Duration {
        Duration::from_secs(self.subscription_retention_secs)
    }
}

impl Settings for CdcSettings {
    const SECTION: &'static str = "cdc";
    const FIELDS: &'static [FieldSpec] = &[spec(
        "subscription_retention_secs",
        Kind::Integer {
            min: 0,
            max: MAX_GC_TTL_SECS,
        },
        "Seconds a data subscription holds MVCC history back at its oldest acknowledged \
         position (0..2592000, default 86400; values up to gc.ttl_secs change nothing): a \
         subscription idle for longer fails with RGN-1032, and until then its history uses disk.",
    )];
}

/// `[xdc]`: cross-datacenter streams (ADR-049 points 6 and 11, DEC-050 (3)).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct XdcSettings {
    /// Seconds this node, as a source, keeps a stream's history without a pull.
    pub max_retention_secs: u64,
    /// Milliseconds a stream job on this node, as a target, waits between two steps.
    pub poll_interval_ms: u64,
}

impl Default for XdcSettings {
    fn default() -> Self {
        Self {
            max_retention_secs: 86_400,
            poll_interval_ms: 1_000,
        }
    }
}

impl XdcSettings {
    /// The source's history retention ([`rustegon_engine::EmbeddedDb::set_xdc_max_retention`]).
    #[must_use]
    pub fn max_retention(&self) -> Duration {
        Duration::from_secs(self.max_retention_secs)
    }

    /// The target job's pause between two steps.
    #[must_use]
    pub fn poll_interval(&self) -> Duration {
        Duration::from_millis(self.poll_interval_ms)
    }
}

impl Settings for XdcSettings {
    const SECTION: &'static str = "xdc";
    const FIELDS: &'static [FieldSpec] = &[
        spec(
            "max_retention_secs",
            Kind::Integer {
                min: 60,
                max: 2_592_000,
            },
            "Cluster mode, as an XDC source: seconds a stream's history is kept without a pull \
             from its target (60..2592000, default 86400); a target away longer must re-create \
             its stream.",
        ),
        spec(
            "poll_interval_ms",
            Kind::Integer {
                min: 10,
                max: 60_000,
            },
            "Cluster mode, as an XDC target: milliseconds a stream job waits between two steps \
             (10..60000, default 1000).",
        ),
    ];
}

/// `[upgrade]`: rolling upgrades (FR-OPS-004, PD-777; database-engine.md §8.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpgradeSettings {
    /// Seconds every member must have run the new binary before the cluster version is
    /// finalized automatically; 0 = never.
    pub auto_finalize_after_secs: u64,
    /// Test only: the `major.minor` this node claims to run instead of its own.
    pub dev_binary_version: String,
}

impl Default for UpgradeSettings {
    fn default() -> Self {
        Self {
            auto_finalize_after_secs: 86_400,
            dev_binary_version: String::new(),
        }
    }
}

impl UpgradeSettings {
    /// The wait before the automatic finalization; `None`: finalize by hand only.
    #[must_use]
    pub fn auto_finalize_after(&self) -> Option<Duration> {
        (self.auto_finalize_after_secs > 0)
            .then(|| Duration::from_secs(self.auto_finalize_after_secs))
    }

    /// The version this node runs: the binary's, or the test override.
    ///
    /// # Errors
    /// `RGN-1001` for an override that is not `major.minor`.
    pub fn binary(&self) -> rustegon_common::Result<rustegon_cluster::version::Version> {
        let text = if self.dev_binary_version.is_empty() {
            env!("CARGO_PKG_VERSION")
        } else {
            &self.dev_binary_version
        };
        rustegon_cluster::version::Version::parse(text)
    }
}

impl Settings for UpgradeSettings {
    const SECTION: &'static str = "upgrade";
    const FIELDS: &'static [FieldSpec] = &[
        spec(
            "auto_finalize_after_secs",
            Kind::Integer {
                min: 0,
                max: 2_592_000,
            },
            "Rolling upgrade: seconds every member must have run the new version before the \
             cluster version is finalized automatically, after which the previous version \
             cannot come back (0..2592000, default 86400; 0 = only by `rustegon cluster \
             finalize-upgrade`).",
        ),
        spec(
            "dev_binary_version",
            Kind::String,
            "Tests only: the major.minor version this node claims to run instead of its own \
             (default empty). Never set it on a node with data to keep.",
        ),
    ];

    fn validate(&self) -> std::result::Result<(), String> {
        self.binary().map(|_| ()).map_err(|e| e.to_string())
    }
}

/// `[ttl]`: pacing of the `ttl_delete` job (FR-TTL-002, AC-TTL-001; indexing.md §5.4,
/// database-engine.md §7; PD-390).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TtlSettings {
    /// Seconds between two sweeper passes when nothing due is left.
    pub interval_secs: u64,
    /// Documents the sweeper deletes per second at most while the backlog is younger than
    /// half of `max_lag_secs`.
    pub rate: u64,
    /// Seconds within which an expired document is physically deleted: past half of it the
    /// sweeper stops pausing for `rate` until the backlog is gone.
    pub max_lag_secs: u64,
}

impl Default for TtlSettings {
    fn default() -> Self {
        Self {
            interval_secs: 60,
            rate: 10_000,
            max_lag_secs: 600,
        }
    }
}

impl TtlSettings {
    /// The sweeper's pacing.
    #[must_use]
    pub fn pacing(&self) -> crate::maintenance::TtlPacing {
        crate::maintenance::TtlPacing {
            interval: Duration::from_secs(self.interval_secs),
            rate: self.rate,
            max_lag: Duration::from_secs(self.max_lag_secs),
        }
    }
}

impl Settings for TtlSettings {
    const SECTION: &'static str = "ttl";
    const FIELDS: &'static [FieldSpec] = &[
        spec(
            "interval_secs",
            Kind::Integer { min: 1, max: 3600 },
            "Seconds between two passes of the TTL sweeper when no expired document is left \
             (1..3600, default 60; at most half of max_lag_secs).",
        ),
        spec(
            "rate",
            Kind::Integer {
                min: 1,
                max: 10_000_000,
            },
            "Expired documents the TTL sweeper deletes per second at most while its backlog is \
             younger than half of max_lag_secs (1..10000000, default 10000).",
        ),
        spec(
            "max_lag_secs",
            Kind::Integer {
                min: 2,
                max: 604_800,
            },
            "Seconds within which an expired document is physically deleted (2..604800, \
             default 600): past half of it the sweeper ignores rate until its backlog is gone.",
        ),
    ];

    fn validate(&self) -> std::result::Result<(), String> {
        // A due document can wait one interval for the next pass; the other half of the bound
        // is the catch-up time.
        if self.interval_secs.saturating_mul(2) > self.max_lag_secs {
            return Err(format!(
                "interval_secs = {} must be at most half of max_lag_secs = {}",
                self.interval_secs, self.max_lag_secs
            ));
        }
        Ok(())
    }
}

const MIB: i64 = 1 << 20;

/// `[import]`: limits of the bulk import fast path (FR-BLK-002, bulk-import.md §4, §6;
/// PD-326). They apply to every `ImportService.Import` and to the logical restore, which loads
/// through the same path; the per-request flags (`generate_ids`, `skip_validation`) come from
/// each request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ImportSettings {
    /// Bytes of index and document entries sorted in memory before a run is spilled to disk.
    pub sort_buffer: u64,
    /// Bytes of staging runs and sideloaded files one import may hold (`RGN-5004` beyond).
    pub max_staging_bytes: u64,
    /// Longest import, start to publish, in seconds (`RGN-5006` beyond).
    pub max_duration_secs: u64,
    /// Size at which a sideloaded SST is closed and the next one started.
    pub target_file_size: u64,
    /// Sideloaded bytes ingested per replicated command.
    pub ingest_group_bytes: u64,
}

impl Default for ImportSettings {
    fn default() -> Self {
        Self::from_options(&rustegon_engine::FastImportOptions::default())
    }
}

impl ImportSettings {
    fn from_options(o: &rustegon_engine::FastImportOptions) -> Self {
        Self {
            sort_buffer: o.sort_buffer as u64,
            max_staging_bytes: o.max_staging_bytes,
            max_duration_secs: o.max_duration.as_secs(),
            target_file_size: o.target_file_size,
            ingest_group_bytes: o.ingest_group_bytes,
        }
    }

    /// The engine options these settings give (the per-request flags at their defaults).
    #[must_use]
    pub fn options(&self) -> rustegon_engine::FastImportOptions {
        rustegon_engine::FastImportOptions {
            // Bounded by `FIELDS` (64 GiB), which fits the address space of every supported
            // (64-bit) target.
            sort_buffer: usize::try_from(self.sort_buffer).unwrap_or(usize::MAX),
            max_staging_bytes: self.max_staging_bytes,
            max_duration: Duration::from_secs(self.max_duration_secs),
            target_file_size: self.target_file_size,
            ingest_group_bytes: self.ingest_group_bytes,
            ..rustegon_engine::FastImportOptions::default()
        }
    }
}

impl Settings for ImportSettings {
    const SECTION: &'static str = "import";
    const FIELDS: &'static [FieldSpec] = &[
        spec(
            "sort_buffer",
            Kind::Integer {
                min: MIB,
                max: 64 << 30,
            },
            "Bytes of entries one bulk import sorts in memory before spilling a run (1 MiB..64 GiB, default 256 MiB).",
        ),
        spec(
            "max_staging_bytes",
            Kind::Integer {
                min: MIB,
                max: 1 << 50,
            },
            "Disk bytes of staging and sideloaded files one bulk import may hold; beyond it the import fails with RGN-5004 (default 256 GiB, at least sort_buffer).",
        ),
        spec(
            "max_duration_secs",
            Kind::Integer {
                min: 60,
                max: 7 * 86_400,
            },
            "Longest bulk import, start to publish, in seconds; beyond it the import fails with RGN-5006 (60..604800, default 21600).",
        ),
        spec(
            "target_file_size",
            Kind::Integer {
                min: MIB,
                max: 4 << 30,
            },
            "Size of the SST files a bulk import ingests (1 MiB..4 GiB, default 64 MiB).",
        ),
        spec(
            "ingest_group_bytes",
            Kind::Integer {
                min: MIB,
                max: 16 << 30,
            },
            "Bytes of SST files ingested per replicated command (1 MiB..16 GiB, default 256 MiB, at least target_file_size).",
        ),
    ];

    fn validate(&self) -> std::result::Result<(), String> {
        // A full sort buffer is spilled as one run: a quota below it fails every large import
        // at its first spill.
        if self.max_staging_bytes < self.sort_buffer {
            return Err(format!(
                "max_staging_bytes ({}) must be at least sort_buffer ({})",
                self.max_staging_bytes, self.sort_buffer
            ));
        }
        // A group holds at least one file; a smaller group size would be ignored silently.
        if self.ingest_group_bytes < self.target_file_size {
            return Err(format!(
                "ingest_group_bytes ({}) must be at least target_file_size ({})",
                self.ingest_group_bytes, self.target_file_size
            ));
        }
        Ok(())
    }
}

/// `[security]`: transport policy and key files of the node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecuritySettings {
    /// TLS on the client listeners. Off (plain text) by default on a single node; cluster mode
    /// refuses plain text (ADR-034, security.md §5).
    pub tls: bool,
    /// Directory of the default certificate files; default `<node.data_dir>/certs`.
    pub certs_dir: Option<PathBuf>,
    /// File of a 32-byte key (64 hex digits) sealing cursor continuation tokens, created
    /// owner-only if missing (PD-053, PD-054); must be the same on every node. Default: none,
    /// the key is derived from the cluster secret (PD-804).
    pub cursor_token_key_file: Option<PathBuf>,
    /// First start without `--admin-password-file`: create `admin` with the turnkey password
    /// `admin`, to be changed at first login (ADR-036; written by `rustegon init --turnkey`).
    /// The node refuses to start while that password is unchanged and a listener is not on
    /// loopback.
    pub turnkey_admin: bool,
}

impl SecuritySettings {
    /// The certificate directory.
    #[must_use]
    pub fn certs_dir(&self, data_dir: &Path) -> PathBuf {
        self.certs_dir
            .clone()
            .unwrap_or_else(|| data_dir.join("certs"))
    }
}

impl Settings for SecuritySettings {
    const SECTION: &'static str = "security";
    const FIELDS: &'static [FieldSpec] = &[
        spec(
            "tls",
            Kind::Bool,
            "TLS on the client listeners (single node; always on in cluster mode).",
        ),
        spec(
            "certs_dir",
            Kind::Path,
            "Directory of ca.crt, node.crt and node.key (default <data_dir>/certs).",
        ),
        spec(
            "cursor_token_key_file",
            Kind::Path,
            "Key file sealing cursor continuation tokens, the same on every node (default: none, a key derived from the cluster secret).",
        ),
        spec(
            "turnkey_admin",
            Kind::Bool,
            "First start: create admin/admin, to be changed at first login; loopback only (ADR-036).",
        ),
    ];

    fn validate(&self) -> std::result::Result<(), String> {
        for (name, path) in [
            ("certs_dir", &self.certs_dir),
            ("cursor_token_key_file", &self.cursor_token_key_file),
        ] {
            if path.as_ref().is_some_and(|p| p.as_os_str().is_empty()) {
                return Err(format!("{name} must not be empty"));
            }
        }
        Ok(())
    }
}

/// `[tls]` as configured in `rustegon.toml`. Unlike [`TlsSettings`] every path is optional and
/// defaults to a file in `security.certs_dir`; [`TlsFileSettings::resolve`] produces the
/// `rustegon-net` settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TlsFileSettings {
    /// PEM certificate chain of this node; default `<certs_dir>/node.crt`.
    pub cert_file: Option<PathBuf>,
    /// PEM private key of this node; default `<certs_dir>/node.key`.
    pub key_file: Option<PathBuf>,
    /// PEM cluster CA; default `<certs_dir>/ca.crt`.
    pub ca_file: Option<PathBuf>,
    /// CA for client certificates on the client ports; default `ca_file`.
    pub client_ca_file: Option<PathBuf>,
    /// Client-certificate policy of the client ports.
    pub client_cert: ClientCertPolicy,
    /// Minimum TLS version.
    pub min_version: TlsMinVersion,
    /// Fallback reload poll, seconds (security.md §5: 1 h).
    pub reload_poll_secs: u64,
    /// Change check of the certificate files, seconds; 0 disables it (PD-054).
    pub watch_secs: u64,
}

impl Default for TlsFileSettings {
    fn default() -> Self {
        Self {
            cert_file: None,
            key_file: None,
            ca_file: None,
            client_ca_file: None,
            client_cert: ClientCertPolicy::None,
            min_version: TlsMinVersion::Tls13,
            reload_poll_secs: rustegon_net::DEFAULT_RELOAD_POLL.as_secs(),
            watch_secs: 10,
        }
    }
}

impl TlsFileSettings {
    /// The `rustegon-net` settings with defaults filled from `certs_dir`.
    ///
    /// # Errors
    /// `RGN-1001` when the result does not validate.
    pub fn resolve(&self, certs_dir: &Path) -> Result<TlsSettings> {
        let or =
            |p: &Option<PathBuf>, name: &str| p.clone().unwrap_or_else(|| certs_dir.join(name));
        let settings = TlsSettings {
            cert_file: or(&self.cert_file, "node.crt"),
            key_file: or(&self.key_file, "node.key"),
            ca_file: or(&self.ca_file, "ca.crt"),
            client_ca_file: self.client_ca_file.clone(),
            client_cert: self.client_cert,
            min_version: self.min_version,
            reload_poll_secs: self.reload_poll_secs,
        };
        settings
            .validate()
            .map_err(|e| Error::new(ErrorCode::InvalidArgument, format!("[tls]: {e}")))?;
        Ok(settings)
    }

    /// Period of the certificate reload loop: the change check when enabled (it subsumes the
    /// slower poll, both re-read the same files), else the poll.
    #[must_use]
    pub fn reload_period(&self) -> Duration {
        let poll = self.reload_poll_secs.max(1);
        let secs = if self.watch_secs == 0 {
            poll
        } else {
            self.watch_secs.min(poll)
        };
        Duration::from_secs(secs)
    }
}

impl Settings for TlsFileSettings {
    const SECTION: &'static str = "tls";
    const FIELDS: &'static [FieldSpec] = &[
        spec(
            "cert_file",
            Kind::Path,
            "PEM certificate chain of this node (default <certs_dir>/node.crt).",
        ),
        spec(
            "key_file",
            Kind::Path,
            "PEM private key of this node (default <certs_dir>/node.key).",
        ),
        spec(
            "ca_file",
            Kind::Path,
            "PEM cluster CA (default <certs_dir>/ca.crt).",
        ),
        spec(
            "client_ca_file",
            Kind::Path,
            "CA verifying client certificates on the client ports (default ca_file).",
        ),
        spec(
            "client_cert",
            Kind::Enum(&["none", "optional"]),
            "Client certificates on the client ports: none or optional (X.509 login).",
        ),
        spec(
            "min_version",
            Kind::Enum(&["1.3", "1.2"]),
            "Minimum TLS version.",
        ),
        spec(
            "reload_poll_secs",
            Kind::Integer {
                min: 1,
                max: 604_800,
            },
            "Fallback certificate reload poll in seconds.",
        ),
        spec(
            "watch_secs",
            Kind::Integer { min: 0, max: 3600 },
            "Seconds between certificate file change checks (0 = off; SIGHUP reloads at once).",
        ),
    ];

    fn validate(&self) -> std::result::Result<(), String> {
        for (name, path) in [
            ("cert_file", &self.cert_file),
            ("key_file", &self.key_file),
            ("ca_file", &self.ca_file),
            ("client_ca_file", &self.client_ca_file),
        ] {
            if path.as_ref().is_some_and(|p| p.as_os_str().is_empty()) {
                return Err(format!("{name} must not be empty"));
            }
        }
        Ok(())
    }
}

/// `[range]`: the split and merge queue (distributed-architecture.md §4 table; FR-SHD-001,
/// PD-570…PD-574, PD-590…PD-593): thresholds of the size and load splits and of the merges,
/// and how often each node's queue looks at the ranges it serves. Cluster mode only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RangeSettings {
    /// A range larger than this many bytes splits at its approximate median key.
    pub max_bytes: u64,
    /// A range serving more requests per second than this, for `split_qps_secs`, splits at the
    /// load-weighted median of its sampled request keys.
    pub split_qps: u64,
    /// How long a range must stay above `split_qps`.
    pub split_qps_secs: u64,
    /// A range busier than this share of one core (percent) for `split_qps_secs` splits like
    /// a range above `split_qps` (PD-572, PD-711); 0 = off, the default until the busy-time
    /// accounting is validated (the §4 table's value is 50).
    pub split_cpu_percent: u64,
    /// Milliseconds between two passes of the split queue; 0 = no splits started by this node.
    pub queue_interval_ms: u64,
    /// Whether the size and load rules split ranges on their own. On by default (DEC-037,
    /// PD-584): change streams work on a store with several ranges since PD-578 (a), the
    /// cause of the earlier off default (DEC-036). `ALTER COLLECTION ... SPLIT AT` splits
    /// either way.
    pub auto_split: bool,
    /// Whether adjacent small, cold ranges merge on their own. On by default as `auto_split`
    /// (DEC-037, PD-593). Requested split points (`ALTER COLLECTION ... SPLIT AT`) are never
    /// merged across.
    pub auto_merge: bool,
    /// Ranges below this many bytes (each) may merge.
    pub merge_max_bytes: u64,
    /// Two ranges may merge while their combined QPS stays below this (each below half of it
    /// for `merge_after_secs`).
    pub merge_qps: u64,
    /// How long both ranges must stay small and cold before they merge.
    pub merge_after_secs: u64,
    /// Accepts `merge_qps` above `split_qps` with both queues on (PD-594 (b), PD-710): a range
    /// merged below `merge_qps` could then split again by load at once. Off by default; the
    /// process tests whose tiny `split_qps` sits below range 1's own system load set it.
    pub allow_merge_qps_above_split_qps: bool,
    /// Voters per range the allocator keeps (distributed-architecture.md §5; PD-673); 0 = no
    /// replica moves started by this node. Range 1 is on every member (PD-672).
    pub num_replicas: u64,
    /// Constraints on the localities of every range's replicas, each `+tier=value` (required)
    /// or `-tier=value` (prohibited) (PD-673).
    pub constraints: Vec<String>,
}

impl Default for RangeSettings {
    fn default() -> Self {
        let d = rustegon_cluster::split_queue::QueueOptions::default();
        Self {
            max_bytes: d.max_range_bytes,
            split_qps: d.split_qps,
            split_qps_secs: d.split_qps_duration.as_secs(),
            split_cpu_percent: d.split_cpu_percent,
            queue_interval_ms: 1000,
            auto_split: d.auto_split,
            auto_merge: d.merge_enabled,
            merge_max_bytes: d.merge_max_bytes,
            merge_qps: d.merge_qps,
            merge_after_secs: d.merge_duration.as_secs(),
            allow_merge_qps_above_split_qps: false,
            num_replicas: 3,
            constraints: Vec::new(),
        }
    }
}

impl RangeSettings {
    /// The queue's options.
    #[must_use]
    pub fn queue_options(&self) -> rustegon_cluster::split_queue::QueueOptions {
        rustegon_cluster::split_queue::QueueOptions {
            max_range_bytes: self.max_bytes,
            split_qps: self.split_qps,
            split_qps_duration: Duration::from_secs(self.split_qps_secs),
            split_cpu_percent: self.split_cpu_percent,
            merge_max_bytes: self.merge_max_bytes,
            merge_qps: self.merge_qps,
            merge_duration: Duration::from_secs(self.merge_after_secs),
            merge_enabled: self.auto_merge,
            auto_split: self.auto_split,
        }
    }

    /// The allocator's options (`rustegon_cluster::allocator`; checked on load).
    ///
    /// # Errors
    /// `RGN-1001` for a constraint that does not parse.
    pub fn allocator_options(&self) -> Result<rustegon_cluster::allocator::AllocatorOptions> {
        let constraints = self
            .constraints
            .iter()
            .map(|c| {
                rustegon_cluster::allocator::Constraint::parse(c)
                    .map_err(|e| Error::new(ErrorCode::InvalidArgument, e))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(rustegon_cluster::allocator::AllocatorOptions {
            num_replicas: usize::try_from(self.num_replicas).unwrap_or(usize::MAX),
            constraints,
            ..rustegon_cluster::allocator::AllocatorOptions::default()
        })
    }

    /// The pass interval; `None` when the queue is off.
    #[must_use]
    pub fn queue_interval(&self) -> Option<Duration> {
        (self.queue_interval_ms > 0).then(|| Duration::from_millis(self.queue_interval_ms))
    }
}

impl Settings for RangeSettings {
    const SECTION: &'static str = "range";
    const FIELDS: &'static [FieldSpec] = &[
        spec(
            "max_bytes",
            Kind::Integer {
                min: 1 << 20,
                max: 1 << 40,
            },
            "Cluster mode: a range larger than this many bytes (approximate, from its SST \
             files) splits at its median key (1 MiB..1 TiB, default 512 MiB).",
        ),
        spec(
            "split_qps",
            Kind::Integer {
                min: 1,
                max: 10_000_000,
            },
            "Cluster mode: a range serving more requests per second than this for \
             split_qps_secs splits at the median of its sampled request keys (default 2500).",
        ),
        spec(
            "split_qps_secs",
            Kind::Integer { min: 1, max: 3600 },
            "Seconds a range must stay above split_qps before it splits (default 10).",
        ),
        spec(
            "split_cpu_percent",
            Kind::Integer {
                min: 0,
                max: 10_000,
            },
            "Cluster mode: a range whose evaluation keeps this share of one core busy (percent, \
             wall time minus waits for latches, replication and log syncs) for split_qps_secs \
             splits like a range above split_qps (default 0 = off, PD-711).",
        ),
        spec(
            "queue_interval_ms",
            Kind::Integer {
                min: 0,
                max: 600_000,
            },
            "Milliseconds between two passes of a node's split queue over the ranges whose \
             lease it holds (default 1000; 0 = no splits started by this node, including \
             those asked for by ALTER COLLECTION ... SPLIT AT).",
        ),
        spec(
            "auto_split",
            Kind::Bool,
            "Cluster mode: whether max_bytes and split_qps split ranges on their own \
             (default true, DEC-037). ALTER COLLECTION ... SPLIT AT splits either way.",
        ),
        spec(
            "auto_merge",
            Kind::Bool,
            "Cluster mode: whether two adjacent ranges below merge_max_bytes and merge_qps for \
             merge_after_secs merge on their own (default true, DEC-037). Split points asked \
             for by ALTER COLLECTION ... SPLIT AT are never merged across.",
        ),
        spec(
            "merge_max_bytes",
            Kind::Integer {
                min: 1 << 20,
                max: 1 << 40,
            },
            "Cluster mode: ranges smaller than this many bytes each (approximate, from their SST \
             files) may merge (1 MiB..1 TiB, default 32 MiB).",
        ),
        spec(
            "merge_qps",
            Kind::Integer {
                min: 1,
                max: 10_000_000,
            },
            "Cluster mode: two ranges merge only while each serves fewer than half this many \
             requests per second for merge_after_secs (default 1250).",
        ),
        spec(
            "merge_after_secs",
            Kind::Integer {
                min: 1,
                max: 86_400,
            },
            "Seconds two ranges must stay small and cold before they merge (default 600).",
        ),
        spec(
            "allow_merge_qps_above_split_qps",
            Kind::Bool,
            "Cluster mode: accept merge_qps above split_qps while auto_split and auto_merge are \
             both on (default false: refused at start, since a range merged below merge_qps \
             could split again by load at once and the two queues would oscillate).",
        ),
        spec(
            "num_replicas",
            Kind::Integer { min: 0, max: 7 },
            "Cluster mode: voters per range the allocator keeps, placing them on live nodes with diverse localities and moving them off dead nodes (default 3; 0 = this node moves no replica; range 1 stays on every member).",
        ),
        spec(
            "constraints",
            Kind::StringList,
            "Cluster mode: constraints on where replicas go, each +tier=value (required) or -tier=value (prohibited), matched against cluster.localities (default none).",
        ),
    ];

    /// PD-594 (b), PD-710: a merge leaves a range below `merge_qps` (combined QPS rule of
    /// `split_queue::merge_due`); with `merge_qps <= split_qps` that range is below the load
    /// split threshold too, so a merge never invites the next load split. Only the automatic
    /// pair can oscillate: with either queue off the thresholds do not meet.
    fn validate(&self) -> std::result::Result<(), String> {
        if self.auto_split
            && self.auto_merge
            && self.merge_qps > self.split_qps
            && !self.allow_merge_qps_above_split_qps
        {
            return Err(format!(
                "merge_qps ({}) above split_qps ({}): a merged range could split again by load \
                 at once; lower merge_qps, turn auto_split or auto_merge off, or set \
                 allow_merge_qps_above_split_qps = true",
                self.merge_qps, self.split_qps
            ));
        }
        for c in &self.constraints {
            rustegon_cluster::allocator::Constraint::parse(c)?;
        }
        Ok(())
    }
}

/// `[cluster]`: cluster mode (replication.md §2 "Raft replica", cluster-deployment.md §3;
/// FR-REP-001). Until the join protocol (T10, PD-299) the members are a static list: every
/// node lists the others, and a peer's node id is bound to the CN of its node certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClusterSettings {
    /// Cluster mode: the store's range is a replica of a Raft group of this node and `peers`;
    /// TLS is mandatory (ADR-034); backup, PITR and restore are refused (M13b).
    pub enabled: bool,
    /// This node's id (its replica id in the group, PD-300).
    pub node_id: u64,
    /// Peer listener, `ip:port` (protocol.md §1: 7710).
    pub listen: String,
    /// The other members, each `ID=NAME@IP:PORT[/SERVER_NAME]` (see [`PeerSpec`]).
    pub peers: Vec<String>,
    /// The bound, in milliseconds, the operator guarantees on the offset between the clocks of
    /// any two nodes (consistency.md §6, NTP/chrony/PTP): a leaseholder stops serving this
    /// long before its lease expires (replication.md §4 "Clocks").
    pub max_clock_offset_ms: u64,
    /// How the Raft group's first configuration comes about (PD-380).
    pub bootstrap: ClusterBootstrap,
    /// Seconds a node's liveness record must have been expired before the node counts as
    /// dead (distributed-architecture.md §2 "Dead store", `server.time_until_store_dead`;
    /// FR-REP-002, PD-632): its replicas are then re-created elsewhere.
    pub time_until_store_dead_secs: u64,
    /// The localities of the members (this node included), each `ID:tier=value;tier=value`
    /// (PD-673): the same list on every node, as `peers`, until gossip carries them.
    pub localities: Vec<String>,
    /// Milliseconds the syncs of the Raft log may take (99th percentile over a minute) before
    /// this node counts as slow and hands its leases over (ADR-055); 0: never.
    pub slow_disk_ms: u64,
}

/// `cluster.bootstrap` (replication.md §2 "Cluster init and join", PD-380).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClusterBootstrap {
    /// This node and `peers` are the first voters; every node lists the same set. Such a
    /// cluster cannot be joined.
    #[default]
    Static,
    /// This node creates a new cluster as its single voter (on a new store; nothing happens on
    /// a store that already has a log). Other nodes join it through the membership API.
    Init,
    /// This node waits, without a configuration, until the leader of a cluster created by
    /// `init` adds it.
    Join,
}

impl Default for ClusterSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            node_id: 1,
            listen: "127.0.0.1:7710".into(),
            peers: Vec::new(),
            max_clock_offset_ms: DEFAULT_MAX_CLOCK_OFFSET_MS,
            bootstrap: ClusterBootstrap::Static,
            time_until_store_dead_secs: rustegon_cluster::liveness::DEFAULT_TIME_UNTIL_STORE_DEAD
                .as_secs(),
            localities: Vec::new(),
            slow_disk_ms: DEFAULT_SLOW_DISK_MS,
        }
    }
}

/// One entry of `cluster.peers`: `ID=NAME@IP:PORT[/SERVER_NAME]`, e.g.
/// `2=node2@10.0.0.12:7710/n2.db.internal`. `NAME` is the CN of the peer's node certificate
/// (the identity it proves), `SERVER_NAME` the name its certificate's SAN must match when this
/// node dials it (default: the IP).
// shortcut: an IP address, no DNS name (resolving and re-resolving names comes with the join
// protocol, T10); one string per peer so that the list also fits an environment variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSpec {
    /// The peer's node id.
    pub node_id: u64,
    /// The CN of its node certificate.
    pub name: String,
    /// Its peer address.
    pub address: SocketAddr,
    /// The name its certificate must carry.
    pub server_name: String,
}

impl PeerSpec {
    /// Parses one `cluster.peers` entry.
    ///
    /// # Errors
    /// A message naming what is wrong.
    pub fn parse(text: &str) -> std::result::Result<Self, String> {
        let bad =
            |why: &str| format!("peer {text:?}: {why} (expected ID=NAME@IP:PORT[/SERVER_NAME])");
        let (id, rest) = text.split_once('=').ok_or_else(|| bad("no '='"))?;
        let node_id: u64 = id
            .trim()
            .parse()
            .map_err(|_| bad("the id is not a number"))?;
        if node_id == 0 {
            return Err(bad("node id 0 is reserved"));
        }
        let (name, rest) = rest.split_once('@').ok_or_else(|| bad("no '@'"))?;
        if name.is_empty() {
            return Err(bad("empty certificate name"));
        }
        let (address, server_name) = match rest.split_once('/') {
            Some((a, s)) if !s.is_empty() => (a, Some(s)),
            Some(_) => return Err(bad("empty server name")),
            None => (rest, None),
        };
        let address: SocketAddr = address.parse().map_err(|_| bad("not an IP:PORT address"))?;
        Ok(Self {
            node_id,
            name: name.to_owned(),
            address,
            server_name: server_name.map_or_else(|| address.ip().to_string(), str::to_owned),
        })
    }
}

impl ClusterSettings {
    /// The peer listener address.
    ///
    /// # Errors
    /// `RGN-1001` for a value that is not `ip:port` (checked on load already).
    pub fn listen_addr(&self) -> Result<SocketAddr> {
        parse_addr("cluster.listen", &self.listen)
    }

    /// The parsed peer list.
    ///
    /// # Errors
    /// `RGN-1001` for an invalid entry (checked on load already).
    pub fn peer_specs(&self) -> Result<Vec<PeerSpec>> {
        self.peers
            .iter()
            .map(|p| PeerSpec::parse(p).map_err(|e| Error::new(ErrorCode::InvalidArgument, e)))
            .collect()
    }

    /// The localities of `localities` by node id.
    ///
    /// # Errors
    /// A message naming an entry that does not parse or a node listed twice.
    pub fn locality_map(
        &self,
    ) -> std::result::Result<std::collections::BTreeMap<u64, Vec<(String, String)>>, String> {
        let mut out = std::collections::BTreeMap::new();
        for entry in &self.localities {
            let bad = || format!("locality {entry:?}: expected ID:tier=value;tier=value");
            let (id, tiers) = entry.split_once(':').ok_or_else(bad)?;
            let id: u64 = id.trim().parse().map_err(|_| bad())?;
            let tiers = rustegon_cluster::allocator::parse_locality(&tiers.replace(';', ","))?;
            if out.insert(id, tiers).is_some() {
                return Err(format!("locality of node {id} listed twice"));
            }
        }
        Ok(out)
    }

    /// `slow_disk_ms` as a duration.
    #[must_use]
    pub fn slow_disk_limit(&self) -> Duration {
        Duration::from_millis(self.slow_disk_ms)
    }

    /// How this node runs its liveness (`rustegon_cluster::liveness`): the spec's heartbeat
    /// interval and expiry, `time_until_store_dead_secs`.
    #[must_use]
    pub fn liveness_options(&self) -> rustegon_cluster::liveness::LivenessOptions {
        rustegon_cluster::liveness::LivenessOptions {
            dead_after: Duration::from_secs(self.time_until_store_dead_secs),
            ..rustegon_cluster::liveness::LivenessOptions::default()
        }
    }
}

impl Settings for ClusterSettings {
    const SECTION: &'static str = "cluster";
    const FIELDS: &'static [FieldSpec] = &[
        spec(
            "enabled",
            Kind::Bool,
            "Cluster mode over Raft replicas with the peers below; TLS is mandatory (ADR-034).",
        ),
        spec(
            "node_id",
            Kind::Integer {
                min: 1,
                max: MAX_NODE_ID,
            },
            "This node's id in the cluster (unique; its replica id in the Raft group).",
        ),
        spec(
            "listen",
            Kind::String,
            "Peer listener address (ip:port) for Raft traffic between nodes (mutual TLS).",
        ),
        spec(
            "peers",
            Kind::StringList,
            "The other members, each ID=NAME@IP:PORT[/SERVER_NAME]: node id, CN of its node \
             certificate, peer address, and the name its certificate must match (default: IP).",
        ),
        spec(
            "max_clock_offset_ms",
            Kind::Integer {
                min: 0,
                max: MAX_CLOCK_OFFSET_MS,
            },
            "Largest offset in milliseconds between the clocks of any two nodes, which the deployment must guarantee (NTP/chrony/PTP): linearizable reads rely on it. At most a quarter of raft.lease_duration_ms.",
        ),
        spec(
            "bootstrap",
            Kind::Enum(&["static", "init", "join"]),
            "First configuration: static (this node and peers vote from the start), init (this \
             node creates a new cluster as its only voter) or join (wait until the leader of a \
             cluster created by init adds this node).",
        ),
        spec(
            "time_until_store_dead_secs",
            Kind::Integer {
                min: 60,
                max: 604_800,
            },
            "Cluster mode: seconds a node's liveness record must have been expired before the node counts as dead and its replicas are re-created elsewhere (default 300).",
        ),
        spec(
            "localities",
            Kind::StringList,
            "Cluster mode: every member's locality, each ID:tier=value;tier=value (e.g. 2:region=eu;zone=b), the same list on every node; the allocator spreads replicas over them and range.constraints match them (default none).",
        ),
        spec(
            "slow_disk_ms",
            Kind::Integer {
                min: 0,
                max: 60_000,
            },
            "Cluster mode: a node whose Raft log syncs stay above this many milliseconds (99th percentile) for a minute hands its leases over; it takes them back after a minute at half of it, not before 5 minutes (0: never).",
        ),
    ];

    fn validate(&self) -> std::result::Result<(), String> {
        parse_addr("listen", &self.listen).map_err(|e| e.message().to_owned())?;
        self.locality_map()?;
        if self.bootstrap == ClusterBootstrap::Join && self.peers.is_empty() {
            return Err(
                "bootstrap = \"join\" needs the cluster's members in peers (the leader must be \
                 reachable)"
                    .to_owned(),
            );
        }
        let mut ids = vec![self.node_id];
        for text in &self.peers {
            let peer = PeerSpec::parse(text)?;
            if ids.contains(&peer.node_id) {
                return Err(format!("peers: node id {} appears twice", peer.node_id));
            }
            ids.push(peer.node_id);
        }
        Ok(())
    }
}

/// Default `cluster.max_clock_offset_ms`: 500 ms (consistency.md §6).
pub const DEFAULT_MAX_CLOCK_OFFSET_MS: u64 = 500;
/// Default `cluster.slow_disk_ms`: far above a healthy SSD (1 to 10 ms, ADR-055).
pub const DEFAULT_SLOW_DISK_MS: u64 = 100;
/// Largest `cluster.max_clock_offset_ms`: a quarter of the largest lease duration.
const MAX_CLOCK_OFFSET_MS: i64 = 150_000;

/// Largest node id: ids are small integers in practice; the bound keeps them printable and
/// within the settings' integer range.
const MAX_NODE_ID: i64 = u32::MAX as i64;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use rustegon_common::settings::Sources;

    use super::*;

    /// NFR-USE-003: `docs/reference/settings.md`, which `rustegon config reference` prints, is
    /// what the registry says. Bless with `RGN_FIXTURES_BLESS=1`.
    #[test]
    fn nfr_use_003_settings_reference_is_up_to_date() {
        const HEAD: &str = "<!-- Generated by bins/rustegond/src/config.rs from the settings \
            registry. Do not edit: RGN_FIXTURES_BLESS=1 cargo nextest run -p rustegond \
            nfr_use_003 -->\n# Settings reference\n\nEvery setting of `rustegond`. A value comes \
            from, in this order: a flag `--set section.key=value`, an environment variable \
            `RUSTEGON__SECTION__KEY`, the file `rustegon.toml`, the default. *Change*: `restart` \
            when the node must restart, `runtime` when the setting can be changed on a running \
            cluster (`PATCH /api/v1/settings`, the console). A default of `—` means none: the \
            description says what happens then.\n";
        let registry = registry().unwrap();
        let text = format!("{HEAD}{}", registry.reference());
        for (section, field) in registry.specs() {
            assert!(!field.doc.trim().is_empty(), "{section}.{}", field.name);
        }
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/reference/settings.md");
        if std::env::var("RGN_FIXTURES_BLESS").as_deref() == Ok("1") {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &text).unwrap();
        }
        let checked_in = std::fs::read_to_string(&path)
            .unwrap()
            .replace("\r\n", "\n");
        assert!(
            checked_in == text,
            "{} is stale: run with RGN_FIXTURES_BLESS=1 and review the diff",
            path.display()
        );
    }

    #[test]
    fn pd_570_range_section_defaults_ranges_and_durations() {
        let range: RangeSettings = load(&[]).unwrap().section().unwrap();
        assert_eq!(range, RangeSettings::default());
        assert_eq!(range.max_bytes, 512 << 20);
        assert_eq!(range.split_qps, 2_500);
        assert_eq!(range.queue_interval(), Some(Duration::from_secs(1)));
        // DEC-037 (PD-584, PD-593): automatic splits and merges on by default.
        assert!(range.auto_split && range.queue_options().auto_split);
        let o = range.queue_options();
        assert!(range.auto_merge && o.merge_enabled);
        assert_eq!(
            (o.merge_max_bytes, o.merge_qps, o.merge_duration),
            (32 << 20, 1_250, Duration::from_secs(600))
        );
        assert_eq!(
            range.queue_options().split_qps_duration,
            Duration::from_secs(10)
        );
        let small: RangeSettings = load(&[
            "range.max_bytes=1048576",
            "range.split_qps=5",
            "range.split_qps_secs=1",
            "range.queue_interval_ms=0",
            "range.auto_split=false",
            "range.auto_merge=false",
            "range.merge_max_bytes=2097152",
            "range.merge_qps=4",
            "range.merge_after_secs=1",
        ])
        .unwrap()
        .section()
        .unwrap();
        assert!(!small.queue_options().auto_split);
        // PD-711: the CPU rule is off by default and takes a share of one core in percent.
        assert_eq!(range.queue_options().split_cpu_percent, 0);
        let cpu: RangeSettings = load(&["range.split_cpu_percent=50"])
            .unwrap()
            .section()
            .unwrap();
        assert_eq!(cpu.queue_options().split_cpu_percent, 50);
        assert!(load(&["range.split_cpu_percent=10001"]).is_err());
        let o = small.queue_options();
        assert!(!o.merge_enabled);
        assert_eq!(
            (o.merge_max_bytes, o.merge_qps, o.merge_duration),
            (2 << 20, 4, Duration::from_secs(1))
        );
        assert_eq!(small.queue_interval(), None);
        assert_eq!(small.queue_options().max_range_bytes, 1 << 20);
        for bad in [
            "range.max_bytes=1000",
            "range.split_qps=0",
            "range.split_qps_secs=0",
            "range.merge_max_bytes=1000",
            "range.merge_qps=0",
            "range.merge_after_secs=0",
            "cluster.experimental_split_keys=030000000065",
        ] {
            assert!(load(&[bad]).is_err(), "{bad}");
        }
    }

    /// PD-594 (b), PD-710: `merge_qps` above `split_qps` with both queues on is refused at
    /// start (a merged range could split again by load at once); equal thresholds, either
    /// queue off, or the explicit opt-in are accepted.
    #[test]
    fn pd_594_merge_qps_above_split_qps_is_refused_with_both_queues_on() {
        let section = |args: &[&str]| -> std::result::Result<RangeSettings, String> {
            load(args)
                .map_err(|e| e.to_string())?
                .section::<RangeSettings>()
                .map_err(|e| e.to_string())
        };
        let e = section(&["range.split_qps=5"]).unwrap_err();
        assert!(e.contains("merge_qps (1250) above split_qps (5)"), "{e}");
        assert!(section(&["range.split_qps=100", "range.merge_qps=101"]).is_err());
        for ok in [
            &["range.split_qps=100", "range.merge_qps=100"][..],
            &["range.split_qps=5", "range.auto_merge=false"],
            &["range.split_qps=5", "range.auto_split=false"],
            &[
                "range.split_qps=5",
                "range.allow_merge_qps_above_split_qps=true",
            ],
        ] {
            let range = section(ok).unwrap_or_else(|e| panic!("{ok:?}: {e}"));
            assert_eq!(
                range.split_qps,
                if ok[0].ends_with("100") { 100 } else { 5 }
            );
        }
    }

    /// FR-REP-002, PD-632: `cluster.time_until_store_dead_secs` defaults to the spec's 5 min,
    /// is bounded, and reaches the liveness options with the fixed 1.5 s / 3 s of DEC-038.
    #[test]
    fn fr_rep_002_time_until_store_dead_setting() {
        let cluster: ClusterSettings = load(&[]).unwrap().section().unwrap();
        let o = cluster.liveness_options();
        assert_eq!(o.dead_after, Duration::from_secs(300));
        assert_eq!(o.expiry, Duration::from_secs(3));
        assert_eq!(o.heartbeat_interval, Duration::from_millis(1500));
        let short: ClusterSettings = load(&["cluster.time_until_store_dead_secs=60"])
            .unwrap()
            .section()
            .unwrap();
        assert_eq!(short.liveness_options().dead_after, Duration::from_secs(60));
        for bad in [
            "cluster.time_until_store_dead_secs=59",
            "cluster.time_until_store_dead_secs=604801",
        ] {
            assert!(load(&[bad]).is_err(), "{bad}");
        }
    }

    /// FR-SHD-003, PD-673: the allocator's settings — `range.num_replicas` (3), constraints
    /// and localities parsed, malformed ones refused at load.
    #[test]
    fn fr_shd_003_allocator_settings() {
        let range: RangeSettings = load(&[]).unwrap().section().unwrap();
        let o = range.allocator_options().unwrap();
        assert_eq!((o.num_replicas, o.constraints.len()), (3, 0));
        let config = load(&[
            "range.num_replicas=5",
            "range.constraints=+region=eu,-zone=b",
            "cluster.localities=1:region=eu;zone=a,2:region=eu;zone=b",
        ])
        .unwrap();
        let range: RangeSettings = config.section().unwrap();
        let o = range.allocator_options().unwrap();
        assert_eq!((o.num_replicas, o.constraints.len()), (5, 2));
        assert!(o.constraints[0].required && !o.constraints[1].required);
        let cluster: ClusterSettings = config.section().unwrap();
        let map = cluster.locality_map().unwrap();
        assert_eq!(
            map[&2],
            vec![("region".into(), "eu".into()), ("zone".into(), "b".into())]
        );
        for bad in [
            "range.num_replicas=8",
            "range.constraints=zone=b",
            "cluster.localities=x:zone=a",
            "cluster.localities=1:zone",
            "cluster.localities=1:zone=a,1:zone=b",
        ] {
            assert!(load(&[bad]).is_err(), "{bad}");
        }
    }

    fn load(flags: &[&str]) -> Result<rustegon_common::settings::Config> {
        registry()?.load(&Sources {
            flags: flags.iter().map(|f| (*f).to_owned()).collect(),
            ..Sources::default()
        })
    }

    #[test]
    fn tc_ops_001_server_sections_have_safe_defaults() {
        let config = load(&[]).unwrap();
        let listen: ListenSettings = config.section().unwrap();
        assert_eq!(listen.grpc_addr().unwrap().to_string(), "127.0.0.1:7700");
        assert_eq!(listen.http_addr().unwrap().to_string(), "127.0.0.1:7780");
        let security: SecuritySettings = config.section().unwrap();
        assert!(
            !security.tls,
            "plain text is the single-node default (ADR-034)"
        );
        let on: SecuritySettings = load(&["security.tls=true"]).unwrap().section().unwrap();
        assert!(on.tls);
        let gui: GuiSettings = config.section().unwrap();
        assert!(gui.enabled, "the GUI is served by default (ADR-027)");
        let gui: GuiSettings = load(&["gui.enabled=false"]).unwrap().section().unwrap();
        assert!(!gui.enabled);
        let tls: TlsFileSettings = config.section().unwrap();
        let resolved = tls.resolve(&security.certs_dir(Path::new("d"))).unwrap();
        assert_eq!(
            resolved.cert_file,
            Path::new("d").join("certs").join("node.crt")
        );
        assert_eq!(
            resolved.key_file,
            Path::new("d").join("certs").join("node.key")
        );
        assert_eq!(
            resolved.ca_file,
            Path::new("d").join("certs").join("ca.crt")
        );
        assert_eq!(tls.reload_period(), Duration::from_secs(10));
    }

    #[test]
    fn tc_ops_001_server_sections_reject_invalid_values() {
        let err = load(&["listen.grpc=localhost"]).unwrap_err();
        assert!(err.message().contains("not an ip:port"), "{err}");
        let err = load(&["listen.grpc=127.0.0.1:9", "listen.http=127.0.0.1:9"]).unwrap_err();
        assert!(err.message().contains("must differ"), "{err}");
        let err = load(&["tls.min_version=1.1"]).unwrap_err();
        assert!(err.message().contains("expected one of"), "{err}");
        let err = load(&["tls.client_cert=required"]).unwrap_err();
        assert!(err.message().contains("expected one of"), "{err}");
        let err = load(&["tls.reload_poll_secs=0"]).unwrap_err();
        assert!(err.message().contains("outside"), "{err}");
        let err = load(&["security.unknown=1"]).unwrap_err();
        assert!(err.message().contains("unknown setting"), "{err}");
        // PD-232: 4 h of MVCC history by default; never below 10 min (storage-engine.md §11).
        let gc: GcSettings = load(&[]).unwrap().section().unwrap();
        assert_eq!(gc.ttl(), Duration::from_hours(4));
        let err = load(&["gc.ttl_secs=599"]).unwrap_err();
        assert!(err.message().contains("outside"), "{err}");
        let gc: GcSettings = load(&["gc.ttl_secs=600"]).unwrap().section().unwrap();
        assert_eq!(gc.ttl_secs, 600);
    }

    /// FR-REP-004 (PD-360, PD-361, PD-363): the lease lasts 3 s and the clocks are assumed within
    /// 500 ms of each other by default (replication.md §4); both are range-checked.
    #[test]
    fn fr_rep_004_lease_duration_and_clock_offset_defaults_and_ranges() {
        let config = load(&[]).unwrap();
        let cluster: ClusterSettings = config.section().unwrap();
        let raft: rustegon_raft::RaftSettings = config.section().unwrap();
        assert_eq!(cluster.max_clock_offset_ms, 500);
        assert_eq!(raft.lease_duration_ms, 3000);
        for flag in [
            "raft.lease_duration_ms=99",
            "raft.lease_duration_ms=600001",
            "cluster.max_clock_offset_ms=150001",
        ] {
            let err = load(&[flag]).unwrap_err();
            assert!(err.message().contains("outside"), "{flag}: {err}");
        }
        let cluster: ClusterSettings = load(&["cluster.max_clock_offset_ms=0"])
            .unwrap()
            .section()
            .unwrap();
        assert_eq!(cluster.max_clock_offset_ms, 0);
    }

    /// TC-CHAOS-009, ADR-055: a node is slow above 100 ms by default; 0 turns the rule off.
    #[test]
    fn tc_chaos_009_slow_disk_limit_default_and_range() {
        let cluster: ClusterSettings = load(&[]).unwrap().section().unwrap();
        assert_eq!(cluster.slow_disk_limit(), Duration::from_millis(100));
        let off = load(&["cluster.slow_disk_ms=0"]).unwrap();
        let off: ClusterSettings = off.section().unwrap();
        assert_eq!(off.slow_disk_limit(), Duration::ZERO);
        let err = load(&["cluster.slow_disk_ms=60001"]).unwrap_err();
        assert!(err.message().contains("outside"), "{err}");
    }

    /// FR-CDC-004 / FR-CDC-005 (PD-335, PD-338): resolved timestamps trail the clock by 3 s by
    /// default, 0 stays allowed on a single node and is refused in cluster mode; a subscription
    /// holds GC back for a day by default.
    #[test]
    fn fr_cdc_004_closed_ts_and_cdc_sections_defaults_and_validation() {
        let closed: ClosedTsSettings = load(&[]).unwrap().section().unwrap();
        assert_eq!(closed.target_duration(), Duration::from_secs(3));
        assert_eq!(
            closed.target_duration(),
            rustegon_engine::embedded::DEFAULT_CDC_LAG
        );
        closed.check_cluster().unwrap();
        assert_eq!(closed.publish_interval(), Some(Duration::from_millis(200)));
        let off: ClosedTsSettings = load(&["closed_ts.publish_interval_ms=0"])
            .unwrap()
            .section()
            .unwrap();
        assert_eq!(off.publish_interval(), None);
        let zero: ClosedTsSettings = load(&["closed_ts.target_duration_ms=0"])
            .unwrap()
            .section()
            .unwrap();
        assert_eq!(zero.target_duration(), Duration::ZERO);
        let err = zero.check_cluster().unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(err.message().contains("cluster mode"), "{err}");
        let edge: ClosedTsSettings = load(&["closed_ts.target_duration_ms=1000"])
            .unwrap()
            .section()
            .unwrap();
        edge.check_cluster().unwrap();
        let err = load(&["closed_ts.target_duration_ms=60001"]).unwrap_err();
        assert!(err.message().contains("outside"), "{err}");

        let cdc: CdcSettings = load(&[]).unwrap().section().unwrap();
        assert_eq!(cdc.subscription_retention(), Duration::from_hours(24));
        let cdc: CdcSettings = load(&["cdc.subscription_retention_secs=0"])
            .unwrap()
            .section()
            .unwrap();
        assert_eq!(cdc.subscription_retention(), Duration::ZERO);
        let err = load(&["cdc.subscription_retention_secs=2592001"]).unwrap_err();
        assert!(err.message().contains("outside"), "{err}");
    }

    /// PD-777 (database-engine.md §8.1): `[upgrade]` defaults, overrides and refusals.
    #[test]
    fn tc_eng_005_upgrade_section_defaults_overrides_and_ranges() {
        use rustegon_cluster::version::Version;

        let upgrade: UpgradeSettings = load(&[]).unwrap().section().unwrap();
        assert_eq!(
            upgrade.auto_finalize_after(),
            Some(Duration::from_hours(24))
        );
        assert_eq!(
            upgrade.binary().unwrap(),
            Version::parse(env!("CARGO_PKG_VERSION")).unwrap()
        );
        let set: UpgradeSettings = load(&[
            "upgrade.auto_finalize_after_secs=0",
            "upgrade.dev_binary_version=7.9",
        ])
        .unwrap()
        .section()
        .unwrap();
        assert_eq!(set.auto_finalize_after(), None);
        assert_eq!(set.binary().unwrap(), Version { major: 7, minor: 9 });
        for flag in [
            "upgrade.auto_finalize_after_secs=-1",
            "upgrade.auto_finalize_after_secs=2592001",
            "upgrade.dev_binary_version=next",
        ] {
            assert!(load(&[flag]).is_err(), "{flag}");
        }
    }

    /// DEC-050 (3), ADR-049 points 6 and 11: `[xdc]` defaults (24 h, 1 s), overrides and
    /// ranges.
    #[test]
    fn adr_049_xdc_section_defaults_overrides_and_ranges() {
        let xdc: XdcSettings = load(&[]).unwrap().section().unwrap();
        assert_eq!(
            xdc.max_retention(),
            rustegon_engine::embedded::XDC_MAX_RETENTION
        );
        assert_eq!(xdc.poll_interval(), rustegon_xdc::XDC_POLL_INTERVAL);
        let set: XdcSettings = load(&["xdc.max_retention_secs=3600", "xdc.poll_interval_ms=50"])
            .unwrap()
            .section()
            .unwrap();
        assert_eq!(set.max_retention(), Duration::from_hours(1));
        assert_eq!(set.poll_interval(), Duration::from_millis(50));
        for flag in [
            "xdc.max_retention_secs=59",
            "xdc.max_retention_secs=2592001",
            "xdc.poll_interval_ms=9",
            "xdc.poll_interval_ms=60001",
        ] {
            let err = load(&[flag]).unwrap_err();
            assert!(err.message().contains("outside"), "{flag}: {err}");
        }
    }

    /// FR-TTL-002 / AC-TTL-001 (PD-390): the sweeper runs every 60 s at ≤ 10 000 docs/s and
    /// deletes within 10 min by default; ranges are checked and the interval must leave half
    /// of `max_lag` for the catch-up.
    #[test]
    fn fr_ttl_002_ttl_section_defaults_and_ranges() {
        let ttl: TtlSettings = load(&[]).unwrap().section().unwrap();
        let pacing = ttl.pacing();
        assert_eq!(pacing.interval, Duration::from_mins(1));
        assert_eq!(pacing.rate, 10_000);
        assert_eq!(pacing.max_lag, Duration::from_mins(10));
        for flag in [
            "ttl.interval_secs=0",
            "ttl.interval_secs=3601",
            "ttl.rate=0",
            "ttl.rate=10000001",
            "ttl.max_lag_secs=1",
            "ttl.max_lag_secs=604801",
        ] {
            let err = load(&[flag]).unwrap_err();
            assert!(err.message().contains("outside"), "{flag}: {err}");
        }
        let err = load(&["ttl.max_lag_secs=119"]).unwrap_err();
        assert!(err.message().contains("at most half"), "{err}");
        let edge: TtlSettings = load(&["ttl.interval_secs=1", "ttl.max_lag_secs=2"])
            .unwrap()
            .section()
            .unwrap();
        assert_eq!(edge.pacing().max_lag, Duration::from_secs(2));
    }

    /// FR-BLK-002 (bulk-import.md §4, §6; PD-326): `[import]` defaults equal the engine's,
    /// values reach the engine options, and out-of-range or inconsistent values are refused.
    #[test]
    fn fr_blk_002_import_section_defaults_overrides_and_validation() {
        let import: ImportSettings = load(&[]).unwrap().section().unwrap();
        assert_eq!(
            import.options(),
            rustegon_engine::FastImportOptions::default()
        );
        let import: ImportSettings = load(&[
            "import.sort_buffer=16777216",
            "import.max_staging_bytes=1073741824",
            "import.max_duration_secs=3600",
            "import.target_file_size=8388608",
            "import.ingest_group_bytes=33554432",
        ])
        .unwrap()
        .section()
        .unwrap();
        let o = import.options();
        assert_eq!(o.sort_buffer, 16 << 20);
        assert_eq!(o.max_staging_bytes, 1 << 30);
        assert_eq!(o.max_duration, Duration::from_hours(1));
        assert_eq!(o.target_file_size, 8 << 20);
        assert_eq!(o.ingest_group_bytes, 32 << 20);
        assert!(o.generate_ids && !o.skip_validation && !o.keep_timestamps);
        for bad in [
            "import.sort_buffer=1024",
            "import.max_duration_secs=59",
            "import.target_file_size=0",
            "import.ingest_group_bytes=17179869185",
        ] {
            let err = load(&[bad]).unwrap_err();
            assert!(err.message().contains("outside"), "{bad}: {err}");
        }
        let err = load(&[
            "import.sort_buffer=1073741824",
            "import.max_staging_bytes=1048576",
        ])
        .unwrap_err();
        assert!(err.message().contains("at least sort_buffer"), "{err}");
        let err = load(&[
            "import.target_file_size=268435456",
            "import.ingest_group_bytes=1048576",
        ])
        .unwrap_err();
        assert!(err.message().contains("at least target_file_size"), "{err}");
        let err = load(&["import.max_duration=60"]).unwrap_err();
        assert!(err.message().contains("unknown setting"), "{err}");
    }

    #[test]
    fn fr_rep_001_cluster_section_parses_and_checks_the_peer_list() {
        let cluster: ClusterSettings = load(&[]).unwrap().section().unwrap();
        assert!(!cluster.enabled, "single node by default");
        assert_eq!(cluster.bootstrap, ClusterBootstrap::Static);
        let cluster: ClusterSettings = load(&[
            "cluster.bootstrap=join",
            "cluster.peers=1=node1@10.0.0.1:7710",
            "cluster.node_id=2",
        ])
        .unwrap()
        .section()
        .unwrap();
        assert_eq!(cluster.bootstrap, ClusterBootstrap::Join);
        let cluster: ClusterSettings = load(&[
            "cluster.enabled=true",
            "cluster.node_id=1",
            "cluster.listen=0.0.0.0:7710",
            "cluster.peers=2=node2@10.0.0.2:7710, 3=node3@[::1]:7711/n3.db.internal",
        ])
        .unwrap()
        .section()
        .unwrap();
        assert_eq!(
            cluster.peer_specs().unwrap(),
            [
                PeerSpec {
                    node_id: 2,
                    name: "node2".into(),
                    address: "10.0.0.2:7710".parse().unwrap(),
                    server_name: "10.0.0.2".into(),
                },
                PeerSpec {
                    node_id: 3,
                    name: "node3".into(),
                    address: "[::1]:7711".parse().unwrap(),
                    server_name: "n3.db.internal".into(),
                },
            ]
        );
        for (flags, why) in [
            (
                &["cluster.peers=1=node1@10.0.0.1:7710"][..],
                "appears twice",
            ),
            (&["cluster.peers=2=node2@db2:7710"][..], "not an IP:PORT"),
            (&["cluster.peers=x=node2@10.0.0.2:7710"][..], "not a number"),
            (
                &["cluster.peers=2=@10.0.0.2:7710"][..],
                "empty certificate name",
            ),
            (&["cluster.listen=db:7710"][..], "not an ip:port"),
            (&["cluster.node_id=0"][..], "outside"),
            (
                &["cluster.bootstrap=join"][..],
                "needs the cluster's members",
            ),
            (&["cluster.bootstrap=auto"][..], "bootstrap"),
        ] {
            let err = load(flags).unwrap_err();
            assert!(err.message().contains(why), "{flags:?}: {err}");
        }
        // `[raft]` is registered with the server's sections.
        let raft: rustegon_raft::RaftSettings = load(&["raft.tick_interval_ms=50"])
            .unwrap()
            .section()
            .unwrap();
        assert_eq!(raft.tick_interval_ms, 50);
    }

    #[test]
    fn tls_reload_period_uses_the_watch_unless_disabled() {
        let tls = TlsFileSettings {
            watch_secs: 0,
            reload_poll_secs: 120,
            ..TlsFileSettings::default()
        };
        assert_eq!(tls.reload_period(), Duration::from_secs(120));
        let tls = TlsFileSettings {
            watch_secs: 300,
            reload_poll_secs: 120,
            ..TlsFileSettings::default()
        };
        assert_eq!(tls.reload_period(), Duration::from_secs(120));
    }
}
