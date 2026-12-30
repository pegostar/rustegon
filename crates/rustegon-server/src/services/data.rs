// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The data plane shared by `QueryService`, `DocumentService`, `TransactionService` and
//! `SchemaService` (M4 wave 2b lane G, PD-053): the engine handle, the transaction and cursor
//! registries, the idempotency store, the continuation-token sealer, the index-build tracker,
//! their limits, and the helpers every data service uses (implicit transactions, consistency
//! and write-concern rules of a single node, request → transaction routing).

use std::{
    fmt,
    sync::{Arc, OnceLock, Weak, atomic::AtomicUsize},
    time::Duration,
};

use rustegon_common::{Error, ErrorCode};
use rustegon_engine::{AccessMode, EmbeddedDb, Transaction, TxnOptions};
use rustegon_mvcc::Timestamp;
use rustegon_security::{
    authn::realm,
    rbac::{Action, Resource},
};
use rustegon_sim_api::{Clock, Rng};
use zeroize::Zeroizing;

use super::{
    RequestContext, ServiceDeps, causality, cursors::CursorRegistry, idempotency::IdempotencyStore,
    schema::BuildTracker, token::TokenSealer, transactions::TxnRegistry,
};
use crate::{
    CancelToken,
    security::{EngineTxn, Security},
};

/// Limits and timeouts of the data plane (defaults: PD-053).
#[derive(Clone)]
pub struct DataPlaneConfig {
    /// Idle time after which an open cursor is closed (FR-QL-006: 10 min). The engine bounds a
    /// cursor's read snapshot by `txn.max_duration` (60 s) before that (PD-049, PD-053).
    pub cursor_idle_timeout: Duration,
    /// Open cursors on this node.
    pub max_cursors: usize,
    /// Open cursors of one principal (anonymous callers share one budget).
    pub max_cursors_per_principal: usize,
    /// Memory reserved for open cursors on this node (each reserves
    /// [`DataPlaneConfig::cursor_reservation_bytes`]).
    pub cursor_memory_budget: usize,
    /// Memory reserved for the open cursors of one principal.
    pub cursor_memory_per_principal: usize,
    /// Memory one idle cursor may hold between `GetMore` calls: its pending operator batch
    /// (query-language.md §5.2; the executor's default `batch_bytes`, 1 MiB).
    pub cursor_reservation_bytes: usize,
    /// Rows per batch when the client sets no `batch_size`.
    pub default_batch_rows: usize,
    /// Cap on a client's `batch_size`.
    pub max_batch_rows: usize,
    /// Active interactive transactions on this node.
    pub max_transactions: usize,
    /// Active interactive transactions of one principal.
    pub max_transactions_per_principal: usize,
    /// How long a finished (committed, aborted, unknown) transaction stays queryable by
    /// `Status`/`Commit` (commit idempotency, FR-TXN-006).
    pub finished_txn_retention: Duration,
    /// How long a write outcome is kept for `rgn-request-id` retries (protocol.md §5.1: 10 min).
    pub idempotency_retention: Duration,
    /// Idempotency records kept at most (oldest finished records are evicted first).
    pub max_idempotency_records: usize,
    /// Period of the background sweep of expired cursors, transactions and records.
    pub sweep_interval: Duration,
    /// Operations per `BulkWrite` (protocol.md §5.4).
    pub max_bulk_ops: usize,
    /// AES-256-GCM key sealing continuation tokens; `None` = derived from the cluster secret,
    /// the same on every node (PD-804).
    pub token_key: Option<[u8; 32]>,
    /// Limits of the bulk import fast path (`import.sort_buffer`, `import.max_staging_bytes`,
    /// `import.max_duration`, bulk-import.md §4, §6); the per-request flags of these options
    /// (`generate_ids`, `skip_validation`) come from each request.
    pub import: rustegon_engine::FastImportOptions,
}

impl fmt::Debug for DataPlaneConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataPlaneConfig")
            .field("cursor_idle_timeout", &self.cursor_idle_timeout)
            .field("max_cursors", &self.max_cursors)
            .field("max_transactions", &self.max_transactions)
            .field("token_key", &self.token_key.map(|_| "<redacted>"))
            .finish_non_exhaustive()
    }
}

impl Default for DataPlaneConfig {
    fn default() -> Self {
        Self {
            cursor_idle_timeout: Duration::from_secs(600),
            max_cursors: 4096,
            max_cursors_per_principal: 1024,
            cursor_memory_budget: 4 << 30,
            cursor_memory_per_principal: 1 << 30,
            cursor_reservation_bytes: 1 << 20,
            default_batch_rows: 1000,
            max_batch_rows: 10_000,
            max_transactions: 10_000,
            max_transactions_per_principal: 1000,
            finished_txn_retention: Duration::from_secs(600),
            idempotency_retention: Duration::from_secs(600),
            max_idempotency_records: 100_000,
            sweep_interval: Duration::from_secs(1),
            max_bulk_ops: 100_000,
            token_key: None,
            import: rustegon_engine::FastImportOptions::default(),
        }
    }
}

/// Everything the data services share.
pub(crate) struct DataPlane {
    pub(crate) db: Arc<EmbeddedDb>,
    pub(crate) config: DataPlaneConfig,
    pub(crate) txns: TxnRegistry,
    pub(crate) cursors: CursorRegistry,
    pub(crate) idempotency: Arc<IdempotencyStore>,
    /// Set by the first query ([`DataPlane::sealer`]): the store may not be readable before.
    sealer: OnceLock<TokenSealer>,
    rng: Arc<dyn Rng>,
    pub(crate) builds: BuildTracker,
    /// `Execute` streams whose producer still holds an engine cursor.
    pub(crate) streams: AtomicUsize,
    /// The security layer, once installed (`Services::with_security`).
    security: OnceLock<Arc<Security>>,
    /// The node's clock: causality tokens are checked against its wall time (PD-768).
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for DataPlane {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataPlane")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl DataPlane {
    pub(crate) fn new(
        deps: &ServiceDeps,
        db: Arc<EmbeddedDb>,
        config: DataPlaneConfig,
    ) -> Arc<Self> {
        let plane = Arc::new(Self {
            txns: TxnRegistry::new(Arc::clone(&deps.clock), &config, db.is_cluster()),
            cursors: CursorRegistry::new(Arc::clone(&deps.clock), &config),
            idempotency: Arc::new(IdempotencyStore::new(Arc::clone(&deps.clock), &config)),
            sealer: OnceLock::new(),
            rng: Arc::clone(&deps.rng),
            builds: BuildTracker::default(),
            streams: AtomicUsize::new(0),
            security: OnceLock::new(),
            clock: Arc::clone(&deps.clock),
            db,
            config,
        });
        spawn_sweeper(deps, &plane);
        plane
    }

    /// Whether [`DataPlane::sealer`] answers from memory.
    pub(crate) fn has_sealer(&self) -> bool {
        self.sealer.get().is_some()
    }

    /// The sealer of continuation tokens; the first call may read the store (blocking).
    ///
    /// # Errors
    /// Transaction errors of that read.
    pub(crate) fn sealer(&self) -> Result<&TokenSealer, Error> {
        if let Some(sealer) = self.sealer.get() {
            return Ok(sealer);
        }
        let key = match self.config.token_key {
            Some(key) => Zeroizing::new(key),
            None => self
                .db
                .system_transaction(|t| {
                    realm::load_or_ephemeral(&EngineTxn(t), self.rng.as_ref()).map_err(Error::from)
                })?
                .cursor_token_key(),
        };
        // shortcut: kept until the process ends; a restore that replaces the secret under a
        // running node invalidates its tokens on the others until it restarts (RGN-1001).
        Ok(self
            .sealer
            .get_or_init(|| TokenSealer::new(&key, Arc::clone(&self.rng))))
    }

    /// Installs the security layer (first installation wins; `Services` installs one).
    pub(crate) fn set_security(&self, security: Arc<Security>) {
        let _ = self.security.set(security);
    }

    /// Requires an authenticated caller. Without a security layer (in-process use by tools
    /// and tests) there is no caller to check: the gRPC gate serves the data plane only with
    /// the security layer installed (PD-051, PD-053).
    ///
    /// # Errors
    /// RGN-4001.
    pub(crate) fn authenticated(&self, ctx: &RequestContext) -> Result<(), Error> {
        self.observe(ctx)?;
        if self.security.get().is_some() {
            ctx.require_principal()?;
        }
        Ok(())
    }

    /// Requires every `(resource, action)` of `checks` for the caller (RGN-4002, audited by
    /// the security layer); see [`DataPlane::authenticated`] for the case without one.
    ///
    /// # Errors
    /// RGN-4001, RGN-4002.
    pub(crate) async fn authorize(
        &self,
        ctx: &RequestContext,
        checks: &[(Resource, Action)],
    ) -> Result<(), Error> {
        self.observe(ctx)?;
        let Some(security) = self.security.get() else {
            return Ok(());
        };
        ctx.require_principal()?;
        for (resource, action) in checks {
            security.require(ctx, resource, *action).await?;
        }
        Ok(())
    }

    /// Whether the caller holds `action` on `cluster`; true without a security layer. Asks
    /// only: a caller without it is not denied, it reaches less.
    pub(crate) fn allows_on_cluster(&self, ctx: &RequestContext, action: Action) -> bool {
        self.allows(ctx, &Resource::Cluster, action)
    }

    /// [`Self::allows_on_cluster`] for any resource.
    pub(crate) fn allows(&self, ctx: &RequestContext, on: &Resource, action: Action) -> bool {
        self.security.get().is_none() || ctx.principal().is_some_and(|p| p.allows(on, action))
    }

    /// Audits the kill of a transaction (FR-TXN-010).
    pub(crate) async fn audit_kill(&self, ctx: &RequestContext, txn_id: &str, done: bool) {
        if let Some(security) = self.security.get() {
            let kind = rustegon_security::audit::AuditEventKind::TransactionKilled;
            security
                .audit_outcome(ctx, kind, "kill_transaction", txn_id, done)
                .await;
        }
    }

    /// Audits the kill of a query (FR-QL-008, PD-805).
    pub(crate) async fn audit_query_kill(&self, ctx: &RequestContext, id: &str, done: bool) {
        if let Some(security) = self.security.get() {
            let kind = rustegon_security::audit::AuditEventKind::QueryKilled;
            security
                .audit_outcome(ctx, kind, "kill_query", id, done)
                .await;
        }
    }

    /// Audits a schema change, by RPC or RGQL (FR-SEC-004), once its outcome is known.
    pub(crate) async fn audit_ddl(&self, ctx: &RequestContext, op: &str, target: &str, done: bool) {
        if let Some(security) = self.security.get() {
            let kind = rustegon_security::audit::AuditEventKind::Ddl;
            security.audit_outcome(ctx, kind, op, target, done).await;
        }
    }

    /// Merges the request's causality token into the node's HLC (PD-768): whatever the request
    /// writes then commits above it. Every data request passes here first (through
    /// [`DataPlane::authenticated`] or [`DataPlane::authorize`]).
    ///
    /// # Errors
    /// RGN-1001 for a malformed token or one beyond the clock bound.
    fn observe(&self, ctx: &RequestContext) -> Result<(), Error> {
        if let Some(ts) = ctx.causality_timestamp()? {
            causality::check_bound(ts, self.clock.wall(), self.db.txn_config().max_clock_offset)?;
            self.db.observe_timestamp(ts);
        }
        Ok(())
    }

    /// The timestamp a read at `consistency` takes outside a transaction or at `Begin`
    /// (PD-767); `None` = the transaction's own start (the leaseholder's latest state).
    ///
    /// # Errors
    /// RGN-1001 for a malformed causality token.
    pub(crate) fn read_timestamp(
        &self,
        ctx: &RequestContext,
        consistency: ReadConsistency,
    ) -> Result<Option<Timestamp>, Error> {
        if !self.db.is_cluster() {
            // PD-053: one replica at its latest state meets every level but a chosen snapshot.
            return Ok(match consistency {
                ReadConsistency::Snapshot { at } => at,
                _ => None,
            });
        }
        match consistency {
            // The common case pays nothing: `F` takes the store lock of every range.
            ReadConsistency::Default | ReadConsistency::Linearizable => Ok(None),
            ReadConsistency::Snapshot { at } => Ok(at),
            _ => Ok(choose_read_ts(
                consistency,
                self.db.follower_read_ts(),
                self.db.hlc_now(),
                ctx.causality_timestamp()?,
            )),
        }
    }

    /// Whether the caller may see `resource` in a listing: it holds any action on it (or on
    /// a coarser resource). Without a security layer everything is visible.
    pub(crate) fn visible(&self, ctx: &RequestContext, resource: &Resource) -> bool {
        if self.security.get().is_none() {
            return true;
        }
        ctx.principal()
            .is_some_and(|p| Action::ALL.iter().any(|a| p.allows(resource, *a)))
    }

    /// One sweep: expired cursors, idle transactions, old idempotency records. Blocking (it
    /// rolls back expired transactions and closes cursors in the engine).
    pub(crate) fn sweep_blocking(&self) {
        self.cursors.sweep_blocking();
        self.txns.sweep_blocking();
        self.idempotency.sweep();
    }
}

/// Runs [`DataPlane::sweep_blocking`] every `sweep_interval` on the sim-api clock while the
/// data plane is alive. Without a Tokio runtime (synchronous construction in tools) nothing is
/// spawned: the registries also expire entries lazily when they are used.
fn spawn_sweeper(deps: &ServiceDeps, plane: &Arc<DataPlane>) {
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let weak: Weak<DataPlane> = Arc::downgrade(plane);
    let clock = Arc::clone(&deps.clock);
    let interval = plane.config.sweep_interval;
    runtime.spawn(async move {
        loop {
            clock.sleep(interval).await;
            // A weak handle: the task must not keep the engine open after the services drop.
            let Some(plane) = weak.upgrade() else {
                return;
            };
            if tokio::task::spawn_blocking(move || plane.sweep_blocking())
                .await
                .is_err()
            {
                tracing::error!("data plane sweep panicked");
            }
        }
    });
}

/// The registry owner of a request: the authenticated user, `None` for anonymous callers.
/// Wave 2b lane H fills the principal; until then every caller is anonymous and shares one
/// budget (PD-053).
pub(crate) fn owner_of(ctx: &RequestContext) -> Option<String> {
    ctx.principal().map(|p| p.user.clone())
}

/// The transaction a request runs in: the request field or the `rgn-txn-id` header; both
/// present and different is a client bug (RGN-1001).
///
/// # Errors
/// RGN-1001.
pub(crate) fn txn_id_of(
    ctx: &RequestContext,
    field: Option<&str>,
) -> Result<Option<String>, Error> {
    match (field.filter(|f| !f.is_empty()), ctx.txn_id()) {
        (Some(f), Some(h)) if f != h => Err(Error::new(
            ErrorCode::InvalidArgument,
            "txn_id and the rgn-txn-id header name different transactions",
        )),
        (Some(f), _) => Ok(Some(f.to_owned())),
        (None, h) => Ok(h.map(str::to_owned)),
    }
}

/// Transaction-level errors after which an implicit transaction is restarted: nothing was
/// committed (an aborted transaction), so running the body again is invisible to the client.
/// `RGN-2006` is never retried: its commit may have happened.
fn restartable(e: &Error) -> bool {
    e.retryable()
        && matches!(
            e.code(),
            ErrorCode::TransactionConflict
                | ErrorCode::TransactionAborted
                | ErrorCode::DeadlockDetected
                | ErrorCode::ReadTimestampTooOld
                | ErrorCode::WriteTooOld
        )
}

/// Attempts of one implicit transaction (like `rustegon_engine::embedded::MAX_ATTEMPTS`).
const IMPLICIT_ATTEMPTS: u32 = 16;

/// Runs `body` in an implicit transaction (FR-TXN-003): every operation of one call commits
/// atomically or not at all. Retries restartable transaction errors. Blocking; called inside
/// an [`crate::Executor`] closure with its token.
///
/// The deadline is checked once more right before the commit: past it, the transaction is
/// rolled back and RGN-5006 returned — nothing was written, so the error is the truth. Once
/// the commit started its real outcome is returned (protocol.md §5.2).
///
/// `at`: a read-only transaction reads at that timestamp ([`DataPlane::read_timestamp`]). The
/// commit timestamp (a read-only one's: what it read at) is noted in `ctx` for the response's
/// causality token.
pub(crate) fn run_implicit<T>(
    db: &Arc<EmbeddedDb>,
    ctx: &RequestContext,
    options: &TxnOptions,
    at: Option<Timestamp>,
    concern: WriteConcern,
    token: &CancelToken,
    mut body: impl FnMut(&Transaction) -> Result<T, Error>,
) -> Result<T, Error> {
    let mut attempt = 1;
    loop {
        let txn = db.begin(options);
        txn.set_one_request();
        let ran = match at {
            Some(ts) => txn.read_at(ts).and_then(|()| body(&txn)),
            None => body(&txn),
        };
        let failed = match ran {
            Ok(value) => {
                token.check()?; // `txn` drops here: rollback.
                match commit_with(&txn, concern) {
                    Ok((info, confirmed)) => {
                        ctx.note_timestamp(info.commit_ts);
                        return if confirmed {
                            Ok(value)
                        } else {
                            Err(write_concern_timeout())
                        };
                    }
                    Err(e) => e,
                }
            }
            Err(e) => e,
        };
        drop(txn);
        if restartable(&failed) && attempt < IMPLICIT_ATTEMPTS && token.check().is_ok() {
            attempt += 1;
            continue;
        }
        return Err(failed);
    }
}

/// Commits `txn` with `concern` (consistency.md §3): `all` also waits for every voter to apply
/// it; returns the commit and whether the concern was met.
///
/// # Errors
/// As [`Transaction::commit`].
pub(crate) fn commit_with(
    txn: &Transaction,
    concern: WriteConcern,
) -> Result<(rustegon_engine::CommitInfo, bool), Error> {
    if concern == WriteConcern::All {
        txn.commit_all()
    } else {
        txn.commit().map(|info| (info, true))
    }
}

/// `RGN-3006` (consistency.md §3, PD-769): the operation committed, but not every voter applied
/// it within `rustegon_txn::WRITE_CONCERN_ALL_TIMEOUT`. `committed = true` comes from the
/// code's catalog entry; not retryable (a retry would write again).
pub(crate) fn write_concern_timeout() -> Error {
    Error::new(
        ErrorCode::WriteConcernTimeout,
        "committed, but not every replica applied the write within the write concern's 5 s",
    )
    .with_detail("write_concern", "all")
}

/// Options of an implicit read-only transaction (one snapshot for multi-document reads).
pub(crate) fn read_only() -> TxnOptions {
    TxnOptions {
        access: AccessMode::ReadOnly,
        ..TxnOptions::default()
    }
}

/// Read consistency requested by a client (consistency.md §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReadConsistency {
    /// Not set: the operation's default (linearizable).
    #[default]
    Default,
    /// Leaseholder read.
    Linearizable,
    /// Replica read no older than the bound.
    BoundedStaleness {
        /// Staleness bound.
        max_staleness: Duration,
    },
    /// Follower read at the closed timestamp (optional bound).
    Follower {
        /// Optional staleness bound.
        max_staleness: Option<Duration>,
    },
    /// At least the request's causality token, locally when the replica caught up (PD-767).
    Session,
    /// A consistent snapshot at `at` (a causality token's timestamp), now when absent.
    Snapshot {
        /// The snapshot's timestamp.
        at: Option<Timestamp>,
    },
}

/// `RGN-3007` for a staleness-bounded read that neither this node's replicas nor the
/// leaseholder could serve (consistency.md §2 "Failure behaviour"); `e` otherwise.
pub(crate) fn level_error(consistency: ReadConsistency, e: Error) -> Error {
    let bounded = matches!(
        consistency,
        ReadConsistency::BoundedStaleness { .. }
            | ReadConsistency::Follower {
                max_staleness: Some(_)
            }
    );
    if bounded && e.code() == ErrorCode::NotLeaseholder {
        return Error::new(
            ErrorCode::StaleReadUnavailable,
            format!("no replica here is fresh enough and the leaseholder did not answer: {e}"),
        );
    }
    e
}

/// The read timestamp of `consistency` (PD-767) given `f`, the smallest closed timestamp this
/// node applied over its replicas, the HLC reading `now` and the request's causality token:
/// `follower` reads at `f`; a staleness bound `Δ` at `max(f, now − Δ)`; `session` at
/// `max(f, token)`; `snapshot` at its timestamp; `None` = the leaseholder's latest state. A
/// range whose replica here has applied a closed timestamp at or above the result is read
/// locally, any other by its leaseholder at the result.
pub(crate) fn choose_read_ts(
    consistency: ReadConsistency,
    f: Option<Timestamp>,
    now: Timestamp,
    token: Option<Timestamp>,
) -> Option<Timestamp> {
    let floor = |ts: Option<Timestamp>| f.max(ts);
    match consistency {
        ReadConsistency::Default | ReadConsistency::Linearizable => None,
        ReadConsistency::Follower {
            max_staleness: None,
        } => f,
        ReadConsistency::Follower {
            max_staleness: Some(bound),
        }
        | ReadConsistency::BoundedStaleness {
            max_staleness: bound,
        } => {
            let bound = u64::try_from(bound.as_nanos()).unwrap_or(u64::MAX);
            floor(Some(Timestamp::new(
                now.wall.saturating_sub(bound),
                now.logical,
            )))
        }
        ReadConsistency::Session => floor(token),
        ReadConsistency::Snapshot { at } => at,
    }
}

/// Write concern requested by a client (consistency.md §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WriteConcern {
    /// Not set: the collection default (`majority`).
    #[default]
    Default,
    /// Raft quorum.
    Majority,
    /// All voters.
    All,
    /// Quorum of the local site (XDC collections).
    LocalDcMajority,
    /// Every XDC peer frontier (XDC collections).
    SyncCrossDc,
    /// Local commit only (XDC collections).
    AsyncCrossDc,
}

/// Single-node rule for read consistencies (PD-053): every level is served by the one replica
/// at its latest state, which satisfies linearizability and any staleness bound (staleness 0).
/// Only `BOUNDED_STALENESS` without its bound is invalid.
///
/// # Errors
/// RGN-1001.
pub(crate) fn check_consistency(c: ReadConsistency) -> Result<(), Error> {
    match c {
        ReadConsistency::BoundedStaleness { max_staleness } if max_staleness.is_zero() => {
            Err(Error::new(
                ErrorCode::InvalidArgument,
                "BOUNDED_STALENESS requires max_staleness_ms",
            ))
        }
        _ => Ok(()),
    }
}

/// Which write concerns an operation without a database may ask for (`Begin`): `MAJORITY`
/// and `ALL` (the latter waited for at the commit, [`commit_with`]; a single voter meets it at
/// once, PD-053). `LOCAL_DC_MAJORITY` and `SYNC_CROSS_DC` arrive with M10b; `ASYNC_CROSS_DC`
/// needs the database it applies to ([`DataPlane::check_write_concern_on`]; ADR-049 point 8).
///
/// # Errors
/// RGN-1001 for the XDC concerns.
pub(crate) fn check_write_concern(w: WriteConcern) -> Result<(), Error> {
    let refused = |why: &str| {
        Err(Error::new(ErrorCode::InvalidArgument, why.to_owned())
            .with_detail("write_concern", format!("{w:?}")))
    };
    match w {
        WriteConcern::Default | WriteConcern::Majority | WriteConcern::All => Ok(()),
        WriteConcern::LocalDcMajority | WriteConcern::SyncCrossDc => {
            refused("this write concern arrives with XDC active-active (M10b)")
        }
        WriteConcern::AsyncCrossDc => refused(
            "async_cross_dc applies to the operations of a database that is the source of an \
             XDC stream",
        ),
    }
}

impl DataPlane {
    /// [`check_write_concern`] for an operation on `database`: `ASYNC_CROSS_DC` is accepted on
    /// the source of an XDC stream (TC-CON-009…011, ADR-049 point 8); it is the local commit,
    /// as `MAJORITY`, so a role changed meanwhile changes nothing the write gets.
    ///
    /// # Errors
    /// RGN-1001 as [`check_write_concern`]; the catalog read's errors.
    pub(crate) async fn check_write_concern_on(
        &self,
        database: &str,
        w: WriteConcern,
    ) -> Result<(), Error> {
        if w != WriteConcern::AsyncCrossDc {
            return check_write_concern(w);
        }
        let (db, name) = (Arc::clone(&self.db), database.to_owned());
        let found = tokio::task::spawn_blocking(move || db.database(&name))
            .await
            .map_err(|e| Error::new(ErrorCode::Internal, e.to_string()))??;
        match found.and_then(|d| d.options.xdc) {
            Some(rustegon_catalog::XdcRole::Source) => Ok(()),
            _ => check_write_concern(w),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(wall: u64) -> Timestamp {
        Timestamp::new(wall, 0)
    }

    /// PD-767: the read timestamp of each level, from `F`, the HLC and the session token.
    #[test]
    fn fr_con_001_read_timestamp_of_each_level() {
        let (f, now) = (Some(at(70)), at(100));
        let ms = |n| Duration::from_nanos(n);
        let pick = |c, f, token| choose_read_ts(c, f, now, token);
        assert_eq!(pick(ReadConsistency::Default, f, None), None);
        assert_eq!(pick(ReadConsistency::Linearizable, f, None), None);
        // `follower`: at F, or the leaseholder's latest state without one.
        let follower = ReadConsistency::Follower {
            max_staleness: None,
        };
        assert_eq!(pick(follower, f, None), f);
        assert_eq!(pick(follower, None, None), None);
        // A bound Δ: F when fresh enough, else now − Δ (served by the leaseholder).
        for c in [
            ReadConsistency::BoundedStaleness {
                max_staleness: ms(40),
            },
            ReadConsistency::Follower {
                max_staleness: Some(ms(40)),
            },
        ] {
            assert_eq!(pick(c, f, None), f);
            assert_eq!(
                pick(
                    ReadConsistency::BoundedStaleness {
                        max_staleness: ms(10)
                    },
                    f,
                    None
                ),
                Some(at(90))
            );
            assert_eq!(pick(c, None, None), Some(at(60)));
        }
        // `session`: never below the token.
        assert_eq!(pick(ReadConsistency::Session, f, Some(at(50))), f);
        assert_eq!(
            pick(ReadConsistency::Session, f, Some(at(95))),
            Some(at(95))
        );
        assert_eq!(pick(ReadConsistency::Session, None, None), None);
        // `snapshot`: its own timestamp.
        let snap = ReadConsistency::Snapshot { at: Some(at(5)) };
        assert_eq!(pick(snap, f, Some(at(95))), Some(at(5)));
        assert_eq!(pick(ReadConsistency::Snapshot { at: None }, f, None), None);
    }

    #[test]
    fn fr_con_001_bounded_read_without_any_server_is_rgn_3007() {
        let lost = || Error::new(ErrorCode::NotLeaseholder, "no leaseholder");
        let bounded = ReadConsistency::BoundedStaleness {
            max_staleness: Duration::from_secs(1),
        };
        assert_eq!(
            level_error(bounded, lost()).code(),
            ErrorCode::StaleReadUnavailable
        );
        assert_eq!(
            level_error(ReadConsistency::Linearizable, lost()).code(),
            ErrorCode::NotLeaseholder
        );
    }
}
