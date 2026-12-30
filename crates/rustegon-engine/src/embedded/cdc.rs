// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Engine side of change data capture (M8a; FR-CDC-001…004, data-model.md §9, PD-311): the
//! [`ChangeSource`] of `rustegon-cdc` over this store.
//!
//! - **Resolved timestamps**: no commit at or below one can happen any more and every one is
//!   applied and durable. On a single node they come from the coordinator
//!   (`TxnCoordinator::resolved_timestamp`). In cluster mode a store of one range serves
//!   streams on the replica that leads it with its own term applied (a follower answers
//!   `RGN-3001`; the leadership must be the same before and after); a split store on any node.
//!   The lag ([`EmbeddedDb::cdc_lag`], `closed_ts.target_duration_ms`, PD-335) is the
//!   closed-timestamp target of replication.md §5, 3 s by default. In cluster mode the
//!   resolved timestamp is the smallest closed timestamp this node applied over every range
//!   of the store (`TxnCoordinator::publish_closed_timestamps`, per range, PD-578 (a)): each
//!   is published through its range's log under the lease and bounded by the range's own
//!   intents, so no later leaseholder ever writes at or below it (TC-REP-006), whatever the
//!   leader that resolved it believes about its leadership and whichever gateway coordinates
//!   the transactions. A store of one range serves streams on its leader; a store of several
//!   ranges on any node (PD-583). Each resolved timestamp
//!   raises the timestamp cache's low-water mark to `now − lag`, so a serializable transaction
//!   older than the lag that writes afterwards is pushed (a read refresh, or a restart when
//!   what it read changed): with lag 0 every open stream did that to every transaction older
//!   than its checkpoint interval. In cluster mode each one is also a log entry, and the lag
//!   is kept at 1 s at least (`rustegond`, PD-335).
//! - **Windows** are the committed versions of the scope's document keys in
//!   `(position, resolved]` (`MvccReader::scan_changes`), turned into events with the version
//!   each one replaced as pre-image, filtered, and the smallest `max` returned in
//!   `(commitTs, key)` order. Names come from the catalog at the window's upper bound; versions
//!   of collections that are not public there (dropped, or an import's invisible target) are
//!   left out. A window starting below the GC threshold is `RGN-1032`.
//!
//! *Shortcut (PD-311)*: every window scans the whole span of its scope (`O(span)` per poll);
//! an apply-fed buffer of recent changes (the rangefeed of system-overview.md) replaces it for
//! the tail of the stream when measured to matter. Bulk fast imports (FR-BLK-002) emit no
//! events: their versions are older than the publish that makes them visible.
//!
//! # Delete reasons (TC-TTL-008, PD-337)
//! A TTL delete writes, in its transaction, a tombstone at the document's delete-reason key
//! (`document key ‖ 'E'`, `ttl.rs`). A `delete` event whose key has such a version at exactly
//! its commit timestamp gets `reason: "ttl"`. The marker is committed (or not) with the delete,
//! is the same on every replica, is invisible to every read (a tombstone over nothing) and is
//! collected by MVCC GC together with the history it annotates.
//!
//! # Protected timestamps (FR-CDC-005, PD-338)
//! [`EmbeddedDb::collect_garbage_holding_subscriptions`] is the GC pass of a node with
//! subscriptions: the threshold stops at the oldest persisted frontier of any subscription
//! (the exclusive lower bound of the next window that subscription reads), so every version
//! and pre-image it still needs stays. Frontiers below `floor` (`now −
//! cdc.subscription_retention_secs`) are ignored: a partition that acknowledged nothing for
//! longer is no longer protected (a forgotten subscription cannot hold GC forever) and fails
//! with `RGN-1032` once the threshold passed it, as before.
//! The persisted frontiers are never ahead of the in-memory ones (an acknowledgement persists
//! before it applies; idle partitions persist late), so holding at them is conservative.
//!
//! *Invariant*: a subscription record whose frontiers are at or above the GC threshold keeps
//! them there until it moves them forward or they fall below the floor. Reading the frontiers
//! and advancing the threshold happen under one lock (`cdc_gc`), which the creation of a
//! record also takes while it checks its start against the threshold and commits: a new
//! record is either seen by the next advance, or refused (`RGN-1032`) by an earlier one.
//! Nothing else about GC changes: pins (backups) hold the threshold as before, and the
//! threshold never moves backward.

use std::{
    cmp::Ordering,
    collections::{BinaryHeap, HashMap},
    sync::{Arc, MutexGuard, PoisonError, atomic::Ordering as AtomicOrdering},
    time::Duration,
};

use rustegon_catalog::{CatalogRead, Mutation};
use rustegon_catalog::{Descriptor, DescriptorState, get_collection, get_database, get_descriptor};
use rustegon_cdc::{
    ChangeEvent, ChangeSource, Op, Position, Reason, Scope, WindowRequest,
    subscription::{
        SubscriptionRecord, SubscriptionSpec, SubscriptionStore, decode_record, encode_record,
    },
};
use rustegon_common::{Error, ErrorCode};
use rustegon_doc::{
    Document,
    keyspace::{
        Family, NS_SYSTEM, NS_USER, ShardHash, delete_reason_key, family_prefix, is_document_key,
    },
    rdoc,
};
use rustegon_mvcc::{KeyChange, MvccError, Timestamp, VersionValue, just_below};
use rustegon_query::partial::{bind_partial, eval_partial};

use super::{EmbeddedDb, GcOutcome, RANGE_ID, logical::SnapshotCatalog, prefix_end};

/// Default lag of resolved timestamps: the closed-timestamp target of replication.md §5
/// (`closed_ts.target_duration_ms`, PD-335), on a single node and in cluster mode.
pub const DEFAULT_CDC_LAG: Duration = Duration::from_secs(3);

/// Offset of the family byte in a user key: ns, tenant, db id, collection id.
const FAMILY_OFFSET: usize = 10;

/// What a key's collection resolves to in a window.
type Names = Option<(String, String, ShardHash)>;

impl EmbeddedDb {
    /// The lag of resolved timestamps for this store (module docs): [`DEFAULT_CDC_LAG`]
    /// unless [`Self::set_cdc_lag`] changed it.
    #[must_use]
    pub fn cdc_lag(&self) -> Duration {
        Duration::from_nanos(self.cdc_lag_ns.load(AtomicOrdering::Relaxed))
    }

    /// Sets the lag of resolved timestamps (`closed_ts.target_duration_ms`). Zero is allowed
    /// on a single node (freshest events; every open stream then pushes the serializable
    /// transactions older than its checkpoint interval); in cluster mode the caller keeps it
    /// above the maximum clock offset (module docs).
    pub fn set_cdc_lag(&self, lag: Duration) {
        self.cdc_lag_ns.store(
            u64::try_from(lag.as_nanos()).unwrap_or(u64::MAX),
            AtomicOrdering::Relaxed,
        );
    }

    /// The last resolved timestamp handed out by [`Self::cdc_resolved`], if any (`/metrics`:
    /// `rustegon_cdc_resolved_lag_seconds`).
    #[must_use]
    pub fn cdc_last_resolved(&self) -> Option<Timestamp> {
        let wall = self.cdc_last_resolved_ns.load(AtomicOrdering::Relaxed);
        (wall != 0).then(|| Timestamp::new(wall, 0))
    }

    /// A resolved timestamp `lag` behind the clock (module docs, FR-CDC-004).
    ///
    /// # Errors
    /// `RGN-3001` on a node that does not lead the store's one range (or lost the leadership
    /// meanwhile), and on a split store while a range has no closed timestamp yet (PD-583);
    /// errors making the applied commands durable.
    pub fn cdc_resolved(&self, lag: Duration) -> Result<Timestamp, Error> {
        let ts = match &self.raft {
            None => self.coord.resolved_timestamp(lag)?,
            Some(store) => {
                // One range: served by its leader (TC-CDC-011), which publishes at each poll;
                // the leadership must be the same before and after. Several ranges (PD-583):
                // any node, at what it applied.
                let term = if self.is_split() {
                    None
                } else {
                    self.cdc_leader_term()?
                };
                // The freshest closed timestamps of the ranges this node leads; the other
                // ranges' leaseholders publish theirs (`rustegond`'s publisher). A refusal
                // leaves the applied ones, which stay valid.
                for (range_id, published) in self
                    .coord
                    .publish_closed_timestamps(lag, &|id| store.serves(id))
                {
                    if let Err(e) = published {
                        tracing::debug!(range_id, error = %e, "closed timestamp not published");
                    }
                }
                // The closed timestamp of every range (replication.md §5): no write at or
                // below it is ever applied after it, whatever the leader that resolved it
                // believes about its leadership, and this node applied every one below it.
                let ts = super::cluster::applied_closed_timestamp(store)?;
                if term.is_some() && self.cdc_leader_term()? != term {
                    return Err(not_leader());
                }
                ts
            }
        };
        // Statistics only; resolved timestamps never go backwards, `fetch_max` keeps that
        // under concurrent callers.
        self.cdc_last_resolved_ns
            .fetch_max(ts.wall, AtomicOrdering::Relaxed);
        Ok(ts)
    }

    pub(super) fn cdc_gc_lock(&self) -> MutexGuard<'_, ()> {
        // The guard protects no data: poison carries no information.
        self.cdc_gc.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the delete of document `key` committed at `ts` was a TTL delete: its
    /// delete-reason key has a version at exactly `ts` (module docs, "Delete reasons").
    ///
    /// # Errors
    /// `RGN-1032` when GC passed `ts` meanwhile (the marker may be gone); storage errors.
    fn deleted_by_ttl(&self, key: &[u8], ts: Timestamp) -> Result<bool, Error> {
        let marker = delete_reason_key(key);
        let end = prefix_end(&marker).ok_or_else(unbounded)?;
        let mut found = false;
        self.replica
            .reader()
            .scan_changes(
                &marker,
                &end,
                just_below(ts),
                ts,
                &|k| k == marker.as_slice(),
                &mut |_| {
                    found = true;
                    Ok(())
                },
            )
            .map_err(window_error)?;
        Ok(found)
    }

    /// The MVCC GC pass of a node with data subscriptions (module docs, "Protected
    /// timestamps"): as [`Self::collect_garbage`] up to `threshold`, held back at the oldest
    /// persisted subscription frontier that is not below `floor`. With `floor >= threshold`
    /// it is exactly [`Self::collect_garbage`].
    ///
    /// # Errors
    /// Storage and replica errors; a corrupt subscription record (nothing is collected then).
    pub fn collect_garbage_holding_subscriptions(
        &self,
        threshold: Timestamp,
        floor: Timestamp,
    ) -> Result<GcOutcome, Error> {
        let used = {
            let _held = self.cdc_gc_lock();
            let target = match self.oldest_subscription_frontier(floor)? {
                Some(oldest) => threshold.min(oldest),
                None => threshold,
            };
            self.gc.advance(target)
        };
        self.delete_garbage(used)
    }

    /// The smallest lower bound, not below `floor`, of the next window of any subscription
    /// partition, from the persisted records.
    fn oldest_subscription_frontier(&self, floor: Timestamp) -> Result<Option<Timestamp>, Error> {
        let prefix = subscription_key("");
        let mut oldest: Option<Timestamp> = None;
        for (_, bytes) in self.system_transaction(|t| t.scan_prefix(&prefix))? {
            for frontier in decode_record(&bytes)?.frontiers {
                let bound = frontier.lower_bound();
                if bound >= floor && oldest.is_none_or(|o| bound < o) {
                    oldest = Some(bound);
                }
            }
        }
        Ok(oldest)
    }

    /// Creates a durable subscription (FR-CDC-005, PD-313) starting after `start` (`None`:
    /// from the current resolved timestamp): the engine side of gRPC `CreateSubscription` and
    /// of RGQL `CREATE CHANGE SUBSCRIPTION` (PD-336).
    ///
    /// # Errors
    /// `RGN-1001` for an invalid definition; `RGN-1010`…`1012` for the filter; `RGN-1030` for
    /// a missing database or collection; `RGN-1031` for a taken name; `RGN-1032` for a start
    /// below the retained history; `RGN-3001` off the leader.
    pub fn create_change_subscription(
        &self,
        spec: SubscriptionSpec,
        start: Option<Position>,
    ) -> Result<SubscriptionRecord, Error> {
        spec.validate()?;
        if let Some(filter) = &spec.filter {
            Self::check_change_filter(filter)?;
        }
        self.check_change_scope(&spec.scope)?;
        let start = match start {
            Some(p) => p,
            None => Position::resolved(self.cdc_resolved(self.cdc_lag())?),
        };
        let created_at_ms = self
            .clock
            .wall()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
        let record = SubscriptionRecord {
            frontiers: vec![start; spec.mode.partitions()],
            spec,
            created_at_ms,
        };
        self.create_subscription_record(&record)?;
        Ok(record)
    }

    /// Stores a new subscription record (module docs, "Protected timestamps": under the lock
    /// of the GC threshold's advance).
    fn create_subscription_record(&self, record: &SubscriptionRecord) -> Result<(), Error> {
        let key = subscription_key(&record.spec.name);
        let value = encode_record(record)?;
        let _held = self.cdc_gc_lock();
        let threshold = self.gc.get();
        if let Some(start) = record.frontiers.iter().map(Position::lower_bound).min()
            && start < threshold
        {
            return Err(expired(start, threshold));
        }
        self.system_transaction(|t| {
            if t.get(&key)?.is_some() {
                return Err(Error::new(
                    ErrorCode::AlreadyExists,
                    format!("subscription {:?} already exists", record.spec.name),
                )
                .with_detail("kind", "subscription"));
            }
            t.apply(vec![Mutation::Put {
                key: key.clone(),
                value: value.clone(),
            }])
        })
    }

    fn cdc_leader_term(&self) -> Result<Option<u64>, Error> {
        match &self.raft {
            None => Ok(None),
            Some(raft) => raft.fence_term(RANGE_ID).map(Some).ok_or_else(not_leader),
        }
    }

    /// Checks a change filter: an RGQL predicate over the event document (data-model.md §9).
    ///
    /// # Errors
    /// `RGN-1010` (syntax), `RGN-1011` / `RGN-1012` (binding), `RGN-1001` for parameters or
    /// volatile functions.
    pub fn check_change_filter(text: &str) -> Result<(), Error> {
        bind_partial(text).map(|_| ())
    }

    /// Checks that the database (and collection) of `scope` exist now: what a stream checks
    /// when it opens. Later windows treat a scope missing at their end as empty.
    ///
    /// # Errors
    /// `RGN-1030` for a missing database or collection; transaction errors.
    pub fn check_change_scope(&self, scope: &Scope) -> Result<(), Error> {
        match scope {
            Scope::Cluster => Ok(()),
            Scope::Database(db) => self
                .database(db)?
                .map(|_| ())
                .ok_or_else(|| missing("database", db)),
            Scope::Collection(db, coll) => self
                .collection(db, coll)?
                .map(|_| ())
                .ok_or_else(|| missing("collection", coll)),
        }
    }

    /// The changes of one window (module docs; [`ChangeSource::window`]).
    ///
    /// # Errors
    /// `RGN-1032` below the GC threshold; filter errors; storage errors.
    pub fn change_window(&self, req: &WindowRequest<'_>) -> Result<Vec<ChangeEvent>, Error> {
        // Change windows read this node's engine at a resolved timestamp this node applied
        // for every range ([`EmbeddedDb::cdc_resolved`]): complete, on any node (PD-583).
        let filter = req.filter.map(bind_partial).transpose()?;
        let catalog = SnapshotCatalog {
            db: self,
            ts: req.upto,
            cluster: None,
        };
        // A scope that does not exist at the window's end has no changes in it (yet): the
        // stream checked it exists when it opened ([`EmbeddedDb::check_change_scope`]).
        let (start, end) = match req.scope {
            Scope::Cluster => (vec![NS_USER], vec![NS_USER + 1]),
            Scope::Database(name) => {
                let Some(db) = get_database(&catalog, name)? else {
                    return Ok(Vec::new());
                };
                let mut start = vec![NS_USER, rustegon_doc::keyspace::DEFAULT_TENANT];
                start.extend_from_slice(&db.id.to_be_bytes());
                let end = prefix_end(&start).ok_or_else(unbounded)?;
                (start, end)
            }
            Scope::Collection(db_name, coll_name) => {
                let Some(db) = get_database(&catalog, db_name)? else {
                    return Ok(Vec::new());
                };
                let Some(coll) = get_collection(&catalog, db.id, coll_name)? else {
                    return Ok(Vec::new());
                };
                let start = family_prefix(db.id, coll.id, Family::Document);
                let end = prefix_end(&start).ok_or_else(unbounded)?;
                (start, end)
            }
        };
        let mut names: HashMap<(u32, u32), Names> = HashMap::new();
        // The `max` smallest matching events by (commitTs, key): a max-heap evicting the largest.
        let mut best: BinaryHeap<Ranked> = BinaryHeap::new();
        let mut failure: Option<Error> = None;
        let scanned = self.replica.reader().scan_changes(
            &start,
            &end,
            req.after.lower_bound(),
            req.upto,
            &|key| key.get(FAMILY_OFFSET) == Some(&(Family::Document as u8)),
            &mut |change| {
                if !req.after.precedes(change.ts, &change.key) {
                    return Ok(());
                }
                if best.len() >= req.max
                    && best
                        .peek()
                        .is_some_and(|top| (change.ts, &change.key) > (top.0.commit_ts, &top.0.key))
                {
                    return Ok(());
                }
                match Self::event_of(&catalog, &mut names, change, filter.as_ref()) {
                    Ok(Some(event)) => {
                        best.push(Ranked(event));
                        if best.len() > req.max {
                            best.pop();
                        }
                        Ok(())
                    }
                    Ok(None) => Ok(()),
                    Err(e) => {
                        failure = Some(e);
                        // Any error stops the scan; the recorded one is returned below.
                        Err(MvccError::InvalidArgument("change window failed".into()))
                    }
                }
            },
        );
        if let Some(e) = failure {
            return Err(e);
        }
        scanned.map_err(window_error)?;
        Ok(best.into_sorted_vec().into_iter().map(|r| r.0).collect())
    }

    /// The event of one version change, `None` when it is not a document of a public
    /// collection or does not match `filter`.
    fn event_of(
        catalog: &SnapshotCatalog<'_>,
        names: &mut HashMap<(u32, u32), Names>,
        change: KeyChange,
        filter: Option<&rustegon_query::expr::BExpr>,
    ) -> Result<Option<ChangeEvent>, Error> {
        let (Some(db_id), Some(coll_id)) = (id_at(&change.key, 2), id_at(&change.key, 6)) else {
            return Ok(None);
        };
        let resolved = if let Some(n) = names.get(&(db_id, coll_id)) {
            n.clone()
        } else {
            let n = collection_names(catalog, db_id, coll_id)?;
            names.insert((db_id, coll_id), n.clone());
            n
        };
        let Some((db_name, coll_name, shard)) = resolved else {
            return Ok(None);
        };
        if !is_document_key(&change.key, shard) {
            return Ok(None);
        }
        let Some(mut event) = ChangeEvent::derive(
            (&db_name, &coll_name),
            change.key,
            change.ts,
            document(change.previous.as_ref())?,
            document(Some(&change.value))?,
        ) else {
            return Ok(None);
        };
        // Before the filter: `reason` is part of the event document it sees.
        if event.op == Op::Delete && catalog.db.deleted_by_ttl(&event.key, event.commit_ts)? {
            event.reason = Reason::Ttl;
        }
        if let Some(pred) = filter
            && !eval_partial(pred, &event.to_document(true, true))?
        {
            return Ok(None);
        }
        Ok(Some(event))
    }
}

/// An event ordered by `(commitTs, key)`.
struct Ranked(ChangeEvent);

impl PartialEq for Ranked {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Ranked {}

impl PartialOrd for Ranked {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Ranked {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.0.commit_ts, &self.0.key).cmp(&(other.0.commit_ts, &other.0.key))
    }
}

/// The document of a version (`None` for a tombstone or no version).
fn document(version: Option<&VersionValue>) -> Result<Option<Document>, Error> {
    match version {
        Some(VersionValue::Value(bytes)) => Ok(Some(rdoc::decode(bytes)?)),
        _ => Ok(None),
    }
}

fn id_at(key: &[u8], offset: usize) -> Option<u32> {
    key.get(offset..offset + 4)?
        .try_into()
        .ok()
        .map(u32::from_be_bytes)
}

/// `(database, collection, shard hashing)` of a public collection, `None` otherwise.
fn collection_names(
    catalog: &SnapshotCatalog<'_>,
    db_id: u32,
    coll_id: u32,
) -> Result<Names, Error> {
    let Some(Descriptor::Collection(coll)) = get_descriptor(catalog, coll_id)? else {
        return Ok(None);
    };
    let Some(Descriptor::Database(db)) = get_descriptor(catalog, db_id)? else {
        return Ok(None);
    };
    let public = coll.state == DescriptorState::Public && db.state == DescriptorState::Public;
    Ok((public && coll.database_id == db_id)
        .then(|| (db.name, coll.name, coll.shard_key.shard_hash())))
}

fn missing(kind: &str, name: &str) -> Error {
    Error::new(
        ErrorCode::NotFound,
        format!("{kind} {name:?} does not exist"),
    )
    .with_detail("kind", kind)
}

/// A change scan's error: below the GC threshold is an expired resume position.
fn window_error(e: MvccError) -> Error {
    match e {
        MvccError::BelowGcThreshold { ts, threshold } => expired(ts, threshold),
        other => other.into(),
    }
}

fn expired(ts: Timestamp, threshold: Timestamp) -> Error {
    Error::new(
        ErrorCode::ResumeTokenExpired,
        format!(
            "the resume position {ts} is older than the retained history \
             (GC threshold {threshold}); restart the stream from now"
        ),
    )
}

fn unbounded() -> Error {
    Error::new(ErrorCode::Internal, "unbounded change scan")
}

fn not_leader() -> Error {
    Error::new(
        ErrorCode::NotLeaseholder,
        "this node does not lead the range: change streams are served by the leader",
    )
}

/// The [`ChangeSource`] of a store, with the lag of its resolved timestamps.
#[derive(Debug, Clone)]
pub struct EngineChangeSource {
    db: Arc<EmbeddedDb>,
    /// `None`: the store's lag ([`EmbeddedDb::cdc_lag`]), read at each resolved timestamp.
    lag: Option<Duration>,
}

impl EngineChangeSource {
    /// The source of `db` with the store's lag ([`EmbeddedDb::cdc_lag`]).
    #[must_use]
    pub fn new(db: Arc<EmbeddedDb>) -> Self {
        Self { db, lag: None }
    }

    /// The same source with a lag of its own.
    #[must_use]
    pub fn with_lag(mut self, lag: Duration) -> Self {
        self.lag = Some(lag);
        self
    }
}

impl ChangeSource for EngineChangeSource {
    fn resolved(&self) -> Result<Timestamp, Error> {
        self.db
            .cdc_resolved(self.lag.unwrap_or_else(|| self.db.cdc_lag()))
    }

    fn window(&self, req: &WindowRequest<'_>) -> Result<Vec<ChangeEvent>, Error> {
        self.db.change_window(req)
    }
}

/// Sub-namespace byte of subscription records (database-engine.md §2.5): `0x02 'c' name`.
pub const SUB_CDC_SUBSCRIPTION: u8 = b'c';

/// The key of subscription `name`.
#[must_use]
pub fn subscription_key(name: &str) -> Vec<u8> {
    let mut k = vec![NS_SYSTEM, SUB_CDC_SUBSCRIPTION];
    k.extend_from_slice(name.as_bytes());
    k
}

fn no_subscription(name: &str) -> Error {
    Error::new(
        ErrorCode::NotFound,
        format!("subscription {name:?} does not exist"),
    )
    .with_detail("kind", "subscription")
}

/// The [`SubscriptionStore`] of a store: subscription record format 1 in the system keyspace,
/// read and written through serializable system transactions (FR-CDC-005).
#[derive(Debug, Clone)]
pub struct EngineSubscriptionStore {
    db: Arc<EmbeddedDb>,
}

impl EngineSubscriptionStore {
    /// The store of `db`.
    #[must_use]
    pub fn new(db: Arc<EmbeddedDb>) -> Self {
        Self { db }
    }
}

impl SubscriptionStore for EngineSubscriptionStore {
    fn load_all(&self) -> Result<Vec<SubscriptionRecord>, Error> {
        let prefix = subscription_key("");
        self.db
            .system_transaction(|t| t.scan_prefix(&prefix))?
            .into_iter()
            .map(|(_, v)| decode_record(&v))
            .collect()
    }

    fn create(&self, record: &SubscriptionRecord) -> Result<(), Error> {
        self.db.create_subscription_record(record)
    }

    fn delete(&self, name: &str) -> Result<bool, Error> {
        let key = subscription_key(name);
        self.db.system_transaction(|t| {
            if t.get(&key)?.is_none() {
                return Ok(false);
            }
            t.apply(vec![Mutation::Delete { key: key.clone() }])?;
            Ok(true)
        })
    }

    fn save_frontiers(&self, name: &str, frontiers: &[Position]) -> Result<(), Error> {
        let key = subscription_key(name);
        self.db.system_transaction(|t| {
            let bytes = t.get(&key)?.ok_or_else(|| no_subscription(name))?;
            let mut record = decode_record(&bytes)?;
            record.frontiers = frontiers.to_vec();
            t.apply(vec![Mutation::Put {
                key: key.clone(),
                value: encode_record(&record)?,
            }])
        })
    }
}
