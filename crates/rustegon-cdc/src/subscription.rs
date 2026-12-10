// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Durable data subscriptions (FR-CDC-005, data-model.md §9, PD-313): a server-side cursor over
//! a change stream whose progress survives restarts, consumed in acknowledged batches by one or
//! several workers.
//!
//! # Model
//! A subscription has `P` partitions (`single` mode: one; `concurrent`: `partitions`, a key
//! belongs to partition `xxh3(key) mod P`). Each partition has an **acknowledged frontier**: a
//! stream position (resume token) up to which every matching change was acknowledged. The
//! frontiers are the persisted state (**subscription record format 1**); everything else is in
//! memory and rebuilt from them:
//! - one reader (a [`ChangeStream`] over the subscription's scope and filter) starts at the
//!   smallest frontier and routes each event to its partition's queue, dropping events at or
//!   before that partition's own frontier (they were acknowledged already);
//! - a partition has **at most one outstanding batch** (≤ `batch_max` events from the front of
//!   its queue), owned by one worker. Per-key order follows: a key's next batch is formed only
//!   after the previous one was acknowledged. An acknowledgement moves the frontier to the
//!   batch's last event and persists it: an acknowledged batch is never delivered again, also
//!   after a restart;
//! - a batch not acknowledged within `ack_timeout` loses its owner and goes to the next worker
//!   asking (the same batch id); a worker that detaches releases its batches and partitions at
//!   once (failover). `single` mode lets one worker own the partition at a time (the others
//!   wait); `concurrent` mode spreads the partitions, a worker owning at most `⌈P / workers⌉`;
//! - an idle partition (empty queue, nothing outstanding) moves its frontier to the reader's
//!   position, persisted at most every `persist_interval`, so an idle subscription does not fall
//!   behind the retained history;
//! - the persisted frontiers hold MVCC GC back (protected timestamps, PD-338; the engine's GC
//!   pass reads them), up to `cdc.subscription_retention_secs`: a subscription left without
//!   workers keeps its history that long, then fails with `RGN-1032`.
//!
//! Delivery is at-least-once: a batch delivered but not acknowledged before a crash, a timeout
//! or a detach is delivered again. The reader stops reading while any partition holds more than
//! `max_queued` events (a partition without a worker stalls the subscription).

use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use rustegon_common::{Error, ErrorCode};
use rustegon_doc::{Document, Value, rdoc};

use crate::{
    event::{ChangeEvent, StreamItem},
    position::Position,
    stream::{ChangeSource, ChangeStream, Scope},
};

/// Subscription record format written by this crate.
pub const SUBSCRIPTION_FORMAT: i64 = 1;
/// Largest batch (data-model.md §9).
pub const MAX_BATCH: usize = 4096;
/// Largest number of partitions of a `concurrent` subscription.
pub const MAX_PARTITIONS: u16 = 256;
/// Default redelivery timeout (data-model.md §9).
pub const DEFAULT_ACK_TIMEOUT: Duration = Duration::from_mins(1);

/// How workers share a subscription.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// One active worker; the others take over when it goes.
    Single,
    /// Key-partitioned across workers.
    Concurrent {
        /// Number of partitions (1…[`MAX_PARTITIONS`]).
        partitions: u16,
    },
}

impl Mode {
    /// Number of partitions: one acknowledged frontier each.
    #[must_use]
    pub fn partitions(self) -> usize {
        match self {
            Self::Single => 1,
            Self::Concurrent { partitions } => usize::from(partitions),
        }
    }
}

/// The definition of a subscription.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionSpec {
    /// Unique name (1–128 bytes).
    pub name: String,
    /// What it watches.
    pub scope: Scope,
    /// RGQL predicate over the event document.
    pub filter: Option<String>,
    /// Include `fullDocument`.
    pub full_document: bool,
    /// Include `fullDocumentBeforeChange`.
    pub before: bool,
    /// Worker mode.
    pub mode: Mode,
    /// Redelivery timeout of an unacknowledged batch.
    pub ack_timeout: Duration,
    /// Events per batch (1…[`MAX_BATCH`]).
    pub batch_max: usize,
}

/// A persisted subscription: its definition and acknowledged frontiers (one per partition).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionRecord {
    /// Definition.
    pub spec: SubscriptionSpec,
    /// Acknowledged frontier of each partition.
    pub frontiers: Vec<Position>,
    /// Creation time, Unix milliseconds.
    pub created_at_ms: i64,
}

const F_FORMAT: &str = "subscription_format";
const F_TYPE: &str = "type";
const F_NAME: &str = "name";
const F_DATABASE: &str = "database";
const F_COLLECTION: &str = "collection";
const F_FILTER: &str = "filter";
const F_FULL: &str = "full_document";
const F_BEFORE: &str = "full_document_before_change";
const F_MODE: &str = "mode";
const F_PARTITIONS: &str = "partitions";
const F_ACK_TIMEOUT: &str = "ack_timeout_ms";
const F_BATCH_MAX: &str = "batch_max";
const F_FRONTIERS: &str = "frontiers";
const F_CREATED: &str = "created_at";
const TYPE_SUBSCRIPTION: &str = "subscription";
const FIELDS: &[&str] = &[
    F_FORMAT,
    F_TYPE,
    F_NAME,
    F_DATABASE,
    F_COLLECTION,
    F_FILTER,
    F_FULL,
    F_BEFORE,
    F_MODE,
    F_PARTITIONS,
    F_ACK_TIMEOUT,
    F_BATCH_MAX,
    F_FRONTIERS,
    F_CREATED,
];

fn corrupt(msg: impl Into<String>) -> Error {
    Error::new(
        ErrorCode::StorageCorruption,
        format!("subscription record: {}", msg.into()),
    )
}

fn invalid(msg: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidArgument, msg.into())
}

impl SubscriptionSpec {
    /// Checks the definition's bounds.
    ///
    /// # Errors
    /// `RGN-1001` naming the offending field.
    pub fn validate(&self) -> Result<(), Error> {
        if self.name.is_empty() || self.name.len() > 128 {
            return Err(
                invalid("a subscription name has 1 to 128 bytes").with_detail("field", "name")
            );
        }
        if self.batch_max == 0 || self.batch_max > MAX_BATCH {
            return Err(invalid(format!("batch_max must be 1…{MAX_BATCH}"))
                .with_detail("field", "batch_max"));
        }
        if let Mode::Concurrent { partitions } = self.mode
            && !(1..=MAX_PARTITIONS).contains(&partitions)
        {
            return Err(invalid(format!("partitions must be 1…{MAX_PARTITIONS}"))
                .with_detail("field", "partitions"));
        }
        if self.ack_timeout.is_zero() || self.ack_timeout > Duration::from_hours(24) {
            return Err(
                invalid("ack_timeout must be within (0, 24 h]").with_detail("field", "ack_timeout")
            );
        }
        Ok(())
    }
}

/// Encodes a record into its canonical `RDoc` bytes (format 1).
///
/// # Errors
/// Document codec errors (none for valid records).
pub fn encode_record(r: &SubscriptionRecord) -> Result<Vec<u8>, Error> {
    let s = &r.spec;
    let text = |t: Option<&String>| t.map_or(Value::Null, |t| Value::String(t.clone()));
    let (db, coll) = match &s.scope {
        Scope::Cluster => (None, None),
        Scope::Database(d) => (Some(d), None),
        Scope::Collection(d, c) => (Some(d), Some(c)),
    };
    let mut d = Document::new();
    d.insert(F_FORMAT, Value::Int64(SUBSCRIPTION_FORMAT));
    d.insert(F_TYPE, Value::String(TYPE_SUBSCRIPTION.into()));
    d.insert(F_NAME, Value::String(s.name.clone()));
    d.insert(F_DATABASE, text(db));
    d.insert(F_COLLECTION, text(coll));
    d.insert(F_FILTER, text(s.filter.as_ref()));
    d.insert(F_FULL, Value::Bool(s.full_document));
    d.insert(F_BEFORE, Value::Bool(s.before));
    let (mode, partitions) = match s.mode {
        Mode::Single => ("single", 1),
        Mode::Concurrent { partitions } => ("concurrent", i64::from(partitions)),
    };
    d.insert(F_MODE, Value::String(mode.into()));
    d.insert(F_PARTITIONS, Value::Int64(partitions));
    d.insert(
        F_ACK_TIMEOUT,
        Value::Int64(i64::try_from(s.ack_timeout.as_millis()).unwrap_or(i64::MAX)),
    );
    d.insert(
        F_BATCH_MAX,
        Value::Int64(i64::try_from(s.batch_max).unwrap_or(i64::MAX)),
    );
    d.insert(
        F_FRONTIERS,
        Value::Array(
            r.frontiers
                .iter()
                .map(|p| Value::String(p.to_text()))
                .collect(),
        ),
    );
    d.insert(F_CREATED, Value::DateTime(r.created_at_ms));
    Ok(rdoc::encode(&d)?)
}

/// Decodes a record written by [`encode_record`].
///
/// # Errors
/// `RGN-5002 StorageCorruption` for anything else (unknown fields, wrong types, unsupported
/// `subscription_format`, frontiers that do not match the partitions).
pub fn decode_record(bytes: &[u8]) -> Result<SubscriptionRecord, Error> {
    let d = rdoc::decode(bytes).map_err(|e| corrupt(e.to_string()))?;
    match d.get(F_FORMAT) {
        Some(Value::Int64(SUBSCRIPTION_FORMAT)) => {}
        Some(Value::Int64(v)) => return Err(corrupt(format!("unsupported format {v}"))),
        _ => return Err(corrupt("missing subscription_format")),
    }
    if let Some((name, _)) = d.iter().find(|(n, _)| !FIELDS.contains(n)) {
        return Err(corrupt(format!("unknown field {name:?}")));
    }
    if d.get(F_TYPE) != Some(&Value::String(TYPE_SUBSCRIPTION.into())) {
        return Err(corrupt("type is not \"subscription\""));
    }
    let text = |n: &str| match d.get(n) {
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(Value::Null) => Ok(None),
        _ => Err(corrupt(format!("{n} missing or not a string"))),
    };
    let flag = |n: &str| match d.get(n) {
        Some(Value::Bool(b)) => Ok(*b),
        _ => Err(corrupt(format!("{n} missing or not a bool"))),
    };
    let int = |n: &str| match d.get(n) {
        Some(Value::Int64(v)) => Ok(*v),
        _ => Err(corrupt(format!("{n} missing or not an int64"))),
    };
    let name = text(F_NAME)?.ok_or_else(|| corrupt("name is null"))?;
    let scope = match (text(F_DATABASE)?, text(F_COLLECTION)?) {
        (None, None) => Scope::Cluster,
        (Some(db), None) => Scope::Database(db),
        (Some(db), Some(c)) => Scope::Collection(db, c),
        (None, Some(_)) => return Err(corrupt("collection without database")),
    };
    let partitions =
        u16::try_from(int(F_PARTITIONS)?).map_err(|_| corrupt("partitions out of range"))?;
    let mode = match text(F_MODE)?.as_deref() {
        Some("single") if partitions == 1 => Mode::Single,
        Some("concurrent") => Mode::Concurrent { partitions },
        other => {
            return Err(corrupt(format!(
                "bad mode {other:?} / partitions {partitions}"
            )));
        }
    };
    let frontiers = match d.get(F_FRONTIERS) {
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| match v {
                Value::String(t) => Position::from_text(t).map_err(|e| corrupt(e.to_string())),
                _ => Err(corrupt("frontier is not a string")),
            })
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err(corrupt("frontiers missing or not an array")),
    };
    if frontiers.len() != mode.partitions() {
        return Err(corrupt("one frontier per partition expected"));
    }
    let Some(Value::DateTime(created_at_ms)) = d.get(F_CREATED) else {
        return Err(corrupt("created_at missing or not a datetime"));
    };
    let spec = SubscriptionSpec {
        name,
        scope,
        filter: text(F_FILTER)?,
        full_document: flag(F_FULL)?,
        before: flag(F_BEFORE)?,
        mode,
        ack_timeout: Duration::from_millis(
            u64::try_from(int(F_ACK_TIMEOUT)?).map_err(|_| corrupt("negative ack_timeout"))?,
        ),
        batch_max: usize::try_from(int(F_BATCH_MAX)?).map_err(|_| corrupt("bad batch_max"))?,
    };
    spec.validate()
        .map_err(|e| corrupt(e.message().to_owned()))?;
    Ok(SubscriptionRecord {
        spec,
        frontiers,
        created_at_ms: *created_at_ms,
    })
}

/// Where subscription records live (`rustegon-engine`: the system keyspace, `0x02 'c' name`).
pub trait SubscriptionStore: Send + Sync {
    /// Every record.
    ///
    /// # Errors
    /// Storage errors, corrupt records.
    fn load_all(&self) -> Result<Vec<SubscriptionRecord>, Error>;
    /// Creates a record.
    ///
    /// # Errors
    /// `RGN-1031` when the name is taken; storage errors.
    fn create(&self, record: &SubscriptionRecord) -> Result<(), Error>;
    /// Deletes a record; `false` when there was none.
    ///
    /// # Errors
    /// Storage errors.
    fn delete(&self, name: &str) -> Result<bool, Error>;
    /// Replaces the frontiers of an existing record.
    ///
    /// # Errors
    /// `RGN-1030` when the record is gone; storage errors.
    fn save_frontiers(&self, name: &str, frontiers: &[Position]) -> Result<(), Error>;
}

/// A batch handed to a worker.
#[derive(Debug, Clone, PartialEq)]
pub struct Batch {
    /// Id to acknowledge (the same on a redelivery).
    pub id: u64,
    /// Partition of the batch.
    pub partition: usize,
    /// Events in stream order.
    pub events: Vec<ChangeEvent>,
    /// Whether to include `fullDocument` (from the definition).
    pub full_document: bool,
    /// Whether to include `fullDocumentBeforeChange`.
    pub before: bool,
}

/// What the subscriptions of a node hold now (`/metrics`, system-overview.md §7).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SubscriptionStats {
    /// Subscriptions in the store.
    pub subscriptions: usize,
    /// Attached workers.
    pub workers: usize,
    /// Events read from the source and not yet handed to a worker.
    pub queued_events: usize,
    /// Batches handed out and not yet acknowledged.
    pub unacked_batches: usize,
    /// The oldest acknowledged frontier of any partition: what MVCC GC is held back for
    /// (`None` without subscriptions).
    pub oldest_frontier: Option<rustegon_mvcc::Timestamp>,
}

/// A worker's id within a [`Subscriptions`] instance.
pub type WorkerId = u64;

/// Tunables of a [`Subscriptions`] instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubscriptionOptions {
    /// Events per partition queue before the reader stops reading.
    pub max_queued: usize,
    /// Events per read of the reader.
    pub read_max: usize,
    /// Least interval between persisting an idle partition's advanced frontier.
    pub persist_interval: Duration,
    /// Least interval between two reads of the source outside a backlog (the latency a
    /// subscription adds to its changes, like a stream's checkpoint interval).
    pub read_interval: Duration,
}

impl Default for SubscriptionOptions {
    fn default() -> Self {
        Self {
            max_queued: 4 * MAX_BATCH,
            read_max: MAX_BATCH,
            persist_interval: Duration::from_secs(5),
            read_interval: Duration::from_secs(1),
        }
    }
}

struct Outstanding {
    id: u64,
    events: Vec<ChangeEvent>,
    owner: Option<WorkerId>,
    sent_at: Duration,
}

struct Partition {
    frontier: Position,
    queue: VecDeque<ChangeEvent>,
    outstanding: Option<Outstanding>,
    owner: Option<WorkerId>,
}

struct Live {
    record: SubscriptionRecord,
    reader: ChangeStream,
    parts: Vec<Partition>,
    workers: Vec<WorkerId>,
    next_batch: u64,
    last_persist: Option<Duration>,
    /// When the reader last read, and whether that read stopped at `read_max`.
    last_read: Option<Duration>,
    backlog: bool,
    /// The frontiers as last persisted.
    persisted: Vec<Position>,
}

/// The subscriptions of a node (module docs).
pub struct Subscriptions {
    store: Arc<dyn SubscriptionStore>,
    source: Arc<dyn ChangeSource>,
    options: SubscriptionOptions,
    live: Mutex<BTreeMap<String, Arc<Mutex<Live>>>>,
    next_worker: Mutex<WorkerId>,
}

impl std::fmt::Debug for Subscriptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Subscriptions")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every update below completes before its guard drops; a panic leaves no half state that
    // a reload from the persisted frontiers would not also produce.
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn not_found(name: &str) -> Error {
    Error::new(
        ErrorCode::NotFound,
        format!("subscription {name:?} does not exist"),
    )
    .with_detail("kind", "subscription")
}

/// Partition of an engine key.
#[must_use]
pub fn partition_of(key: &[u8], partitions: usize) -> usize {
    let h = twox_hash::XxHash3_64::oneshot(key);
    // `partitions` ≤ MAX_PARTITIONS: the remainder fits.
    usize::try_from(h % u64::try_from(partitions.max(1)).unwrap_or(1)).unwrap_or(0)
}

impl Subscriptions {
    /// Subscriptions over `store` and `source`.
    #[must_use]
    pub fn new(
        store: Arc<dyn SubscriptionStore>,
        source: Arc<dyn ChangeSource>,
        options: SubscriptionOptions,
    ) -> Self {
        Self {
            store,
            source,
            options,
            live: Mutex::new(BTreeMap::new()),
            next_worker: Mutex::new(0),
        }
    }

    /// Creates a subscription starting after `start` (`None`: from now, the current resolved
    /// timestamp).
    ///
    /// # Errors
    /// `RGN-1001` for an invalid definition; `RGN-1031` for a taken name; the source's errors.
    pub fn create(
        &self,
        spec: SubscriptionSpec,
        start: Option<Position>,
        now_ms: i64,
    ) -> Result<SubscriptionRecord, Error> {
        spec.validate()?;
        let start = match start {
            Some(p) => p,
            None => Position::resolved(self.source.resolved()?),
        };
        let record = SubscriptionRecord {
            frontiers: vec![start; spec.mode.partitions()],
            spec,
            created_at_ms: now_ms,
        };
        self.store.create(&record)?;
        Ok(record)
    }

    /// Deletes a subscription; attached workers fail on their next call.
    ///
    /// # Errors
    /// Storage errors.
    pub fn delete(&self, name: &str) -> Result<bool, Error> {
        lock(&self.live).remove(name);
        self.store.delete(name)
    }

    /// Every subscription with its persisted frontiers (and the live ones of loaded ones).
    ///
    /// # Errors
    /// Storage errors.
    pub fn list(&self) -> Result<Vec<SubscriptionRecord>, Error> {
        let mut out = self.store.load_all()?;
        let live = lock(&self.live);
        for r in &mut out {
            if let Some(l) = live.get(&r.spec.name) {
                r.frontiers = lock(l).parts.iter().map(|p| p.frontier.clone()).collect();
            }
        }
        Ok(out)
    }

    /// Counts for `/metrics` ([`SubscriptionStats`]).
    ///
    /// # Errors
    /// Storage errors.
    pub fn stats(&self) -> Result<SubscriptionStats, Error> {
        let records = self.list()?;
        let mut stats = SubscriptionStats {
            subscriptions: records.len(),
            oldest_frontier: records
                .iter()
                .flat_map(|r| &r.frontiers)
                .map(Position::lower_bound)
                .min(),
            ..SubscriptionStats::default()
        };
        for live in lock(&self.live).values() {
            let l = lock(live);
            stats.workers += l.workers.len();
            for p in &l.parts {
                stats.queued_events += p.queue.len();
                stats.unacked_batches += usize::from(p.outstanding.is_some());
            }
        }
        Ok(stats)
    }

    fn loaded(&self, name: &str) -> Result<Arc<Mutex<Live>>, Error> {
        if let Some(l) = lock(&self.live).get(name) {
            return Ok(Arc::clone(l));
        }
        let record = self
            .store
            .load_all()?
            .into_iter()
            .find(|r| r.spec.name == name)
            .ok_or_else(|| not_found(name))?;
        let start = record
            .frontiers
            .iter()
            .min_by(|a, b| {
                a.lower_bound()
                    .cmp(&b.lower_bound())
                    .then_with(|| a.key.cmp(&b.key))
            })
            .cloned()
            .unwrap_or_else(|| Position::resolved(rustegon_mvcc::Timestamp::MIN));
        let live = Live {
            reader: ChangeStream::new(record.spec.scope.clone(), record.spec.filter.clone(), start),
            parts: record
                .frontiers
                .iter()
                .map(|f| Partition {
                    frontier: f.clone(),
                    queue: VecDeque::new(),
                    outstanding: None,
                    owner: None,
                })
                .collect(),
            persisted: record.frontiers.clone(),
            record,
            workers: Vec::new(),
            next_batch: 1,
            last_persist: None,
            last_read: None,
            backlog: false,
        };
        let mut map = lock(&self.live);
        // Another caller may have loaded it meanwhile: keep theirs.
        Ok(Arc::clone(
            map.entry(name.to_owned())
                .or_insert_with(|| Arc::new(Mutex::new(live))),
        ))
    }

    /// Attaches a worker to subscription `name`.
    ///
    /// # Errors
    /// `RGN-1030` for an unknown subscription; storage errors.
    pub fn attach(&self, name: &str) -> Result<WorkerId, Error> {
        let live = self.loaded(name)?;
        let id = {
            let mut n = lock(&self.next_worker);
            *n += 1;
            *n
        };
        lock(&live).workers.push(id);
        Ok(id)
    }

    /// Detaches a worker: its batches and partitions go to the others at once.
    pub fn detach(&self, name: &str, worker: WorkerId) {
        let Some(live) = lock(&self.live).get(name).cloned() else {
            return;
        };
        let mut l = lock(&live);
        l.workers.retain(|w| *w != worker);
        for p in &mut l.parts {
            release(p, worker);
        }
    }

    /// Acknowledges batch `id`: the frontier of its partition moves past it and is persisted
    /// before this returns. An unknown or already acknowledged id is ignored.
    ///
    /// # Errors
    /// `RGN-1030` for a deleted subscription; storage errors (the acknowledgement then did not
    /// happen and the batch stays outstanding).
    pub fn ack(&self, name: &str, id: u64) -> Result<(), Error> {
        let live = lock(&self.live)
            .get(name)
            .cloned()
            .ok_or_else(|| not_found(name))?;
        let mut l = lock(&live);
        let Some(pi) = l
            .parts
            .iter()
            .position(|p| p.outstanding.as_ref().is_some_and(|o| o.id == id))
        else {
            return Ok(());
        };
        let end = l.parts[pi]
            .outstanding
            .as_ref()
            .and_then(|o| o.events.last())
            .map(ChangeEvent::position);
        let mut frontiers: Vec<Position> = l.parts.iter().map(|p| p.frontier.clone()).collect();
        if let Some(end) = end.clone() {
            frontiers[pi] = end;
        }
        self.store.save_frontiers(name, &frontiers)?;
        let p = &mut l.parts[pi];
        p.outstanding = None;
        if let Some(end) = end {
            p.frontier = end;
        }
        l.persisted = frontiers;
        Ok(())
    }

    /// The next batch for `worker` at monotonic time `now`, reading from the source when the
    /// queues run low; `None` when there is nothing for it now.
    ///
    /// # Errors
    /// `RGN-1030` for a deleted subscription; the source's errors (`RGN-1032` when the
    /// subscription fell behind the retained history); storage errors.
    pub fn next_batch(
        &self,
        name: &str,
        worker: WorkerId,
        now: Duration,
    ) -> Result<Option<Batch>, Error> {
        let live = lock(&self.live)
            .get(name)
            .cloned()
            .ok_or_else(|| not_found(name))?;
        let mut l = lock(&live);
        if !l.workers.contains(&worker) {
            return Err(not_found(name));
        }
        let timeout = l.record.spec.ack_timeout;
        // Timed-out batches lose their owner (and the owner its partition).
        for p in &mut l.parts {
            if let Some(o) = &p.outstanding
                && let Some(owner) = o.owner
                && now.saturating_sub(o.sent_at) >= timeout
            {
                release(p, owner);
            }
        }
        self.read(&mut l, now)?;
        let Some(pi) = claim(&mut l, worker) else {
            return Ok(None);
        };
        let batch_max = l.record.spec.batch_max;
        let id = l.next_batch;
        let p = &mut l.parts[pi];
        let batch_id = if let Some(o) = &mut p.outstanding {
            o.owner = Some(worker);
            o.sent_at = now;
            Some((o.id, o.events.clone()))
        } else if p.queue.is_empty() {
            None
        } else {
            let n = p.queue.len().min(batch_max);
            let events: Vec<ChangeEvent> = p.queue.drain(..n).collect();
            p.outstanding = Some(Outstanding {
                id,
                events: events.clone(),
                owner: Some(worker),
                sent_at: now,
            });
            Some((id, events))
        };
        let Some((id, events)) = batch_id else {
            return Ok(None);
        };
        if id == l.next_batch {
            l.next_batch += 1;
        }
        Ok(Some(Batch {
            id,
            partition: pi,
            events,
            full_document: l.record.spec.full_document,
            before: l.record.spec.before,
        }))
    }

    /// Reads one window when no queue is full, routes the events, advances idle frontiers.
    fn read(&self, l: &mut Live, now: Duration) -> Result<(), Error> {
        if l.parts
            .iter()
            .any(|p| p.queue.len() >= self.options.max_queued)
        {
            return Ok(());
        }
        // Workers ask often; a read (a resolved timestamp and a window scan) happens at most
        // every `read_interval`, except while a backlog is being drained.
        if !l.backlog
            && l.last_read
                .is_some_and(|t| now.saturating_sub(t) < self.options.read_interval)
        {
            return Ok(());
        }
        l.last_read = Some(now);
        let items = l.reader.poll(self.source.as_ref(), self.options.read_max)?;
        l.backlog = items
            .iter()
            .filter(|i| matches!(i, StreamItem::Change(_)))
            .count()
            >= self.options.read_max;
        let n = l.parts.len();
        for item in items {
            if let StreamItem::Change(e) = item {
                let p = &mut l.parts[partition_of(&e.key, n)];
                if p.frontier.precedes(e.commit_ts, &e.key) {
                    p.queue.push_back(e);
                }
            }
        }
        // Idle partitions follow the reader, so that their frontier stays within retention.
        let at = l.reader.position().clone();
        let mut moved = false;
        for p in &mut l.parts {
            if p.queue.is_empty()
                && p.outstanding.is_none()
                && p.frontier != at
                && ahead(&at, &p.frontier)
            {
                p.frontier = at.clone();
                moved = true;
            }
        }
        if moved
            && l.last_persist
                .is_none_or(|t| now.saturating_sub(t) >= self.options.persist_interval)
        {
            let frontiers: Vec<Position> = l.parts.iter().map(|p| p.frontier.clone()).collect();
            self.store.save_frontiers(&l.record.spec.name, &frontiers)?;
            l.persisted = frontiers;
            l.last_persist = Some(now);
        }
        Ok(())
    }
}

/// Whether position `a` is at or after `b` (`a` covers everything `b` covers).
fn ahead(a: &Position, b: &Position) -> bool {
    match (&b.key, a.ts.cmp(&b.ts)) {
        (_, std::cmp::Ordering::Greater) => true,
        (_, std::cmp::Ordering::Less) => false,
        (None, _) => a.key.is_none(),
        (Some(bk), _) => a.key.as_ref().is_none_or(|ak| ak >= bk),
    }
}

/// Releases what `worker` holds in `p`.
fn release(p: &mut Partition, worker: WorkerId) {
    if p.owner == Some(worker) {
        p.owner = None;
    }
    if let Some(o) = &mut p.outstanding
        && o.owner == Some(worker)
    {
        o.owner = None;
    }
}

/// The partition `worker` serves next: one it owns with work, else an unowned one with work
/// while it owns fewer than its share.
fn claim(l: &mut Live, worker: WorkerId) -> Option<usize> {
    let has_work = |p: &Partition| {
        p.outstanding.as_ref().is_some_and(|o| o.owner.is_none())
            || (p.outstanding.is_none() && !p.queue.is_empty())
    };
    if let Some(i) = l
        .parts
        .iter()
        .position(|p| p.owner == Some(worker) && has_work(p))
    {
        return Some(i);
    }
    let workers = l.workers.len().max(1);
    let share = l.parts.len().div_ceil(workers);
    let owned = l.parts.iter().filter(|p| p.owner == Some(worker)).count();
    if owned >= share {
        return None;
    }
    let i = l
        .parts
        .iter()
        .position(|p| p.owner.is_none() && has_work(p))?;
    l.parts[i].owner = Some(worker);
    Some(i)
}
