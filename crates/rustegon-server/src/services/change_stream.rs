// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! `ChangeStreamService` (M8a; FR-CDC-001…005, data-model.md §9, protocol.md §2, PD-311,
//! PD-313): change streams and durable data subscriptions over the engine's
//! [`EngineChangeSource`].
//!
//! - **Watch**: a task polls a [`ChangeStream`] on the blocking pool every
//!   `resolved_interval` (default 1 s, FR-CDC-004), at once again while a backlog lasts, and
//!   forwards its items; every poll ends with a resolved checkpoint, which doubles as the idle
//!   heartbeat. The task ends when the client goes away (the channel closes) or on the first
//!   error, which it forwards.
//! - **Consume**: a worker attaches to a subscription; a task waits for acknowledgements and,
//!   every `CONSUME_TICK`, asks for the worker's next batch. The end of the client stream
//!   detaches the worker, so its unacknowledged batch goes to another worker at once.
//!
//! Metrics (system-overview.md §7, PD-339): the service counts its open `Watch` streams and
//! the events it handed to the transport ([`ChangeStreamService::stats`]); the subscriptions
//! report their workers, queued events, unacknowledged batches and oldest frontier.
//!
//! Privileges: `change_stream` on the scope (collection, database or `cluster`) to watch or
//! consume, plus `subscription_manage` to create or delete; listings show the subscriptions
//! whose scope the caller can see.

use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use rustegon_cdc::{
    ChangeSource, ChangeStream, Position, Scope, StreamItem,
    subscription::{
        Batch, Mode, SubscriptionOptions, SubscriptionRecord, SubscriptionSpec, SubscriptionStats,
        Subscriptions,
    },
};
use rustegon_common::{Error, ErrorCode};
use rustegon_engine::embedded::{EmbeddedDb, EngineChangeSource, EngineSubscriptionStore};
use rustegon_security::rbac::{Action, Resource};
use tokio::sync::mpsc;
use tonic::codegen::tokio_stream::Stream;

use super::{RequestContext, ServiceDeps, data::DataPlane};
use crate::Completion;

/// Items buffered between a stream task and the transport.
const STREAM_BUFFER: usize = 64;
/// How often a consuming worker asks for its next batch while it has none.
const CONSUME_TICK: Duration = Duration::from_millis(100);
/// Default checkpoint interval (FR-CDC-004).
pub const DEFAULT_RESOLVED_INTERVAL: Duration = Duration::from_secs(1);
/// Longest checkpoint interval a client may ask for.
pub const MAX_RESOLVED_INTERVAL: Duration = Duration::from_mins(1);
/// Default partitions of a `concurrent` subscription (data-model.md §9, PD-313).
pub const DEFAULT_PARTITIONS: u16 = 8;
pub use rustegon_cdc::subscription::DEFAULT_ACK_TIMEOUT;

/// What a `Watch` asks for.
#[derive(Debug, Clone)]
pub struct WatchInput {
    /// What to watch.
    pub scope: Scope,
    /// RGQL predicate over the event document.
    pub filter: Option<String>,
    /// Include the document after the change.
    pub full_document: bool,
    /// Include the document before the change.
    pub before: bool,
    /// Resume after this position; `None`: from now.
    pub resume: Option<Position>,
    /// Checkpoint interval (`None`: 1 s).
    pub resolved_interval: Option<Duration>,
    /// Events per poll (`None`: 1000).
    pub max_events: Option<usize>,
}

/// One item of a running `Watch`, with the images the client asked for.
#[derive(Debug, Clone)]
pub struct WatchItem {
    /// The change or checkpoint.
    pub item: StreamItem,
    /// Include `fullDocument`.
    pub full_document: bool,
    /// Include `fullDocumentBeforeChange`.
    pub before: bool,
}

/// A channel-backed stream of a running watch or consume task; dropping it stops the task.
#[derive(Debug)]
pub struct TaskStream<T> {
    rx: mpsc::Receiver<Result<T, Error>>,
}

impl<T> Stream for TaskStream<T> {
    type Item = Result<T, Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.get_mut().rx.poll_recv(cx)
    }
}

/// Live counters of the service. `Relaxed`: independent statistics, read only for reporting.
#[derive(Debug, Default)]
struct Counters {
    open_streams: AtomicUsize,
    events: AtomicU64,
}

/// One open `Watch` stream in [`Counters::open_streams`], for as long as its task lives.
struct OpenStream(Arc<Counters>);

impl OpenStream {
    fn new(counters: &Arc<Counters>) -> Self {
        counters.open_streams.fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(counters))
    }
}

impl Drop for OpenStream {
    fn drop(&mut self) {
        self.0.open_streams.fetch_sub(1, Ordering::Relaxed);
    }
}

/// What the service reports to `/metrics`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChangeStreamStats {
    /// `Watch` streams whose task is running.
    pub open_streams: usize,
    /// Change events handed to the transport by `Watch` and `Consume` since start
    /// (redeliveries included).
    pub events_delivered: u64,
}

/// `rustegon.v1.ChangeStreamService` (module docs).
#[derive(Clone)]
pub struct ChangeStreamService {
    deps: ServiceDeps,
    plane: Arc<DataPlane>,
    source: Arc<EngineChangeSource>,
    subs: Arc<Subscriptions>,
    counters: Arc<Counters>,
}

impl std::fmt::Debug for ChangeStreamService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChangeStreamService")
            .finish_non_exhaustive()
    }
}

fn resource_of(scope: &Scope) -> Resource {
    match scope {
        Scope::Cluster => Resource::Cluster,
        Scope::Database(db) => Resource::database(db.clone()),
        Scope::Collection(db, coll) => Resource::collection(db.clone(), coll.clone()),
    }
}

/// The scope of a `(database, collection)` pair of a request.
///
/// # Errors
/// `RGN-1001` for a collection without a database.
pub fn scope_of(database: String, collection: String) -> Result<Scope, Error> {
    match (database.is_empty(), collection.is_empty()) {
        (true, true) => Ok(Scope::Cluster),
        (false, true) => Ok(Scope::Database(database)),
        (false, false) => Ok(Scope::Collection(database, collection)),
        (true, false) => Err(Error::new(
            ErrorCode::InvalidArgument,
            "a collection scope needs its database",
        )
        .with_detail("field", "scope.database")),
    }
}

impl ChangeStreamService {
    pub(crate) fn new(deps: ServiceDeps, plane: Arc<DataPlane>) -> Self {
        let db: Arc<EmbeddedDb> = Arc::clone(&plane.db);
        let source = Arc::new(EngineChangeSource::new(Arc::clone(&db)));
        let subs = Arc::new(Subscriptions::new(
            Arc::new(EngineSubscriptionStore::new(db)),
            Arc::clone(&source) as Arc<dyn ChangeSource>,
            SubscriptionOptions::default(),
        ));
        Self {
            deps,
            plane,
            source,
            subs,
            counters: Arc::new(Counters::default()),
        }
    }

    /// The service's counters (`/metrics`).
    #[must_use]
    pub fn stats(&self) -> ChangeStreamStats {
        ChangeStreamStats {
            open_streams: self.counters.open_streams.load(Ordering::Relaxed),
            events_delivered: self.counters.events.load(Ordering::Relaxed),
        }
    }

    /// What the subscriptions hold (`/metrics`). Blocking: reads the subscription records.
    ///
    /// # Errors
    /// Storage errors.
    pub fn subscription_stats_blocking(&self) -> Result<SubscriptionStats, Error> {
        self.subs.stats()
    }

    /// Checks scope and filter on the blocking pool (`RGN-1030`, `RGN-1010`…).
    async fn check(
        &self,
        ctx: &RequestContext,
        scope: &Scope,
        filter: Option<&str>,
    ) -> Result<(), Error> {
        if let Some(f) = filter {
            EmbeddedDb::check_change_filter(f)?;
        }
        let db = Arc::clone(&self.plane.db);
        let scope = scope.clone();
        self.deps
            .executor
            .run(ctx, Completion::Abandon, move |_| {
                db.check_change_scope(&scope)
            })
            .await
    }

    /// Starts a change stream (module docs).
    ///
    /// # Errors
    /// RGN-4001/4002; RGN-1001 (scope, interval), RGN-1010…1012 (filter), RGN-1030 (scope);
    /// RGN-3001 off the leader; later errors (RGN-1032…) end the stream as its last item.
    pub async fn watch(
        &self,
        ctx: &RequestContext,
        input: WatchInput,
    ) -> Result<TaskStream<WatchItem>, Error> {
        self.plane
            .authorize(ctx, &[(resource_of(&input.scope), Action::ChangeStream)])
            .await?;
        let interval = input.resolved_interval.unwrap_or(DEFAULT_RESOLVED_INTERVAL);
        if interval.is_zero() || interval > MAX_RESOLVED_INTERVAL {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "resolved_interval_ms must be 1…60000",
            )
            .with_detail("field", "resolved_interval_ms"));
        }
        let max = input.max_events.unwrap_or(1000).clamp(1, 4096);
        self.check(ctx, &input.scope, input.filter.as_deref())
            .await?;
        let start = if let Some(p) = input.resume {
            p
        } else {
            let src = Arc::clone(&self.source);
            let ts = self
                .deps
                .executor
                .run(ctx, Completion::Abandon, move |_| src.resolved())
                .await?;
            Position::resolved(ts)
        };
        let (tx, rx) = mpsc::channel(STREAM_BUFFER);
        let (deps, src, ctx) = (self.deps.clone(), Arc::clone(&self.source), ctx.clone());
        let (full_document, before) = (input.full_document, input.before);
        let mut stream = Some(ChangeStream::new(input.scope, input.filter, start));
        let counters = Arc::clone(&self.counters);
        let open = OpenStream::new(&counters);
        tokio::spawn(async move {
            let _open = open;
            while let Some(mut s) = stream.take() {
                let src = Arc::clone(&src);
                let polled = deps
                    .executor
                    .run(&ctx, Completion::Abandon, move |_| {
                        let items = s.poll(src.as_ref(), max);
                        Ok((s, items))
                    })
                    .await;
                let items = match polled {
                    Ok((s, Ok(items))) => {
                        stream = Some(s);
                        items
                    }
                    Ok((_, Err(e))) | Err(e) => {
                        // The client may be gone already; then there is nobody to tell.
                        let _ = tx.send(Err(e)).await;
                        return;
                    }
                };
                let backlog = items
                    .iter()
                    .filter(|i| matches!(i, StreamItem::Change(_)))
                    .count()
                    >= max;
                for item in items {
                    let change = matches!(item, StreamItem::Change(_));
                    let item = WatchItem {
                        item,
                        full_document,
                        before,
                    };
                    if tx.send(Ok(item)).await.is_err() {
                        return;
                    }
                    if change {
                        counters.events.fetch_add(1, Ordering::Relaxed);
                    }
                }
                if !backlog {
                    deps.clock.sleep(interval).await;
                }
                if tx.is_closed() {
                    return;
                }
            }
        });
        Ok(TaskStream { rx })
    }

    /// Creates a subscription.
    ///
    /// # Errors
    /// RGN-4001/4002; RGN-1001 (definition), RGN-1010…1012 (filter), RGN-1030 (scope),
    /// RGN-1031 (name taken), RGN-3001 off the leader.
    pub async fn create_subscription(
        &self,
        ctx: &RequestContext,
        spec: SubscriptionSpec,
        start: Option<Position>,
    ) -> Result<SubscriptionRecord, Error> {
        let resource = resource_of(&spec.scope);
        self.plane
            .authorize(
                ctx,
                &[
                    (resource.clone(), Action::SubscriptionManage),
                    (resource, Action::ChangeStream),
                ],
            )
            .await?;
        spec.validate()?;
        self.check(ctx, &spec.scope, spec.filter.as_deref()).await?;
        let subs = Arc::clone(&self.subs);
        let now_ms = unix_ms(self.deps.clock.as_ref());
        self.deps
            .executor
            .run(ctx, Completion::Await, move |_| {
                subs.create(spec, start, now_ms)
            })
            .await
    }

    /// The subscription `name`, after checking the caller holds `action` on its scope.
    async fn authorized(
        &self,
        ctx: &RequestContext,
        name: &str,
        action: Action,
    ) -> Result<SubscriptionRecord, Error> {
        let subs = Arc::clone(&self.subs);
        let record = self
            .deps
            .executor
            .run(ctx, Completion::Abandon, move |_| subs.list())
            .await?
            .into_iter()
            .find(|r| r.spec.name == name);
        let Some(record) = record else {
            // Checked against the cluster so that names cannot be probed without privileges.
            self.plane
                .authorize(ctx, &[(Resource::Cluster, action)])
                .await?;
            return Err(Error::new(
                ErrorCode::NotFound,
                format!("subscription {name:?} does not exist"),
            )
            .with_detail("kind", "subscription"));
        };
        self.plane
            .authorize(ctx, &[(resource_of(&record.spec.scope), action)])
            .await?;
        Ok(record)
    }

    /// Deletes a subscription.
    ///
    /// # Errors
    /// RGN-4001/4002; RGN-1030 for an unknown name; storage errors.
    pub async fn delete_subscription(
        &self,
        ctx: &RequestContext,
        name: &str,
    ) -> Result<bool, Error> {
        self.authorized(ctx, name, Action::SubscriptionManage)
            .await?;
        let subs = Arc::clone(&self.subs);
        let name = name.to_owned();
        self.deps
            .executor
            .run(ctx, Completion::Await, move |_| subs.delete(&name))
            .await
    }

    /// The subscriptions the caller can see, in name order.
    ///
    /// # Errors
    /// RGN-4001; storage errors.
    pub async fn list_subscriptions(
        &self,
        ctx: &RequestContext,
    ) -> Result<Vec<SubscriptionRecord>, Error> {
        self.plane.authorize(ctx, &[]).await?;
        let subs = Arc::clone(&self.subs);
        let all = self
            .deps
            .executor
            .run(ctx, Completion::Abandon, move |_| subs.list())
            .await?;
        Ok(all
            .into_iter()
            .filter(|r| self.plane.visible(ctx, &resource_of(&r.spec.scope)))
            .collect())
    }

    /// Attaches a worker to subscription `name`: the returned stream carries its batches; the
    /// acknowledged batch ids arrive on `acks`, whose end detaches the worker.
    ///
    /// # Errors
    /// RGN-4001/4002; RGN-1030 for an unknown name; later errors end the stream.
    pub async fn consume(
        &self,
        ctx: &RequestContext,
        name: &str,
        mut acks: mpsc::Receiver<Result<u64, Error>>,
    ) -> Result<TaskStream<Batch>, Error> {
        self.authorized(ctx, name, Action::ChangeStream).await?;
        let subs = Arc::clone(&self.subs);
        let owned = name.to_owned();
        let worker = self
            .deps
            .executor
            .run(ctx, Completion::Await, move |_| subs.attach(&owned))
            .await?;
        let (tx, rx) = mpsc::channel(STREAM_BUFFER);
        let (deps, subs, ctx, name) = (
            self.deps.clone(),
            Arc::clone(&self.subs),
            ctx.clone(),
            name.to_owned(),
        );
        let counters = Arc::clone(&self.counters);
        tokio::spawn(async move {
            let worker = Worker {
                name: &name,
                id: worker,
                events: &counters.events,
            };
            let result = consume_loop(&deps, &subs, &ctx, &worker, &mut acks, &tx).await;
            let worker = worker.id;
            subs.detach(&name, worker);
            if let Err(e) = result {
                let _ = tx.send(Err(e)).await;
            }
        });
        Ok(TaskStream { rx })
    }
}

/// A consuming worker: its subscription, its id, and where it counts delivered events.
struct Worker<'a> {
    name: &'a str,
    id: u64,
    events: &'a AtomicU64,
}

/// The worker loop of [`ChangeStreamService::consume`]: `Ok` when the client ended its stream
/// or went away.
async fn consume_loop(
    deps: &ServiceDeps,
    subs: &Arc<Subscriptions>,
    ctx: &RequestContext,
    worker: &Worker<'_>,
    acks: &mut mpsc::Receiver<Result<u64, Error>>,
    tx: &mpsc::Sender<Result<Batch, Error>>,
) -> Result<(), Error> {
    let (name, events, worker) = (worker.name, worker.events, worker.id);
    loop {
        // Acknowledgements first: they free the partitions for the next batch.
        loop {
            match acks.try_recv() {
                Ok(id) => {
                    let id = id?;
                    let (s, n) = (Arc::clone(subs), name.to_owned());
                    deps.executor
                        .run(ctx, Completion::Await, move |_| s.ack(&n, id))
                        .await?;
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => return Ok(()),
            }
        }
        let (s, n) = (Arc::clone(subs), name.to_owned());
        let now = deps.clock.monotonic();
        let batch = deps
            .executor
            .run(ctx, Completion::Await, move |_| {
                s.next_batch(&n, worker, now)
            })
            .await?;
        match batch {
            Some(b) => {
                let n = b.events.len() as u64;
                if tx.send(Ok(b)).await.is_err() {
                    return Ok(());
                }
                events.fetch_add(n, Ordering::Relaxed);
            }
            None => deps.clock.sleep(CONSUME_TICK).await,
        }
        if tx.is_closed() {
            return Ok(());
        }
    }
}

fn unix_ms(clock: &dyn rustegon_sim_api::Clock) -> i64 {
    clock
        .wall()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// A subscription definition from request fields, with the defaults of PD-313.
///
/// # Errors
/// `RGN-1001` for invalid fields.
#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
pub fn subscription_spec(
    name: String,
    scope: Scope,
    filter: Option<String>,
    full_document: bool,
    before: bool,
    concurrent: bool,
    partitions: u32,
    ack_timeout_ms: u32,
    batch_max: u32,
) -> Result<SubscriptionSpec, Error> {
    let mode = if concurrent {
        let partitions = if partitions == 0 {
            DEFAULT_PARTITIONS
        } else {
            u16::try_from(partitions).map_err(|_| {
                Error::new(ErrorCode::InvalidArgument, "partitions must be 1…256")
                    .with_detail("field", "partitions")
            })?
        };
        Mode::Concurrent { partitions }
    } else {
        Mode::Single
    };
    let batch_max = usize::try_from(batch_max).unwrap_or(usize::MAX);
    let spec = SubscriptionSpec {
        name,
        scope,
        filter,
        full_document,
        before,
        mode,
        ack_timeout: if ack_timeout_ms == 0 {
            DEFAULT_ACK_TIMEOUT
        } else {
            Duration::from_millis(u64::from(ack_timeout_ms))
        },
        batch_max: if batch_max == 0 || batch_max > rustegon_cdc::subscription::MAX_BATCH {
            rustegon_cdc::subscription::MAX_BATCH
        } else {
            batch_max
        },
    };
    spec.validate()?;
    Ok(spec)
}
