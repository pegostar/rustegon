// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! `QueryService`: `Execute` (streamed batches, cursors), `GetMore`, `KillCursor`, `Explain`
//! (FR-QL-001/002/005/006/007/008, protocol.md §3, §5.2, §5.5, §6; PD-041, PD-049, PD-053).
//!
//! `Execute` of a **read query** (`FROM …`) opens an engine cursor (its own read-only snapshot,
//! or reading through the interactive transaction named by `txn_id`) and streams its batches
//! from a producer task through a bounded channel, so HTTP/2 flow control throttles the
//! engine: the producer waits on the channel and never reads ahead more than one batch. With
//! `max_batches`, the stream ends after that many batches and, unless the result is exhausted,
//! the cursor moves to the registry ([`super::cursors`]) and the last batch carries its id.
//! Dropping the stream (client cancel) cancels the cursor's batch in progress and closes it.
//!
//! **Other statements** (writes, DDL, `EXPLAIN`, `SHOW`) run once and produce one batch:
//! `RETURNING` rows, `docs_affected`. Writes run with [`Completion::Await`] (their real outcome
//! is reported) under an interrupt carrying the request deadline, so a write that misses its
//! deadline is rolled back by the engine and reported as RGN-5006 — never half-applied.
//! Outside a transaction, writes with a client `rgn-request-id` are deduplicated.
//!
//! **Rows** are documents; a non-document row (`SELECT VALUE 1`) is wrapped as
//! `{"value": row}` by the transport adapters (PD-053). **Continuation tokens** are sealed
//! ([`super::token`]) on the way out and opened on the way in.

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, SystemTime},
};

use rustegon_common::{Error, ErrorCode};
use rustegon_doc::{
    Document, Value,
    json::{JsonMode, value_to_json},
};
use rustegon_engine::{
    CancelHandle, CursorOptions, EmbeddedDb, Isolation, OwnedCursor, QueryInfo, QueryListing,
    RunningQuery, TxnInfo, format_txn_id, parse_txn_id,
};
use rustegon_query::{
    CursorLimits, ExecOptions, Interrupt, Params, QueryResult, Statement,
    ast::{KillTarget, QualifiedName, ShowTarget},
    bind::ExprBinder,
    parse_statement,
    plan::rewrite::fold_constant,
};
use rustegon_security::rbac::{Action, Resource};
use tokio::sync::mpsc;

use super::{
    RequestContext, ServiceDeps,
    context::Deadline,
    cursors::close_off_thread,
    data::{
        DataPlane, ReadConsistency, WriteConcern, check_consistency, level_error, owner_of,
        run_implicit, txn_id_of,
    },
    privileges::statement_privileges,
    schema::{IndexStatus, SHARD_KEY, SchemaService, index_text},
    transactions::TransactionService,
};
use crate::Completion;

/// A statement as RGQL text or as a structured AST (FR-QL-002).
#[derive(Debug, Clone)]
pub enum QueryText {
    /// RGQL text.
    Rgql(String),
    /// Structured statement (already validated as canonical).
    Ast(Box<Statement>),
}

/// Execution options (`ExecOptions` of protocol.md §3).
#[derive(Debug, Clone, Default)]
pub struct QueryOptions {
    /// Preferred rows per batch (capped by `max_batch_rows`).
    pub batch_size: Option<u32>,
    /// Server-side time limit, covering all batches of a cursor (query-language.md §5.3).
    pub max_time: Option<Duration>,
    /// Read consistency outside transactions.
    pub consistency: ReadConsistency,
    /// Allow blocking stages to spill beyond the stage memory limit, like
    /// `OPTIONS (allow_disk_use = true)` in the statement (FR-AGG-002).
    pub allow_disk_use: bool,
    /// End the stream after this many batches, leaving a cursor.
    pub max_batches: Option<u32>,
    /// Sealed continuation token of a previous batch.
    pub continuation_token: Option<Vec<u8>>,
    /// Write concern of data-modifying statements outside transactions.
    pub write_concern: WriteConcern,
}

/// `Execute` input.
#[derive(Debug, Clone)]
pub struct ExecuteInput {
    /// Session database for unqualified names.
    pub database: String,
    /// The statement.
    pub query: QueryText,
    /// Parameters.
    pub params: Params,
    /// Options.
    pub options: QueryOptions,
    /// Interactive transaction (field; the `rgn-txn-id` header also applies).
    pub txn_id: Option<String>,
}

/// `Explain` input.
#[derive(Debug, Clone)]
pub struct ExplainInput {
    /// Session database.
    pub database: String,
    /// The explained statement (query, update or delete).
    pub query: QueryText,
    /// Parameters.
    pub params: Params,
    /// Options (`max_time`, consistency).
    pub options: QueryOptions,
    /// `EXPLAIN ANALYZE` (executes; writes are rolled back, query-language.md §5.1).
    pub analyze: bool,
    /// Interactive transaction.
    pub txn_id: Option<String>,
}

/// Execution statistics of the last batch. `docs_examined`/`keys_examined` are not reported
/// by the engine yet (0).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueryStats {
    /// Rows returned by the whole result.
    pub docs_returned: u64,
    /// Documents inserted, updated or deleted.
    pub docs_affected: u64,
    /// Server time from the start of `Execute` to this batch.
    pub execution_time_us: u64,
}

/// A non-fatal condition reported with a result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Warning {
    /// Stable kind, e.g. `EvaluationWarning`.
    pub kind: String,
    /// Message (no document contents).
    pub message: String,
    /// Details.
    pub details: BTreeMap<String, String>,
}

/// One batch of results.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ResultBatch {
    /// Rows.
    pub rows: Vec<Value>,
    /// Open cursor to continue with `GetMore`.
    pub cursor_id: Option<String>,
    /// Sealed keyset token (ordered queries with more rows).
    pub continuation_token: Option<Vec<u8>>,
    /// Statistics (last batch only).
    pub stats: Option<QueryStats>,
    /// Warnings.
    pub warnings: Vec<Warning>,
}

/// State shared by a stream and its producer.
struct StreamShared {
    /// The cursor was handed to the registry: dropping the stream must not cancel it.
    detached: AtomicBool,
    cancel: Option<CancelHandle>,
}

/// The batches of one `Execute`, in order; dropping it cancels the work (module docs).
pub struct ExecuteStream {
    rx: mpsc::Receiver<Result<ResultBatch, Error>>,
    shared: Arc<StreamShared>,
}

impl std::fmt::Debug for ExecuteStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecuteStream").finish_non_exhaustive()
    }
}

impl ExecuteStream {
    /// The next batch; `None` after the last.
    pub async fn next(&mut self) -> Option<Result<ResultBatch, Error>> {
        self.rx.recv().await
    }

    /// Poll form of [`ExecuteStream::next`] (transport stream adapters).
    pub fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<ResultBatch, Error>>> {
        self.rx.poll_recv(cx)
    }

    fn single(item: Result<ResultBatch, Error>) -> Self {
        let (tx, rx) = mpsc::channel(1);
        // A fresh channel of capacity 1 always accepts its first message.
        let _ = tx.try_send(item);
        Self {
            rx,
            shared: Arc::new(StreamShared {
                detached: AtomicBool::new(true),
                cancel: None,
            }),
        }
    }
}

impl Drop for ExecuteStream {
    fn drop(&mut self) {
        if !self.shared.detached.load(Ordering::Acquire)
            && let Some(cancel) = &self.shared.cancel
        {
            cancel.cancel();
        }
    }
}

/// Sets a statement's interrupt flag when the request future is dropped before the statement
/// returned (client cancel: the statement stops within one operator batch).
struct InterruptOnDrop(Option<Arc<AtomicBool>>);

impl InterruptOnDrop {
    fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for InterruptOnDrop {
    fn drop(&mut self) {
        if let Some(flag) = self.0.take() {
            flag.store(true, Ordering::Relaxed);
        }
    }
}

/// Cancels a cursor when a `GetMore` is dropped or abandoned at its deadline.
struct CancelOnDrop(Option<CancelHandle>);

impl CancelOnDrop {
    fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if let Some(c) = self.0.take() {
            c.cancel();
        }
    }
}

/// Whether a statement only reads (its abandonment at the deadline loses nothing). A query
/// ending in `OUT` / `MERGE` writes (PD-256): it is awaited and deduplicated like `INSERT`.
fn read_only(stmt: &Statement) -> bool {
    match stmt {
        Statement::Query(_) => !stmt.writes(),
        Statement::Explain { .. }
        | Statement::Show { .. }
        | Statement::GetCounters { .. }
        | Statement::GetRevisions { .. }
        | Statement::GetRevision { .. }
        | Statement::ListDeletedRevisions { .. } => true,
        _ => false,
    }
}

/// Parses RGQL text.
///
/// # Errors
/// The parser's RGN-1010/1013.
pub(crate) fn statement_of(query: QueryText) -> Result<Statement, Error> {
    match query {
        QueryText::Ast(stmt) => Ok(*stmt),
        QueryText::Rgql(text) => {
            // `From` (ParseError::into_error) keeps line/column/found/expected in the details
            // (errors.yaml RGN-1010); rebuilding the error from code + message dropped them.
            parse_statement(&text).map_err(Error::from)
        }
    }
}

fn micros(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
}

fn missing_node(node: u64) -> Warning {
    Warning {
        kind: "NodeUnreachable".to_owned(),
        message: format!("node {node} did not answer: what runs there is missing"),
        details: BTreeMap::from([("node".to_owned(), node.to_string())]),
    }
}

fn evaluation_warnings(count: u64) -> Vec<Warning> {
    if count == 0 {
        return Vec::new();
    }
    vec![Warning {
        kind: "EvaluationWarning".to_owned(),
        message: format!("{count} expression(s) returned null for invalid input"),
        details: BTreeMap::from([("count".to_owned(), count.to_string())]),
    }]
}

/// `QueryService` (module docs).
#[derive(Debug, Clone)]
pub struct QueryService {
    deps: ServiceDeps,
    plane: Arc<DataPlane>,
}

/// A row of `SHOW TRANSACTIONS` (transactions.md §7).
fn transaction_row(node: u64, txn: &TxnInfo, now: SystemTime) -> Document {
    let text = |s: &Option<String>| s.clone().map_or(Value::Null, Value::String);
    let start_ms = i64::try_from(txn.start_ts.wall / 1_000_000).unwrap_or(i64::MAX);
    let mut row = Document::new();
    row.insert("txn_id", Value::String(format_txn_id(&txn.id)));
    row.insert("label", text(&txn.label));
    row.insert("user", text(&txn.user));
    row.insert("node", int(node));
    let isolation = match txn.isolation {
        Isolation::Serializable => "SERIALIZABLE",
        Isolation::Snapshot => "SNAPSHOT",
        Isolation::ReadCommitted => "READ COMMITTED",
    };
    row.insert("isolation", Value::String(isolation.to_owned()));
    let status = if txn.committing {
        "committing"
    } else {
        "active"
    };
    row.insert("status", Value::String(status.to_owned()));
    row.insert("start", Value::DateTime(start_ms));
    row.insert("duration_ms", int(txn_age_ms(txn, now)));
    for (name, ts) in [("read_ts", txn.read_ts), ("write_ts", txn.write_ts)] {
        row.insert(name, Value::String(format!("{}.{}", ts.wall, ts.logical)));
    }
    row.insert("keys_written", int(txn.keys_written));
    row.insert("ranges", int(u64::from(txn.ranges)));
    let waiting_on = txn.waiting_on.as_ref().map(format_txn_id);
    row.insert("waiting_on", text(&waiting_on));
    row
}

/// The id of query `number` of node `node`, as `SHOW QUERIES` lists it.
fn query_id(node: u64, number: u64) -> String {
    format!("{node}-{number}")
}

fn parse_query_id(id: &str) -> Option<(u64, u64)> {
    let (node, number) = id.split_once('-')?;
    Some((node.parse().ok()?, number.parse().ok()?))
}

/// A key as lowercase hex, as `GET /cluster/ranges` shows it.
fn hex(key: &[u8]) -> Value {
    let mut text = String::with_capacity(key.len() * 2);
    for b in key {
        let _ = write!(text, "{b:02x}");
    }
    Value::String(text)
}

/// Integers of a result row.
fn int(n: u64) -> Value {
    Value::Int64(i64::try_from(n).unwrap_or(i64::MAX))
}

/// A row of `n` named values.
fn row<const N: usize>(fields: [(&str, Value); N]) -> Value {
    let mut row = Document::new();
    for (name, value) in fields {
        row.insert(name, value);
    }
    Value::Object(row)
}

/// Milliseconds since `txn` started, by this node's clock.
pub(crate) fn txn_age_ms(txn: &TxnInfo, now: SystemTime) -> u64 {
    age_ms(txn.start_ts.wall, now)
}

/// Milliseconds from `start_ns` (since the epoch) to `now`.
fn age_ms(start_ns: u64, now: SystemTime) -> u64 {
    let now = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    let age = now.saturating_sub(Duration::from_nanos(start_ns));
    u64::try_from(age.as_millis()).unwrap_or(u64::MAX)
}

/// The audited operation and object of a DDL statement (FR-SEC-004), named as the RPCs name
/// theirs; `None` for the others.
fn ddl_target(stmt: &Statement, database: &str) -> Option<(&'static str, String)> {
    let on = |c: &rustegon_query::ast::QualifiedName| {
        format!("{}.{}", c.database.as_deref().unwrap_or(database), c.name)
    };
    Some(match stmt {
        Statement::CreateDatabase { name, .. } => ("create_database", name.clone()),
        Statement::CreateCollection { name, .. } => ("create_collection", on(name)),
        Statement::AlterCollection { name, .. } => ("alter_collection", on(name)),
        Statement::CreateIndex(c) => ("create_index", format!("{}.{}", on(&c.on), c.name)),
        Statement::DropIndex { name } | Statement::AlterIndex { name, .. } => {
            let target = format!("{}.{}", on(&name.collection), name.index);
            let altered = matches!(stmt, Statement::AlterIndex { .. });
            (if altered { "alter_index" } else { "drop_index" }, target)
        }
        Statement::DropCollection { name } => ("drop_collection", on(name)),
        Statement::DropDatabase { name } => ("drop_database", name.clone()),
        Statement::CreateChangeSubscription { name, on: c, .. } => {
            ("create_change_subscription", format!("{}.{name}", on(c)))
        }
        // A kind added to the engine's DDL is audited before it has a name here.
        other if rustegon_engine::is_ddl(other) => ("ddl", database.to_owned()),
        _ => return None,
    })
}

impl QueryService {
    pub(crate) fn new(deps: ServiceDeps, plane: Arc<DataPlane>) -> Self {
        Self { deps, plane }
    }

    fn interrupt(
        &self,
        ctx: &RequestContext,
        max_time: Option<Duration>,
        with_request: bool,
    ) -> Interrupt {
        let clock = Arc::clone(&self.deps.clock);
        let now = clock.monotonic();
        let mut at = max_time.map(|t| now.saturating_add(t));
        if with_request && let Some(d) = ctx.deadline() {
            at = Some(at.map_or(d.at, |a| a.min(d.at)));
        }
        match at {
            Some(at) => Interrupt::none().with_deadline(clock, at),
            None => Interrupt::none(),
        }
    }

    fn batch_rows(&self, batch_size: Option<u32>) -> usize {
        let config = &self.plane.config;
        batch_size
            .filter(|b| *b > 0)
            .map_or(config.default_batch_rows, |b| {
                usize::try_from(b).unwrap_or(usize::MAX)
            })
            .clamp(1, config.max_batch_rows.max(1))
    }

    /// Runs a statement and returns its batches (module docs).
    ///
    /// # Errors
    /// Parse/bind/execution errors of the statement, RGN-1001 (options, token, transaction
    /// id), RGN-1030 (unknown transaction), RGN-5004 (cursor registry full), RGN-5006.
    pub async fn execute(
        &self,
        ctx: &RequestContext,
        input: ExecuteInput,
    ) -> Result<ExecuteStream, Error> {
        ctx.check_deadline(self.deps.clock.as_ref())?;
        self.plane.authenticated(ctx)?;
        check_consistency(input.options.consistency)?;
        self.plane
            .check_write_concern_on(&input.database, input.options.write_concern)
            .await?;
        if input.options.max_batches == Some(0) {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "max_batches must be at least 1",
            ));
        }
        let txn_id = txn_id_of(ctx, input.txn_id.as_deref())?;
        let stmt = statement_of(input.query)?;
        // `Access::Statement` (PD-051): the privileges of the statement itself (PD-053).
        self.plane
            .authorize(ctx, &statement_privileges(&stmt, &input.database))
            .await?;
        if let Some(batch) = self
            .admin_statement(
                ctx,
                &stmt,
                &input.params,
                &input.database,
                input.options.max_time,
            )
            .await?
        {
            return Ok(ExecuteStream::single(Ok(batch)));
        }
        // A cursor serves reads; a query that writes returns one batch like `INSERT`.
        if matches!(stmt, Statement::Query(_)) && !stmt.writes() {
            return self
                .execute_query(
                    ctx,
                    input.database,
                    stmt,
                    input.params,
                    input.options,
                    txn_id,
                )
                .await;
        }
        if input.options.continuation_token.is_some() {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "continuation tokens apply to read queries only",
            ));
        }
        let write = !read_only(&stmt);
        let in_txn = txn_id.is_some();
        let service = self.clone();
        let run_ctx = ctx.clone();
        let started = self.deps.clock.monotonic();
        // Boxed: the statement's future is large (the write-concern `all` path among others).
        let run = async move {
            Box::pin(service.run_statement(
                &run_ctx,
                input.database,
                stmt,
                input.params,
                &input.options,
                txn_id.as_deref(),
            ))
            .await
        };
        // protocol.md §5.1: non-transactional writes are deduplicated by `rgn-request-id`.
        let result = if write && !in_txn {
            self.plane
                .idempotency
                .run(ctx, "QueryService/Execute", run)
                .await
        } else {
            run.await
        }?;
        let elapsed = self.deps.clock.monotonic().saturating_sub(started);
        let rows = result.rows;
        let batch = ResultBatch {
            stats: Some(QueryStats {
                docs_returned: u64::try_from(rows.len()).unwrap_or(u64::MAX),
                docs_affected: result.inserted + result.updated + result.deleted,
                execution_time_us: micros(elapsed),
            }),
            warnings: evaluation_warnings(result.warnings),
            rows,
            ..ResultBatch::default()
        };
        Ok(ExecuteStream::single(Ok(batch)))
    }

    /// `SHOW TRANSACTIONS`, `KILL TRANSACTION` (transactions.md §7) and `ANALYZE` (PD-803),
    /// which run outside the statement's transaction; `None` for the others.
    async fn admin_statement(
        &self,
        ctx: &RequestContext,
        stmt: &Statement,
        params: &Params,
        database: &str,
        max_time: Option<Duration>,
    ) -> Result<Option<ResultBatch>, Error> {
        let service = TransactionService::new(self.deps.clone(), Arc::clone(&self.plane));
        let started = self.deps.clock.monotonic();
        let (rows, warnings) = match stmt {
            Statement::Show {
                target: ShowTarget::Transactions,
            } => {
                let listing = service.list(ctx).await?;
                let now = self.deps.clock.wall();
                let rows = listing
                    .transactions
                    .iter()
                    .map(|(node, txn)| Value::Object(transaction_row(*node, txn, now)))
                    .collect();
                (
                    rows,
                    listing
                        .unreachable
                        .iter()
                        .copied()
                        .map(missing_node)
                        .collect(),
                )
            }
            Statement::Show { target } => return self.show(ctx, target, database).await.map(Some),
            Statement::Kill { target, id } => {
                let id = fold_constant(ExprBinder::new(params, None).bind(id)?);
                let Some(Value::String(id)) = id else {
                    return Err(Error::new(
                        ErrorCode::InvalidArgument,
                        "KILL takes the id as a string",
                    ));
                };
                let (name, killed) = match target {
                    KillTarget::Transaction => ("txn_id", service.kill(ctx, &id).await?),
                    KillTarget::Query => ("query_id", self.kill_query(ctx, &id).await?),
                };
                let row = row([(name, Value::String(id)), ("killed", Value::Bool(killed))]);
                (vec![row], Vec::new())
            }
            Statement::Analyze { collection } => {
                let schema = SchemaService::new(self.deps.clone(), Arc::clone(&self.plane));
                let database = collection.database.as_deref().unwrap_or(database);
                let limit = max_time.map(|t| Deadline::after(self.deps.clock.as_ref(), t));
                // The earlier of the request's deadline and the statement's.
                let deadline = [ctx.deadline(), limit]
                    .into_iter()
                    .flatten()
                    .min_by_key(|d| d.at);
                let ctx = ctx.clone().with_deadline(deadline);
                let running = self.register(&ctx, database, Arc::new(stmt.clone()), None);
                let stop = running.stop_flag();
                let stats = schema
                    .analyze_until(&ctx, database.to_owned(), collection.name.clone(), &stop)
                    .await?;
                let row = row([
                    ("documents", int(stats.row_count)),
                    ("bytes", int(stats.total_bytes)),
                    ("measured_at", Value::DateTime(stats.collected_at_ms)),
                ]);
                (vec![row], Vec::new())
            }
            _ => return Ok(None),
        };
        Ok(Some(ResultBatch {
            stats: Some(QueryStats {
                docs_returned: u64::try_from(rows.len()).unwrap_or(u64::MAX),
                docs_affected: 0,
                execution_time_us: micros(self.deps.clock.monotonic().saturating_sub(started)),
            }),
            rows,
            warnings,
            ..ResultBatch::default()
        }))
    }

    /// `SHOW COLLECTIONS | INDEXES | RANGES | QUERIES` (query-language.md §11).
    async fn show(
        &self,
        ctx: &RequestContext,
        target: &ShowTarget,
        database: &str,
    ) -> Result<ResultBatch, Error> {
        let started = self.deps.clock.monotonic();
        let schema = SchemaService::new(self.deps.clone(), Arc::clone(&self.plane));
        let of = |c: &QualifiedName| {
            let database = c.database.as_deref().unwrap_or(database);
            (database.to_owned(), c.name.clone())
        };
        let mut warnings = Vec::new();
        let rows: Vec<Value> = match target {
            ShowTarget::Collections => schema
                .list_collections(ctx, database.to_owned())
                .await?
                .into_iter()
                .map(|c| {
                    // Listed only when it is not the default.
                    let key = c.options.into_iter().find(|(name, _)| name == SHARD_KEY);
                    let key = key.map_or_else(|| Value::String("hashed".to_owned()), |(_, v)| v);
                    row([
                        ("name", Value::String(c.name)),
                        (SHARD_KEY, key),
                        ("validator", Value::Bool(c.validator.is_some())),
                    ])
                })
                .collect(),
            ShowTarget::Indexes { on } => {
                let (database, collection) = of(on);
                let indexes = schema.list_indexes(ctx, database, collection).await?;
                indexes
                    .iter()
                    .map(|i| {
                        let state = match i.state {
                            IndexStatus::Building => "building",
                            IndexStatus::Ready => "ready",
                            IndexStatus::Failed => "failed",
                            IndexStatus::Hidden => "hidden",
                        };
                        row([
                            ("name", Value::String(i.definition.name.clone())),
                            ("state", Value::String(state.to_owned())),
                            ("definition", Value::String(index_text(i))),
                        ])
                    })
                    .collect()
            }
            ShowTarget::Ranges { collection } => {
                let (database, collection) = of(collection);
                let db = Arc::clone(&self.plane.db);
                let read = move |_: &_| db.collection_ranges(&database, &collection);
                let ranges = self.deps.executor.run(ctx, Completion::Abandon, read);
                ranges
                    .await?
                    .into_iter()
                    .map(|r| {
                        row([
                            ("range_id", int(r.range_id)),
                            ("start_key", hex(&r.start)),
                            ("end_key", hex(&r.end)),
                            ("leaseholder", r.leaseholder.map_or(Value::Null, int)),
                        ])
                    })
                    .collect()
            }
            ShowTarget::Queries => {
                let listing = self.reachable_queries(ctx).await?;
                warnings = listing
                    .unreachable
                    .iter()
                    .copied()
                    .map(missing_node)
                    .collect();
                self.query_rows(ctx, listing.queries)
            }
            // Answered by the caller, which has its service.
            ShowTarget::Transactions => Vec::new(),
        };
        Ok(ResultBatch {
            stats: Some(QueryStats {
                docs_returned: u64::try_from(rows.len()).unwrap_or(u64::MAX),
                docs_affected: 0,
                execution_time_us: micros(self.deps.clock.monotonic().saturating_sub(started)),
            }),
            rows,
            warnings,
            ..ResultBatch::default()
        })
    }

    /// The rows of `SHOW QUERIES`.
    fn query_rows(&self, ctx: &RequestContext, queries: Vec<(u64, QueryInfo)>) -> Vec<Value> {
        let now = self.deps.clock.wall();
        let me = owner_of(ctx);
        let text = |s: Option<String>| s.map_or(Value::Null, Value::String);
        let rows = queries.into_iter().map(|(node, q)| {
            // The text may quote data: others' only for who may look at queries.
            let on = Resource::database(&q.database);
            let readable = q.user == me || self.plane.allows(ctx, &on, Action::QueryStatsView);
            let start = i64::try_from(q.start_ms).unwrap_or(i64::MAX);
            row([
                ("query_id", Value::String(query_id(node, q.number))),
                ("user", text(q.user)),
                ("node", int(node)),
                ("database", Value::String(q.database)),
                ("txn_id", text(q.txn.as_ref().map(format_txn_id))),
                ("start", Value::DateTime(start)),
                (
                    "duration_ms",
                    int(age_ms(q.start_ms.saturating_mul(1_000_000), now)),
                ),
                ("statement", text(readable.then_some(q.statement))),
            ])
        });
        rows.collect()
    }

    /// The running queries the caller may stop (DEC-065): its own, and those started on a
    /// database where it holds `query_kill`.
    async fn reachable_queries(&self, ctx: &RequestContext) -> Result<QueryListing, Error> {
        let db = Arc::clone(&self.plane.db);
        let mut listing = self
            .deps
            .executor
            .run(ctx, Completion::Abandon, move |_| Ok(db.list_queries()))
            .await?;
        let me = owner_of(ctx);
        listing.queries.retain(|(_, q)| {
            q.user == me
                || self
                    .plane
                    .allows(ctx, &Resource::database(&q.database), Action::QueryKill)
        });
        Ok(listing)
    }

    /// `KILL QUERY`: tells the query to stop, on whichever node; `false` when it ended
    /// meanwhile. Audited.
    ///
    /// # Errors
    /// RGN-1001 (malformed id), RGN-1030 (no such query, or one the caller may not stop),
    /// RGN-3002 while the node that ran it does not answer.
    async fn kill_query(&self, ctx: &RequestContext, id: &str) -> Result<bool, Error> {
        let (node, number) = parse_query_id(id).ok_or_else(|| {
            Error::new(ErrorCode::InvalidArgument, "malformed query id")
                .with_detail("field", "query_id")
        })?;
        let listing = self.reachable_queries(ctx).await?;
        let found = listing
            .queries
            .iter()
            .any(|(n, q)| (*n, q.number) == (node, number));
        if !found {
            if listing.unreachable.contains(&node) {
                return Err(Error::new(
                    ErrorCode::Unavailable,
                    format!("node {node} did not answer"),
                )
                .with_retryable(true)
                .with_detail("node", node.to_string()));
            }
            self.plane.audit_query_kill(ctx, id, false).await;
            return Err(
                Error::new(ErrorCode::NotFound, "query not found").with_detail("kind", "query")
            );
        }
        let db = Arc::clone(&self.plane.db);
        let killed = self
            .deps
            .executor
            .run(ctx, Completion::Await, move |_| {
                Ok(db.kill_query(node, number))
            })
            .await?;
        self.plane.audit_query_kill(ctx, id, killed).await;
        Ok(killed)
    }

    fn register(
        &self,
        ctx: &RequestContext,
        database: &str,
        stmt: Arc<Statement>,
        txn_id: Option<&str>,
    ) -> RunningQuery {
        let txn = txn_id.and_then(|id| parse_txn_id(id).ok());
        let db = &self.plane.db;
        db.register_query(owner_of(ctx), database, stmt, txn)
    }

    /// Runs one non-cursor statement (in the transaction `txn_id` or an implicit one).
    async fn run_statement(
        &self,
        ctx: &RequestContext,
        database: String,
        stmt: Statement,
        params: Params,
        request: &QueryOptions,
        txn_id: Option<&str>,
    ) -> Result<QueryResult, Error> {
        let write = !read_only(&stmt);
        let ddl = ddl_target(&stmt, &database);
        let stmt = Arc::new(stmt);
        // Listed until the statement ended; stopped by `KILL QUERY` or a client that left.
        let running = self.register(ctx, &database, Arc::clone(&stmt), txn_id);
        let flag = running.stop_flag();
        let mut options = ExecOptions {
            interrupt: self.interrupt(ctx, request.max_time, true),
            allow_disk_use: request.allow_disk_use,
            ..ExecOptions::default()
        };
        options.interrupt = options.interrupt.with_cancel(Arc::clone(&flag));
        let guard = InterruptOnDrop(Some(flag));
        let completion = if write {
            Completion::Await
        } else {
            Completion::Abandon
        };
        let result = if let Some(id) = txn_id {
            let lease = self.plane.txns.statement_lease(ctx, id)?;
            let txn = Arc::clone(lease.txn());
            let r = self
                .deps
                .executor
                .run(ctx, completion, move |_| {
                    txn.query_with(&database, &*stmt, &params, &options)
                })
                .await;
            self.plane.txns.mark_finished_if_done(lease.entry());
            r
        } else if write
            && request.write_concern == WriteConcern::All
            && !rustegon_engine::is_ddl(&stmt)
        {
            // `all` waits at the commit (consistency.md §3): an implicit transaction of our own
            // instead of the engine's, whose commit the service does not see. DDL runs its own
            // transactions (not waited for: schema writes are not data writes).
            let db = Arc::clone(&self.plane.db);
            let note = ctx.clone();
            self.deps
                .executor
                .run(ctx, completion, move |token| {
                    run_implicit(
                        &db,
                        &note,
                        &rustegon_engine::TxnOptions::default(),
                        None,
                        WriteConcern::All,
                        token,
                        |txn| txn.query_with(&database, &*stmt, &params, &options),
                    )
                })
                .await
        } else {
            let db = Arc::clone(&self.plane.db);
            self.deps
                .executor
                .run(ctx, completion, move |_| {
                    db.query_with(&database, &*stmt, &params, &options)
                })
                .await
        };
        guard.disarm();
        drop(running);
        if let Some((op, target)) = ddl {
            self.plane.audit_ddl(ctx, op, &target, result.is_ok()).await;
        }
        result
    }

    async fn execute_query(
        &self,
        ctx: &RequestContext,
        database: String,
        stmt: Statement,
        params: Params,
        options: QueryOptions,
        txn_id: Option<String>,
    ) -> Result<ExecuteStream, Error> {
        let owner = owner_of(ctx);
        // On the executor: the first query of the process reads the key from the store. After
        // it, sealing a batch's token finds the key in memory.
        let (plane, token, token_owner) = (
            Arc::clone(&self.plane),
            options.continuation_token.clone(),
            owner.clone(),
        );
        let open = move || {
            let sealer = plane.sealer()?;
            token
                .map(|t| sealer.open(&t, token_owner.as_deref()))
                .transpose()
        };
        let resume_token = if self.plane.has_sealer() {
            open()?
        } else {
            self.deps
                .executor
                .run(ctx, Completion::Abandon, move |_| open())
                .await?
        };
        let started = self.deps.clock.monotonic();
        let stmt = Arc::new(stmt);
        let running = self.register(ctx, &database, Arc::clone(&stmt), txn_id.as_deref());
        let cursor_options = CursorOptions {
            limits: CursorLimits {
                batch_rows: self.batch_rows(options.batch_size),
                ..CursorLimits::default()
            },
            // The request deadline bounds this call's batches through the executor; only
            // `max_time` travels with the cursor to its later GetMore calls (§5.3).
            exec: ExecOptions {
                interrupt: self
                    .interrupt(ctx, options.max_time, false)
                    .with_cancel(running.stop_flag()),
                allow_disk_use: options.allow_disk_use,
                ..ExecOptions::default()
            },
            resume_token,
            read_at: match txn_id {
                Some(_) => None,
                None => self.plane.read_timestamp(ctx, options.consistency)?,
            },
        };
        let mut cursor = if let Some(id) = txn_id.as_deref() {
            let lease = self.plane.txns.statement_lease(ctx, id)?;
            let txn = Arc::clone(lease.txn());
            let r = self
                .deps
                .executor
                .run(ctx, Completion::Abandon, move |_| {
                    txn.open_cursor(&database, &*stmt, &params, &cursor_options)
                })
                .await;
            self.plane.txns.mark_finished_if_done(lease.entry());
            r?
        } else {
            let db: Arc<EmbeddedDb> = Arc::clone(&self.plane.db);
            self.deps
                .executor
                .run(ctx, Completion::Abandon, move |_| {
                    db.open_owned_cursor(&database, &*stmt, &params, &cursor_options)
                })
                .await
                .map_err(|e| level_error(options.consistency, e))?
        };
        cursor.set_running(running);
        if let Some(ts) = cursor.read_ts() {
            ctx.note_timestamp(ts);
        }
        let shared = Arc::new(StreamShared {
            detached: AtomicBool::new(false),
            cancel: Some(cursor.cancel_handle()),
        });
        // Capacity 1: the producer reads at most one batch ahead of the client (module docs).
        let (tx, rx) = mpsc::channel(1);
        let producer = Producer {
            service: self.clone(),
            ctx: ctx.clone(),
            tx,
            shared: Arc::clone(&shared),
            max_batches: options.max_batches,
            owner,
            started,
            txn_id,
        };
        tokio::spawn(producer.run(cursor));
        Ok(ExecuteStream { rx, shared })
    }

    fn seal(&self, token: Option<Vec<u8>>, owner: Option<&str>) -> Result<Option<Vec<u8>>, Error> {
        token
            .map(|t| self.plane.sealer()?.seal(&t, owner))
            .transpose()
    }

    /// Runs one batch of `cursor` on the executor; the cursor comes back with the batch.
    async fn next_batch(
        &self,
        ctx: &RequestContext,
        mut cursor: OwnedCursor,
    ) -> Result<
        (
            OwnedCursor,
            Result<rustegon_query::CursorBatch, Error>,
            Duration,
        ),
        Error,
    > {
        let clock = Arc::clone(&self.deps.clock);
        self.deps
            .executor
            .run(ctx, Completion::Abandon, move |_| {
                let start = clock.monotonic();
                let batch = cursor.next_batch();
                // PD-233: the time on the executor thread, without the wait for one.
                let ran = clock.monotonic().saturating_sub(start);
                Ok((cursor, batch, ran))
            })
            .await
    }

    /// The next batch of an open cursor.
    ///
    /// # Errors
    /// RGN-1030 (unknown/expired cursor), RGN-1001 (in use), the cursor's errors (it is
    /// closed after any error), RGN-5006 (the cursor is killed).
    pub async fn get_more(
        &self,
        ctx: &RequestContext,
        cursor_id: &str,
        batch_size: Option<u32>,
    ) -> Result<ResultBatch, Error> {
        ctx.check_deadline(self.deps.clock.as_ref())?;
        self.plane.authenticated(ctx)?;
        let owner = owner_of(ctx);
        let (entry, mut cursor) = self.plane.cursors.checkout(cursor_id, owner.as_deref())?;
        // A cursor opened in a transaction reads through it: the call keeps the transaction
        // alive (registry idle clock) and fails once the transaction is gone.
        let _lease = match entry
            .txn
            .as_deref()
            .map(|t| self.plane.txns.statement_lease(ctx, t))
            .transpose()
        {
            Ok(lease) => lease,
            Err(e) => {
                self.plane.cursors.remove(cursor_id);
                close_off_thread(Some(cursor));
                return Err(e);
            }
        };
        if batch_size.is_some() {
            cursor.set_limits(CursorLimits {
                batch_rows: self.batch_rows(batch_size),
                ..CursorLimits::default()
            });
        }
        let kill = CancelOnDrop(Some(entry.cancel.clone()));
        let outcome = self.next_batch(ctx, cursor).await;
        let (cursor, batch) = match outcome {
            Ok((cursor, batch, _)) => (cursor, batch),
            Err(e) => {
                // Abandoned at the deadline: the batch is lost, so is the cursor.
                self.plane.cursors.remove(cursor_id);
                return Err(e);
            }
        };
        kill.disarm();
        let batch = match batch {
            Ok(b) => b,
            Err(e) => {
                self.plane.cursors.remove(cursor_id);
                close_off_thread(Some(cursor));
                return Err(e);
            }
        };
        let continuation_token = self.seal(batch.continuation_token, owner.as_deref())?;
        if batch.exhausted {
            let stats = QueryStats {
                docs_returned: cursor.returned(),
                docs_affected: 0,
                execution_time_us: micros(
                    self.deps.clock.monotonic().saturating_sub(entry.started),
                ),
            };
            self.plane.cursors.remove(cursor_id);
            close_off_thread(Some(cursor));
            return Ok(ResultBatch {
                rows: batch.rows,
                continuation_token,
                stats: Some(stats),
                ..ResultBatch::default()
            });
        }
        if let Err((cursor, e)) = self.plane.cursors.put_back(&entry, cursor) {
            let cursor = *cursor;
            self.plane.cursors.remove(cursor_id);
            close_off_thread(Some(cursor));
            return Err(e);
        }
        Ok(ResultBatch {
            rows: batch.rows,
            cursor_id: Some(cursor_id.to_owned()),
            continuation_token,
            ..ResultBatch::default()
        })
    }

    /// Closes a cursor; `false` if it was unknown or already closed.
    ///
    /// # Errors
    /// RGN-5006 when the deadline already passed.
    #[allow(clippy::unused_async, clippy::unused_async_trait_impl)] // Same async shape as every service method (PD-050).
    pub async fn kill_cursor(&self, ctx: &RequestContext, cursor_id: &str) -> Result<bool, Error> {
        ctx.check_deadline(self.deps.clock.as_ref())?;
        self.plane.authenticated(ctx)?;
        Ok(self.plane.cursors.kill(cursor_id, owner_of(ctx).as_deref()))
    }

    /// The plan of a statement as explain-format-1 JSON (query-language.md §5.1).
    ///
    /// # Errors
    /// As [`QueryService::execute`]; RGN-1001 for statements EXPLAIN does not cover.
    pub async fn explain(
        &self,
        ctx: &RequestContext,
        input: ExplainInput,
    ) -> Result<String, Error> {
        ctx.check_deadline(self.deps.clock.as_ref())?;
        check_consistency(input.options.consistency)?;
        let txn_id = txn_id_of(ctx, input.txn_id.as_deref())?;
        let inner = statement_of(input.query)?;
        if !matches!(
            inner,
            Statement::Query(_) | Statement::Update(_) | Statement::Delete(_)
        ) {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "EXPLAIN covers queries, UPDATE and DELETE",
            ));
        }
        let stmt = Statement::Explain {
            analyze: input.analyze,
            statement: Box::new(inner),
        };
        self.plane.authenticated(ctx)?;
        self.plane
            .authorize(ctx, &statement_privileges(&stmt, &input.database))
            .await?;
        // EXPLAIN ANALYZE of a write rolls its writes back (§5.1): reads only, Abandon is safe.
        let result = self
            .run_statement(
                ctx,
                input.database,
                stmt,
                input.params,
                &input.options,
                txn_id.as_deref(),
            )
            .await?;
        let row = result
            .rows
            .first()
            .ok_or_else(|| Error::new(ErrorCode::Internal, "EXPLAIN returned no row"))?;
        Ok(value_to_json(row, JsonMode::Canonical))
    }

    /// Open cursors on this node (tests, diagnostics).
    #[must_use]
    pub fn open_cursors(&self) -> usize {
        self.plane.cursors.len()
    }

    /// `Execute` streams still holding an engine cursor (tests, diagnostics).
    #[must_use]
    pub fn active_streams(&self) -> usize {
        self.plane.streams.load(Ordering::Acquire)
    }
}

/// The task streaming a cursor's batches into an [`ExecuteStream`].
struct Producer {
    service: QueryService,
    ctx: RequestContext,
    tx: mpsc::Sender<Result<ResultBatch, Error>>,
    shared: Arc<StreamShared>,
    max_batches: Option<u32>,
    owner: Option<String>,
    started: Duration,
    txn_id: Option<String>,
}

/// Logs a read query's stream that took `SLOW_QUERY` or longer when its producer ends
/// (PD-233/PD-234; the gRPC layer times `Execute` only up to the response headers):
/// `open_ms` up to the open cursor, `scan_ms` on executor threads, `queue_ms` waiting for one,
/// the rest of `duration_ms` waiting for the client to take batches.
struct ScanTimer {
    clock: Arc<dyn rustegon_sim_api::Clock>,
    trace_id: String,
    started: Duration,
    opened: Duration,
    wall: Duration,
    ran: Duration,
}

impl Drop for ScanTimer {
    fn drop(&mut self) {
        let total = self.clock.monotonic().saturating_sub(self.started);
        if total >= crate::grpc::SLOW_QUERY {
            let ms = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
            tracing::warn!(
                target: "slow_query",
                trace_id = %self.trace_id,
                open_ms = ms(self.opened.saturating_sub(self.started)),
                scan_ms = ms(self.ran),
                queue_ms = ms(self.wall.saturating_sub(self.ran)),
                duration_ms = ms(total),
                "slow query stream"
            );
        }
    }
}

/// Counts a running producer in `DataPlane::streams`.
struct StreamCount(Arc<DataPlane>);

impl StreamCount {
    fn new(plane: &Arc<DataPlane>) -> Self {
        plane.streams.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(plane))
    }
}

impl Drop for StreamCount {
    fn drop(&mut self) {
        self.0.streams.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Producer {
    async fn run(self, cursor: OwnedCursor) {
        let _count = StreamCount::new(&self.service.plane);
        let mut held = self.service.plane.cursors.reserve(self.owner.clone());
        let mut cursor = Some(cursor);
        let mut sent: u32 = 0;
        let clock = Arc::clone(&self.service.deps.clock);
        let mut timer = ScanTimer {
            clock: Arc::clone(&clock),
            trace_id: self.ctx.trace_id_hex(),
            started: self.started,
            opened: clock.monotonic(),
            wall: Duration::ZERO,
            ran: Duration::ZERO,
        };
        while let Some(current) = cursor.take() {
            let before = clock.monotonic();
            let next = self.service.next_batch(&self.ctx, current).await;
            timer.wall += clock.monotonic().saturating_sub(before);
            let (current, batch) = match next {
                Ok((current, batch, ran)) => {
                    timer.ran += ran;
                    (current, batch)
                }
                Err(e) => {
                    // Abandoned (deadline): the closure drops the cursor; stop it early.
                    self.cancel();
                    let _ = self.tx.send(Err(e)).await;
                    return;
                }
            };
            let batch = match batch {
                Ok(b) => b,
                Err(e) => {
                    close_off_thread(Some(current));
                    let _ = self.tx.send(Err(e)).await;
                    return;
                }
            };
            sent = sent.saturating_add(1);
            let token = match self
                .service
                .seal(batch.continuation_token, self.owner.as_deref())
            {
                Ok(t) => t,
                Err(e) => {
                    close_off_thread(Some(current));
                    let _ = self.tx.send(Err(e)).await;
                    return;
                }
            };
            let mut out = ResultBatch {
                rows: batch.rows,
                continuation_token: token,
                ..ResultBatch::default()
            };
            if batch.exhausted {
                out.stats = Some(self.stats(current.returned()));
                close_off_thread(Some(current));
                let _ = self.tx.send(Ok(out)).await;
                return;
            }
            if let Err(e) = held.hold(&current) {
                close_off_thread(Some(current));
                let _ = self.tx.send(Err(e)).await;
                return;
            }
            if self.max_batches.is_some_and(|m| sent >= m) {
                // The registered cursor makes a reservation of its own.
                drop(held);
                self.shared.detached.store(true, Ordering::Release);
                let registered = self.service.plane.cursors.register(
                    current,
                    self.owner.clone(),
                    self.started,
                    self.service.deps.rng.as_ref(),
                    self.txn_id.clone(),
                );
                let item = registered.map(|id| {
                    out.cursor_id = Some(id);
                    out
                });
                let _ = self.tx.send(item).await;
                return;
            }
            if self.tx.send(Ok(out)).await.is_err() {
                // The client cancelled the stream: kill the cursor (protocol.md §3).
                close_off_thread(Some(current));
                return;
            }
            cursor = Some(current);
        }
    }

    fn cancel(&self) {
        if let Some(c) = &self.shared.cancel {
            c.cancel();
        }
    }

    fn stats(&self, returned: u64) -> QueryStats {
        QueryStats {
            docs_returned: returned,
            docs_affected: 0,
            execution_time_us: micros(
                self.service
                    .deps
                    .clock
                    .monotonic()
                    .saturating_sub(self.started),
            ),
        }
    }
}
