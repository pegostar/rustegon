// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! RGQL through the embedded API (M3 lane F; FR-QL-001, FR-QL-003, FR-QL-008).
//!
//! - [`EmbeddedDb::query`] runs one statement (text or AST) in an implicit SERIALIZABLE
//!   transaction, retried on retryable conflicts like every embedded call;
//! - [`EmbeddedDb::transaction`] runs several statements in one explicit transaction
//!   ([`QuerySession::query`]); a statement error rolls back only that statement, an error
//!   returned by the body rolls back the whole transaction, a transaction conflict re-runs the
//!   body;
//! - [`QueryTxn`] adapts a transaction to the engine's [`QueryStore`]: reads go straight to the
//!   transaction, writes through the shared write path (`write.rs`).
//!
//! DDL statements (`CREATE DATABASE|COLLECTION|INDEX`, `DROP INDEX`) are executed by the
//! existing catalog methods (`ddl.rs`), each in its own transaction, so they are rejected
//! inside an explicit transaction.

use std::{ops::Bound, sync::Arc};

use rustegon_catalog::{
    CollectionDescriptor, DatabaseDescriptor, IndexDescriptor, IndexState, get_collection,
    get_database, index::ops::list_indexes,
};
use rustegon_common::{Error, ErrorCode};
use rustegon_doc::{Document, Value, limits::validate_user_document, rdoc};
use rustegon_index::{IndexError, IndexPage, document_key_for_element, scan_index_page};
use rustegon_query::{
    ExecError, ExecOptions, ExecResult, Params, QueryResult, QueryStore, Statement,
    bind::{CatalogView, DocOp, bind_doc_op},
    execute,
    fragment::PushedFilter,
    parse_statement,
    stats::{CollectionStats, IndexUsageRegistry},
};
use rustegon_txn::{Txn, TxnError};

use super::{
    Body, EmbeddedDb, ID, NANOS_PER_MILLI, catalog_leased, counters, ddl, doc_rows, read_doc,
    revisions,
    ttl::{self, Expiry},
};

/// Savepoint of an explicit transaction (a failing body leaves nothing to commit).
const TRANSACTION_SAVEPOINT: &str = "rustegon.embedded.transaction";

/// A statement as text or as a (structured) AST.
#[derive(Debug, Clone, Copy)]
pub enum QueryInput<'a> {
    /// RGQL text.
    Text(&'a str),
    /// A parsed or structured statement (FR-QL-002).
    Statement(&'a Statement),
}

impl<'a> From<&'a str> for QueryInput<'a> {
    fn from(s: &'a str) -> Self {
        Self::Text(s)
    }
}

impl<'a> From<&'a String> for QueryInput<'a> {
    fn from(s: &'a String) -> Self {
        Self::Text(s)
    }
}

impl<'a> From<&'a Statement> for QueryInput<'a> {
    fn from(s: &'a Statement) -> Self {
        Self::Statement(s)
    }
}

pub(super) fn parse(input: QueryInput<'_>) -> Result<Statement, Error> {
    match input {
        // `From` keeps line/column/found/expected in the details (errors.yaml RGN-1010).
        QueryInput::Text(t) => parse_statement(t).map_err(Error::from),
        QueryInput::Statement(s) => Ok(s.clone()),
    }
}

/// Splits a body result into the engine's error levels.
fn lift<T>(b: Body<T>) -> ExecResult<T> {
    match b {
        Err(t) => Err(ExecError::Txn(t)),
        Ok(Err(e)) => Err(ExecError::Query(e)),
        Ok(Ok(v)) => Ok(v),
    }
}

/// The engine's result as a transaction body.
pub(super) fn body<T>(r: ExecResult<T>) -> Body<T> {
    match r {
        Ok(v) => Ok(Ok(v)),
        Err(ExecError::Query(e)) => Ok(Err(e)),
        Err(ExecError::Txn(t)) => Err(t),
    }
}

fn index_result<T>(r: Result<T, IndexError>) -> ExecResult<T> {
    match r {
        Ok(v) => Ok(v),
        Err(IndexError::Txn(e)) => Err(ExecError::Txn(e)),
        Err(IndexError::Rejected(e)) => Err(ExecError::Query(e)),
    }
}

impl EmbeddedDb {
    /// Executes one RGQL statement on the session database `database` with `params`, in an
    /// implicit transaction (module docs).
    ///
    /// # Errors
    /// `RGN-1010`/`RGN-1013` (parse), bind errors (`RGN-1011`, `RGN-1012`, `RGN-1021`,
    /// `RGN-1030`), write errors (`RGN-1005`, `RGN-1006`, …), `RGN-5004`/`RGN-5006`,
    /// transaction errors after the retries.
    pub fn query<'a>(
        &self,
        database: &str,
        input: impl Into<QueryInput<'a>>,
        params: &Params,
    ) -> Result<QueryResult, Error> {
        self.query_with(database, input, params, &ExecOptions::default())
    }

    /// [`EmbeddedDb::query`] with executor options (batch sizes, memory limit, interrupt,
    /// access-path override for equivalence tests).
    ///
    /// # Errors
    /// As [`EmbeddedDb::query`].
    pub fn query_with<'a>(
        &self,
        database: &str,
        input: impl Into<QueryInput<'a>>,
        params: &Params,
        options: &ExecOptions,
    ) -> Result<QueryResult, Error> {
        let stmt = parse(input.into())?;
        if ddl::is_ddl(&stmt) {
            return ddl::run(self, database, &stmt, params);
        }
        let opts = self.exec_options(options);
        self.load_statistics();
        self.run(|txn| body(execute_in(self, txn, database, &stmt, params, &opts)))
    }

    /// Runs `f` in one explicit transaction (module docs); the body may run more than once
    /// (retries), so it must be repeatable.
    ///
    /// # Errors
    /// The body's error (the transaction is rolled back), transaction errors after retries.
    pub fn transaction<T>(
        &self,
        mut f: impl FnMut(&mut QuerySession<'_>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.load_statistics();
        self.run(|txn| {
            txn.savepoint(TRANSACTION_SAVEPOINT)?;
            let (result, failed) = {
                let mut s = QuerySession {
                    db: self,
                    txn,
                    failed: None,
                };
                let r = f(&mut s);
                (r, s.failed)
            };
            if let Some(t) = failed {
                // Restart the whole transaction (the coordinator decides whether to retry).
                return Err(t);
            }
            match result {
                Ok(v) => Ok(Ok(v)),
                Err(e) => {
                    txn.rollback_to_savepoint(TRANSACTION_SAVEPOINT)?;
                    Ok(Err(e))
                }
            }
        })
    }

    pub(super) fn exec_options(&self, options: &ExecOptions) -> ExecOptions {
        let mut opts = options.clone();
        opts.held = rustegon_query::HeldBytes::default();
        if opts.clock.is_none() {
            opts.clock = Some(std::sync::Arc::clone(&self.clock));
        }
        // Spilling still needs the statement's or the request's `allow_disk_use`.
        if opts.spill.is_none() {
            opts.spill = Some(self.spill.clone());
        }
        if opts.rng.is_none() {
            opts.rng = Some(std::sync::Arc::clone(&self.rng));
        }
        opts
    }
}

/// Executes the (non-DDL) statement `stmt` in `txn`: the one execution path of implicit,
/// explicit and interactive transactions.
pub(super) fn execute_in(
    db: &EmbeddedDb,
    txn: &mut Txn,
    database: &str,
    stmt: &Statement,
    params: &Params,
    opts: &ExecOptions,
) -> ExecResult<QueryResult> {
    rustegon_txn::with_cancel(opts.interrupt.cancel_flags(), || {
        execute_cancellable(db, txn, database, stmt, params, opts)
    })
}

/// [`execute_in`], whose lock waits see the statement's cancel flags.
fn execute_cancellable(
    db: &EmbeddedDb,
    txn: &mut Txn,
    database: &str,
    stmt: &Statement,
    params: &Params,
    opts: &ExecOptions,
) -> ExecResult<QueryResult> {
    if let Some(op) = bind_doc_op(stmt, database, params) {
        return lift(doc_op(db, txn, &op.map_err(ExecError::Query)?));
    }
    let pushed = pushdown(db, stmt, database, params);
    let mut store = QueryTxn {
        db,
        txn,
        pushed: pushed.as_ref(),
    };
    execute(&mut store, database, stmt, params, opts)
}

/// Runs a counter or revision statement through the counter and revision API (PD-282,
/// PD-283). Rows: `GET COUNTERS` one `{name, value}` per counter (`value` null when never
/// incremented), the revision statements the stored versions, `REVERT` the new version.
/// `INCREMENT COUNTER` and `DELETE COUNTER` change no document, so they report nothing written.
fn doc_op(db: &EmbeddedDb, txn: &mut Txn, op: &DocOp) -> Body<QueryResult> {
    let docs = |docs: Vec<Document>| QueryResult {
        rows: docs.into_iter().map(Value::Object).collect(),
        ..QueryResult::default()
    };
    Ok(Ok(match op {
        DocOp::IncrementCounter {
            target,
            id,
            name,
            delta,
        } => {
            req!(counters::increment_in(
                txn,
                &target.database,
                &target.collection,
                id,
                name,
                *delta
            )?);
            QueryResult::default()
        }
        DocOp::DeleteCounter { target, id, name } => {
            req!(counters::delete_counter_in(
                txn,
                &target.database,
                &target.collection,
                id,
                name
            )?);
            QueryResult::default()
        }
        DocOp::GetCounters { target, id, names } => {
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            let values = req!(counters::get_counters_in(
                txn,
                &target.database,
                &target.collection,
                id,
                &names
            )?);
            let rows = values
                .into_iter()
                .map(|(name, value)| {
                    let mut row = Document::new();
                    row.insert("name", Value::String(name));
                    row.insert("value", value.map_or(Value::Null, Value::Int64));
                    Value::Object(row)
                })
                .collect();
            QueryResult {
                rows,
                ..QueryResult::default()
            }
        }
        DocOp::GetRevisions { target, id, limit } => docs(req!(revisions::revisions_in(
            txn,
            &target.database,
            &target.collection,
            id,
            *limit
        )?)),
        DocOp::GetRevision { target, id, rev } => docs(
            req!(revisions::revision_in(
                txn,
                &target.database,
                &target.collection,
                id,
                rev
            )?)
            .into_iter()
            .collect(),
        ),
        DocOp::Revert { target, id, rev } => {
            let (doc, inserted) =
                req!(db.revert_in(txn, &target.database, &target.collection, id, rev)?);
            QueryResult {
                rows: vec![Value::Object(doc)],
                inserted: u64::from(inserted),
                updated: u64::from(!inserted),
                ..QueryResult::default()
            }
        }
        DocOp::ListDeletedRevisions { target } => docs(req!(revisions::deleted_revisions_in(
            txn,
            &target.database,
            &target.collection
        )?)),
    }))
}

/// Statements of one explicit transaction (see [`EmbeddedDb::transaction`]).
pub struct QuerySession<'a> {
    db: &'a EmbeddedDb,
    txn: &'a mut Txn,
    failed: Option<TxnError>,
}

impl std::fmt::Debug for QuerySession<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuerySession")
            .field("failed", &self.failed.is_some())
            .finish_non_exhaustive()
    }
}

impl QuerySession<'_> {
    /// Executes one statement in the session's transaction.
    ///
    /// # Errors
    /// As [`EmbeddedDb::query`]; DDL is rejected (`RGN-1001`); after a transaction error every
    /// further statement fails until the body returns (the transaction then restarts).
    pub fn query<'q>(
        &mut self,
        database: &str,
        input: impl Into<QueryInput<'q>>,
        params: &Params,
    ) -> Result<QueryResult, Error> {
        self.query_with(database, input, params, &ExecOptions::default())
    }

    /// [`QuerySession::query`] with executor options.
    ///
    /// # Errors
    /// As [`QuerySession::query`].
    pub fn query_with<'q>(
        &mut self,
        database: &str,
        input: impl Into<QueryInput<'q>>,
        params: &Params,
        options: &ExecOptions,
    ) -> Result<QueryResult, Error> {
        if self.failed.is_some() {
            return Err(Error::new(
                ErrorCode::TransactionAborted,
                "the transaction failed and must restart",
            ));
        }
        let stmt = parse(input.into())?;
        if ddl::is_ddl(&stmt) {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "DDL statements cannot run inside an explicit transaction",
            ));
        }
        let opts = self.db.exec_options(options);
        match execute_in(self.db, self.txn, database, &stmt, params, &opts) {
            Ok(r) => Ok(r),
            Err(ExecError::Query(e)) => Err(e),
            Err(ExecError::Txn(t)) => {
                let e = Error::new(t.code(), t.to_string());
                self.failed = Some(t);
                Err(e)
            }
        }
    }
}

/// [`QueryStore`] over one embedded transaction (module docs).
pub struct QueryTxn<'a> {
    pub(super) db: &'a EmbeddedDb,
    pub(super) txn: &'a mut Txn,
    /// What the statement pushes to range fragments (PD-750): its collection's scans read
    /// through `Txn::scan_filtered`.
    pub(super) pushed: Option<&'a Pushed>,
}

/// What a statement pushes to the range fragments of its collection (PD-750; query-engine.md
/// §6): its filter (increment 1), its partial aggregates (increment 2) and its top rows
/// (increment 3).
#[derive(Debug)]
pub(super) struct Pushed {
    filter: Option<PushedFilter>,
    group: Option<PushedFilter>,
    top: Option<PushedFilter>,
    /// Filter and projection (increment 4), sent instead of `filter` when present.
    rows: Option<PushedFilter>,
}

/// What `stmt` pushes to range fragments (PD-750; query-engine.md §6): in cluster mode only,
/// where a range may be read on another node (on one node a fragment would compute locally
/// what the gateway computes itself).
pub(super) fn pushdown(
    db: &EmbeddedDb,
    stmt: &Statement,
    database: &str,
    params: &Params,
) -> Option<Pushed> {
    db.raft.as_ref()?;
    // `EXPLAIN [ANALYZE]` plans (and runs) the statement it explains.
    let stmt = match stmt {
        Statement::Explain { statement, .. } => statement,
        s => s,
    };
    let filter = rustegon_query::fragment::pushable_filter(stmt, database, params);
    let group = rustegon_query::fragment::pushable_group(stmt, database, params);
    let top = rustegon_query::fragment::pushable_top(stmt, database, params);
    let rows = rustegon_query::fragment::pushable_rows(stmt, database, params);
    let pushed = Pushed {
        filter,
        group,
        top,
        rows,
    };
    let any = [&pushed.filter, &pushed.group, &pushed.top, &pushed.rows];
    any.iter().any(|p| p.is_some()).then_some(pushed)
}

impl QueryTxn<'_> {
    /// The answers of reducing fragments over every document of `coll`: one row per range part
    /// and per key budget (PD-750 increment 4b), `interrupt` checked before each call so that a
    /// cancel stops the fragments within one budget's work (TC-QL-008).
    fn fragment_answers(
        &mut self,
        coll: &CollectionDescriptor,
        stages: &[u8],
        interrupt: &rustegon_query::exec::Interrupt,
    ) -> ExecResult<Vec<(Vec<u8>, bytes::Bytes)>> {
        let (mut from, end) = super::document_span(coll)?;
        let mut answers = Vec::new();
        loop {
            interrupt.check()?;
            let (rows, resume) = self
                .txn
                .scan_filtered(&from, &end, usize::MAX, stages)
                .map_err(ExecError::Txn)?;
            answers.extend(rows);
            match resume {
                Some(at) => from = at,
                None => return Ok(answers),
            }
        }
    }

    /// Whether `pushed` was made for `coll` (a statement may read other collections).
    fn pushed_to(
        &mut self,
        pushed: &PushedFilter,
        coll: &CollectionDescriptor,
    ) -> ExecResult<bool> {
        if pushed.collection != coll.name {
            return Ok(false);
        }
        let db = lift(catalog_leased(self.txn, |r| {
            rustegon_catalog::get_database(r, &pushed.database)
        }))?;
        Ok(db.is_some_and(|d| d.id == coll.database_id))
    }
}

impl CatalogView for QueryTxn<'_> {
    fn database(&mut self, name: &str) -> ExecResult<Option<DatabaseDescriptor>> {
        lift(catalog_leased(self.txn, |r| get_database(r, name)))
    }

    fn collection(
        &mut self,
        db: &DatabaseDescriptor,
        name: &str,
    ) -> ExecResult<Option<CollectionDescriptor>> {
        lift(catalog_leased(self.txn, |r| get_collection(r, db.id, name)))
    }

    fn indexes(&mut self, coll: &CollectionDescriptor) -> ExecResult<Vec<IndexDescriptor>> {
        let all = lift(catalog_leased(self.txn, |r| list_indexes(r, coll.id)))?;
        Ok(all
            .into_iter()
            .filter(|i| i.state != IndexState::Dropping)
            .collect())
    }
}

impl QueryStore for QueryTxn<'_> {
    fn get(&mut self, coll: &CollectionDescriptor, id: &Value) -> ExecResult<Option<Document>> {
        lift(read_doc(self.txn, coll, id))
    }

    fn counters(
        &mut self,
        coll: &CollectionDescriptor,
        id: &Value,
        names: &[String],
    ) -> ExecResult<Vec<Option<i64>>> {
        lift(counters::counter_values_in(self.txn, coll, id, names))
    }

    /// Documents only (counter keys skipped), expired ones left out (FR-TTL-002).
    fn scan(
        &mut self,
        coll: &CollectionDescriptor,
        start: &[u8],
        end: &[u8],
        max: usize,
    ) -> ExecResult<(rustegon_query::exec::KeyedDocs, Option<Vec<u8>>)> {
        let stages = match self.pushed.map(|p| (&p.rows, &p.filter)) {
            // Rows stages carry the visibility rule: the fragments trim documents, expiry
            // fields included, so they must leave the expired ones out themselves.
            Some((Some(p), _)) if self.pushed_to(p, coll)? => {
                let policy = lift(ttl::policy(self.txn, coll))?;
                let visible = ttl::Visibility::value(coll, policy.as_ref());
                Some(rustegon_query::fragment::with_visibility(
                    &p.stages, visible,
                )?)
            }
            Some((_, Some(p))) if self.pushed_to(p, coll)? => Some(p.stages.clone()),
            _ => None,
        };
        lift(doc_rows(
            self.txn,
            coll,
            start,
            end,
            max,
            true,
            stages.as_deref(),
        ))
    }

    /// Every range part of the documents of `coll` read as a fragment computing the pushed
    /// partial aggregates (PD-750), with the visibility rule of [`QueryStore::scan`] (documents
    /// only, TTL at the read timestamp) sent along: the expiry policy is read here, at this
    /// transaction's read timestamp through the schema lease cache, as `scan` reads it.
    fn group_partials(
        &mut self,
        coll: &CollectionDescriptor,
        accept: &mut dyn FnMut(&[u8]) -> bool,
        interrupt: &rustegon_query::exec::Interrupt,
    ) -> ExecResult<Option<Vec<Vec<u8>>>> {
        let Some(p) = self.pushed.and_then(|p| p.group.as_ref()) else {
            return Ok(None);
        };
        if !self.pushed_to(p, coll)? || !accept(&p.stages) {
            return Ok(None);
        }
        let policy = lift(ttl::policy(self.txn, coll))?;
        let visible = ttl::Visibility::value(coll, policy.as_ref());
        let stages = rustegon_query::fragment::with_visibility(&p.stages, visible)?;
        let rows = self.fragment_answers(coll, &stages, interrupt)?;
        // One row with an empty key per part; anything else comes from a node that did not
        // reduce the stages (module docs of `rustegon_txn::fragment`): group the documents.
        if !rows.iter().all(|(key, _)| key.is_empty()) {
            return Ok(None);
        }
        Ok(Some(rows.into_iter().map(|(_, v)| v.to_vec()).collect()))
    }

    fn pushed_stages(
        &mut self,
        coll: &CollectionDescriptor,
    ) -> ExecResult<rustegon_query::exec::PushedStages> {
        let mut out = rustegon_query::exec::PushedStages::default();
        let Some(p) = self.pushed else {
            return Ok(out);
        };
        for (from, to) in [
            (&p.filter, &mut out.filter),
            (&p.rows, &mut out.rows),
            (&p.group, &mut out.group),
            (&p.top, &mut out.top),
        ] {
            if let Some(f) = from
                && self.pushed_to(f, coll)?
            {
                *to = Some(f.stages.clone());
            }
        }
        Ok(out)
    }

    /// Every range part of the documents of `coll` read as a fragment selecting the pushed top
    /// rows (PD-750 increment 3), with the visibility rule of [`QueryStore::scan`] sent along
    /// and applied again here to what comes back.
    fn top_rows(
        &mut self,
        coll: &CollectionDescriptor,
        accept: &mut dyn FnMut(&[u8]) -> bool,
        interrupt: &rustegon_query::exec::Interrupt,
    ) -> ExecResult<Option<rustegon_query::exec::KeyedDocs>> {
        let Some(p) = self.pushed.and_then(|p| p.top.as_ref()) else {
            return Ok(None);
        };
        if !self.pushed_to(p, coll)? || !accept(&p.stages) {
            return Ok(None);
        }
        let policy = lift(ttl::policy(self.txn, coll))?;
        let visible = ttl::Visibility::value(coll, policy.as_ref());
        let stages = rustegon_query::fragment::with_visibility(&p.stages, visible)?;
        let answers = self.fragment_answers(coll, &stages, interrupt)?;
        let read_ts = self.txn.read_ts();
        let mut out = Vec::new();
        for (key, answer) in answers {
            // A row with a key: a node that did not reduce the stages (see `group_partials`).
            let rows = if key.is_empty() {
                rustegon_query::fragment::top_rows(&answer)
            } else {
                None
            };
            let Some(rows) = rows else {
                return Ok(None);
            };
            for (key, value) in rows {
                if !super::is_document_key(coll, &key) {
                    continue;
                }
                let doc = rdoc::decode(&value).map_err(Error::from)?;
                if policy.as_ref().is_some_and(|p| p.expired(&doc, read_ts)) {
                    continue;
                }
                out.push((key, doc));
            }
        }
        Ok(Some(out))
    }

    /// With TTL on, the hits of expired documents are left out (FR-TTL-002): a covered scan
    /// never reads the document, so the check fetches it here.
    fn scan_index(
        &mut self,
        coll: &CollectionDescriptor,
        index: &IndexDescriptor,
        lower: Bound<&[Option<Value>]>,
        upper: Bound<&[Option<Value>]>,
        after: Option<&[u8]>,
        max: usize,
    ) -> ExecResult<IndexPage> {
        let mut page = index_result(scan_index_page(self.txn, index, lower, upper, after, max))?;
        if let Some(policy) = lift(ttl::policy(self.txn, coll))? {
            let mut live = Vec::with_capacity(page.hits.len());
            for hit in page.hits {
                if self
                    .fetch_with(coll, &hit.id_element, Some(&policy))?
                    .is_some()
                {
                    live.push(hit);
                }
            }
            page.hits = live;
        }
        Ok(page)
    }

    fn fetch(
        &mut self,
        coll: &CollectionDescriptor,
        id_element: &[u8],
    ) -> ExecResult<Option<Document>> {
        let policy = lift(ttl::policy(self.txn, coll))?;
        self.fetch_with(coll, id_element, policy.as_ref())
    }

    fn insert(&mut self, database: &str, collection: &str, doc: Document) -> ExecResult<Document> {
        validate_user_document(&doc)?;
        let id = self.db.id_for(&doc);
        lift(self.db.insert_in(self.txn, database, collection, &doc, &id))
    }

    fn replace(
        &mut self,
        coll: &CollectionDescriptor,
        old: &Document,
        new: Document,
    ) -> ExecResult<Document> {
        let id = stored_id(old)?;
        lift(self.db.replace_in(self.txn, coll, &id, old, &new))
    }

    fn delete(&mut self, coll: &CollectionDescriptor, old: &Document) -> ExecResult<()> {
        let id = stored_id(old)?;
        lift(self.db.delete_in(self.txn, coll, &id, old))
    }

    fn now_ms(&self) -> i64 {
        i64::try_from(self.txn.read_ts().wall / NANOS_PER_MILLI).unwrap_or(i64::MAX)
    }

    fn savepoint(&mut self, name: &str) -> ExecResult<()> {
        Ok(self.txn.savepoint(name)?)
    }

    fn rollback_to_savepoint(&mut self, name: &str) -> ExecResult<()> {
        Ok(self.txn.rollback_to_savepoint(name)?)
    }

    fn release_savepoint(&mut self, name: &str) -> ExecResult<()> {
        Ok(self.txn.release_savepoint(name)?)
    }

    /// From the process cache, not through the transaction (`embedded/analyze.rs`).
    fn collection_stats(
        &mut self,
        coll: &CollectionDescriptor,
    ) -> ExecResult<Option<Arc<CollectionStats>>> {
        Ok(self.db.stats_cache.get(coll.id))
    }

    fn index_usage(&self) -> Option<&IndexUsageRegistry> {
        Some(&self.db.open_txns.usage)
    }
}

impl QueryTxn<'_> {
    /// The document of an index entry's `_id` element, `None` if it is gone or expired under
    /// `policy` (FR-TTL-002).
    fn fetch_with(
        &mut self,
        coll: &CollectionDescriptor,
        id_element: &[u8],
        policy: Option<&Expiry>,
    ) -> ExecResult<Option<Document>> {
        let key = document_key_for_element(
            coll.database_id,
            coll.id,
            coll.shard_key.shard_hash(),
            id_element,
        );
        let Some(bytes) = self.txn.get(&key)? else {
            return Ok(None);
        };
        let doc = rdoc::decode(&bytes)?;
        let expired = policy.is_some_and(|p| p.expired(&doc, self.txn.read_ts()));
        Ok((!expired).then_some(doc))
    }
}

fn stored_id(doc: &Document) -> Result<Value, Error> {
    doc.get(ID)
        .cloned()
        .ok_or_else(|| Error::new(ErrorCode::StorageCorruption, "stored document without _id"))
}
