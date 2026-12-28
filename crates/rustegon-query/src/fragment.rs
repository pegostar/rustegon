// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Range fragments, increment 1 (query-engine.md §6; PD-750): a query's `WHERE` pushed to the
//! nodes that hold its collection's ranges, which return only the documents it may keep.
//!
//! **What is pushed.** The `WHERE` of a `FROM collection WHERE …` query that reads one
//! collection once — no alias, no `AS OF`, no lookups, no pipeline stages — when the expression
//! binds on its own against the row with the statement's parameters and calls nothing volatile
//! (`now()`, `id()`, `rev()`): the rules of partial-index predicates, and the same binder.
//!
//! **Why results cannot change.** The pushed predicate is a pure reduction: a fragment drops a
//! document only when the predicate is false or unknown on it, which the gateway's own filter
//! (bound from the same text by the same binder) drops as well; it keeps every row it cannot
//! judge (not a decodable document, an evaluation error). The gateway still runs its whole
//! plan over what comes back, visibility rules (TTL) included.
//!
//! **Stages, format 1** (opaque to the transaction layer): an `RDoc` `{v: 1, filter: <the WHERE's
//! AST as JSON text>, params: {named: [[name, value], …], positional: […]}}`.
//!
//! **Increment 2: partial aggregates** ([`pushable_group`]). A grouped query (`GROUP BY` or an
//! implicit group) over one collection read once, whose aggregates are all `count`, `sum`,
//! `avg`, `min`, `max` and whose `WHERE`, keys and arguments call nothing volatile, pushes
//! **stages format 2**: `{v: 2, query: <the query's AST as JSON text>, params, visible}`, where
//! `visible` is the store's rule for which stored rows are documents its readers see (opaque
//! here, [`with_visibility`]). A fragment binds the `WHERE` and the `Group` stage from the
//! query exactly as the gateway's binder does, folds the visible documents into partial states
//! ([`GroupReducer`]) and answers them; the gateway uses them only when what the fragment binds
//! equals its own plan's stage, and otherwise groups the documents (`exec::partials`).
//!
//! **Increment 3: top rows** ([`pushable_top`]). A query without groups over one collection
//! read once with an `ORDER BY` and a `LIMIT` (`k` = `LIMIT` + `OFFSET` of at most
//! [`TOP_K_MAX`]), whose `WHERE` and sort keys call nothing volatile, pushes **stages format 3**
//! (the fields of format 2): each fragment answers the best `k` visible documents of its part
//! ([`TopReducer`]), which the gateway filters and sorts again (`exec::partials`, "Top rows").
//! A `LIMIT` without `ORDER BY` needs no stages: the read stops after `LIMIT` + `OFFSET` rows
//! kept (increment 1 counts `max_keys` in rows kept).
//!
//! **Increment 5: unwind before a group** ([`pushable_group`]). A query without groups,
//! `SELECT`, `ORDER BY` or limits whose first `|> GROUP BY` stage comes after only `|> UNWIND`
//! and `|> MATCH` stages pushes **stages format 5** (the fields of format 2): the fragment runs
//! those row stages with the gateway's own code before folding the rows into partials. `UNWIND`
//! alone is not pushed: it multiplies rows.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
};

use rustegon_common::{Error, ErrorCode};
use rustegon_doc::{Document, Value, rdoc};

use crate::{
    ast::{
        expr::Expr,
        query::{Query, Source},
        stmt::Statement,
    },
    bind::{BoundStage, ExprBinder, bind_fragment_group, bind_fragment_rows},
    exec::partials::{
        GroupSpec, Partials, RowsSpec, TopRows, TopSpec, combinable, declined, kept_fields,
    },
    expr::{BExpr, EvalCtx, Scope, eval_predicate},
    params::Params,
    plan::rewrite::normalize,
};

/// Format version of the stages.
pub const STAGES_FORMAT_VERSION: i64 = 1;

/// Format version of the stages of partial aggregates (module docs, increment 2).
pub const GROUP_STAGES_FORMAT_VERSION: i64 = 2;

/// Format version of the stages of top rows (module docs, increment 3).
pub const TOP_STAGES_FORMAT_VERSION: i64 = 3;

/// Format version of the stages of rows: filter and projection (module docs, increment 4).
pub const ROWS_STAGES_FORMAT_VERSION: i64 = 4;

/// Format version of the stages of partial aggregates of a query with `|>` stages (module docs,
/// increment 5): the fields of format 2; a node that only knows format 2 declines them.
pub const PIPELINE_GROUP_STAGES_FORMAT_VERSION: i64 = 5;

/// The largest `LIMIT` + `OFFSET` pushed as top rows: each fragment answers up to that many
/// documents in one frame.
// shortcut: beyond it the gateway reads every document; page the fragments' answers (resume
// by sort position) if large top-K reads on split collections matter.
pub const TOP_K_MAX: u64 = 1024;

/// A filter to push to the fragments of one collection's scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushedFilter {
    /// Database of the collection (the statement's, or the session's).
    pub database: String,
    /// The collection.
    pub collection: String,
    /// The encoded stages (module docs).
    pub stages: Vec<u8>,
}

/// The filter of `stmt` that its collection scan may push to fragments (module docs), `None`
/// when it has none or it does not qualify.
#[must_use]
pub fn pushable_filter(stmt: &Statement, database: &str, params: &Params) -> Option<PushedFilter> {
    let Statement::Query(q) = stmt else {
        return None;
    };
    let Source::Collection(name) = &q.from.source else {
        return None;
    };
    if q.from.alias.is_some()
        || q.from.as_of.is_some()
        || !q.lookups.is_empty()
        || !q.pipeline.is_empty()
    {
        return None;
    }
    let filter = q.filter.as_ref()?;
    // It must bind on its own exactly as a fragment will bind it.
    bind_filter(filter, params).ok()?;
    let mut d = Document::new();
    d.insert("v", Value::Int64(STAGES_FORMAT_VERSION));
    d.insert("filter", Value::String(serde_json::to_string(filter).ok()?));
    d.insert("params", Value::Object(params.to_document()));
    Some(PushedFilter {
        database: name.database.clone().unwrap_or_else(|| database.to_owned()),
        collection: name.name.clone(),
        stages: rdoc::encode(&d).ok()?,
    })
}

fn bind_filter(filter: &Expr, params: &Params) -> Result<BExpr, Error> {
    let mut binder = ExprBinder::new(params, None);
    let bound = normalize(binder.bind(filter)?);
    not_volatile(&bound)?;
    Ok(bound)
}

fn not_volatile(bound: &BExpr) -> Result<(), Error> {
    let mut volatile = false;
    bound.walk(&mut |e| {
        if matches!(e, BExpr::Call { func, .. } if func.is_volatile()) {
            volatile = true;
        }
    });
    if volatile {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "a pushed expression cannot call now(), id() or rev()",
        ));
    }
    Ok(())
}

/// The stages of partial aggregates of `stmt` (module docs, increment 2), without the store's
/// visibility rule ([`with_visibility`] adds it); `None` when it does not qualify.
#[must_use]
pub fn pushable_group(stmt: &Statement, database: &str, params: &Params) -> Option<PushedFilter> {
    let (q, database) = single_read_with(stmt, database, true)?;
    // It must bind exactly as a fragment will bind it.
    group_spec(q, params).ok()?;
    let v = if q.pipeline.is_empty() {
        GROUP_STAGES_FORMAT_VERSION
    } else {
        PIPELINE_GROUP_STAGES_FORMAT_VERSION
    };
    query_stages(v, q, params, database)
}

fn group_spec(q: &Query, params: &Params) -> Result<GroupSpec, Error> {
    let (filter, prefix, keys, aggs) = bind_fragment_group(params, q).map_err(|e| match e {
        crate::error::ExecError::Query(e) => e,
        crate::error::ExecError::Txn(_) => bad_stages(),
    })?;
    if !aggs.iter().all(|a| combinable(a.func)) {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "only count, sum, avg, min and max are computed in fragments",
        ));
    }
    filter.iter().try_for_each(not_volatile)?;
    // `UNWIND` reads a static field path; a `MATCH` is an expression like the `WHERE`.
    prefix.iter().try_for_each(|s| match s {
        BoundStage::Match(p) => not_volatile(p),
        _ => Ok(()),
    })?;
    keys.iter().try_for_each(|(_, k)| not_volatile(k))?;
    aggs.iter()
        .filter_map(|a| a.arg.as_ref())
        .try_for_each(not_volatile)?;
    Ok(GroupSpec {
        filter,
        prefix,
        keys,
        aggs,
    })
}

/// The stages of top rows of `stmt` (module docs, increment 3), without the store's
/// visibility rule ([`with_visibility`] adds it); `None` when it does not qualify.
#[must_use]
pub fn pushable_top(stmt: &Statement, database: &str, params: &Params) -> Option<PushedFilter> {
    let (q, database) = single_read(stmt, database)?;
    top_spec(q, params).ok()?;
    query_stages(TOP_STAGES_FORMAT_VERSION, q, params, database)
}

fn query_error(e: crate::error::ExecError) -> Error {
    match e {
        crate::error::ExecError::Query(e) => e,
        crate::error::ExecError::Txn(_) => bad_stages(),
    }
}

fn top_spec(q: &Query, params: &Params) -> Result<TopSpec, Error> {
    let (filter, (select, order, limit, offset)) =
        bind_fragment_rows(params, q).map_err(query_error)?;
    let (Some(limit), false) = (limit, order.is_empty()) else {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "top rows need ORDER BY and LIMIT",
        ));
    };
    let k = limit.saturating_add(offset);
    if k > TOP_K_MAX {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "LIMIT + OFFSET too large for top rows in fragments",
        ));
    }
    filter.iter().try_for_each(not_volatile)?;
    order.iter().try_for_each(|o| not_volatile(&o.expr))?;
    let keep = kept_fields(filter.as_ref(), &order, &select);
    Ok(TopSpec {
        filter,
        order,
        k,
        keep,
    })
}

/// The stages of rows of `stmt` (module docs, increment 4): a query without groups whose
/// projection reads only some top-level fields, so its fragments answer trimmed documents;
/// without the store's visibility rule ([`with_visibility`] adds it). `None` when it does not
/// qualify.
#[must_use]
pub fn pushable_rows(stmt: &Statement, database: &str, params: &Params) -> Option<PushedFilter> {
    let (q, database) = single_read(stmt, database)?;
    rows_spec(q, params).ok()?;
    query_stages(ROWS_STAGES_FORMAT_VERSION, q, params, database)
}

fn rows_spec(q: &Query, params: &Params) -> Result<RowsSpec, Error> {
    let (filter, (select, order, _, _)) = bind_fragment_rows(params, q).map_err(query_error)?;
    filter.iter().try_for_each(not_volatile)?;
    let keep = kept_fields(filter.as_ref(), &order, &select).ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidArgument,
            "the query reads whole documents",
        )
    })?;
    Ok(RowsSpec { filter, keep })
}

/// Compiles stages of rows: what the fragment filters and keeps, and the visibility rule.
pub(crate) fn compile_rows(stages: &[u8]) -> Result<(RowsSpec, Value), Error> {
    let (query, params, visible) = decode_query_stages(stages, ROWS_STAGES_FORMAT_VERSION)?;
    Ok((rows_spec(&query, &params)?, visible))
}

/// What a fragment answering rows does with one visible document (increment 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowVerdict {
    /// The `WHERE` is false or unknown on it.
    Drop,
    /// Answer the stored value (the fragment cannot judge it: the gateway will).
    Keep,
    /// Answer this projected document.
    Trimmed(Vec<u8>),
}

/// The verdict of rows stages compiled into `spec` on the visible document `doc`.
#[must_use]
pub fn row_verdict(spec: &RowsSpec, doc: Document) -> RowVerdict {
    let row = Value::Object(doc);
    if let Some(f) = &spec.filter {
        let ctx = EvalCtx::new(0);
        match eval_predicate(f, &Scope::new(Some(&row), &ctx)) {
            // A warning is the gateway's to report: it evaluates the row again.
            _ if ctx.warnings() > 0 => return RowVerdict::Keep,
            Ok(Some(true)) => {}
            Ok(_) => return RowVerdict::Drop,
            Err(_) => return RowVerdict::Keep,
        }
    }
    let Value::Object(doc) = row else {
        return RowVerdict::Keep;
    };
    let mut out = Document::new();
    for (name, v) in doc.into_fields() {
        if spec.keep.contains(&name) {
            out.insert(name, v);
        }
    }
    rdoc::encode(&out).map_or(RowVerdict::Keep, RowVerdict::Trimmed)
}

/// The query of a statement reading one collection once, and its database.
fn single_read<'s>(stmt: &'s Statement, database: &str) -> Option<(&'s Query, String)> {
    single_read_with(stmt, database, false)
}

/// [`single_read`], `|>` stages allowed when `pipeline` holds (increment 5: the binder of the
/// stages then decides which qualify).
fn single_read_with<'s>(
    stmt: &'s Statement,
    database: &str,
    pipeline: bool,
) -> Option<(&'s Query, String)> {
    let Statement::Query(q) = stmt else {
        return None;
    };
    let Source::Collection(name) = &q.from.source else {
        return None;
    };
    if q.from.as_of.is_some()
        || !q.lookups.is_empty()
        || !q.include.is_empty()
        || (!pipeline && !q.pipeline.is_empty())
    {
        return None;
    }
    Some((
        q,
        name.database.clone().unwrap_or_else(|| database.to_owned()),
    ))
}

/// Stages of format `v` carrying the query itself (formats 2 and 3).
fn query_stages(v: i64, q: &Query, params: &Params, database: String) -> Option<PushedFilter> {
    let Source::Collection(name) = &q.from.source else {
        return None;
    };
    let mut d = Document::new();
    d.insert("v", Value::Int64(v));
    d.insert("query", Value::String(serde_json::to_string(q).ok()?));
    d.insert("params", Value::Object(params.to_document()));
    Some(PushedFilter {
        database,
        collection: name.name.clone(),
        stages: rdoc::encode(&d).ok()?,
    })
}

/// The query, parameters and visibility rule of stages of format `v` (2 or 3).
fn decode_query_stages(stages: &[u8], v: i64) -> Result<(Query, Params, Value), Error> {
    let d = rdoc::decode(stages).map_err(|_| bad_stages())?;
    if d.get("v") != Some(&Value::Int64(v)) {
        return Err(bad_stages());
    }
    let Some(Value::String(text)) = d.get("query") else {
        return Err(bad_stages());
    };
    let query: Query = serde_json::from_str(text).map_err(|_| bad_stages())?;
    let params = match d.get("params") {
        Some(Value::Object(p)) => Params::from_document(p).ok_or_else(bad_stages)?,
        _ => return Err(bad_stages()),
    };
    Ok((
        query,
        params,
        d.get("visible").cloned().unwrap_or(Value::Null),
    ))
}

/// Compiles stages of top rows: what the fragment selects and the visibility rule.
pub(crate) fn compile_top(stages: &[u8]) -> Result<(TopSpec, Value), Error> {
    let (query, params, visible) = decode_query_stages(stages, TOP_STAGES_FORMAT_VERSION)?;
    Ok((top_spec(&query, &params)?, visible))
}

/// `stages` of [`pushable_group`] with the store's visibility rule `visible` (module docs).
///
/// # Errors
/// `RGN-1001` for stages that are not of [`pushable_group`].
pub fn with_visibility(stages: &[u8], visible: Value) -> Result<Vec<u8>, Error> {
    let mut d = rdoc::decode(stages).map_err(|_| bad_stages())?;
    if !is_query_version(d.get("v")) {
        return Err(bad_stages());
    }
    d.insert("visible", visible);
    rdoc::encode(&d).map_err(|_| bad_stages())
}

/// Whether `stages` claim to be reducing stages (formats 2 and 3), readable or not: a fragment
/// then reduces or declines, never answers rows.
#[must_use]
pub fn is_reducing_stages(stages: &[u8]) -> bool {
    rdoc::decode(stages).is_ok_and(|d| {
        matches!(
            d.get("v"),
            Some(Value::Int64(
                GROUP_STAGES_FORMAT_VERSION
                    | TOP_STAGES_FORMAT_VERSION
                    | PIPELINE_GROUP_STAGES_FORMAT_VERSION
            ))
        )
    })
}

fn is_query_version(v: Option<&Value>) -> bool {
    matches!(
        v,
        Some(Value::Int64(
            GROUP_STAGES_FORMAT_VERSION
                | TOP_STAGES_FORMAT_VERSION
                | ROWS_STAGES_FORMAT_VERSION
                | PIPELINE_GROUP_STAGES_FORMAT_VERSION
        ))
    )
}

/// Compiles stages of partial aggregates: what the fragment computes and the visibility rule.
pub(crate) fn compile_group(stages: &[u8]) -> Result<(GroupSpec, Value), Error> {
    let (query, params, visible) = decode_query_stages(stages, GROUP_STAGES_FORMAT_VERSION)
        .or_else(|_| decode_query_stages(stages, PIPELINE_GROUP_STAGES_FORMAT_VERSION))?;
    Ok((group_spec(&query, &params)?, visible))
}

/// `Group` stages this process computed from fragments' partial aggregates instead of the
/// documents (tests and diagnostics: the evidence that the partials were used).
#[must_use]
pub fn groups_merged() -> u64 {
    crate::exec::partials::merged()
}

/// A fragment's partial aggregates over the documents it is given (module docs).
pub struct GroupReducer {
    spec: Arc<GroupSpec>,
    partials: Partials,
}

impl std::fmt::Debug for GroupReducer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupReducer").finish_non_exhaustive()
    }
}

impl GroupReducer {
    /// Folds one visible document; `false` once the fragment declined (the rest need not be
    /// read: its answer is [`GroupReducer::declined`]).
    pub fn add(&mut self, doc: &Value) -> bool {
        self.partials.add(&self.spec, doc)
    }

    /// The encoded partial.
    #[must_use]
    pub fn finish(self) -> Vec<u8> {
        self.partials.finish(&self.spec)
    }

    /// The answer of a fragment that does not compute the partial (the gateway groups the
    /// documents itself).
    #[must_use]
    pub fn declined() -> Vec<u8> {
        declined()
    }
}

fn bad_stages() -> Error {
    Error::new(ErrorCode::InvalidArgument, "undecodable fragment stages")
}

/// Compiles encoded stages (module docs) to the predicate a fragment applies.
///
/// # Errors
/// `RGN-1001` for stages this version cannot read; binding errors.
pub fn compile_stages(stages: &[u8]) -> Result<BExpr, Error> {
    let d = rdoc::decode(stages).map_err(|_| bad_stages())?;
    if d.get("v") != Some(&Value::Int64(STAGES_FORMAT_VERSION)) {
        return Err(bad_stages());
    }
    let Some(Value::String(text)) = d.get("filter") else {
        return Err(bad_stages());
    };
    let filter: Expr = serde_json::from_str(text).map_err(|_| bad_stages())?;
    let params = match d.get("params") {
        Some(Value::Object(p)) => Params::from_document(p).ok_or_else(bad_stages)?,
        _ => return Err(bad_stages()),
    };
    bind_filter(&filter, &params)
}

/// Whether a fragment keeps the stored row `value` under `pred`: every row except a document
/// on which the predicate is false or unknown (module docs).
#[must_use]
pub fn keeps(pred: &BExpr, value: &[u8]) -> bool {
    let Ok(doc) = rdoc::decode(value) else {
        return true;
    };
    let row = Value::Object(doc);
    let ctx = EvalCtx::new(0);
    match eval_predicate(pred, &Scope::new(Some(&row), &ctx)) {
        // A warning is the gateway's to report: it evaluates the row again.
        _ if ctx.warnings() > 0 => true,
        Ok(verdict) => verdict == Some(true),
        Err(_) => true,
    }
}

/// Collection scans this process read from top-rows fragments instead of every document (tests
/// and diagnostics).
#[must_use]
pub fn tops_merged() -> u64 {
    crate::exec::partials::tops()
}

/// A fragment's best rows among the documents it is given (module docs, increment 3).
pub struct TopReducer {
    spec: Arc<TopSpec>,
    rows: TopRows,
}

impl std::fmt::Debug for TopReducer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TopReducer").finish_non_exhaustive()
    }
}

impl TopReducer {
    /// Considers the stored row `key` → `value`, whose visible document is `doc`; `false` once
    /// the fragment declined.
    pub fn add(&mut self, key: &[u8], value: &[u8], doc: &Value) -> bool {
        self.rows.add(&self.spec, key, value, doc)
    }

    /// The encoded answer.
    #[must_use]
    pub fn finish(self) -> Vec<u8> {
        self.rows.finish()
    }
}

/// The stored rows `(key, value)` of a top-rows answer, `None` when the fragment declined or
/// the answer cannot be read.
#[must_use]
pub fn top_rows(answer: &[u8]) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    crate::exec::partials::top_rows(answer)
}

/// Compiled stages by their bytes, so a fragment compiles a query's filter once per node.
#[derive(Debug, Default)]
pub struct StagesCache {
    compiled: Mutex<HashMap<Vec<u8>, Arc<BExpr>>>,
    groups: Mutex<HashMap<Vec<u8>, CompiledGroup>>,
    tops: Mutex<HashMap<Vec<u8>, CompiledTop>>,
    rows: Mutex<HashMap<Vec<u8>, CompiledRows>>,
}

/// Compiled stages of rows and the visibility rule they carry.
type CompiledRows = (Arc<RowsSpec>, Value);

/// Compiled stages of top rows and the visibility rule they carry.
type CompiledTop = (Arc<TopSpec>, Value);

/// Compiled stages of partial aggregates and the visibility rule they carry.
type CompiledGroup = (Arc<GroupSpec>, Value);

/// Entries kept at most (a cache of distinct query filters; cleared when full).
const STAGES_CACHE_ENTRIES: usize = 1024;

impl StagesCache {
    /// The compiled predicate of `stages`, compiled once.
    ///
    /// # Errors
    /// As [`compile_stages`].
    pub fn get(&self, stages: &[u8]) -> Result<Arc<BExpr>, Error> {
        let mut compiled = self.compiled.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(p) = compiled.get(stages) {
            return Ok(Arc::clone(p));
        }
        let p = Arc::new(compile_stages(stages)?);
        if compiled.len() >= STAGES_CACHE_ENTRIES {
            compiled.clear();
        }
        compiled.insert(stages.to_vec(), Arc::clone(&p));
        Ok(p)
    }

    /// A reducer of stages of partial aggregates (increment 2), compiled once, and the
    /// visibility rule they carry.
    ///
    /// # Errors
    /// `RGN-1001` for stages of another format or that do not bind.
    pub fn group(&self, stages: &[u8]) -> Result<(GroupReducer, Value), Error> {
        let mut groups = self.groups.lock().unwrap_or_else(PoisonError::into_inner);
        let (spec, visible) = if let Some((spec, visible)) = groups.get(stages) {
            (Arc::clone(spec), visible.clone())
        } else {
            let (spec, visible) = compile_group(stages)?;
            let spec = Arc::new(spec);
            if groups.len() >= STAGES_CACHE_ENTRIES {
                groups.clear();
            }
            groups.insert(stages.to_vec(), (Arc::clone(&spec), visible.clone()));
            (spec, visible)
        };
        let reducer = GroupReducer {
            spec,
            partials: Partials::new(),
        };
        Ok((reducer, visible))
    }

    /// Stages of rows (increment 4), compiled once, and the visibility rule.
    ///
    /// # Errors
    /// `RGN-1001` for stages of another format or that do not bind.
    pub fn rows(&self, stages: &[u8]) -> Result<(Arc<RowsSpec>, Value), Error> {
        let mut rows = self.rows.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((spec, visible)) = rows.get(stages) {
            return Ok((Arc::clone(spec), visible.clone()));
        }
        let (spec, visible) = compile_rows(stages)?;
        let spec = Arc::new(spec);
        if rows.len() >= STAGES_CACHE_ENTRIES {
            rows.clear();
        }
        rows.insert(stages.to_vec(), (Arc::clone(&spec), visible.clone()));
        Ok((spec, visible))
    }

    /// A reducer of stages of top rows (increment 3), compiled once, and the visibility rule.
    ///
    /// # Errors
    /// `RGN-1001` for stages of another format or that do not bind.
    pub fn top(&self, stages: &[u8]) -> Result<(TopReducer, Value), Error> {
        let mut tops = self.tops.lock().unwrap_or_else(PoisonError::into_inner);
        let (spec, visible) = if let Some((spec, visible)) = tops.get(stages) {
            (Arc::clone(spec), visible.clone())
        } else {
            let (spec, visible) = compile_top(stages)?;
            let spec = Arc::new(spec);
            if tops.len() >= STAGES_CACHE_ENTRIES {
                tops.clear();
            }
            tops.insert(stages.to_vec(), (Arc::clone(&spec), visible.clone()));
            (spec, visible)
        };
        let rows = TopRows::new(&spec);
        Ok((TopReducer { spec, rows }, visible))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::parse::parse_statement;

    fn stmt(text: &str) -> Statement {
        parse_statement(text).unwrap()
    }

    fn doc(json: &str) -> Vec<u8> {
        rdoc::encode(&rustegon_doc::json::parse_document(json).unwrap()).unwrap()
    }

    #[test]
    fn pd_750_only_single_collection_where_clauses_are_pushed() {
        let p = Params::new();
        assert!(pushable_filter(&stmt("FROM shop.items WHERE n > 1"), "shop", &p).is_some());
        for text in [
            "FROM shop.items",
            "FROM shop.items AS i WHERE i.n > 1",
            "FROM shop.items WHERE created < now()",
        ] {
            assert!(pushable_filter(&stmt(text), "shop", &p).is_none(), "{text}");
        }
        let pushed = pushable_filter(&stmt("FROM items WHERE n > 1"), "shop", &p).unwrap();
        assert_eq!(
            (pushed.database.as_str(), pushed.collection.as_str()),
            ("shop", "items")
        );
    }

    #[test]
    fn pd_750_stages_round_trip_with_parameters_and_drop_only_false_or_unknown() {
        let params = Params::new().with("lo", Value::Int64(2));
        let pushed =
            pushable_filter(&stmt("FROM shop.items WHERE n >= $lo"), "shop", &params).unwrap();
        let pred = compile_stages(&pushed.stages).unwrap();
        assert!(keeps(&pred, &doc(r#"{"_id": 1, "n": 2}"#)));
        assert!(!keeps(&pred, &doc(r#"{"_id": 1, "n": 1}"#)));
        assert!(
            !keeps(&pred, &doc(r#"{"_id": 1}"#)),
            "unknown: dropped like WHERE"
        );
        assert!(keeps(&pred, b"not a document"), "kept when it cannot judge");
        assert!(compile_stages(b"junk").is_err());
        let cache = StagesCache::default();
        assert!(Arc::ptr_eq(
            &cache.get(&pushed.stages).unwrap(),
            &cache.get(&pushed.stages).unwrap()
        ));
    }

    /// Stages format 2 travel between nodes: a committed fixture, reproduced byte for byte
    /// (`RUSTEGON_WRITE_FIXTURES=1` writes it when missing), compiles back.
    #[test]
    fn pd_750_group_stages_format_2_match_their_fixture() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/formats/fragment/1/stages_group_v2.bin");
        let params = Params::new().with("lo", Value::Int64(2));
        let text = "FROM shop.items WHERE n >= $lo GROUP BY k SELECT k, count(*) AS c, avg(x) AS a";
        let pushed = pushable_group(&stmt(text), "shop", &params).unwrap();
        let stages = with_visibility(&pushed.stages, Value::Bool(true)).unwrap();
        if !path.exists() && std::env::var_os("RUSTEGON_WRITE_FIXTURES").is_some() {
            std::fs::write(&path, &stages).unwrap();
        }
        let fixture = std::fs::read(&path).unwrap();
        assert_eq!(fixture, stages, "stages format 2 changed");
        let (spec, visible) = compile_group(&fixture).unwrap();
        assert_eq!((spec.keys.len(), spec.aggs.len()), (1, 2));
        assert_eq!(visible, Value::Bool(true));
    }

    /// Stages formats 3 (top rows), 4 (rows) and 5 (pipeline groups) travel between nodes too:
    /// committed fixtures,
    /// reproduced byte for byte (`RUSTEGON_WRITE_FIXTURES=1` writes missing ones), compiled back.
    #[test]
    fn pd_750_top_rows_and_pipeline_group_stages_formats_3_to_5_match_their_fixtures() {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/formats/fragment/1");
        let check = |name: &str, stages: &[u8]| {
            let path = dir.join(name);
            if !path.exists() && std::env::var_os("RUSTEGON_WRITE_FIXTURES").is_some() {
                std::fs::write(&path, stages).unwrap();
            }
            assert_eq!(std::fs::read(&path).unwrap(), stages, "{name} changed");
        };
        let params = Params::new().with("lo", Value::Int64(2));
        let text = "FROM shop.items WHERE n >= $lo SELECT _id, a.b AS x ORDER BY n DESC LIMIT 5";
        let top = pushable_top(&stmt(text), "shop", &params).unwrap();
        let top = with_visibility(&top.stages, Value::Bool(true)).unwrap();
        check("stages_top_v3.bin", &top);
        let (spec, visible) = compile_top(&top).unwrap();
        assert_eq!(
            (spec.k, spec.keep.as_deref()),
            (
                5,
                Some(&["_id".to_owned(), "n".to_owned(), "a".to_owned()][..])
            )
        );
        assert_eq!(visible, Value::Bool(true));
        let text = "FROM shop.items WHERE n >= $lo SELECT _id, a.b AS x";
        let rows = pushable_rows(&stmt(text), "shop", &params).unwrap();
        let rows = with_visibility(&rows.stages, Value::Bool(true)).unwrap();
        check("stages_rows_v4.bin", &rows);
        let (spec, _) = compile_rows(&rows).unwrap();
        assert_eq!(spec.keep, ["_id", "n", "a"]);
        // Format 5 (increment 5): partial aggregates after `|> UNWIND` / `|> MATCH`.
        let text = "FROM shop.items WHERE n >= $lo |> UNWIND items AS it WITH INDEX i \
                    |> MATCH it.qty > 0 |> GROUP BY it.sku AGG q = sum(it.qty), c = count(*)";
        let group = pushable_group(&stmt(text), "shop", &params).unwrap();
        let group = with_visibility(&group.stages, Value::Bool(true)).unwrap();
        check("stages_pipeline_group_v5.bin", &group);
        let (spec, visible) = compile_group(&group).unwrap();
        assert_eq!(
            (spec.prefix.len(), spec.keys.len(), spec.aggs.len()),
            (2, 1, 2)
        );
        assert_eq!(visible, Value::Bool(true));
    }

    #[test]
    fn pd_750_only_ordered_limited_reads_push_top_rows() {
        let p = Params::new();
        for text in [
            "FROM shop.items ORDER BY n LIMIT 3",
            "FROM shop.items WHERE n > 1 ORDER BY n DESC, k LIMIT 10 OFFSET 5",
            "FROM shop.items ORDER BY n LIMIT 1024",
        ] {
            assert!(pushable_top(&stmt(text), "shop", &p).is_some(), "{text}");
        }
        for text in [
            "FROM shop.items LIMIT 3",
            "FROM shop.items ORDER BY n",
            "FROM shop.items ORDER BY n LIMIT 1000 OFFSET 25",
            "FROM shop.items AS i ORDER BY i.n LIMIT 3",
            "FROM shop.items GROUP BY k SELECT k ORDER BY k LIMIT 3",
            "FROM shop.items ORDER BY rev() LIMIT 3",
            "FROM shop.items ORDER BY n LIMIT 3 |> LIMIT 2",
        ] {
            assert!(pushable_top(&stmt(text), "shop", &p).is_none(), "{text}");
        }
        let pushed = pushable_top(&stmt("FROM items ORDER BY n LIMIT 2"), "shop", &p).unwrap();
        let stages = with_visibility(&pushed.stages, Value::Null).unwrap();
        assert!(is_reducing_stages(&stages));
        let (spec, _) = compile_top(&stages).unwrap();
        assert_eq!(spec.k, 2);
        assert!(StagesCache::default().group(&stages).is_err());
        assert!(StagesCache::default().top(&stages).is_ok());
    }

    #[test]
    fn pd_750_rows_stages_trim_documents_to_the_fields_the_gateway_reads() {
        let p = Params::new();
        for text in [
            "FROM shop.items WHERE n > 1 SELECT _id, a.b AS x",
            "FROM shop.items SELECT VALUE upper(name)",
            "FROM shop.items SELECT a, -b ORDER BY c LIMIT 3",
        ] {
            assert!(pushable_rows(&stmt(text), "shop", &p).is_some(), "{text}");
        }
        for text in [
            "FROM shop.items WHERE n > 1",
            "FROM shop.items SELECT *",
            "FROM shop.items SELECT -b",
            "FROM shop.items SELECT a, id() AS i",
            "FROM shop.items GROUP BY a SELECT a",
        ] {
            assert!(pushable_rows(&stmt(text), "shop", &p).is_none(), "{text}");
        }
        let pushed = pushable_rows(
            &stmt("FROM shop.items WHERE n > 1 SELECT a.b AS x ORDER BY c"),
            "shop",
            &p,
        )
        .unwrap();
        let stages = with_visibility(&pushed.stages, Value::Null).unwrap();
        assert!(!is_reducing_stages(&stages), "rows stages answer rows");
        let (spec, _) = StagesCache::default().rows(&stages).unwrap();
        assert_eq!(spec.keep, ["_id", "n", "c", "a"]);
        let doc = |json: &str| rustegon_doc::json::parse_document(json).unwrap();
        let wide = doc(r#"{"_id": 1, "n": 2, "a": {"b": 1, "z": 2}, "c": 3, "blob": "x"}"#);
        let RowVerdict::Trimmed(bytes) = row_verdict(&spec, wide) else {
            panic!("not trimmed");
        };
        assert_eq!(
            rdoc::decode(&bytes).unwrap(),
            doc(r#"{"_id": 1, "n": 2, "a": {"b": 1, "z": 2}, "c": 3}"#)
        );
        assert_eq!(
            row_verdict(&spec, doc(r#"{"_id": 2, "n": 0}"#)),
            RowVerdict::Drop
        );
        // Evaluation errors and warnings are the gateway's: the row goes back whole.
        let arith =
            pushable_rows(&stmt("FROM items WHERE n + 1 > 2 SELECT a"), "shop", &p).unwrap();
        let (arith, _) = StagesCache::default()
            .rows(&with_visibility(&arith.stages, Value::Null).unwrap())
            .unwrap();
        assert_eq!(
            row_verdict(&arith, doc(r#"{"_id": 3, "n": "text", "blob": 1}"#)),
            RowVerdict::Keep
        );
        // Top rows answer trimmed documents too.
        let top =
            pushable_top(&stmt("FROM items SELECT a ORDER BY n LIMIT 1"), "shop", &p).unwrap();
        let (mut reducer, _) = StagesCache::default()
            .top(&with_visibility(&top.stages, Value::Null).unwrap())
            .unwrap();
        let d = doc(r#"{"_id": 1, "n": 1, "a": 1, "blob": "x"}"#);
        assert!(reducer.add(b"k", &rdoc::encode(&d).unwrap(), &Value::Object(d)));
        let rows = top_rows(&reducer.finish()).unwrap();
        assert_eq!(
            rdoc::decode(&rows[0].1).unwrap(),
            doc(r#"{"_id": 1, "n": 1, "a": 1}"#)
        );
    }

    /// The format version of encoded stages.
    fn version(stages: &[u8]) -> i64 {
        match rdoc::decode(stages).unwrap().get("v") {
            Some(Value::Int64(v)) => *v,
            v => panic!("{v:?}"),
        }
    }

    #[test]
    fn pd_750_only_combinable_grouped_queries_push_partial_aggregates() {
        let p = Params::new();
        for text in [
            "FROM shop.items SELECT count(*) AS c",
            "FROM shop.items WHERE n > 1 GROUP BY k SELECT k, sum(n) AS s, avg(n) AS a",
            "FROM shop.items GROUP BY k HAVING max(n) > 2 SELECT k, min(n) AS lo",
            "FROM shop.items GROUP BY k SELECT k, count_distinct_approx(n) AS d, \
             percentile(n, 0.99) AS p, top_k(n, 5) AS t",
        ] {
            let pushed = pushable_group(&stmt(text), "shop", &p);
            assert_eq!(version(&pushed.expect(text).stages), 2, "{text}");
        }
        // Increment 5: a `|> GROUP BY` the gateway reaches through row stages only (the stages
        // after it run at the gateway, over the merged groups).
        for text in [
            "FROM shop.items WHERE n > 1 |> UNWIND tags |> GROUP BY tags AGG c = count(*)",
            "FROM shop.items |> UNWIND items AS it WITH INDEX i PRESERVE EMPTY \
             |> MATCH it.qty > 0 |> UNWIND it.parts |> GROUP BY it.sku AGG q = sum(it.qty)",
            "FROM shop.items |> GROUP BY k AGG c = count(*) |> SORT c DESC |> LIMIT 3",
        ] {
            let pushed = pushable_group(&stmt(text), "shop", &p);
            assert_eq!(version(&pushed.expect(text).stages), 5, "{text}");
        }
        for text in [
            "FROM shop.items WHERE n > 1",
            "FROM shop.items AS i SELECT count(*) AS c",
            "FROM shop.items SELECT array_agg(n) AS a",
            "FROM shop.items WHERE created < now() SELECT count(*) AS c",
            "FROM shop.items GROUP BY rev() SELECT count(*) AS c",
            // A SQL group followed by stages stays at the gateway (the engine tests' control).
            "FROM shop.items SELECT count(*) AS c |> LIMIT 1",
            // Before the group: a stage that is not a row stage, a projection, a limit, a
            // volatile `MATCH`, an aggregate that does not combine.
            "FROM shop.items |> SORT n |> GROUP BY k AGG c = count(*)",
            "FROM shop.items |> SET a = 1 |> GROUP BY a AGG c = count(*)",
            "FROM shop.items SELECT k |> GROUP BY k AGG c = count(*)",
            "FROM shop.items LIMIT 5 |> GROUP BY k AGG c = count(*)",
            "FROM shop.items |> MATCH created < now() |> GROUP BY k AGG c = count(*)",
            "FROM shop.items |> UNWIND tags |> GROUP BY k AGG a = array_agg(tags)",
            "FROM shop.items |> UNWIND tags",
        ] {
            assert!(pushable_group(&stmt(text), "shop", &p).is_none(), "{text}");
        }
        // Stages carry the store's visibility rule untouched; format 1 stages are refused.
        let params = Params::new().with("lo", Value::Int64(2));
        let pushed = pushable_group(
            &stmt("FROM items WHERE n >= $lo SELECT count(*) AS c"),
            "shop",
            &params,
        )
        .unwrap();
        assert_eq!(pushed.collection, "items");
        let visible = Value::String("rule".into());
        let stages = with_visibility(&pushed.stages, visible.clone()).unwrap();
        let cache = StagesCache::default();
        let (mut reducer, seen) = cache.group(&stages).unwrap();
        assert_eq!(seen, visible);
        for n in 0..5 {
            let d = rustegon_doc::json::parse_document(&format!(r#"{{"n": {n}}}"#)).unwrap();
            assert!(reducer.add(&Value::Object(d)));
        }
        assert_ne!(reducer.finish(), GroupReducer::declined());
        let filter = pushable_filter(&stmt("FROM items WHERE n > 1"), "shop", &p).unwrap();
        assert!(is_reducing_stages(&stages) && !is_reducing_stages(&filter.stages));
        assert!(with_visibility(&filter.stages, Value::Null).is_err());
        assert!(cache.group(&filter.stages).is_err());
    }
}
