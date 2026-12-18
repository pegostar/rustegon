// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! `DocumentService` counters and revisions (FR-CNT-001, FR-REV-001/002; data-model.md §10,
//! §11; PD-282, PD-283).
//!
//! Each call runs the matching RGQL statement (`INCREMENT COUNTER`, `GET COUNTERS`,
//! `GET REVISIONS`, `GET REVISION`, `REVERT`, `LIST DELETED REVISIONS`) through the same
//! transaction plumbing as the other document calls, so it behaves exactly like the statement:
//! inside the interactive transaction `txn_id` (atomic under a call savepoint) or in an
//! implicit one (writes deduplicated by `rgn-request-id`).

use rustegon_common::{Error, ErrorCode};
use rustegon_doc::{Document, Value};
use rustegon_query::{
    Statement,
    ast::{Expr, Literal},
};
use rustegon_security::rbac::Action;

use super::{
    RequestContext,
    data::{ReadConsistency, WriteConcern},
    document::{DocumentService, ID_PARAM, Ops, Target, WriteOptions},
};

/// `$rgn_document_id`.
fn id_expr() -> Expr {
    Expr::Param {
        name: ID_PARAM.to_owned(),
    }
}

fn string(s: &str) -> Expr {
    Expr::Literal(Literal::String(s.to_owned()))
}

fn documents(rows: Vec<Value>) -> Vec<Document> {
    rows.into_iter()
        .filter_map(|r| match r {
            Value::Object(d) => Some(d),
            _ => None,
        })
        .collect()
}

/// One `{name, value}` row of `GET COUNTERS`.
fn counter_of(row: Value) -> Option<(String, Option<i64>)> {
    let Value::Object(d) = row else {
        return None;
    };
    let name = match d.get("name") {
        Some(Value::String(n)) => n.clone(),
        _ => return None,
    };
    let value = match d.get("value") {
        Some(Value::Int64(v)) => Some(*v),
        _ => None,
    };
    Some((name, value))
}

/// A counter name as the RGQL identifier it becomes (never empty: the parser has no empty
/// identifier).
fn counter_name(name: &str) -> Result<String, Error> {
    if name.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "a counter name has 1 to 1024 bytes",
        )
        .with_detail("field", "name"));
    }
    Ok(name.to_owned())
}

/// `GET COUNTERS (names) FROM target WHERE _id = $id` in `ops`.
fn read_counters(
    ops: &Ops<'_>,
    id: &Value,
    names: &[String],
) -> Result<Vec<(String, Option<i64>)>, Error> {
    let stmt = Statement::GetCounters {
        names: names.to_vec(),
        collection: ops.target(),
        id: id_expr(),
    };
    Ok(ops
        .statement(&stmt, Some(id))?
        .rows
        .into_iter()
        .filter_map(counter_of)
        .collect())
}

impl DocumentService {
    /// Deletes `deletes`, applies `increments` in order, then reads `names` (every counter
    /// when there are neither deletes, increments nor names). `update` is required to delete
    /// or increment (PD-320), `find` to read.
    ///
    /// # Errors
    /// RGN-1030 (database, collection or document missing), RGN-1001 (empty name), RGN-1009
    /// (a value read outside i64), RGN-5006, transaction errors.
    pub async fn counters(
        &self,
        ctx: &RequestContext,
        target: &Target,
        id: Value,
        increments: Vec<(String, i64)>,
        names: Vec<String>,
        deletes: Vec<String>,
    ) -> Result<Vec<(String, Option<i64>)>, Error> {
        ctx.check_deadline(self.deps.clock.as_ref())?;
        for name in increments
            .iter()
            .map(|(n, _)| n)
            .chain(&names)
            .chain(&deletes)
        {
            counter_name(name)?;
        }
        if increments.is_empty() && deletes.is_empty() {
            return self
                .read(
                    ctx,
                    target,
                    &[Action::Find],
                    ReadConsistency::Default,
                    move |ops| read_counters(ops, &id, &names),
                )
                .await;
        }
        let actions: &[Action] = if names.is_empty() {
            &[Action::Update]
        } else {
            &[Action::Update, Action::Find]
        };
        self.write(
            ctx,
            target,
            "DocumentService/Counters",
            WriteConcern::Default,
            actions,
            move |ops, _| {
                for name in &deletes {
                    let stmt = Statement::DeleteCounter {
                        counter: name.clone(),
                        collection: ops.target(),
                        id: id_expr(),
                    };
                    ops.statement(&stmt, Some(&id))?;
                }
                for (name, delta) in &increments {
                    let stmt = Statement::IncrementCounter {
                        counter: name.clone(),
                        collection: ops.target(),
                        id: id_expr(),
                        by: Expr::Literal(Literal::Int(*delta)),
                    };
                    ops.statement(&stmt, Some(&id))?;
                }
                if names.is_empty() {
                    return Ok(Vec::new());
                }
                read_counters(ops, &id, &names)
            },
        )
        .await
    }

    /// The revisions of document `id`, newest first, at most `limit`.
    ///
    /// # Errors
    /// RGN-1030 (database or collection missing), RGN-5006, transaction errors.
    pub async fn list_revisions(
        &self,
        ctx: &RequestContext,
        target: &Target,
        id: Value,
        limit: Option<u32>,
    ) -> Result<Vec<Document>, Error> {
        ctx.check_deadline(self.deps.clock.as_ref())?;
        self.read(
            ctx,
            target,
            &[Action::Find],
            ReadConsistency::Default,
            move |ops| {
                let stmt = Statement::GetRevisions {
                    collection: ops.target(),
                    id: id_expr(),
                    limit: limit.map(|l| Expr::Literal(Literal::Int(i64::from(l)))),
                };
                Ok(documents(ops.statement(&stmt, Some(&id))?.rows))
            },
        )
        .await
    }

    /// The revision of document `id` whose `_rev` was `rev` (`None` when there is none).
    ///
    /// # Errors
    /// RGN-1001 (`rev` is not a `_rev`), RGN-1030 (database or collection missing), RGN-5006,
    /// transaction errors.
    pub async fn get_revision(
        &self,
        ctx: &RequestContext,
        target: &Target,
        id: Value,
        rev: String,
    ) -> Result<Option<Document>, Error> {
        ctx.check_deadline(self.deps.clock.as_ref())?;
        self.read(
            ctx,
            target,
            &[Action::Find],
            ReadConsistency::Default,
            move |ops| {
                let stmt = Statement::GetRevision {
                    collection: ops.target(),
                    id: id_expr(),
                    at: string(&rev),
                };
                Ok(documents(ops.statement(&stmt, Some(&id))?.rows)
                    .into_iter()
                    .next())
            },
        )
        .await
    }

    /// Writes revision `rev` of document `id` back as its new version; `(document, inserted)`.
    ///
    /// # Errors
    /// RGN-1001 (`rev` malformed), RGN-1030 (collection or revision missing), the errors of
    /// the write, RGN-5006, transaction errors.
    pub async fn revert(
        &self,
        ctx: &RequestContext,
        target: &Target,
        id: Value,
        rev: String,
        options: WriteOptions,
    ) -> Result<(Document, bool), Error> {
        self.plane
            .check_write_concern_on(&target.database, options.write_concern)
            .await?;
        self.write(
            ctx,
            target,
            "DocumentService/Revert",
            options.write_concern,
            &[Action::Update, Action::Insert],
            move |ops, _| {
                let stmt = Statement::Revert {
                    collection: ops.target(),
                    id: id_expr(),
                    to: string(&rev),
                };
                let result = ops.statement(&stmt, Some(&id))?;
                let inserted = result.inserted > 0;
                let doc = documents(result.rows).into_iter().next().ok_or_else(|| {
                    Error::new(ErrorCode::Internal, "REVERT returned no document")
                })?;
                Ok((doc, inserted))
            },
        )
        .await
    }

    /// The revision bin of the collection (newest revision of each deleted document).
    ///
    /// # Errors
    /// RGN-1030 (database or collection missing), RGN-5006, transaction errors.
    pub async fn list_deleted_revisions(
        &self,
        ctx: &RequestContext,
        target: &Target,
    ) -> Result<Vec<Document>, Error> {
        ctx.check_deadline(self.deps.clock.as_ref())?;
        self.read(
            ctx,
            target,
            &[Action::Find],
            ReadConsistency::Default,
            move |ops| {
                let stmt = Statement::ListDeletedRevisions {
                    collection: ops.target(),
                };
                Ok(documents(ops.statement(&stmt, None)?.rows))
            },
        )
        .await
    }
}
