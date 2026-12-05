// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! REST adapter of the document counters and revisions (protocol.md §4 "documents";
//! FR-CNT-001, FR-REV-002; PD-282, PD-283):
//! - `GET …/documents/{id}/counters?names=a,b` and `POST …/documents/{id}/counters`
//!   `{deletes?, increments?, names?}` → `{counters: [{name, value?}]}` (`Counters`);
//! - `GET …/documents/{id}/revisions?limit=` → `{revisions}` (`ListRevisions`);
//! - `GET …/documents/{id}/revisions/{rev}` → `{document}`, 404 when there is none
//!   (`GetRevision`);
//! - `POST …/documents/{id}/revisions/{rev}/revert?writeConcern=` → `{document, inserted}`
//!   (`Revert`);
//! - `GET …/collections/{coll}/deleted-revisions` → `{documents}` (`ListDeletedRevisions`).

use axum::extract::State;
use rustegon_common::{Error, ErrorCode};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    ApiError, Ctx, JsonBody, Reply, RestState,
    documents::DocumentResponse,
    extract::{PathParams, QueryParams},
    gate,
    wire::{WriteConcernName, document_out, id_from_path, write_concern_in},
};
use crate::services::{Target, WriteOptions};

/// Routes of this module.
pub(super) fn routes() -> OpenApiRouter<RestState> {
    OpenApiRouter::new()
        .routes(routes!(get_counters, update_counters))
        .routes(routes!(list_revisions))
        .routes(routes!(get_revision))
        .routes(routes!(revert_revision))
        .routes(routes!(list_deleted_revisions))
}

fn target(db: String, coll: String) -> Target {
    Target {
        database: db,
        collection: coll,
        txn_id: None,
    }
}

/// `GET …/counters` query parameters.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct CountersQuery {
    /// Comma-separated counter names; every counter when absent.
    pub names: Option<String>,
}

/// One increment.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CounterIncrementJson {
    /// Counter name (1–1024 bytes).
    pub name: String,
    /// Delta (negative decrements).
    pub delta: i64,
}

/// `POST …/counters` body.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CountersRequest {
    /// Increments, applied in order.
    #[serde(default)]
    pub increments: Vec<CounterIncrementJson>,
    /// Counters read after the increments, in the same transaction.
    #[serde(default)]
    pub names: Vec<String>,
    /// Counters deleted before the increments (PD-320).
    #[serde(default)]
    pub deletes: Vec<String>,
}

/// A counter value.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CounterJson {
    /// Counter name.
    pub name: String,
    /// Value; absent for a counter never incremented (or deleted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<i64>,
}

/// Counters response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CountersResponse {
    /// The counters read.
    pub counters: Vec<CounterJson>,
}

/// `GET …/revisions` query parameters.
#[derive(Debug, Clone, Copy, Default, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct RevisionsQuery {
    /// Maximum revisions returned.
    pub limit: Option<u32>,
}

/// Revisions of a document.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RevisionsResponse {
    /// Revisions (extended JSON), newest first.
    #[schema(value_type = Vec<Object>)]
    pub revisions: Vec<Box<RawValue>>,
}

/// `POST …/revert` query parameters.
#[derive(Debug, Clone, Copy, Default, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct RevertQuery {
    /// Write concern (default majority).
    pub write_concern: Option<WriteConcernName>,
}

/// `POST …/revert` response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RevertResponse {
    /// The new version (extended JSON, new `_rev`).
    #[schema(value_type = Object)]
    pub document: Box<RawValue>,
    /// The document was deleted and has been inserted again.
    pub inserted: bool,
}

/// The revision bin.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DeletedRevisionsResponse {
    /// The newest revision of each deleted document (extended JSON), in `_id` order.
    #[schema(value_type = Vec<Object>)]
    pub documents: Vec<Box<RawValue>>,
}

fn counters_out(counters: Vec<(String, Option<i64>)>) -> CountersResponse {
    CountersResponse {
        counters: counters
            .into_iter()
            .map(|(name, value)| CounterJson { name, value })
            .collect(),
    }
}

/// Reads counters of a document (`DocumentService.Counters` without increments).
#[utoipa::path(
    get,
    path = "/api/v1/databases/{db}/collections/{coll}/documents/{id}/counters",
    tag = "documents",
    operation_id = "getCounters",
    params(
        ("db" = String, Path, description = "Database."),
        ("coll" = String, Path, description = "Collection."),
        ("id" = String, Path, description = "Document id (as in `…/documents/{id}`)."),
        CountersQuery
    ),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The counters, in request order (every counter: name order).", body = CountersResponse))
)]
async fn get_counters(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams((db, coll, id)): PathParams<(String, String, String)>,
    QueryParams(q): QueryParams<CountersQuery>,
) -> Result<Reply<CountersResponse>, ApiError> {
    let data = gate::data(&state, &ctx)?;
    let names = q
        .names
        .map(|n| n.split(',').map(str::to_owned).collect())
        .unwrap_or_default();
    let out = data
        .document
        .counters(
            &ctx,
            &target(db, coll),
            id_from_path(&id),
            Vec::new(),
            names,
            Vec::new(),
        )
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(counters_out(out), &ctx))
}

/// Deletes, increments and reads counters of a document (`DocumentService.Counters`).
#[utoipa::path(
    post,
    path = "/api/v1/databases/{db}/collections/{coll}/documents/{id}/counters",
    tag = "documents",
    operation_id = "updateCounters",
    params(
        ("db" = String, Path, description = "Database."),
        ("coll" = String, Path, description = "Collection."),
        ("id" = String, Path, description = "Document id (as in `…/documents/{id}`).")
    ),
    request_body = CountersRequest,
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The counters named in `names`, read after the deletes and increments.", body = CountersResponse))
)]
async fn update_counters(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams((db, coll, id)): PathParams<(String, String, String)>,
    JsonBody(body): JsonBody<CountersRequest>,
) -> Result<Reply<CountersResponse>, ApiError> {
    let data = gate::data(&state, &ctx)?;
    let increments = body
        .increments
        .into_iter()
        .map(|i| (i.name, i.delta))
        .collect();
    let out = data
        .document
        .counters(
            &ctx,
            &target(db, coll),
            id_from_path(&id),
            increments,
            body.names,
            body.deletes,
        )
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(counters_out(out), &ctx))
}

/// Lists the revisions of a document, newest first (`DocumentService.ListRevisions`).
#[utoipa::path(
    get,
    path = "/api/v1/databases/{db}/collections/{coll}/documents/{id}/revisions",
    tag = "documents",
    operation_id = "listRevisions",
    params(
        ("db" = String, Path, description = "Database."),
        ("coll" = String, Path, description = "Collection."),
        ("id" = String, Path, description = "Document id (as in `…/documents/{id}`)."),
        RevisionsQuery
    ),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The revisions; the current version is not one.", body = RevisionsResponse))
)]
async fn list_revisions(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams((db, coll, id)): PathParams<(String, String, String)>,
    QueryParams(q): QueryParams<RevisionsQuery>,
) -> Result<Reply<RevisionsResponse>, ApiError> {
    let data = gate::data(&state, &ctx)?;
    let out = async {
        let docs = data
            .document
            .list_revisions(&ctx, &target(db, coll), id_from_path(&id), q.limit)
            .await?;
        Ok::<_, Error>(RevisionsResponse {
            revisions: docs.iter().map(document_out).collect::<Result<_, _>>()?,
        })
    }
    .await
    .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(out, &ctx))
}

/// Reads one revision by the `_rev` it had (`DocumentService.GetRevision`); 404 when none.
#[utoipa::path(
    get,
    path = "/api/v1/databases/{db}/collections/{coll}/documents/{id}/revisions/{rev}",
    tag = "documents",
    operation_id = "getRevision",
    params(
        ("db" = String, Path, description = "Database."),
        ("coll" = String, Path, description = "Collection."),
        ("id" = String, Path, description = "Document id (as in `…/documents/{id}`)."),
        ("rev" = String, Path, description = "The revision's `_rev`.")
    ),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The revision.", body = DocumentResponse))
)]
async fn get_revision(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams((db, coll, id, rev)): PathParams<(String, String, String, String)>,
) -> Result<Reply<DocumentResponse>, ApiError> {
    let data = gate::data(&state, &ctx)?;
    let out = async {
        let doc = data
            .document
            .get_revision(&ctx, &target(db, coll), id_from_path(&id), rev)
            .await?
            .ok_or_else(|| {
                Error::new(ErrorCode::NotFound, "revision not found")
                    .with_detail("kind", "revision")
            })?;
        Ok::<_, Error>(DocumentResponse {
            document: document_out(&doc)?,
        })
    }
    .await
    .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(out, &ctx))
}

/// Writes a revision back as the document's new version (`DocumentService.Revert`).
#[utoipa::path(
    post,
    path = "/api/v1/databases/{db}/collections/{coll}/documents/{id}/revisions/{rev}/revert",
    tag = "documents",
    operation_id = "revertRevision",
    params(
        ("db" = String, Path, description = "Database."),
        ("coll" = String, Path, description = "Collection."),
        ("id" = String, Path, description = "Document id (as in `…/documents/{id}`)."),
        ("rev" = String, Path, description = "The `_rev` of the revision written back."),
        RevertQuery
    ),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The new version.", body = RevertResponse))
)]
async fn revert_revision(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams((db, coll, id, rev)): PathParams<(String, String, String, String)>,
    QueryParams(q): QueryParams<RevertQuery>,
) -> Result<Reply<RevertResponse>, ApiError> {
    let data = gate::data(&state, &ctx)?;
    let out = async {
        let (doc, inserted) = data
            .document
            .revert(
                &ctx,
                &target(db, coll),
                id_from_path(&id),
                rev,
                WriteOptions {
                    write_concern: write_concern_in(q.write_concern),
                },
            )
            .await?;
        Ok::<_, Error>(RevertResponse {
            document: document_out(&doc)?,
            inserted,
        })
    }
    .await
    .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(out, &ctx))
}

/// The revision bin of a collection (`DocumentService.ListDeletedRevisions`).
#[utoipa::path(
    get,
    path = "/api/v1/databases/{db}/collections/{coll}/deleted-revisions",
    tag = "documents",
    operation_id = "listDeletedRevisions",
    params(
        ("db" = String, Path, description = "Database."),
        ("coll" = String, Path, description = "Collection.")
    ),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The newest revision of each deleted document that has revisions.", body = DeletedRevisionsResponse))
)]
async fn list_deleted_revisions(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams((db, coll)): PathParams<(String, String)>,
) -> Result<Reply<DeletedRevisionsResponse>, ApiError> {
    let data = gate::data(&state, &ctx)?;
    let out = async {
        let docs = data
            .document
            .list_deleted_revisions(&ctx, &target(db, coll))
            .await?;
        Ok::<_, Error>(DeletedRevisionsResponse {
            documents: docs.iter().map(document_out).collect::<Result<_, _>>()?,
        })
    }
    .await
    .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(out, &ctx))
}
