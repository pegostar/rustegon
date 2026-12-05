// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! REST form of `ImportService.Import` (FR-BLK-002, bulk-import.md §7):
//! `POST /api/v1/databases/{db}/collections/{coll}/import?target=create|replace_empty` with an
//! `application/x-ndjson` body. For `create` (the default) the first line is the collection
//! spec (`{"options": {…}, "validator": {…}, "indexes": [<structured CREATE INDEX>, …]}`), every
//! other non-blank line one document in extended JSON. The body is streamed: documents are
//! parsed and staged as they arrive, so the import is not bound by the JSON body limit, only
//! by the line limit (one document, 16 MiB, plus slack) and the import's own limits.

use std::collections::BTreeMap;

use axum::{
    body::Body,
    extract::State,
    http::{HeaderMap, header},
};
use http_body::Body as _;
use rustegon_common::{Error, ErrorCode};
use rustegon_doc::{Document, json::parse_document};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    ApiError, Ctx, Reply, RestState,
    backup::HlcJson,
    extract::{PathParams, QueryParams},
    gate,
    schema::{ValidatorJson, validator_in},
    wire::options_in,
};
use crate::{
    grpc::ast::create_index_from_json,
    services::{ImportHeader, ImportMode, import_channel},
};

/// Longest NDJSON line accepted: one document (16 MiB) plus room for its JSON escaping.
const MAX_LINE_BYTES: usize = 64 << 20;
/// Documents sent to the import per batch.
const BATCH_DOCS: usize = 1000;

/// Routes of this module.
pub(super) fn routes() -> OpenApiRouter<RestState> {
    OpenApiRouter::new().routes(routes!(import_documents))
}

/// Target mode of an import.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImportTargetName {
    /// The collection must not exist; it is created from the spec line.
    Create,
    /// The collection exists and is empty; it is replaced with the same options and indexes.
    ReplaceEmpty,
}

/// `POST …/import` query parameters.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ImportQuery {
    /// Target mode (default `create`).
    #[serde(default)]
    #[param(inline)]
    pub target: Option<ImportTargetName>,
    /// Documents without `_id` get a generated objectId (otherwise RGN-1001).
    #[serde(default)]
    pub generate_ids: bool,
    /// Skip the collection's validator (needs `restore` on `cluster`).
    #[serde(default)]
    pub skip_validation: bool,
}

/// The first line of a `create` import: the collection to create.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportSpecJson {
    /// Options (`ttl`, `ttl_reset_on_update`, `revisions`) as extended-JSON values.
    #[serde(default)]
    #[schema(value_type = Object)]
    pub options: BTreeMap<String, Box<RawValue>>,
    /// Optional validator.
    #[serde(default)]
    pub validator: Option<ValidatorJson>,
    /// Indexes, each a `CREATE INDEX` in the structured-AST JSON form naming the target.
    #[serde(default)]
    #[schema(value_type = Vec<Object>)]
    pub indexes: Vec<Box<RawValue>>,
}

/// `POST …/import` response.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ImportResponseJson {
    /// Documents imported.
    pub documents: u64,
    /// Bytes of the stored documents (`RDoc`).
    pub bytes: u64,
    /// Commit timestamp of the publish: every document is visible at it and above.
    pub visible_at: HlcJson,
}

fn invalid(msg: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidArgument, msg.into()).with_detail("field", "body")
}

/// The lines of a streamed body.
struct Lines {
    body: Body,
    buf: Vec<u8>,
    done: bool,
    /// 1-based number of the last line returned (error details).
    line: u64,
}

impl Lines {
    fn new(body: Body) -> Self {
        Self {
            body,
            buf: Vec::new(),
            done: false,
            line: 0,
        }
    }

    /// The next non-blank line, `None` at the end of the body.
    async fn next(&mut self) -> Result<Option<Vec<u8>>, Error> {
        loop {
            if let Some(pos) = self.buf.iter().position(|b| *b == b'\n') {
                let mut line: Vec<u8> = self.buf.drain(..=pos).collect();
                line.pop();
                self.line += 1;
                if line.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                return Ok(Some(line));
            }
            if self.done {
                if self.buf.iter().all(u8::is_ascii_whitespace) {
                    return Ok(None);
                }
                self.line += 1;
                return Ok(Some(std::mem::take(&mut self.buf)));
            }
            if self.buf.len() > MAX_LINE_BYTES {
                return Err(invalid(format!(
                    "line {} is longer than {MAX_LINE_BYTES} bytes",
                    self.line + 1
                )));
            }
            let frame =
                std::future::poll_fn(|cx| std::pin::Pin::new(&mut self.body).poll_frame(cx)).await;
            match frame {
                None => self.done = true,
                Some(Err(e)) => {
                    return Err(Error::new(
                        ErrorCode::Cancelled,
                        format!("the upload was interrupted: {e}"),
                    ));
                }
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        self.buf.extend_from_slice(&data);
                    }
                }
            }
        }
    }

    fn document(&self, line: &[u8]) -> Result<Document, Error> {
        let text = std::str::from_utf8(line).map_err(|_| invalid("a line is not UTF-8"))?;
        parse_document(text).map_err(|e| Error::from(e).with_detail("line", self.line.to_string()))
    }
}

fn mode_from_spec(line: &[u8]) -> Result<ImportMode, Error> {
    let spec: ImportSpecJson = serde_json::from_slice(line)
        .map_err(|e| invalid(format!("the first line is not a collection spec: {e}")))?;
    Ok(ImportMode::Create {
        options: options_in(&spec.options)?,
        validator: spec.validator.as_ref().map(validator_in),
        indexes: spec
            .indexes
            .iter()
            .map(|raw| create_index_from_json(raw.get()))
            .collect::<Result<_, _>>()?,
    })
}

/// Imports a stream of documents all at once (`ImportService.Import`, FR-BLK-002): nothing is
/// visible until the end, then every document at one commit timestamp; any error leaves
/// nothing behind.
#[utoipa::path(
    post,
    path = "/api/v1/databases/{db}/collections/{coll}/import",
    tag = "documents",
    operation_id = "importDocuments",
    params(
        ("db" = String, Path, description = "Database."),
        ("coll" = String, Path, description = "Collection."),
        ImportQuery
    ),
    request_body(
        content = String,
        content_type = "application/x-ndjson",
        description = "For `create`: the collection spec (`ImportSpecJson`) as the first line; then one extended-JSON document per line."
    ),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "What became visible, and when.", body = ImportResponseJson))
)]
async fn import_documents(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams((db, coll)): PathParams<(String, String)>,
    QueryParams(q): QueryParams<ImportQuery>,
    headers: HeaderMap,
    body: Body,
) -> Result<Reply<ImportResponseJson>, ApiError> {
    let data = gate::data(&state, &ctx)?;
    let target = q.target.unwrap_or(ImportTargetName::Create);
    // Privileges first, as the gate checks them before the body is read on other endpoints.
    data.import
        .authorize(
            &ctx,
            &db,
            &coll,
            target == ImportTargetName::ReplaceEmpty,
            q.skip_validation,
        )
        .await
        .map_err(ApiError::on(&ctx))?;
    let ndjson = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/x-ndjson"));
    if !ndjson {
        return Err(ApiError::on(&ctx)(
            invalid("expected a `Content-Type: application/x-ndjson` body")
                .with_detail("body", "content-type"),
        ));
    }
    let mut lines = Lines::new(body);
    let mode = match target {
        ImportTargetName::Create => {
            let first = lines
                .next()
                .await
                .and_then(|l| l.ok_or_else(|| invalid("expected the collection spec line")))
                .map_err(ApiError::on(&ctx))?;
            mode_from_spec(&first).map_err(ApiError::on(&ctx))?
        }
        ImportTargetName::ReplaceEmpty => ImportMode::ReplaceEmpty,
    };
    let header = ImportHeader {
        database: db,
        collection: coll,
        mode,
        generate_ids: q.generate_ids,
        skip_validation: q.skip_validation,
    };
    let (tx, rx) = import_channel();
    // Parses the body into batches as it arrives; an error item undoes the import, the end of
    // the body (the channel closing) publishes it.
    let pump = async move {
        let mut batch = Vec::with_capacity(BATCH_DOCS);
        loop {
            let item = match lines.next().await {
                Ok(Some(line)) => match lines.document(&line) {
                    Ok(doc) => {
                        batch.push(doc);
                        if batch.len() < BATCH_DOCS {
                            continue;
                        }
                        Ok(std::mem::take(&mut batch))
                    }
                    Err(e) => Err(e),
                },
                Ok(None) => {
                    if !batch.is_empty() {
                        let _ = tx.send(Ok(std::mem::take(&mut batch))).await;
                    }
                    break;
                }
                Err(e) => Err(e),
            };
            let failed = item.is_err();
            if tx.send(item).await.is_err() || failed {
                break;
            }
        }
    };
    let ((), summary) = tokio::join!(pump, data.import.import(&ctx, header, rx));
    let s = summary.map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        ImportResponseJson {
            documents: s.documents,
            bytes: s.bytes,
            visible_at: HlcJson {
                wall_ns: s.visible_at_wall_ns.to_string(),
                logical: s.visible_at_logical,
            },
        },
        &ctx,
    ))
}
