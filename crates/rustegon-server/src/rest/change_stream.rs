// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! REST adapter of the data subscriptions and the JSON form of change events (protocol.md §4
//! "Change streams over REST and WebSocket"; FR-CDC-001…005; PD-355):
//! - `GET /subscriptions` → `{subscriptions}` (`ListSubscriptions`);
//! - `POST /subscriptions` → `{subscription}` (`CreateSubscription`);
//! - `DELETE /subscriptions/{name}` → `{deleted}` (`DeleteSubscription`).
//!
//! Watching goes through the WebSocket (`ws.rs`), consuming with acknowledgements through
//! gRPC only (PD-355). The handlers call the same [`ChangeStreamService`] as gRPC, so
//! privileges and errors are identical.
//!
//! [`ChangeStreamService`]: crate::services::change_stream::ChangeStreamService

use axum::extract::State;
use rustegon_cdc::{
    ChangeEvent, Position, Scope,
    subscription::{Mode, SubscriptionRecord},
};
use rustegon_common::Error;
use rustegon_mvcc::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    ApiError, Ctx, JsonBody, Reply, RestState,
    backup::HlcJson,
    extract::PathParams,
    gate,
    wire::{document_out, token_in, token_out, value_out},
};
use crate::services::change_stream::{scope_of, subscription_spec};

/// Routes of this module.
pub(super) fn routes() -> OpenApiRouter<RestState> {
    OpenApiRouter::new()
        .routes(routes!(list_subscriptions, create_subscription))
        .routes(routes!(delete_subscription))
}

pub(super) fn hlc_out(ts: Timestamp) -> HlcJson {
    HlcJson {
        wall_ns: ts.wall.to_string(),
        logical: ts.logical,
    }
}

/// A resume token from its base64url text; empty or absent = none.
///
/// # Errors
/// RGN-1001 (detail `field` = `field`) for text that is not a token.
pub(super) fn resume_token_in(text: Option<&str>, field: &str) -> Result<Option<Position>, Error> {
    match text {
        None | Some("") => Ok(None),
        Some(t) => token_in(t)
            .and_then(|bytes| Position::decode(&bytes))
            .map(Some)
            .map_err(|e| e.with_detail("field", field)),
    }
}

/// What an `update` changed.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateDescriptionJson {
    /// The fields set, with their new values (extended JSON).
    #[schema(value_type = Object)]
    pub updated: Box<RawValue>,
    /// The paths removed.
    pub removed: Vec<String>,
}

/// A change event (data-model.md §9), the JSON form of `rustegon.v1.ChangeEvent`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChangeEventJson {
    /// `insert`, `update` or `delete`.
    pub op: String,
    /// Database.
    pub database: String,
    /// Collection.
    pub collection: String,
    /// The document's `_id` (extended JSON value).
    #[schema(value_type = Object)]
    pub key: Box<RawValue>,
    /// Commit timestamp of the change.
    pub commit_ts: HlcJson,
    /// `update` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_description: Option<UpdateDescriptionJson>,
    /// The document after the change, when asked for (extended JSON).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub full_document: Option<Box<RawValue>>,
    /// The document before the change, when asked for (extended JSON).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub full_document_before_change: Option<Box<RawValue>>,
    /// `user` or `ttl`.
    pub reason: String,
    /// Resumes after this event (base64url).
    pub resume_token: String,
}

/// A change event as JSON, with the requested images.
pub(super) fn event_out(
    e: &ChangeEvent,
    full: bool,
    before: bool,
) -> Result<ChangeEventJson, Error> {
    let image = |want: bool, d: Option<&rustegon_doc::Document>| match d {
        Some(d) if want => document_out(d).map(Some),
        _ => Ok(None),
    };
    Ok(ChangeEventJson {
        op: e.op.as_str().to_owned(),
        database: e.db.clone(),
        collection: e.coll.clone(),
        key: value_out(&e.id)?,
        commit_ts: hlc_out(e.commit_ts),
        update_description: e
            .update
            .as_ref()
            .map(|u| -> Result<_, Error> {
                Ok(UpdateDescriptionJson {
                    updated: document_out(&u.updated)?,
                    removed: u.removed.clone(),
                })
            })
            .transpose()?,
        full_document: image(full, e.full_document.as_ref())?,
        full_document_before_change: image(before, e.before.as_ref())?,
        reason: e.reason.as_str().to_owned(),
        resume_token: token_out(&e.position().encode()),
    })
}

/// How a subscription hands out its batches.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionModeName {
    /// One worker at a time, total order.
    #[default]
    Single,
    /// Several workers, order kept per document (hash partitions).
    Concurrent,
}

/// `POST /subscriptions` body.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateSubscriptionRequest {
    /// Subscription name (unique).
    pub name: String,
    /// Database of the scope; absent: the whole cluster.
    #[serde(default)]
    pub database: Option<String>,
    /// Collection of the scope; absent: the whole database.
    #[serde(default)]
    pub collection: Option<String>,
    /// RGQL predicate over the event document.
    #[serde(default)]
    pub filter: Option<String>,
    /// Deliver the document after the change.
    #[serde(default)]
    pub full_document: bool,
    /// Deliver the document before the change.
    #[serde(default)]
    pub full_document_before_change: bool,
    /// Delivery mode (default `single`).
    #[serde(default)]
    pub mode: SubscriptionModeName,
    /// Partitions of a `concurrent` subscription (default 8, at most 256).
    #[serde(default)]
    pub partitions: u32,
    /// Milliseconds before an unacknowledged batch is delivered again (default 60000).
    #[serde(default)]
    pub ack_timeout_ms: u32,
    /// Events per batch (default and maximum 4096).
    #[serde(default)]
    pub batch_max: u32,
    /// Resume token to start after (base64url); absent: from now.
    #[serde(default)]
    pub start_from: Option<String>,
}

/// The acknowledged position of one partition of a subscription.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FrontierJson {
    /// Every change at or below this timestamp was acknowledged (up to the token's key at it).
    pub timestamp: HlcJson,
    /// The position as a resume token (base64url).
    pub resume_token: String,
}

/// A subscription and its acknowledged positions.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionJson {
    /// Name.
    pub name: String,
    /// Database of the scope; absent: the whole cluster.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    /// Collection of the scope; absent: the whole database.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection: Option<String>,
    /// RGQL predicate over the event document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    /// Delivers the document after the change.
    pub full_document: bool,
    /// Delivers the document before the change.
    pub full_document_before_change: bool,
    /// Delivery mode.
    pub mode: SubscriptionModeName,
    /// Partitions (1 for `single`).
    pub partitions: u32,
    /// Milliseconds before an unacknowledged batch is delivered again.
    pub ack_timeout_ms: u64,
    /// Events per batch.
    pub batch_max: u64,
    /// One acknowledged position per partition; the oldest bounds the backlog.
    pub frontiers: Vec<FrontierJson>,
    /// Creation time (Unix milliseconds).
    pub created_at_unix_ms: i64,
}

fn subscription_out(r: &SubscriptionRecord) -> SubscriptionJson {
    let s = &r.spec;
    let (database, collection) = match &s.scope {
        Scope::Cluster => (None, None),
        Scope::Database(d) => (Some(d.clone()), None),
        Scope::Collection(d, c) => (Some(d.clone()), Some(c.clone())),
    };
    let (mode, partitions) = match s.mode {
        Mode::Single => (SubscriptionModeName::Single, 1),
        Mode::Concurrent { partitions } => (SubscriptionModeName::Concurrent, partitions),
    };
    SubscriptionJson {
        name: s.name.clone(),
        database,
        collection,
        filter: s.filter.clone(),
        full_document: s.full_document,
        full_document_before_change: s.before,
        mode,
        partitions: u32::from(partitions),
        ack_timeout_ms: u64::try_from(s.ack_timeout.as_millis()).unwrap_or(u64::MAX),
        batch_max: s.batch_max as u64,
        frontiers: r
            .frontiers
            .iter()
            .map(|p| FrontierJson {
                timestamp: hlc_out(p.ts),
                resume_token: token_out(&p.encode()),
            })
            .collect(),
        created_at_unix_ms: r.created_at_ms,
    }
}

/// `GET /subscriptions` response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SubscriptionsResponse {
    /// The subscriptions whose scope the caller can see, in name order.
    pub subscriptions: Vec<SubscriptionJson>,
}

/// `POST /subscriptions` response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SubscriptionResponse {
    /// The subscription created.
    pub subscription: SubscriptionJson,
}

/// `DELETE /subscriptions/{name}` response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DeleteSubscriptionResponse {
    /// The subscription existed and was deleted.
    pub deleted: bool,
}

/// Lists the data subscriptions (`ChangeStreamService.ListSubscriptions`).
#[utoipa::path(
    get,
    path = "/api/v1/subscriptions",
    tag = "changeStreams",
    operation_id = "listSubscriptions",
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The subscriptions whose scope the caller can see.", body = SubscriptionsResponse))
)]
async fn list_subscriptions(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
) -> Result<Reply<SubscriptionsResponse>, ApiError> {
    let data = gate::data(&state, &ctx)?;
    let list = data
        .change_stream
        .list_subscriptions(&ctx)
        .await
        .map_err(ApiError::on(&ctx))?;
    let out = SubscriptionsResponse {
        subscriptions: list.iter().map(subscription_out).collect(),
    };
    Ok(Reply::passthrough(out, &ctx))
}

/// Creates a data subscription (`ChangeStreamService.CreateSubscription`).
#[utoipa::path(
    post,
    path = "/api/v1/subscriptions",
    tag = "changeStreams",
    operation_id = "createSubscription",
    request_body = CreateSubscriptionRequest,
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The subscription, with its starting positions.", body = SubscriptionResponse))
)]
async fn create_subscription(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    JsonBody(body): JsonBody<CreateSubscriptionRequest>,
) -> Result<Reply<SubscriptionResponse>, ApiError> {
    let data = gate::data(&state, &ctx)?;
    let out = async {
        let spec = subscription_spec(
            body.name,
            scope_of(
                body.database.unwrap_or_default(),
                body.collection.unwrap_or_default(),
            )?,
            body.filter.filter(|f| !f.is_empty()),
            body.full_document,
            body.full_document_before_change,
            body.mode == SubscriptionModeName::Concurrent,
            body.partitions,
            body.ack_timeout_ms,
            body.batch_max,
        )?;
        let start = resume_token_in(body.start_from.as_deref(), "startFrom")?;
        let record = data
            .change_stream
            .create_subscription(&ctx, spec, start)
            .await?;
        Ok::<_, Error>(SubscriptionResponse {
            subscription: subscription_out(&record),
        })
    }
    .await
    .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(out, &ctx))
}

/// Deletes a data subscription (`ChangeStreamService.DeleteSubscription`).
#[utoipa::path(
    delete,
    path = "/api/v1/subscriptions/{name}",
    tag = "changeStreams",
    operation_id = "deleteSubscription",
    params(("name" = String, Path, description = "Subscription name.")),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "Deleted; an unknown name is RGN-1030.", body = DeleteSubscriptionResponse))
)]
async fn delete_subscription(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams(name): PathParams<String>,
) -> Result<Reply<DeleteSubscriptionResponse>, ApiError> {
    let data = gate::data(&state, &ctx)?;
    let deleted = data
        .change_stream
        .delete_subscription(&ctx, &name)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        DeleteSubscriptionResponse { deleted },
        &ctx,
    ))
}
