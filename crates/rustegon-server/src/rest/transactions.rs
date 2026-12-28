// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! REST adapter of [`crate::services::TransactionService`] (protocol.md §4 "txns"; FR-API-002,
//! FR-TXN-001/006, PD-049, PD-053, PD-055).
//!
//! `POST /transactions` begins a transaction; the statements of the transaction are ordinary
//! document and query requests carrying its id in the `rgn-txn-id` header (or the query
//! body's `txnId`); `…/commit`, `…/rollback`, `…/heartbeat` and `GET /transactions/{id}`
//! (status) end, keep alive and inspect it. A transaction belongs to the principal that began
//! it on either channel, so one begun over gRPC can be committed over REST.

use axum::extract::State;
use rustegon_engine::{Isolation, format_txn_id};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    ApiError, Ctx, JsonBody, Reply, RestState,
    backup::HlcJson,
    extract::PathParams,
    gate,
    wire::{
        Consistency, IsolationName, PriorityName, WriteConcernName, alias_write_concern,
        consistency_in, isolation_in, millis, priority_in,
    },
};
use crate::services::{BeginInput, TxnState, txn_age_ms};

/// Routes of this module.
pub(super) fn routes() -> OpenApiRouter<RestState> {
    OpenApiRouter::new()
        .routes(routes!(begin, list))
        .routes(routes!(status))
        .routes(routes!(commit))
        .routes(routes!(rollback))
        .routes(routes!(heartbeat))
        .routes(routes!(kill))
}

/// `POST /transactions` body (every field optional: `{}` begins a default transaction).
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BeginRequest {
    /// Isolation (default serializable).
    #[serde(default)]
    pub isolation: Option<IsolationName>,
    /// Read-only transaction.
    #[serde(default)]
    pub read_only: bool,
    /// Priority (default normal).
    #[serde(default)]
    pub priority: Option<PriorityName>,
    /// Read consistency (`follower` / `bounded_staleness` only for read-only transactions).
    #[serde(default)]
    pub consistency: Option<Consistency>,
    /// Idle timeout in milliseconds (can only shorten `txn.liveness_timeout`).
    #[serde(default)]
    pub idle_timeout_ms: Option<u32>,
    /// Write concern at commit.
    #[serde(default)]
    pub write_concern: Option<WriteConcernName>,
    /// Name shown when transactions are listed (at most 128 bytes).
    #[serde(default)]
    pub label: Option<String>,
}

/// `POST /transactions` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BeginResponse {
    /// Transaction id (canonical lowercase UUID text); send it as `rgn-txn-id`.
    pub txn_id: String,
    /// Send a heartbeat at this interval while idle (milliseconds).
    pub heartbeat_interval_ms: u64,
}

/// Transaction state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TransactionState {
    /// Open.
    Active,
    /// Commit outcome being decided (RGN-2006).
    Committing,
    /// Committed.
    Committed,
    /// Rolled back or aborted.
    Aborted,
}

/// `GET /transactions/{id}` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StatusResponse {
    /// State.
    pub state: TransactionState,
    /// RGN-2002 reason when aborted (`rollback`, `conflict`, `timeout_pushed`, `killed`, …).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abort_reason: Option<String>,
}

/// Empty success body of commit and rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Empty {}

/// `POST /transactions/{id}/heartbeat` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HeartbeatResponse {
    /// Time until the transaction expires without another call (milliseconds).
    pub expires_in_ms: u64,
}

/// An open transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TransactionInfo {
    /// Transaction id.
    pub txn_id: String,
    /// Label given when it began.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Principal that began it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Node that began it and holds it.
    pub node_id: u64,
    /// Isolation level.
    pub isolation: IsolationName,
    /// `active`, or `committing` once its commit started.
    pub state: TransactionState,
    /// Start, milliseconds since the Unix epoch.
    pub start_unix_ms: i64,
    /// Milliseconds since the start.
    pub duration_ms: u64,
    /// Read timestamp.
    pub read_ts: HlcJson,
    /// Provisional commit timestamp.
    pub write_ts: HlcJson,
    /// Distinct keys written.
    pub keys_written: u64,
    /// Distinct ranges written to.
    pub ranges: u32,
    /// Transaction whose lock it waits for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_on: Option<String>,
}

/// `GET /transactions` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TransactionList {
    /// Open transactions, oldest first.
    pub transactions: Vec<TransactionInfo>,
    /// Nodes that did not answer: their transactions are missing.
    pub unreachable_nodes: Vec<u64>,
}

/// `POST /transactions/{id}/kill` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct KillTransactionResponse {
    /// False when its commit had started or it had ended: nothing was done.
    pub killed: bool,
}

/// Lists the open transactions of every node: the caller's, or everyone's with `txn_kill` on
/// `cluster` (`TransactionService.List`).
#[utoipa::path(
    get,
    path = "/api/v1/transactions",
    tag = "transactions",
    operation_id = "listTransactions",
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The open transactions.", body = TransactionList))
)]
async fn list(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
) -> Result<Reply<TransactionList>, ApiError> {
    let data = gate::data(&state, &ctx)?;
    let listing = data
        .transaction
        .list(&ctx)
        .await
        .map_err(ApiError::on(&ctx))?;
    let now = state.services.deps().clock.wall();
    let hlc = |t: rustegon_mvcc::Timestamp| HlcJson {
        wall_ns: t.wall.to_string(),
        logical: t.logical,
    };
    let transactions = listing
        .transactions
        .into_iter()
        .map(|(node_id, t)| TransactionInfo {
            txn_id: format_txn_id(&t.id),
            node_id,
            isolation: match t.isolation {
                Isolation::Serializable => IsolationName::Serializable,
                Isolation::Snapshot => IsolationName::Snapshot,
                Isolation::ReadCommitted => IsolationName::ReadCommitted,
            },
            state: if t.committing {
                TransactionState::Committing
            } else {
                TransactionState::Active
            },
            start_unix_ms: i64::try_from(t.start_ts.wall / 1_000_000).unwrap_or(i64::MAX),
            duration_ms: txn_age_ms(&t, now),
            read_ts: hlc(t.read_ts),
            write_ts: hlc(t.write_ts),
            keys_written: t.keys_written,
            ranges: t.ranges,
            waiting_on: t.waiting_on.as_ref().map(format_txn_id),
            label: t.label,
            user: t.user,
        })
        .collect();
    Ok(Reply::passthrough(
        TransactionList {
            transactions,
            unreachable_nodes: listing.unreachable,
        },
        &ctx,
    ))
}

/// Kills an open transaction and releases its locks (`TransactionService.Kill`).
#[utoipa::path(
    post,
    path = "/api/v1/transactions/{txn_id}/kill",
    tag = "transactions",
    operation_id = "killTransaction",
    params(("txn_id" = String, Path, description = "Transaction id.")),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "Whether it was killed.", body = KillTransactionResponse))
)]
async fn kill(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams(txn_id): PathParams<String>,
) -> Result<Reply<KillTransactionResponse>, ApiError> {
    let data = gate::data(&state, &ctx)?;
    let killed = data
        .transaction
        .kill(&ctx, &txn_id)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(KillTransactionResponse { killed }, &ctx))
}

/// Begins an interactive transaction (`TransactionService.Begin`).
#[utoipa::path(
    post,
    path = "/api/v1/transactions",
    tag = "transactions",
    operation_id = "beginTransaction",
    request_body = BeginRequest,
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The transaction began.", body = BeginResponse))
)]
async fn begin(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    JsonBody(body): JsonBody<BeginRequest>,
) -> Result<Reply<BeginResponse>, ApiError> {
    let data = gate::data(&state, &ctx)?;
    let write_concern = alias_write_concern(body.consistency.as_ref(), body.write_concern);
    let input = BeginInput {
        isolation: isolation_in(body.isolation),
        read_only: body.read_only,
        priority: priority_in(body.priority),
        consistency: consistency_in(body.consistency).map_err(ApiError::on(&ctx))?,
        idle_timeout: body
            .idle_timeout_ms
            .map(|ms| std::time::Duration::from_millis(u64::from(ms))),
        write_concern,
        label: body.label,
    };
    let out = data
        .transaction
        .begin(&ctx, input)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        BeginResponse {
            txn_id: out.txn_id,
            heartbeat_interval_ms: millis(out.heartbeat_interval),
        },
        &ctx,
    ))
}

/// The state of a transaction (`TransactionService.Status`).
#[utoipa::path(
    get,
    path = "/api/v1/transactions/{txn_id}",
    tag = "transactions",
    operation_id = "getTransactionStatus",
    params(("txn_id" = String, Path, description = "Transaction id.")),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The state.", body = StatusResponse))
)]
async fn status(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams(txn_id): PathParams<String>,
) -> Result<Reply<StatusResponse>, ApiError> {
    let data = gate::data(&state, &ctx)?;
    let s = data
        .transaction
        .status(&ctx, &txn_id)
        .await
        .map_err(ApiError::on(&ctx))?;
    let (state, abort_reason) = match s {
        TxnState::Active => (TransactionState::Active, None),
        TxnState::Committing => (TransactionState::Committing, None),
        TxnState::Committed => (TransactionState::Committed, None),
        TxnState::Aborted { reason } => (TransactionState::Aborted, Some(reason)),
    };
    Ok(Reply::passthrough(
        StatusResponse {
            state,
            abort_reason,
        },
        &ctx,
    ))
}

/// Commits a transaction; idempotent by id (`TransactionService.Commit`).
#[utoipa::path(
    post,
    path = "/api/v1/transactions/{txn_id}/commit",
    tag = "transactions",
    operation_id = "commitTransaction",
    params(("txn_id" = String, Path, description = "Transaction id.")),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "Committed.", body = Empty))
)]
async fn commit(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams(txn_id): PathParams<String>,
) -> Result<Reply<Empty>, ApiError> {
    let data = gate::data(&state, &ctx)?;
    data.transaction
        .commit(&ctx, &txn_id)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(Empty {}, &ctx))
}

/// Rolls a transaction back (`TransactionService.Rollback`).
#[utoipa::path(
    post,
    path = "/api/v1/transactions/{txn_id}/rollback",
    tag = "transactions",
    operation_id = "rollbackTransaction",
    params(("txn_id" = String, Path, description = "Transaction id.")),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "Rolled back.", body = Empty))
)]
async fn rollback(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams(txn_id): PathParams<String>,
) -> Result<Reply<Empty>, ApiError> {
    let data = gate::data(&state, &ctx)?;
    data.transaction
        .rollback(&ctx, &txn_id)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(Empty {}, &ctx))
}

/// Keeps an idle transaction alive (`TransactionService.Heartbeat`).
#[utoipa::path(
    post,
    path = "/api/v1/transactions/{txn_id}/heartbeat",
    tag = "transactions",
    operation_id = "heartbeatTransaction",
    params(("txn_id" = String, Path, description = "Transaction id.")),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The transaction is alive.", body = HeartbeatResponse))
)]
async fn heartbeat(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams(txn_id): PathParams<String>,
) -> Result<Reply<HeartbeatResponse>, ApiError> {
    let data = gate::data(&state, &ctx)?;
    let expires = data
        .transaction
        .heartbeat(&ctx, &txn_id)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        HeartbeatResponse {
            expires_in_ms: millis(expires),
        },
        &ctx,
    ))
}
