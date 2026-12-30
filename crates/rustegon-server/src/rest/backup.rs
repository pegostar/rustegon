// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! REST adapter of [`crate::services::BackupService`] (protocol.md §4 "backup"; FR-BKP-001/003/
//! 004/006, PD-062, PD-077): backups at a destination and local snapshots.
//!
//! The streaming RPCs `Dump` and `LogicalRestore` have no REST form (PD-077): a dump is a set of
//! files of any size, which the CLI writes to disk over gRPC. REST has instead the dumps the server
//! writes to and restores from a destination (`/dumps`, PD-226: the GUI's backup and restore of
//! one database), under the access rules of `Dump`/`LogicalRestore`. The whole-node restore
//! from a backup is online (`POST /backups/{id}/restore`, `GET /restore-status`, ADR-037);
//! snapshot, point-in-time and new-data-directory restores are offline CLI operations and have
//! no endpoint (PD-062); `POST /restores` of protocol.md §4 is the M13b cluster restore.
//!
//! HLC wall times are nanoseconds since the epoch, beyond the integers a JavaScript number holds
//! exactly, so they travel as decimal strings (`wallNs`).

use axum::{
    body::Body,
    extract::State,
    http::{HeaderMap, header},
};
use http_body::Body as _;
use rustegon_backup::{AnyManifest, Consistency, HlcTimestamp, Manifest};
use rustegon_common::{Error, ErrorCode};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    ApiError, Ctx, ErrorBody, ErrorInfo, JsonBody, Reply, RestState,
    extract::{PathParams, QueryParams},
    wire::{WarningJson, unix_ms, warnings_out},
};
use crate::services::backup::{
    DumpScope, LogicalRestoreOptions, RestoreOutcome, SnapshotInfo, StoredDump, rfc3339_unix_ms,
};
use crate::services::backup::{LogicalRestoreSummary, upload_channel};

/// Routes of this module.
pub(super) fn routes() -> OpenApiRouter<RestState> {
    OpenApiRouter::new()
        .routes(routes!(list_backups, create_backup))
        .routes(routes!(get_backup))
        .routes(routes!(verify_backup))
        .routes(routes!(restore_backup))
        .routes(routes!(restore_status))
        .routes(routes!(start_cluster_backup))
        .routes(routes!(get_backup_job))
        .routes(routes!(start_cluster_restore))
        .routes(routes!(list_backup_schedules, create_backup_schedule))
        .routes(routes!(delete_backup_schedule))
        .routes(routes!(list_snapshots, create_snapshot))
        .routes(routes!(delete_snapshot))
        .routes(routes!(list_dumps, create_dump))
        .routes(routes!(restore_dump))
        .routes(routes!(restore_dump_file))
}

// ---------------------------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------------------------

/// An HLC timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HlcJson {
    /// Physical component: nanoseconds since the Unix epoch, as a decimal string.
    pub wall_ns: String,
    /// Logical component.
    pub logical: u32,
}

fn hlc_out(t: HlcTimestamp) -> HlcJson {
    HlcJson {
        wall_ns: t.wall.to_string(),
        logical: t.logical,
    }
}

/// The consistency point of a backup or snapshot (PD-063).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ConsistencyJson {
    /// Consistency timestamp T.
    pub timestamp: HlcJson,
    /// Last applied Raft log index in the image.
    pub applied_index: u64,
    /// Term of `appliedIndex`.
    pub applied_term: u64,
    /// Every storage write with a sequence number up to this one is in the image.
    pub storage_seqno: u64,
}

fn consistency_out(c: &Consistency) -> ConsistencyJson {
    ConsistencyJson {
        timestamp: hlc_out(c.timestamp),
        applied_index: c.applied_index,
        applied_term: c.applied_term,
        storage_seqno: c.storage_seqno,
    }
}

/// Encryption scope of a backup (PD-064).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BackupEncryptionName {
    /// Plaintext backup of a plaintext store.
    Plaintext,
    /// Files encrypted as in the store; the DEK registry is wrapped by `kekId`.
    Kek,
}

/// Summary of one complete backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BackupJson {
    /// Backup id.
    pub backup_id: String,
    /// Manifest format version.
    pub format_version: u32,
    /// Creation time (Unix ms).
    pub created_at_unix_ms: i64,
    /// Consistency point.
    pub consistency: ConsistencyJson,
    /// Cluster id of the source.
    pub source_cluster_id: String,
    /// Node id of the source.
    pub source_node_id: String,
    /// Version of the server that took the backup.
    pub source_server_version: String,
    /// Encryption scope.
    pub encryption: BackupEncryptionName,
    /// KEK needed to restore (`kek` encryption only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kek_id: Option<String>,
    /// Number of files.
    pub file_count: u64,
    /// Total size of the files (bytes).
    pub total_bytes: u64,
    /// `node` (a whole node) or `cluster` (databases of a cluster, PD-761).
    pub kind: String,
    /// Cluster backups: `full` or `incremental`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<String>,
    /// Cluster incremental backups: the backup it continues.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_backup_id: Option<String>,
    /// Cluster backups: the databases it holds.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub databases: Vec<String>,
}

fn backup_out(m: &Manifest) -> BackupJson {
    any_backup_out(&AnyManifest::Node(m.clone()))
}

fn any_backup_out(m: &AnyManifest) -> BackupJson {
    let kek_id = m.kek_id().map(str::to_owned);
    let encryption = if kek_id.is_some() {
        BackupEncryptionName::Kek
    } else {
        BackupEncryptionName::Plaintext
    };
    let chain = m.chain();
    let source = m.source();
    BackupJson {
        backup_id: m.backup_id().to_owned(),
        format_version: m.format_version(),
        created_at_unix_ms: rfc3339_unix_ms(m.created_at()),
        consistency: consistency_out(&m.consistency()),
        source_cluster_id: source.cluster_id.clone(),
        source_node_id: source.node_id.clone(),
        source_server_version: source.server_version.clone(),
        encryption,
        kek_id,
        file_count: m.files().len() as u64,
        total_bytes: m.total_bytes(),
        kind: m.kind().to_owned(),
        chain: chain.map(|(c, _)| c.to_owned()),
        previous_backup_id: chain.and_then(|(_, p)| p).map(str::to_owned),
        databases: m.database_names(),
    }
}

/// One file of a backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct BackupFileJson {
    /// Path relative to the backup directory.
    pub path: String,
    /// Size in bytes.
    pub size: u64,
    /// BLAKE3 hash (64 lowercase hex digits).
    pub blake3: String,
}

/// A complete backup whose manifest cannot be used.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UnreadableBackupJson {
    /// Backup id.
    pub backup_id: String,
    /// Why (the error body of protocol.md §7).
    pub error: ErrorInfo,
}

/// Query parameters naming a destination.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct DestinationQuery {
    /// Destination: absolute path on the server, `file://…` or `s3://…` URL.
    pub destination: String,
}

/// `GET /backups` response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct BackupList {
    /// Complete backups, oldest first.
    pub backups: Vec<BackupJson>,
    /// Complete backups whose manifest cannot be used.
    pub unreadable: Vec<UnreadableBackupJson>,
}

/// `POST /backups` body.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateBackupRequest {
    /// Destination: absolute path on the server, `file://…` or `s3://…` URL.
    pub destination: String,
}

/// `POST /backups` response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateBackupResponse {
    /// The written backup.
    pub backup: BackupJson,
    /// Non-fatal conditions.
    pub warnings: Vec<WarningJson>,
}

/// `GET /backups/{backup_id}` response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct BackupResponse {
    /// The backup.
    pub backup: BackupJson,
    /// Its files, sorted by path.
    pub files: Vec<BackupFileJson>,
}

/// `POST /backups/{backup_id}/verify` body.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifyBackupRequest {
    /// Destination of the backup.
    pub destination: String,
    /// Also read every file and compare its BLAKE3 hash.
    #[serde(default)]
    pub deep: bool,
}

/// `POST /backups/{backup_id}/verify` response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VerifyBackupResponse {
    /// The verified backup.
    pub backup: BackupJson,
    /// Files checked.
    pub files_checked: u64,
    /// Bytes read and hashed (0 for a shallow verification).
    pub bytes_hashed: u64,
}

/// `POST /backups/{backup_id}/restore` body.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RestoreBackupRequest {
    /// Destination of the backup.
    pub destination: String,
}

/// `POST /backups/{backup_id}/restore` response: the restore is scheduled and the node stops
/// serving right after it.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RestoreBackupResponse {
    /// The verified backup that will be restored.
    pub backup: BackupJson,
}

/// How the last online restore ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RestoreStateJson {
    /// This node never ran an online restore.
    None,
    /// Restored; the node serves the backup.
    Completed,
    /// Failed before its swap; the node serves its previous store, unchanged.
    Failed,
}

/// `GET /restore-status` response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RestoreStatusResponse {
    /// Outcome of the last online restore.
    pub state: RestoreStateJson,
    /// The restored (or failed) backup; absent for `none`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_id: Option<String>,
    /// When the restore ended (Unix ms); absent for `none`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<i64>,
    /// Why it failed (`failed` only; the error body of protocol.md §7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorInfo>,
    /// Directory name, in the data directory, of the store the restore replaced (`completed`
    /// only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_store: Option<String>,
}

/// A local snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotJson {
    /// Name.
    pub name: String,
    /// Creation time (Unix ms).
    pub created_at_unix_ms: i64,
    /// Consistency point.
    pub consistency: ConsistencyJson,
    /// Number of files.
    pub file_count: u64,
    /// Total size of the files (bytes, shared with the store through hard links).
    pub total_bytes: u64,
}

fn snapshot_out(s: &SnapshotInfo) -> SnapshotJson {
    SnapshotJson {
        name: s.name.clone(),
        created_at_unix_ms: unix_ms(s.created_at),
        consistency: consistency_out(&s.consistency),
        file_count: s.file_count,
        total_bytes: s.total_bytes,
    }
}

/// `GET /snapshots` response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SnapshotList {
    /// Snapshots by name.
    pub snapshots: Vec<SnapshotJson>,
}

/// `POST /snapshots` body.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateSnapshotRequest {
    /// Name: 1 to 64 characters `[A-Za-z0-9._-]`, not starting with `.`.
    pub name: String,
}

/// `{snapshot}` response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SnapshotResponse {
    /// The snapshot.
    pub snapshot: SnapshotJson,
}

/// `DELETE /snapshots/{name}` response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DeleteSnapshotResponse {
    /// False when no snapshot of that name existed.
    pub deleted: bool,
}

// ---------------------------------------------------------------------------------------------
// Backups
// ---------------------------------------------------------------------------------------------

/// The complete backups at a destination (`BackupService.ListBackups`; `backup`).
#[utoipa::path(
    get,
    path = "/api/v1/backups",
    tag = "backup",
    operation_id = "listBackups",
    params(DestinationQuery),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "Backups.", body = BackupList))
)]
async fn list_backups(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    QueryParams(q): QueryParams<DestinationQuery>,
) -> Result<Reply<BackupList>, ApiError> {
    let listing = state
        .services
        .backup()
        .list_backups(&ctx, &q.destination)
        .await
        .map_err(ApiError::on(&ctx))?;
    let trace = ctx.trace_id_hex();
    Ok(Reply::passthrough(
        BackupList {
            backups: listing.backups.iter().map(any_backup_out).collect(),
            unreadable: listing
                .unreadable
                .iter()
                .map(|(id, e)| UnreadableBackupJson {
                    backup_id: id.clone(),
                    error: ErrorBody::of(e, &trace).error,
                })
                .collect(),
        },
        &ctx,
    ))
}

/// Takes an online backup of the node (`BackupService.CreateBackup`; `backup`).
#[utoipa::path(
    post,
    path = "/api/v1/backups",
    tag = "backup",
    operation_id = "createBackup",
    request_body = CreateBackupRequest,
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The written backup.", body = CreateBackupResponse))
)]
async fn create_backup(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    JsonBody(body): JsonBody<CreateBackupRequest>,
) -> Result<Reply<CreateBackupResponse>, ApiError> {
    let created = state
        .services
        .backup()
        .create_backup(&ctx, &body.destination)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        CreateBackupResponse {
            backup: backup_out(&created.manifest),
            warnings: warnings_out(&created.warnings),
        },
        &ctx,
    ))
}

/// One complete backup (`BackupService.GetBackup`; `backup`).
#[utoipa::path(
    get,
    path = "/api/v1/backups/{backup_id}",
    tag = "backup",
    operation_id = "getBackup",
    params(("backup_id" = String, Path, description = "Backup id."), DestinationQuery),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The backup and its files.", body = BackupResponse))
)]
async fn get_backup(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams(backup_id): PathParams<String>,
    QueryParams(q): QueryParams<DestinationQuery>,
) -> Result<Reply<BackupResponse>, ApiError> {
    let manifest = state
        .services
        .backup()
        .get_backup(&ctx, &q.destination, &backup_id)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        BackupResponse {
            backup: any_backup_out(&manifest),
            files: manifest
                .files()
                .iter()
                .map(|f| BackupFileJson {
                    path: f.path.clone(),
                    size: f.size,
                    blake3: f.blake3.clone(),
                })
                .collect(),
        },
        &ctx,
    ))
}

/// Verifies a backup (`BackupService.VerifyBackup`; `backup`). A failed verification is
/// RGN-5002.
#[utoipa::path(
    post,
    path = "/api/v1/backups/{backup_id}/verify",
    tag = "backup",
    operation_id = "verifyBackup",
    params(("backup_id" = String, Path, description = "Backup id.")),
    request_body = VerifyBackupRequest,
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The verified backup.", body = VerifyBackupResponse))
)]
async fn verify_backup(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams(backup_id): PathParams<String>,
    JsonBody(body): JsonBody<VerifyBackupRequest>,
) -> Result<Reply<VerifyBackupResponse>, ApiError> {
    let report = state
        .services
        .backup()
        .verify_backup(&ctx, &body.destination, &backup_id, body.deep)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        VerifyBackupResponse {
            backup: any_backup_out(&report.manifest),
            files_checked: report.files_checked as u64,
            bytes_hashed: report.bytes_hashed,
        },
        &ctx,
    ))
}

/// Restores the whole node from a backup, online (`BackupService.RestoreBackup`; `restore`;
/// ADR-037). The backup is deep-verified first; then the node stops serving, replaces its store
/// with the backup's image (keeping the replaced one) and serves again. Every database, user and
/// role comes from the backup, so sessions end. The response arrives before the node stops;
/// `GET /api/v1/restore-status` reports how the restore ended.
#[utoipa::path(
    post,
    path = "/api/v1/backups/{backup_id}/restore",
    tag = "backup",
    operation_id = "restoreBackup",
    params(("backup_id" = String, Path, description = "Backup id.")),
    request_body = RestoreBackupRequest,
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The restore is scheduled.", body = RestoreBackupResponse))
)]
async fn restore_backup(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams(backup_id): PathParams<String>,
    JsonBody(body): JsonBody<RestoreBackupRequest>,
) -> Result<Reply<RestoreBackupResponse>, ApiError> {
    let manifest = state
        .services
        .backup()
        .restore_backup(&ctx, &body.destination, &backup_id)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        RestoreBackupResponse {
            backup: backup_out(&manifest),
        },
        &ctx,
    ))
}

/// `POST /cluster-backups` body (PD-760).
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StartClusterBackupRequest {
    /// Destination: absolute path on the server, `file://…` or `s3://…` URL.
    pub destination: String,
    /// Whole databases; with `collections` empty too, every user database.
    #[serde(default)]
    pub databases: Vec<String>,
    /// Single collections, `db.collection`.
    #[serde(default)]
    pub collections: Vec<String>,
    /// The backup an incremental continues.
    #[serde(default)]
    pub incremental_from: Option<String>,
    /// The directory form instead of one `<id>.cbck` file.
    #[serde(default)]
    pub directory: bool,
}

/// `POST /cluster-backups` response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StartClusterBackupResponse {
    /// The job (32 hex digits).
    pub job_id: String,
    /// The backup's id once the job succeeded.
    pub backup_id: String,
}

/// `GET /backup-jobs/{job_id}` response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BackupJobResponse {
    /// The job (32 hex digits).
    pub job_id: String,
    /// Its kind, e.g. `cluster_backup`.
    pub kind: String,
    /// `pending`, `running`, `succeeded`, `failed` or `cancelled`.
    pub state: String,
    /// Progress in basis points (0–10000).
    pub progress: u32,
    /// Why it failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The backup it writes.
    pub backup_id: String,
}

/// Starts a backup of the cluster as a durable job (`BackupService.StartClusterBackup`;
/// `backup`; PD-757, PD-760).
#[utoipa::path(
    post,
    path = "/api/v1/cluster-backups",
    tag = "backup",
    operation_id = "startClusterBackup",
    request_body = StartClusterBackupRequest,
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The started job.", body = StartClusterBackupResponse))
)]
async fn start_cluster_backup(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    JsonBody(body): JsonBody<StartClusterBackupRequest>,
) -> Result<Reply<StartClusterBackupResponse>, ApiError> {
    let started = state
        .services
        .backup()
        .start_cluster_backup(
            &ctx,
            &body.destination,
            body.databases,
            body.collections,
            body.incremental_from,
            body.directory,
        )
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        StartClusterBackupResponse {
            job_id: started.job_id,
            backup_id: started.backup_id,
        },
        &ctx,
    ))
}

/// A backup job's state (`BackupService.GetBackupJob`; `backup`; PD-760).
#[utoipa::path(
    get,
    path = "/api/v1/backup-jobs/{job_id}",
    tag = "backup",
    operation_id = "getBackupJob",
    params(("job_id" = String, Path, description = "Job id (32 hex digits).")),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The job.", body = BackupJobResponse))
)]
async fn get_backup_job(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams(job_id): PathParams<String>,
) -> Result<Reply<BackupJobResponse>, ApiError> {
    let job = state
        .services
        .backup()
        .get_backup_job(&ctx, &job_id)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        BackupJobResponse {
            job_id: job.job_id,
            kind: job.kind,
            state: job.state,
            progress: job.progress,
            error: job.error,
            backup_id: job.backup_id,
        },
        &ctx,
    ))
}

/// `POST /cluster-restores` body (PD-758).
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StartClusterRestoreRequest {
    /// Destination holding the backups.
    pub destination: String,
    /// The newest backup of the chain to restore.
    pub backup_id: String,
    /// Databases to restore; with `collections` empty too, every database of the backup.
    #[serde(default)]
    pub databases: Vec<String>,
    /// Single collections, `db.collection`.
    #[serde(default)]
    pub collections: Vec<String>,
    /// Databases restored under another name: name in the backup → name here.
    #[serde(default)]
    pub rename: std::collections::BTreeMap<String, String>,
}

/// `POST /cluster-restores` response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StartClusterRestoreResponse {
    /// The job (32 hex digits); `GET /backup-jobs/{job_id}` follows it.
    pub job_id: String,
}

/// Restores a cluster backup chain into this cluster under new ids, as a durable job
/// (`BackupService.StartClusterRestore`; `restore`; PD-758).
#[utoipa::path(
    post,
    path = "/api/v1/cluster-restores",
    tag = "backup",
    operation_id = "startClusterRestore",
    request_body = StartClusterRestoreRequest,
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The started job.", body = StartClusterRestoreResponse))
)]
async fn start_cluster_restore(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    JsonBody(body): JsonBody<StartClusterRestoreRequest>,
) -> Result<Reply<StartClusterRestoreResponse>, ApiError> {
    let job_id = state
        .services
        .backup()
        .start_cluster_restore(
            &ctx,
            &body.destination,
            &body.backup_id,
            body.databases,
            body.collections,
            body.rename.into_iter().collect(),
        )
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        StartClusterRestoreResponse { job_id },
        &ctx,
    ))
}

/// The outcome of the last online restore of this node (`BackupService.GetRestoreStatus`;
/// `backup`; ADR-037).
#[utoipa::path(
    get,
    path = "/api/v1/restore-status",
    tag = "backup",
    operation_id = "getRestoreStatus",
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The last online restore.", body = RestoreStatusResponse))
)]
async fn restore_status(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
) -> Result<Reply<RestoreStatusResponse>, ApiError> {
    let outcome = state
        .services
        .backup()
        .restore_status(&ctx)
        .await
        .map_err(ApiError::on(&ctx))?;
    let trace = ctx.trace_id_hex();
    let response = match outcome {
        RestoreOutcome::None => RestoreStatusResponse {
            state: RestoreStateJson::None,
            backup_id: None,
            finished_at: None,
            error: None,
            previous_store: None,
        },
        RestoreOutcome::Completed {
            backup_id,
            finished_at_unix_ms,
            previous_store,
        } => RestoreStatusResponse {
            state: RestoreStateJson::Completed,
            backup_id: Some(backup_id),
            finished_at: Some(finished_at_unix_ms),
            error: None,
            previous_store: Some(previous_store),
        },
        RestoreOutcome::Failed {
            backup_id,
            finished_at_unix_ms,
            error,
        } => RestoreStatusResponse {
            state: RestoreStateJson::Failed,
            backup_id: Some(backup_id),
            finished_at: Some(finished_at_unix_ms),
            error: Some(ErrorBody::of(&error, &trace).error),
            previous_store: None,
        },
    };
    Ok(Reply::passthrough(response, &ctx))
}

// ---------------------------------------------------------------------------------------------
// Snapshots
// ---------------------------------------------------------------------------------------------

/// The node's local snapshots (`BackupService.ListSnapshots`; `backup`).
#[utoipa::path(
    get,
    path = "/api/v1/snapshots",
    tag = "backup",
    operation_id = "listSnapshots",
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "Snapshots.", body = SnapshotList))
)]
async fn list_snapshots(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
) -> Result<Reply<SnapshotList>, ApiError> {
    let list = state
        .services
        .backup()
        .list_snapshots(&ctx)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        SnapshotList {
            snapshots: list.iter().map(snapshot_out).collect(),
        },
        &ctx,
    ))
}

/// Creates a local snapshot (`BackupService.CreateSnapshot`; `backup`).
#[utoipa::path(
    post,
    path = "/api/v1/snapshots",
    tag = "backup",
    operation_id = "createSnapshot",
    request_body = CreateSnapshotRequest,
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The snapshot.", body = SnapshotResponse))
)]
async fn create_snapshot(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    JsonBody(body): JsonBody<CreateSnapshotRequest>,
) -> Result<Reply<SnapshotResponse>, ApiError> {
    let snapshot = state
        .services
        .backup()
        .create_snapshot(&ctx, &body.name)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        SnapshotResponse {
            snapshot: snapshot_out(&snapshot),
        },
        &ctx,
    ))
}

/// Deletes a local snapshot (`BackupService.DeleteSnapshot`; `backup`).
#[utoipa::path(
    delete,
    path = "/api/v1/snapshots/{name}",
    tag = "backup",
    operation_id = "deleteSnapshot",
    params(("name" = String, Path, description = "Snapshot name.")),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "Whether it existed.", body = DeleteSnapshotResponse))
)]
async fn delete_snapshot(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams(name): PathParams<String>,
) -> Result<Reply<DeleteSnapshotResponse>, ApiError> {
    let deleted = state
        .services
        .backup()
        .delete_snapshot(&ctx, &name)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(DeleteSnapshotResponse { deleted }, &ctx))
}

// ---------------------------------------------------------------------------------------------
// Backup schedules (PD-765)
// ---------------------------------------------------------------------------------------------

/// A backup schedule (PD-765, backup-restore.md §6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BackupScheduleJson {
    /// 1–64 characters of `[A-Za-z0-9._-]`.
    pub name: String,
    /// Destination; one schedule per destination.
    pub destination: String,
    /// Five-field cron (UTC) of full backups.
    pub full_cron: String,
    /// Five-field cron (UTC) of incremental backups (cluster mode only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incremental_cron: Option<String>,
    /// Databases of a cluster backup; empty = the whole cluster.
    #[serde(default)]
    pub databases: Vec<String>,
    /// Backup chains older than this many days are deleted at each run.
    pub retention_days: u32,
    /// The principal that created it.
    pub created_by: String,
    /// Creation time (ms since the Unix epoch).
    pub created_at_unix_ms: i64,
    /// The cron time that ran last (the creation time before the first run).
    pub last_fire_unix_ms: i64,
    /// What the last run did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_outcome: Option<String>,
    /// Next full backup time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_full_unix_ms: Option<i64>,
    /// Next incremental backup time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_incremental_unix_ms: Option<i64>,
}

fn schedule_json(i: crate::services::backup::ScheduleInfo) -> BackupScheduleJson {
    let r = i.record;
    BackupScheduleJson {
        name: r.name,
        destination: r.destination,
        full_cron: r.full_cron,
        incremental_cron: r.incremental_cron,
        databases: r.databases,
        retention_days: r.retention_days,
        created_by: r.created_by,
        created_at_unix_ms: r.created_at_ms,
        last_fire_unix_ms: r.last_fire_ms,
        last_outcome: r.last_outcome,
        next_full_unix_ms: i.next_full_ms,
        next_incremental_unix_ms: i.next_incremental_ms,
    }
}

/// `POST /backup-schedules` body (PD-765).
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateBackupScheduleRequest {
    /// Name.
    pub name: String,
    /// Destination (absolute path, `file://`, `s3://`, `azure://` or `gs://` URL).
    pub destination: String,
    /// Five-field cron (UTC) of full backups.
    pub full_cron: String,
    /// Five-field cron (UTC) of incremental backups (cluster mode only).
    #[serde(default)]
    pub incremental_cron: Option<String>,
    /// Databases of a cluster backup; empty = the whole cluster.
    #[serde(default)]
    pub databases: Vec<String>,
    /// Retention in days (at least 1).
    pub retention_days: u32,
}

/// `GET /backup-schedules` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct BackupSchedulesResponse {
    /// Every schedule, by name.
    pub schedules: Vec<BackupScheduleJson>,
}

/// `POST /backup-schedules` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct BackupScheduleResponse {
    /// The stored schedule.
    pub schedule: BackupScheduleJson,
}

/// `DELETE /backup-schedules/{name}` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DeleteBackupScheduleResponse {
    /// Always `true` (an unknown name is RGN-1030).
    pub deleted: bool,
}

/// The backup schedules (`BackupService.ListBackupSchedules`; `backup`; PD-765).
#[utoipa::path(
    get,
    path = "/api/v1/backup-schedules",
    tag = "backup",
    operation_id = "listBackupSchedules",
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The schedules.", body = BackupSchedulesResponse))
)]
async fn list_backup_schedules(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
) -> Result<Reply<BackupSchedulesResponse>, ApiError> {
    let all = state
        .services
        .backup()
        .list_backup_schedules(&ctx)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        BackupSchedulesResponse {
            schedules: all.into_iter().map(schedule_json).collect(),
        },
        &ctx,
    ))
}

/// Creates a backup schedule (`BackupService.CreateBackupSchedule`; `backup`; PD-765).
#[utoipa::path(
    post,
    path = "/api/v1/backup-schedules",
    tag = "backup",
    operation_id = "createBackupSchedule",
    request_body = CreateBackupScheduleRequest,
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The stored schedule.", body = BackupScheduleResponse))
)]
async fn create_backup_schedule(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    JsonBody(body): JsonBody<CreateBackupScheduleRequest>,
) -> Result<Reply<BackupScheduleResponse>, ApiError> {
    let info = state
        .services
        .backup()
        .create_backup_schedule(
            &ctx,
            crate::services::backup::NewSchedule {
                name: body.name,
                destination: body.destination,
                full_cron: body.full_cron,
                incremental_cron: body.incremental_cron,
                databases: body.databases,
                retention_days: body.retention_days,
            },
        )
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        BackupScheduleResponse {
            schedule: schedule_json(info),
        },
        &ctx,
    ))
}

/// Deletes a backup schedule; its backups stay (`BackupService.DeleteBackupSchedule`;
/// `backup`; PD-765).
#[utoipa::path(
    delete,
    path = "/api/v1/backup-schedules/{name}",
    tag = "backup",
    operation_id = "deleteBackupSchedule",
    params(("name" = String, Path, description = "Schedule name.")),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "Deleted.", body = DeleteBackupScheduleResponse))
)]
async fn delete_backup_schedule(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams(name): PathParams<String>,
) -> Result<Reply<DeleteBackupScheduleResponse>, ApiError> {
    state
        .services
        .backup()
        .delete_backup_schedule(&ctx, &name)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        DeleteBackupScheduleResponse { deleted: true },
        &ctx,
    ))
}

// ---------------------------------------------------------------------------------------------
// Dumps at a destination (PD-226)
// ---------------------------------------------------------------------------------------------

/// One collection of a dump.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DumpedCollectionJson {
    /// Collection name.
    pub name: String,
    /// Number of documents.
    pub documents: u64,
}

/// One database of a dump.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DumpedDatabaseJson {
    /// Database name.
    pub name: String,
    /// Its collections, by name.
    pub collections: Vec<DumpedCollectionJson>,
}

/// A complete logical dump at a destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DumpJson {
    /// Database backup id: the file `<id>.dbck` at the destination (PD-227).
    pub dump_id: String,
    /// The snapshot timestamp every collection was read at.
    pub timestamp: HlcJson,
    /// `timestamp` in Unix ms.
    pub created_at_unix_ms: i64,
    /// The dumped databases, by name.
    pub databases: Vec<DumpedDatabaseJson>,
}

fn dump_out(d: &StoredDump) -> DumpJson {
    let t = d.manifest.timestamp;
    DumpJson {
        dump_id: d.dump_id.clone(),
        timestamp: hlc_out(t),
        created_at_unix_ms: i64::try_from(t.wall / 1_000_000).unwrap_or(i64::MAX),
        databases: d
            .manifest
            .databases
            .iter()
            .map(|db| DumpedDatabaseJson {
                name: db.name.clone(),
                collections: db
                    .collections
                    .iter()
                    .map(|c| DumpedCollectionJson {
                        name: c.name.clone(),
                        documents: c.documents,
                    })
                    .collect(),
            })
            .collect(),
    }
}

/// A complete dump whose `dump.json` cannot be used.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UnreadableDumpJson {
    /// Dump id.
    pub dump_id: String,
    /// Why (the error body of protocol.md §7).
    pub error: ErrorInfo,
}

/// `GET /dumps` response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DumpList {
    /// Complete dumps, oldest first.
    pub dumps: Vec<DumpJson>,
    /// Complete dumps whose `dump.json` cannot be used.
    pub unreadable: Vec<UnreadableDumpJson>,
}

/// `POST /dumps` body.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateDumpRequest {
    /// Destination: absolute path on the server, `file://…` or `s3://…` URL.
    pub destination: String,
    /// Databases to dump; empty with no `collections`: every user database.
    #[serde(default)]
    pub databases: Vec<String>,
    /// Collections to dump, as `<db>.<coll>`.
    #[serde(default)]
    pub collections: Vec<String>,
}

/// `POST /dumps` response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateDumpResponse {
    /// The written dump.
    pub dump: DumpJson,
}

/// `POST /dumps/{dump_id}/restore` body.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RestoreDumpRequest {
    /// Destination of the dump.
    pub destination: String,
    /// Databases of the dump to restore; empty with no `collections`: all of them.
    #[serde(default)]
    pub databases: Vec<String>,
    /// Collections of the dump to restore, as `<db>.<coll>`.
    #[serde(default)]
    pub collections: Vec<String>,
    /// Drop each existing target collection first; otherwise an existing one is RGN-1031.
    #[serde(default)]
    pub drop_existing: bool,
}

/// `POST /dumps/restore-file` query parameters.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct RestoreFileQuery {
    /// Drop each existing target collection first; otherwise an existing one is RGN-1031.
    #[serde(default)]
    pub drop_existing: bool,
}

/// One restored collection.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RestoredCollectionJson {
    /// Database.
    pub database: String,
    /// Collection.
    pub collection: String,
    /// Documents imported.
    pub documents: u64,
    /// Indexes rebuilt.
    pub indexes: u32,
}

/// `POST /dumps/{dump_id}/restore` response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RestoreDumpResponse {
    /// Snapshot timestamp of the restored dump.
    pub source_timestamp: HlcJson,
    /// Restored collections.
    pub collections: Vec<RestoredCollectionJson>,
}

/// The database backups (`<id>.dbck` files) at a destination (`backup`, as `ListBackups`;
/// PD-226, PD-227).
#[utoipa::path(
    get,
    path = "/api/v1/dumps",
    tag = "backup",
    operation_id = "listDumps",
    params(DestinationQuery),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "Dumps.", body = DumpList))
)]
async fn list_dumps(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    QueryParams(q): QueryParams<DestinationQuery>,
) -> Result<Reply<DumpList>, ApiError> {
    let listing = state
        .services
        .backup()
        .list_dumps(&ctx, &q.destination)
        .await
        .map_err(ApiError::on(&ctx))?;
    let trace = ctx.trace_id_hex();
    Ok(Reply::passthrough(
        DumpList {
            dumps: listing.dumps.iter().map(dump_out).collect(),
            unreadable: listing
                .unreadable
                .iter()
                .map(|(id, e)| UnreadableDumpJson {
                    dump_id: id.clone(),
                    error: ErrorBody::of(e, &trace).error,
                })
                .collect(),
        },
        &ctx,
    ))
}

/// Writes a logical dump of databases or collections to a destination as one compressed
/// `<id>.dbck` file, online (`backup`, as `Dump`; FR-BKP-007, PD-226, PD-227). Users, roles and
/// settings are never part of a dump.
#[utoipa::path(
    post,
    path = "/api/v1/dumps",
    tag = "backup",
    operation_id = "createDump",
    request_body = CreateDumpRequest,
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The written dump.", body = CreateDumpResponse))
)]
async fn create_dump(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    JsonBody(body): JsonBody<CreateDumpRequest>,
) -> Result<Reply<CreateDumpResponse>, ApiError> {
    let backup = state.services.backup();
    let dump = async {
        let scope = DumpScope::parse(body.databases, &body.collections)?;
        backup.create_dump(&ctx, &body.destination, scope).await
    }
    .await
    .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        CreateDumpResponse {
            dump: dump_out(&dump),
        },
        &ctx,
    ))
}

/// Restores a logical dump from a destination into this node, online (`restore`, as
/// `LogicalRestore`; FR-BKP-007, PD-226). Other databases and collections are not touched.
#[utoipa::path(
    post,
    path = "/api/v1/dumps/{dump_id}/restore",
    tag = "backup",
    operation_id = "restoreDump",
    params(("dump_id" = String, Path, description = "Dump id.")),
    request_body = RestoreDumpRequest,
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The restored collections.", body = RestoreDumpResponse))
)]
async fn restore_dump(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams(dump_id): PathParams<String>,
    JsonBody(body): JsonBody<RestoreDumpRequest>,
) -> Result<Reply<RestoreDumpResponse>, ApiError> {
    let backup = state.services.backup();
    let summary = async {
        let options = LogicalRestoreOptions {
            drop_existing: body.drop_existing,
            scope: DumpScope::parse(body.databases, &body.collections)?,
        };
        backup
            .restore_dump(&ctx, &body.destination, &dump_id, options)
            .await
    }
    .await
    .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(restore_response(summary), &ctx))
}

fn restore_response(summary: LogicalRestoreSummary) -> RestoreDumpResponse {
    RestoreDumpResponse {
        source_timestamp: hlc_out(summary.source_timestamp),
        collections: summary
            .collections
            .into_iter()
            .map(|c| RestoredCollectionJson {
                database: c.database,
                collection: c.collection,
                documents: c.documents,
                indexes: c.indexes,
            })
            .collect(),
    }
}

/// Restores a database backup file (`.dbck`) sent as the request body into this node, online
/// (`restore`, as `LogicalRestore`; FR-BKP-007, PD-229): every database and collection it holds.
/// The body is streamed to the node's spool as it arrives (at most 64 GiB), so it is not bound
/// by the JSON body limit.
#[utoipa::path(
    post,
    path = "/api/v1/dumps/restore-file",
    tag = "backup",
    operation_id = "restoreDumpFile",
    params(RestoreFileQuery),
    request_body(
        content = String,
        content_type = "application/octet-stream",
        description = "The `.dbck` file, as is."
    ),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The restored collections.", body = RestoreDumpResponse))
)]
async fn restore_dump_file(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    QueryParams(q): QueryParams<RestoreFileQuery>,
    headers: HeaderMap,
    body: Body,
) -> Result<Reply<RestoreDumpResponse>, ApiError> {
    let octets = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/octet-stream"));
    if !octets {
        return Err(ApiError::on(&ctx)(
            Error::new(
                ErrorCode::InvalidArgument,
                "expected a `Content-Type: application/octet-stream` body (a .dbck file)",
            )
            .with_detail("body", "content-type"),
        ));
    }
    let (tx, rx) = upload_channel();
    // Feeds the body to the service as it arrives; stops when the service stops reading.
    let pump = async move {
        let mut body = body;
        loop {
            let frame =
                std::future::poll_fn(|cx| std::pin::Pin::new(&mut body).poll_frame(cx)).await;
            let item = match frame {
                None => break,
                Some(Err(e)) => Err(Error::new(
                    ErrorCode::InvalidArgument,
                    format!("the upload was interrupted: {e}"),
                )),
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => Ok(data.to_vec()),
                    Err(_) => continue,
                },
            };
            let failed = item.is_err();
            if tx.send(item).await.is_err() || failed {
                break;
            }
        }
    };
    let backup = state.services.backup();
    let ((), summary) = tokio::join!(pump, backup.restore_dump_upload(&ctx, q.drop_existing, rx));
    let summary = summary.map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(restore_response(summary), &ctx))
}
