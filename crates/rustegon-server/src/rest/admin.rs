// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! REST adapter of [`crate::services::AdminService`] (protocol.md §4 "security", "config";
//! FR-API-002, FR-SEC-002/003/005, PD-051, PD-055): users, roles, API keys and runtime
//! settings.
//!
//! Role grants use the gRPC `RoleGrant` shape `{role, resource}` and its mapping to role
//! references (`grpc::grant_to_role_ref`, PD-051), so both channels accept and report the same
//! grants. Passwords and the API key secret are request/response fields only: the request types
//! deliberately do not implement `Debug`, and nothing here logs them.

use std::collections::BTreeMap;

use axum::extract::State;
use rustegon_common::{Error, ErrorCode};
use rustegon_proto::v1::RoleGrant;
use rustegon_security::authn::secret;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    ApiError, Ctx, JsonBody, Reply, RestState,
    extract::{PathParams, QueryParams},
    wire::unix_ms,
};
use crate::{
    grpc::{grant_to_role_ref, role_ref_to_grant},
    security::SettingInfo,
    services::admin::{
        ApiKeyInfo, ClusterMembers, ClusterRange, ClusterRanges, MemberRole, NewApiKeySpec,
        NewUserSpec, RoleInfo, UserInfo, UserUpdate,
    },
};

/// Routes of this module.
pub(super) fn routes() -> OpenApiRouter<RestState> {
    OpenApiRouter::new()
        .routes(routes!(list_users, create_user))
        .routes(routes!(get_user, update_user, drop_user))
        .routes(routes!(list_roles, create_role))
        .routes(routes!(get_role, update_role, drop_role))
        .routes(routes!(list_api_keys, create_api_key))
        .routes(routes!(revoke_api_key))
        .routes(routes!(get_settings, update_settings))
        .routes(routes!(restart_node))
        .routes(routes!(rotate_kek))
        .routes(routes!(list_cluster_members))
        .routes(routes!(set_cluster_member, remove_cluster_member))
        .routes(routes!(list_cluster_ranges))
        .routes(routes!(transfer_range_lease))
        .routes(routes!(drain_node))
        .routes(routes!(undrain_node))
        .routes(routes!(decommission_node))
        .routes(routes!(get_cluster_version))
        .routes(routes!(get_recent_logs))
        .routes(routes!(finalize_cluster_version))
}

// ---------------------------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------------------------

/// A role granted on a resource (protocol.md §8: `{r, "database:db"}` = `r@db`,
/// `{r, "collection:db.c"}` = `r@db.c`, `{r, "" | "cluster" | "database:*"}` = `r`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RoleGrantJson {
    /// Role name.
    pub role: String,
    /// `cluster`, `database:<db>`, `database:*`, `collection:<db>.<coll>` or empty.
    #[serde(default)]
    pub resource: String,
}

fn grants_in(list: &[RoleGrantJson]) -> Result<Vec<String>, Error> {
    list.iter()
        .map(|g| {
            grant_to_role_ref(&RoleGrant {
                role: g.role.clone(),
                resource: g.resource.clone(),
            })
        })
        .collect()
}

pub(crate) fn grants_out(refs: &[String]) -> Vec<RoleGrantJson> {
    refs.iter()
        .map(|r| {
            let g = role_ref_to_grant(r);
            RoleGrantJson {
                role: g.role,
                resource: g.resource,
            }
        })
        .collect()
}

/// A user (never its credentials).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UserJson {
    /// Name.
    pub name: String,
    /// Granted roles.
    pub roles: Vec<RoleGrantJson>,
    /// Disabled users cannot authenticate.
    pub disabled: bool,
    /// The password must be changed at next login.
    pub must_change_password: bool,
    /// X.509 subject of `x509:` users.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x509_subject: Option<String>,
    /// Creation time (Unix ms).
    pub created_at_unix_ms: i64,
}

fn user_out(u: UserInfo) -> UserJson {
    UserJson {
        roles: grants_out(&u.roles),
        name: u.name,
        disabled: u.disabled,
        must_change_password: u.must_change_password,
        x509_subject: u.x509_subject,
        created_at_unix_ms: unix_ms(u.created_at),
    }
}

/// `{user}` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct UserResponse {
    /// The user.
    pub user: UserJson,
}

/// `GET /users` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct UserList {
    /// Users.
    pub users: Vec<UserJson>,
}

/// `POST /users` body.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateUserRequest {
    /// Name (`x509:<subject>` for certificate users).
    pub name: String,
    /// Initial password (password users).
    #[serde(default)]
    pub password: Option<String>,
    /// Granted roles.
    #[serde(default)]
    pub roles: Vec<RoleGrantJson>,
    /// Force a password change at first login.
    #[serde(default)]
    pub must_change_password: bool,
    /// X.509 subject (must equal the name after `x509:`).
    #[serde(default)]
    pub x509_subject: Option<String>,
}

/// `PATCH /users/{name}` body; absent fields are unchanged.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateUserRequest {
    /// New password (revokes the user's sessions).
    #[serde(default)]
    pub password: Option<String>,
    /// New role grants, replacing the old ones (revokes sessions).
    #[serde(default)]
    pub roles: Option<Vec<RoleGrantJson>>,
    /// Disable or enable.
    #[serde(default)]
    pub disabled: Option<bool>,
    /// Force or clear a password change.
    #[serde(default)]
    pub must_change_password: Option<bool>,
    /// X.509 subject (cannot change: it is the name).
    #[serde(default)]
    pub x509_subject: Option<String>,
    /// End a lockout after failed logins, on every node.
    #[serde(default)]
    pub unlock: bool,
}

/// Empty success body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct EmptyResponse {}

/// A privilege of a custom role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PrivilegeJson {
    /// Resource pattern (`cluster`, `database:<db>`, `collection:<db>.<coll>`, …).
    pub resource: String,
    /// Action names.
    pub actions: Vec<String>,
}

/// A role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoleJson {
    /// Name.
    pub name: String,
    /// Privileges.
    #[serde(default)]
    pub privileges: Vec<PrivilegeJson>,
    /// Inherited role references.
    #[serde(default)]
    pub inherits: Vec<String>,
    /// Built-in roles cannot be changed or dropped (ignored in requests).
    #[serde(default)]
    pub built_in: bool,
}

fn role_out(r: RoleInfo) -> RoleJson {
    RoleJson {
        name: r.name,
        privileges: r
            .privileges
            .into_iter()
            .map(|(resource, actions)| PrivilegeJson { resource, actions })
            .collect(),
        inherits: r.inherits,
        built_in: r.built_in,
    }
}

fn role_in(name: String, privileges: Vec<PrivilegeJson>, inherits: Vec<String>) -> RoleInfo {
    RoleInfo {
        name,
        privileges: privileges
            .into_iter()
            .map(|p| (p.resource, p.actions))
            .collect(),
        inherits,
        built_in: false,
    }
}

/// `{role}` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RoleResponse {
    /// The role.
    pub role: RoleJson,
}

/// `GET /roles` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RoleList {
    /// Built-in and custom roles.
    pub roles: Vec<RoleJson>,
}

/// `PATCH /roles/{name}` body: the new privileges and inheritance (both replaced).
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateRoleRequest {
    /// Privileges.
    #[serde(default)]
    pub privileges: Vec<PrivilegeJson>,
    /// Inherited role references.
    #[serde(default)]
    pub inherits: Vec<String>,
}

/// An API key (never its secret).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApiKeyJson {
    /// Key id.
    pub key_id: String,
    /// Owner.
    pub user: String,
    /// Description.
    pub description: String,
    /// Scope.
    pub roles: Vec<RoleGrantJson>,
    /// Expiry (Unix ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_ms: Option<i64>,
    /// Allowed client networks.
    pub ip_allowlist: Vec<String>,
    /// Creation time (Unix ms).
    pub created_at_unix_ms: i64,
}

fn key_out(k: ApiKeyInfo) -> ApiKeyJson {
    ApiKeyJson {
        roles: grants_out(&k.roles),
        key_id: k.key_id,
        user: k.user,
        description: k.description,
        expires_at_unix_ms: k.expires_at.map(unix_ms),
        ip_allowlist: k.ip_allowlist,
        created_at_unix_ms: unix_ms(k.created_at),
    }
}

/// `GET /api-keys` query parameters.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ApiKeyQuery {
    /// Only the keys of this user (default: the caller's own; another user's need
    /// `user_manage`).
    pub user: Option<String>,
}

/// `GET /api-keys` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ApiKeyList {
    /// Keys.
    pub keys: Vec<ApiKeyJson>,
}

/// `POST /api-keys` body.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateApiKeyRequest {
    /// Owner (default: the caller).
    #[serde(default)]
    pub user: Option<String>,
    /// Description.
    #[serde(default)]
    pub description: String,
    /// Scope (intersected with the owner's roles).
    #[serde(default)]
    pub roles: Vec<RoleGrantJson>,
    /// Expiry (Unix ms).
    #[serde(default)]
    pub expires_at_unix_ms: Option<i64>,
    /// Allowed client IPs/CIDRs.
    #[serde(default)]
    pub ip_allowlist: Vec<String>,
}

/// `POST /api-keys` response: the only time the secret is shown.
#[derive(Serialize, Deserialize, ToSchema)]
pub struct CreateApiKeyResponse {
    /// The key.
    pub key: ApiKeyJson,
    /// The full key (`rgn_<key_id>_<secret>`) for `Authorization: ApiKey …`.
    pub secret: String,
}

/// A runtime setting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SettingJson {
    /// Name (`section.key`).
    pub name: String,
    /// Current value as TOML text (secrets redacted).
    pub value: String,
    /// Default value as TOML text.
    pub default_value: String,
    /// Changeable at runtime; a static setting takes effect at the next restart (PD-230).
    pub runtime_mutable: bool,
    /// Description.
    pub description: String,
    /// Value type: `bool`, `integer`, `string`, `path`, `enum`, `string_list` or `table`.
    pub kind: String,
    /// Inclusive range of an `integer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<i64>,
    /// Inclusive range of an `integer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<i64>,
    /// Allowed values of an `enum`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub choices: Vec<String>,
    /// Why it cannot be changed here: `secret`, `table`, `no_config_file`, `environment`
    /// (an environment variable or a `--set` flag sets it) or `manual` (absent: it can).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked: Option<String>,
    /// A static setting's value in the configuration file, taking effect at the next restart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_value: Option<String>,
}

fn setting_out(s: SettingInfo) -> SettingJson {
    use rustegon_common::settings::Kind;
    let (kind, min, max, choices) = match s.kind {
        Kind::Bool => ("bool", None, None, Vec::new()),
        Kind::Integer { min, max } => ("integer", Some(min), Some(max), Vec::new()),
        Kind::String => ("string", None, None, Vec::new()),
        Kind::Path => ("path", None, None, Vec::new()),
        Kind::Enum(names) => (
            "enum",
            None,
            None,
            names.iter().map(|n| (*n).to_owned()).collect(),
        ),
        Kind::StringList => ("string_list", None, None, Vec::new()),
        Kind::Table => ("table", None, None, Vec::new()),
    };
    SettingJson {
        name: s.name,
        value: s.value,
        default_value: s.default_value,
        runtime_mutable: s.runtime_mutable,
        description: s.description,
        kind: kind.to_owned(),
        min,
        max,
        choices,
        locked: s.locked.map(|l| l.as_str().to_owned()),
        pending_value: s.pending_value,
    }
}

/// `GET /diagnostics/logs` query parameters.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[into_params(parameter_in = Query)]
pub struct LogsQuery {
    /// Most bytes to return (default 67108864, at most 1073741824).
    pub max_bytes: Option<u64>,
}

/// `GET /settings` query parameters.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct SettingsQuery {
    /// Comma-separated setting names (default: every setting).
    pub names: Option<String>,
}

/// Settings response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SettingList {
    /// Settings.
    pub settings: Vec<SettingJson>,
    /// Why the last restart could not start with the new configuration file; the node then
    /// serves with the previous one (PD-230).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_restart_error: Option<String>,
}

/// `POST /node/restart` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RestartResponse {
    /// Always `true`: the node stops serving after this answer and starts again.
    pub restarting: bool,
}

/// `POST /node/kek/rotate` response (PD-763).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RotateKekResponse {
    /// The KEK id active before the call (`file:<kcv>`, a key check value).
    pub previous_kek_id: String,
    /// The KEK id active after the call.
    pub kek_id: String,
    /// Whether the active KEK changed (`false`: the pending key was already active).
    pub rotated: bool,
}

/// A node's role in the cluster's Raft configuration (PD-380).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum MemberRoleJson {
    /// Votes.
    Voter,
    /// Receives the log without a vote.
    Learner,
    /// Votes only in the outgoing configuration of a joint change in progress.
    Outgoing,
    /// In the answering node's peer list but not in the configuration (waiting to join, or
    /// removed).
    None,
}

/// One node of `GET /cluster/members`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ClusterMemberJson {
    /// Node id.
    pub node_id: u64,
    /// CN of its node certificate (from the answering node's `cluster.peers`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Its peer address (from the answering node's `cluster.peers`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_address: Option<String>,
    /// Its role in the configuration the answering node applied.
    pub role: MemberRoleJson,
    /// It leads the Raft group, as the answering node knows.
    pub leader: bool,
    /// It is the answering node.
    pub local: bool,
    /// Its liveness, as the answering node last read its record (PD-633); absent while that
    /// node has seen no record of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub liveness: Option<MemberLivenessJson>,
    /// Its locality as the allocator sees it, in the `node.locality` syntax
    /// (`region=eu,zone=a`): the answering node's `cluster.localities` entry, else the node's
    /// own declared record (PD-770); absent when neither is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locality: Option<String>,
}

/// A node's liveness status by the answering node's clock (distributed-architecture.md §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LivenessStatusJson {
    /// Its record has not expired.
    Live,
    /// Expired, for less than `cluster.time_until_store_dead_secs`.
    Suspect,
    /// Expired for `cluster.time_until_store_dead_secs` or longer.
    Dead,
}

/// Where a node stands in the cluster (set by decommission).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NodeMembershipJson {
    /// A member.
    Active,
    /// Its replicas are being moved away.
    Decommissioning,
    /// Out of the cluster.
    Decommissioned,
}

/// A node's liveness record (PD-633; distributed-architecture.md §2 "Liveness").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MemberLivenessJson {
    /// Its incarnation: grows at every start of the node and when another node ends an
    /// expired incarnation.
    pub epoch: u64,
    /// When its record expires, by its own clock at its last heartbeat (Unix ms).
    pub expires_at_unix_ms: i64,
    /// Its status by the answering node's clock.
    pub status: LivenessStatusJson,
    /// It is draining.
    pub draining: bool,
    /// Where it stands in the cluster.
    pub membership: NodeMembershipJson,
}

/// The cluster's Raft configuration as the answering node applied it (PD-380).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ClusterMembersResponse {
    /// The answering node.
    pub node_id: u64,
    /// The leader as the answering node knows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leader_id: Option<u64>,
    /// A joint configuration change is in progress.
    pub joint: bool,
    /// The configuration and the answering node's peer list, by node id.
    pub members: Vec<ClusterMemberJson>,
}

/// One member of `GET /cluster/version`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NodeVersionJson {
    /// Node id.
    pub node_id: u64,
    /// The `major.minor` version its binary runs; absent: it has not published one yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Since when it runs that version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_unix_ms: Option<i64>,
}

/// `GET /cluster/version` and `POST /cluster/version/finalize` (FR-OPS-004, PD-777).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ClusterVersionResponse {
    /// The cluster version, `major.minor`: what every node may rely on.
    pub cluster_version: String,
    /// The answering node's binary version.
    pub binary_version: String,
    /// The cluster version is below the answering node's and no member blocks a finalization.
    pub finalizable: bool,
    /// The members that do not run the answering node's binary version.
    pub blocked_by: Vec<u64>,
    /// Every member that is not decommissioned.
    pub nodes: Vec<NodeVersionJson>,
}

fn version_out(v: crate::services::admin::ClusterVersionStatus) -> ClusterVersionResponse {
    ClusterVersionResponse {
        cluster_version: v.cluster_version,
        binary_version: v.binary_version,
        finalizable: v.finalizable,
        blocked_by: v.blocked_by,
        nodes: v
            .nodes
            .into_iter()
            .map(|n| NodeVersionJson {
                node_id: n.node_id,
                version: n.version,
                since_unix_ms: n.since_unix_ms,
            })
            .collect(),
    }
}

/// `PUT /cluster/members/{node_id}` body.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SetClusterMemberRequest {
    /// `voter` (added as a learner first, promoted once caught up) or `learner`.
    pub role: MemberRoleJson,
}

/// One range of `GET /cluster/ranges` (FR-MM-002, PD-523), as the answering node's replica
/// applied it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ClusterRangeJson {
    /// Range id.
    pub range_id: u64,
    /// Descriptor generation (grows with splits and merges).
    pub generation: u64,
    /// First key, lowercase hex (empty: the start of the key space).
    pub start_key: String,
    /// Exclusive end key, lowercase hex (empty: the end of the key space).
    pub end_key: String,
    /// Voters of the range's Raft configuration.
    pub voters: Vec<u64>,
    /// Raft leader, as the answering node knows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leader_id: Option<u64>,
    /// Holder of the lease in force, if still valid by the answering node's clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaseholder_id: Option<u64>,
    /// Sequence of the lease in force (counts changes of holder).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_sequence: Option<u64>,
    /// Liveness epoch of the lease in force when it is an epoch lease (ADR-045); absent for an
    /// expiration lease.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_epoch: Option<u64>,
    /// The answering node serves the range now (reads and writes).
    pub local_serves: bool,
}

/// Valid leases one node holds (AC-MM-003).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LeaseCountJson {
    /// Node id.
    pub node_id: u64,
    /// Leases it holds.
    pub leases: u64,
}

/// `GET /cluster/ranges` (FR-MM-002, PD-523).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ClusterRangesResponse {
    /// The answering node.
    pub node_id: u64,
    /// Its ranges, by range id.
    pub ranges: Vec<ClusterRangeJson>,
    /// Valid leases per voter of any range, by node id.
    pub lease_counts: Vec<LeaseCountJson>,
}

/// `POST /cluster/ranges/{range_id}/lease` body.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct TransferLeaseRequest {
    /// The voter of the range that takes the lease (and the Raft leadership).
    pub target_node_id: u64,
}

/// `PATCH /settings` body.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateSettingsRequest {
    /// Setting name → new value as TOML text, applied atomically.
    pub values: BTreeMap<String, String>,
}

fn time_from_unix_ms(ms: i64) -> Result<std::time::SystemTime, Error> {
    u64::try_from(ms)
        .ok()
        .and_then(|ms| std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_millis(ms)))
        .ok_or_else(|| {
            Error::new(ErrorCode::InvalidArgument, "timestamp out of range")
                .with_detail("field", "expiresAtUnixMs")
        })
}

// ---------------------------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------------------------

/// Every user (`AdminService.ListUsers`; `user_manage`).
#[utoipa::path(
    get,
    path = "/api/v1/users",
    tag = "admin",
    operation_id = "listUsers",
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "Users.", body = UserList))
)]
async fn list_users(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
) -> Result<Reply<UserList>, ApiError> {
    let users = state
        .services
        .admin()
        .list_users(&ctx)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        UserList {
            users: users.into_iter().map(user_out).collect(),
        },
        &ctx,
    ))
}

/// Creates a user (`AdminService.CreateUser`; `user_manage`).
#[utoipa::path(
    post,
    path = "/api/v1/users",
    tag = "admin",
    operation_id = "createUser",
    request_body = CreateUserRequest,
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The user.", body = UserResponse))
)]
async fn create_user(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    JsonBody(body): JsonBody<CreateUserRequest>,
) -> Result<Reply<UserResponse>, ApiError> {
    let user = async {
        let spec = NewUserSpec {
            name: body.name,
            password: body.password.map(secret),
            roles: grants_in(&body.roles)?,
            must_change_password: body.must_change_password,
            x509_subject: body.x509_subject,
        };
        state.services.admin().create_user(&ctx, spec).await
    }
    .await
    .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        UserResponse {
            user: user_out(user),
        },
        &ctx,
    ))
}

/// A user (`AdminService.GetUser`; the caller itself, or `user_manage`).
#[utoipa::path(
    get,
    path = "/api/v1/users/{name}",
    tag = "admin",
    operation_id = "getUser",
    params(("name" = String, Path, description = "User name.")),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The user.", body = UserResponse))
)]
async fn get_user(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams(name): PathParams<String>,
) -> Result<Reply<UserResponse>, ApiError> {
    let user = state
        .services
        .admin()
        .get_user(&ctx, &name)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        UserResponse {
            user: user_out(user),
        },
        &ctx,
    ))
}

/// Changes a user (`AdminService.UpdateUser`; `user_manage`).
#[utoipa::path(
    patch,
    path = "/api/v1/users/{name}",
    tag = "admin",
    operation_id = "updateUser",
    params(("name" = String, Path, description = "User name.")),
    request_body = UpdateUserRequest,
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The user.", body = UserResponse))
)]
async fn update_user(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams(name): PathParams<String>,
    JsonBody(body): JsonBody<UpdateUserRequest>,
) -> Result<Reply<UserResponse>, ApiError> {
    let user = async {
        let update = UserUpdate {
            name,
            password: body.password.map(secret),
            roles: body.roles.as_deref().map(grants_in).transpose()?,
            disabled: body.disabled,
            must_change_password: body.must_change_password,
            x509_subject: body.x509_subject,
            unlock: body.unlock,
        };
        state.services.admin().update_user(&ctx, update).await
    }
    .await
    .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        UserResponse {
            user: user_out(user),
        },
        &ctx,
    ))
}

/// Drops a user (`AdminService.DropUser`; `user_manage`).
#[utoipa::path(
    delete,
    path = "/api/v1/users/{name}",
    tag = "admin",
    operation_id = "dropUser",
    params(("name" = String, Path, description = "User name.")),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "Dropped.", body = EmptyResponse))
)]
async fn drop_user(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams(name): PathParams<String>,
) -> Result<Reply<EmptyResponse>, ApiError> {
    state
        .services
        .admin()
        .drop_user(&ctx, &name)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(EmptyResponse {}, &ctx))
}

// ---------------------------------------------------------------------------------------------
// Roles
// ---------------------------------------------------------------------------------------------

/// Built-in and custom roles (`AdminService.ListRoles`; `role_manage`).
#[utoipa::path(
    get,
    path = "/api/v1/roles",
    tag = "admin",
    operation_id = "listRoles",
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "Roles.", body = RoleList))
)]
async fn list_roles(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
) -> Result<Reply<RoleList>, ApiError> {
    let roles = state
        .services
        .admin()
        .list_roles(&ctx)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        RoleList {
            roles: roles.into_iter().map(role_out).collect(),
        },
        &ctx,
    ))
}

/// Creates a custom role (`AdminService.CreateRole`; `role_manage`).
#[utoipa::path(
    post,
    path = "/api/v1/roles",
    tag = "admin",
    operation_id = "createRole",
    request_body = RoleJson,
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The role.", body = RoleResponse))
)]
async fn create_role(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    JsonBody(body): JsonBody<RoleJson>,
) -> Result<Reply<RoleResponse>, ApiError> {
    let role = state
        .services
        .admin()
        .create_role(&ctx, role_in(body.name, body.privileges, body.inherits))
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        RoleResponse {
            role: role_out(role),
        },
        &ctx,
    ))
}

/// A role (`AdminService.GetRole`; `role_manage`).
#[utoipa::path(
    get,
    path = "/api/v1/roles/{name}",
    tag = "admin",
    operation_id = "getRole",
    params(("name" = String, Path, description = "Role name.")),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The role.", body = RoleResponse))
)]
async fn get_role(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams(name): PathParams<String>,
) -> Result<Reply<RoleResponse>, ApiError> {
    let role = state
        .services
        .admin()
        .get_role(&ctx, &name)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        RoleResponse {
            role: role_out(role),
        },
        &ctx,
    ))
}

/// Replaces a custom role's privileges and inheritance (`AdminService.UpdateRole`).
#[utoipa::path(
    patch,
    path = "/api/v1/roles/{name}",
    tag = "admin",
    operation_id = "updateRole",
    params(("name" = String, Path, description = "Role name.")),
    request_body = UpdateRoleRequest,
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The role.", body = RoleResponse))
)]
async fn update_role(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams(name): PathParams<String>,
    JsonBody(body): JsonBody<UpdateRoleRequest>,
) -> Result<Reply<RoleResponse>, ApiError> {
    let role = state
        .services
        .admin()
        .update_role(&ctx, role_in(name, body.privileges, body.inherits))
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        RoleResponse {
            role: role_out(role),
        },
        &ctx,
    ))
}

/// Drops a custom role (`AdminService.DropRole`; `role_manage`).
#[utoipa::path(
    delete,
    path = "/api/v1/roles/{name}",
    tag = "admin",
    operation_id = "dropRole",
    params(("name" = String, Path, description = "Role name.")),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "Dropped.", body = EmptyResponse))
)]
async fn drop_role(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams(name): PathParams<String>,
) -> Result<Reply<EmptyResponse>, ApiError> {
    state
        .services
        .admin()
        .drop_role(&ctx, &name)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(EmptyResponse {}, &ctx))
}

// ---------------------------------------------------------------------------------------------
// API keys
// ---------------------------------------------------------------------------------------------

/// API keys (`AdminService.ListApiKeys`; own keys, or `user_manage`).
#[utoipa::path(
    get,
    path = "/api/v1/api-keys",
    tag = "admin",
    operation_id = "listApiKeys",
    params(ApiKeyQuery),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "Keys (never their secrets).", body = ApiKeyList))
)]
async fn list_api_keys(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    QueryParams(q): QueryParams<ApiKeyQuery>,
) -> Result<Reply<ApiKeyList>, ApiError> {
    let keys = state
        .services
        .admin()
        .list_api_keys(&ctx, q.user)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        ApiKeyList {
            keys: keys.into_iter().map(key_out).collect(),
        },
        &ctx,
    ))
}

/// Creates an API key; the secret is returned once (`AdminService.CreateApiKey`).
#[utoipa::path(
    post,
    path = "/api/v1/api-keys",
    tag = "admin",
    operation_id = "createApiKey",
    request_body = CreateApiKeyRequest,
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The key and its secret.", body = CreateApiKeyResponse))
)]
async fn create_api_key(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    JsonBody(body): JsonBody<CreateApiKeyRequest>,
) -> Result<Reply<CreateApiKeyResponse>, ApiError> {
    let (key, full) = async {
        let spec = NewApiKeySpec {
            user: body.user,
            description: body.description,
            roles: grants_in(&body.roles)?,
            expires_at: body.expires_at_unix_ms.map(time_from_unix_ms).transpose()?,
            ip_allowlist: body.ip_allowlist,
        };
        state.services.admin().create_api_key(&ctx, spec).await
    }
    .await
    .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        CreateApiKeyResponse {
            key: key_out(key),
            secret: full.expose().to_string(),
        },
        &ctx,
    ))
}

/// Revokes an API key (`AdminService.RevokeApiKey`; own keys, or `user_manage`).
#[utoipa::path(
    delete,
    path = "/api/v1/api-keys/{key_id}",
    tag = "admin",
    operation_id = "revokeApiKey",
    params(("key_id" = String, Path, description = "Key id.")),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "Revoked.", body = EmptyResponse))
)]
async fn revoke_api_key(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams(key_id): PathParams<String>,
) -> Result<Reply<EmptyResponse>, ApiError> {
    state
        .services
        .admin()
        .revoke_api_key(&ctx, &key_id)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(EmptyResponse {}, &ctx))
}

// ---------------------------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------------------------

/// Runtime settings with current and default values (`AdminService.GetSettings`;
/// `cluster_view`).
#[utoipa::path(
    get,
    path = "/api/v1/settings",
    tag = "admin",
    operation_id = "getSettings",
    params(SettingsQuery),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "Settings (secrets redacted).", body = SettingList))
)]
async fn get_settings(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    QueryParams(q): QueryParams<SettingsQuery>,
) -> Result<Reply<SettingList>, ApiError> {
    let names = q
        .names
        .as_deref()
        .map(|n| {
            n.split(',')
                .map(|s| s.trim_matches(' ').to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let settings = state
        .services
        .admin()
        .get_settings(&ctx, names)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        SettingList {
            settings: settings.into_iter().map(setting_out).collect(),
            last_restart_error: state.services.admin().last_restart_error(),
        },
        &ctx,
    ))
}

/// Changes settings atomically (`AdminService.UpdateSettings`; `cluster_manage`): runtime ones
/// at once, static ones in the configuration file for the next restart (PD-230).
#[utoipa::path(
    patch,
    path = "/api/v1/settings",
    tag = "admin",
    operation_id = "updateSettings",
    request_body = UpdateSettingsRequest,
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The changed settings.", body = SettingList))
)]
async fn update_settings(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    JsonBody(body): JsonBody<UpdateSettingsRequest>,
) -> Result<Reply<SettingList>, ApiError> {
    let settings = state
        .services
        .admin()
        .update_settings(&ctx, body.values)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        SettingList {
            settings: settings.into_iter().map(setting_out).collect(),
            last_restart_error: None,
        },
        &ctx,
    ))
}

/// Rotates the answering node's key-encryption key online to the one its pending `[storage]`
/// names (security.md §6.2, PD-763; rule of `RotateKek`, `key_manage` on `cluster`). No data
/// file is rewritten; the node keeps serving.
#[utoipa::path(
    post,
    path = "/api/v1/node/kek/rotate",
    tag = "admin",
    operation_id = "rotateKek",
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The KEK of the pending configuration is active.", body = RotateKekResponse))
)]
async fn rotate_kek(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
) -> Result<Reply<RotateKekResponse>, ApiError> {
    let r = state
        .services
        .admin()
        .rotate_kek(&ctx)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        RotateKekResponse {
            previous_kek_id: r.previous_kek_id,
            kek_id: r.kek_id,
            rotated: r.rotated,
        },
        &ctx,
    ))
}

/// Restarts the node in the same process so that pending static settings take effect (PD-230;
/// rule of `UpdateSettings`, `cluster_manage`). The answer comes before the stop: poll
/// `/health/ready` until it answers again.
#[utoipa::path(
    post,
    path = "/api/v1/node/restart",
    tag = "admin",
    operation_id = "restartNode",
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The restart is under way.", body = RestartResponse))
)]
async fn restart_node(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
) -> Result<Reply<RestartResponse>, ApiError> {
    state
        .services
        .admin()
        .restart_node(&ctx)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(
        RestartResponse { restarting: true },
        &ctx,
    ))
}

// ---------------------------------------------------------------------------------------------
// Cluster membership (PD-380)
// ---------------------------------------------------------------------------------------------

fn members_out(m: ClusterMembers) -> ClusterMembersResponse {
    ClusterMembersResponse {
        node_id: m.node_id,
        leader_id: m.leader_id,
        joint: m.joint,
        members: m
            .members
            .into_iter()
            .map(|n| ClusterMemberJson {
                node_id: n.node_id,
                name: n.name,
                peer_address: n.peer_address,
                role: match n.role {
                    MemberRole::Voter => MemberRoleJson::Voter,
                    MemberRole::Learner => MemberRoleJson::Learner,
                    MemberRole::Outgoing => MemberRoleJson::Outgoing,
                    MemberRole::None => MemberRoleJson::None,
                },
                leader: n.leader,
                local: n.local,
                liveness: n.liveness.map(liveness_out),
                locality: (!n.locality.is_empty()).then(|| {
                    n.locality
                        .iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join(",")
                }),
            })
            .collect(),
    }
}

fn liveness_out(n: rustegon_engine::liveness::NodeStatus) -> MemberLivenessJson {
    use rustegon_engine::liveness::{LivenessStatus, NodeMembership};
    MemberLivenessJson {
        epoch: n.record.epoch,
        expires_at_unix_ms: i64::try_from(n.record.expiration.wall / 1_000_000).unwrap_or(i64::MAX),
        status: match n.status {
            LivenessStatus::Live => LivenessStatusJson::Live,
            LivenessStatus::Suspect => LivenessStatusJson::Suspect,
            LivenessStatus::Dead => LivenessStatusJson::Dead,
        },
        draining: n.record.draining,
        membership: match n.record.membership {
            NodeMembership::Active => NodeMembershipJson::Active,
            NodeMembership::Decommissioning => NodeMembershipJson::Decommissioning,
            NodeMembership::Decommissioned => NodeMembershipJson::Decommissioned,
        },
    }
}

/// The cluster's Raft configuration as the answering node applied it, with the nodes of its
/// peer list (PD-380; rule of `GetSettings`, `cluster_view`). RGN-2009 `single_node` outside
/// cluster mode.
#[utoipa::path(
    get,
    path = "/api/v1/cluster/members",
    tag = "admin",
    operation_id = "listClusterMembers",
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The configuration.", body = ClusterMembersResponse))
)]
async fn list_cluster_members(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
) -> Result<Reply<ClusterMembersResponse>, ApiError> {
    let members = state
        .services
        .admin()
        .cluster_members(&ctx)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(members_out(members), &ctx))
}

/// Makes a node a voter or a learner of the cluster (PD-380; rule of `UpdateSettings`,
/// `cluster_manage`). On the leader only (RGN-3001 elsewhere). A new voter is added as a
/// learner and promoted once it caught up; the call waits for that up to 30 s and answers
/// RGN-3002 (retryable: call again) if the change is not in force by then. The node must be in
/// the peer list (`cluster.peers`) of every member.
#[utoipa::path(
    put,
    path = "/api/v1/cluster/members/{node_id}",
    tag = "admin",
    operation_id = "setClusterMember",
    params(("node_id" = u64, Path, description = "Node id.")),
    request_body = SetClusterMemberRequest,
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The configuration with the change in force.", body = ClusterMembersResponse))
)]
async fn set_cluster_member(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams(node_id): PathParams<String>,
    JsonBody(body): JsonBody<SetClusterMemberRequest>,
) -> Result<Reply<ClusterMembersResponse>, ApiError> {
    let voter = match body.role {
        MemberRoleJson::Voter => true,
        MemberRoleJson::Learner => false,
        MemberRoleJson::Outgoing | MemberRoleJson::None => {
            let e = Error::new(
                ErrorCode::InvalidArgument,
                "role must be voter or learner (DELETE removes a member)",
            )
            .with_detail("field", "role");
            return Err(ApiError::on(&ctx)(e));
        }
    };
    let members = state
        .services
        .admin()
        .set_cluster_member(&ctx, &node_id, voter)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(members_out(members), &ctx))
}

/// Removes a node from the cluster's configuration (PD-380; rule of `UpdateSettings`,
/// `cluster_manage`). On the leader only (RGN-3001 elsewhere), which does not remove itself
/// (RGN-2009 `reason = leader`). Removing a voter while another one is down can leave the
/// group without a quorum. A removed node id must never be added again (replication.md §9).
#[utoipa::path(
    delete,
    path = "/api/v1/cluster/members/{node_id}",
    tag = "admin",
    operation_id = "removeClusterMember",
    params(("node_id" = u64, Path, description = "Node id.")),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The configuration with the node removed.", body = ClusterMembersResponse))
)]
async fn remove_cluster_member(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams(node_id): PathParams<String>,
) -> Result<Reply<ClusterMembersResponse>, ApiError> {
    let members = state
        .services
        .admin()
        .remove_cluster_member(&ctx, &node_id)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(members_out(members), &ctx))
}

/// Starts draining a node (FR-OPS-005, AC-OPS-005, PD-701; rule of `UpdateSettings`,
/// `cluster_manage`), on any node: its liveness record says draining, it hands every lease to
/// a voter that is not draining and receives none; its replicas stay. The drain ends with
/// `POST /cluster/nodes/{node_id}/undrain` or when the node restarts. Answers at once with the members as this node sees them (the record is
/// committed; the leases move within seconds).
#[utoipa::path(
    post,
    path = "/api/v1/cluster/nodes/{node_id}/drain",
    tag = "admin",
    operation_id = "drainNode",
    params(("node_id" = u64, Path, description = "Node id.")),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The members, the node draining.", body = ClusterMembersResponse))
)]
async fn drain_node(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams(node_id): PathParams<String>,
) -> Result<Reply<ClusterMembersResponse>, ApiError> {
    let members = state
        .services
        .admin()
        .drain_node(&ctx, &node_id)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(members_out(members), &ctx))
}

/// Ends a node's drain (FR-OPS-005, PD-701; rule of `UpdateSettings`, `cluster_manage`), on
/// any node: its liveness record no longer says draining; it receives leases again and its
/// readiness turns back to ready once every node saw its next heartbeat (about a second).
/// Refused for a decommissioning or decommissioned node (`RGN-2009`).
#[utoipa::path(
    post,
    path = "/api/v1/cluster/nodes/{node_id}/undrain",
    tag = "admin",
    operation_id = "undrainNode",
    params(("node_id" = u64, Path, description = "Node id.")),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The members, the node no longer draining.", body = ClusterMembersResponse))
)]
async fn undrain_node(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams(node_id): PathParams<String>,
) -> Result<Reply<ClusterMembersResponse>, ApiError> {
    let members = state
        .services
        .admin()
        .undrain_node(&ctx, &node_id)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(members_out(members), &ctx))
}

/// Starts decommissioning a node (FR-OPS-005, AC-OPS-005, PD-701; rule of `UpdateSettings`,
/// `cluster_manage`), on any node: it is drained, the allocator moves its replicas to other
/// nodes (never below the replication factor: with no other target the decommission waits),
/// then its liveness membership becomes `decommissioned`. Range 1 stays on every member of the
/// Raft configuration: remove the node with `DELETE /cluster/members/{node_id}` afterwards.
#[utoipa::path(
    post,
    path = "/api/v1/cluster/nodes/{node_id}/decommission",
    tag = "admin",
    operation_id = "decommissionNode",
    params(("node_id" = u64, Path, description = "Node id.")),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The members, the node decommissioning.", body = ClusterMembersResponse))
)]
async fn decommission_node(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams(node_id): PathParams<String>,
) -> Result<Reply<ClusterMembersResponse>, ApiError> {
    let members = state
        .services
        .admin()
        .decommission_node(&ctx, &node_id)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(members_out(members), &ctx))
}

// ---------------------------------------------------------------------------------------------
// Ranges and leases (FR-MM-002, PD-521, PD-523)
// ---------------------------------------------------------------------------------------------

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn range_out(r: ClusterRange) -> ClusterRangeJson {
    ClusterRangeJson {
        range_id: r.range_id,
        generation: r.generation,
        start_key: hex(&r.start_key),
        end_key: hex(&r.end_key),
        voters: r.voters,
        leader_id: r.leader_id,
        leaseholder_id: r.leaseholder_id,
        lease_sequence: r.lease_sequence,
        lease_epoch: r.lease_epoch,
        local_serves: r.local_serves,
    }
}

fn ranges_out(r: ClusterRanges) -> ClusterRangesResponse {
    ClusterRangesResponse {
        node_id: r.node_id,
        ranges: r.ranges.into_iter().map(range_out).collect(),
        lease_counts: r
            .lease_counts
            .into_iter()
            .map(|(node_id, leases)| LeaseCountJson { node_id, leases })
            .collect(),
    }
}

/// The ranges of the answering node with their leases, and the valid leases per node
/// (FR-MM-002, AC-MM-003, PD-523; rule of `GetSettings`, `cluster_view`). The lease is
/// replicated state: every node answers with the holders its replicas applied. RGN-2009
/// `single_node` outside cluster mode.
#[utoipa::path(
    get,
    path = "/api/v1/cluster/ranges",
    tag = "admin",
    operation_id = "listClusterRanges",
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The ranges and lease counts.", body = ClusterRangesResponse))
)]
async fn list_cluster_ranges(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
) -> Result<Reply<ClusterRangesResponse>, ApiError> {
    let ranges = state
        .services
        .admin()
        .cluster_ranges(&ctx)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(ranges_out(ranges), &ctx))
}

/// Moves a range's lease, and its Raft leadership, to another voter (FR-MM-002, PD-521; rule
/// of `UpdateSettings`, `cluster_manage`). On the current leaseholder only (RGN-3001 elsewhere,
/// `details.leader` naming it). The holder stops serving the range before the move is
/// proposed, so two nodes never serve it at once; the call waits until the move is applied
/// (up to 10 s, then RGN-3002 `reason = lease_transfer_pending`). RGN-3002 `reason =
/// target_not_ready` when the target is down or behind, `lease_change_pending` while another
/// lease change of the range is in flight (both retryable); RGN-1001 for a target that is not
/// another voter of the range. Lease balancing (every node, every second) may move the lease
/// again later.
#[utoipa::path(
    post,
    path = "/api/v1/cluster/ranges/{range_id}/lease",
    tag = "admin",
    operation_id = "transferRangeLease",
    params(("range_id" = u64, Path, description = "Range id.")),
    request_body = TransferLeaseRequest,
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The range with its new leaseholder.", body = ClusterRangeJson))
)]
async fn transfer_range_lease(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    PathParams(range_id): PathParams<String>,
    JsonBody(body): JsonBody<TransferLeaseRequest>,
) -> Result<Reply<ClusterRangeJson>, ApiError> {
    let range = state
        .services
        .admin()
        .transfer_lease(&ctx, &range_id, body.target_node_id)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(range_out(range), &ctx))
}

/// The cluster version of a rolling upgrade (FR-OPS-004, PD-777; rule of `GetSettings`,
/// `cluster_view`), on any node, single node included: the version every node may rely on, the
/// version each member's binary runs, and the members that keep the answering node from
/// finalizing. While the cluster version is below the binaries', the previous version can
/// still be put back on any node.
#[utoipa::path(
    get,
    path = "/api/v1/cluster/version",
    tag = "admin",
    operation_id = "getClusterVersion",
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The versions.", body = ClusterVersionResponse))
)]
async fn get_cluster_version(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
) -> Result<Reply<ClusterVersionResponse>, ApiError> {
    let version = state
        .services
        .admin()
        .cluster_version(&ctx)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(version_out(version), &ctx))
}

/// Finalizes a rolling upgrade at the answering node's binary version (FR-OPS-004, PD-777;
/// rule of `UpdateSettings`, `cluster_manage`). **Not reversible**: afterwards a node on the
/// previous version no longer starts. RGN-2009 (`details.blocked_by`) while a member that is
/// not decommissioned runs another version or has not reported one; answers the current
/// versions unchanged when there is nothing to finalize.
#[utoipa::path(
    post,
    path = "/api/v1/cluster/version/finalize",
    tag = "admin",
    operation_id = "finalizeClusterVersion",
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((status = 200, description = "The versions after the finalization.", body = ClusterVersionResponse))
)]
async fn finalize_cluster_version(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
) -> Result<Reply<ClusterVersionResponse>, ApiError> {
    let version = state
        .services
        .admin()
        .finalize_cluster_version(&ctx)
        .await
        .map_err(ApiError::on(&ctx))?;
    Ok(Reply::passthrough(version_out(version), &ctx))
}

/// The newest bytes of the answering node's JSON log files, whole lines, oldest first, for
/// the diagnostics bundle (FR-OPS-006, PD-781; rule of `UpdateSettings`, `cluster_manage`:
/// logs can quote statements). Secrets are never logged (`Redacted`), so nothing is removed
/// here. RGN-1001 for a `maxBytes` of 0 or above 1 GiB.
#[utoipa::path(
    get,
    path = "/api/v1/diagnostics/logs",
    tag = "admin",
    operation_id = "getRecentLogs",
    params(LogsQuery),
    security(("bearer" = []), ("apiKey" = []), ("sessionCookie" = [])),
    responses((
        status = 200,
        description = "JSON log lines.",
        content_type = "application/x-ndjson",
        body = String
    ))
)]
async fn get_recent_logs(
    State(state): State<RestState>,
    Ctx(ctx): Ctx,
    QueryParams(q): QueryParams<LogsQuery>,
) -> Result<axum::response::Response, ApiError> {
    use axum::response::IntoResponse as _;
    let lines = state
        .services
        .admin()
        .recent_logs(&ctx, q.max_bytes)
        .await
        .map_err(ApiError::on(&ctx))?;
    let mut response = lines.into_response();
    let headers = response.headers_mut();
    headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/x-ndjson"),
    );
    headers.insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    Ok(response)
}
