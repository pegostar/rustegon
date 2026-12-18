// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Database and collection descriptors (database-engine.md §1–§2, data-model.md §1, §5).
//!
//! A descriptor is the authoritative metadata of one object. Every change produces a new
//! descriptor with `version + 1`; caches and (from M6) schema leases are keyed by that version.
//! The persisted form is a canonical `RDoc` (see [`crate::codec`]).

use rustegon_doc::keyspace::ShardHash;

/// Version of a freshly created descriptor.
pub const FIRST_VERSION: u64 = 1;
/// The `_id` field, default shard key of document collections (FR-SHD-002).
pub const ID_FIELD: &str = "_id";

/// Lifecycle state of a database or collection descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DescriptorState {
    /// Visible and usable.
    Public,
    /// Dropped: the name is released, the id is never reused, and the data span waits for GC.
    Dropping,
    /// Being restored from a cluster backup (PD-758, DEC-047): the name is reserved, the object
    /// is invisible to every read, write and listing until the restore publishes it (`Public`)
    /// or abandons it (`Dropping`). Added before the first release: `catalog_format` stays 1.
    Offline,
}

/// Collection kind (data-model.md §1). Only `Document` is used before M8/M9; the other kinds
/// are representable so that the descriptor format does not change when they arrive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollectionKind {
    /// Documents keyed by `_id` (created explicitly or implicitly on first write).
    Document,
    /// Wide-column table (explicit `CREATE TABLE` only).
    Table,
    /// Time-series collection (explicit `CREATE TIMESERIES` only).
    Timeseries,
}

/// How documents are distributed over ranges (FR-SHD-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShardStrategy {
    /// Hash of the shard key prefixes the document key (`hash16`, data-model.md §3.2).
    Hashed,
    /// Documents are ordered by the shard key itself.
    Range,
}

/// Shard key: strategy and the field paths it is computed from. Immutable after creation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardKey {
    /// Hashed or range.
    pub strategy: ShardStrategy,
    /// Field paths (dot notation), at least one.
    pub fields: Vec<String>,
}

impl Default for ShardKey {
    /// `hashed(_id)`, the default of document collections (data-model.md §3.2).
    fn default() -> Self {
        Self {
            strategy: ShardStrategy::Hashed,
            fields: vec![ID_FIELD.to_owned()],
        }
    }
}

impl ShardKey {
    /// Whether document keys of this collection carry `hash16` (data-model.md §3.2).
    #[must_use]
    pub fn shard_hash(&self) -> ShardHash {
        match self.strategy {
            ShardStrategy::Hashed => ShardHash::Hashed,
            ShardStrategy::Range => ShardHash::Unhashed,
        }
    }
}

/// `validationLevel` (data-model.md §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ValidationLevel {
    /// No validation.
    Off,
    /// All inserts and updates are validated.
    #[default]
    Strict,
    /// Updates of already-invalid documents are not validated.
    Moderate,
}

/// `validationAction` (data-model.md §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ValidationAction {
    /// Reject the write with `RGN-1006`.
    #[default]
    Error,
    /// Accept the write and return a warning.
    Warn,
}

/// Collection options stored in the descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CollectionOptions {
    /// The validator definition as JSON text (e.g. `{"$jsonSchema":{…}}`), stored verbatim and
    /// evaluated from M3. It is kept as text because stored `RDoc` field names cannot start with
    /// `$` (data-model.md §2.2) while JSON Schema keywords do (database-engine.md §2.5).
    pub validator: Option<String>,
    /// When the validator applies.
    pub validation_level: ValidationLevel,
    /// What a failed validation does.
    pub validation_action: ValidationAction,
    /// Expiry of documents (FR-TTL-001, data-model.md §8); `None`: TTL off. *Provisional
    /// (PD-280)*: `_expiresAt` is honoured only in a collection with TTL on.
    pub ttl: Option<TtlOptions>,
    /// Document revisions (FR-REV-001, data-model.md §11); `None`: revisions off.
    pub revisions: Option<RevisionOptions>,
}

/// TTL of a collection (data-model.md §8): a document expires at the earliest of its
/// `_expiresAt` (a `datetime`) and, with a default TTL, `_createdAt` (or `_updatedAt` with
/// `reset_on_update`) + `expire_after_secs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TtlOptions {
    /// Default TTL in seconds; `None`: only `_expiresAt` expires documents.
    pub expire_after_secs: Option<u64>,
    /// Whether the default TTL counts from the last update instead of the creation.
    pub reset_on_update: bool,
}

/// Revision configuration of a collection (FR-REV-001, data-model.md §11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevisionOptions {
    /// Revisions kept per document (at least 1; default 50).
    pub max_revisions: u32,
    /// Revisions older than this many seconds are pruned; `None`: no age limit.
    pub max_age_secs: Option<u64>,
    /// Whether deleting a document deletes its revisions (otherwise they stay in the revision
    /// bin).
    pub purge_on_delete: bool,
}

impl Default for RevisionOptions {
    fn default() -> Self {
        Self {
            max_revisions: 50,
            max_age_secs: None,
            purge_on_delete: false,
        }
    }
}

/// Database options stored in the descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseOptions {
    /// `implicitCollectionCreation`: whether the first write to a missing collection creates it
    /// (FR-SCH-001; default `true`, feature-analysis F03). When false the write fails with
    /// `RGN-1030`.
    pub implicit_collection_creation: bool,
    /// `survivalGoal` (FR-MDC-002, PD-770): the failure the database's ranges survive.
    pub survival_goal: SurvivalGoal,
    /// `xdcRole`/`xdcStream` (ADR-049 point 7): the database's part in XDC streams, if any.
    pub xdc: Option<XdcRole>,
}

impl Default for DatabaseOptions {
    fn default() -> Self {
        Self {
            implicit_collection_creation: true,
            survival_goal: SurvivalGoal::Zone,
            xdc: None,
        }
    }
}

/// A database's part in XDC streams (ADR-049 point 7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XdcRole {
    /// The source of at least one stream: XDC write concerns are accepted, `async_cross_dc`
    /// is the default.
    Source,
    /// The target of stream `stream`: user data writes are refused until its failover.
    Target {
        /// The stream's name.
        stream: String,
    },
}

/// Survival goal of a database (FR-MDC-002; distributed-architecture.md §5, PD-770).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SurvivalGoal {
    /// The loss of one zone: voters spread over distinct zones (the default).
    #[default]
    Zone,
    /// The loss of one region (M10b; the API refuses it until then).
    Region,
}

impl SurvivalGoal {
    /// The value of the `survival_goal` database option (case ignored). Until M10b only `zone`
    /// is accepted (PD-770): the message says why `region` and anything else are refused.
    ///
    /// # Errors
    /// The refusal's message (the caller makes it `RGN-1001`).
    pub fn from_option(text: &str) -> Result<Self, String> {
        if text.eq_ignore_ascii_case("zone") {
            Ok(Self::Zone)
        } else if text.eq_ignore_ascii_case("region") {
            Err("survival_goal 'region' is not supported yet (multi-region, M10b)".into())
        } else {
            Err(format!(
                "survival_goal must be 'zone' or 'region', not {text:?}"
            ))
        }
    }

    /// The option's text.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Zone => "zone",
            Self::Region => "region",
        }
    }
}

/// Descriptor of a database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseDescriptor {
    /// Cluster-unique id, never reused.
    pub id: u32,
    /// Name (system-overview.md §9 rules).
    pub name: String,
    /// Descriptor version, +1 on every change.
    pub version: u64,
    /// Lifecycle state.
    pub state: DescriptorState,
    /// Options.
    pub options: DatabaseOptions,
}

/// Descriptor of a collection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionDescriptor {
    /// Cluster-unique id, never reused.
    pub id: u32,
    /// Id of the owning database.
    pub database_id: u32,
    /// Name, unique within the database (system-overview.md §9 rules).
    pub name: String,
    /// Kind (data-model.md §1).
    pub kind: CollectionKind,
    /// Descriptor version, +1 on every change.
    pub version: u64,
    /// Lifecycle state.
    pub state: DescriptorState,
    /// Shard key, immutable.
    pub shard_key: ShardKey,
    /// Options (validator).
    pub options: CollectionOptions,
}

/// Any descriptor stored under `0x02 'd' id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Descriptor {
    /// A database.
    Database(DatabaseDescriptor),
    /// A collection.
    Collection(CollectionDescriptor),
}

impl Descriptor {
    /// The descriptor id.
    #[must_use]
    pub fn id(&self) -> u32 {
        match self {
            Self::Database(d) => d.id,
            Self::Collection(c) => c.id,
        }
    }

    /// The descriptor version.
    #[must_use]
    pub fn version(&self) -> u64 {
        match self {
            Self::Database(d) => d.version,
            Self::Collection(c) => c.version,
        }
    }

    /// The object name.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Database(d) => &d.name,
            Self::Collection(c) => &c.name,
        }
    }

    /// The parent id of the name-index entry ([`crate::keys::ROOT_PARENT_ID`] for databases).
    #[must_use]
    pub fn parent_id(&self) -> u32 {
        match self {
            Self::Database(_) => crate::keys::ROOT_PARENT_ID,
            Self::Collection(c) => c.database_id,
        }
    }

    /// The lifecycle state.
    #[must_use]
    pub fn state(&self) -> DescriptorState {
        match self {
            Self::Database(d) => d.state,
            Self::Collection(c) => c.state,
        }
    }
}
