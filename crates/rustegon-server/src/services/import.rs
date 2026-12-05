// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! `ImportService`: the bulk import fast path (FR-BLK-002, bulk-import.md §7, DEC-030) over
//! [`EmbeddedDb::start_fast_import`], shared by the gRPC client stream and the REST NDJSON
//! endpoint.
//!
//! The documents arrive on a channel fed by the front end: batches in stream order, closed at
//! the end of the stream; an error item (a broken or malformed stream) cancels the import. The
//! import itself runs as one engine call on the blocking pool ([`Completion::Await`]: its
//! outcome is always reported), which stages each batch as it comes and publishes at the end;
//! any error, a cancelled request or a passed deadline undoes it, so the client sees all or
//! nothing (`FastImport`).
//!
//! Privileges (security.md §3.2): `insert` on the target plus `create_collection` (`CREATE`)
//! or `drop_collection` (`REPLACE_EMPTY`), and `restore` on `cluster` to skip validation (the
//! privilege of the logical restore, bulk-import.md §6). The gate only requires a principal
//! (`Access::Privilege` at collection level), so they are all checked here, before anything
//! is reserved.

use std::sync::Arc;

use rustegon_catalog::CollectionSpec;
use rustegon_common::{Error, ErrorCode};
use rustegon_doc::{Document, Value};
use rustegon_engine::{EmbeddedDb, FastImportOptions, ImportTarget};
use rustegon_query::{Params, ast::CreateIndex};
use rustegon_security::rbac::{Action, Resource};
use tokio::sync::mpsc;

use super::{RequestContext, ServiceDeps, ValidatorDef, data::DataPlane};
use crate::Completion;

/// Batches buffered between the front end and the engine call (back-pressure on the client).
pub const IMPORT_CHANNEL_DEPTH: usize = 4;

/// Target of an import as the front ends decode it.
#[derive(Debug, Clone)]
pub enum ImportMode {
    /// Create the collection from these options, validator and indexes.
    Create {
        /// `WITH` options (`ttl`, `ttl_reset_on_update`, `revisions`).
        options: Vec<(String, Value)>,
        /// Optional validator.
        validator: Option<ValidatorDef>,
        /// Indexes (structured `CREATE INDEX`, on the target collection).
        indexes: Vec<CreateIndex>,
    },
    /// Replace the existing empty collection.
    ReplaceEmpty,
}

/// The header of an import.
#[derive(Debug, Clone)]
pub struct ImportHeader {
    /// Database.
    pub database: String,
    /// Collection.
    pub collection: String,
    /// Target mode.
    pub mode: ImportMode,
    /// Generate `_id` for documents without one.
    pub generate_ids: bool,
    /// Skip the validator (needs `restore` on `cluster`).
    pub skip_validation: bool,
}

/// What an import published.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportSummary {
    /// Documents imported.
    pub documents: u64,
    /// Bytes of the stored documents.
    pub bytes: u64,
    /// The publish commit timestamp: HLC wall time (ns since the Unix epoch).
    pub visible_at_wall_ns: u64,
    /// The publish commit timestamp: HLC logical counter.
    pub visible_at_logical: u32,
}

/// One item of the document channel: a batch, or why the stream broke (the import is undone).
pub type ImportItem = Result<Vec<Document>, Error>;

/// A channel for [`ImportService::import`].
#[must_use]
pub fn import_channel() -> (mpsc::Sender<ImportItem>, mpsc::Receiver<ImportItem>) {
    mpsc::channel(IMPORT_CHANNEL_DEPTH)
}

/// `rustegon.v1.ImportService` (module docs).
#[derive(Debug, Clone)]
pub struct ImportService {
    deps: ServiceDeps,
    plane: Arc<DataPlane>,
}

impl ImportService {
    pub(crate) fn new(deps: ServiceDeps, plane: Arc<DataPlane>) -> Self {
        Self { deps, plane }
    }

    /// Checks the privileges of an import (module docs) into `database.collection`; the REST
    /// front end calls it before it reads the body, as the gate would.
    ///
    /// # Errors
    /// RGN-4001/4002.
    pub async fn authorize(
        &self,
        ctx: &RequestContext,
        database: &str,
        collection: &str,
        replace_empty: bool,
        skip_validation: bool,
    ) -> Result<(), Error> {
        let coll = Resource::collection(database.to_owned(), collection.to_owned());
        let ddl = if replace_empty {
            Action::DropCollection
        } else {
            Action::CreateCollection
        };
        let mut wanted = vec![(coll.clone(), Action::Insert), (coll, ddl)];
        if skip_validation {
            wanted.push((Resource::Cluster, Action::Restore));
        }
        self.plane.authorize(ctx, &wanted).await
    }

    /// Imports the documents of `items` (module docs).
    ///
    /// # Errors
    /// RGN-4001/4002 (privileges), every error of the fast path (`FastImport`: RGN-1001,
    /// RGN-1004, RGN-1005, RGN-1006, RGN-1030, RGN-1031, RGN-2002, RGN-2009, RGN-5004,
    /// RGN-5006), RGN-5005 when the stream broke or the request was cancelled.
    pub async fn import(
        &self,
        ctx: &RequestContext,
        header: ImportHeader,
        mut items: mpsc::Receiver<ImportItem>,
    ) -> Result<ImportSummary, Error> {
        self.authorize(
            ctx,
            &header.database,
            &header.collection,
            matches!(header.mode, ImportMode::ReplaceEmpty),
            header.skip_validation,
        )
        .await?;
        let target = target_of(&header)?;
        let options = FastImportOptions {
            generate_ids: header.generate_ids,
            skip_validation: header.skip_validation,
            // The logical-restore use only (PD-325): clients cannot set server-maintained times.
            keep_timestamps: false,
            ..self.plane.config.import.clone()
        };
        let db: Arc<EmbeddedDb> = Arc::clone(&self.plane.db);
        self.deps
            .executor
            .run(ctx, Completion::Await, move |token| {
                let mut import =
                    db.start_fast_import(&header.database, &header.collection, &target, options)?;
                // Dropping `import` on any early return undoes it (`FastImport`).
                while let Some(item) = items.blocking_recv() {
                    token.check()?;
                    import.add_all(item?)?;
                }
                token.check()?;
                let outcome = import.finish()?;
                Ok(ImportSummary {
                    documents: outcome.documents,
                    bytes: outcome.bytes,
                    visible_at_wall_ns: outcome.visible_at.wall,
                    visible_at_logical: outcome.visible_at.logical,
                })
            })
            .await
    }
}

/// The engine target of `header`: options, validator and indexes checked by the engine's own
/// rules (the same as `CREATE COLLECTION` and `CREATE INDEX`).
fn target_of(header: &ImportHeader) -> Result<ImportTarget, Error> {
    let ImportMode::Create {
        options,
        validator,
        indexes,
    } = &header.mode
    else {
        return Ok(ImportTarget::ReplaceEmpty);
    };
    let mut spec = CollectionSpec::document(header.collection.clone());
    spec.options = EmbeddedDb::collection_options(options)?;
    if let Some(v) = validator {
        spec.options.validator = Some(v.definition_json.clone());
        spec.options.validation_level = v.level;
        spec.options.validation_action = v.action;
    }
    let mut specs = Vec::with_capacity(indexes.len());
    for ci in indexes {
        let on_target = ci.on.name == header.collection
            && ci
                .on
                .database
                .as_deref()
                .is_none_or(|d| d == header.database);
        if !on_target {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "index {} is defined on another collection than the import target",
                    ci.name
                ),
            ));
        }
        specs.push(EmbeddedDb::index_spec(ci, &Params::new())?);
    }
    Ok(ImportTarget::Create {
        spec,
        indexes: specs,
    })
}
